package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/containers/gvisor-tap-vsock/pkg/apilog"
	"github.com/containers/gvisor-tap-vsock/pkg/services/filter"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
)

type upstreamResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

var validDNSChars = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

type dnsHandler struct {
	zones         []types.Zone
	zonesLock     sync.RWMutex
	upstream      upstreamResolver
	outboundAllow []*regexp.Regexp
	// nameservers returns the host's upstream DNS servers ("ip:port") used to
	// forward raw queries for record types that Go's net.Resolver cannot
	// look up directly (SOA, PTR, CAA, ...). It is called for each
	// forwarded query so that changes to the host's DNS servers are followed.
	nameservers    func() []string
	client         *dns.Client
	observer       *filter.FilterObserver
	answerObserver func(name string, ips []net.IP)
}

func (h *dnsHandler) handle(w dns.ResponseWriter, r *dns.Msg, responseMessageSize int) {
	m := h.respond(r, responseMessageSize)
	if err := w.WriteMsg(m); err != nil {
		log.Error(err)
	}
}

// respond builds the reply to r, truncated to fit responseMessageSize unless
// the query advertises its own size with EDNS0.
func (h *dnsHandler) respond(r *dns.Msg, responseMessageSize int) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	h.addAnswers(m)
	edns0 := r.IsEdns0()
	if edns0 != nil {
		responseMessageSize = int(edns0.UDPSize())
	}
	m.Truncate(responseMessageSize)
	h.recordAnswers(m)
	return m
}

// recordAnswers tells the filter observer which addresses the reply gives
// for each name, for the SNI check and domain blocks. It reads the final,
// truncated reply, so only addresses that reach the guest are recorded,
// from upstream and from local zones alike.
func (h *dnsHandler) recordAnswers(m *dns.Msg) {
	if h.observer == nil {
		return
	}
	var names []string
	ips := map[string][]string{}
	for _, rr := range m.Answer {
		var ip net.IP
		switch rr := rr.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		default:
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(rr.Header().Name, "."))
		if _, seen := ips[name]; !seen {
			names = append(names, name)
		}
		ips[name] = append(ips[name], ip.String())
	}
	for _, name := range names {
		h.observer.RecordDNSResolution(name, ips[name])
	}
}

func (h *dnsHandler) handleTCP(w dns.ResponseWriter, r *dns.Msg) {
	h.handle(w, r, dns.MaxMsgSize)
}

func (h *dnsHandler) handleUDP(w dns.ResponseWriter, r *dns.Msg) {
	h.handle(w, r, dns.MinMsgSize)
}

func (h *dnsHandler) addLocalAnswers(m *dns.Msg, q dns.Question) bool {
	h.zonesLock.RLock()
	defer h.zonesLock.RUnlock()

	for _, zone := range h.zones {
		zoneSuffix := fmt.Sprintf(".%s", zone.Name)
		lowerName := strings.ToLower(q.Name)
		lowerSuffix := strings.ToLower(zoneSuffix)
		if strings.HasSuffix(lowerName, lowerSuffix) {
			withoutZone := strings.TrimSuffix(lowerName, lowerSuffix)
			var matchedIP net.IP
			for _, record := range zone.Records {
				if (record.Name != "" && strings.EqualFold(record.Name, withoutZone)) ||
					(record.Regexp != nil && record.Regexp.MatchString(withoutZone)) {
					matchedIP = record.IP
					break
				}
			}
			if matchedIP == nil && !zone.DefaultIP.Equal(net.IP("")) {
				matchedIP = zone.DefaultIP
			}

			if matchedIP == nil {
				// No record and no DefaultIP catch-all: the name truly
				// does not exist in this zone.
				m.Rcode = dns.RcodeNameError
				return true
			}
			// The zone only ever serves A records, and an IPv6 address has
			// no A form. Otherwise the name exists, so answer
			// NOERROR/NODATA locally instead of forwarding to the real
			// upstream resolver.
			if q.Qtype != dns.TypeA || matchedIP.To4() == nil {
				return true
			}
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    0,
				},
				A: matchedIP.To4(),
			})
			return true
		}
	}
	return false
}

func splitTxt(s string) []string {
	const k = 255
	var c []string

	if len(s) <= k {
		return []string{s}
	}

	for len(s) > k {
		c = append(c, s[:k])
		s = s[k:]
	}

	if len(s) > 0 {
		c = append(c, s)
	}

	return c
}

// rcodeForLookupError maps an error returned by the upstream resolver to a DNS
// response code. Only a definitive "not found" answer is reported as
// NXDOMAIN; anything else (timeouts, unreachable servers, malformed upstream
// responses, ...) is reported as SERVFAIL so that clients may retry or try
// another server instead of caching a negative answer for a name that exists.
//
// Go's resolver reports "no such host" both for a name that does not exist and
// for a name that exists but has no records of the requested type. For the
// latter the answer must be NOERROR with an empty answer section (NODATA),
// otherwise clients that ask for several types, like host(1), treat the whole
// name as nonexistent. So for record types other than A and AAAA, a not found
// answer is only turned into NXDOMAIN if the name has no addresses either.
func (h *dnsHandler) rcodeForLookupError(q dns.Question, err error) int {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA && h.hasAddresses(q.Name) {
			return dns.RcodeSuccess
		}
		return dns.RcodeNameError
	}
	log.Debugf("upstream lookup of %s %s failed: %v", q.Name, dns.TypeToString[q.Qtype], err)
	return dns.RcodeServerFailure
}

// hasAddresses reports whether the upstream resolver knows an A or AAAA record
// for name, which proves that the name exists.
func (h *dnsHandler) hasAddresses(name string) bool {
	ips, err := h.upstream.LookupIPAddr(context.TODO(), name)
	return err == nil && len(ips) > 0
}

func (h *dnsHandler) addAnswers(m *dns.Msg) {
	for _, q := range m.Question {
		domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		// A domain block refuses the name before anything else, local
		// zones included, so its addresses are not handed out while the
		// block is in place.
		if h.observer != nil && h.observer.IsDomainBlocked(domain) {
			log.Debugf("Blocking DNS query for %q (domain blocklist)", domain)
			h.observer.RecordDNS(domain, false)
			m.Rcode = dns.RcodeNameError
			return
		}

		// Local zones are exempt from the allowlist.
		if done := h.addLocalAnswers(m, q); done {
			return
		}

		// Check outbound allowlist before upstream resolution.
		if filter.AllowlistActive(h.outboundAllow, h.observer) {
			if !filter.DomainAllowed(domain, h.outboundAllow, h.observer) {
				log.Debugf("Blocking DNS query for %q (not in allowlist)", domain)
				if h.observer != nil {
					h.observer.RecordDNS(domain, false)
				}
				m.Rcode = dns.RcodeNameError
				return
			}
		}
		// Record the policy decision before resolving, so that allowed
		// queries whose upstream lookup fails are recorded too.
		if h.observer != nil {
			h.observer.RecordDNS(domain, true)
		}

		resolver := h.upstream
		switch q.Qtype {
		case dns.TypeA, dns.TypeAAAA:
			ips, err := resolver.LookupIPAddr(context.TODO(), q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}
			var answered []net.IP
			for _, ip := range ips {
				if q.Qtype == dns.TypeA {
					if ip.IP.To4() == nil {
						continue
					}
					answered = append(answered, ip.IP.To4())
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{
							Name:   q.Name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    0,
						},
						A: ip.IP.To4(),
					})
					continue
				}

				// dns.TypeAAA
				if ip.IP.To4() != nil || ip.IP.To16() == nil {
					continue
				}
				answered = append(answered, ip.IP.To16())
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeAAAA,
						Class:  dns.ClassINET,
						Ttl:    0,
					},
					AAAA: ip.IP.To16(),
				})
			}
			if h.answerObserver != nil && len(answered) > 0 {
				h.answerObserver(strings.TrimSuffix(q.Name, "."), answered)
			}
		case dns.TypeCNAME:
			cname, err := resolver.LookupCNAME(context.TODO(), q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}
			m.Answer = append(m.Answer, &dns.CNAME{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeCNAME,
					Class:  dns.ClassINET,
					Ttl:    0,
				},
				Target: cname,
			})
		case dns.TypeMX:
			records, err := resolver.LookupMX(context.TODO(), q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}
			for _, mx := range records {
				m.Answer = append(m.Answer, &dns.MX{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeMX,
						Class:  dns.ClassINET,
						Ttl:    0,
					},
					Mx:         mx.Host,
					Preference: mx.Pref,
				})
			}
		case dns.TypeNS:
			records, err := resolver.LookupNS(context.TODO(), q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}
			for _, ns := range records {
				m.Answer = append(m.Answer, &dns.NS{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeNS,
						Class:  dns.ClassINET,
						Ttl:    0,
					},
					Ns: ns.Host,
				})
			}
		case dns.TypeSRV:
			_, records, err := resolver.LookupSRV(context.TODO(), "", "", q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}
			for _, srv := range records {
				m.Answer = append(m.Answer, &dns.SRV{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeSRV,
						Class:  dns.ClassINET,
						Ttl:    0,
					},
					Port:     srv.Port,
					Priority: srv.Priority,
					Target:   srv.Target,
					Weight:   srv.Weight,
				})
			}
		case dns.TypeTXT:
			txts, err := resolver.LookupTXT(context.TODO(), q.Name)
			if err != nil {
				m.Rcode = h.rcodeForLookupError(q, err)
				return
			}

			for _, txt := range txts {
				m.Answer = append(m.Answer, &dns.TXT{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeTXT,
						Class:  dns.ClassINET,
						Ttl:    0,
					},
					Txt: splitTxt(txt),
				})
			}
		default:
			// Record types not handled above (SOA, PTR, CAA, ...) are
			// forwarded verbatim to the host's upstream nameservers, since
			// Go's net.Resolver has no generic query for them.
			h.addAnswersFromNameservers(m, q)
		}
	}
}

// addAnswersFromNameservers forwards the raw query q to the host's upstream
// nameservers and copies the response back into m. It is used as the fallback
// for record types that the typed net.Resolver cannot resolve.
// observeForwardedAddresses reports the A and AAAA records of a raw upstream
// reply to the answer observer, one call per name, as the typed lookups do.
// A name that matches the question is reported as it was queried.
func (h *dnsHandler) observeForwardedAddresses(q dns.Question, answers []dns.RR) {
	if h.answerObserver == nil {
		return
	}
	var names []string
	byName := map[string][]net.IP{}
	for _, rr := range answers {
		var ip net.IP
		switch rr := rr.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		default:
			continue
		}
		name := rr.Header().Name
		if strings.EqualFold(name, q.Name) {
			name = q.Name
		}
		name = strings.TrimSuffix(name, ".")
		if _, seen := byName[name]; !seen {
			names = append(names, name)
		}
		byName[name] = append(byName[name], ip)
	}
	for _, name := range names {
		h.answerObserver(name, byName[name])
	}
}

func (h *dnsHandler) addAnswersFromNameservers(m *dns.Msg, q dns.Question) {
	nameservers := h.nameservers()
	if len(nameservers) == 0 {
		// No upstream discovered (e.g. Windows, no /etc/resolv.conf): preserve
		// the previous behavior (empty NOERROR) and leave the Rcode untouched.
		return
	}

	req := new(dns.Msg)
	req.SetQuestion(q.Name, q.Qtype)
	req.RecursionDesired = true

	for _, ns := range nameservers {
		resp, _, err := h.client.Exchange(req, ns)
		if err != nil || resp == nil {
			continue
		}
		// Copy the answer and authority sections. A NODATA response carries the
		// zone SOA in the authority (Ns) section. Extra is intentionally not
		// copied: it may hold an OPT/EDNS0 pseudo-record that would conflict
		// with the EDNS handling in handle().
		m.Answer = append(m.Answer, resp.Answer...)
		m.Ns = append(m.Ns, resp.Ns...)
		m.Rcode = resp.Rcode
		h.observeForwardedAddresses(q, resp.Answer)
		return
	}

	// The upstream servers are known but none could be reached.
	m.Rcode = dns.RcodeServerFailure
}

type Server struct {
	udpConn net.PacketConn
	tcpLn   net.Listener
	handler *dnsHandler
}

func New(udpConn net.PacketConn, tcpLn net.Listener, zones []types.Zone, outboundAllow []*regexp.Regexp, observer *filter.FilterObserver) (*Server, error) {
	upstream := &net.Resolver{
		PreferGo: false,
	}
	return NewWithUpstreamResolver(udpConn, tcpLn, zones, upstream, outboundAllow, observer)
}

func NewWithUpstreamResolver(udpConn net.PacketConn, tcpLn net.Listener, zones []types.Zone, upstream upstreamResolver, outboundAllow []*regexp.Regexp, observer *filter.FilterObserver) (*Server, error) {
	handler := &dnsHandler{
		zones:         zones,
		upstream:      upstream,
		outboundAllow: outboundAllow,
		nameservers:   newResolvConf(hostResolvConf).nameservers,
		client:        &dns.Client{},
		observer:      observer,
	}
	return &Server{udpConn: udpConn, tcpLn: tcpLn, handler: handler}, nil
}

// SetAnswerObserver installs fn to be called with the addresses of every
// upstream A or AAAA answer before it is sent. Call it before Serve.
func (s *Server) SetAnswerObserver(fn func(name string, ips []net.IP)) {
	s.handler.answerObserver = fn
}

func (s *Server) Serve() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handler.handleUDP)
	srv := &dns.Server{
		PacketConn: s.udpConn,
		Handler:    mux,
	}
	return srv.ActivateAndServe()
}

func (s *Server) ServeTCP() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handler.handleTCP)
	tcpSrv := &dns.Server{
		Listener: s.tcpLn,
		Handler:  mux,
	}
	return tcpSrv.ActivateAndServe()
}

func (s *Server) Mux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/all", func(w http.ResponseWriter, r *http.Request) {
		s.handler.zonesLock.RLock()
		err := json.NewEncoder(w).Encode(s.handler.zones)
		s.handler.zonesLock.RUnlock()
		if err != nil {
			apilog.SetError(r, err)
		}
	})

	mux.HandleFunc("/add", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "post only", http.StatusBadRequest)
			return
		}
		var req types.Zone
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		apilog.AddField(r, "zone", req.Name)

		if err := s.validateZone(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := s.addZone(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (s *Server) validateZone(req types.Zone) error {
	if req.Name == "" {
		return fmt.Errorf("zone name is required")
	}

	if req.Name == "." {
		return fmt.Errorf("cannot add root zone")
	}

	if !dns.IsFqdn(req.Name) {
		return fmt.Errorf("zone name must be fully qualified (end with '.'): %s", req.Name)
	}

	if _, ok := dns.IsDomainName(req.Name); !ok {
		return fmt.Errorf("invalid DNS zone name: %s", req.Name)
	}

	if !isValidDNSName(req.Name) {
		return fmt.Errorf("zone name contains invalid characters: %s", req.Name)
	}

	if len(req.Records) == 0 && (req.DefaultIP == nil || req.DefaultIP.IsUnspecified()) {
		return fmt.Errorf("zone must have at least one record or a default IP")
	}

	for _, record := range req.Records {
		if record.Name == "" {
			return fmt.Errorf("record name is required")
		}
		if !isValidDNSName(record.Name) {
			return fmt.Errorf("record name contains invalid characters: %s", record.Name)
		}
		if record.IP == nil && record.Regexp == nil {
			return fmt.Errorf("record %s must have an IP or regexp", record.Name)
		}
	}

	return nil
}

func isValidDNSName(name string) bool {
	return validDNSChars.MatchString(name)
}

func (s *Server) addZone(req types.Zone) error {
	s.handler.zonesLock.Lock()
	defer s.handler.zonesLock.Unlock()
	for i, zone := range s.handler.zones {
		if strings.EqualFold(zone.Name, req.Name) {
			if zone.Protected {
				return fmt.Errorf("cannot modify protected zone: %s", req.Name)
			}
			req.Records = append(req.Records, zone.Records...)
			req.Protected = zone.Protected
			req.Name = zone.Name
			s.handler.zones[i] = req
			return nil
		}
	}
	// No existing zone for req.Name, add new one
	req.Protected = false
	s.handler.zones = append(s.handler.zones, req)
	return nil
}
