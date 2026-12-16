package forwarder

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"sync"
	"time"

	"github.com/inetaf/tcpproxy"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	linkLocalSubnet     = "169.254.0.0/16"
	sniDNSLookupTimeout = 3 * time.Second
	clientHelloTimeout  = 5 * time.Second

	// clientHelloBufferSize is large enough to hold a multi-fragment ClientHello.
	// A maxClientHelloLen (65536) body + 4-byte handshake header = 65540
	// payload bytes, spanning up to 5 TLS records (each <=16384 payload
	// + 5-byte header). Total: 65540 + 5*5 headers = 65565 bytes.
	clientHelloBufferSize = maxClientHelloLen + handshakeHeaderLen + 5*tlsRecordHeaderLen

	defaultTCPMaxInFlight    = 128
	defaultTCPConnectTimeout = 30 * time.Second
)

type tcpAction int

const (
	tcpBlock tcpAction = iota
	tcpDirect
	tcpTLSAllowlist
)

// tcpRoutingAction decides what to do with an inbound TCP connection based on
// the destination address, port, and active filtering configuration.
func tcpRoutingAction(
	localAddress tcpip.Address,
	localPort uint16,
	blockAllOutbound bool,
	allowlistActive bool,
	gatewayAddr tcpip.Address,
) tcpAction {
	if blockAllOutbound {
		return tcpBlock
	}
	if allowlistActive {
		if localAddress == gatewayAddr {
			return tcpDirect
		}
		if localPort == 443 {
			return tcpTLSAllowlist
		}
		return tcpBlock
	}
	return tcpDirect
}

// tcpHandler holds the policy applied to the TCP connections of the guest.
type tcpHandler struct {
	nat               map[tcpip.Address]tcpip.Address
	natLock           *sync.Mutex
	ec2MetadataAccess bool
	connectTimeout    time.Duration
	blockAllOutbound  bool
	outboundAllow     []*regexp.Regexp
	gatewayAddr       tcpip.Address

	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialTimeout  func(network, address string, timeout time.Duration) (net.Conn, error)
}

func TCP(s *stack.Stack, nat map[tcpip.Address]tcpip.Address, natLock *sync.Mutex, ec2MetadataAccess bool, maxInFlight int, connectTimeout time.Duration, blockAllOutbound bool, outboundAllow []*regexp.Regexp, gatewayIP net.IP) *tcp.Forwarder {
	if maxInFlight <= 0 {
		maxInFlight = defaultTCPMaxInFlight
	}
	if connectTimeout <= 0 {
		connectTimeout = defaultTCPConnectTimeout
	}
	h := &tcpHandler{
		nat:               nat,
		natLock:           natLock,
		ec2MetadataAccess: ec2MetadataAccess,
		connectTimeout:    connectTimeout,
		blockAllOutbound:  blockAllOutbound,
		outboundAllow:     outboundAllow,
		lookupIPAddr:      net.DefaultResolver.LookupIPAddr,
		dialTimeout:       net.DialTimeout,
	}
	if gatewayIP != nil {
		h.gatewayAddr = tcpip.AddrFrom4Slice(gatewayIP.To4())
	}
	return tcp.NewForwarder(s, 0, maxInFlight, h.handle)
}

func (h *tcpHandler) handle(r *tcp.ForwarderRequest) {
	localAddress := r.ID().LocalAddress

	// Checked before the routing decision so that it covers every path that
	// dials out.
	if (!h.ec2MetadataAccess) && linkLocal().Contains(localAddress) {
		r.Complete(true)
		return
	}

	action := tcpRoutingAction(localAddress, r.ID().LocalPort,
		h.blockAllOutbound, len(h.outboundAllow) > 0, h.gatewayAddr)
	switch action {
	case tcpBlock:
		if h.blockAllOutbound {
			log.Debugf("Blocking outbound TCP to %s:%d (blockAllOutbound=true)",
				localAddress.String(), r.ID().LocalPort)
		} else {
			log.Debugf("Blocking outbound TCP to %s:%d (outboundAllow active, non-443 port)",
				localAddress.String(), r.ID().LocalPort)
		}
		r.Complete(true)
	case tcpTLSAllowlist:
		h.handleTLSWithAllowlist(r)
	case tcpDirect:
		h.handleDirectTCP(r)
	}
}

// translate applies the NAT table to addr.
func (h *tcpHandler) translate(addr tcpip.Address) tcpip.Address {
	h.natLock.Lock()
	defer h.natLock.Unlock()
	if replaced, ok := h.nat[addr]; ok {
		return replaced
	}
	return addr
}

// handleDirectTCP is the original forwarding path: dial outbound, then proxy.
func (h *tcpHandler) handleDirectTCP(r *tcp.ForwarderRequest) {
	dest := h.translate(r.ID().LocalAddress)
	outbound, err := h.dialTimeout("tcp", net.JoinHostPort(dest.String(), fmt.Sprint(r.ID().LocalPort)), h.connectTimeout)
	if err != nil {
		log.Tracef("net.DialTimeout() = %v", err)
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	r.Complete(false)
	if tcpErr != nil {
		outbound.Close()
		logCreateEndpointError(tcpErr)
		return
	}

	relay(gonet.NewTCPConn(&wq, ep), outbound)
}

// handleTLSWithAllowlist forwards a TLS connection if its SNI is allowed.
func (h *tcpHandler) handleTLSWithAllowlist(r *tcp.ForwarderRequest) {
	guestConn, outbound := h.setupTLS(r)
	if outbound == nil {
		return
	}
	relay(guestConn, outbound)
}

// setupTLS accepts the guest TCP connection, peeks at the TLS ClientHello to
// extract the SNI, checks it against the allowlist, and only then dials the
// outbound connection. The returned guest connection replays the peeked bytes
// so the remote server sees the full ClientHello. If the connection is refused,
// setupTLS closes it and returns nil connections.
func (h *tcpHandler) setupTLS(r *tcp.ForwarderRequest) (net.Conn, net.Conn) {
	// Completing the request frees its slot in the forwarder. Keep the slot
	// until the setup is over, as handleDirectTCP does, so that maxInFlight
	// also bounds the connections waiting for a ClientHello, the DNS
	// cross-check or the outbound dial.
	defer r.Complete(false)

	// Accept the guest TCP connection (complete the 3-way handshake).
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		logCreateEndpointError(tcpErr)
		return nil, nil
	}
	guestConn := gonet.NewTCPConn(&wq, ep)

	outbound, peeked, err := h.dialAllowedTLS(guestConn, r.ID().LocalAddress)
	if err != nil {
		log.Debugf("Blocking TLS to %s: %v", r.ID().LocalAddress.String(), err)
		guestConn.Close()
		return nil, nil
	}
	return &tcpproxy.Conn{Peeked: peeked, Conn: guestConn}, outbound
}

// dialAllowedTLS reads the ClientHello from guestConn and dials dest if the
// policy allows it. It returns the outbound connection and the bytes read from
// guestConn, which must be replayed to it.
func (h *tcpHandler) dialAllowedTLS(guestConn net.Conn, dest tcpip.Address) (net.Conn, []byte, error) {
	// Set a read deadline for the ClientHello.
	if err := guestConn.SetReadDeadline(time.Now().Add(clientHelloTimeout)); err != nil {
		return nil, nil, fmt.Errorf("cannot set read deadline: %w", err)
	}

	br := bufio.NewReaderSize(guestConn, clientHelloBufferSize)
	sni, alpn, _, err := PeekSNI(br)

	// Reset read deadline.
	_ = guestConn.SetReadDeadline(time.Time{})

	if err != nil {
		return nil, nil, fmt.Errorf("SNI parse error: %w", err)
	}

	if !MatchesAllowlist(sni, h.outboundAllow) {
		return nil, nil, fmt.Errorf("SNI %q not in allowlist", sni)
	}

	// Translate before the cross-check, so that the address it validates is
	// the one dialed below.
	dest = h.translate(dest)
	if err := h.checkSNIDestination(sni, dest); err != nil {
		return nil, nil, err
	}

	log.Debugf("Allowing TLS to %s: SNI %q ALPN %v", dest.String(), sni, alpn)

	// Dial outbound only after allowlist passes.
	outbound, err := h.dialTimeout("tcp", net.JoinHostPort(dest.String(), "443"), h.connectTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot dial: %w", err)
	}
	return outbound, bufferedBytes(br), nil
}

// checkSNIDestination verifies that the SNI resolves to the destination IP.
// This detects SNI spoofing where a client sends an allowed domain but connects
// to an unrelated IP.
func (h *tcpHandler) checkSNIDestination(sni string, dest tcpip.Address) error {
	ctx, cancel := context.WithTimeout(context.Background(), sniDNSLookupTimeout)
	defer cancel()

	// The trailing dot makes the name absolute. Without it the resolver may
	// append the search domains of the host, and validate the addresses of a
	// name that is not the SNI.
	resolvedIPs, err := h.lookupIPAddr(ctx, sni+".")
	if err != nil {
		return fmt.Errorf("SNI %q DNS lookup failed: %w", sni, err)
	}
	if !sniMatchesDestination(dest, resolvedIPs) {
		return fmt.Errorf("SNI %q resolves to %v, not %s (possible SNI spoofing)", sni, resolvedIPs, dest.String())
	}
	return nil
}

// bufferedBytes returns a copy of the bytes that br has read from its source
// and that were not consumed yet.
func bufferedBytes(br *bufio.Reader) []byte {
	peeked, _ := br.Peek(br.Buffered())
	return append([]byte(nil), peeked...)
}

// relay copies data between the two connections until both directions are done.
func relay(guestConn, outbound net.Conn) {
	remote := tcpproxy.DialProxy{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return outbound, nil
		},
	}
	remote.HandleConn(guestConn)
}

func logCreateEndpointError(err tcpip.Error) {
	if _, ok := err.(*tcpip.ErrConnectionRefused); ok {
		// transient error
		log.Debugf("r.CreateEndpoint() = %v", err)
	} else {
		log.Errorf("r.CreateEndpoint() = %v", err)
	}
}

// sniMatchesDestination checks whether any of the resolved IPs for the SNI
// hostname matches the destination address the guest is connecting to. This
// detects SNI spoofing where a client claims an allowed domain but connects
// to an unrelated IP.
func sniMatchesDestination(destAddr tcpip.Address, resolvedIPs []net.IPAddr) bool {
	for _, resolved := range resolvedIPs {
		ip := resolved.IP
		if ip4 := ip.To4(); ip4 != nil {
			if tcpip.AddrFrom4Slice(ip4) == destAddr {
				return true
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			if tcpip.AddrFrom16Slice(ip16) == destAddr {
				return true
			}
		}
	}
	return false
}

func linkLocal() *tcpip.Subnet {
	_, parsedSubnet, _ := net.ParseCIDR(linkLocalSubnet) // CoreOS VM tries to connect to Amazon EC2 metadata service
	subnet, _ := tcpip.NewSubnet(tcpip.AddrFromSlice(parsedSubnet.IP), tcpip.MaskFromBytes(parsedSubnet.Mask))
	return &subnet
}
