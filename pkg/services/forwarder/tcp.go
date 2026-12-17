package forwarder

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/filter"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/inetaf/tcpproxy"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	linkLocalSubnet                 = "169.254.0.0/16"
	sniDNSLookupTimeout             = 3 * time.Second
	outboundAllowlistTLSPort uint16 = 443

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
		if localPort == outboundAllowlistTLSPort {
			return tcpTLSAllowlist
		}
		return tcpBlock
	}
	return tcpDirect
}

func TCP(s *stack.Stack, nat map[tcpip.Address]tcpip.Address, natLock *sync.Mutex, ec2MetadataAccess bool, maxInFlight int, connectTimeout time.Duration, blockAllOutbound bool, outboundAllow []*regexp.Regexp, gatewayIP net.IP, observer *filter.FilterObserver, dialFilter func(types.DialRequest) error) *tcp.Forwarder {
	if maxInFlight <= 0 {
		maxInFlight = defaultTCPMaxInFlight
	}
	if connectTimeout <= 0 {
		connectTimeout = defaultTCPConnectTimeout
	}
	var gatewayAddr tcpip.Address
	if gatewayIP != nil {
		gatewayAddr = tcpip.AddrFrom4Slice(gatewayIP.To4())
	}

	// TLS connections are accepted before the forwarder dials out, to read
	// the ClientHello, so gvisor's in-flight limit stops counting them
	// early. tlsSetup keeps counting them until the outbound dial is done.
	tlsSetup := make(chan struct{}, maxInFlight)

	return tcp.NewForwarder(s, 0, maxInFlight, func(r *tcp.ForwarderRequest) {
		localAddress := r.ID().LocalAddress
		localPort := r.ID().LocalPort

		// Destinations that are never forwarded are dropped first, before
		// the embedder's dial filter and the filtering policy.
		if (!ec2MetadataAccess) && linkLocal().Contains(localAddress) {
			r.Complete(true)
			return
		}

		// Connections are recorded under the address the guest dialed, as
		// the blocklist uses it; NAT only changes where the forwarder dials.
		record := func(allowed bool, sni, reason string) {
			if observer != nil {
				observer.RecordConnectionDecision("tcp", localAddress.String(), localPort, sni, allowed, reason)
			}
		}
		dialAddress := translate(nat, natLock, localAddress)

		// The embedder's dial filter sees every connection first, so a refusal
		// resets the guest even where the allowlist would accept the
		// connection to inspect its TLS ClientHello.
		if dialFilter != nil {
			if err := dialFilter(dialRequest("tcp", localAddress, dialAddress, localPort)); err != nil {
				log.Debugf("dial filter refused tcp %s:%d: %v", dialAddress, localPort, err)
				record(false, "", filter.ReasonDialFilter)
				r.Complete(true)
				return
			}
		}

		// Then the dynamic blocklist.
		if observer != nil && observer.IsBlocked("tcp", localAddress.String(), localPort) {
			log.Debugf("Blocking TCP due to dynamic blocklist: %s:%d", localAddress.String(), localPort)
			record(false, "", filter.ReasonBlocklist)
			r.Complete(true)
			return
		}

		// Evaluated per connection: the dynamic allowlist can change at runtime.
		allowlistActive := filter.AllowlistActive(outboundAllow, observer)
		action := tcpRoutingAction(localAddress, localPort,
			blockAllOutbound, allowlistActive, gatewayAddr)
		switch action {
		case tcpBlock:
			reason := filter.ReasonNotInAllowlist
			if blockAllOutbound {
				reason = filter.ReasonBlockAllOutbound
				log.Debugf("Blocking outbound TCP to %s:%d (blockAllOutbound=true)",
					localAddress.String(), localPort)
			} else {
				log.Debugf("Blocking outbound TCP to %s:%d (outboundAllow active, non-443 port)",
					localAddress.String(), localPort)
			}
			record(false, "", reason)
			r.Complete(true)
		case tcpTLSAllowlist:
			tlsSetup <- struct{}{}
			handleTLSWithAllowlist(r, localAddress, dialAddress, outboundAllow, connectTimeout, observer, record, func() { <-tlsSetup })
		case tcpDirect:
			// Records are policy decisions: an allowed connection is recorded
			// before the dial, whether or not the dial then succeeds.
			record(true, "", filter.ReasonAllowed)
			handleDirectTCP(r, dialAddress, localPort, connectTimeout)
		}
	})
}

// handleDirectTCP is the original forwarding path: dial outbound, then proxy.
func handleDirectTCP(r *tcp.ForwarderRequest, dialAddress tcpip.Address, port uint16, connectTimeout time.Duration) {
	outbound, err := net.DialTimeout("tcp", net.JoinHostPort(dialAddress.String(), fmt.Sprint(port)), connectTimeout)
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
		if _, ok := tcpErr.(*tcpip.ErrConnectionRefused); ok {
			log.Debugf("r.CreateEndpoint() = %v", tcpErr)
		} else {
			log.Errorf("r.CreateEndpoint() = %v", tcpErr)
		}
		return
	}

	remote := tcpproxy.DialProxy{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return outbound, nil
		},
	}
	remote.HandleConn(gonet.NewTCPConn(&wq, ep))
}

// handleTLSWithAllowlist accepts the guest TCP connection, peeks at the TLS
// ClientHello to extract the SNI, checks it against the allowlist, and only
// then dials the outbound connection. Peeked bytes are replayed via
// tcpproxy.Conn so the remote server sees the full ClientHello.
func handleTLSWithAllowlist(r *tcp.ForwarderRequest, localAddress, dialAddress tcpip.Address, outboundAllow []*regexp.Regexp, connectTimeout time.Duration, observer *filter.FilterObserver, record func(allowed bool, sni, reason string), releaseSetup func()) {
	// releaseSetup frees this connection's setup slot. It runs once the
	// outbound dial is done or the connection is refused, before the
	// established connection is proxied.
	released := false
	release := func() {
		if !released {
			released = true
			releaseSetup()
		}
	}
	defer release()

	// Accept the guest TCP connection (complete the 3-way handshake).
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	r.Complete(false)
	if tcpErr != nil {
		if _, ok := tcpErr.(*tcpip.ErrConnectionRefused); ok {
			log.Debugf("r.CreateEndpoint() = %v", tcpErr)
		} else {
			log.Errorf("r.CreateEndpoint() = %v", tcpErr)
		}
		return
	}

	guestConn := gonet.NewTCPConn(&wq, ep)

	// Set a read deadline for the ClientHello.
	if err := guestConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		log.Debugf("SetReadDeadline() = %v", err)
		guestConn.Close()
		return
	}

	// The buffer holds everything PeekSNI may read: a ClientHello of up to
	// maxClientHelloLen in up to maxClientHelloRecords records (see
	// maxClientHelloWireLen).
	br := bufio.NewReaderSize(guestConn, maxClientHelloWireLen)
	sni, alpn, _, err := PeekSNI(br)

	// Reset read deadline.
	_ = guestConn.SetReadDeadline(time.Time{})

	if err != nil {
		log.Debugf("Blocking TLS to %s: SNI parse error: %v", localAddress.String(), err)
		record(false, "", filter.ReasonSNIParseError)
		guestConn.Close()
		return
	}

	if !filter.DomainAllowed(sni, outboundAllow, observer) {
		log.Debugf("Blocking TLS to %s: SNI %q not in allowlist", localAddress.String(), sni)
		record(false, sni, filter.ReasonNotInAllowlist)
		guestConn.Close()
		return
	}

	// DNS cross-check: verify the SNI resolves to the destination IP. This
	// detects SNI spoofing where a client sends an allowed domain but connects
	// to an unrelated IP.
	if err := verifySNIDestination(sni, localAddress, observer, net.DefaultResolver.LookupIPAddr); err != nil {
		log.Debugf("Blocking TLS to %s: %v", localAddress.String(), err)
		record(false, sni, filter.ReasonSNIMismatch)
		guestConn.Close()
		return
	}

	log.Debugf("Allowing TLS to %s: SNI %q ALPN %v", localAddress.String(), sni, alpn)
	// Records are policy decisions, recorded before the dial as for direct
	// connections.
	record(true, sni, filter.ReasonAllowlistMatch)

	// Dial outbound only after allowlist passes.
	outbound, err := net.DialTimeout("tcp", net.JoinHostPort(dialAddress.String(), strconv.Itoa(int(outboundAllowlistTLSPort))), connectTimeout)
	release()
	if err != nil {
		log.Tracef("net.DialTimeout() = %v", err)
		guestConn.Close()
		return
	}

	// Wrap the guest connection to replay peeked bytes.
	peeked, _ := br.Peek(br.Buffered())
	peekedCopy := make([]byte, len(peeked))
	copy(peekedCopy, peeked)

	wrappedConn := &tcpproxy.Conn{
		Peeked: peekedCopy,
		Conn:   guestConn,
	}

	remote := tcpproxy.DialProxy{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return outbound, nil
		},
	}
	remote.HandleConn(wrappedConn)
}

// verifySNIDestination checks that dest is an address sni resolves to. It
// first consults the answers the embedded DNS server gave the guest: a guest
// connecting to an address from its own lookup is accepted even when a fresh
// lookup would return a different set, as happens with CDNs that rotate their
// answers. When the DNS server has not answered for sni with dest (for
// example the guest cached an answer from before gvproxy started), it falls
// back to resolving sni with lookup on the host, whose resolver may differ
// from the guest's DNS settings.
func verifySNIDestination(sni string, dest tcpip.Address, observer *filter.FilterObserver, lookup func(ctx context.Context, host string) ([]net.IPAddr, error)) error {
	if observer != nil && observer.ResolvedTo(sni, dest.String()) {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), sniDNSLookupTimeout)
	defer cancel()
	resolvedIPs, err := lookup(ctx, sni)
	if err != nil {
		return fmt.Errorf("SNI %q DNS lookup failed: %w", sni, err)
	}
	if !sniMatchesDestination(dest, resolvedIPs) {
		return fmt.Errorf("SNI %q resolves to %v, not %s (possible SNI spoofing)", sni, resolvedIPs, dest.String())
	}
	return nil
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
