package forwarder

import (
	"net"
	"regexp"
	"strconv"
	"sync"

	"github.com/containers/gvisor-tap-vsock/pkg/services/filter"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type udpAction int

const (
	udpBlock udpAction = iota
	udpDirect
)

func udpRoutingAction(
	localAddress tcpip.Address,
	blockAllOutbound bool,
	allowlistActive bool,
	gatewayAddr tcpip.Address,
) udpAction {
	if blockAllOutbound {
		return udpBlock
	}
	if allowlistActive && localAddress != gatewayAddr {
		return udpBlock
	}
	return udpDirect
}

func UDP(s *stack.Stack, nat map[tcpip.Address]tcpip.Address, natLock *sync.Mutex, ec2MetadataAccess bool, blockAllOutbound bool, outboundAllow []*regexp.Regexp, gatewayIP net.IP, observer *filter.FilterObserver, dialFilter func(types.DialRequest) error) *udp.Forwarder {
	var gatewayAddr tcpip.Address
	if gatewayIP != nil {
		gatewayAddr = tcpip.AddrFrom4Slice(gatewayIP.To4())
	}

	return udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		localAddress := r.ID().LocalAddress
		localPort := r.ID().LocalPort

		// Destinations that are never forwarded are dropped first, before
		// the embedder's dial filter and the filtering policy.
		if (!ec2MetadataAccess) && linkLocal().Contains(localAddress) || (localAddress == header.IPv4Broadcast) {
			return true
		}

		// Requests are recorded under the address the guest sent to, as the
		// blocklist uses it; NAT only changes where the forwarder dials.
		record := func(allowed bool, reason string) {
			if observer != nil {
				observer.RecordConnectionDecision("udp", localAddress.String(), localPort, "", allowed, reason)
			}
		}
		dialAddress := translate(nat, natLock, localAddress)
		address := net.JoinHostPort(dialAddress.String(), strconv.Itoa(int(localPort)))

		// The embedder's dial filter goes first, as for TCP and ICMP.
		if dialFilter != nil {
			if err := dialFilter(dialRequest("udp", localAddress, dialAddress, localPort)); err != nil {
				log.Debugf("dial filter refused udp %s: %v", address, err)
				record(false, filter.ReasonDialFilter)
				return true
			}
		}

		// Then the dynamic blocklist.
		if observer != nil && observer.IsBlocked("udp", localAddress.String(), localPort) {
			log.Debugf("Blocking UDP due to dynamic blocklist: %s:%d", localAddress.String(), localPort)
			record(false, filter.ReasonBlocklist)
			return true
		}

		// Evaluated per request: the dynamic allowlist can change at runtime.
		allowlistActive := filter.AllowlistActive(outboundAllow, observer)
		action := udpRoutingAction(localAddress, blockAllOutbound, allowlistActive, gatewayAddr)
		if action == udpBlock {
			reason := filter.ReasonNotInAllowlist
			if blockAllOutbound {
				reason = filter.ReasonBlockAllOutbound
				log.Debugf("Blocking outbound UDP to %s:%d (blockAllOutbound=true)",
					localAddress.String(), localPort)
			} else {
				log.Debugf("Blocking outbound UDP to %s:%d (outboundAllow active, non-gateway)",
					localAddress.String(), localPort)
			}
			record(false, reason)
			return true
		}

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			if _, ok := tcpErr.(*tcpip.ErrConnectionRefused); ok {
				log.Debugf("r.CreateEndpoint() = %v", tcpErr)
			} else {
				log.Errorf("r.CreateEndpoint() = %v", tcpErr)
			}
			return false
		}

		// Records are policy decisions: the request is recorded as allowed
		// although the host socket is only opened when the first datagram
		// is forwarded.
		record(true, filter.ReasonAllowed)

		p, _ := NewUDPProxy(&autoStoppingListener{underlying: gonet.NewUDPConn(&wq, ep)}, func(_ net.Addr) (net.Conn, error) {
			return net.Dial("udp", address)
		})
		go func() {
			p.Run()

			// note that at this point packets that are sent to the current forwarder session
			// will be dropped. We will start processing the packets again when we get a new
			// forwarder request.
			ep.Close()
		}()
		return true
	})
}
