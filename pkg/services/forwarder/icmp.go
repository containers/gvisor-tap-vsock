package forwarder

import (
	"sync"

	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Forwarder struct {
	handler func(request *ICMPForwarderRequest)
	stack   *stack.Stack
}

// ICMP forwards the echo requests of the guest. An echo payload can carry
// arbitrary data and has no domain to check against an allowlist, so
// blockOutbound must be set as soon as any outbound restriction is active.
func ICMP(s *stack.Stack, nat map[tcpip.Address]tcpip.Address, natLock *sync.Mutex, blockOutbound bool) *Forwarder {
	return NewForwarder(s, func(r *ICMPForwarderRequest) {
		localAddress := r.ID().LocalAddress

		if blockOutbound {
			log.Debugf("Blocking outbound ICMP to %s", localAddress.String())
			r.Packet().DecRef()
			return
		}

		// Apply NAT translation if needed
		natLock.Lock()
		if replaced, ok := nat[localAddress]; ok {
			localAddress = replaced
		}
		natLock.Unlock()

		pkt := r.Packet()
		if pkt == nil {
			log.Warningf("Dropping ICMP packet from VM (no packet data)")
			return
		}

		// Check if this is an ICMP Echo Request (PING)
		transportHeader := pkt.TransportHeader().Slice()
		if len(transportHeader) < header.ICMPv4MinimumSize {
			log.Warningf("Dropping ICMP packet from VM (packet too short)")
			return
		}

		icmpHeader := header.ICMPv4(transportHeader)
		if icmpHeader.Type() != header.ICMPv4Echo {
			// Not a PING, drop it
			log.Warningf("Dropping ICMP packet from VM (type %d, not Echo Request)", icmpHeader.Type())
			return
		}

		// This is a PING request - forward it using unprivileged ICMP sockets
		go handlePingRequest(s, r, localAddress, icmpHeader, pkt)
	})
}

// HandlePacket passes the handler every packet sent to an address that the
// stack does not own.
//
// This function is expected to be passed as an argument to the
// stack.SetTransportProtocolHandler function.
func (f *Forwarder) HandlePacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	// gvisor answers an echo request itself unless it arrived on a temporary
	// address, which promiscuous mode creates for each address that the stack
	// does not own. Forwarding a request that gvisor answers would give the VM
	// a second reply.
	//
	// Return false so gvisor knows the packet was not consumed: gvisor skips
	// its built-in echo reply when the default handler returns true.
	if !pkt.NetworkPacketInfo.LocalAddressTemporary {
		return false
	}
	f.handler(NewICMPForwarderRequest(f.stack, id, pkt.IncRef()))
	return true
}

// NewForwarder allocates and initializes a new forwarder.
func NewForwarder(s *stack.Stack, handler func(*ICMPForwarderRequest)) *Forwarder {
	return &Forwarder{
		stack:   s,
		handler: handler,
	}
}
