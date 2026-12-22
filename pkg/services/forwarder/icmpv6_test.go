package forwarder

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
)

func ipv6Addr(s string) tcpip.Address {
	return tcpip.AddrFrom16Slice(net.ParseIP(s).To16())
}

// echoRequestV6 builds an ICMPv6 echo request from src to dst.
func echoRequestV6(src, dst tcpip.Address) *stack.PacketBuffer {
	msg := header.ICMPv6(make([]byte, header.ICMPv6EchoMinimumSize+4))
	msg.SetType(header.ICMPv6EchoRequest)
	msg.SetIdent(1)
	msg.SetSequence(1)
	copy(msg[header.ICMPv6EchoMinimumSize:], "ping")
	msg.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: msg, Src: src, Dst: dst}))

	ip := header.IPv6(make([]byte, header.IPv6MinimumSize))
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(msg)), //nolint:gosec // a 12-byte echo request
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append(ip, msg...))})
}

func TestICMPv6EchoOnlyForOwnedAddresses(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol6},
	})
	defer s.Close()
	ep := newCaptureEndpoint()
	require.Nil(t, s.CreateNIC(1, ep))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: ipv6Addr("fd00::1"), PrefixLen: 64},
	}, stack.AddressProperties{}))
	s.SetSpoofing(1, true)
	s.SetPromiscuousMode(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: 1}})
	s.SetTransportProtocolHandler(icmp.ProtocolNumber6, ICMPv6(ipv6Addr("fd00::1")))

	for _, tt := range []struct {
		src, dst string
		answered bool
	}{
		{"fd00::2", "fd00::1", true},
		{"fe80::5894:efff:fee4:cee", "fe80::1", true},
		// Nothing forwards ICMPv6 out of the virtual network, so a reply
		// would claim a destination is reachable when it was never asked.
		{"fd00::2", "2001:db8::dead", false},
	} {
		t.Run(tt.dst, func(t *testing.T) {
			ep.DeliverNetworkPacket(ipv6.ProtocolNumber, echoRequestV6(ipv6Addr(tt.src), ipv6Addr(tt.dst)))
			if !tt.answered {
				select {
				case reply := <-ep.written:
					reply.DecRef()
					t.Fatalf("echo request to %s was answered", tt.dst)
				case <-time.After(200 * time.Millisecond):
				}
				return
			}
			select {
			case reply := <-ep.written:
				defer reply.DecRef()
				ip := header.IPv6(reply.ToView().AsSlice())
				assert.Equal(t, ipv6Addr(tt.dst), ip.SourceAddress())
				assert.Equal(t, header.ICMPv6EchoReply, header.ICMPv6(ip.Payload()).Type())
			case <-time.After(5 * time.Second):
				t.Fatalf("no echo reply from %s", tt.dst)
			}
		})
	}
}
