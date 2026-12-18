package tap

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

// captureSwitch records the frames the link endpoint sends to the switch.
type captureSwitch struct {
	frames chan []byte
}

func (c *captureSwitch) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	c.frames <- pkt.ToView().AsSlice()
}

// neighborSolicitation returns the IPv6 packet, without Ethernet header, a
// guest sends to resolve target.
func neighborSolicitation(src tcpip.Address, srcMAC tcpip.LinkAddress, target tcpip.Address) []byte {
	opts := header.NDPOptionsSerializer{header.NDPSourceLinkLayerAddressOption(srcMAC)}
	icmpSize := header.ICMPv6NeighborSolicitMinimumSize + opts.Length()
	msg := header.ICMPv6(make([]byte, icmpSize))
	msg.SetType(header.ICMPv6NeighborSolicit)
	ns := header.NDPNeighborSolicit(msg.MessageBody())
	ns.SetTargetAddress(target)
	ns.Options().Serialize(opts)
	dst := header.SolicitedNodeAddr(target)
	msg.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: msg, Src: src, Dst: dst}))

	ip := header.IPv6(make([]byte, header.IPv6MinimumSize))
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(icmpSize), //nolint:gosec // a neighbor solicitation is a few dozen bytes
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          header.NDPHopLimit,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	return append(ip, msg...)
}

func TestNeighborAdvertisementRouterFlag(t *testing.T) {
	const gatewayMAC = "5a:94:ef:e4:0c:dd"
	endpoint, err := NewLinkEndpoint(false, 1500, gatewayMAC, "192.168.127.1", "fd00::1", "fd00::/64", nil)
	require.NoError(t, err)
	capture := &captureSwitch{frames: make(chan []byte, 10)}
	endpoint.Connect(capture)

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol6},
	})
	defer s.Close()
	require.Nil(t, s.CreateNIC(1, endpoint))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16Slice(net.ParseIP("fd00::1").To16()), PrefixLen: 64},
	}, stack.AddressProperties{}))
	s.SetSpoofing(1, true)
	s.SetPromiscuousMode(1, true)
	subnet, err := tcpip.NewSubnet(tcpip.AddrFrom16Slice(net.ParseIP("fd00::").To16()), tcpip.MaskFromBytes(net.CIDRMask(64, 128)))
	require.NoError(t, err)
	s.SetRouteTable([]tcpip.Route{{Destination: subnet, NIC: 1}})

	guestMAC := tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\xee")

	// The gateway advertises itself as the default router from fe80::1, and
	// is also reachable on its global address: both must be advertised as
	// a router, or a guest drops its IPv6 default route (RFC 4861 7.2.5).
	for _, tt := range []struct{ src, target string }{
		{src: "fd00::2", target: "fd00::1"},
		{src: "fe80::5894:efff:fee4:cee", target: "fe80::1"},
	} {
		t.Run(tt.target, func(t *testing.T) {
			guestIP := tcpip.AddrFrom16Slice(net.ParseIP(tt.src).To16())
			targetAddr := tcpip.AddrFrom16Slice(net.ParseIP(tt.target).To16())
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(neighborSolicitation(guestIP, guestMAC, targetAddr)),
			})
			endpoint.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
			pkt.DecRef()

			var frame []byte
			select {
			case frame = <-capture.frames:
			case <-time.After(5 * time.Second):
				t.Fatal("no neighbor advertisement sent")
			}

			ip := header.IPv6(frame[header.EthernetMinimumSize:])
			msg := header.ICMPv6(ip.Payload())
			require.Equal(t, header.ICMPv6NeighborAdvert, msg.Type())
			na := header.NDPNeighborAdvert(msg.MessageBody())
			assert.Equal(t, targetAddr, na.TargetAddress())
			assert.True(t, na.RouterFlag(), "router flag")
			assert.True(t, na.SolicitedFlag(), "solicited flag")

			// The checksum must still be valid after setting the flag.
			// ICMPv6Checksum skips the checksum field itself.
			assert.Equal(t, msg.Checksum(), header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
				Header: msg,
				Src:    ip.SourceAddress(),
				Dst:    ip.DestinationAddress(),
			}), "checksum")
		})
	}
}
