package tap

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type fakeGateway struct {
	delivered  chan tcpip.NetworkProtocolNumber
	ipv6       string
	subnetIPv6 string
}

func (g *fakeGateway) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, _ *stack.PacketBuffer) {
	g.delivered <- protocol
}

func (g *fakeGateway) LinkAddress() tcpip.LinkAddress {
	return tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\xdd")
}

func (g *fakeGateway) IP() string {
	return "192.168.127.1"
}

func (g *fakeGateway) IPv6() string {
	return g.ipv6
}

func (g *fakeGateway) SubnetIPv6() string {
	return g.subnetIPv6
}

func writeQemuFrame(conn net.Conn, frame []byte) bool {
	size := make([]byte, 4)
	binary.BigEndian.PutUint32(size, uint32(len(frame))) //#nosec: G115
	_, err := conn.Write(append(size, frame...))
	return err == nil
}

// A frame shorter than an Ethernet header must be dropped without
// affecting the connection or the rest of the switch.
func TestSwitchDropsFramesShorterThanEthernetHeader(t *testing.T) {
	gateway := &fakeGateway{delivered: make(chan tcpip.NetworkProtocolNumber, 1)}
	sw := NewSwitch(false)
	sw.Connect(gateway)

	guest, host := net.Pipe()
	defer guest.Close()

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- sw.Accept(context.Background(), host, types.QemuProtocol)
	}()

	// net.Pipe is synchronous: write from a goroutine so that a switch
	// that stops reading makes the test fail instead of hang
	src := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	go func() {
		for _, size := range []int{0, 1, 5, 11, 12, 13} {
			if !writeQemuFrame(guest, make([]byte, size)) {
				return
			}
		}

		// a valid frame sent afterwards on the same connection is still handled
		frame := make([]byte, header.EthernetMinimumSize)
		header.Ethernet(frame).Encode(&header.EthernetFields{
			SrcAddr: src,
			DstAddr: gateway.LinkAddress(),
			Type:    header.IPv4ProtocolNumber,
		})
		writeQemuFrame(guest, frame)
	}()

	select {
	case protocol := <-gateway.delivered:
		assert.Equal(t, header.IPv4ProtocolNumber, protocol)
	case <-time.After(5 * time.Second):
		t.Fatal("valid frame sent after short frames was not delivered to the gateway")
	}

	camDone := make(chan map[string]int, 1)
	go func() {
		camDone <- sw.CAM()
	}()
	select {
	case cam := <-camDone:
		assert.Equal(t, map[string]int{src.String(): 0}, cam)
	case <-time.After(5 * time.Second):
		t.Fatal("CAM() blocked: the switch lock is still held")
	}

	require.NoError(t, guest.Close())
	select {
	case err := <-acceptDone:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return after the connection was closed")
	}
}

func readQemuFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	size := make([]byte, 4)
	_, err := io.ReadFull(conn, size)
	require.NoError(t, err)
	frame := make([]byte, binary.BigEndian.Uint32(size))
	_, err = io.ReadFull(conn, frame)
	require.NoError(t, err)
	return frame
}

// requireRouterAdvertisement checks that frame is the gateway's Router
// Advertisement for fd00::/64, sent to the dst link address.
func requireRouterAdvertisement(t *testing.T, frame []byte, dst tcpip.LinkAddress) {
	t.Helper()
	require.GreaterOrEqual(t, len(frame), header.EthernetMinimumSize+header.IPv6MinimumSize+header.ICMPv6HeaderSize+header.NDPRAMinimumSize)
	eth := header.Ethernet(frame)
	assert.Equal(t, dst, eth.DestinationAddress())
	assert.Equal(t, header.IPv6ProtocolNumber, eth.Type())

	ip := header.IPv6(frame[header.EthernetMinimumSize:])
	assert.Equal(t, "fe80::1", ip.SourceAddress().String())
	assert.Equal(t, header.IPv6AllNodesMulticastAddress, ip.DestinationAddress())
	icmp := header.ICMPv6(ip.Payload())
	require.Equal(t, header.ICMPv6RouterAdvert, icmp.Type())

	ra := header.NDPRouterAdvert(icmp.MessageBody())
	assert.Equal(t, routerLifetime*time.Second, ra.RouterLifetime())
	assert.True(t, ra.ManagedAddrConfFlag())
	assert.True(t, ra.OtherConfFlag())

	it, err := ra.Options().Iter(true)
	require.NoError(t, err)
	var prefixes []string
	for {
		opt, done, err := it.Next()
		require.NoError(t, err)
		if done {
			break
		}
		if pi, ok := opt.(header.NDPPrefixInformation); ok {
			prefixes = append(prefixes, pi.Subnet().String())
		}
	}
	assert.Equal(t, []string{"fd00::/64"}, prefixes)
}

func TestSwitchAdvertisesRouterPeriodically(t *testing.T) {
	gateway := &fakeGateway{
		delivered:  make(chan tcpip.NetworkProtocolNumber, 10),
		ipv6:       "fd00::1",
		subnetIPv6: "fd00::/64",
	}
	sw := NewSwitch(false)
	sw.Connect(gateway)

	guest, host := net.Pipe()
	defer guest.Close()
	go func() {
		_ = sw.Accept(context.Background(), host, types.QemuProtocol)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	advertiseDone := make(chan struct{})
	go func() {
		sw.AdvertiseRouter(ctx, 10*time.Millisecond)
		close(advertiseDone)
	}()

	// Several advertisements arrive without any Router Solicitation.
	for range 3 {
		requireRouterAdvertisement(t, readQemuFrame(t, guest), header.EthernetAddressFromMulticastIPv6Address(header.IPv6AllNodesMulticastAddress))
	}

	cancel()
	// net.Pipe is synchronous: keep reading so a pending write cannot
	// block the sender after it was cancelled.
	go func() {
		_, _ = io.Copy(io.Discard, guest)
	}()
	select {
	case <-advertiseDone:
	case <-time.After(5 * time.Second):
		t.Fatal("AdvertiseRouter did not return after its context was cancelled")
	}
}

func TestSwitchAdvertiseRouterWithoutIPv6(t *testing.T) {
	sw := NewSwitch(false)
	sw.Connect(&fakeGateway{delivered: make(chan tcpip.NetworkProtocolNumber, 1)})

	guest, host := net.Pipe()
	defer guest.Close()
	go func() {
		_ = sw.Accept(context.Background(), host, types.QemuProtocol)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	go sw.AdvertiseRouter(ctx, 10*time.Millisecond)

	// Without an IPv6 gateway nothing is advertised.
	require.NoError(t, guest.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	_, err := guest.Read(make([]byte, 1))
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	assert.True(t, netErr.Timeout())
}

// routerSolicitationFrame returns a Router Solicitation from a guest.
func routerSolicitationFrame(src tcpip.LinkAddress, hopLimit uint8, corruptChecksum bool) []byte {
	srcIP := tcpip.AddrFrom16Slice(net.ParseIP("fe80::5894:efff:fee4:cee").To16())
	dstIP := header.IPv6AllRoutersLinkLocalMulticastAddress
	msg := header.ICMPv6(make([]byte, header.ICMPv6HeaderSize+header.NDPRSMinimumSize))
	msg.SetType(header.ICMPv6RouterSolicit)
	checksum := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: msg, Src: srcIP, Dst: dstIP})
	if corruptChecksum {
		checksum++
	}
	msg.SetChecksum(checksum)

	frame := make([]byte, header.EthernetMinimumSize+header.IPv6MinimumSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: src,
		DstAddr: header.EthernetAddressFromMulticastIPv6Address(dstIP),
		Type:    header.IPv6ProtocolNumber,
	})
	header.IPv6(frame[header.EthernetMinimumSize:]).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(msg)), //nolint:gosec // a router solicitation is 8 bytes
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          hopLimit,
		SrcAddr:           srcIP,
		DstAddr:           dstIP,
	})
	return append(frame, msg...)
}

// withExtensionHeader puts the extension header ext, of type id, between the
// IPv6 header of frame and its payload.
func withExtensionHeader(frame []byte, id header.IPv6ExtensionHeaderIdentifier, ext []byte) []byte {
	ipStart := header.EthernetMinimumSize
	payloadStart := ipStart + header.IPv6MinimumSize
	ext = append([]byte{}, ext...)
	ext[0] = header.IPv6(frame[ipStart:]).NextHeader()
	out := append(append(append([]byte{}, frame[:payloadStart]...), ext...), frame[payloadStart:]...)
	ip := header.IPv6(out[ipStart:])
	ip.SetNextHeader(uint8(id))
	ip.SetPayloadLength(uint16(len(out) - payloadStart)) //nolint:gosec // test frames are small
	return out
}

func TestSwitchAnswersOnlyValidRouterSolicitations(t *testing.T) {
	guestMAC := tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\xee")
	for _, tt := range []struct {
		name            string
		hopLimit        uint8
		corruptChecksum bool
		// wrap, when set, changes the solicitation frame.
		wrap     func([]byte) []byte
		answered bool
	}{
		{"valid", header.NDPHopLimit, false, nil, true},
		{"forwarded by a router", 64, false, nil, false},
		{"bad checksum", header.NDPHopLimit, true, nil, false},
		{"after a hop-by-hop header", header.NDPHopLimit, false, func(frame []byte) []byte {
			return withExtensionHeader(frame, header.IPv6HopByHopOptionsExtHdrIdentifier, hopByHop(0, nil))
		}, true},
		// Hosts and routers ignore fragmented neighbor discovery messages
		// (RFC 6980).
		{"fragmented", header.NDPHopLimit, false, func(frame []byte) []byte {
			return withExtensionHeader(frame, header.IPv6FragmentExtHdrIdentifier, fragment(0, 0, nil))
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sw := NewSwitch(false)
			sw.Connect(&fakeGateway{
				delivered:  make(chan tcpip.NetworkProtocolNumber, 10),
				ipv6:       "fd00::1",
				subnetIPv6: "fd00::/64",
			})
			guest, host := net.Pipe()
			defer guest.Close()
			go func() {
				_ = sw.Accept(context.Background(), host, types.QemuProtocol)
			}()

			frame := routerSolicitationFrame(guestMAC, tt.hopLimit, tt.corruptChecksum)
			if tt.wrap != nil {
				frame = tt.wrap(frame)
			}
			require.True(t, writeQemuFrame(guest, frame))

			if tt.answered {
				requireRouterAdvertisement(t, readQemuFrame(t, guest), guestMAC)
				return
			}
			require.NoError(t, guest.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
			_, err := guest.Read(make([]byte, 1))
			var netErr net.Error
			require.ErrorAs(t, err, &netErr, "invalid solicitation was answered")
			assert.True(t, netErr.Timeout())
		})
	}
}

var (
	guestA = tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\x01")
	guestB = tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\x02")
)

// guestIPv6Frame returns an IPv6 frame from guest A to dstMAC and dstIP,
// whose payload starts with a next header of type next.
func guestIPv6Frame(dstMAC tcpip.LinkAddress, dstIP string, next uint8, payload []byte) []byte {
	frame := make([]byte, header.EthernetMinimumSize+header.IPv6MinimumSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: guestA, DstAddr: dstMAC, Type: header.IPv6ProtocolNumber})
	header.IPv6(frame[header.EthernetMinimumSize:]).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(payload)), //nolint:gosec // test payloads are small
		TransportProtocol: tcpip.TransportProtocolNumber(next),
		HopLimit:          header.NDPHopLimit,
		SrcAddr:           tcpip.AddrFrom16Slice(net.ParseIP("fe80::a").To16()),
		DstAddr:           tcpip.AddrFrom16Slice(net.ParseIP(dstIP).To16()),
	})
	return append(frame, payload...)
}

func icmpv6Message(typ header.ICMPv6Type) []byte {
	msg := make([]byte, 24)
	msg[0] = byte(typ)
	return msg
}

// hopByHop prepends to payload a Hop-by-Hop Options header holding a PadN
// option.
func hopByHop(next uint8, payload []byte) []byte {
	return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, payload...)
}

// destinationOptions prepends to payload a Destination Options header holding
// a PadN option, and routing a Routing header of type 0 with no address left.
func destinationOptions(next uint8, payload []byte) []byte {
	return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, payload...)
}

func routing(next uint8, payload []byte) []byte {
	return append([]byte{next, 0, 0, 0, 0, 0, 0, 0}, payload...)
}

// fragment prepends to payload a Fragment header for the fragment at offset
// (in 8-byte units) with the More Fragments flag set.
func fragment(next uint8, offset uint16, payload []byte) []byte {
	h := []byte{next, 0, 0, 0, 0, 0, 0, 1}
	binary.BigEndian.PutUint16(h[2:], offset<<3|1)
	return append(h, payload...)
}

// neighborAdvert returns a Neighbor Advertisement for target.
func neighborAdvert(target string) []byte {
	msg := icmpv6Message(header.ICMPv6NeighborAdvert)
	copy(msg[8:], net.ParseIP(target).To16())
	return msg
}

// fromIPv6 sets the IPv6 source address of frame to src.
func fromIPv6(frame []byte, src string) []byte {
	header.IPv6(frame[header.EthernetMinimumSize:]).SetSourceAddress(tcpip.AddrFrom16Slice(net.ParseIP(src).To16()))
	return frame
}

// markerType is the EtherType of the frames the tests use to sequence
// deliveries, so the gateway's deliveries of other frames can be told apart.
const markerType tcpip.NetworkProtocolNumber = 0x88b5

// withPayloadLength sets the IPv6 Payload Length of frame to n, leaving the
// bytes after it in the frame as trailing data.
func withPayloadLength(frame []byte, n uint16) []byte {
	header.IPv6(frame[header.EthernetMinimumSize:]).SetPayloadLength(n)
	return frame
}

func guestFrame(dstMAC tcpip.LinkAddress, ethType tcpip.NetworkProtocolNumber) []byte {
	frame := make([]byte, header.EthernetMinimumSize+28)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: guestA, DstAddr: dstMAC, Type: ethType})
	return frame
}

func TestSwitchGuestToGuestFrames(t *testing.T) {
	allNodes := header.EthernetAddressFromMulticastIPv6Address(header.IPv6AllNodesMulticastAddress)
	solicitedNode := header.EthernetAddressFromMulticastIPv6Address(header.SolicitedNodeAddr(tcpip.AddrFrom16Slice(net.ParseIP("fe80::b").To16())))
	dhcpv6Advertise := []byte{0x02, 0x23, 0x02, 0x22, 0, 12, 0, 0, 2, 0, 0, 1} // UDP 547 -> 546, Advertise
	ipv4Multicast := tcpip.LinkAddress("\x01\x00\x5e\x00\x00\xfb")
	allDHCPServers := header.EthernetAddressFromMulticastIPv6Address(tcpip.AddrFrom16Slice(net.ParseIP("ff02::1:2").To16()))
	dhcpv6Solicit := []byte{0x02, 0x22, 0x02, 0x23, 0, 12, 0, 0, 1, 0, 0, 1} // UDP 546 -> 547, Solicit

	for _, tt := range []struct {
		name  string
		ipv6  bool
		frame []byte
		// spoofed, when set, is a source address guest B sends a frame from
		// before the test, which the switch must ignore.
		spoofed   tcpip.LinkAddress
		forwarded bool
		// gateway is whether the gateway receives the frame.
		gateway bool
	}{
		{"neighbor solicitation", true, guestIPv6Frame(solicitedNode, "ff02::1:ff00:b", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6NeighborSolicit)), "", true, true},
		{"neighbor solicitation without IPv6", false, guestIPv6Frame(solicitedNode, "ff02::1:ff00:b", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6NeighborSolicit)), "", false, true},
		{"IPv4 multicast", true, guestFrame(ipv4Multicast, header.IPv4ProtocolNumber), "", false, true},
		{"broadcast", false, guestFrame(header.EthernetBroadcastAddress, header.ARPProtocolNumber), "", true, true},
		{"unicast to a guest", false, guestFrame(guestB, header.IPv4ProtocolNumber), "", true, false},
		{"router advertisement", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert)), "", false, false},
		{"router advertisement after a hop-by-hop header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6HopByHopOptionsExtHdrIdentifier), hopByHop(uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert))), "", false, false},
		{"router advertisement after a destination options header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6DestinationOptionsExtHdrIdentifier), destinationOptions(uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert))), "", false, false},
		{"router advertisement after a routing header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6RoutingExtHdrIdentifier), routing(uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert))), "", false, false},
		{"router advertisement in a first fragment", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.ICMPv6ProtocolNumber), 0, icmpv6Message(header.ICMPv6RouterAdvert))), "", false, false},
		{"router advertisement after chained headers", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6HopByHopOptionsExtHdrIdentifier), hopByHop(uint8(header.IPv6DestinationOptionsExtHdrIdentifier), destinationOptions(uint8(header.IPv6RoutingExtHdrIdentifier), routing(uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.ICMPv6ProtocolNumber), 0, icmpv6Message(header.ICMPv6RouterAdvert)))))), "", false, false},
		{"later fragment", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.ICMPv6ProtocolNumber), 3, icmpv6Message(header.ICMPv6RouterAdvert))), "", true, true},
		{"DHCPv6 server message after a destination options header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6DestinationOptionsExtHdrIdentifier), destinationOptions(uint8(header.UDPProtocolNumber), dhcpv6Advertise)), "", false, false},
		{"first fragment that cuts an extension header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.IPv6DestinationOptionsExtHdrIdentifier), 0, []byte{uint8(header.UDPProtocolNumber), 1, 1, 4, 0, 0, 0, 0})), "", false, false},
		{"first fragment that cuts the UDP header", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.UDPProtocolNumber), 0, []byte{0x02})), "", false, false},
		{"fragmented UDP to another port", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.UDPProtocolNumber), 0, []byte{0x04, 0xd2, 0x16, 0x2e, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})), "", true, true},
		{"DHCPv6 client message to the servers", true, guestIPv6Frame(allDHCPServers, "ff02::1:2", uint8(header.UDPProtocolNumber), dhcpv6Solicit), "", false, true},
		{"router solicitation", true, routerSolicitationFrame(guestA, 64, false), "", false, true},
		{"truncated header completed by trailing bytes", true, withPayloadLength(guestIPv6Frame(allNodes, "ff02::1", uint8(header.IPv6FragmentExtHdrIdentifier), fragment(uint8(header.IPv6DestinationOptionsExtHdrIdentifier), 0, []byte{uint8(header.UDPProtocolNumber), 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0xd2, 0x16, 0x2e, 0, 8, 0, 0})), 16), "", false, false},
		{"DHCPv6 client message after a guest spoofed the group's address", true, guestIPv6Frame(allDHCPServers, "ff02::1:2", uint8(header.UDPProtocolNumber), dhcpv6Solicit), allDHCPServers, false, true},
		{"unicast router advertisement", true, guestIPv6Frame(guestB, "fe80::b", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert)), "", false, false},
		{"redirect", true, guestIPv6Frame(guestB, "fe80::b", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RedirectMsg)), "", false, false},
		{"unicast router advertisement without IPv6", false, guestIPv6Frame(guestB, "fe80::b", uint8(header.ICMPv6ProtocolNumber), icmpv6Message(header.ICMPv6RouterAdvert)), "", true, false},
		{"unicast DHCPv6 server message without IPv6", false, guestIPv6Frame(guestB, "fe80::b", uint8(header.UDPProtocolNumber), dhcpv6Advertise), "", true, false},
		{"neighbor advertisement for the gateway", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.ICMPv6ProtocolNumber), neighborAdvert("fd00::1")), "", false, false},
		{"neighbor advertisement for the gateway's link-local address", true, guestIPv6Frame(guestB, "fe80::b", uint8(header.ICMPv6ProtocolNumber), neighborAdvert("fe80::1")), "", false, false},
		{"neighbor advertisement for another address", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.ICMPv6ProtocolNumber), neighborAdvert("fe80::a")), "", true, true},
		{"frame from the gateway's address", true, fromIPv6(guestIPv6Frame(allNodes, "ff02::1", uint8(header.UDPProtocolNumber), []byte{0x04, 0xd2, 0x16, 0x2e, 0, 8, 0, 0}), "fd00::1"), "", false, false},
		{"neighbor advertisement for the gateway without IPv6", false, guestIPv6Frame(guestB, "fe80::b", uint8(header.ICMPv6ProtocolNumber), neighborAdvert("fd00::1")), "", true, false},
		{"DHCPv6 server message", true, guestIPv6Frame(allNodes, "ff02::1", uint8(header.UDPProtocolNumber), dhcpv6Advertise), "", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sw := NewSwitch(false)
			gateway := &fakeGateway{delivered: make(chan tcpip.NetworkProtocolNumber, 10)}
			if tt.ipv6 {
				gateway.ipv6, gateway.subnetIPv6 = "fd00::1", "fd00::/64"
			}
			sw.Connect(gateway)
			a, aHost := net.Pipe()
			defer a.Close()
			b, bHost := net.Pipe()
			defer b.Close()
			go func() { _ = sw.Accept(context.Background(), aHost, types.QemuProtocol) }()
			go func() { _ = sw.Accept(context.Background(), bHost, types.QemuProtocol) }()

			require.Eventually(t, func() bool {
				sw.connLock.Lock()
				defer sw.connLock.Unlock()
				return len(sw.conns) == 2
			}, 5*time.Second, time.Millisecond, "both guests are connected")

			// Let the switch learn guest B's address. A frame from a spoofed
			// address sent first must not reach A.
			var frames [][]byte
			if tt.spoofed != "" {
				spoof := make([]byte, header.EthernetMinimumSize+28)
				header.Ethernet(spoof).Encode(&header.EthernetFields{SrcAddr: tt.spoofed, DstAddr: header.EthernetBroadcastAddress, Type: header.ARPProtocolNumber})
				frames = append(frames, spoof)
			}
			hello := make([]byte, header.EthernetMinimumSize+28)
			header.Ethernet(hello).Encode(&header.EthernetFields{SrcAddr: guestB, DstAddr: header.EthernetBroadcastAddress, Type: markerType})
			frames = append(frames, hello)
			go func() {
				for _, frame := range frames {
					if !writeQemuFrame(b, frame) {
						return
					}
				}
			}()
			require.Equal(t, hello, readQemuFrame(t, a))

			// The sentinel goes to every guest, so B gets it right after tt.frame
			// if that one was forwarded, and first if it was dropped.
			sentinel := guestFrame(header.EthernetBroadcastAddress, markerType)
			sentinel[len(sentinel)-1] = 0xff
			// net.Pipe is synchronous: write from another goroutine so the
			// switch can forward the first frame while the second is sent.
			written := make(chan bool, 1)
			go func() { written <- writeQemuFrame(a, tt.frame) && writeQemuFrame(a, sentinel) }()
			defer func() {
				select {
				case ok := <-written:
					assert.True(t, ok)
				case <-time.After(5 * time.Second):
					t.Error("writing the frames to the switch did not finish")
				}
			}()
			if tt.forwarded {
				require.Equal(t, tt.frame, readQemuFrame(t, b))
			}
			require.Equal(t, sentinel, readQemuFrame(t, b))

			// The gateway gets the hello, and gets tt.frame, if at all, before
			// the sentinel: both come from guest A, one after the other.
			var others []tcpip.NetworkProtocolNumber
			for markers := 0; markers < 2; {
				select {
				case protocol := <-gateway.delivered:
					if protocol == markerType {
						markers++
					} else {
						others = append(others, protocol)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the gateway did not get the hello and the sentinel")
				}
			}
			assert.Equal(t, tt.gateway, len(others) > 0, "delivered to the gateway: %v", others)
		})
	}
}
