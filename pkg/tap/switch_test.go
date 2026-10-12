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

func TestSwitchAnswersOnlyValidRouterSolicitations(t *testing.T) {
	guestMAC := tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\xee")
	for _, tt := range []struct {
		name            string
		hopLimit        uint8
		corruptChecksum bool
		answered        bool
	}{
		{"valid", header.NDPHopLimit, false, true},
		{"forwarded by a router", 64, false, false},
		{"bad checksum", header.NDPHopLimit, true, false},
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

			require.True(t, writeQemuFrame(guest, routerSolicitationFrame(guestMAC, tt.hopLimit, tt.corruptChecksum)))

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
