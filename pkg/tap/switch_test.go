package tap

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type fakeGateway struct {
	delivered chan tcpip.NetworkProtocolNumber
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

// recordingConn keeps every frame written to it, or fails every write
// when writeErr is set, like the connection of a guest that just went away.
type recordingConn struct {
	net.Conn
	writeErr      error
	onFailedWrite func(error)

	lock   sync.Mutex
	frames [][]byte
	closed bool
}

func (c *recordingConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		if c.onFailedWrite != nil {
			c.onFailedWrite(c.writeErr)
		}
		return 0, c.writeErr
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	c.frames = append(c.frames, append([]byte(nil), b...))
	return len(b), nil
}

func (c *recordingConn) Close() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.closed = true
	return nil
}

func (c *recordingConn) received() int {
	c.lock.Lock()
	defer c.lock.Unlock()
	return len(c.frames)
}

// A failed write to one guest must not keep a broadcast frame from the
// other guests on the switch.
func TestSwitchBroadcastContinuesAfterFailedWrite(t *testing.T) {
	frame := make([]byte, header.EthernetMinimumSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress("\x5a\x94\xef\xe4\x0c\xdd"),
		DstAddr: header.EthernetBroadcastAddress,
		Type:    header.ARPProtocolNumber,
	})

	sw := NewSwitch(false)
	failures := []error{errors.New("first broken guest"), errors.New("second broken guest")}
	var attempted []error
	broken := make([]*recordingConn, len(failures))
	for i, failure := range failures {
		broken[i] = &recordingConn{
			writeErr:      failure,
			onFailedWrite: func(err error) { attempted = append(attempted, err) },
		}
		sw.connect(protocolConn{Conn: broken[i], protocolImpl: protocolImplementation(types.VfkitProtocol)})
	}

	healthy := make([]*recordingConn, 3)
	for j := range healthy {
		healthy[j] = &recordingConn{}
		sw.connect(protocolConn{Conn: healthy[j], protocolImpl: protocolImplementation(types.VfkitProtocol)})
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	err := sw.tx(pkt)
	pkt.DecRef()

	// The switch iterates a map, so use the recorded order rather than assuming it.
	require.ElementsMatch(t, failures, attempted)
	assert.ErrorIs(t, err, attempted[0])
	for j, c := range healthy {
		require.Equal(t, 1, c.received(), "healthy guest %d did not get the broadcast frame", j)
		assert.Equal(t, frame, c.frames[0])
	}
	for _, c := range broken {
		assert.True(t, c.closed, "failed guest was not closed")
	}
	sw.connLock.Lock()
	remaining := len(sw.conns)
	sw.connLock.Unlock()
	assert.Equal(t, len(healthy), remaining)
	assert.Equal(t, uint64(len(healthy)*len(frame)), atomic.LoadUint64(&sw.Sent))
}
