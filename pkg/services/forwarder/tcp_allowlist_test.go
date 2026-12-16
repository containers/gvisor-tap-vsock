package forwarder

import (
	"context"
	"errors"
	"io"
	"net"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/link/nested"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// These tests connect the stack of a guest to a stack running the TCP
// forwarder, so that they cover the whole path of a connection. Only the DNS
// lookups and the dials of the host are faked.

var (
	testGuestIP   = tcpip.AddrFrom4([4]byte{192, 168, 127, 2})
	testGatewayIP = tcpip.AddrFrom4([4]byte{192, 168, 127, 1})
	testServerIP  = tcpip.AddrFrom4([4]byte{203, 0, 113, 10})
)

// pipeEndpoint is a link endpoint that delivers the packets it is given to its
// peer, in order and from another goroutine.
type pipeEndpoint struct {
	nested.Endpoint
	peer *pipeEndpoint
	pkts chan *stack.PacketBuffer
	done chan struct{}
}

func newPipe(t *testing.T) (*pipeEndpoint, *pipeEndpoint) {
	a, b := &pipeEndpoint{}, &pipeEndpoint{}
	a.peer, b.peer = b, a
	for _, e := range []*pipeEndpoint{a, b} {
		e.Init(loopback.New(), e)
		e.pkts = make(chan *stack.PacketBuffer, 1000)
		e.done = make(chan struct{})
		go func() {
			for {
				select {
				case pkt := <-e.pkts:
					e.peer.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
					pkt.DecRef()
				case <-e.done:
					return
				}
			}
		}()
		t.Cleanup(func() { close(e.done) })
	}
	return a, b
}

func (e *pipeEndpoint) Capabilities() stack.LinkEndpointCapabilities { return 0 }

func (e *pipeEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		select {
		case e.pkts <- stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: pkt.ToBuffer()}):
		case <-e.done:
		}
	}
	return pkts.Len(), nil
}

func newPipeStack(t *testing.T, link stack.LinkEndpoint, addr tcpip.Address) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(s.Close)
	require.Nil(t, s.CreateNIC(1, link))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}))
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s
}

// testNetwork is a guest whose connections go through a tcpHandler.
type testNetwork struct {
	guest   *stack.Stack
	lookups chan string
	dials   chan string
	servers chan net.Conn // server side of the dialed connections
}

// newTestNetwork allows example.com, which resolves to resolved. configure may
// change the handler before it is used.
func newTestNetwork(t *testing.T, maxInFlight int, resolved tcpip.Address, configure func(*tcpHandler)) *testNetwork {
	n := &testNetwork{
		lookups: make(chan string, 10),
		dials:   make(chan string, 10),
		servers: make(chan net.Conn, 10),
	}
	h := &tcpHandler{
		natLock:        &sync.Mutex{},
		connectTimeout: 7 * time.Second,
		outboundAllow:  []*regexp.Regexp{regexp.MustCompile(`^example\.com$`)},
		gatewayAddr:    testGatewayIP,
		lookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			n.lookups <- host
			return []net.IPAddr{{IP: net.IP(resolved.AsSlice())}}, nil
		},
		dialTimeout: func(_, address string, _ time.Duration) (net.Conn, error) {
			n.dials <- address
			client, server := net.Pipe()
			n.servers <- server
			return client, nil
		},
	}
	if configure != nil {
		configure(h)
	}

	guestLink, gatewayLink := newPipe(t)
	n.guest = newPipeStack(t, guestLink, testGuestIP)
	gateway := newPipeStack(t, gatewayLink, testGatewayIP)
	gateway.SetSpoofing(1, true)
	gateway.SetPromiscuousMode(1, true)
	gateway.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(gateway, 0, maxInFlight, h.handle).HandlePacket)
	return n
}

func (n *testNetwork) dial(t *testing.T, addr tcpip.Address, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, n.guest, tcpip.FullAddress{NIC: 1, Addr: addr, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn, nil
}

// sendClientHello connects to addr and sends a ClientHello for example.com.
func (n *testNetwork) sendClientHello(t *testing.T, addr tcpip.Address) net.Conn {
	return n.send(t, addr, buildClientHelloBytes("example.com"))
}

func (n *testNetwork) send(t *testing.T, addr tcpip.Address, data []byte) net.Conn {
	conn, err := n.dial(t, addr, 5*time.Second)
	require.NoError(t, err)
	_, err = conn.Write(data)
	require.NoError(t, err)
	return conn
}

// requireRelayed checks that the server received the ClientHello of
// sendClientHello and that its answer reaches the guest.
func (n *testNetwork) requireRelayed(t *testing.T, conn net.Conn) {
	n.requireRelayedData(t, conn, buildClientHelloBytes("example.com"))
}

func (n *testNetwork) requireRelayedData(t *testing.T, conn net.Conn, want []byte) {
	var server net.Conn
	select {
	case server = <-n.servers:
	case <-time.After(5 * time.Second):
		require.Fail(t, "no outbound connection")
	}
	t.Cleanup(func() { server.Close() })
	require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))

	got := make([]byte, len(want))
	_, err := io.ReadFull(server, got)
	require.NoError(t, err)
	require.Equal(t, want, got)

	_, err = server.Write([]byte("pong"))
	require.NoError(t, err)
	answer := make([]byte, 4)
	_, err = io.ReadFull(conn, answer)
	require.NoError(t, err)
	require.Equal(t, "pong", string(answer))
}

// requireClosed checks that the proxy closed the connection of the guest.
func requireClosed(t *testing.T, conn net.Conn) {
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "connection left open")
}

// The SNI must be looked up as an absolute name, or the resolver may answer for
// a name in one of the search domains of the host.
func TestTLSAllowlist_LooksUpAbsoluteName(t *testing.T) {
	n := newTestNetwork(t, 10, testServerIP, nil)
	conn := n.sendClientHello(t, testServerIP)
	n.requireRelayed(t, conn)
	require.Equal(t, "example.com.", <-n.lookups)
	require.Equal(t, "203.0.113.10:443", <-n.dials)
}

// The inspection buffer must hold a ClientHello of maximum size even if it uses
// more records than it needs.
func TestTLSAllowlist_MaxSizeClientHello(t *testing.T) {
	n := newTestNetwork(t, 10, testServerIP, nil)
	for _, records := range []int{5, 6, 64} {
		data := buildMaxSizeClientHello(records)
		n.requireRelayedData(t, n.send(t, testServerIP, data), data)
	}
}

func TestTLSAllowlist_SpoofedSNI(t *testing.T) {
	n := newTestNetwork(t, 10, testServerIP, nil)
	conn := n.sendClientHello(t, tcpip.AddrFrom4([4]byte{198, 51, 100, 1}))
	requireClosed(t, conn)
	require.Empty(t, n.dials)
}

// The cross-check must validate the address that is dialed, after NAT.
func TestTLSAllowlist_NAT(t *testing.T) {
	translated := tcpip.AddrFrom4([4]byte{198, 51, 100, 1})
	withNAT := func(h *tcpHandler) {
		h.nat = map[tcpip.Address]tcpip.Address{testServerIP: translated}
	}

	t.Run("SNI resolves to the original address", func(t *testing.T) {
		n := newTestNetwork(t, 10, testServerIP, withNAT)
		requireClosed(t, n.sendClientHello(t, testServerIP))
		require.Empty(t, n.dials)
	})

	t.Run("SNI resolves to the translated address", func(t *testing.T) {
		n := newTestNetwork(t, 10, translated, withNAT)
		conn := n.sendClientHello(t, testServerIP)
		n.requireRelayed(t, conn)
		require.Equal(t, "198.51.100.1:443", <-n.dials)
	})
}

func TestTLSAllowlist_LinkLocal(t *testing.T) {
	metadataIP := tcpip.AddrFrom4([4]byte{169, 254, 169, 254})

	t.Run("refused without ec2MetadataAccess", func(t *testing.T) {
		n := newTestNetwork(t, 10, metadataIP, nil)
		_, err := n.dial(t, metadataIP, 5*time.Second)
		require.ErrorContains(t, err, "connection was refused")
		require.Empty(t, n.lookups)
		require.Empty(t, n.dials)
	})

	t.Run("subject to the allowlist with ec2MetadataAccess", func(t *testing.T) {
		n := newTestNetwork(t, 10, metadataIP, func(h *tcpHandler) { h.ec2MetadataAccess = true })
		n.requireRelayed(t, n.sendClientHello(t, metadataIP))
	})
}

// A connection keeps its slot in the forwarder while its setup is pending.
func TestTLSAllowlist_PendingSetupIsBounded(t *testing.T) {
	n := newTestNetwork(t, 1, testServerIP, nil)

	// This connection uses the only slot, as it does not send a ClientHello.
	pending, err := n.dial(t, testServerIP, 5*time.Second)
	require.NoError(t, err)
	_, err = n.dial(t, testServerIP, 500*time.Millisecond)
	require.Error(t, err, "connection accepted over the limit")

	// The slot is free once the setup has failed...
	require.NoError(t, pending.Close())
	first := n.sendClientHello(t, testServerIP)
	n.requireRelayed(t, first)

	// ...and once it has succeeded, while the connection is still in use.
	n.requireRelayed(t, n.sendClientHello(t, testServerIP))
}

func TestTLSAllowlist_DialFailureClosesGuest(t *testing.T) {
	timeouts := make(chan time.Duration, 1)
	n := newTestNetwork(t, 1, testServerIP, func(h *tcpHandler) {
		h.dialTimeout = func(_, _ string, timeout time.Duration) (net.Conn, error) {
			timeouts <- timeout
			return nil, errors.New("i/o timeout")
		}
	})
	requireClosed(t, n.sendClientHello(t, testServerIP))
	require.Equal(t, 7*time.Second, <-timeouts, "dial must be bounded by connectTimeout")
}
