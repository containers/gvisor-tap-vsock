package forwarder

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/filter"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type recordingFilter struct {
	mu     sync.Mutex
	calls  []types.DialRequest
	refuse bool
}

func (f *recordingFilter) filter(req types.DialRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req)
	if f.refuse {
		return errors.New("refused by test")
	}
	return nil
}

func (f *recordingFilter) seen() []types.DialRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]types.DialRequest(nil), f.calls...)
}

var (
	guestIP    = netip.MustParseAddr("203.0.113.7")
	loopbackIP = netip.MustParseAddr("127.0.0.1")
	guestAddr  = tcpip.AddrFrom4(guestIP.As4())
)

var natToLoopback = map[tcpip.Address]tcpip.Address{
	guestAddr: tcpip.AddrFrom4(loopbackIP.As4()),
}

func natRequest(network string, port uint16) types.DialRequest {
	return types.DialRequest{
		Network:     network,
		Destination: netip.AddrPortFrom(guestIP, port),
		DialAddress: netip.AddrPortFrom(loopbackIP, port),
	}
}

var _ = ginkgo.Describe("dial filter", func() {
	ginkgo.Context("TCP", func() {
		var (
			ln   net.Listener
			port uint16
		)

		ginkgo.BeforeEach(func() {
			var err error
			ln, err = net.Listen("tcp", "127.0.0.1:0")
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			port = uint16(ln.Addr().(*net.TCPAddr).Port)
			// Pass the listener in: ln is reassigned by the next spec's
			// BeforeEach, and this goroutine must keep serving its own.
			go func(ln net.Listener) {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte("x"))
					c.Close()
				}
			}(ln)
		})

		ginkgo.AfterEach(func() { ln.Close() })

		// dialPort connects from the guest to guestAddr:dstPort through a TCP
		// forwarder with the given dial filter, outbound allowlist and filter
		// observer.
		dialAddr := func(f *recordingFilter, dst tcpip.Address, dstPort uint16, outboundAllow []*regexp.Regexp, observer *filter.FilterObserver) (net.Conn, error) {
			s := newTestStack()
			ginkgo.DeferCleanup(s.Destroy)
			var natLock sync.Mutex
			fwd := TCP(s, natToLoopback, &natLock, false, 0, 0, false, outboundAllow, nil, observer, f.filter)
			s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Addr: dst, Port: dstPort}, ipv4.ProtocolNumber)
		}

		dialPort := func(f *recordingFilter, dstPort uint16, outboundAllow []*regexp.Regexp, observer *filter.FilterObserver) (net.Conn, error) {
			return dialAddr(f, guestAddr, dstPort, outboundAllow, observer)
		}

		dial := func(f *recordingFilter) (net.Conn, error) {
			return dialPort(f, port, nil, nil)
		}

		ginkgo.It("sees the destination before and after NAT and lets an allowed connection through", func() {
			f := &recordingFilter{}
			c, err := dial(f)
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			defer c.Close()
			buf := make([]byte, 1)
			_, err = c.Read(buf)
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			gomega.Expect(f.seen()).To(gomega.Equal([]types.DialRequest{natRequest("tcp", port)}))
		})

		ginkgo.It("resets a refused connection", func() {
			f := &recordingFilter{refuse: true}
			_, err := dial(f)
			expectReset(err)
			// A retransmitted SYN, when the reset is slow to arrive, asks
			// the filter again; every request must be for this connection.
			gomega.Expect(f.seen()).NotTo(gomega.BeEmpty())
			gomega.Expect(f.seen()).To(gomega.HaveEach(natRequest("tcp", port)))
		})

		ginkgo.It("records an allowed connection under the destination the guest dialed, with its reason", func() {
			observer := filter.NewFilterObserver(100)
			events := observer.Subscribe()
			defer observer.Unsubscribe(events)
			c, err := dialPort(&recordingFilter{}, port, nil, observer)
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			c.Close()

			allowed := observer.GetConnections("allowed")
			gomega.Expect(allowed).To(gomega.HaveLen(1))
			gomega.Expect(allowed[0].Key).To(gomega.Equal(filter.ConnectionKey{Protocol: "tcp", IP: guestIP.String(), Port: port}))
			gomega.Expect(eventReason(events, "connection_allowed")).To(gomega.Equal(filter.ReasonAllowed))
		})

		ginkgo.It("resets link-local destinations without asking the dial filter, even on port 443 with an allowlist", func() {
			linkLocalAddr := tcpip.AddrFrom4([4]byte{169, 254, 169, 254})
			allowlist := []*regexp.Regexp{regexp.MustCompile(`^example\.com$`)}
			for _, dstPort := range []uint16{80, 443} {
				f := &recordingFilter{}
				_, err := dialAddr(f, linkLocalAddr, dstPort, allowlist, nil)
				expectReset(err)
				gomega.Expect(f.seen()).To(gomega.BeEmpty(), "port %d", dstPort)
			}
		})

		ginkgo.It("records a refused connection as blocked in the filter observer", func() {
			observer := filter.NewFilterObserver(100)
			events := observer.Subscribe()
			defer observer.Unsubscribe(events)
			_, err := dialPort(&recordingFilter{refuse: true}, port, nil, observer)
			expectReset(err)

			blocked := observer.GetConnections("blocked")
			gomega.Expect(blocked).To(gomega.HaveLen(1))
			gomega.Expect(blocked[0].Key).To(gomega.Equal(filter.ConnectionKey{Protocol: "tcp", IP: guestIP.String(), Port: port}))
			gomega.Expect(observer.GetConnections("allowed")).To(gomega.BeEmpty())
			gomega.Expect(eventReason(events, "connection_blocked")).To(gomega.Equal(filter.ReasonDialFilter))
		})

		// With an allowlist active, port 443 is accepted so the forwarder can
		// read the TLS ClientHello. A refusal by the dial filter must come
		// before that, so the guest's connect fails instead of succeeding and
		// then being closed.
		ginkgo.Context("with an outbound allowlist active", func() {
			allowlist := []*regexp.Regexp{regexp.MustCompile(`^example\.com$`)}

			ginkgo.It("resets a refused connection to port 443 before accepting it to read the ClientHello", func() {
				f := &recordingFilter{refuse: true}
				_, err := dialPort(f, 443, allowlist, nil)
				expectReset(err)
				// A retransmitted SYN, when the reset is slow to arrive, asks
				// the filter again; every request must be for this connection.
				gomega.Expect(f.seen()).NotTo(gomega.BeEmpty())
				gomega.Expect(f.seen()).To(gomega.HaveEach(natRequest("tcp", 443)))
			})

			ginkgo.It("counts connections waiting for their ClientHello against TCPMaxInFlight", func() {
				s := newTestStack()
				ginkgo.DeferCleanup(s.Destroy)
				var natLock sync.Mutex
				fwd := TCP(s, natToLoopback, &natLock, false, 1, 0, false, allowlist, nil, nil, nil)
				s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
				dst := tcpip.FullAddress{NIC: 1, Addr: guestAddr, Port: 443}

				// The first connection is accepted and then sends nothing, so
				// the forwarder waits for its ClientHello.
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				first, err := gonet.DialContextTCP(ctx, s, dst, ipv4.ProtocolNumber)
				gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
				defer first.Close()

				// While it waits, a second connection is not accepted.
				ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
				defer cancel2()
				second, err := gonet.DialContextTCP(ctx2, s, dst, ipv4.ProtocolNumber)
				if err == nil {
					second.Close()
				}
				gomega.Expect(err).Should(gomega.HaveOccurred())
				gomega.Expect(errors.Is(err, context.DeadlineExceeded)).To(gomega.BeTrue(), "got %v", err)
			})

			// The forwarder must read a ClientHello of the maximum size
			// however it is split into records, and reach the SNI policy
			// check instead of failing as a parse error.
			ginkgo.It("checks the SNI of a maximum-size ClientHello split across many records", func() {
				for _, records := range []int{5, 6, maxClientHelloRecords} {
					observer := filter.NewFilterObserver(100)
					events := observer.Subscribe()
					c, err := dialPort(&recordingFilter{}, 443, allowlist, observer)
					gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
					_, err = c.Write(largeClientHello("blocked.example", records))
					gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
					gomega.Expect(eventReason(events, "connection_blocked")).To(gomega.Equal(filter.ReasonNotInAllowlist), "%d records", records)
					observer.Unsubscribe(events)
					c.Close()
				}
			})

			ginkgo.It("accepts a connection to port 443 that the dial filter allows, to read the ClientHello", func() {
				f := &recordingFilter{}
				c, err := dialPort(f, 443, allowlist, nil)
				gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
				c.Close()
				// A retransmitted SYN, when the reset is slow to arrive, asks
				// the filter again; every request must be for this connection.
				gomega.Expect(f.seen()).NotTo(gomega.BeEmpty())
				gomega.Expect(f.seen()).To(gomega.HaveEach(natRequest("tcp", 443)))
			})
		})
	})

	ginkgo.Context("UDP", func() {
		var (
			pc   net.PacketConn
			port uint16
		)

		ginkgo.BeforeEach(func() {
			var err error
			pc, err = net.ListenPacket("udp", "127.0.0.1:0")
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		})

		ginkgo.AfterEach(func() { pc.Close() })

		sendObserved := func(f *recordingFilter, observer *filter.FilterObserver) bool {
			s := newTestStack()
			ginkgo.DeferCleanup(s.Destroy)
			var natLock sync.Mutex
			fwd := UDP(s, natToLoopback, &natLock, false, false, nil, nil, observer, f.filter)
			s.SetTransportProtocolHandler(udp.ProtocolNumber, fwd.HandlePacket)
			c, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: 1, Addr: guestAddr, Port: port}, ipv4.ProtocolNumber)
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
			defer c.Close()
			_, err = c.Write([]byte("x"))
			gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

			_ = pc.SetReadDeadline(time.Now().Add(time.Second))
			_, _, err = pc.ReadFrom(make([]byte, 16))
			return err == nil
		}

		send := func(f *recordingFilter) bool {
			return sendObserved(f, nil)
		}

		ginkgo.It("sees the destination before and after NAT and forwards an allowed datagram", func() {
			f := &recordingFilter{}
			gomega.Expect(send(f)).To(gomega.BeTrue())
			gomega.Expect(f.seen()).To(gomega.ContainElement(natRequest("udp", port)))
		})

		ginkgo.It("drops a refused datagram", func() {
			f := &recordingFilter{refuse: true}
			gomega.Expect(send(f)).To(gomega.BeFalse())
			gomega.Expect(f.seen()).NotTo(gomega.BeEmpty())
		})

		ginkgo.It("asks the dial filter before the built-in blocklist", func() {
			// Both refuse the datagram; the recorded reason shows which one
			// decided.
			observer := filter.NewFilterObserver(100)
			observer.AddBlocklistEntry("udp", guestIP.String(), port, "test")
			events := observer.Subscribe()
			defer observer.Unsubscribe(events)
			f := &recordingFilter{refuse: true}
			gomega.Expect(sendObserved(f, observer)).To(gomega.BeFalse())
			gomega.Expect(f.seen()).To(gomega.ContainElement(natRequest("udp", port)))
			gomega.Expect(eventReason(events, "connection_blocked")).To(gomega.Equal(filter.ReasonDialFilter))
		})

		ginkgo.It("records an allowed datagram under the destination the guest sent it to", func() {
			observer := filter.NewFilterObserver(100)
			gomega.Expect(sendObserved(&recordingFilter{}, observer)).To(gomega.BeTrue())
			allowed := observer.GetConnections("allowed")
			gomega.Expect(allowed).NotTo(gomega.BeEmpty())
			gomega.Expect(allowed[0].Key).To(gomega.Equal(filter.ConnectionKey{Protocol: "udp", IP: guestIP.String(), Port: port}))
		})

		ginkgo.It("records a refused datagram as blocked in the filter observer", func() {
			observer := filter.NewFilterObserver(100)
			gomega.Expect(sendObserved(&recordingFilter{refuse: true}, observer)).To(gomega.BeFalse())

			blocked := observer.GetConnections("blocked")
			gomega.Expect(blocked).NotTo(gomega.BeEmpty())
			gomega.Expect(blocked[0].Key).To(gomega.Equal(filter.ConnectionKey{Protocol: "udp", IP: guestIP.String(), Port: port}))
			gomega.Expect(observer.GetConnections("allowed")).To(gomega.BeEmpty())
		})
	})
})

// expectReset checks that a guest connect failed because the forwarder reset
// it, not because the attempt timed out.
func expectReset(err error) {
	ginkgo.GinkgoHelper()
	gomega.Expect(err).Should(gomega.HaveOccurred())
	gomega.Expect(errors.Is(err, context.DeadlineExceeded)).To(gomega.BeFalse(), "connect timed out instead of being reset: %v", err)
	gomega.Expect(err.Error()).To(gomega.ContainSubstring("refused"))
}

// eventReason returns the reason of the first event of type eventType.
func eventReason(events chan filter.Event, eventType string) string {
	ginkgo.GinkgoHelper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Type != eventType {
				continue
			}
			data, ok := ev.Data.(map[string]interface{})
			gomega.Expect(ok).To(gomega.BeTrue())
			reason, _ := data["reason"].(string)
			return reason
		case <-timeout:
			ginkgo.Fail("no " + eventType + " event")
			return ""
		}
	}
}
