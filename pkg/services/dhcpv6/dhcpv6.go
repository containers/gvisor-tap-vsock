package dhcpv6

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/server6"
	"github.com/insomniacslk/dhcp/iana"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const serverPort = 547

// serverDUID identifies this server in every reply (RFC 8415 Section 21.3).
var serverDUID = &dhcpv6.DUIDLL{
	HWType:        6,
	LinkLayerAddr: net.HardwareAddr{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd},
}

// maxConcurrentMessages bounds the DHCPv6 messages handled at once.
const maxConcurrentMessages = 16

// limitConcurrency returns a handler that runs h for at most limit messages
// at once and drops the others. server6 starts a goroutine for each
// datagram, so without a limit a guest could make the host run any number of
// them. A dropped message is retransmitted by the client (RFC 8415 Section
// 15).
func limitConcurrency(h server6.Handler, limit int) server6.Handler {
	slots := make(chan struct{}, limit)
	return func(conn net.PacketConn, peer net.Addr, m dhcpv6.DHCPv6) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			h(conn, peer, m)
		default:
			log.Debugf("dhcpv6: dropping message from %v: %d messages already in flight", peer, limit)
		}
	}
}

func handler(configuration *types.Configuration, ipPool *tap.IPPool) server6.Handler {
	return func(conn net.PacketConn, peer net.Addr, m dhcpv6.DHCPv6) {
		log.Debugf("dhcpv6: received message from %v: %v", peer, m.Type())
		msg, ok := m.(*dhcpv6.Message)
		if !ok {
			log.Errorf("dhcpv6: not a message: %v", m)
			return
		}

		reply, err := handleMessage(configuration, ipPool, msg)
		if err != nil {
			log.Errorf("dhcpv6: failed to create reply: %v", err)
			return
		}

		if reply == nil {
			return
		}

		log.Debugf("dhcpv6: sending %v to %v", reply.Type(), peer)
		_, err = conn.WriteTo(reply.ToBytes(), peer)
		if err != nil {
			log.Errorf("dhcpv6: cannot reply to client: %v", err)
		}
	}
}

// handleMessage returns the reply to send for msg, or nil when no reply is due.
func handleMessage(configuration *types.Configuration, ipPool *tap.IPPool, msg *dhcpv6.Message) (*dhcpv6.Message, error) {
	if !validIdentifiers(msg) {
		log.Debugf("dhcpv6: dropping %v with invalid client or server ID", msg.Type())
		return nil, nil
	}

	switch msg.Type() {
	case dhcpv6.MessageTypeSolicit:
		reply, err := dhcpv6.NewAdvertiseFromSolicit(msg, dhcpv6.WithServerID(serverDUID))
		if err != nil {
			return nil, err
		}
		assignAddresses(configuration, ipPool, msg, reply)
		return reply, nil
	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
		reply := newReply(msg)
		assignAddresses(configuration, ipPool, msg, reply)
		return reply, nil
	case dhcpv6.MessageTypeConfirm:
		return handleConfirm(configuration, msg)
	case dhcpv6.MessageTypeRelease:
		return handleRelease(msg, ipPool.ReleaseAddr), nil
	case dhcpv6.MessageTypeDecline:
		return handleRelease(msg, ipPool.Decline), nil
	case dhcpv6.MessageTypeInformationRequest:
		return handleInformationRequest(configuration, msg), nil
	default:
		log.Debugf("dhcpv6: unhandled message type: %v", msg.Type())
		return nil, nil
	}
}

// validIdentifiers checks the client and server ID options of msg against
// the rules of RFC 8415 Section 16 for its message type.
func validIdentifiers(msg *dhcpv6.Message) bool {
	clientID := msg.Options.ClientID()
	serverID := msg.Options.ServerID()
	ours := serverID != nil && serverID.Equal(serverDUID)

	switch msg.Type() {
	case dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRebind, dhcpv6.MessageTypeConfirm:
		// Sent to any server: must not name one.
		return clientID != nil && serverID == nil
	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		// Sent to the server that handed out the lease.
		return clientID != nil && ours
	case dhcpv6.MessageTypeInformationRequest:
		// Both identifiers are optional.
		return serverID == nil || ours
	default:
		return true
	}
}

// bindingKey identifies the lease of the IA_NA iaid of the client duid. It
// uses the serialized DUID, since DUID.String() does not keep every field.
func bindingKey(duid dhcpv6.DUID, iaid [4]byte) string {
	return fmt.Sprintf("%x/%x", duid.ToBytes(), iaid)
}

// assignAddresses adds to reply an address for each IA_NA of msg, the same
// one as before for an IA that already has a lease, and the DNS option. An
// IA_NA that cannot get an address is returned with a NoAddrsAvail status
// and the other IAs keep theirs (RFC 8415 Sections 18.3.2 and 18.3.9). In a
// Renew or Rebind, the addresses the client lists that are not its lease,
// such as off-link ones, are returned with lifetimes of 0 so the client
// stops using them (RFC 8415 Sections 18.3.4 and 18.3.5).
//
// An Advertise only offers addresses and the lease is made by the Request,
// so a client that never sends one holds no address.
func assignAddresses(configuration *types.Configuration, ipPool *tap.IPPool, msg *dhcpv6.Message, reply *dhcpv6.Message) {
	duid := msg.Options.ClientID()
	offered := map[netip.Addr]bool{}
	for _, requested := range msg.Options.IANA() {
		key := bindingKey(duid, requested.IaId)
		var ip netip.Addr
		var err error
		if msg.Type() == dhcpv6.MessageTypeSolicit {
			// Offer each IA a different address.
			ip, err = ipPool.Offer(key, func(addr netip.Addr) bool { return offered[addr] })
			offered[ip] = true
		} else {
			ip, err = ipPool.GetOrAssign(key)
		}
		if err != nil {
			log.Debugf("dhcpv6: %v: no address for %s: %v", msg.Type(), key, err)
			options := []dhcpv6.Option{&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoAddrsAvail, StatusMessage: "no addresses available"}}
			reply.AddOption(&dhcpv6.OptIANA{
				IaId:    requested.IaId,
				Options: dhcpv6.IdentityOptions{Options: append(options, expiredAddresses(msg, requested, netip.Addr{})...)},
			})
			continue
		}
		log.Debugf("dhcpv6: %v: address %s for %s", msg.Type(), ip, key)
		options := []dhcpv6.Option{
			&dhcpv6.OptIAAddress{
				IPv6Addr:          net.IP(ip.AsSlice()),
				PreferredLifetime: 4 * time.Hour,
				ValidLifetime:     8 * time.Hour,
			},
		}
		reply.AddOption(&dhcpv6.OptIANA{
			IaId:    requested.IaId,
			T1:      time.Hour,
			T2:      2 * time.Hour,
			Options: dhcpv6.IdentityOptions{Options: append(options, expiredAddresses(msg, requested, ip)...)},
		})
	}
	addDNSOption(reply, configuration)
}

// expiredAddresses returns, for a Renew or Rebind, the addresses listed in
// the IA_NA requested other than lease, with lifetimes of 0.
func expiredAddresses(msg *dhcpv6.Message, requested *dhcpv6.OptIANA, lease netip.Addr) []dhcpv6.Option {
	if msg.Type() != dhcpv6.MessageTypeRenew && msg.Type() != dhcpv6.MessageTypeRebind {
		return nil
	}
	var expired []dhcpv6.Option
	for _, addr := range requested.Options.Addresses() {
		if ip, ok := netip.AddrFromSlice(addr.IPv6Addr); ok && ip.Unmap() == lease {
			continue
		}
		expired = append(expired, &dhcpv6.OptIAAddress{IPv6Addr: addr.IPv6Addr})
	}
	return expired
}

// iaAddresses returns the addresses in the IA_NA options of msg.
func iaAddresses(msg *dhcpv6.Message) []net.IP {
	var addrs []net.IP
	for _, ia := range msg.Options.IANA() {
		for _, addr := range ia.Options.Addresses() {
			addrs = append(addrs, addr.IPv6Addr)
		}
	}
	return addrs
}

// handleConfirm tells the client whether the addresses it holds are on-link,
// as described in RFC 8415 Section 18.3.3. It does not touch the leases.
func handleConfirm(configuration *types.Configuration, msg *dhcpv6.Message) (*dhcpv6.Message, error) {
	_, subnet, err := net.ParseCIDR(configuration.SubnetIPv6)
	if err != nil {
		return nil, err
	}

	addrs := iaAddresses(msg)
	if len(addrs) == 0 {
		// Nothing to check: the server must not reply.
		return nil, nil
	}

	status := &dhcpv6.OptStatusCode{StatusCode: iana.StatusSuccess, StatusMessage: "all addresses are on-link"}
	for _, addr := range addrs {
		if !subnet.Contains(addr) {
			status = &dhcpv6.OptStatusCode{StatusCode: iana.StatusNotOnLink, StatusMessage: "some addresses are not on-link"}
			break
		}
	}

	reply := newReply(msg)
	reply.AddOption(status)
	return reply, nil
}

// handleRelease handles a Release or a Decline (RFC 8415 Sections 18.3.7 and
// 18.3.8). retire is called for each address the client lists and only acts
// on addresses currently leased to that IA of that client. An IA with no such
// address is returned with a NoBinding status.
func handleRelease(msg *dhcpv6.Message, retire func(netip.Addr, string) bool) *dhcpv6.Message {
	reply := newReply(msg)
	reply.AddOption(&dhcpv6.OptStatusCode{StatusCode: iana.StatusSuccess})

	duid := msg.Options.ClientID()
	for _, ia := range msg.Options.IANA() {
		key := bindingKey(duid, ia.IaId)
		bound := false
		for _, iaAddr := range ia.Options.Addresses() {
			addr, ok := netip.AddrFromSlice(iaAddr.IPv6Addr)
			if ok && retire(addr, key) {
				log.Debugf("dhcpv6: %v of %s by %s", msg.Type(), addr, key)
				bound = true
			}
		}
		if !bound {
			reply.AddOption(&dhcpv6.OptIANA{
				IaId: ia.IaId,
				Options: dhcpv6.IdentityOptions{
					Options: []dhcpv6.Option{
						&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding, StatusMessage: "no binding for this IA"},
					},
				},
			})
		}
	}
	return reply
}

func handleInformationRequest(configuration *types.Configuration, msg *dhcpv6.Message) *dhcpv6.Message {
	reply := newReply(msg)
	addDNSOption(reply, configuration)
	return reply
}

// newReply returns a Reply to msg carrying the server ID, and the client ID
// when msg has one: an Information-request may omit it (RFC 8415 Section
// 18.2.6), so this does not use dhcpv6.NewReplyFromMessage, which requires it.
func newReply(msg *dhcpv6.Message) *dhcpv6.Message {
	reply := &dhcpv6.Message{
		MessageType:   dhcpv6.MessageTypeReply,
		TransactionID: msg.TransactionID,
	}
	if clientID := msg.GetOneOption(dhcpv6.OptionClientID); clientID != nil {
		reply.AddOption(clientID)
	}
	reply.AddOption(dhcpv6.OptServerID(serverDUID))
	return reply
}

// addDNSOption appends a DNS server option pointing at the IPv6 gateway, but
// only when the configured gateway address is valid. Adding OptDNS(nil) would
// hand clients a bogus/empty DNS server, so an unparseable address is skipped.
func addDNSOption(reply *dhcpv6.Message, configuration *types.Configuration) {
	dnsIP := net.ParseIP(configuration.GatewayIPv6)
	if dnsIP == nil {
		log.Errorf("dhcpv6: cannot parse gateway IPv6 address %q, skipping DNS option", configuration.GatewayIPv6)
		return
	}
	reply.AddOption(dhcpv6.OptDNS(dnsIP))
}

func dial(s *stack.Stack, nic tcpip.NICID) (*gonet.UDPConn, error) {
	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if err != nil {
		return nil, errors.New(err.String())
	}

	if err := ep.Bind(tcpip.FullAddress{
		NIC:  nic,
		Addr: tcpip.Address{},
		Port: uint16(serverPort),
	}); err != nil {
		ep.Close()
		return nil, errors.New(err.String())
	}

	ep.SetSockOpt(&tcpip.AddMembershipOption{
		NIC:           nic,
		MulticastAddr: tcpip.AddrFrom16Slice(dhcpv6.AllDHCPRelayAgentsAndServers.To16()),
	})

	return gonet.NewUDPConn(&wq, ep), nil
}

type Server struct {
	Underlying *server6.Server
	IPPool     *tap.IPPool
}

func New(configuration *types.Configuration, s *stack.Stack, ipPool *tap.IPPool) (*Server, error) {
	log.Infof("dhcpv6: starting server on %s:%d", configuration.GatewayIPv6, serverPort)
	ln, err := dial(s, tcpip.NICID(1))
	if err != nil {
		log.Errorf("dhcpv6: failed to dial: %v", err)
		return nil, err
	}
	log.Infof("dhcpv6: listening on %s", ln.LocalAddr())

	srv, err := server6.NewServer("", nil, limitConcurrency(handler(configuration, ipPool), maxConcurrentMessages), server6.WithConn(ln))
	if err != nil {
		return nil, err
	}

	return &Server{
		Underlying: srv,
		IPPool:     ipPool,
	}, nil
}

func (s *Server) Serve() error {
	return s.Underlying.Serve()
}

func (s *Server) Leases() map[string]string {
	return s.IPPool.Leases()
}
