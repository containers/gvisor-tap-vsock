package tap

import (
	"net"
	"net/netip"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
)

type LinkEndpoint struct {
	debug      bool
	mtu        uint32
	mac        tcpip.LinkAddress
	ip         string
	ipv6       string
	subnetIPv6 string
	virtualIPs map[string]struct{}

	dispatcher    stack.NetworkDispatcher
	networkSwitch NetworkSwitch
}

func NewLinkEndpoint(debug bool, mtu uint32, macAddress string, ip string, ipv6 string, subnetIPv6 string, virtualIPs []string) (*LinkEndpoint, error) {
	linkAddr, err := net.ParseMAC(macAddress)
	if err != nil {
		return nil, err
	}
	set := make(map[string]struct{})
	for _, virtualIP := range virtualIPs {
		set[virtualIP] = struct{}{}
	}
	return &LinkEndpoint{
		debug:      debug,
		mtu:        mtu,
		mac:        tcpip.LinkAddress(linkAddr),
		ip:         ip,
		ipv6:       ipv6,
		subnetIPv6: subnetIPv6,
		virtualIPs: set,
	}, nil
}

func (e *LinkEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareEther
}

func (e *LinkEndpoint) Connect(networkSwitch NetworkSwitch) {
	e.networkSwitch = networkSwitch
}

func (e *LinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.dispatcher = dispatcher
}

func (e *LinkEndpoint) IsAttached() bool {
	return e.dispatcher != nil
}

func (e *LinkEndpoint) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.dispatcher.DeliverNetworkPacket(protocol, pkt)
}

func (e *LinkEndpoint) AddHeader(_ *stack.PacketBuffer) {
}

func (e *LinkEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

func (e *LinkEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityResolutionRequired | stack.CapabilityRXChecksumOffload
}

func (e *LinkEndpoint) LinkAddress() tcpip.LinkAddress {
	return e.mac
}

func (e *LinkEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mac = addr
}

func (e *LinkEndpoint) MaxHeaderLength() uint16 {
	return uint16(header.EthernetMinimumSize)
}

func (e *LinkEndpoint) MTU() uint32 {
	return e.mtu
}

func (e *LinkEndpoint) SetMTU(mtu uint32) {
	e.mtu = mtu
}

func (e *LinkEndpoint) Wait()                     {}
func (e *LinkEndpoint) Close()                    {}
func (e *LinkEndpoint) SetOnCloseAction(_ func()) {}

func (e *LinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, p := range pkts.AsSlice() {
		if err := e.writePacket(p.EgressRoute, p.NetworkProtocolNumber, p); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (e *LinkEndpoint) writePacket(r stack.RouteInfo, protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) tcpip.Error {
	// Preserve the src address if it's set in the route.
	srcAddr := e.LinkAddress()
	if r.LocalLinkAddress != "" {
		srcAddr = r.LocalLinkAddress
	}
	eth := header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize))
	eth.Encode(&header.EthernetFields{
		Type:    protocol,
		SrcAddr: srcAddr,
		DstAddr: r.RemoteLinkAddress,
	})

	h := header.ARP(pkt.NetworkHeader().Slice())
	if h.IsValid() &&
		h.Op() == header.ARPReply {
		ip := tcpip.AddrFromSlice(h.ProtocolAddressSender()).String()
		_, ok := e.virtualIPs[ip]
		if ip != e.IP() && !ok {
			log.Debugf("dropping spoofing packets from the gateway about IP %s", ip)
			return nil
		}
	}

	if pkt.NetworkProtocolNumber == ipv6.ProtocolNumber && pkt.TransportProtocolNumber == icmp.ProtocolNumber6 {
		transportLayer := header.ICMPv6(pkt.TransportHeader().Slice())
		if transportLayer.Type() == header.ICMPv6NeighborAdvert {
			target := header.NDPNeighborAdvert(transportLayer.MessageBody()).TargetAddress()
			// also accepts ND package from link local address.
			if !e.isAllowedNDPTarget(target) {
				log.Debugf("dropping spoofing packets from the gateway about IP %s", target)
				return nil
			}
			setRouterFlag(pkt)
		}
	}

	if e.debug {
		packet := gopacket.NewPacket(pkt.ToView().AsSlice(), layers.LayerTypeEthernet, gopacket.Default)
		log.Info(packet.String())
	}

	e.networkSwitch.DeliverNetworkPacket(protocol, pkt)
	return nil
}

// setRouterFlag sets the Router flag of the Neighbor Advertisement in pkt and
// updates its checksum. gvisor sets the flag only when IPv6 forwarding is
// enabled, which gvproxy does not use, but the gateway advertises itself as
// the default router: a guest receiving an advertisement without the flag
// removes it from its default router list (RFC 4861 Section 7.2.5) and loses
// its IPv6 default route.
func setRouterFlag(pkt *stack.PacketBuffer) {
	msg := header.ICMPv6(pkt.TransportHeader().Slice())
	if len(msg) < header.ICMPv6NeighborAdvertMinimumSize {
		return
	}
	na := header.NDPNeighborAdvert(msg.MessageBody())
	if na.RouterFlag() {
		return
	}
	ip := header.IPv6(pkt.NetworkHeader().Slice())
	if len(ip) < header.IPv6MinimumSize {
		return
	}
	na.SetRouterFlag(true)
	msg.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      msg,
		Src:         ip.SourceAddress(),
		Dst:         ip.DestinationAddress(),
		PayloadCsum: pkt.Data().Checksum(),
		PayloadLen:  pkt.Data().Size(),
	}))
}

// ndpLinkLocalGateway is the link-local address NDP messages from the gateway
// may legitimately originate from. Parsed once rather than per packet.
var ndpLinkLocalGateway = netip.MustParseAddr("fe80::1")

// isAllowedNDPTarget reports whether a Neighbor Advertisement with the given
// target address may legitimately originate from the gateway. It compares
// parsed addresses rather than raw strings so that a non-canonical
// GatewayIPv6 spelling (e.g. "fd00:0:0:0:0:0:0:1") still matches.
func (e *LinkEndpoint) isAllowedNDPTarget(target tcpip.Address) bool {
	targetAddr, ok := netip.AddrFromSlice(target.AsSlice())
	if !ok {
		return false
	}
	targetAddr = targetAddr.Unmap()

	if gw, err := netip.ParseAddr(e.ipv6); err == nil && targetAddr == gw.Unmap() {
		return true
	}
	// also accepts ND package from the link-local gateway address.
	return targetAddr == ndpLinkLocalGateway
}

func (e *LinkEndpoint) WriteRawPacket(_ *stack.PacketBuffer) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}

func (e *LinkEndpoint) IP() string {
	return e.ip
}

func (e *LinkEndpoint) IPv6() string {
	return e.ipv6
}

func (e *LinkEndpoint) SubnetIPv6() string {
	return e.subnetIPv6
}
