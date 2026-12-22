package tap

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/notification"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type VirtualDevice interface {
	DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer)
	LinkAddress() tcpip.LinkAddress
	IP() string
	IPv6() string
	SubnetIPv6() string
}

type NetworkSwitch interface {
	DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer)
}

const maxStreamPacketSize = 128 * 1024

type Switch struct {
	Sent     uint64
	Received uint64

	debug bool

	nextConnID int
	conns      map[int]protocolConn
	connLock   sync.Mutex

	cam     map[tcpip.LinkAddress]int
	camLock sync.RWMutex

	writeLock sync.Mutex

	gateway VirtualDevice
	// gatewayIPv6 is the gateway's IPv6 address, unspecified when IPv6 is
	// disabled.
	gatewayIPv6 tcpip.Address

	notificationSender *notification.NotificationSender
}

func NewSwitch(debug bool) *Switch {
	return &Switch{
		debug: debug,
		conns: make(map[int]protocolConn),
		cam:   make(map[tcpip.LinkAddress]int),
	}
}

func (e *Switch) CAM() map[string]int {
	e.camLock.RLock()
	defer e.camLock.RUnlock()
	ret := make(map[string]int)
	for address, port := range e.cam {
		ret[address.String()] = port
	}
	return ret
}

func (e *Switch) Connect(ep VirtualDevice) {
	e.gateway = ep
	e.gatewayIPv6 = tcpip.Address{}
	if ip := net.ParseIP(ep.IPv6()); ip != nil {
		e.gatewayIPv6 = tcpip.AddrFrom16Slice(ip.To16())
	}
}

func (e *Switch) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if err := e.tx(pkt); err != nil {
		log.Error(err)
	}
}

func (e *Switch) Accept(ctx context.Context, rawConn net.Conn, protocol types.Protocol) error {
	conn := protocolConn{Conn: rawConn, protocolImpl: protocolImplementation(protocol)}
	log.Debugf("new connection from %s to %s", conn.RemoteAddr().String(), conn.LocalAddr().String())
	id, failed := e.connect(conn)
	if failed {
		log.Error("connection failed")
		return conn.Close()

	}

	defer e.disconnect(id, conn)
	if err := e.rx(ctx, id, conn); err != nil {
		err := fmt.Errorf("cannot receive packets from %s, disconnecting: %w", conn.RemoteAddr().String(), err)
		log.Error(err)
		return err
	}
	return nil
}

func (e *Switch) connect(conn protocolConn) (int, bool) {
	e.connLock.Lock()
	defer e.connLock.Unlock()

	id := e.nextConnID
	e.nextConnID++

	e.conns[id] = conn
	return id, false
}

func (e *Switch) tx(pkt *stack.PacketBuffer) error {
	return e.txPkt(pkt)
}

type connTarget struct {
	id   int
	conn protocolConn
}

func (e *Switch) txPkt(pkt *stack.PacketBuffer) error {
	buf := pkt.ToView().AsSlice()
	eth := header.Ethernet(buf)
	dst := eth.DestinationAddress()
	src := eth.SourceAddress()

	size := pkt.Size()
	if size < 0 {
		return fmt.Errorf("packet size out of range")
	}
	if dst != header.EthernetBroadcastAddress && header.IsMulticastEthernetAddress(dst) && !e.floodsMulticast(dst) {
		// Multicast that is not flooded is dropped, never looked up in the
		// address table: no guest owns a group address.
		return nil
	}
	if dst == header.EthernetBroadcastAddress || e.floodsMulticast(dst) {
		e.camLock.RLock()
		srcID, ok := e.cam[src]
		if !ok {
			srcID = -1
		}
		e.camLock.RUnlock()

		e.connLock.Lock()
		targets := make([]connTarget, 0, len(e.conns))
		for id, conn := range e.conns {
			if id != srcID {
				targets = append(targets, connTarget{id, conn})
			}
		}
		e.connLock.Unlock()

		for _, t := range targets {
			err := e.txBuf(t.conn, buf)
			if err != nil {
				e.disconnect(t.id, t.conn)
				return err
			}
			atomic.AddUint64(&e.Sent, uint64(size))
		}
	} else {
		e.camLock.RLock()
		id, ok := e.cam[dst]
		if !ok {
			e.camLock.RUnlock()
			return nil
		}
		e.camLock.RUnlock()

		e.connLock.Lock()
		conn, ok := e.conns[id]
		e.connLock.Unlock()
		if !ok {
			return nil
		}

		err := e.txBuf(conn, buf)
		if err != nil {
			e.disconnect(id, conn)
			return err
		}
		atomic.AddUint64(&e.Sent, uint64(size))
	}
	return nil
}

func (e *Switch) txBuf(conn protocolConn, buf []byte) error {
	e.writeLock.Lock()
	defer e.writeLock.Unlock()

	if conn.protocolImpl.Stream() {
		size := conn.protocolImpl.(streamProtocol).Buf()
		conn.protocolImpl.(streamProtocol).Write(size, len(buf))
		buf = append(size, buf...)
	}
	for {
		if _, err := conn.Write(buf); err != nil {
			if errors.Is(err, syscall.ENOBUFS) {
				// socket buffer can be full keep retrying sending the same data
				// again until it works or we get a different error
				// https://github.com/containers/gvisor-tap-vsock/issues/367
				continue
			}
			return err
		}
		return nil
	}
}

func (e *Switch) disconnect(id int, conn net.Conn) {
	e.connLock.Lock()
	defer e.connLock.Unlock()

	e.camLock.Lock()
	defer e.camLock.Unlock()

	for address, targetConn := range e.cam {
		if targetConn == id {
			if e.notificationSender != nil {
				e.notificationSender.Send(types.NotificationMessage{
					NotificationType: types.ConnectionClosed,
					MacAddress:       address.String(),
				})
			}
			delete(e.cam, address)
		}
	}
	_ = conn.Close()
	delete(e.conns, id)
}

func (e *Switch) rx(ctx context.Context, id int, conn protocolConn) error {
	if conn.protocolImpl.Stream() {
		return e.rxStream(ctx, id, conn, conn.protocolImpl.(streamProtocol))
	}
	return e.rxNonStream(ctx, id, conn)
}

func (e *Switch) rxNonStream(ctx context.Context, id int, conn net.Conn) error {
	buf := make([]byte, maxStreamPacketSize)
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		default:
			// passthrough
		}
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("cannot read size from socket: %w", err)
		}
		e.rxBuf(ctx, id, buf[:n])
	}
	return nil
}

func validateStreamPacketSize(size int) (err error) {
	if size < 0 || size > maxStreamPacketSize {
		err = fmt.Errorf("invalid packet size: %d is negative or exceeds maximum %d", size, maxStreamPacketSize)
	}
	return err
}

func (e *Switch) rxStream(ctx context.Context, id int, conn net.Conn, sProtocol streamProtocol) error {
	reader := bufio.NewReader(conn)
	sizeBuf := sProtocol.Buf()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		default:
			// passthrough
		}
		_, err := io.ReadFull(reader, sizeBuf)
		if err != nil {
			return fmt.Errorf("cannot read size from socket: %w", err)
		}
		size := sProtocol.Read(sizeBuf)
		if err := validateStreamPacketSize(size); err != nil {
			return err
		}

		buf := make([]byte, size)
		_, err = io.ReadFull(reader, buf)
		if err != nil {
			return fmt.Errorf("cannot read packet from socket: %w", err)
		}
		e.rxBuf(ctx, id, buf)
	}
	return nil
}

func (e *Switch) rxBuf(_ context.Context, id int, buf []byte) {
	if len(buf) < header.EthernetMinimumSize {
		// too short to hold an Ethernet header: parsing it would panic
		// (with camLock held) or read stale bytes as its source address
		log.Debugf("dropping %d bytes frame from connection %d: shorter than an Ethernet header", len(buf), id)
		return
	}

	if e.debug {
		packet := gopacket.NewPacket(buf, layers.LayerTypeEthernet, gopacket.Default)
		log.Info(packet.String())
	}

	eth := header.Ethernet(buf)

	if src := eth.SourceAddress(); header.IsMulticastEthernetAddress(src) {
		// A source address must be an individual one (IEEE 802). Learning a
		// group address would let this guest receive frames sent to it.
		log.Debugf("dropping frame from connection %d with group source address %s", id, src)
		return
	}

	e.camLock.Lock()
	_, exists := e.cam[eth.SourceAddress()]
	e.cam[eth.SourceAddress()] = id
	e.camLock.Unlock()

	if !exists && e.notificationSender != nil {
		e.notificationSender.Send(types.NotificationMessage{
			NotificationType: types.ConnectionEstablished,
			MacAddress:       eth.SourceAddress().String(),
		})
	}

	if e.blockedGuestFrame(buf) {
		log.Debugf("dropping router, DHCPv6 server, gateway-spoofing or truncated IPv6 message from connection %d", id)
		return
	}

	// Hosts and routers ignore fragmented neighbor discovery messages
	// (RFC 6980), so a fragmented solicitation is not answered.
	if p, ok := parseIPv6Frame(buf); ok && !p.truncated && !p.fragmented &&
		p.protocol == header.ICMPv6ProtocolNumber && len(p.payload) >= header.ICMPv6MinimumSize {
		msg := header.ICMPv6(p.payload)
		if msg.Type() == header.ICMPv6RouterSolicit && validRouterSolicitation(p.ip, msg) {
			e.sendRouterAdvertisement(eth.SourceAddress())
		}
	}

	if eth.DestinationAddress() != e.gateway.LinkAddress() {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(buf),
		})
		if err := e.tx(pkt); err != nil {
			log.Error(err)
		}
		pkt.DecRef()
	}
	if eth.DestinationAddress() == e.gateway.LinkAddress() ||
		eth.DestinationAddress() == header.EthernetBroadcastAddress ||
		header.IsMulticastEthernetAddress(eth.DestinationAddress()) {

		data := buffer.MakeWithData(buf)
		data.TrimFront(header.EthernetMinimumSize)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: data,
		})
		e.gateway.DeliverNetworkPacket(eth.Type(), pkt)
		pkt.DecRef()
	}

	atomic.AddUint64(&e.Received, uint64(len(buf)))
}

const (
	// RouterAdvertisementInterval is how often the gateway sends unsolicited
	// Router Advertisements when IPv6 is enabled (RFC 4861 Section 6.2.4).
	// Guests usually send a Router Solicitation only when their interface
	// comes up, so without them the default route would expire.
	RouterAdvertisementInterval = 200 * time.Second

	// routerLifetime is the advertised default router lifetime in seconds,
	// the RFC 4861 default of 3 times MaxRtrAdvInterval (600 seconds). It
	// covers several missed advertisements.
	routerLifetime = 1800
)

// validRouterSolicitation reports whether the Router Solicitation msg carried
// by ip passes the validity checks of RFC 4861 Section 6.1.1 that can be done
// without parsing its options.
func validRouterSolicitation(ip header.IPv6, msg header.ICMPv6) bool {
	if ip.HopLimit() != header.NDPHopLimit || msg.Code() != 0 || len(msg) < header.ICMPv6HeaderSize+header.NDPRSMinimumSize {
		return false
	}
	return header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: msg,
		Src:    ip.SourceAddress(),
		Dst:    ip.DestinationAddress(),
	}) == msg.Checksum()
}

// gatewayOnlyGroups are the Ethernet addresses of the IPv6 multicast groups
// that only the gateway serves on this link: all routers (ff02::2) and all
// DHCPv6 relay agents and servers (ff02::1:2). Frames to them are not sent
// to guests, so a guest does not see the Router Solicitations or DHCPv6
// client messages, and their client identifiers, of the others.
var gatewayOnlyGroups = map[tcpip.LinkAddress]bool{
	header.EthernetAddressFromMulticastIPv6Address(header.IPv6AllRoutersLinkLocalMulticastAddress):             true,
	header.EthernetAddressFromMulticastIPv6Address(tcpip.AddrFrom16([16]byte{0xff, 0x02, 13: 0x01, 15: 0x02})): true,
}

// floodsMulticast reports whether a frame to the multicast Ethernet address
// dst is sent to every guest. Only IPv6 multicast is, and only when IPv6 is
// enabled, since neighbor discovery and Router Advertisements need it. Other
// multicast frames, and those to the groups only the gateway serves, are
// dropped, as they were before IPv6 support.
func (e *Switch) floodsMulticast(dst tcpip.LinkAddress) bool {
	return len(dst) == header.EthernetAddressSize && dst[0] == 0x33 && dst[1] == 0x33 && !gatewayOnlyGroups[dst] && e.gateway.IPv6() != ""
}

// dhcpv6ServerPort is the UDP port DHCPv6 servers and relays send from.
const dhcpv6ServerPort = 547

// ipv6Packet is the IPv6 packet carried by a frame, with its extension
// headers skipped.
type ipv6Packet struct {
	ip header.IPv6
	// protocol and payload are the upper-layer protocol and its bytes. Only
	// the payload the IPv6 header declares is used: receivers ignore the
	// bytes after it, so they must not complete a header here.
	protocol tcpip.TransportProtocolNumber
	payload  []byte
	// fragmented is set for a fragment of a larger packet.
	fragmented bool
	// laterFragment is set for a fragment other than the first. It does not
	// start with the upper-layer header, so protocol and payload are unset.
	laterFragment bool
	// truncated is set when the header chain ends before the upper-layer
	// header, so protocol and payload are unset.
	truncated bool
}

// parseIPv6Frame returns the IPv6 packet carried by frame, and false when
// frame does not carry one.
func parseIPv6Frame(frame []byte) (ipv6Packet, bool) {
	if len(frame) < header.EthernetMinimumSize+header.IPv6MinimumSize || header.Ethernet(frame).Type() != header.IPv6ProtocolNumber {
		return ipv6Packet{}, false
	}
	p := ipv6Packet{ip: header.IPv6(frame[header.EthernetMinimumSize:])}
	next := p.ip.NextHeader()
	payload := frame[header.EthernetMinimumSize+header.IPv6MinimumSize:]
	if declared := int(p.ip.PayloadLength()); declared < len(payload) {
		payload = payload[:declared]
	}
	for {
		switch header.IPv6ExtensionHeaderIdentifier(next) {
		case header.IPv6HopByHopOptionsExtHdrIdentifier, header.IPv6RoutingExtHdrIdentifier, header.IPv6DestinationOptionsExtHdrIdentifier:
			if len(payload) < 2 {
				p.truncated = true
				return p, true
			}
			length := (int(payload[1]) + 1) * 8
			if len(payload) < length {
				p.truncated = true
				return p, true
			}
			next, payload = payload[0], payload[length:]
			continue
		case header.IPv6FragmentExtHdrIdentifier:
			if len(payload) < header.IPv6FragmentExtHdrLength {
				p.truncated = true
				return p, true
			}
			p.fragmented = true
			if binary.BigEndian.Uint16(payload[2:])>>3 != 0 {
				p.laterFragment = true
				return p, true
			}
			next, payload = payload[0], payload[header.IPv6FragmentExtHdrLength:]
			continue
		}
		break
	}
	p.protocol = tcpip.TransportProtocolNumber(next)
	p.payload = payload
	return p, true
}

// gatewayLinkLocal is the link-local address the gateway sends its Router
// Advertisements from.
var gatewayLinkLocal = tcpip.AddrFrom16([16]byte{0xfe, 0x80, 15: 0x01})

// isGatewayIPv6 reports whether addr is one of the gateway's IPv6 addresses.
func (e *Switch) isGatewayIPv6(addr tcpip.Address) bool {
	return addr == e.gatewayIPv6 || addr == gatewayLinkLocal
}

// blockedGuestFrame reports whether the switch drops frame when a guest sends
// it. When IPv6 is enabled the gateway is the only router and DHCPv6 server
// on the link, and those are the IPv6 messages that only it may send, so that
// one guest cannot change the routes or addresses of the others: Router
// Advertisements, Redirects and DHCPv6 messages from a server or relay
// (RA-Guard, RFC 6105, and DHCPv6-Shield, RFC 7610), packets from one of the
// gateway's addresses, and Neighbor Advertisements for one of them.
// Extension headers before the upper-layer header are skipped (RFC 7113).
// When IPv6 is disabled, guests may run their own IPv6 control plane and
// nothing is dropped.
//
// A frame whose header chain ends before the bytes needed to classify it is
// dropped too: a first fragment must hold the whole chain (RFC 7112), and
// otherwise one of those messages could be split across fragments that each
// pass. Fragments other than the first cannot start the upper-layer header
// and are let through; without their first fragment they cannot be
// reassembled. Hosts ignore fragmented neighbor discovery messages anyway
// (RFC 6980).
func (e *Switch) blockedGuestFrame(frame []byte) bool {
	if e.gatewayIPv6 == (tcpip.Address{}) {
		return false
	}
	p, ok := parseIPv6Frame(frame)
	if !ok {
		return false
	}
	if e.isGatewayIPv6(p.ip.SourceAddress()) {
		return true
	}
	if p.laterFragment {
		return false
	}
	if p.truncated {
		return true
	}
	switch p.protocol {
	case header.ICMPv6ProtocolNumber:
		if len(p.payload) < 1 {
			return true
		}
		switch header.ICMPv6Type(p.payload[0]) {
		case header.ICMPv6RouterAdvert, header.ICMPv6RedirectMsg:
			return true
		case header.ICMPv6NeighborAdvert:
			if len(p.payload) < header.ICMPv6NeighborAdvertMinimumSize {
				return true
			}
			return e.isGatewayIPv6(header.NDPNeighborAdvert(p.payload[header.ICMPv6HeaderSize:]).TargetAddress())
		}
		return false
	case header.UDPProtocolNumber:
		return len(p.payload) < 2 || binary.BigEndian.Uint16(p.payload) == dhcpv6ServerPort
	}
	return false
}

// allNodesLinkAddress is the Ethernet address of the IPv6 all-nodes group.
var allNodesLinkAddress = header.EthernetAddressFromMulticastIPv6Address(header.IPv6AllNodesMulticastAddress)

// routerAdvertisement returns the gateway's Router Advertisement for the dst
// link address, or nil when the gateway has no IPv6 address.
func (e *Switch) routerAdvertisement(dst tcpip.LinkAddress) (*stack.PacketBuffer, error) {
	if e.gateway.IPv6() == "" {
		return nil, nil
	}
	// RFC 4861: Source Address MUST be the link-local address assigned to the interface from which this message is sent
	linkLocalAddr := tcpip.AddrFrom16Slice(
		net.ParseIP("fe80::1").To16(),
	)
	ndpOpts := header.NDPOptionsSerializer{
		header.NDPSourceLinkLayerAddressOption(e.gateway.LinkAddress()),
	}
	if subnetIPv6 := e.gateway.SubnetIPv6(); subnetIPv6 != "" {
		_, ipnet, err := net.ParseCIDR(subnetIPv6)
		if err == nil {
			prefixLen, _ := ipnet.Mask.Size()
			ndpOpts = append(
				ndpOpts,
				makePrefixInfo(
					uint8(prefixLen), //nolint:gosec
					ipnet.IP.To16(),
					86400,
					14400,
				),
			)
		}
	}
	return raBuf(
		e.gateway.LinkAddress(),
		dst,
		linkLocalAddr,
		routerLifetime,
		true,
		true,
		0,
		ndpOpts,
	)
}

// sendRouterAdvertisement sends the gateway's Router Advertisement to the dst
// link address. It does nothing when the gateway has no IPv6 address.
func (e *Switch) sendRouterAdvertisement(dst tcpip.LinkAddress) {
	routerAdvertisement, err := e.routerAdvertisement(dst)
	if err != nil {
		log.Error(err)
		return
	}
	if routerAdvertisement == nil {
		return
	}
	defer routerAdvertisement.DecRef()
	if err := e.tx(routerAdvertisement); err != nil {
		log.Error(err)
	}
}

// AdvertiseRouter sends an unsolicited Router Advertisement to all the
// connected guests every interval until ctx is done. It does nothing when the
// gateway has no IPv6 address.
func (e *Switch) AdvertiseRouter(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.sendRouterAdvertisement(allNodesLinkAddress)
		}
	}
}

func protocolImplementation(protocol types.Protocol) protocol {
	switch protocol {
	case types.QemuProtocol:
		return &qemuProtocol{}
	case types.BessProtocol:
		return &bessProtocol{}
	case types.VfkitProtocol:
		return &vfkitProtocol{}
	default:
		return &hyperkitProtocol{}
	}
}

func (e *Switch) SetNotificationSender(notificationSender *notification.NotificationSender) {
	e.notificationSender = notificationSender
}

// makePrefixInfo creates an NDP Prefix Information option per RFC 4861 section 4.6.2.
// Layout (30 bytes after type/length header):
//   - [0]:     Prefix Length (bits)
//   - [1]:     Flags: bit 7 = OnLink (L), bit 6 = Autonomous (A)
//   - [2:6]:   Valid Lifetime (seconds, big-endian)
//   - [6:10]:  Preferred Lifetime (seconds, big-endian)
//   - [10:14]: Reserved
//   - [14:30]: Prefix (16 bytes IPv6 address)
func makePrefixInfo(prefixLen uint8, prefix []byte, validLifetime, preferredLifetime uint32) header.NDPPrefixInformation {
	buf := [30]byte{}
	buf[0] = prefixLen
	buf[1] = 1 << 7 // OnLink=1
	if prefixLen == 64 {
		// SLAAC on Ethernet needs a /64 prefix (RFC 4862, RFC 2464).
		// Other lengths still get addresses through DHCPv6.
		buf[1] |= 1 << 6 // Autonomous=1
	}
	binary.BigEndian.PutUint32(buf[2:], validLifetime)
	binary.BigEndian.PutUint32(buf[6:], preferredLifetime)
	copy(buf[14:], prefix)
	return header.NDPPrefixInformation(buf[:])
}
