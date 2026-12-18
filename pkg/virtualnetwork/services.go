package virtualnetwork

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcp"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcpv6"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dns"
	"github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func addServices(configuration *types.Configuration, s *stack.Stack, ipPool *tap.IPPool) (*forwarder.PortsForwarder, *dns.Server, *dhcp.Server, error) {
	var natLock sync.Mutex
	translation := parseNATTable(configuration)

	tcpForwarder := forwarder.TCP(s, translation, &natLock, configuration.Ec2MetadataAccess,
		configuration.TCPMaxInFlight, time.Duration(configuration.TCPConnectTimeout)*time.Second)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := forwarder.UDP(s, translation, &natLock, configuration.Ec2MetadataAccess)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	icmpForwarder := forwarder.ICMP(s, translation, &natLock)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
	if configuration.EnableIPv6 {
		gatewayIPv6 := tcpip.AddrFrom16Slice(net.ParseIP(configuration.GatewayIPv6).To16())
		s.SetTransportProtocolHandler(icmp.ProtocolNumber6, forwarder.ICMPv6(gatewayIPv6))
	}

	portsForwarder, err := createPortsForwarder(configuration, s)
	if err != nil {
		return nil, nil, nil, err
	}

	dnsServer, err := createDNSServer(configuration, s)
	if err != nil {
		return nil, nil, nil, err
	}

	dhcpServer, err := createDHCPServer(configuration, s, ipPool)
	if err != nil {
		return nil, nil, nil, err
	}

	return portsForwarder, dnsServer, dhcpServer, nil
}

func parseNATTable(configuration *types.Configuration) map[tcpip.Address]tcpip.Address {
	translation := make(map[tcpip.Address]tcpip.Address)
	for source, destination := range configuration.NAT {
		translation[tcpip.AddrFrom4Slice(net.ParseIP(source).To4())] = tcpip.AddrFrom4Slice(net.ParseIP(destination).To4())
	}
	return translation
}

func createDNSServer(configuration *types.Configuration, s *stack.Stack) (*dns.Server, error) {
	udpConn, err := gonet.DialUDP(s, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP(configuration.GatewayIP).To4()),
		Port: uint16(53),
	}, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}

	tcpLn, err := gonet.ListenTCP(s, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP(configuration.GatewayIP).To4()),
		Port: uint16(53),
	}, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}

	server, err := dns.New(udpConn, tcpLn, configuration.DNS)
	if err != nil {
		return nil, err
	}

	go func() {
		if err := server.Serve(); err != nil {
			log.Error(err)
		}
	}()
	go func() {
		if err := server.ServeTCP(); err != nil {
			log.Error(err)
		}
	}()

	if configuration.EnableIPv6 && configuration.GatewayIPv6 != "" {
		gatewayIPv6 := net.ParseIP(configuration.GatewayIPv6)
		if gatewayIPv6 != nil {
			// The IPv6 listeners share the zones of the IPv4 server, so
			// zones added through the services API are served on both
			// families.
			udpConn6, err := gonet.DialUDP(s, &tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom16Slice(gatewayIPv6.To16()),
				Port: uint16(53),
			}, nil, ipv6.ProtocolNumber)
			if err != nil {
				log.Warnf("dns: failed to bind IPv6 UDP on %s: %v", gatewayIPv6, err)
			} else {
				server6 := server.WithConns(udpConn6, nil)
				go func() {
					if err := server6.Serve(); err != nil {
						log.Error(err)
					}
				}()
				log.Infof("dns: listening on [%s]:53 (IPv6 UDP)", gatewayIPv6)
			}

			tcpLn6, err := gonet.ListenTCP(s, tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom16Slice(gatewayIPv6.To16()),
				Port: uint16(53),
			}, ipv6.ProtocolNumber)
			if err != nil {
				log.Warnf("dns: failed to bind IPv6 TCP on %s: %v", gatewayIPv6, err)
			} else {
				server6tcp := server.WithConns(nil, tcpLn6)
				go func() {
					if err := server6tcp.ServeTCP(); err != nil {
						log.Error(err)
					}
				}()
				log.Infof("dns: listening on [%s]:53 (IPv6 TCP)", gatewayIPv6)
			}
		}
	}

	return server, nil
}

func createDHCPServer(configuration *types.Configuration, s *stack.Stack, ipPool *tap.IPPool) (*dhcp.Server, error) {
	server, err := dhcp.New(configuration, s, ipPool)
	if err != nil {
		return nil, err
	}
	go func() {
		log.Error(server.Serve())
	}()
	return server, nil
}

func createPortsForwarder(configuration *types.Configuration, s *stack.Stack) (*forwarder.PortsForwarder, error) {
	portsForwarder := forwarder.NewPortsForwarder(s)
	for local, remote := range configuration.Forwards {
		if after, ok := strings.CutPrefix(local, "udp:"); ok {
			if err := portsForwarder.Expose(types.UDP, after, remote); err != nil {
				return nil, err
			}
		} else {
			if err := portsForwarder.Expose(types.TCP, local, remote); err != nil {
				return nil, err
			}
		}
	}
	return portsForwarder, nil
}

// createDHCPv6Server starts the DHCPv6 server, which hands out addresses
// from the IPv6 subnet. Only called when IPv6 is enabled.
func createDHCPv6Server(configuration *types.Configuration, s *stack.Stack) (*dhcpv6.Server, error) {
	ipv6Pool, err := tap.NewIPPool(configuration.SubnetIPv6)
	if err != nil {
		return nil, fmt.Errorf("cannot parse IPv6 subnet cidr: %w", err)
	}
	if err := ipv6Pool.Reserve(configuration.GatewayIPv6, "gateway"); err != nil {
		return nil, fmt.Errorf("cannot reserve gateway IPv6 IP: %w", err)
	}

	server, err := dhcpv6.New(configuration, s, ipv6Pool)
	if err != nil {
		return nil, err
	}
	go func() {
		log.Error(server.Serve())
	}()
	return server, nil
}
