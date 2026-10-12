package virtualnetwork

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"

	"github.com/containers/gvisor-tap-vsock/pkg/notification"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcp"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcpv6"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dns"
	"github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/sniffer"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type VirtualNetwork struct {
	configuration  *types.Configuration
	stack          *stack.Stack
	networkSwitch  *tap.Switch
	portsForwarder *forwarder.PortsForwarder
	dnsServer      *dns.Server
	dhcpServer     *dhcp.Server
	apiToken       string // Bearer token for API authentication

	// dhcpv6Server serves DHCPv6. Nil when IPv6 is disabled.
	dhcpv6Server *dhcpv6.Server

	// stopRouterAdvertisements stops the periodic IPv6 Router
	// Advertisements. Nil when IPv6 is disabled.
	stopRouterAdvertisements context.CancelFunc
}

func (n *VirtualNetwork) SetNotificationSender(notificationSender *notification.NotificationSender) {
	n.networkSwitch.SetNotificationSender(notificationSender)
}

func (n *VirtualNetwork) SetAPIToken(token string) {
	n.apiToken = token
}

func New(configuration *types.Configuration) (*VirtualNetwork, error) {
	var endpoint stack.LinkEndpoint

	ipPool, err := tap.NewIPPool(configuration.Subnet)
	if err != nil {
		return nil, fmt.Errorf("cannot parse subnet CIDR: %w", err)
	}
	if err := ipPool.Reserve(configuration.GatewayIP, configuration.GatewayMacAddress); err != nil {
		return nil, fmt.Errorf("cannot reserve gateway IP: %w", err)
	}
	for ip, mac := range configuration.DHCPStaticLeases {
		if err := ipPool.Reserve(ip, mac); err != nil {
			return nil, fmt.Errorf("cannot reserve static lease IP %s: %w", ip, err)
		}
	}

	var ipv6Pool *tap.IPPool
	if configuration.EnableIPv6 {
		ipv6Pool, err = newIPv6Pool(configuration)
		if err != nil {
			return nil, err
		}
	}

	mtu := configuration.MTU
	if mtu < 0 || mtu > math.MaxInt32 {
		return nil, errors.New("mtu is out of range")
	}
	if configuration.EnableIPv6 && mtu < header.IPv6MinimumMTU {
		// RFC 8200 Section 5. The switch would otherwise advertise a router
		// whose stack cannot send IPv6.
		return nil, fmt.Errorf("IPv6 needs an MTU of at least %d, got %d", header.IPv6MinimumMTU, mtu)
	}
	// IPv6 is opt-in: only advertise the IPv6 gateway/subnet to the link
	// endpoint (and therefore the switch's Router Advertisement path) when
	// IPv6 is enabled. Otherwise the switch would answer Router Solicitations
	// with RAs for a prefix that has no gateway address, DHCPv6, or DNS,
	// leaving the guest with a broken, unreachable IPv6 stack.
	gatewayIPv6, subnetIPv6 := "", ""
	if configuration.EnableIPv6 {
		gatewayIPv6 = configuration.GatewayIPv6
		subnetIPv6 = configuration.SubnetIPv6
	}
	tapEndpoint, err := tap.NewLinkEndpoint(configuration.Debug, uint32(mtu), configuration.GatewayMacAddress, configuration.GatewayIP, gatewayIPv6, subnetIPv6, configuration.GatewayVirtualIPs)
	if err != nil {
		return nil, fmt.Errorf("cannot create tap endpoint: %w", err)
	}
	networkSwitch := tap.NewSwitch(configuration.Debug)
	tapEndpoint.Connect(networkSwitch)
	networkSwitch.Connect(tapEndpoint)

	if configuration.CaptureFile != "" {
		_ = os.Remove(configuration.CaptureFile)
		fd, err := os.Create(configuration.CaptureFile)
		if err != nil {
			return nil, fmt.Errorf("cannot create capture file: %w", err)
		}
		endpoint, err = sniffer.NewWithWriter(tapEndpoint, fd, math.MaxUint32)
		if err != nil {
			return nil, fmt.Errorf("cannot create sniffer: %w", err)
		}
	} else {
		endpoint = tapEndpoint
	}
	stack, err := createStack(configuration, endpoint)
	if err != nil {
		return nil, fmt.Errorf("cannot create network stack: %w", err)
	}

	portsForwarder, dnsServer, dhcpServer, err := addServices(configuration, stack, ipPool)
	if err != nil {
		return nil, fmt.Errorf("cannot add network services: %w", err)
	}

	var dhcpv6Server *dhcpv6.Server
	if configuration.EnableIPv6 {
		dhcpv6Server, err = createDHCPv6Server(configuration, stack, ipv6Pool)
		if err != nil {
			return nil, fmt.Errorf("cannot add DHCPv6 service: %w", err)
		}
	}

	var stopRouterAdvertisements context.CancelFunc
	if configuration.EnableIPv6 {
		var ctx context.Context
		ctx, stopRouterAdvertisements = context.WithCancel(context.Background())
		go networkSwitch.AdvertiseRouter(ctx, tap.RouterAdvertisementInterval)
	}

	return &VirtualNetwork{
		configuration:            configuration,
		stack:                    stack,
		networkSwitch:            networkSwitch,
		portsForwarder:           portsForwarder,
		dnsServer:                dnsServer,
		dhcpServer:               dhcpServer,
		dhcpv6Server:             dhcpv6Server,
		stopRouterAdvertisements: stopRouterAdvertisements,
	}, nil
}

func (n *VirtualNetwork) Close() error {
	if n.stopRouterAdvertisements != nil {
		n.stopRouterAdvertisements()
	}
	return n.portsForwarder.Close()
}

func (n *VirtualNetwork) BytesSent() uint64 {
	if n.networkSwitch == nil {
		return 0
	}
	return n.networkSwitch.Sent
}

func (n *VirtualNetwork) BytesReceived() uint64 {
	if n.networkSwitch == nil {
		return 0
	}
	return n.networkSwitch.Received
}

func createStack(configuration *types.Configuration, endpoint stack.LinkEndpoint) (*stack.Stack, error) {
	networkProtocols := []stack.NetworkProtocolFactory{
		ipv4.NewProtocol,
		arp.NewProtocol,
	}
	transportProtocols := []stack.TransportProtocolFactory{
		tcp.NewProtocol,
		udp.NewProtocol,
		icmp.NewProtocol4,
	}
	// Only register IPv6 when it is enabled. The NIC is promiscuous, so with
	// the protocol registered gvisor would accept IPv6 packets for any
	// destination and hand them to the TCP/UDP forwarders even without an
	// IPv6 address or route.
	if configuration.EnableIPv6 {
		networkProtocols = append(networkProtocols, ipv6.NewProtocol)
		transportProtocols = append(transportProtocols, icmp.NewProtocol6)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   networkProtocols,
		TransportProtocols: transportProtocols,
		Clock:              newClock(),
	})

	if err := s.CreateNIC(1, endpoint); err != nil {
		return nil, errors.New(err.String())
	}

	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4Slice(net.ParseIP(configuration.GatewayIP).To4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, errors.New(err.String())
	}
	if configuration.EnableIPv6 {
		gatewayIPv6 := net.ParseIP(configuration.GatewayIPv6)
		if gatewayIPv6 == nil {
			return nil, fmt.Errorf("cannot parse gateway IPv6 address: %q", configuration.GatewayIPv6)
		}

		// Derive the prefix length from the configured IPv6 subnet so the
		// stack's on-link prefix matches the advertised/route prefix. Fall
		// back to /64 when the subnet is unset or unparseable.
		prefixLenIPv6 := 64
		if _, ipnet, err := net.ParseCIDR(configuration.SubnetIPv6); err == nil {
			prefixLenIPv6, _ = ipnet.Mask.Size()
		}

		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol: ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom16Slice(gatewayIPv6.To16()),
				PrefixLen: prefixLenIPv6,
			},
		}, stack.AddressProperties{}); err != nil {
			return nil, errors.New(err.String())
		}
	}

	s.SetSpoofing(1, true)
	s.SetPromiscuousMode(1, true)

	_, parsedSubnet, err := net.ParseCIDR(configuration.Subnet)
	if err != nil {
		return nil, fmt.Errorf("cannot parse cidr: %w", err)
	}

	subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(parsedSubnet.IP), tcpip.MaskFromBytes(parsedSubnet.Mask))
	if err != nil {
		return nil, fmt.Errorf("cannot parse subnet: %w", err)
	}

	routes := []tcpip.Route{
		{
			Destination: subnet,
			Gateway:     tcpip.Address{},
			NIC:         1,
		},
	}

	if configuration.EnableIPv6 {
		_, parsedSubnetIPv6, err := net.ParseCIDR(configuration.SubnetIPv6)
		if err != nil {
			return nil, fmt.Errorf("cannot parse IPv6 cidr: %w", err)
		}
		subnetIPv6, err := tcpip.NewSubnet(tcpip.AddrFromSlice(parsedSubnetIPv6.IP), tcpip.MaskFromBytes(parsedSubnetIPv6.Mask))
		if err != nil {
			return nil, fmt.Errorf("cannot parse IPv6 subnet: %w", err)
		}
		routes = append(routes, tcpip.Route{
			Destination: subnetIPv6,
			Gateway:     tcpip.Address{},
			NIC:         1,
		})
	}

	s.SetRouteTable(routes)

	return s, nil
}
