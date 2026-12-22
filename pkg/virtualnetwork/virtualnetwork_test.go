package virtualnetwork

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
)

func TestNewRejectsSmallMTUWithIPv6(t *testing.T) {
	for _, tt := range []struct {
		mtu        int
		enableIPv6 bool
		ok         bool
	}{
		// IPv6 requires a link MTU of at least 1280 (RFC 8200 Section 5).
		{1279, true, false},
		{1280, true, true},
		{576, false, true},
	} {
		configuration := &types.Configuration{
			MTU:               tt.mtu,
			Subnet:            "192.168.127.0/24",
			GatewayIP:         "192.168.127.1",
			GatewayMacAddress: "5a:94:ef:e4:0c:dd",
			EnableIPv6:        tt.enableIPv6,
		}
		if tt.enableIPv6 {
			configuration.GatewayIPv6 = "fd00::1"
			configuration.SubnetIPv6 = "fd00::/64"
		}
		vn, err := New(configuration)
		if !tt.ok {
			require.ErrorContains(t, err, "MTU of at least 1280", "MTU %d", tt.mtu)
			continue
		}
		require.NoError(t, err, "MTU %d", tt.mtu)
		require.NoError(t, vn.Close())
	}
}

func TestCreateStackIPv6Protocols(t *testing.T) {
	for _, enableIPv6 := range []bool{false, true} {
		configuration := &types.Configuration{
			Subnet:     "192.168.127.0/24",
			GatewayIP:  "192.168.127.1",
			EnableIPv6: enableIPv6,
		}
		if enableIPv6 {
			configuration.GatewayIPv6 = "fd00::1"
			configuration.SubnetIPv6 = "fd00::/64"
		}
		endpoint, err := tap.NewLinkEndpoint(false, 1500, "5a:94:ef:e4:0c:dd", configuration.GatewayIP, configuration.GatewayIPv6, configuration.SubnetIPv6, nil)
		require.NoError(t, err)
		s, err := createStack(configuration, endpoint)
		require.NoError(t, err)

		// Without IPv6 the stack must not parse IPv6 frames at all, so a
		// guest cannot reach the TCP/UDP forwarders over IPv6.
		assert.Equal(t, enableIPv6, s.CheckNetworkProtocol(ipv6.ProtocolNumber), "IPv6 registered with EnableIPv6=%v", enableIPv6)
		assert.Equal(t, enableIPv6, s.TransportProtocolInstance(icmp.ProtocolNumber6) != nil, "ICMPv6 registered with EnableIPv6=%v", enableIPv6)
		s.Close()
	}
}

func TestDHCPv6LeasesEndpoint(t *testing.T) {
	for _, enableIPv6 := range []bool{false, true} {
		configuration := &types.Configuration{
			MTU:               1500,
			Subnet:            "192.168.127.0/24",
			GatewayIP:         "192.168.127.1",
			GatewayMacAddress: "5a:94:ef:e4:0c:dd",
			EnableIPv6:        enableIPv6,
		}
		if enableIPv6 {
			configuration.GatewayIPv6 = "fd00::1"
			configuration.SubnetIPv6 = "fd00::/64"
		}
		vn, err := New(configuration)
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		vn.ServicesMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/services/dhcpv6/leases", nil))
		if !enableIPv6 {
			assert.Equal(t, http.StatusNotFound, rec.Code, "DHCPv6 leases served with IPv6 disabled")
		} else {
			require.Equal(t, http.StatusOK, rec.Code)
			assert.JSONEq(t, `{"fd00::1": "gateway"}`, rec.Body.String())
		}
		require.NoError(t, vn.Close())
	}
}

func TestNewValidatesIPv6Subnet(t *testing.T) {
	for _, tt := range []struct {
		subnet, gateway string
		err             string
	}{
		// The pool hands out the addresses after fd00::, so with the
		// gateway at fd00::1 nothing is left for a guest.
		{"fd00::/127", "fd00::1", "no address left for a guest"},
		{"fd00::/127", "fd00::", ""},
		{"fd00::/126", "fd00::1", ""},
		{"fd00::/64", "fd12::1", "is not in IPv6 subnet"},
		// The gateway advertises itself from fe80::1, which must not be
		// handed out to a guest.
		{"fe80::/64", "fe80::2", "overlaps the link-local"},
		{"fe00::/7", "fe00::1", "overlaps the link-local"},
	} {
		t.Run(tt.subnet+" "+tt.gateway, func(t *testing.T) {
			vn, err := New(&types.Configuration{
				MTU:               1500,
				Subnet:            "192.168.127.0/24",
				GatewayIP:         "192.168.127.1",
				GatewayMacAddress: "5a:94:ef:e4:0c:dd",
				EnableIPv6:        true,
				GatewayIPv6:       tt.gateway,
				SubnetIPv6:        tt.subnet,
			})
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			require.NoError(t, vn.Close())
		})
	}
}
