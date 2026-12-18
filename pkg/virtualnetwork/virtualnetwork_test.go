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
