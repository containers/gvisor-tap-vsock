package virtualnetwork

import (
	"fmt"
	"net"
	"testing"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/require"
)

// freePorts returns a TCP and a UDP port on 127.0.0.1 that are free now.
func freePorts(t *testing.T) (int, int) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer udp.Close()
	return tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port
}

func testConfiguration(tcpPort, udpPort int, outboundAllow ...string) *types.Configuration {
	return &types.Configuration{
		Subnet:            "192.168.127.0/24",
		GatewayIP:         "192.168.127.1",
		GatewayMacAddress: "5a:94:ef:e4:0c:dd",
		MTU:               1500,
		Forwards: map[string]string{
			fmt.Sprintf("127.0.0.1:%d", tcpPort):     "192.168.127.2:22",
			fmt.Sprintf("udp:127.0.0.1:%d", udpPort): "192.168.127.2:53",
		},
		OutboundAllow: outboundAllow,
	}
}

// A failed New releases the host ports its forwards opened, so the caller,
// which gets no VirtualNetwork to close, can retry with the same ports.
func TestNewReleasesForwardsOnFailure(t *testing.T) {
	tcpPort, udpPort := freePorts(t)

	_, err := New(testConfiguration(tcpPort, udpPort, "["))
	require.ErrorContains(t, err, "invalid outboundAllow pattern")

	vn, err := New(testConfiguration(tcpPort, udpPort, `^example\.com$`))
	require.NoError(t, err)
	require.NoError(t, vn.Close())
}

// If one forward cannot be opened, the forwards opened before it are closed.
// Forwards are opened in map order, so the failing one is sometimes first
// and nothing is open yet; repeating makes that case unlikely every time.
func TestNewReleasesForwardsWhenAForwardFails(t *testing.T) {
	for i := 0; i < 5; i++ {
		tcpPort, udpPort := freePorts(t)
		busy, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)

		config := testConfiguration(tcpPort, udpPort)
		config.Forwards[busy.Addr().String()] = "192.168.127.2:80"
		_, err = New(config)
		require.Error(t, err)

		vn, err := New(testConfiguration(tcpPort, udpPort))
		require.NoError(t, err)
		require.NoError(t, vn.Close())
		busy.Close()
	}
}
