package virtualnetwork

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/require"
)

// An invalid policy must be reported before New replaces the capture file.
func TestNewInvalidOutboundAllowKeepsCaptureFile(t *testing.T) {
	capture := filepath.Join(t.TempDir(), "capture.pcap")
	require.NoError(t, os.WriteFile(capture, []byte("previous capture"), 0o600))

	_, err := New(&types.Configuration{
		CaptureFile:       capture,
		MTU:               1500,
		Subnet:            "192.168.127.0/24",
		GatewayIP:         "192.168.127.1",
		GatewayMacAddress: "5a:94:ef:e4:0c:dd",
		OutboundAllow:     []string{"("},
	})
	require.ErrorContains(t, err, `invalid outboundAllow pattern "("`)

	content, err := os.ReadFile(capture)
	require.NoError(t, err)
	require.Equal(t, "previous capture", string(content))
}
