package forwarder

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestIsMetadataAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"169.254.169.254": true,
		"169.254.0.1":     true,
		"fd00:ec2::254":   true,
		"192.168.127.254": false,
		"fd00::1":         false,
		"fd00:ec2::1":     false,
		"2001:db8::254":   false,
	} {
		assert.Equal(t, want, isMetadataAddress(tcpip.AddrFromSlice(normalize(net.ParseIP(addr)))), addr)
	}
}

func normalize(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}
