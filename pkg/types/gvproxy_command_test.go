package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToCmdlineWithoutConfigFile(t *testing.T) {
	command := NewGvproxyCommand()
	command.AddEndpoint("unix:///tmp/network.sock")
	command.AddServiceEndpoint("unix:///tmp/services.sock")
	command.Debug = true
	command.AddQemuSocket("tcp://0.0.0.0:1234")
	command.PidFile = "~/gv-pidfile.txt"
	command.LogFile = "~/gv.log"
	command.AddForwardUser("demouser")

	require.Equal(t, []string{
		"-listen", "unix:///tmp/network.sock",
		"-services", "unix:///tmp/services.sock",
		"-debug",
		"-mtu", "1500",
		"-ssh-port", "2222",
		"-listen-qemu", "tcp://0.0.0.0:1234",
		"-forward-user", "demouser",
		"-pid-file", "~/gv-pidfile.txt",
		"-log-file", "~/gv.log",
	}, command.ToCmdline())
}

func TestToCmdlineWithConfigFile(t *testing.T) {
	command := NewGvproxyCommand()
	command.ConfigFile = "/tmp/gvproxy.yaml"
	command.AddServiceEndpoint("tcp://127.0.0.1:5555")
	command.AddVfkitSocket("unixgram:///tmp/vfkit.sock")
	command.PidFile = "/tmp/gvproxy.pid"

	// -config comes first, and -ssh-port is left out: gvproxy ignores it
	// when a config file is used and warns about it.
	require.Equal(t, []string{
		"-config", "/tmp/gvproxy.yaml",
		"-services", "tcp://127.0.0.1:5555",
		"-mtu", "1500",
		"-listen-vfkit", "unixgram:///tmp/vfkit.sock",
		"-pid-file", "/tmp/gvproxy.pid",
	}, command.ToCmdline())
}

func TestToCmdlineWithConfigFileZeroMTU(t *testing.T) {
	command := NewGvproxyCommand()
	command.ConfigFile = "/tmp/gvproxy.yaml"
	command.MTU = 0

	// MTU 0 leaves the config file's stack.mtu in effect.
	require.Equal(t, []string{"-config", "/tmp/gvproxy.yaml"}, command.ToCmdline())
}

func TestGvproxyCommandEnableIPv6(t *testing.T) {
	t.Run("omits -enable-ipv6 by default", func(t *testing.T) {
		cmd := NewGvproxyCommand()
		require.NotContains(t, cmd.ToCmdline(), "-enable-ipv6")
	})

	t.Run("emits -enable-ipv6 when enabled", func(t *testing.T) {
		cmd := NewGvproxyCommand()
		cmd.EnableIPv6 = true
		require.Contains(t, cmd.ToCmdline(), "-enable-ipv6")
	})
}
