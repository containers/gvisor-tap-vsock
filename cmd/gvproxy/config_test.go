package main

import (
	"flag"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "gopkg.in/yaml.v3"
)

func TestIPAddressConversions(t *testing.T) {
	t.Parallel()
	cases := [][]string{
		{"192.168.127.1/24", "192.168.127.1", "192.168.127.254", "192.168.127.2"},
		{"10.10.0.0/16", "10.10.0.1", "10.10.255.254", "10.10.0.2"},
		{"172.16.16.16/12", "172.16.0.1", "172.31.255.254", "172.16.0.2"},
		{"fc00::fff/64", "fc00::1", "fc00::ffff:ffff:ffff:fffe", "fc00::2"},
	}
	for _, v := range cases {
		naddr, _ := netip.ParsePrefix(v[0])

		fuaddr, err := getFirstUsableIPFromSubnet(naddr)
		require.NoError(t, err, "getFirstUsableIPFromSubnet returns error for \"%s\" -> \"%s\"", v[0], fuaddr)

		luaddr, err := getLastUsableIPFromSubnet(naddr)
		require.NoError(t, err, "getLastUsableIPFromSubnet returns error for \"%s\" -> \"%s\"", v[0], luaddr)

		nextIP, err := getNextUsableIPFromSubnet(naddr, fuaddr)
		require.NoError(t, err, "getNextUsableIPFromSubnet returns error for \"%s\" -> \"%s\"", v[0], nextIP)

		assert.Equal(t, v[1], fuaddr.String(), "getFirstUsableIPFromSubnet returns wrong result: expects \"%s\", got \"%s\"", v[1], fuaddr)
		assert.Equal(t, v[2], luaddr.String(), "getLastUsableIPFromSubnet returns wrong result: expects \"%s\", got \"%s\"", v[2], luaddr)
		assert.Equal(t, v[3], nextIP.String(), "getNextUsableIPFromSubnet returns wrong result: expects \"%s\", got \"%s\"", v[3], nextIP)
	}
}

func TestConfigInit(t *testing.T) {
	t.Parallel()
	for _, v := range getCaseDataConfig() {
		var cnf GvproxyConfig
		var args GvproxyArgs

		flagSet := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

		_, errArgParse := GvproxyArgParse(flagSet, &args, v.Args)
		require.NoError(t, errArgParse, "%s: failed toFparse command line arguments", v.CaseName)

		// Read config
		errUnmarshal := yaml.Unmarshal([]byte(v.InputConfig), &cnf)
		require.NoError(t, errUnmarshal, "%s: failed to parse config file", v.CaseName)

		_, errConfig := GvproxyConfigure(&cnf, &args, "testing")
		if v.ErrorPrefix != "" {
			require.ErrorContains(t, errConfig, v.ErrorPrefix, "%s: wrong config error", v.CaseName)
		} else {
			require.NoError(t, errConfig, "%s: unexpected config error", v.CaseName)
		}

		// Ignore os-specific things while testing
		if len(cnf.Listen) == 1 && slices.Contains(getCaseDataPossibleDefaultListen(), cnf.Listen[0]) {
			cnf.Listen[0] = "default"
		}
		cnf.Stack.DNSSearchDomains = nil

		// #nosec G117 -- cnf.APITokenFile contains path to token file, not the token itself
		result, errMarshal := yaml.Marshal(cnf)
		require.NoErrorf(t, errMarshal, "%s: unmarshallable config", v.CaseName)

		assert.YAMLEq(t, v.ResultConfig, string(result), "%s: mismatch between generated and expected config", v.CaseName)
	}
}

// TestConfigureIPv6 is not parallel with the other tests: GvproxyConfigure
// sets the process-wide log level, which TestConfigInit checks.
func TestConfigureIPv6(t *testing.T) {
	t.Run("disabled by default leaves IPv6 fields empty", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
		assert.False(t, cnf.Stack.EnableIPv6, "EnableIPv6 must default to false")
		assert.Empty(t, cnf.Stack.GatewayIPv6, "GatewayIPv6 must stay empty when IPv6 is disabled")
		assert.Empty(t, cnf.Stack.SubnetIPv6, "SubnetIPv6 must stay empty when IPv6 is disabled")
	})

	t.Run("enabled fills defaults", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
		assert.True(t, cnf.Stack.EnableIPv6)
		assert.Equal(t, "fd00::1", cnf.Stack.GatewayIPv6)
		assert.Equal(t, "fd00::/64", cnf.Stack.SubnetIPv6)
	})

	t.Run("invalid IPv6 subnet is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "not-a-cidr"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "failed to parse IPv6 subnet")
	})

	t.Run("invalid IPv6 gateway is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, gatewayIPv6: "not-an-ip"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "failed to parse IPv6 gateway")
	})

	t.Run("gateway defaults to the first address of the subnet", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "fd12:3456::/64"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
		assert.Equal(t, "fd12:3456::1", cnf.Stack.GatewayIPv6)
		assert.Equal(t, "fd12:3456::/64", cnf.Stack.SubnetIPv6)
	})

	t.Run("gateway from the config file defaults the same way", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		cnf.Stack.EnableIPv6 = true
		cnf.Stack.SubnetIPv6 = "fd12:3456::/64"
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
		assert.Equal(t, "fd12:3456::1", cnf.Stack.GatewayIPv6)
	})

	t.Run("gateway outside the subnet is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, gatewayIPv6: "fd00::1", subnetIPv6: "fd12:3456::/64"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "is not in IPv6 subnet")
	})

	t.Run("gateway defaults in a small subnet", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "fd00::/126"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
		assert.Equal(t, "fd00::1", cnf.Stack.GatewayIPv6)
	})

	t.Run("subnet without room for a gateway is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "fd00::/128"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "IPv6 subnet too small")
	})

	t.Run("subnet without room for a guest after the gateway is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "fd00::/127"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "no address left for a guest")
	})

	t.Run("subnet with one guest address besides the gateway is accepted", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, subnetIPv6: "fd00::/127", gatewayIPv6: "fd00::"}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
	})

	t.Run("MTU below the IPv6 minimum is rejected", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, enableIPv6: true, mtu: 1279}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.ErrorContains(t, err, "MTU of at least 1280")
	})

	t.Run("small MTU is fine without IPv6", func(t *testing.T) {
		t.Parallel()
		cnf := GvproxyConfig{}
		args := GvproxyArgs{subnet: "192.168.127.0/24", sshPort: 2222, mtu: 1000}
		_, err := GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err)
	})
}

func getCaseDataPossibleDefaultListen() []string {
	return []string{
		"unix:///var/run/gvproxy/default.sock",
		"unix:\\\\\\.\\pipe\\gvproxy\\default_sock",
	}
}

// Data for test cases
type caseDataConfig struct {
	CaseName     string
	Args         []string
	InputConfig  string
	ResultConfig string
	ErrorPrefix  string
}

func getCaseDataConfig() []caseDataConfig {
	return []caseDataConfig{
		{
			CaseName:    "Legacy with no args",
			Args:        []string{},
			InputConfig: "",
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
		},
		{
			CaseName: "Legacy with no args and no gatewayIP/deviceIP/hostIP",
			Args:     []string{},
			InputConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
		},
		{
			CaseName:    "Legacy from README: qemu tcp",
			Args:        []string{"-listen", "unix:///tmp/network.sock", "-listen-qemu", "tcp://0.0.0.0:1234"},
			InputConfig: "",
			ResultConfig: `listen:
    - unix:///tmp/network.sock
log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    qemu: tcp://0.0.0.0:1234
`,
		},
		{
			CaseName:    "Legacy from README: qemu unix",
			Args:        []string{"-debug", "-listen", "unix:///tmp/network.sock", "-listen-qemu", "unix:///tmp/qemu.sock"},
			InputConfig: "",
			ResultConfig: `listen:
    - unix:///tmp/network.sock
log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    qemu: unix:///tmp/qemu.sock
`,
		},
		{
			CaseName:    "Legacy from README: UML",
			Args:        []string{"-debug", "-listen", "unix:///tmp/network.sock", "-listen-bess", "unixpacket:///tmp/bess.sock"},
			InputConfig: "",
			ResultConfig: `listen:
    - unix:///tmp/network.sock
log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    bess: unixpacket:///tmp/bess.sock
`,
		},
		{
			CaseName:    "Legacy from README: VFKit",
			Args:        []string{"-debug", "-listen", "unix:///tmp/network.sock", "--listen-vfkit", "unixgram:///tmp/vfkit.sock"},
			InputConfig: "",
			ResultConfig: `listen:
    - unix:///tmp/network.sock
log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    vfkit: unixgram:///tmp/vfkit.sock
`,
		},
		{
			CaseName:    "Legacy from README: vsock",
			Args:        []string{"-debug", "-listen", "unix:///tmp/network.sock", "-listen-qemu", "unix:///tmp/qemu.sock"},
			InputConfig: "",
			ResultConfig: `listen:
    - unix:///tmp/network.sock
log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    qemu: unix:///tmp/qemu.sock
`,
		},
		{
			CaseName:    "config: empty config",
			Args:        []string{"-config", "config.yaml"},
			InputConfig: ``,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
`,
		},
		{
			CaseName: "config: listen, loglevel, qemu",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `listen:
    - unix:///var/run/gvproxy/domain-2.sock
log-level: warning
interfaces:
    qemu: unix:///tmp/qemu.sock`,
			ResultConfig: `listen:
    - unix:///var/run/gvproxy/domain-2.sock
log-level: warning
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
interfaces:
    qemu: unix:///tmp/qemu.sock
`,
		},
		{
			CaseName: "config: stack changes: auto addresses from subnet",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `listen:
    - unix:///var/run/gvproxy/domain-2.sock
log-level: warning
stack:
    mtu: 1480
    subnet: 10.0.0.0/16
    gatewayMacAddress: 10:11:11:11:11:00
`,
			ResultConfig: `listen:
    - unix:///var/run/gvproxy/domain-2.sock
log-level: warning
stack:
    mtu: 1480
    subnet: 10.0.0.0/16
    gatewayIP: 10.0.0.1
    deviceIP: 10.0.0.2
    hostIP: 10.0.255.254
    gatewayMacAddress: "10:11:11:11:11:00"
    nat:
        10.0.255.254: 127.0.0.1
    gatewayVirtualIPs:
        - 10.0.255.254
`,
		},
		{
			CaseName: "config: stack changes: dhcpStaticLeases",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `stack:
    subnet: 10.0.0.0/16
    dhcpStaticLeases:
        10.0.0.2: "10:11:11:11:11:02"
        10.0.0.3: "10:11:11:11:11:03"
        10.0.0.100: "10:11:11:11:11:dd"
`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 10.0.0.0/16
    gatewayIP: 10.0.0.1
    deviceIP: 10.0.0.2
    hostIP: 10.0.255.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        10.0.255.254: 127.0.0.1
    gatewayVirtualIPs:
        - 10.0.255.254
    dhcpStaticLeases:
        10.0.0.2: "10:11:11:11:11:02"
        10.0.0.3: "10:11:11:11:11:03"
        10.0.0.100: 10:11:11:11:11:dd
`,
		},
		{
			CaseName: "config: stack changes: tcp forwards",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `stack:
    subnet: 10.0.0.0/16
    forwards:
        127.0.0.1:59022: 192.168.127.2:22
        127.0.0.1:59080: 192.168.127.2:80
        127.0.0.1:59443: 192.168.127.2:443
`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 10.0.0.0/16
    gatewayIP: 10.0.0.1
    deviceIP: 10.0.0.2
    hostIP: 10.0.255.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    forwards:
        127.0.0.1:59022: 192.168.127.2:22
        127.0.0.1:59080: 192.168.127.2:80
        127.0.0.1:59443: 192.168.127.2:443
    nat:
        10.0.255.254: 127.0.0.1
    gatewayVirtualIPs:
        - 10.0.255.254
`,
		},
		{
			CaseName: "config: ssh forwards fails on identity file missing",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `stack:
    subnet: 10.0.0.0/16
forwards:
    - socket: ???
      dest: ???
      user: ???
      identity: ???
`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 10.0.0.0/16
    gatewayIP: 10.0.0.1
    deviceIP: 10.0.0.2
    hostIP: 10.0.255.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        10.0.255.254: 127.0.0.1
    gatewayVirtualIPs:
        - 10.0.255.254
forwards:
    - socket: ???
      dest: ???
      user: ???
      identity: ???
`,
			ErrorPrefix: "identity file",
		},
		{
			CaseName:    "debug check #1",
			Args:        []string{"-config", "config.yaml"},
			InputConfig: `log-level: debug`,
			ResultConfig: `log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
`,
		},
		{
			CaseName:    "debug check #2",
			Args:        []string{"-debug", "-config", "config.yaml"},
			InputConfig: `log-level: error`,
			ResultConfig: `log-level: debug
stack:
    debug: true
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
`,
		},
		{
			CaseName:    "debug check #3",
			Args:        []string{"-debug", "-pcap", "capture.pcap"},
			InputConfig: "",
			ResultConfig: `log-level: debug
stack:
    debug: true
    capture-file: capture.pcap
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
		},
		{
			CaseName:    "Legacy: stdio",
			Args:        []string{"-listen-stdio", "accept"},
			InputConfig: "",
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
interfaces:
    stdio: accept
`,
		},
		{
			CaseName: "config: stdio",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `interfaces:
    stdio: accept`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
interfaces:
    stdio: accept
`,
		},
		{
			CaseName: "config: tcp forwarder settings",
			Args:     []string{"-config", "config.yaml"},
			InputConfig: `stack:
    tcpMaxInFlight: 500
    tcpConnectTimeout: 10
`,
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    tcpMaxInFlight: 500
    tcpConnectTimeout: 10
`,
		},
		{
			CaseName:    "IPv6: enabled with defaults",
			Args:        []string{"-enable-ipv6"},
			InputConfig: "",
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    enableIPv6: true
    gatewayIPv6: "fd00::1"
    subnetIPv6: "fd00::/64"
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
            - name: gateway
              ip: "fd00::1"
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
            - name: gateway
              ip: "fd00::1"
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
		},
		{
			CaseName:    "IPv6: enabled with custom addresses",
			Args:        []string{"-enable-ipv6", "-gatewayIPv6", "fc00::1", "-subnetIPv6", "fc00::/64"},
			InputConfig: "",
			ResultConfig: `log-level: info
stack:
    mtu: 1500
    subnet: 192.168.127.0/24
    gatewayIP: 192.168.127.1
    enableIPv6: true
    gatewayIPv6: "fc00::1"
    subnetIPv6: "fc00::/64"
    deviceIP: 192.168.127.2
    hostIP: 192.168.127.254
    gatewayMacAddress: 5a:94:ef:e4:0c:dd
    dns:
        - name: containers.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
            - name: gateway
              ip: "fc00::1"
        - name: docker.internal.
          protected: true
          records:
            - name: gateway
              ip: 192.168.127.1
            - name: host
              ip: 192.168.127.254
            - name: gateway
              ip: "fc00::1"
    forwards:
        127.0.0.1:2222: 192.168.127.2:22
    nat:
        192.168.127.254: 127.0.0.1
    gatewayVirtualIPs:
        - 192.168.127.254
    dhcpStaticLeases:
        192.168.127.2: 5a:94:ef:e4:0c:ee
    vpnKitUUIDMacAddresses:
        c3d68012-0208-11ea-9fd7-f2189899ab08: 5a:94:ef:e4:0c:ee
`,
		},
	}
}

// The virtual network reads Stack.Ec2MetadataAccess. The flag and the
// configuration file must both reach it.
func TestEc2MetadataAccessReachesTheStack(t *testing.T) {
	t.Parallel()
	for _, v := range []struct {
		name   string
		argv   []string
		config string
		want   bool
	}{
		{"default", nil, "", false},
		{"flag", []string{"-ec2-metadata-access"}, "", true},
		{"config file", nil, "stack:\n  ec2MetadataAccess: true\n", true},
	} {
		var cnf GvproxyConfig
		var args GvproxyArgs
		_, err := GvproxyArgParse(flag.NewFlagSet(os.Args[0], flag.ContinueOnError), &args, v.argv)
		require.NoError(t, err, v.name)
		require.NoError(t, yaml.Unmarshal([]byte(v.config), &cnf), v.name)
		_, err = GvproxyConfigure(&cnf, &args, "testing")
		require.NoError(t, err, v.name)
		assert.Equal(t, v.want, cnf.Stack.Ec2MetadataAccess, v.name)
	}
}
