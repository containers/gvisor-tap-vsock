package dhcpv6

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testClientDUID = &dhcpv6.DUIDLL{
	HWType:        iana.HWTypeEthernet,
	LinkLayerAddr: net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
}

func testSetup(t *testing.T) (*types.Configuration, *tap.IPPool) {
	t.Helper()
	configuration := &types.Configuration{
		EnableIPv6:  true,
		GatewayIPv6: "fd00::1",
		SubnetIPv6:  "fd00::/64",
	}
	pool, err := tap.NewIPPool(configuration.SubnetIPv6)
	require.NoError(t, err)
	require.NoError(t, pool.Reserve(configuration.GatewayIPv6, "gateway"))
	return configuration, pool
}

// wireMessage builds a message of the given type and round-trips it through
// its wire format, so the handler sees options decoded the same way as for a
// packet received from a guest.
func wireMessage(t *testing.T, msgType dhcpv6.MessageType, modifiers ...dhcpv6.Modifier) *dhcpv6.Message {
	t.Helper()
	msg, err := dhcpv6.NewMessage(modifiers...)
	require.NoError(t, err)
	msg.MessageType = msgType
	return parseMessage(t, msg.ToBytes())
}

func parseMessage(t *testing.T, data []byte) *dhcpv6.Message {
	t.Helper()
	parsed, err := dhcpv6.FromBytes(data)
	require.NoError(t, err)
	msg, ok := parsed.(*dhcpv6.Message)
	require.True(t, ok)
	return msg
}

func withIANA(addrs ...string) dhcpv6.Modifier {
	// Not dhcpv6.WithIANA: it adds a pointer to its loop variable, so with
	// several addresses every entry ends up as the last one.
	ia := &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 1}}
	for _, addr := range addrs {
		ia.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: net.ParseIP(addr)})
	}
	return dhcpv6.WithOption(ia)
}

func requireStatus(t *testing.T, reply *dhcpv6.Message, code iana.StatusCode) {
	t.Helper()
	status := reply.Options.Status()
	require.NotNil(t, status, "reply has no status code option")
	assert.Equal(t, code, status.StatusCode)
}

func requireServerID(t *testing.T, reply *dhcpv6.Message) {
	t.Helper()
	assert.True(t, reply.Options.ServerID().Equal(serverDUID), "reply must carry the server DUID")
}

func leasedAddr(t *testing.T, reply *dhcpv6.Message) netip.Addr {
	t.Helper()
	ia := reply.Options.OneIANA()
	require.NotNil(t, ia)
	addr := ia.Options.OneAddress()
	require.NotNil(t, addr)
	ip, ok := netip.AddrFromSlice(addr.IPv6Addr)
	require.True(t, ok)
	return ip
}

func TestSolicitShortOpaqueClientID(t *testing.T) {
	configuration, pool := testSetup(t)

	// Solicit, transaction 0x010203, Client Identifier option with a
	// two-byte DUID. The DUID is shorter than the four bytes the handler
	// used to cut off and must not crash the server.
	msg := parseMessage(t, []byte{0x01, 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x02, 0xff, 0xff})

	reply, err := handleMessage(configuration, pool, msg)
	require.NoError(t, err)
	require.NotNil(t, reply)
	assert.Equal(t, dhcpv6.MessageTypeAdvertise, reply.Type())
}

func TestSolicitOnlyOffers(t *testing.T) {
	configuration, pool := testSetup(t)

	msg := wireMessage(t, dhcpv6.MessageTypeSolicit, dhcpv6.WithClientID(testClientDUID), withIANA())
	advertise, err := handleMessage(configuration, pool, msg)
	require.NoError(t, err)
	require.NotNil(t, advertise)
	assert.Equal(t, dhcpv6.MessageTypeAdvertise, advertise.Type())
	requireServerID(t, advertise)
	offered := leasedAddr(t, advertise)
	assert.Equal(t, map[string]string{"fd00::1": "gateway"}, pool.Leases(), "an Advertise must not allocate")

	// The Request gets the offered address and makes the lease, keyed on
	// the complete DUID and the IAID.
	request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA())
	reply, err := handleMessage(configuration, pool, request)
	require.NoError(t, err)
	assert.Equal(t, offered, leasedAddr(t, reply))
	assert.Equal(t, bindingKey(testClientDUID, [4]byte{0, 0, 0, 1}), pool.Leases()[offered.String()])
}

func TestRequestRenewRebind(t *testing.T) {
	configuration, pool := testSetup(t)

	var first netip.Addr
	for _, msgType := range []dhcpv6.MessageType{dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind} {
		modifiers := []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), withIANA()}
		if msgType != dhcpv6.MessageTypeRebind {
			// A Rebind goes to any server and carries no server ID.
			modifiers = append(modifiers, dhcpv6.WithServerID(serverDUID))
		}
		msg := wireMessage(t, msgType, modifiers...)
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err, msgType)
		require.NotNil(t, reply, msgType)
		assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type(), msgType)
		requireServerID(t, reply)
		addr := leasedAddr(t, reply)
		if !first.IsValid() {
			first = addr
		}
		assert.Equal(t, first, addr, "%s must keep the same lease", msgType)
	}
}

func TestInformationRequest(t *testing.T) {
	configuration, pool := testSetup(t)

	t.Run("with client ID", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeInformationRequest, dhcpv6.WithClientID(testClientDUID))
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type())
		assert.Equal(t, msg.TransactionID, reply.TransactionID)
		requireServerID(t, reply)
		assert.True(t, reply.Options.ClientID().Equal(testClientDUID))
		assert.Equal(t, []net.IP{net.ParseIP("fd00::1")}, reply.Options.DNS())
		assert.Nil(t, reply.Options.OneIANA(), "information-request must not get an address")
	})

	t.Run("without client ID", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeInformationRequest)
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type())
		assert.Equal(t, msg.TransactionID, reply.TransactionID)
		requireServerID(t, reply)
		assert.Nil(t, reply.Options.ClientID())
		assert.Equal(t, []net.IP{net.ParseIP("fd00::1")}, reply.Options.DNS())
	})

	assert.Equal(t, map[string]string{"fd00::1": "gateway"}, pool.Leases())
}

func TestConfirm(t *testing.T) {
	configuration, pool := testSetup(t)

	t.Run("on-link address", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeConfirm, dhcpv6.WithClientID(testClientDUID), withIANA("fd00::42"))
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type())
		requireServerID(t, reply)
		requireStatus(t, reply, iana.StatusSuccess)
		assert.Nil(t, reply.Options.OneIANA())
	})

	t.Run("off-link address", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeConfirm, dhcpv6.WithClientID(testClientDUID), withIANA("fd00::42", "fd12::42"))
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		requireStatus(t, reply, iana.StatusNotOnLink)
	})

	t.Run("no address", func(t *testing.T) {
		// RFC 8415 18.3.3: no addresses to check means no reply.
		msg := wireMessage(t, dhcpv6.MessageTypeConfirm, dhcpv6.WithClientID(testClientDUID), withIANA())
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		assert.Nil(t, reply)
	})

	assert.Equal(t, map[string]string{"fd00::1": "gateway"}, pool.Leases(), "confirm must not allocate")
}

func TestRelease(t *testing.T) {
	configuration, pool := testSetup(t)

	request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA())
	leased, err := handleMessage(configuration, pool, request)
	require.NoError(t, err)
	addr := leasedAddr(t, leased)

	t.Run("for an address the client does not hold", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeRelease, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA("fd00::99"))
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Contains(t, pool.Leases(), addr.String(), "lease must survive a release for another address")
	})

	t.Run("for the leased address", func(t *testing.T) {
		msg := wireMessage(t, dhcpv6.MessageTypeRelease, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA(addr.String()))
		reply, err := handleMessage(configuration, pool, msg)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type())
		assert.Equal(t, msg.TransactionID, reply.TransactionID)
		requireServerID(t, reply)
		assert.True(t, reply.Options.ClientID().Equal(testClientDUID))
		requireStatus(t, reply, iana.StatusSuccess)
		assert.NotContains(t, pool.Leases(), addr.String())
	})
}

func TestDecline(t *testing.T) {
	configuration, pool := testSetup(t)

	request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA())
	leased, err := handleMessage(configuration, pool, request)
	require.NoError(t, err)
	declined := leasedAddr(t, leased)

	msg := wireMessage(t, dhcpv6.MessageTypeDecline, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA(declined.String()))
	reply, err := handleMessage(configuration, pool, msg)
	require.NoError(t, err)
	require.NotNil(t, reply)
	assert.Equal(t, dhcpv6.MessageTypeReply, reply.Type())
	requireServerID(t, reply)
	requireStatus(t, reply, iana.StatusSuccess)

	// The client asks again and must be offered a different address.
	solicit := wireMessage(t, dhcpv6.MessageTypeSolicit, dhcpv6.WithClientID(testClientDUID), withIANA())
	advertise, err := handleMessage(configuration, pool, solicit)
	require.NoError(t, err)
	assert.NotEqual(t, declined, leasedAddr(t, advertise))
}

func withIAs(iaids ...byte) dhcpv6.Modifier {
	return func(d dhcpv6.DHCPv6) {
		// dhcpv6.WithOption replaces an option of the same type.
		msg := d.(*dhcpv6.Message)
		for _, iaid := range iaids {
			msg.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, iaid}})
		}
	}
}

func TestServerIDValidation(t *testing.T) {
	otherServer := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}

	for _, tt := range []struct {
		name      string
		msgType   dhcpv6.MessageType
		modifiers []dhcpv6.Modifier
	}{
		{"solicit with a server ID", dhcpv6.MessageTypeSolicit, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA()}},
		{"request without server ID", dhcpv6.MessageTypeRequest, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), withIANA()}},
		{"request for another server", dhcpv6.MessageTypeRequest, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(otherServer), withIANA()}},
		{"renew for another server", dhcpv6.MessageTypeRenew, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(otherServer), withIANA()}},
		{"rebind with a server ID", dhcpv6.MessageTypeRebind, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA()}},
		{"confirm with a server ID", dhcpv6.MessageTypeConfirm, []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA("fd00::42")}},
		{"confirm without client ID", dhcpv6.MessageTypeConfirm, []dhcpv6.Modifier{withIANA("fd00::42")}},
		{"information-request for another server", dhcpv6.MessageTypeInformationRequest, []dhcpv6.Modifier{dhcpv6.WithServerID(otherServer)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configuration, pool := testSetup(t)
			reply, err := handleMessage(configuration, pool, wireMessage(t, tt.msgType, tt.modifiers...))
			require.NoError(t, err)
			assert.Nil(t, reply, "message must be dropped")
			assert.Equal(t, map[string]string{"fd00::1": "gateway"}, pool.Leases(), "dropped message must not allocate")
		})
	}

	for _, msgType := range []dhcpv6.MessageType{dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline} {
		t.Run(msgType.String()+" for another server", func(t *testing.T) {
			configuration, pool := testSetup(t)
			leased, err := handleMessage(configuration, pool, wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA()))
			require.NoError(t, err)
			addr := leasedAddr(t, leased)
			leases := pool.Leases()

			msg := wireMessage(t, msgType, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(otherServer), withIANA(addr.String()))
			reply, err := handleMessage(configuration, pool, msg)
			require.NoError(t, err)
			assert.Nil(t, reply)
			assert.Equal(t, leases, pool.Leases(), "lease must not change")
		})
	}
}

func TestLeaseKeyKeepsTheWholeDUID(t *testing.T) {
	configuration, pool := testSetup(t)

	// These two DUIDs differ only in a hardware type that DUID.String()
	// prints the same way.
	var addrs []netip.Addr
	for _, hwType := range []iana.HWType{0xfffe, 0xffff} {
		duid := &dhcpv6.DUIDLL{HWType: hwType, LinkLayerAddr: net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}}
		reply, err := handleMessage(configuration, pool, wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(duid), dhcpv6.WithServerID(serverDUID), withIANA()))
		require.NoError(t, err)
		addrs = append(addrs, leasedAddr(t, reply))
	}
	assert.NotEqual(t, addrs[0], addrs[1])
}

func iaAddrs(t *testing.T, reply *dhcpv6.Message) map[byte]netip.Addr {
	t.Helper()
	addrs := map[byte]netip.Addr{}
	for _, ia := range reply.Options.IANA() {
		addr := ia.Options.OneAddress()
		require.NotNil(t, addr, "IA %v has no address", ia.IaId)
		ip, ok := netip.AddrFromSlice(addr.IPv6Addr)
		require.True(t, ok)
		addrs[ia.IaId[3]] = ip
	}
	return addrs
}

func TestSeparateBindingPerIA(t *testing.T) {
	configuration, pool := testSetup(t)

	advertise, err := handleMessage(configuration, pool, wireMessage(t, dhcpv6.MessageTypeSolicit, dhcpv6.WithClientID(testClientDUID), withIAs(1, 2)))
	require.NoError(t, err)
	offered := iaAddrs(t, advertise)
	require.Len(t, offered, 2)
	assert.NotEqual(t, offered[1], offered[2], "each IA gets its own address")

	request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIAs(1, 2))
	reply, err := handleMessage(configuration, pool, request)
	require.NoError(t, err)
	assert.Equal(t, offered, iaAddrs(t, reply), "repeated requests keep the same bindings")

	// Releasing IA 2 with the address of IA 1 does nothing.
	release := wireMessage(t, dhcpv6.MessageTypeRelease, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID),
		dhcpv6.WithOption(&dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 2}, Options: dhcpv6.IdentityOptions{Options: []dhcpv6.Option{&dhcpv6.OptIAAddress{IPv6Addr: net.IP(offered[1].AsSlice())}}}}))
	_, err = handleMessage(configuration, pool, release)
	require.NoError(t, err)
	assert.Contains(t, pool.Leases(), offered[1].String())
	assert.Contains(t, pool.Leases(), offered[2].String())

	release = wireMessage(t, dhcpv6.MessageTypeRelease, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID),
		dhcpv6.WithOption(&dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 1}, Options: dhcpv6.IdentityOptions{Options: []dhcpv6.Option{&dhcpv6.OptIAAddress{IPv6Addr: net.IP(offered[1].AsSlice())}}}}))
	_, err = handleMessage(configuration, pool, release)
	require.NoError(t, err)
	assert.NotContains(t, pool.Leases(), offered[1].String())
	assert.Contains(t, pool.Leases(), offered[2].String())
}

func TestReleaseAndDeclineUnknownIA(t *testing.T) {
	for _, msgType := range []dhcpv6.MessageType{dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline} {
		t.Run(msgType.String(), func(t *testing.T) {
			configuration, pool := testSetup(t)

			// For example after a gvproxy restart: the pool has no
			// binding for this IA.
			msg := wireMessage(t, msgType, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA("fd00::42"))
			reply, err := handleMessage(configuration, pool, msg)
			require.NoError(t, err)
			require.NotNil(t, reply)
			requireStatus(t, reply, iana.StatusSuccess)

			ia := reply.Options.OneIANA()
			require.NotNil(t, ia, "reply must list the unknown IA")
			assert.Equal(t, [4]byte{0, 0, 0, 1}, ia.IaId)
			status := ia.Options.Status()
			require.NotNil(t, status)
			assert.Equal(t, iana.StatusNoBinding, status.StatusCode)
		})
	}
}

func TestNoAddrsAvailPerIA(t *testing.T) {
	for _, msgType := range []dhcpv6.MessageType{dhcpv6.MessageTypeSolicit, dhcpv6.MessageTypeRequest} {
		t.Run(msgType.String(), func(t *testing.T) {
			// fd00::/126 has fd00::1 (gateway), fd00::2 and fd00::3.
			configuration := &types.Configuration{EnableIPv6: true, GatewayIPv6: "fd00::1", SubnetIPv6: "fd00::/126"}
			pool, err := tap.NewIPPool(configuration.SubnetIPv6)
			require.NoError(t, err)
			require.NoError(t, pool.Reserve(configuration.GatewayIPv6, "gateway"))

			modifiers := []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), withIAs(1, 2, 3)}
			if msgType == dhcpv6.MessageTypeRequest {
				modifiers = append(modifiers, dhcpv6.WithServerID(serverDUID))
			}
			reply, err := handleMessage(configuration, pool, wireMessage(t, msgType, modifiers...))
			require.NoError(t, err)
			require.NotNil(t, reply, "the IAs that got an address are still answered")

			ias := reply.Options.IANA()
			require.Len(t, ias, 3)
			for _, ia := range ias[:2] {
				require.NotNil(t, ia.Options.OneAddress(), "IA %v keeps its address", ia.IaId)
			}
			full := ias[2]
			assert.Equal(t, [4]byte{0, 0, 0, 3}, full.IaId)
			assert.Nil(t, full.Options.OneAddress())
			status := full.Options.Status()
			require.NotNil(t, status)
			assert.Equal(t, iana.StatusNoAddrsAvail, status.StatusCode)
		})
	}
}

// iaLifetimes returns the valid lifetime of each address in the IA_NA options
// of reply.
func iaLifetimes(reply *dhcpv6.Message) map[string]time.Duration {
	lifetimes := map[string]time.Duration{}
	for _, ia := range reply.Options.IANA() {
		for _, addr := range ia.Options.Addresses() {
			lifetimes[addr.IPv6Addr.String()] = addr.ValidLifetime
		}
	}
	return lifetimes
}

func TestRenewRebindInvalidateOtherAddresses(t *testing.T) {
	configuration, pool := testSetup(t)
	request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA())
	reply, err := handleMessage(configuration, pool, request)
	require.NoError(t, err)
	bound := leasedAddr(t, reply).String()

	for _, msgType := range []dhcpv6.MessageType{dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind} {
		t.Run(msgType.String(), func(t *testing.T) {
			// fd12::5 is off-link, fd00::99 is on-link but not this IA's lease.
			modifiers := []dhcpv6.Modifier{dhcpv6.WithClientID(testClientDUID), withIANA(bound, "fd12::5", "fd00::99")}
			if msgType == dhcpv6.MessageTypeRenew {
				modifiers = append(modifiers, dhcpv6.WithServerID(serverDUID))
			}
			reply, err := handleMessage(configuration, pool, wireMessage(t, msgType, modifiers...))
			require.NoError(t, err)
			assert.Equal(t, bound, leasedAddr(t, reply).String(), "the lease comes first")
			assert.Equal(t, map[string]time.Duration{
				bound:      8 * time.Hour,
				"fd12::5":  0,
				"fd00::99": 0,
			}, iaLifetimes(reply))
		})
	}

	t.Run("Request ignores the addresses it lists", func(t *testing.T) {
		request := wireMessage(t, dhcpv6.MessageTypeRequest, dhcpv6.WithClientID(testClientDUID), dhcpv6.WithServerID(serverDUID), withIANA("fd12::5"))
		reply, err := handleMessage(configuration, pool, request)
		require.NoError(t, err)
		assert.Equal(t, map[string]time.Duration{bound: 8 * time.Hour}, iaLifetimes(reply))
	})
}

func TestLimitConcurrency(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	limited := limitConcurrency(func(net.PacketConn, net.Addr, dhcpv6.DHCPv6) {
		mu.Lock()
		calls++
		mu.Unlock()
		<-release
	}, 2)

	done := make(chan struct{})
	for range 2 {
		go func() {
			limited(nil, nil, nil)
			done <- struct{}{}
		}()
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return calls == 2
	}, 5*time.Second, time.Millisecond)

	// Both slots are taken: a third message is dropped at once.
	limited(nil, nil, nil)
	mu.Lock()
	assert.Equal(t, 2, calls)
	mu.Unlock()

	close(release)
	<-done
	<-done
	// The slots are free again.
	limited(nil, nil, nil)
	mu.Lock()
	assert.Equal(t, 3, calls)
	mu.Unlock()
}
