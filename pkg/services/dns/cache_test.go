package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// countingResolver records address lookups and answers them with addrs or err.
type countingResolver struct {
	failingResolver
	addrs []net.IPAddr

	mu      sync.Mutex
	lookups []string
}

func (r *countingResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups = append(r.lookups, host)
	return r.addrs, r.err
}

func lookup(t *testing.T, r upstreamResolver, name string) string {
	t.Helper()
	addrs, err := r.LookupIPAddr(context.Background(), name)
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	return addrs[0].String()
}

func addrs(ip string) []net.IPAddr {
	return []net.IPAddr{{IP: net.ParseIP(ip)}}
}

func TestCachingResolver_Expiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		upstream := &countingResolver{addrs: addrs("192.0.2.1")}
		r := newCachingResolver(upstream)
		require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))

		upstream.addrs = addrs("192.0.2.2")
		time.Sleep(upstreamCacheTTL - 1)
		require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))

		// A hit does not extend the life of the entry.
		time.Sleep(1)
		require.Equal(t, "192.0.2.2", lookup(t, r, "example.org."))

		// The new answer is kept for a whole TTL.
		time.Sleep(upstreamCacheTTL - 1)
		require.Equal(t, "192.0.2.2", lookup(t, r, "example.org."))
		require.Len(t, upstream.lookups, 2)
	})
}

func TestCachingResolver_IgnoresCase(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream)
	lookup(t, r, "eXample.ORG.")
	lookup(t, r, "example.org.")
	lookup(t, r, "www.example.org.")
	require.Equal(t, []string{"example.org.", "www.example.org."}, upstream.lookups)
}

func TestCachingResolver_DoesNotCacheErrors(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	upstream.err = errors.New("network is unreachable")
	r := newCachingResolver(upstream)
	_, err := r.LookupIPAddr(context.Background(), "example.org.")
	require.ErrorIs(t, err, upstream.err)

	upstream.err = nil
	require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))
}

func TestCachingResolver_SharesNoMemory(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream)
	lookup(t, r, "example.org.")

	upstream.addrs[0].IP[15] = 66 // the resolver reuses its memory
	hit, err := r.LookupIPAddr(context.Background(), "example.org.")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", hit[0].String())

	hit[0].IP[15] = 66 // a caller changes the answer
	require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))
	require.Len(t, upstream.lookups, 1)
}

func TestCachingResolver_IsBounded(t *testing.T) {
	r := newCachingResolver(&countingResolver{addrs: addrs("192.0.2.1")})
	for i := range upstreamCacheMaxEntries {
		lookup(t, r, fmt.Sprintf("%d.example.org.", i))
	}
	require.Len(t, r.entries, upstreamCacheMaxEntries)
	lookup(t, r, "example.org.")
	require.LessOrEqual(t, len(r.entries), upstreamCacheMaxEntries)
	require.Contains(t, r.entries, "example.org.")
}

func TestCachingResolver_DoesNotCacheLargeAnswers(t *testing.T) {
	upstream := &countingResolver{}
	r := newCachingResolver(upstream)
	for _, tc := range []struct{ size, lookups int }{
		{upstreamCacheMaxAddrs, 1},
		{upstreamCacheMaxAddrs + 1, 2},
	} {
		upstream.addrs = make([]net.IPAddr, tc.size)
		upstream.lookups = nil
		for range 2 {
			got, err := r.LookupIPAddr(context.Background(), fmt.Sprintf("%d.example.org.", tc.size))
			require.NoError(t, err)
			require.Len(t, got, tc.size)
		}
		require.Len(t, upstream.lookups, tc.lookups, "%d addresses", tc.size)
	}
}

// blockingResolver answers slow.example.org. only once release is closed.
type blockingResolver struct {
	failingResolver
	started, release chan struct{}
}

func (r *blockingResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if host == "slow.example.org." {
		close(r.started)
		<-r.release
	}
	return addrs("192.0.2.1"), nil
}

func TestCachingResolver_SlowLookupDoesNotBlockOthers(t *testing.T) {
	upstream := &blockingResolver{started: make(chan struct{}), release: make(chan struct{})}
	defer close(upstream.release)
	r := newCachingResolver(upstream)
	go func() { _, _ = r.LookupIPAddr(context.Background(), "slow.example.org.") }()
	<-upstream.started

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.LookupIPAddr(context.Background(), "example.org.")
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("blocked by the lookup of another name")
	}
}

// Checks for data races only.
func TestCachingResolver_Concurrent(t *testing.T) {
	r := newCachingResolver(&countingResolver{addrs: addrs("192.0.2.1")})
	var wg sync.WaitGroup
	for i := range 4 * upstreamCacheMaxEntries {
		wg.Go(func() {
			_, _ = r.LookupIPAddr(context.Background(), fmt.Sprintf("%d.example.org.", i/2))
		})
	}
	wg.Wait()
}

func TestNew_CachesHostLookups(t *testing.T) {
	server, err := New(nil, nil, nil)
	require.NoError(t, err)
	r, ok := server.handler.upstream.(*cachingResolver)
	require.True(t, ok)

	// A and AAAA queries for a name share one lookup.
	upstream := &countingResolver{addrs: append(addrs("192.0.2.1"), addrs("2001:db8::1")...)}
	r.upstreamResolver = upstream
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.SetQuestion("example.org.", qtype)
		server.handler.addAnswers(m)
		require.Len(t, m.Answer, 1)
		require.Equal(t, qtype, m.Answer[0].Header().Rrtype)
	}
	require.Len(t, upstream.lookups, 1)
}

func TestNewWithUpstreamResolver_DoesNotCache(t *testing.T) {
	upstream := &countingResolver{}
	server, err := NewWithUpstreamResolver(nil, nil, nil, upstream)
	require.NoError(t, err)
	require.Same(t, upstream, server.handler.upstream)
}
