package dns

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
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
		const ttl = 30 * time.Second
		upstream := &countingResolver{addrs: addrs("192.0.2.1")}
		r := newCachingResolver(upstream, ttl, defaultCacheBytes)
		require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))

		upstream.addrs = addrs("192.0.2.2")
		time.Sleep(ttl - 1)
		require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))

		// A hit does not extend the life of the entry.
		time.Sleep(1)
		require.Equal(t, "192.0.2.2", lookup(t, r, "example.org."))

		// The new answer is kept for a whole TTL.
		time.Sleep(ttl - 1)
		require.Equal(t, "192.0.2.2", lookup(t, r, "example.org."))
		require.Len(t, upstream.lookups, 2)
		requireConsistent(t, r)
	})
}

func TestCachingResolver_RemovesExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newCachingResolver(&countingResolver{addrs: addrs("192.0.2.1")}, time.Minute, defaultCacheBytes)
		for i := range 10 {
			lookup(t, r, fmt.Sprintf("%d.example.org.", i))
		}
		time.Sleep(time.Minute - 1)
		lookup(t, r, "recent.example.org.")
		require.Len(t, r.entries, 11)

		time.Sleep(1)
		lookup(t, r, "example.org.")
		require.Len(t, r.entries, 2)
		require.Contains(t, r.entries, "recent.example.org.")
		requireConsistent(t, r)
	})
}

// A hit does not extend the life of an entry, so the most recently used one can
// be the first to expire.
func TestCachingResolver_RemovesExpiredBeforeEvicting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		upstream := &countingResolver{addrs: addrs("192.0.2.1")}
		size := (&cachedAddrs{key: "a.", addrs: upstream.addrs}).bytes()
		r := newCachingResolver(upstream, 5*time.Second, 2*size)
		lookup(t, r, "a.")
		time.Sleep(3 * time.Second)
		lookup(t, r, "b.")
		time.Sleep(time.Second)
		lookup(t, r, "a.") // a is now more recently used than b

		time.Sleep(time.Second) // a expires
		lookup(t, r, "c.")
		requireConsistent(t, r)

		upstream.lookups = nil
		lookup(t, r, "b.")
		require.Empty(t, upstream.lookups)
	})
}

func TestCachingResolver_IgnoresCase(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream, time.Minute, defaultCacheBytes)
	lookup(t, r, "eXample.ORG.")
	lookup(t, r, "example.org.")
	lookup(t, r, "www.example.org.")
	require.Equal(t, []string{"example.org.", "www.example.org."}, upstream.lookups)
}

func TestCachingResolver_DoesNotCacheErrors(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	upstream.err = errors.New("network is unreachable")
	r := newCachingResolver(upstream, time.Minute, defaultCacheBytes)
	_, err := r.LookupIPAddr(context.Background(), "example.org.")
	require.ErrorIs(t, err, upstream.err)

	upstream.err = nil
	require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))
	require.Len(t, upstream.lookups, 2)
}

func TestCachingResolver_SharesNoMemory(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream, time.Minute, defaultCacheBytes)
	miss, err := r.LookupIPAddr(context.Background(), "example.org.")
	require.NoError(t, err)
	miss[0].IP[15] = 66 // the first caller changes its answer
	require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))

	upstream.addrs[0].IP[15] = 77 // the resolver reuses its memory
	hit, err := r.LookupIPAddr(context.Background(), "example.org.")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", hit[0].String())

	hit[0].IP[15] = 66 // a caller changes the answer
	require.Equal(t, "192.0.2.1", lookup(t, r, "example.org."))
	require.Len(t, upstream.lookups, 1)
}

func TestCachingResolver_EvictsLeastRecentlyUsed(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream, time.Minute, 3*(&cachedAddrs{key: "a.", addrs: upstream.addrs}).bytes())
	for _, name := range []string{"a.", "b.", "c.", "a.", "d."} {
		lookup(t, r, name)
	}

	// d replaced b, because a was used again.
	upstream.lookups = nil
	for _, name := range []string{"a.", "c.", "d."} {
		lookup(t, r, name)
	}
	require.Empty(t, upstream.lookups)
	lookup(t, r, "b.")
	require.Equal(t, []string{"b."}, upstream.lookups)
}

// Two lookups of the same name can miss the cache at the same time.
func TestCachingResolver_StoresNameOnce(t *testing.T) {
	r := newCachingResolver(&countingResolver{}, time.Minute, defaultCacheBytes)
	r.put("example.org.", addrs("192.0.2.1"))
	r.put("example.org.", addrs("192.0.2.2"))
	require.Equal(t, "192.0.2.2", lookup(t, r, "example.org."))
	require.Len(t, r.entries, 1)
	requireConsistent(t, r)
}

// manyAddrs returns about as many addresses as a lookup can find: 4000 A and 2300
// AAAA records, each filling a DNS message of 64 KB.
func manyAddrs() []net.IPAddr {
	addrs := make([]net.IPAddr, 6300)
	for i := range addrs {
		addrs[i].IP = make(net.IP, net.IPv6len)
	}
	return addrs
}

func TestCachingResolver_CachesLargestAnswers(t *testing.T) {
	upstream := &countingResolver{addrs: manyAddrs()}
	r := newCachingResolver(upstream, time.Minute, defaultCacheBytes)
	for range 2 {
		got, err := r.LookupIPAddr(context.Background(), "example.org.")
		require.NoError(t, err)
		require.Len(t, got, len(upstream.addrs))
	}
	require.Len(t, upstream.lookups, 1)
}

// The size of the entries is an estimate, so compare it with the real one.
func TestCachingResolver_BoundsMemory(t *testing.T) {
	long := strings.Repeat("x", 240)
	for name, tc := range map[string]struct {
		prefix string
		answer func() []net.IPAddr
	}{
		"usual":      {"", func() []net.IPAddr { return addrs("192.0.2.1") }},
		"largest":    {"", manyAddrs},
		"long names": {long, func() []net.IPAddr { return addrs("192.0.2.1") }},
		"zones":      {"", func() []net.IPAddr { return []net.IPAddr{{IP: net.IPv6loopback, Zone: strings.Clone(long)}} }},
	} {
		t.Run(name, func(t *testing.T) {
			before := heapBytes()
			upstream := &countingResolver{}
			r := newCachingResolver(upstream, time.Hour, defaultCacheBytes)
			size := (&cachedAddrs{key: tc.prefix, addrs: tc.answer()}).bytes()
			for i := range 2 * defaultCacheBytes / size {
				upstream.addrs = tc.answer()
				_, err := r.LookupIPAddr(context.Background(), fmt.Sprintf("%s%d.example.org.", tc.prefix, i))
				require.NoError(t, err)
			}
			requireConsistent(t, r)
			upstream.lookups = nil // not part of the cache
			used := heapBytes() - before
			require.Less(t, used, defaultCacheBytes*5/4)
			require.Greater(t, used, defaultCacheBytes/3)
			runtime.KeepAlive(r)
		})
	}
}

func TestCachingResolver_LargeAnswerEvictsSeveral(t *testing.T) {
	upstream := &countingResolver{addrs: addrs("192.0.2.1")}
	r := newCachingResolver(upstream, time.Minute, 100*entryBytes)
	for i := range 50 {
		lookup(t, r, fmt.Sprintf("%d.example.org.", i))
	}
	upstream.addrs = make([]net.IPAddr, 50*entryBytes/addrBytes)
	_, err := r.LookupIPAddr(context.Background(), "large.example.org.")
	require.NoError(t, err)
	require.Contains(t, r.entries, "large.example.org.")
	requireConsistent(t, r)

	// An answer larger than the whole budget is returned but not kept, and does
	// not evict the others.
	kept := len(r.entries)
	upstream.addrs = make([]net.IPAddr, 100*entryBytes/addrBytes)
	got, err := r.LookupIPAddr(context.Background(), "huge.example.org.")
	require.NoError(t, err)
	require.Len(t, got, len(upstream.addrs))
	require.Len(t, r.entries, kept)
	requireConsistent(t, r)
}

// requireConsistent checks that the map, the lists and the size agree, and that
// the cache is within its budget.
func requireConsistent(t *testing.T, r *cachingResolver) {
	t.Helper()
	bytes := 0
	for _, entry := range r.entries {
		bytes += entry.bytes()
	}
	require.Equal(t, bytes, r.bytes)
	require.LessOrEqual(t, r.bytes, r.maxBytes)
	for _, l := range []*list.List{r.recent, r.byAge} {
		require.Len(t, r.entries, l.Len())
		for el := l.Front(); el != nil; el = el.Next() {
			entry := el.Value.(*cachedAddrs)
			require.Same(t, entry, r.entries[entry.key])
		}
	}
}

func heapBytes() int {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc) //nolint:gosec // far below the maximum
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
	r := newCachingResolver(upstream, time.Minute, defaultCacheBytes)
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

func TestCachingResolver_Concurrent(t *testing.T) {
	r := newCachingResolver(&countingResolver{addrs: addrs("192.0.2.1")}, time.Minute, 100*entryBytes) // evicts
	var wg sync.WaitGroup
	for i := range 4000 {
		wg.Go(func() {
			_, _ = r.LookupIPAddr(context.Background(), fmt.Sprintf("%d.example.org.", i/2))
		})
	}
	wg.Wait()
	requireConsistent(t, r)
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
