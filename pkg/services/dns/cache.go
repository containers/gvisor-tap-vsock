package dns

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// upstreamCacheTTL is short because net.Resolver does not report the TTL of
	// the records. It is enough to absorb bursts of lookups of the same name.
	upstreamCacheTTL = 5 * time.Second

	// These two bound the memory that a VM can make the cache use, to a few MB.
	// An answer with more addresses is returned but not cached.
	upstreamCacheMaxEntries = 1000
	upstreamCacheMaxAddrs   = 64
)

type cachedAddrs struct {
	addrs     []net.IPAddr
	expiresAt time.Time
}

// cachingResolver caches the successful address lookups of an upstreamResolver.
// Other lookups are not cached.
type cachingResolver struct {
	upstreamResolver

	mu      sync.Mutex
	entries map[string]cachedAddrs // by lowercase name
}

func newCachingResolver(upstream upstreamResolver) *cachingResolver {
	return &cachingResolver{
		upstreamResolver: upstream,
		entries:          make(map[string]cachedAddrs),
	}
}

func (r *cachingResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	key := strings.ToLower(host)

	r.mu.Lock()
	entry, ok := r.entries[key]
	r.mu.Unlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return cloneAddrs(entry.addrs), nil
	}

	// net.Resolver merges concurrent lookups of the same name, but it is case
	// sensitive, hence the use of key.
	addrs, err := r.upstreamResolver.LookupIPAddr(ctx, key)
	if err != nil {
		return nil, err
	}
	if len(addrs) > upstreamCacheMaxAddrs {
		return addrs, nil
	}
	cached := cloneAddrs(addrs)

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) >= upstreamCacheMaxEntries {
		// Entries are only valid for a few seconds, so choosing which one to
		// evict is not worth the bookkeeping.
		clear(r.entries)
	}
	r.entries[key] = cachedAddrs{
		addrs:     cached,
		expiresAt: time.Now().Add(upstreamCacheTTL),
	}
	return addrs, nil
}

// cloneAddrs returns a deep copy, so that the cache never shares memory with the
// upstream resolver or with callers.
func cloneAddrs(addrs []net.IPAddr) []net.IPAddr {
	cloned := slices.Clone(addrs)
	for i := range cloned {
		cloned[i].IP = slices.Clone(cloned[i].IP)
	}
	return cloned
}
