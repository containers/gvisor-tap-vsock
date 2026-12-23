package dns

import (
	"container/list"
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	// defaultCacheTTL is short because net.Resolver does not report the TTL of
	// the records. It is enough to absorb bursts of lookups of the same name.
	defaultCacheTTL = 5 * time.Second

	// defaultCacheBytes holds about 40,000 names with 2 addresses each, or 40 with
	// as many as DNS allows. A longer TTL may need more, to hold all the names looked
	// up during a TTL.
	defaultCacheBytes = 16 << 20

	// Approximate memory used by an entry without its strings and addresses, and
	// by each address.
	entryBytes = 256
	addrBytes  = int(unsafe.Sizeof(net.IPAddr{})) + net.IPv6len
)

type cachedAddrs struct {
	key       string
	addrs     []net.IPAddr
	expiresAt time.Time

	inRecent, inByAge *list.Element
}

func (c *cachedAddrs) bytes() int {
	n := entryBytes + len(c.key) + len(c.addrs)*addrBytes
	for _, addr := range c.addrs {
		n += len(addr.Zone)
	}
	return n
}

func (c *cachedAddrs) expired(now time.Time) bool {
	return !now.Before(c.expiresAt)
}

// cachingResolver caches the successful address lookups of an upstreamResolver.
// Failed lookups and other record types are not cached. Adding a name removes the
// expired ones, then the least recently used ones if the cache is still too big.
type cachingResolver struct {
	upstreamResolver
	ttl      time.Duration
	maxBytes int

	mu      sync.Mutex
	entries map[string]*cachedAddrs // by lowercase name
	recent  *list.List              // of *cachedAddrs, most recently used first
	byAge   *list.List              // of *cachedAddrs, last to expire first
	bytes   int                     // sum of the size of the entries
}

// newCachingResolver returns a resolver that reuses addresses for ttl, and keeps
// them in about maxBytes of memory.
func newCachingResolver(upstream upstreamResolver, ttl time.Duration, maxBytes int) *cachingResolver {
	return &cachingResolver{
		upstreamResolver: upstream,
		ttl:              ttl,
		maxBytes:         maxBytes,
		entries:          make(map[string]*cachedAddrs),
		recent:           list.New(),
		byAge:            list.New(),
	}
}

func (r *cachingResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	key := strings.ToLower(host)
	if addrs, ok := r.get(key); ok {
		return cloneAddrs(addrs), nil
	}

	// net.Resolver merges concurrent lookups of the same name, but it is case
	// sensitive, hence the use of key.
	addrs, err := r.upstreamResolver.LookupIPAddr(ctx, key)
	if err != nil {
		return nil, err
	}
	r.put(key, cloneAddrs(addrs))
	return addrs, nil
}

func (r *cachingResolver) get(key string) ([]net.IPAddr, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[key]
	if !ok || entry.expired(time.Now()) {
		return nil, false
	}
	r.recent.MoveToFront(entry.inRecent)
	return entry.addrs, true
}

func (r *cachingResolver) put(key string, addrs []net.IPAddr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for el := r.byAge.Back(); el != nil && el.Value.(*cachedAddrs).expired(now); el = r.byAge.Back() {
		r.remove(el.Value.(*cachedAddrs))
	}
	if entry, ok := r.entries[key]; ok {
		// A concurrent lookup of the same name stored its answer first.
		r.remove(entry)
	}

	entry := &cachedAddrs{
		key:       key,
		addrs:     addrs,
		expiresAt: now.Add(r.ttl),
	}
	if entry.bytes() > r.maxBytes {
		return // storing it would evict everything
	}
	entry.inRecent = r.recent.PushFront(entry)
	entry.inByAge = r.byAge.PushFront(entry)
	r.entries[key] = entry
	r.bytes += entry.bytes()
	for r.bytes > r.maxBytes {
		r.remove(r.recent.Back().Value.(*cachedAddrs))
	}
}

// remove must be called with mu held.
func (r *cachingResolver) remove(entry *cachedAddrs) {
	r.recent.Remove(entry.inRecent)
	r.byAge.Remove(entry.inByAge)
	delete(r.entries, entry.key)
	r.bytes -= entry.bytes()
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
