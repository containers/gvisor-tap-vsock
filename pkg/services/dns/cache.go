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

	// defaultCacheBytes holds about 40,000 usual answers, or 40 of the largest
	// that DNS allows. A longer TTL may need more, to hold all the names looked
	// up during a TTL.
	defaultCacheBytes = 16 << 20

	// Approximate memory used by an entry without its strings and addresses
	// (rounded up), and by each address.
	entryBytes = 256
	addrBytes  = int(unsafe.Sizeof(net.IPAddr{})) + net.IPv6len
)

type cachedAddrs struct {
	key       string
	addrs     []net.IPAddr
	expiresAt time.Time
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
// When it is full, it evicts the least recently used names. Other lookups are
// not cached.
type cachingResolver struct {
	upstreamResolver
	ttl      time.Duration
	maxBytes int

	mu      sync.Mutex
	entries map[string]*list.Element // by lowercase name
	recent  *list.List               // of *cachedAddrs, most recently used first
	bytes   int                      // sum of the size of the entries
}

// newCachingResolver returns a resolver that reuses addresses for ttl, and keeps
// them in about maxBytes of memory.
func newCachingResolver(upstream upstreamResolver, ttl time.Duration, maxBytes int) *cachingResolver {
	return &cachingResolver{
		upstreamResolver: upstream,
		ttl:              ttl,
		maxBytes:         maxBytes,
		entries:          make(map[string]*list.Element),
		recent:           list.New(),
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
	el, ok := r.entries[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*cachedAddrs)
	if entry.expired(time.Now()) {
		return nil, false
	}
	r.recent.MoveToFront(el)
	return entry.addrs, true
}

func (r *cachingResolver) put(key string, addrs []net.IPAddr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if el, ok := r.entries[key]; ok {
		// It has expired, or a concurrent lookup of the same name stored it.
		r.remove(el)
	}
	now := time.Now()
	entry := &cachedAddrs{
		key:       key,
		addrs:     addrs,
		expiresAt: now.Add(r.ttl),
	}
	r.entries[key] = r.recent.PushFront(entry)
	r.bytes += entry.bytes()

	// Entries that have not been used for a whole TTL are at the back, and have
	// expired. Remove them too, so that they do not fill the cache over time.
	for el := r.recent.Back(); el != nil; el = r.recent.Back() {
		if r.bytes <= r.maxBytes && !el.Value.(*cachedAddrs).expired(now) {
			break
		}
		r.remove(el)
	}
}

// remove must be called with mu held.
func (r *cachingResolver) remove(el *list.Element) {
	entry := r.recent.Remove(el).(*cachedAddrs)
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
