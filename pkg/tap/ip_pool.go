package tap

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// declineQuarantine is how long a declined address stays out of the pool.
// It is bounded so that a client declining its own addresses over and over
// cannot shrink the pool for good.
const declineQuarantine = 10 * time.Minute

type IPPool struct {
	base   netip.Prefix
	leases map[netip.Addr]string
	// declinedUntil holds when the quarantine of each declined address ends.
	declinedUntil map[netip.Addr]time.Time
	now           func() time.Time
	lock          sync.Mutex
}

func NewIPPool(subnet string) (*IPPool, error) {
	base, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil, err
	}
	return &IPPool{
		base:          base,
		leases:        make(map[netip.Addr]string),
		declinedUntil: make(map[netip.Addr]time.Time),
		now:           time.Now,
	}, nil
}

func (p *IPPool) Leases() map[string]string {
	p.lock.Lock()
	defer p.lock.Unlock()
	leases := map[string]string{}
	for ip, mac := range p.leases {
		if p.quarantineOver(ip, mac) {
			continue
		}
		leases[ip.String()] = mac
	}
	return leases
}

// quarantineOver reports whether addr, leased to owner, is a declined
// address whose quarantine has ended.
func (p *IPPool) quarantineOver(addr netip.Addr, owner string) bool {
	return strings.HasPrefix(owner, declinedPrefix) && !p.now().Before(p.declinedUntil[addr])
}

// free reports whether addr can be handed out, and puts a declined address
// whose quarantine has ended back in the pool.
func (p *IPPool) free(addr netip.Addr) bool {
	owner, ok := p.leases[addr]
	if !ok {
		return true
	}
	if p.quarantineOver(addr, owner) {
		delete(p.leases, addr)
		delete(p.declinedUntil, addr)
		return true
	}
	return false
}

func (p *IPPool) Mask() int {
	return p.base.Bits()
}

func (p *IPPool) GetOrAssign(mac string) (netip.Addr, error) {
	p.lock.Lock()
	defer p.lock.Unlock()

	if ip, ok := p.leaseOf(mac); ok {
		return ip, nil
	}
	ip, err := p.firstFree(nil)
	if err != nil {
		return netip.Addr{}, err
	}
	p.leases[ip] = mac
	return ip, nil
}

// Offer returns the address GetOrAssign would give owner without assigning
// it: owner's lease if it has one, else the first free address for which
// skip (when not nil) returns false.
func (p *IPPool) Offer(owner string, skip func(netip.Addr) bool) (netip.Addr, error) {
	p.lock.Lock()
	defer p.lock.Unlock()

	if ip, ok := p.leaseOf(owner); ok {
		return ip, nil
	}
	return p.firstFree(skip)
}

// HasFree reports whether the pool has an address left to hand out.
func (p *IPPool) HasFree() bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	_, err := p.firstFree(nil)
	return err == nil
}

func (p *IPPool) leaseOf(owner string) (netip.Addr, bool) {
	for ip, candidate := range p.leases {
		if candidate == owner {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// firstFree returns the first address of the pool that is free and that skip
// (when not nil) does not reject. The caller holds the lock.
func (p *IPPool) firstFree(skip func(netip.Addr) bool) (netip.Addr, error) {
	// Start from the first usable IP (network address + 1)
	candidate := p.base.Masked().Addr().Next()

	// For IPv4, the all-ones host address is the subnet broadcast address and
	// must not be handed out as a host IP. IPv6 has no broadcast concept, so
	// this only applies to v4 pools.
	broadcast := netip.Addr{}
	if p.base.Addr().Is4() {
		broadcast = lastAddr(p.base)
	}

	// Iterate through all IPs in the subnet
	for candidate.IsValid() && p.base.Contains(candidate) {
		if candidate == broadcast {
			break
		}
		if p.free(candidate) && (skip == nil || !skip(candidate)) {
			return candidate, nil
		}
		candidate = candidate.Next()
	}

	return netip.Addr{}, errors.New("cannot find available IP")
}

// lastAddr returns the highest address in prefix (all host bits set). For an
// IPv4 prefix this is the subnet broadcast address.
func lastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr()
	bytes := addr.AsSlice()
	bits := prefix.Bits()
	for i := bits; i < len(bytes)*8; i++ {
		bytes[i/8] |= 1 << (7 - uint(i%8))
	}
	last, _ := netip.AddrFromSlice(bytes)
	return last
}

func (p *IPPool) Reserve(ip string, mac string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return err
	}

	p.lock.Lock()
	defer p.lock.Unlock()

	p.leases[addr] = mac
	delete(p.declinedUntil, addr)
	return nil
}

func (p *IPPool) Release(given string) {
	p.lock.Lock()
	defer p.lock.Unlock()

	for ip, mac := range p.leases {
		if mac == given {
			delete(p.leases, ip)
			break
		}
	}
}

// ReleaseAddr frees addr if it is currently leased to owner, and reports
// whether it did. A release for an address held by somebody else, or for an
// address that is not leased at all, is ignored, so a stale or spoofed
// release cannot free an address another client still uses.
func (p *IPPool) ReleaseAddr(addr netip.Addr, owner string) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	if p.leases[addr.Unmap()] != owner {
		return false
	}
	delete(p.leases, addr.Unmap())
	return true
}

// declinedPrefix marks addresses a client reported as already in use on the
// link. Lease owners never start with it, so GetOrAssign never matches a
// declined entry to a client and the address is not handed out during its
// quarantine.
const declinedPrefix = "declined:"

// Decline takes addr out of the pool if it is currently leased to owner, and
// reports whether it did. The client found that something else on the link
// uses the address, so it is not handed out again for declineQuarantine.
func (p *IPPool) Decline(addr netip.Addr, owner string) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	if p.leases[addr.Unmap()] != owner {
		return false
	}
	p.leases[addr.Unmap()] = declinedPrefix + owner
	p.declinedUntil[addr.Unmap()] = p.now().Add(declineQuarantine)
	return true
}
