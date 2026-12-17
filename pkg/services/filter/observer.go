package filter

import (
	"container/list"
	"errors"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// ConnectionKey uniquely identifies a connection by protocol, IP, and port
type ConnectionKey struct {
	Protocol string
	IP       string
	Port     uint16
}

// ConnectionRecord tracks connection attempts with aggregated statistics
type ConnectionRecord struct {
	Key       ConnectionKey
	SNI       string
	Domain    string
	Status    string
	Count     int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// DNSRecord tracks DNS query attempts with aggregated statistics
type DNSRecord struct {
	Domain    string
	Status    string
	Count     int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// BlocklistEntry represents a dynamically blocked connection
type BlocklistEntry struct {
	Protocol string
	IP       string
	Port     uint16
	AddedAt  time.Time
	Reason   string
}

// DomainBlocklistEntry represents a dynamically blocked domain.
// Blocking "example.com" matches both "example.com" and "*.example.com".
type DomainBlocklistEntry struct {
	Domain   string
	compiled *regexp.Regexp
	AddedAt  time.Time
	Reason   string
	// ips holds every address answered for a name this rule matches, from
	// the DNS cache when the rule was added and from answers recorded
	// since. It is kept until the rule is removed, so the block does not
	// depend on what the capped DNS cache still holds.
	ips map[string]struct{}
}

// DomainAllowlistEntry represents a dynamically allowed domain.
// Allowing "example.com" matches both "example.com" and "*.example.com".
type DomainAllowlistEntry struct {
	Domain   string
	compiled *regexp.Regexp
	AddedAt  time.Time
}

// ConfigAllowlistEntry represents a config-sourced allowlist pattern (for display only;
// actual matching uses the []*regexp.Regexp passed to the DNS handler directly)
type ConfigAllowlistEntry struct {
	Pattern string
	AddedAt time.Time
}

const defaultMaxFilterHistory = 10000

// dnsAnswerRetention is how long an answer from the embedded DNS server keeps
// vouching for a TLS connection's destination (see ResolvedTo). The DNS
// server answers with TTL 0, so guests are expected to re-resolve rather
// than cache; the window covers applications that keep addresses for a while
// (browsers, JVM, connection pools). Once it lapses, the SNI check falls back
// to resolving the name on the host, so expiry never allows more than before.
const dnsAnswerRetention = 10 * time.Minute

// dnsCacheEntry is an IP→domain mapping with the time it was last answered.
type dnsCacheEntry struct {
	// domain is the name answered most recently, used to label records.
	domain   string
	lastSeen time.Time
	// names holds every name answered with this IP, with when it was last
	// answered, so that a domain block keeps covering the address when
	// another name, such as a CDN alias, resolves to it too.
	names map[string]time.Time
	// elem is the entry's place in FilterObserver.dnsCacheOrder.
	elem *list.Element
}

// domainIPEntry records when a (domain, IP) pairing was last answered.
type domainIPEntry struct {
	seen time.Time
	// elem is the entry's place in FilterObserver.domainIPOrder.
	elem *list.Element
}

// maxNamesPerIP caps how many names are kept for one IP in the DNS cache.
// The name answered longest ago is dropped first.
const maxNamesPerIP = 32

// domainIPKey is one (domain, IP) pairing returned by the DNS server.
type domainIPKey struct {
	domain string
	ip     string
}

// FilterObserver tracks connection and DNS filtering decisions
type FilterObserver struct {
	mu          sync.RWMutex
	connections map[ConnectionKey]*ConnectionRecord
	dnsQueries  map[string]*DNSRecord
	maxEntries  int
	// connectionOrder and dnsQueryOrder hold the history keys from the one
	// seen longest ago to the latest, with each key's element in
	// connectionElems and dnsQueryElems, so that eviction does not scan the
	// history.
	connectionOrder *list.List
	connectionElems map[ConnectionKey]*list.Element
	dnsQueryOrder   *list.List
	dnsQueryElems   map[string]*list.Element

	// IP→domain reverse lookup cache (populated from DNS resolutions). Used
	// to label connections and to enforce the domain blocklist, so entries do
	// not expire with time (that would let a guest holding an address escape
	// a domain block); the map is capped at maxEntries, evicting the entry
	// answered longest ago.
	dnsCache map[string]dnsCacheEntry
	// dnsCacheOrder holds dnsCache's IPs from the one answered longest ago
	// to the latest, so that eviction does not scan the map.
	dnsCacheOrder *list.List
	// Every (domain, IP) pairing the DNS server has answered with, and when.
	// Unlike dnsCache, which keeps only the last domain seen for an IP, names
	// sharing CDN addresses do not evict each other. Used to verify that a
	// TLS connection's SNI matches its destination without re-resolving the
	// name on the host. Entries expire after dnsAnswerRetention and the map
	// is capped at maxEntries.
	domainIPs map[domainIPKey]domainIPEntry
	// domainIPOrder holds domainIPs' keys from the pairing answered longest
	// ago to the latest; expired pairings are therefore at the front.
	domainIPOrder *list.List
	// now returns the current time; replaced in tests.
	now func() time.Time

	// Dynamic filtering state
	dynamicAllowlist   map[string]*DomainAllowlistEntry
	dynamicAllowlistMu sync.RWMutex
	// dynamicAllowlistEnforced is set when a dynamic allowlist entry is added
	// and cleared only by DisableDynamicAllowlistEnforcement, so removing the
	// last entry does not turn allowlist enforcement off and open all
	// outbound traffic.
	dynamicAllowlistEnforced bool
	configAllowlist          map[string]*ConfigAllowlistEntry
	dynamicBlocklist         map[ConnectionKey]*BlocklistEntry
	domainBlocklist          map[string]*DomainBlocklistEntry
	dynamicBlocklistMu       sync.RWMutex

	// SSE subscribers
	subscribers   map[chan Event]bool
	subscribersMu sync.RWMutex

	// blockAllOutbound mirrors the configuration setting, so the API can
	// report it; the forwarders enforce it.
	blockAllOutbound atomic.Bool

	// Statistics
	stats struct {
		sync.RWMutex
		TotalConnections   int64
		BlockedConnections int64
		AllowedConnections int64
		TotalDNSQueries    int64
		BlockedDNSQueries  int64
		StartTime          time.Time
	}
}

// NewFilterObserver creates a new FilterObserver instance.
// maxEntries caps the number of connection and DNS records kept;
// zero or negative values fall back to defaultMaxFilterHistory.
func NewFilterObserver(maxEntries int) *FilterObserver {
	if maxEntries <= 0 {
		maxEntries = defaultMaxFilterHistory
	}
	f := &FilterObserver{
		connections:      make(map[ConnectionKey]*ConnectionRecord),
		dnsQueries:       make(map[string]*DNSRecord),
		maxEntries:       maxEntries,
		connectionOrder:  list.New(),
		connectionElems:  make(map[ConnectionKey]*list.Element),
		dnsQueryOrder:    list.New(),
		dnsQueryElems:    make(map[string]*list.Element),
		dnsCache:         make(map[string]dnsCacheEntry),
		dnsCacheOrder:    list.New(),
		domainIPs:        make(map[domainIPKey]domainIPEntry),
		domainIPOrder:    list.New(),
		now:              time.Now,
		dynamicAllowlist: make(map[string]*DomainAllowlistEntry),
		configAllowlist:  make(map[string]*ConfigAllowlistEntry),
		dynamicBlocklist: make(map[ConnectionKey]*BlocklistEntry),
		domainBlocklist:  make(map[string]*DomainBlocklistEntry),
		subscribers:      make(map[chan Event]bool),
	}
	f.stats.StartTime = time.Now()
	return f
}

// Reasons reported in connection_allowed and connection_blocked events.
const (
	// ReasonAllowed: no policy restricted the connection.
	ReasonAllowed = "allowed"
	// ReasonAllowlistMatch: the TLS SNI matched the outbound allowlist.
	ReasonAllowlistMatch = "allowlist match"
	// ReasonBlocked: blocked, with no more specific reason given.
	ReasonBlocked = "blocked"
	// ReasonDialFilter: the embedder's DialFilter refused the connection.
	ReasonDialFilter = "dial filter"
	// ReasonBlocklist: the destination is in the dynamic blocklist.
	ReasonBlocklist = "dynamic blocklist"
	// ReasonBlockAllOutbound: blockAllOutbound is set.
	ReasonBlockAllOutbound = "blockAllOutbound"
	// ReasonNotInAllowlist: an allowlist is enforced and the destination is
	// not covered by it.
	ReasonNotInAllowlist = "not in allowlist"
	// ReasonSNIParseError: no SNI could be read from the TLS ClientHello.
	ReasonSNIParseError = "SNI parse error"
	// ReasonSNIMismatch: the SNI does not resolve to the destination.
	ReasonSNIMismatch = "SNI does not match destination"
)

// RecordConnection records a connection attempt (called from TCP/UDP forwarders)
func (f *FilterObserver) RecordConnection(protocol, ip string, port uint16, sni string, allowed bool) {
	reason := ReasonAllowed
	if !allowed {
		reason = ReasonBlocked
	}
	f.RecordConnectionDecision(protocol, ip, port, sni, allowed, reason)
}

// RecordConnectionDecision records a forwarding decision like
// RecordConnection, and reports reason, one of the Reason constants, in the
// published event.
func (f *FilterObserver) RecordConnectionDecision(protocol, ip string, port uint16, sni string, allowed bool, reason string) {
	key := ConnectionKey{
		Protocol: protocol,
		IP:       ip,
		Port:     port,
	}

	status := "allowed"
	if !allowed {
		status = "blocked"
	}

	domain := sni
	if domain == "" {
		domain = f.LookupDomain(ip)
	}

	f.mu.Lock()
	// Take the time under the lock, so that timestamps follow the order in
	// which updates are applied.
	now := f.now()
	record, exists := f.connections[key]
	if exists {
		record.Count++
		record.LastSeen = now
		record.Status = status
		if sni != "" && record.SNI == "" {
			record.SNI = sni
		}
		if domain != "" && record.Domain == "" {
			record.Domain = domain
		}
		f.connectionOrder.MoveToBack(f.connectionElems[key])
	} else {
		if len(f.connections) >= f.maxEntries {
			f.evictOldestConnection()
		}
		f.connectionElems[key] = f.connectionOrder.PushBack(key)
		record = &ConnectionRecord{
			Key:       key,
			SNI:       sni,
			Domain:    domain,
			Status:    status,
			Count:     1,
			FirstSeen: now,
			LastSeen:  now,
		}
		f.connections[key] = record
	}
	f.mu.Unlock()

	// Update statistics
	f.stats.Lock()
	f.stats.TotalConnections++
	if allowed {
		f.stats.AllowedConnections++
	} else {
		f.stats.BlockedConnections++
	}
	f.stats.Unlock()

	// Publish SSE event
	eventType := "connection_allowed"
	if !allowed {
		eventType = "connection_blocked"
	}

	f.publishEvent(eventType, map[string]interface{}{
		"protocol": protocol,
		"ip":       ip,
		"port":     port,
		"sni":      sni,
		"reason":   reason,
	})
}

// RecordDNS records a DNS query attempt (called from DNS handler)
func (f *FilterObserver) RecordDNS(domain string, allowed bool) {
	status := "allowed"
	if !allowed {
		status = "blocked"
	}

	f.mu.Lock()
	// Take the time under the lock, so that timestamps follow the order in
	// which updates are applied.
	now := f.now()
	record, exists := f.dnsQueries[domain]
	if exists {
		record.Count++
		record.LastSeen = now
		record.Status = status
		f.dnsQueryOrder.MoveToBack(f.dnsQueryElems[domain])
	} else {
		if len(f.dnsQueries) >= f.maxEntries {
			f.evictOldestDNS()
		}
		f.dnsQueryElems[domain] = f.dnsQueryOrder.PushBack(domain)
		record = &DNSRecord{
			Domain:    domain,
			Status:    status,
			Count:     1,
			FirstSeen: now,
			LastSeen:  now,
		}
		f.dnsQueries[domain] = record
	}
	f.mu.Unlock()

	// Update statistics
	f.stats.Lock()
	f.stats.TotalDNSQueries++
	if !allowed {
		f.stats.BlockedDNSQueries++
	}
	f.stats.Unlock()

	// Publish SSE event
	eventType := "dns_allowed"
	if !allowed {
		eventType = "dns_blocked"
	}

	f.publishEvent(eventType, map[string]interface{}{
		"domain": domain,
		"status": status,
	})
}

// IsBlocked checks if a connection is in the dynamic blocklist (by IP:port or domain pattern)
func (f *FilterObserver) IsBlocked(protocol, ip string, port uint16) bool {
	ip = normalizeIP(ip)
	key := ConnectionKey{
		Protocol: protocol,
		IP:       ip,
		Port:     port,
	}

	f.dynamicBlocklistMu.RLock()
	_, blocked := f.dynamicBlocklist[key]
	if !blocked {
		// Addresses answered for a blocked name, kept per rule.
		for _, entry := range f.domainBlocklist {
			if _, ok := entry.ips[ip]; ok {
				blocked = true
				break
			}
		}
	}
	if !blocked {
		// Check every name answered with this IP, not only the last one, so
		// that another name resolving to the same address does not lift
		// the block.
	names:
		for _, domain := range f.domainsForIP(ip) {
			for _, entry := range f.domainBlocklist {
				if entry.compiled.MatchString(domain) {
					blocked = true
					break names
				}
			}
		}
	}
	f.dynamicBlocklistMu.RUnlock()

	return blocked
}

// MatchesDynamicAllowlist checks if a domain matches any dynamic allowlist entry
func (f *FilterObserver) MatchesDynamicAllowlist(domain string) bool {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()

	for _, entry := range f.dynamicAllowlist {
		if entry.compiled.MatchString(domain) {
			return true
		}
	}
	return false
}

// AddAllowlistDomain adds a domain to the dynamic allowlist.
// Allowing "example.com" also allows "*.example.com".
// The domain is normalized with NormalizeDomain; an empty result is ignored.
func (f *FilterObserver) AddAllowlistDomain(domain string) {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return
	}
	compiled := regexp.MustCompile(`(^|\.)` + regexp.QuoteMeta(domain) + `$`)

	f.dynamicAllowlistMu.Lock()
	f.dynamicAllowlist[domain] = &DomainAllowlistEntry{
		Domain:   domain,
		compiled: compiled,
		AddedAt:  time.Now(),
	}
	f.dynamicAllowlistEnforced = true
	// Publish before unlocking, so that events for a rule follow the order
	// of its changes. Publishing never blocks.
	f.publishEvent("allowlist_updated", map[string]interface{}{
		"action": "added",
		"domain": domain,
	})
	f.dynamicAllowlistMu.Unlock()
}

// RemoveAllowlistDomain removes a domain from the dynamic allowlist
func (f *FilterObserver) RemoveAllowlistDomain(domain string) bool {
	domain = NormalizeDomain(domain)
	f.dynamicAllowlistMu.Lock()
	_, exists := f.dynamicAllowlist[domain]
	if exists {
		delete(f.dynamicAllowlist, domain)
		f.publishEvent("allowlist_updated", map[string]interface{}{
			"action": "removed",
			"domain": domain,
		})
	}
	f.dynamicAllowlistMu.Unlock()

	return exists
}

// AddBlocklistEntry adds an entry to the dynamic blocklist
func (f *FilterObserver) AddBlocklistEntry(protocol, ip string, port uint16, reason string) {
	ip = normalizeIP(ip)
	key := ConnectionKey{
		Protocol: protocol,
		IP:       ip,
		Port:     port,
	}

	f.dynamicBlocklistMu.Lock()
	f.dynamicBlocklist[key] = &BlocklistEntry{
		Protocol: protocol,
		IP:       ip,
		Port:     port,
		AddedAt:  time.Now(),
		Reason:   reason,
	}
	// Publish before unlocking, so that events for a rule follow the order
	// of its changes.
	f.publishEvent("blocklist_updated", map[string]interface{}{
		"action":   "added",
		"protocol": protocol,
		"ip":       ip,
		"port":     port,
		"reason":   reason,
	})
	f.dynamicBlocklistMu.Unlock()
}

// RemoveBlocklistEntry removes an entry from the dynamic blocklist
func (f *FilterObserver) RemoveBlocklistEntry(protocol, ip string, port uint16) bool {
	ip = normalizeIP(ip)
	key := ConnectionKey{
		Protocol: protocol,
		IP:       ip,
		Port:     port,
	}

	f.dynamicBlocklistMu.Lock()
	_, exists := f.dynamicBlocklist[key]
	if exists {
		delete(f.dynamicBlocklist, key)
		f.publishEvent("blocklist_updated", map[string]interface{}{
			"action":   "removed",
			"protocol": protocol,
			"ip":       ip,
			"port":     port,
		})
	}
	f.dynamicBlocklistMu.Unlock()

	return exists
}

// RecordDNSResolution records IP→domain mappings from DNS A-record resolutions
func (f *FilterObserver) RecordDNSResolution(domain string, ips []string) {
	f.recordResolution(domain, ips)
	// Only after the cache is updated: AddDomainBlocklistEntry reads the
	// cache, so a rule added meanwhile still covers these addresses.
	f.blockAnsweredAddresses(domain, ips)
}

// recordResolution adds an answer to the DNS caches.
func (f *FilterObserver) recordResolution(domain string, ips []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := f.now()
	for _, ip := range ips {
		ip = normalizeIP(ip)
		entry, exists := f.dnsCache[ip]
		if !exists && len(f.dnsCache) >= f.maxEntries {
			f.evictOldestDNSCacheEntry()
		}
		if entry.names == nil {
			entry.names = make(map[string]time.Time)
		}
		if _, known := entry.names[domain]; !known && len(entry.names) >= maxNamesPerIP {
			evictOldestName(entry.names)
		}
		entry.names[domain] = now
		entry.domain = domain
		entry.lastSeen = now
		if exists {
			f.dnsCacheOrder.MoveToBack(entry.elem)
		} else {
			entry.elem = f.dnsCacheOrder.PushBack(ip)
		}
		f.dnsCache[ip] = entry

		key := domainIPKey{domain: domain, ip: ip}
		pairing, exists := f.domainIPs[key]
		if !exists && len(f.domainIPs) >= f.maxEntries {
			f.evictDomainIPs(now)
		}
		pairing.seen = now
		if exists {
			f.domainIPOrder.MoveToBack(pairing.elem)
		} else {
			pairing.elem = f.domainIPOrder.PushBack(key)
		}
		f.domainIPs[key] = pairing
	}
}

// ResolvedTo reports whether the DNS server answered a query for domain with
// ip within the last dnsAnswerRetention. domain must be lowercase without a
// trailing dot, as recorded by the DNS server.
func (f *FilterObserver) ResolvedTo(domain, ip string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	pairing, ok := f.domainIPs[domainIPKey{domain: domain, ip: normalizeIP(ip)}]
	return ok && f.now().Sub(pairing.seen) <= dnsAnswerRetention
}

// evictOldestDNSCacheEntry removes the IP→domain mapping answered longest
// ago. Caller must hold f.mu.
func (f *FilterObserver) evictOldestDNSCacheEntry() {
	oldest := f.dnsCacheOrder.Front()
	if oldest == nil {
		return
	}
	delete(f.dnsCache, f.dnsCacheOrder.Remove(oldest).(string))
}

// evictDomainIPs makes room in domainIPs: it removes every expired pairing,
// and if none had expired, the pairing answered longest ago. Caller must
// hold f.mu.
func (f *FilterObserver) evictDomainIPs(now time.Time) {
	removed := false
	for e := f.domainIPOrder.Front(); e != nil; {
		key := e.Value.(domainIPKey)
		if now.Sub(f.domainIPs[key].seen) <= dnsAnswerRetention {
			break
		}
		next := e.Next()
		f.domainIPOrder.Remove(e)
		delete(f.domainIPs, key)
		removed = true
		e = next
	}
	if oldest := f.domainIPOrder.Front(); !removed && oldest != nil {
		delete(f.domainIPs, f.domainIPOrder.Remove(oldest).(domainIPKey))
	}
}

// normalizeIP returns the canonical text form of ip so that, for example,
// differently written IPv6 addresses compare equal. Unparsable input is
// returned unchanged.
func normalizeIP(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

// LookupDomain returns the domain name for an IP from the DNS cache
func (f *FilterObserver) LookupDomain(ip string) string {
	f.mu.RLock()
	domain := f.dnsCache[normalizeIP(ip)].domain
	f.mu.RUnlock()
	return domain
}

// domainsForIP returns every name the DNS server answered with ip. The
// caller must not hold f.mu exclusively, but may hold other locks; it
// acquires f.mu.RLock internally.
func (f *FilterObserver) domainsForIP(ip string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	names := make([]string, 0, len(f.dnsCache[ip].names))
	for name := range f.dnsCache[ip].names {
		names = append(names, name)
	}
	return names
}

// evictOldestName removes the name answered longest ago from names.
func evictOldestName(names map[string]time.Time) {
	var oldestName string
	var oldest time.Time
	first := true
	for name, seen := range names {
		if first || seen.Before(oldest) {
			oldestName, oldest, first = name, seen, false
		}
	}
	if !first {
		delete(names, oldestName)
	}
}

// AddDomainBlocklistEntry blocks a domain and all its subdomains.
// For example, blocking "example.com" also blocks "www.example.com".
// The domain is normalized with NormalizeDomain; an empty result is ignored.
func (f *FilterObserver) AddDomainBlocklistEntry(domain, reason string) {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return
	}
	compiled := regexp.MustCompile(`(^|\.)` + regexp.QuoteMeta(domain) + `$`)

	f.dynamicBlocklistMu.Lock()
	entry := &DomainBlocklistEntry{
		Domain:   domain,
		compiled: compiled,
		AddedAt:  time.Now(),
		Reason:   reason,
		ips:      make(map[string]struct{}),
	}
	if old, ok := f.domainBlocklist[domain]; ok {
		entry.ips = old.ips
	}
	// Take the addresses the guest has already been given for matching
	// names. Answers recorded later are added by blockAnsweredAddresses;
	// RecordDNSResolution updates the cache before that, so an answer
	// recorded while this runs is caught by one or the other.
	f.mu.RLock()
	for ip, cached := range f.dnsCache {
		for name := range cached.names {
			if compiled.MatchString(name) {
				entry.ips[ip] = struct{}{}
				break
			}
		}
	}
	f.mu.RUnlock()
	f.domainBlocklist[domain] = entry
	// Publish before unlocking, so that events for a rule follow the order
	// of its changes.
	f.publishEvent("blocklist_updated", map[string]interface{}{
		"action": "added",
		"domain": domain,
		"reason": reason,
	})
	f.dynamicBlocklistMu.Unlock()
}

// blockAnsweredAddresses adds ips, answered for domain, to every domain
// block that matches domain. Caller must not hold f.mu.
func (f *FilterObserver) blockAnsweredAddresses(domain string, ips []string) {
	f.dynamicBlocklistMu.Lock()
	defer f.dynamicBlocklistMu.Unlock()
	for _, entry := range f.domainBlocklist {
		if !entry.compiled.MatchString(domain) {
			continue
		}
		for _, ip := range ips {
			entry.ips[normalizeIP(ip)] = struct{}{}
		}
	}
}

// IsDomainBlocked reports whether domain, or a parent domain, is in the
// domain blocklist. The name is normalized with NormalizeDomain.
func (f *FilterObserver) IsDomainBlocked(domain string) bool {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return false
	}
	f.dynamicBlocklistMu.RLock()
	defer f.dynamicBlocklistMu.RUnlock()
	for _, entry := range f.domainBlocklist {
		if entry.compiled.MatchString(domain) {
			return true
		}
	}
	return false
}

// RemoveDomainBlocklistEntry removes a domain from the dynamic blocklist
func (f *FilterObserver) RemoveDomainBlocklistEntry(domain string) bool {
	domain = NormalizeDomain(domain)
	f.dynamicBlocklistMu.Lock()
	_, exists := f.domainBlocklist[domain]
	if exists {
		delete(f.domainBlocklist, domain)
		f.publishEvent("blocklist_updated", map[string]interface{}{
			"action": "removed",
			"domain": domain,
		})
	}
	f.dynamicBlocklistMu.Unlock()

	return exists
}

// GetDomainBlocklistEntries returns all domain blocklist entries
func (f *FilterObserver) GetDomainBlocklistEntries() []*DomainBlocklistEntry {
	f.dynamicBlocklistMu.RLock()
	defer f.dynamicBlocklistMu.RUnlock()

	// Return copies: changing a stored entry would change what is reported
	// but not what is enforced.
	var result []*DomainBlocklistEntry
	for _, entry := range f.domainBlocklist {
		snapshot := *entry
		snapshot.ips = nil
		result = append(result, &snapshot)
	}
	return result
}

// ClearHistory clears all tracked connection and DNS history
func (f *FilterObserver) ClearHistory() (int, int) {
	f.mu.Lock()
	connectionCount := len(f.connections)
	dnsCount := len(f.dnsQueries)
	f.connections = make(map[ConnectionKey]*ConnectionRecord)
	f.dnsQueries = make(map[string]*DNSRecord)
	f.connectionOrder.Init()
	f.connectionElems = make(map[ConnectionKey]*list.Element)
	f.dnsQueryOrder.Init()
	f.dnsQueryElems = make(map[string]*list.Element)
	f.mu.Unlock()

	return connectionCount, dnsCount
}

// GetConnections returns all tracked connections
func (f *FilterObserver) GetConnections(statusFilter string) []*ConnectionRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()

	// Return copies: the stored records keep changing after the lock is
	// released.
	var result []*ConnectionRecord
	for _, record := range f.connections {
		if statusFilter == "" || record.Status == statusFilter {
			snapshot := *record
			result = append(result, &snapshot)
		}
	}
	return result
}

// GetDNSQueries returns all tracked DNS queries
func (f *FilterObserver) GetDNSQueries(statusFilter string) []*DNSRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()

	// Return copies: the stored records keep changing after the lock is
	// released.
	var result []*DNSRecord
	for _, record := range f.dnsQueries {
		if statusFilter == "" || record.Status == statusFilter {
			snapshot := *record
			result = append(result, &snapshot)
		}
	}
	return result
}

// GetAllowlistDomains returns all dynamic allowlist domain entries
func (f *FilterObserver) GetAllowlistDomains() []*DomainAllowlistEntry {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()
	return f.allowlistDomainsLocked()
}

// allowlistDomainsLocked returns copies of the dynamic allowlist entries.
// Caller must hold dynamicAllowlistMu.
func (f *FilterObserver) allowlistDomainsLocked() []*DomainAllowlistEntry {
	var result []*DomainAllowlistEntry
	for _, entry := range f.dynamicAllowlist {
		snapshot := *entry
		result = append(result, &snapshot)
	}
	return result
}

// GetConfigAllowlistPatterns returns all config-sourced allowlist pattern strings
func (f *FilterObserver) GetConfigAllowlistPatterns() []string {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()
	return f.configAllowlistPatternsLocked()
}

// configAllowlistPatternsLocked returns the config allowlist patterns.
// Caller must hold dynamicAllowlistMu.
func (f *FilterObserver) configAllowlistPatternsLocked() []string {
	result := make([]string, 0, len(f.configAllowlist))
	for pattern := range f.configAllowlist {
		result = append(result, pattern)
	}
	return result
}

// AllowlistSnapshot returns the dynamic allowlist entries, the config
// patterns and whether the allowlist is enforced, read together so that
// they describe one state.
func (f *FilterObserver) AllowlistSnapshot() (domains []*DomainAllowlistEntry, configPatterns []string, enforced bool) {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()
	return f.allowlistDomainsLocked(), f.configAllowlistPatternsLocked(),
		f.dynamicAllowlistEnforced || len(f.configAllowlist) > 0
}

// GetBlocklistEntries returns all blocklist entries
func (f *FilterObserver) GetBlocklistEntries() []*BlocklistEntry {
	f.dynamicBlocklistMu.RLock()
	defer f.dynamicBlocklistMu.RUnlock()

	// Return copies: changing a stored entry would change what is reported
	// but not what is enforced.
	var result []*BlocklistEntry
	for _, entry := range f.dynamicBlocklist {
		snapshot := *entry
		result = append(result, &snapshot)
	}
	return result
}

// GetStats returns current statistics
func (f *FilterObserver) GetStats() map[string]interface{} {
	f.stats.RLock()
	defer f.stats.RUnlock()

	f.dynamicAllowlistMu.RLock()
	f.dynamicBlocklistMu.RLock()
	allowlistCount := len(f.configAllowlist) + len(f.dynamicAllowlist)
	blocklistCount := len(f.dynamicBlocklist) + len(f.domainBlocklist)
	f.dynamicBlocklistMu.RUnlock()
	f.dynamicAllowlistMu.RUnlock()

	return map[string]interface{}{
		"total_connections":   f.stats.TotalConnections,
		"blocked_connections": f.stats.BlockedConnections,
		"allowed_connections": f.stats.AllowedConnections,
		"total_dns_queries":   f.stats.TotalDNSQueries,
		"blocked_dns_queries": f.stats.BlockedDNSQueries,
		"uptime_seconds":      int64(time.Since(f.stats.StartTime).Seconds()),
		"allowlist_patterns":  allowlistCount,
		"blocklist_entries":   blocklistCount,
		"block_all_outbound":  f.blockAllOutbound.Load(),
	}
}

// HasDynamicAllowlist reports whether any dynamic allowlist patterns are configured
func (f *FilterObserver) HasDynamicAllowlist() bool {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()
	return len(f.dynamicAllowlist) > 0
}

// Errors returned by DisableDynamicAllowlistEnforcement when disabling would
// not turn enforcement off.
var (
	ErrAllowlistEntriesRemain    = errors.New("dynamic allowlist entries remain; remove them first")
	ErrAllowlistEnforcedByConfig = errors.New("allowlist enforcement is set by config patterns and cannot be disabled at runtime")
)

// AllowlistEnforced reports whether allowlist enforcement is on: config
// patterns were set with SetConfigAllowlist, or a dynamic allowlist entry has
// been added and enforcement was not disabled since. Enforcement started by
// the dynamic allowlist stays on after its last entry is removed (everything
// but DNS and gateway traffic is then blocked) until it is turned off with
// DisableDynamicAllowlistEnforcement.
func (f *FilterObserver) AllowlistEnforced() bool {
	f.dynamicAllowlistMu.RLock()
	defer f.dynamicAllowlistMu.RUnlock()
	return f.dynamicAllowlistEnforced || len(f.configAllowlist) > 0
}

// DisableDynamicAllowlistEnforcement turns off enforcement started by the
// dynamic allowlist. It refuses, leaving enforcement on, when that would not
// turn enforcement off: dynamic entries remain (ErrAllowlistEntriesRemain) or
// config patterns are set (ErrAllowlistEnforcedByConfig). Adding a dynamic
// entry afterwards turns enforcement on again.
func (f *FilterObserver) DisableDynamicAllowlistEnforcement() error {
	f.dynamicAllowlistMu.Lock()
	switch {
	case len(f.configAllowlist) > 0:
		f.dynamicAllowlistMu.Unlock()
		return ErrAllowlistEnforcedByConfig
	case len(f.dynamicAllowlist) > 0:
		f.dynamicAllowlistMu.Unlock()
		return ErrAllowlistEntriesRemain
	}
	wasEnforced := f.dynamicAllowlistEnforced
	f.dynamicAllowlistEnforced = false
	f.dynamicAllowlistMu.Unlock()

	if wasEnforced {
		f.publishEvent("allowlist_updated", map[string]interface{}{
			"action": "enforcement_disabled",
		})
	}
	return nil
}

// evictOldestConnection removes the connection record with the oldest LastSeen.
// Caller must hold f.mu.
func (f *FilterObserver) evictOldestConnection() {
	oldest := f.connectionOrder.Front()
	if oldest == nil {
		return
	}
	key := f.connectionOrder.Remove(oldest).(ConnectionKey)
	delete(f.connections, key)
	delete(f.connectionElems, key)
}

// evictOldestDNS removes the DNS record seen longest ago.
// Caller must hold f.mu.
func (f *FilterObserver) evictOldestDNS() {
	oldest := f.dnsQueryOrder.Front()
	if oldest == nil {
		return
	}
	domain := f.dnsQueryOrder.Remove(oldest).(string)
	delete(f.dnsQueries, domain)
	delete(f.dnsQueryElems, domain)
}

// SetConfigAllowlist stores the config-sourced allowlist patterns
// SetBlockAllOutbound records whether blockAllOutbound is set, for GetStats.
func (f *FilterObserver) SetBlockAllOutbound(enabled bool) {
	f.blockAllOutbound.Store(enabled)
}

func (f *FilterObserver) SetConfigAllowlist(patterns []*regexp.Regexp) {
	f.dynamicAllowlistMu.Lock()
	defer f.dynamicAllowlistMu.Unlock()

	for _, compiled := range patterns {
		pattern := compiled.String()
		f.configAllowlist[pattern] = &ConfigAllowlistEntry{
			Pattern: pattern,
			AddedAt: time.Now(),
		}
	}
}
