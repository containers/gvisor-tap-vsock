package filter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// Mux returns the HTTP handler for the filter API
func (f *FilterObserver) Mux() http.Handler {
	mux := http.NewServeMux()

	// Connection endpoints
	mux.HandleFunc("/connections", f.handleConnections)
	mux.HandleFunc("/connections/blocked", f.handleConnectionsBlocked)
	mux.HandleFunc("/connections/allowed", f.handleConnectionsAllowed)

	// DNS endpoints
	mux.HandleFunc("/dns/queries", f.handleDNSQueries)
	mux.HandleFunc("/dns/blocked", f.handleDNSBlocked)

	// Allowlist endpoints
	mux.HandleFunc("/allowlist", f.handleAllowlist)
	mux.HandleFunc("/allowlist/enforcement", f.handleAllowlistEnforcement)

	// Blocklist endpoints
	mux.HandleFunc("/blocklist", f.handleBlocklist)

	// Stats endpoint
	mux.HandleFunc("/stats", f.handleStats)

	// History endpoint
	mux.HandleFunc("/history", f.handleHistory)

	// SSE events endpoint
	mux.HandleFunc("/events", f.handleEvents)

	return mux
}

// handleConnections handles GET /connections
func (f *FilterObserver) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	connections := f.GetConnections("")
	response := map[string]interface{}{
		"connections": connectionsToJSON(connections),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleConnectionsBlocked handles GET /connections/blocked
func (f *FilterObserver) handleConnectionsBlocked(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	connections := f.GetConnections("blocked")
	response := map[string]interface{}{
		"connections": connectionsToJSON(connections),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleConnectionsAllowed handles GET /connections/allowed
func (f *FilterObserver) handleConnectionsAllowed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	connections := f.GetConnections("allowed")
	response := map[string]interface{}{
		"connections": connectionsToJSON(connections),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleDNSQueries handles GET /dns/queries
func (f *FilterObserver) handleDNSQueries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	queries := f.GetDNSQueries("")
	response := map[string]interface{}{
		"queries": dnsQueriesToJSON(queries),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleDNSBlocked handles GET /dns/blocked
func (f *FilterObserver) handleDNSBlocked(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	queries := f.GetDNSQueries("blocked")
	response := map[string]interface{}{
		"queries": dnsQueriesToJSON(queries),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleAllowlist handles GET/POST/DELETE /allowlist
func (f *FilterObserver) handleAllowlist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		f.handleAllowlistGet(w, r)
	case http.MethodPost:
		f.handleAllowlistPost(w, r)
	case http.MethodDelete:
		f.handleAllowlistDelete(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleAllowlistEnforcement handles DELETE /allowlist/enforcement, which
// turns off enforcement started by the dynamic allowlist. It answers 409
// Conflict, with enforcement left on, when dynamic entries remain or config
// patterns enforce the allowlist.
func (f *FilterObserver) handleAllowlistEnforcement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	response := map[string]interface{}{"success": true}
	status := http.StatusOK
	if err := f.DisableDynamicAllowlistEnforcement(); err != nil {
		response["success"] = false
		response["error"] = err.Error()
		status = http.StatusConflict
	}
	response["enforced"] = f.AllowlistEnforced()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The status is already written, so an encoding error cannot be reported.
	_ = json.NewEncoder(w).Encode(response)
}

// handleAllowlistGet handles GET /allowlist
func (f *FilterObserver) handleAllowlistGet(w http.ResponseWriter, r *http.Request) {
	// One snapshot, so that the entries and the enforcement state agree.
	domains, configPatterns, enforced := f.AllowlistSnapshot()

	response := map[string]interface{}{
		"domains":         domainAllowlistToJSON(domains),
		"config_patterns": configPatterns,
		"enforced":        enforced,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleAllowlistPost handles POST /allowlist
func (f *FilterObserver) handleAllowlistPost(w http.ResponseWriter, r *http.Request) {
	body, ok := readRequestBody(w, r)
	if !ok {
		return
	}

	var req struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	var err error
	req.Domain, err = canonicalDomain(req.Domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	f.AddAllowlistDomain(req.Domain)

	response := map[string]interface{}{
		"success": true,
		"domain":  req.Domain,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleAllowlistDelete handles DELETE /allowlist
func (f *FilterObserver) handleAllowlistDelete(w http.ResponseWriter, r *http.Request) {
	body, ok := readRequestBody(w, r)
	if !ok {
		return
	}

	var req struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	var err error
	req.Domain, err = canonicalDomain(req.Domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	removed := f.RemoveAllowlistDomain(req.Domain)
	response := map[string]interface{}{
		"success": removed,
		"removed": removed,
	}

	if !removed {
		response["note"] = "Domain not found in dynamic allowlist"
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleBlocklist handles GET/POST/DELETE /blocklist
func (f *FilterObserver) handleBlocklist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		f.handleBlocklistGet(w, r)
	case http.MethodPost:
		f.handleBlocklistPost(w, r)
	case http.MethodDelete:
		f.handleBlocklistDelete(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleBlocklistGet handles GET /blocklist
func (f *FilterObserver) handleBlocklistGet(w http.ResponseWriter, r *http.Request) {
	entries := f.GetBlocklistEntries()
	domainEntries := f.GetDomainBlocklistEntries()
	response := map[string]interface{}{
		"entries":        blocklistToJSON(entries),
		"domain_entries": domainBlocklistToJSON(domainEntries),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleBlocklistPost handles POST /blocklist
func (f *FilterObserver) handleBlocklistPost(w http.ResponseWriter, r *http.Request) {
	body, ok := readRequestBody(w, r)
	if !ok {
		return
	}

	var req struct {
		Protocol string `json:"protocol"`
		IP       string `json:"ip"`
		Port     uint16 `json:"port"`
		Domain   string `json:"domain"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if req.Domain != "" {
		var err error
		req.Domain, err = canonicalDomain(req.Domain)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.AddDomainBlocklistEntry(req.Domain, req.Reason)

		response := map[string]interface{}{
			"success": true,
			"blocked": true,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			http.Error(w, "failed to encode response", http.StatusInternalServerError)
			return
		}
		return
	}

	if err := validateBlocklistTarget(req.Protocol, req.IP, req.Port); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	f.AddBlocklistEntry(req.Protocol, req.IP, req.Port, req.Reason)

	response := map[string]interface{}{
		"success": true,
		"blocked": true,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleBlocklistDelete handles DELETE /blocklist
func (f *FilterObserver) handleBlocklistDelete(w http.ResponseWriter, r *http.Request) {
	body, ok := readRequestBody(w, r)
	if !ok {
		return
	}

	var req struct {
		Protocol string `json:"protocol"`
		IP       string `json:"ip"`
		Port     uint16 `json:"port"`
		Domain   string `json:"domain"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if req.Domain != "" {
		var err error
		req.Domain, err = canonicalDomain(req.Domain)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		removed := f.RemoveDomainBlocklistEntry(req.Domain)
		response := map[string]interface{}{
			"success": removed,
			"removed": removed,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			http.Error(w, "failed to encode response", http.StatusInternalServerError)
			return
		}
		return
	}

	if err := validateBlocklistTarget(req.Protocol, req.IP, req.Port); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	removed := f.RemoveBlocklistEntry(req.Protocol, req.IP, req.Port)
	response := map[string]interface{}{
		"success": removed,
		"removed": removed,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleStats handles GET /stats
func (f *FilterObserver) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats := f.GetStats()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// handleHistory handles DELETE /history
func (f *FilterObserver) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	connectionCount, dnsCount := f.ClearHistory()

	response := map[string]interface{}{
		"success": true,
		"cleared": map[string]int{
			"connections": connectionCount,
			"dns_queries": dnsCount,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
}

// sseWriteTimeout bounds each write of the event stream, so a client that
// stops reading cannot hold its handler and subscription forever.
var sseWriteTimeout = 10 * time.Second

// handleEvents handles GET /events (Server-Sent Events)
func (f *FilterObserver) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Set headers for SSE
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// The stream stays open, so the server's fixed write timeout, which
	// would end it, is replaced: each write and flush gets its own
	// deadline, so a client that stops reading is dropped, and the deadline
	// is lifted while waiting for the next event, so an idle stream stays
	// open. The controller reaches through wrappers such as apilog's. A
	// writer without write deadlines could block a write, and with it this
	// handler and its subscription, forever, so the stream is refused.
	rc := http.NewResponseController(w)
	setDeadline := func(t time.Time) bool {
		return rc.SetWriteDeadline(t) == nil
	}
	if !setDeadline(time.Now().Add(sseWriteTimeout)) {
		http.Error(w, "event stream needs a connection with write deadlines", http.StatusInternalServerError)
		return
	}

	// Create subscriber
	ch := f.Subscribe()
	defer f.Unsubscribe(ch)

	// Send the headers now, so the client sees the stream open before the
	// first event.
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil || !setDeadline(time.Time{}) {
		return
	}

	// Send events
	for {
		select {
		case event, ok := <-ch:
			if !ok {
				return
			}

			sseData, err := FormatSSE(event)
			if err != nil {
				continue
			}

			if !setDeadline(time.Now().Add(sseWriteTimeout)) {
				return
			}
			if _, err := fmt.Fprint(w, sseData); err != nil {
				return
			}
			if err := rc.Flush(); err != nil || !setDeadline(time.Time{}) {
				return
			}

		case <-r.Context().Done():
			return
		}
	}
}

// Helper functions to convert structs to JSON-friendly maps

func connectionsToJSON(connections []*ConnectionRecord) []map[string]interface{} {
	// make, not var: an empty list is encoded as [], not null.
	result := make([]map[string]interface{}, 0, len(connections))
	for _, conn := range connections {
		result = append(result, map[string]interface{}{
			"protocol":         conn.Key.Protocol,
			"destination_ip":   conn.Key.IP,
			"destination_port": conn.Key.Port,
			"sni":              conn.SNI,
			"domain":           conn.Domain,
			"status":           conn.Status,
			"count":            conn.Count,
			"first_seen":       conn.FirstSeen.Format("2006-01-02T15:04:05Z07:00"),
			"last_seen":        conn.LastSeen.Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	return result
}

func dnsQueriesToJSON(queries []*DNSRecord) []map[string]interface{} {
	// make, not var: an empty list is encoded as [], not null.
	result := make([]map[string]interface{}, 0, len(queries))
	for _, query := range queries {
		result = append(result, map[string]interface{}{
			"domain":     query.Domain,
			"status":     query.Status,
			"count":      query.Count,
			"first_seen": query.FirstSeen.Format("2006-01-02T15:04:05Z07:00"),
			"last_seen":  query.LastSeen.Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	return result
}

func blocklistToJSON(entries []*BlocklistEntry) []map[string]interface{} {
	// make, not var: an empty list is encoded as [], not null.
	result := make([]map[string]interface{}, 0, len(entries))
	for _, entry := range entries {
		result = append(result, map[string]interface{}{
			"protocol": entry.Protocol,
			"ip":       entry.IP,
			"port":     entry.Port,
			"added_at": entry.AddedAt.Format("2006-01-02T15:04:05Z07:00"),
			"reason":   entry.Reason,
		})
	}
	return result
}

func domainAllowlistToJSON(entries []*DomainAllowlistEntry) []map[string]interface{} {
	// make, not var: an empty list is encoded as [], not null.
	result := make([]map[string]interface{}, 0, len(entries))
	for _, entry := range entries {
		result = append(result, map[string]interface{}{
			"domain":   entry.Domain,
			"added_at": entry.AddedAt.Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	return result
}

func domainBlocklistToJSON(entries []*DomainBlocklistEntry) []map[string]interface{} {
	// make, not var: an empty list is encoded as [], not null.
	result := make([]map[string]interface{}, 0, len(entries))
	for _, entry := range entries {
		result = append(result, map[string]interface{}{
			"domain":   entry.Domain,
			"added_at": entry.AddedAt.Format("2006-01-02T15:04:05Z07:00"),
			"reason":   entry.Reason,
		})
	}
	return result
}

// readRequestBody reads a policy mutation request's body, up to
// maxRequestBodyBytes. On failure it writes the error response (413 for an
// oversized body) and returns false.
func readRequestBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
		}
		return nil, false
	}
	return body, true
}

// maxRequestBodyBytes bounds the body of a policy mutation request, which
// holds one small JSON object.
const maxRequestBodyBytes = 64 << 10

// canonicalDomain returns the form of a domain rule that is validated, stored
// and reported: NormalizeDomain's, which the observer applies again, so it
// must not change once more. Names that are empty or have an empty label
// (such as "..", ".example.com" or "example.com..") are rejected.
func canonicalDomain(raw string) (string, error) {
	domain := NormalizeDomain(raw)
	if domain == "" {
		return "", errors.New("domain is required")
	}
	// Only surrounding whitespace is trimmed; inside, it would make the
	// observer, which trims again, store a different name.
	if strings.IndexFunc(domain, unicode.IsSpace) >= 0 {
		return "", fmt.Errorf("domain %q contains whitespace", strings.TrimSpace(raw))
	}
	if net.ParseIP(domain) != nil {
		return "", fmt.Errorf("%q is an IP address, not a domain name", strings.TrimSpace(raw))
	}
	// Rules match host names, so anything else (a URL, a path, a port, a
	// wildcard) would install a rule that never matches.
	if len(domain) > maxDomainLen {
		return "", fmt.Errorf("domain %q is longer than %d characters", strings.TrimSpace(raw), maxDomainLen)
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" {
			return "", fmt.Errorf("domain %q has an empty label", strings.TrimSpace(raw))
		}
		if len(label) > maxLabelLen {
			return "", fmt.Errorf("domain %q has a label longer than %d characters", strings.TrimSpace(raw), maxLabelLen)
		}
		for _, c := range label {
			if !isHostnameChar(c) {
				return "", fmt.Errorf("domain %q is not a host name: %q is not allowed", strings.TrimSpace(raw), c)
			}
		}
	}
	return domain, nil
}

// Host-name length limits (RFC 1035 §2.3.4).
const (
	maxDomainLen = 253
	maxLabelLen  = 63
)

// isHostnameChar reports whether c may appear in a normalized (lowercase)
// host name label. Underscores are accepted for names such as
// _dmarc.example.com.
func isHostnameChar(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// validateBlocklistTarget checks the protocol/ip/port of an IP-based blocklist
// entry. ICMP has no ports, so an ICMP entry must leave the port unset.
func validateBlocklistTarget(protocol, ip string, port uint16) error {
	if protocol == "" || ip == "" {
		return errors.New("protocol/ip/port or domain is required")
	}
	if net.ParseIP(ip) == nil {
		return errors.New("ip is not a valid IP address")
	}
	switch protocol {
	case "tcp", "udp":
		if port == 0 {
			return errors.New("protocol/ip/port or domain is required")
		}
	case "icmp":
		if port != 0 {
			return errors.New("port must be omitted for icmp")
		}
	default:
		return errors.New("protocol must be tcp, udp or icmp")
	}
	return nil
}
