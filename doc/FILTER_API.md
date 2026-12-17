# Filter REST API Documentation

The Filter API provides runtime observability and control over outbound network filtering in gvisor-tap-vsock.

## Base Path

All endpoints are available under `/services/filter/`

## Authentication

The filter API has no authentication of its own. Its routes are served on gvproxy's host-side endpoints, the control endpoint (`--listen`) and the services endpoint (`--services`), which also serve the existing port forwarding, DNS and tunnel APIs without a token. The API token (`--api-token-file`) only protects the gateway endpoint that the VM reaches, and the filter routes are not served there.

Whoever can connect to the control or services endpoint can therefore read and clear the connection and DNS history and change the allowlist and blocklist. Use Unix sockets, whose file permissions control access (gvproxy creates them with mode `0600`), and do not expose a TCP control or services endpoint to untrusted clients.

## Endpoints

### Connection Observability

#### `GET /services/filter/connections`

Lists all tracked connections (both allowed and blocked) with aggregated statistics.

**Response:**
```json
{
  "connections": [
    {
      "protocol": "tcp",
      "destination_ip": "142.250.80.46",
      "destination_port": 443,
      "sni": "www.example.com",
      "domain": "www.example.com",
      "status": "allowed",
      "count": 42,
      "first_seen": "2026-04-22T10:30:00Z",
      "last_seen": "2026-04-22T11:45:00Z"
    }
  ]
}
```

The `domain` field is populated from the TLS SNI or from the DNS cache (when the VM resolved the domain through gvisor-tap-vsock's DNS handler). The SNI is only read from connections to port 443 while an allowlist is enforced; other connections, including HTTPS without an enforced allowlist, are not inspected and take their domain from the DNS cache. The `sni` field is kept for backward compatibility and contains the TLS Server Name Indication, normalized: lowercased, with a trailing dot removed.

A record keeps the first non-empty `sni` and `domain` it was given. Later DNS answers change the label given to new records, not the labels already stored in history.

Only traffic that reaches the TCP, UDP and ICMP forwarders (ICMP echo requests) is filtered and recorded. Services gvproxy answers itself on the gateway address, such as the embedded DNS server, never reach them. Other traffic is filtered even when it is addressed to the gateway: `blockAllOutbound` blocks it, and an enforced allowlist lets traffic to the gateway address (`192.168.127.1` by default) through without inspection, while other non-443 TCP and all other UDP are blocked.

`protocol` is `tcp`, `udp` or `icmp`. ICMP records are ICMP echo requests (pings) the VM sent to external hosts; ICMP has no ports, so their `destination_port` is `0`, and every ping counts once in `count`.

#### `GET /services/filter/connections/blocked`

Lists only blocked connections.

#### `GET /services/filter/connections/allowed`

Lists only allowed connections.

### DNS Observability

#### `GET /services/filter/dns/queries`

Lists tracked DNS queries with aggregated counts.

**Response:**
```json
{
  "queries": [
    {
      "domain": "example.com",
      "status": "allowed",
      "count": 15,
      "first_seen": "2026-04-22T10:00:00Z",
      "last_seen": "2026-04-22T11:00:00Z"
    }
  ]
}
```

#### `GET /services/filter/dns/blocked`

Lists only blocked DNS queries.

### Allowlist Management

The allowlist supports two sources: **dynamic** (managed via REST API using plain domain names) and **config** (regex patterns from YAML config file). A dynamic entry automatically includes all its subdomains: allowing `github.com` also allows `api.github.com`, `raw.github.com`, etc. Config patterns do not: a name is allowed when the regular expression matches it, so each pattern must match every name it should cover. `^registry\.fedoraproject\.org$` does not allow `api.registry.fedoraproject.org`, and `^.*\.github\.com$` does not allow `github.com` itself; `(^|\.)github\.com$` covers both. A pattern matches any part of the name unless it is anchored, so `example\.com` also allows `notexample.com`.

#### `GET /services/filter/allowlist`

Get current allowlist entries. Dynamic entries are shown as domain names; config entries are shown as regex patterns.

**Response:**
```json
{
  "domains": [
    {
      "domain": "github.com",
      "added_at": "2026-04-22T10:30:00Z"
    }
  ],
  "config_patterns": [
    "^.*\\.example\\.com$"
  ],
  "enforced": true
}
```

`enforced` reports whether allowlist enforcement is on (see [Notes](#notes)).

#### `POST /services/filter/allowlist`

Add a domain to the dynamic allowlist at runtime. The domain and all its subdomains will be allowed.

The domain is normalized before it is stored: lowercased, with surrounding spaces and a trailing dot removed. The response returns the normalized name. A name that is empty after normalization, or that is not a host name (a URL, a path, a port, a wildcard, an IP address, characters other than letters, digits, `-` and `_`, or a name longer than 253 characters or with a label longer than 63), is rejected with `400 Bad Request`. The same applies to `DELETE /services/filter/allowlist` and to domains in the blocklist endpoints.

**Request:**
```json
{
  "domain": "trusted.org"
}
```

**Response:**
```json
{
  "success": true,
  "domain": "trusted.org"
}
```

#### `DELETE /services/filter/allowlist`

Remove a domain from the dynamic allowlist. Config-sourced patterns cannot be removed via the API.

**Request:**
```json
{
  "domain": "trusted.org"
}
```

**Response:**
```json
{
  "success": true,
  "removed": true
}
```

**Not found:**
```json
{
  "success": false,
  "removed": false,
  "note": "Domain not found in dynamic allowlist"
}
```

#### `DELETE /services/filter/allowlist/enforcement`

Turn off allowlist enforcement that was started by the dynamic allowlist. Adding a dynamic entry turns enforcement on, and removing the last entry does not turn it off (an empty allowlist allows nothing), so this is the only way to give the VM back its full outbound connectivity without restarting gvproxy. Adding a dynamic entry afterwards turns enforcement on again.

**Response:**
```json
{
  "success": true,
  "enforced": false
}
```

Returns `409 Conflict`, leaving enforcement on, when dynamic allowlist entries remain (remove them first) or when config patterns (`outboundAllow`) enforce the allowlist:
```json
{
  "success": false,
  "enforced": true,
  "error": "dynamic allowlist entries remain; remove them first"
}
```

### Blocklist Management

The blocklist supports two blocking modes: **IP-based** (block a specific IP:port:protocol, or an IP for ICMP) and **domain-based** (block all traffic to a domain and its subdomains, regardless of port or protocol). Blocking `example.com` automatically blocks `www.example.com`, `mail.example.com`, etc. Domain-based blocking works by address: when a domain block is added, it takes the addresses for matching names that are still in the DNS cache, and while it is in place, the DNS handler answers queries for matching names with `NXDOMAIN` (recorded as blocked DNS queries, local zones included), so no new addresses are handed out. These addresses stay blocked until the rule is removed, however full the DNS cache gets afterwards. Not covered, so block them by IP: an address the VM was given for the domain but that the DNS cache (capped at `maxFilterHistory`) had already evicted when the block was added; an address whose entry is still cached but no longer lists the domain, because each address keeps at most 32 names and newer names sharing it pushed the domain out; an address recorded under another name, as when the VM asks for the domain's CNAME and then looks up the target's address, or gets the address in a forwarded reply (an `ANY` query, for example) whose A or AAAA record names the CNAME target (a plain A or AAAA query for the domain is recorded under the domain, even when upstream followed a CNAME); and an address the VM obtained elsewhere (another resolver, DNS over HTTPS, a hard-coded IP). The VM must have resolved the domain through gvisor-tap-vsock's DNS handler for the block to apply to it.

#### `GET /services/filter/blocklist`

Get current dynamic blocklist entries (both IP-based and domain-based).

**Response:**
```json
{
  "entries": [
    {
      "protocol": "tcp",
      "ip": "10.0.0.5",
      "port": 443,
      "added_at": "2026-04-22T11:00:00Z",
      "reason": "user blocked"
    }
  ],
  "domain_entries": [
    {
      "domain": "evil.com",
      "added_at": "2026-04-22T11:00:00Z",
      "reason": "malicious"
    }
  ]
}
```

#### `POST /services/filter/blocklist`

Block by IP:port:protocol or by domain name. Blocking a domain automatically includes all its subdomains.

`protocol` must be `tcp`, `udp` or `icmp`. `port` is required for `tcp` and `udp`, and must be omitted for `icmp`. `ip` must be a valid IPv4 or IPv6 address, otherwise the request is rejected with `400 Bad Request`; it is stored in canonical form, so `2001:DB8::0:1` and `2001:db8::1` are the same entry. Blocklist entries apply to the address the VM connects to, before NAT, which is also the address connection records show.

**IP-based request:**
```json
{
  "protocol": "tcp",
  "ip": "10.0.0.5",
  "port": 443,
  "reason": "suspicious activity"
}
```

**ICMP request (blocks pings to 10.0.0.5):**
```json
{
  "protocol": "icmp",
  "ip": "10.0.0.5",
  "reason": "no pings"
}
```

**Domain-based request (blocks evil.com, www.evil.com, etc.):**
```json
{
  "domain": "evil.com",
  "reason": "malicious domain"
}
```

**Response:**
```json
{
  "success": true,
  "blocked": true
}
```

#### `DELETE /services/filter/blocklist`

Remove an entry from the blocklist (by IP:port or by domain).

**IP-based request:**
```json
{
  "protocol": "tcp",
  "ip": "10.0.0.5",
  "port": 443
}
```

**Domain-based request:**
```json
{
  "domain": "evil.com"
}
```

**Response:**
```json
{
  "success": true,
  "removed": true
}
```

### Statistics

#### `GET /services/filter/stats`

Overall filtering statistics.

**Response:**
```json
{
  "total_connections": 1234,
  "blocked_connections": 56,
  "allowed_connections": 1178,
  "total_dns_queries": 890,
  "blocked_dns_queries": 23,
  "uptime_seconds": 3600,
  "allowlist_patterns": 5,
  "blocklist_entries": 2,
  "block_all_outbound": false
}
```

`block_all_outbound` reports whether `blockAllOutbound` is set in the configuration gvproxy is running with. The counters count every connection and DNS query since gvproxy started; `DELETE /services/filter/history` does not reset them.

### History Management

#### `DELETE /services/filter/history`

Clear the connection and DNS query records. It does not clear the allowlist or blocklist, the statistics counters, or the DNS caches behind the SNI destination check and domain blocks: the addresses the DNS server handed out and the names recorded for each address. Those caches are policy state, and clearing them would let connections through that a domain block or the SNI check should refuse. A connection made after a clear can therefore still be labeled with a domain from a DNS answer recorded before it, so this endpoint does not remove all recorded DNS information.

**Response:**
```json
{
  "success": true,
  "cleared": {
    "connections": 1234,
    "dns_queries": 890
  }
}
```

### Real-Time Monitoring

#### `GET /services/filter/events`

Server-Sent Events (SSE) stream for real-time filtering decisions.

**Event Types:**
- `connection_blocked` - Connection blocked by allowlist or dynamic blocklist
- `connection_allowed` - Connection allowed
- `dns_blocked` - DNS query blocked
- `dns_allowed` - DNS query allowed
- `allowlist_updated` - Allowlist pattern added/removed, or enforcement disabled (`"action":"enforcement_disabled"`)
- `blocklist_updated` - Blocklist entry added/removed

Connection events carry a `reason`:

| Reason | Meaning |
|--------|---------|
| `allowed` | No policy restricted the connection |
| `allowlist match` | The TLS SNI matched the allowlist |
| `dial filter` | The embedder's `DialFilter` refused the connection |
| `dynamic blocklist` | The destination is in the dynamic blocklist |
| `blockAllOutbound` | `blockAllOutbound` is set |
| `not in allowlist` | An allowlist is enforced and the destination is not covered by it |
| `SNI parse error` | No SNI could be read from the TLS ClientHello |
| `SNI does not match destination` | The SNI does not resolve to the destination address |

Connection records and events are policy decisions: an allowed connection is recorded when the policy lets it through, before gvproxy dials the destination, whether or not that dial then succeeds.

**Event Format:**
```
event: connection_blocked
data: {"protocol":"tcp","ip":"10.0.0.5","port":443,"sni":"evil.com","reason":"not in allowlist"}

event: dns_allowed
data: {"domain":"example.com","status":"allowed"}

event: allowlist_updated
data: {"action":"added","domain":"trusted.org"}
```

**Usage with curl:**
```bash
curl --unix-socket /tmp/gvproxy-services.sock \
  http://localhost/services/filter/events
```

The stream needs a connection that supports write deadlines, as gvproxy's services server does: each write gets its own deadline, so a client that stops reading is dropped. A handler served through a `ResponseWriter` without write deadlines (for example, `Mux()` embedded in another server that hides them) answers `500 Internal Server Error` instead of opening an unbounded stream.

**Usage with JavaScript:**

A browser cannot connect to a Unix socket: with the services API on a Unix socket, as in the examples here, `EventSource` needs an HTTP endpoint on the same origin as the page that forwards to the socket (and that you protect, since the API changes filtering policy). For example, behind a reverse proxy serving `/services/filter/` from the socket:
```javascript
const eventSource = new EventSource('/services/filter/events');

eventSource.addEventListener('connection_blocked', (e) => {
  const data = JSON.parse(e.data);
  console.log('Connection blocked:', data);
});

eventSource.addEventListener('dns_blocked', (e) => {
  const data = JSON.parse(e.data);
  console.log('DNS blocked:', data);
});
```

## Usage Examples

### Using curl with Unix socket

```bash
# View statistics
curl --unix-socket /tmp/gvproxy-services.sock \
  http://localhost/services/filter/stats | jq

# View blocked connections
curl --unix-socket /tmp/gvproxy-services.sock \
  http://localhost/services/filter/connections/blocked | jq

# Add domain to allowlist (allows domain + all subdomains)
curl --unix-socket /tmp/gvproxy-services.sock -X POST \
  http://localhost/services/filter/allowlist \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com"}'

# Block specific connection by IP
curl --unix-socket /tmp/gvproxy-services.sock -X POST \
  http://localhost/services/filter/blocklist \
  -H "Content-Type: application/json" \
  -d '{"protocol":"tcp","ip":"10.0.0.5","port":443,"reason":"suspicious"}'

# Block by domain (blocks evil.com and all subdomains, all ports/protocols)
curl --unix-socket /tmp/gvproxy-services.sock -X POST \
  http://localhost/services/filter/blocklist \
  -H "Content-Type: application/json" \
  -d '{"domain":"evil.com","reason":"malicious"}'

# Watch events in real-time
curl --unix-socket /tmp/gvproxy-services.sock \
  http://localhost/services/filter/events
```

### Testing Script

A test script is provided: `scripts/test-filter-api.sh`. Set `SOCK` to the services socket (default `/tmp/gvproxy-services.sock`). The script exits with an error as soon as a request fails, and undoes its allowlist and blocklist changes on exit. That cleanup is best effort: if the socket becomes unreachable during the run, the cleanup requests fail too, and the VM can be left with the script's rules or with an enforced, empty allowlist that blocks ordinary outbound connections. It also assumes it is the only client changing the filter while it runs: the API has no rule IDs, so it cannot tell its own rule from the same rule added by another client meanwhile, and its cleanup would remove that rule too. Requests also carry no instance identity, so if gvproxy is restarted on the same socket during the run, the cleanup changes the new instance's rules instead. Run it against a disposable VM that nothing else manages, or after a failed run check `GET /services/filter/allowlist` and `GET /services/filter/blocklist` and restore them (remove leftover entries, and `DELETE /services/filter/allowlist/enforcement` if enforcement was off before).

```bash
chmod +x scripts/test-filter-api.sh
SOCK=./tmp/gvproxy-qemu-services.sock ./scripts/test-filter-api.sh
```

## Configuration

The filter API is automatically enabled when gvproxy starts. Outbound filtering
is configured via a YAML config file passed with `--config`:

```yaml
# gvproxy-config.yaml
listen:
  - unix:///tmp/gvproxy.sock
services: unix:///tmp/gvproxy-services.sock
stack:
  # Allowlist mode: block everything except matching domains
  outboundAllow:
    - "(^|\\.)github\\.com$"
    - "^registry\\.fedoraproject\\.org$"
  # Optional: cap the number of tracked connection/DNS records (default: 10000)
  maxFilterHistory: 5000
```

```bash
./bin/gvproxy --config gvproxy-config.yaml
```

With a config file, gvproxy does not apply the defaults it uses without one, and the example above has none of them. Add the ones the setup relies on to the file: the SSH forward (`--ssh-port` is ignored with a config file; add a `stack.forwards` entry such as `"127.0.0.1:2222": "192.168.127.2:22"`), the `containers.internal.` and `docker.internal.` DNS zones with their `gateway` and `host` records (set `protected: true` so the DNS API cannot change them), the host's DNS search domains (`stack.dnsSearchDomains`), and the VM's DHCP static lease (`stack.dhcpStaticLeases`) and VPNKit MAC address mapping (`stack.vpnKitUUIDMacAddresses`). The configs generated by `scripts/run-vm-qemu.sh` and `scripts/run-vm-vfkit.sh` are complete examples.

When `outboundAllow` is set, outbound pings (ICMP echo requests) are blocked, since they carry no domain to check against the allowlist.

To block all outbound traffic, TCP, UDP and ICMP. Forwarded traffic to the gateway address is blocked as well; only the services gvproxy answers itself on the gateway, such as the embedded DNS server, stay available:

```yaml
stack:
  blockAllOutbound: true
```

A gvproxy build without filtering support accepts a config file with these keys but ignores them, so the VM runs unfiltered: after starting gvproxy, or rolling it back to an earlier version, check that the policy is in effect before trusting it. A build without filtering support answers `404` on every `/services/filter/` endpoint. On a build with it, check each setting separately, as they are reported in different places:

- `outboundAllow`: `GET /services/filter/allowlist` must answer with `"enforced": true`. The VM helper scripts do this check and refuse to start the VM otherwise.
- `blockAllOutbound`: `GET /services/filter/stats` must answer with `"block_all_outbound": true`; the allowlist's `enforced` field does not cover it. The VM helper scripts neither set nor check `blockAllOutbound`, so check it yourself when you use it:

```bash
curl -sf --unix-socket /tmp/gvproxy-services.sock http://localhost/services/filter/stats | jq -e '.block_all_outbound == true'
```

`jq -e` exits non-zero when the field is missing or false, and `curl -f` fails on the `404` of a build without filtering support.

`blockAllOutbound` is checked before the allowlist and cannot be relaxed through the API: adding a domain to the allowlist does not let its connections through. Turning it off takes a configuration change and a restart. For allowlist control at runtime, start without `blockAllOutbound` and add allowlist entries through the API; the first entry turns enforcement on.

## Integration Examples

### Python

```python
import requests
import json
from requests_unixsocket import Session

session = Session()
socket_url = 'http+unix://%2Ftmp%2Fgvproxy-services.sock'

# Get statistics
response = session.get(f'{socket_url}/services/filter/stats')
stats = response.json()
print(f"Total connections: {stats['total_connections']}")

# Add to allowlist (allows domain + all subdomains)
response = session.post(
    f'{socket_url}/services/filter/allowlist',
    json={'domain': 'example.com'}
)
print(response.json())

# Block connection
response = session.post(
    f'{socket_url}/services/filter/blocklist',
    json={
        'protocol': 'tcp',
        'ip': '10.0.0.5',
        'port': 443,
        'reason': 'blocked by policy'
    }
)
print(response.json())
```

### Go

```go
package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "log"
    "net"
    "net/http"
)

func main() {
    client := &http.Client{
        Transport: &http.Transport{
            Dial: func(proto, addr string) (net.Conn, error) {
                return net.Dial("unix", "/tmp/gvproxy-services.sock")
            },
        },
    }

    // Get stats
    resp, err := client.Get("http://localhost/services/filter/stats")
    if err != nil {
        log.Fatal(err)
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        log.Fatalf("stats: %s", resp.Status)
    }

    var stats map[string]interface{}
    if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Total connections: %v\n", stats["total_connections"])

    // Add to allowlist (allows domain + all subdomains)
    body, err := json.Marshal(map[string]string{"domain": "example.com"})
    if err != nil {
        log.Fatal(err)
    }
    resp, err = client.Post(
        "http://localhost/services/filter/allowlist",
        "application/json",
        bytes.NewBuffer(body),
    )
    if err != nil {
        log.Fatal(err)
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        log.Fatalf("allowlist: %s", resp.Status)
    }
}
```

## Notes

- **Memory Management**: Connection and DNS history is capped by `maxFilterHistory` (default 10000 entries per map). When the limit is reached the entry seen longest ago is evicted automatically. History can also be cleared manually with `DELETE /services/filter/history`
- **Domain Matching**: Both allowlist and blocklist use domain names. Adding `example.com` automatically matches `example.com` and all subdomains (`www.example.com`, `api.example.com`, etc.). Matching is case-insensitive, and a trailing dot is ignored.
- **Order of Checks**: For each outbound connection, destinations that are never forwarded (link-local addresses unless `ec2MetadataAccess` is set, broadcast, and ICMP other than echo requests) are dropped first. Then the embedder's `DialFilter` is consulted, then the dynamic blocklist, then `blockAllOutbound` and the allowlist.
- **Config vs Dynamic**: The YAML config file uses regex patterns for the allowlist (`outboundAllow`). The REST API uses plain domain names. Config-sourced patterns cannot be removed via the API.
- **Enforcement**: Allowlist enforcement is on while the config allowlist or the dynamic allowlist has at least one entry. A domain is allowed if it matches either list, for both DNS queries and TLS connections (SNI). Adding the first dynamic entry while no config patterns are set turns enforcement on immediately (only DNS, gateway traffic and TLS to allowed domains pass). Enforcement then stays on: removing the last dynamic entry leaves an empty allowlist that allows nothing, rather than opening all outbound traffic. Turn it off explicitly with `DELETE /services/filter/allowlist/enforcement`.
- **SNI Destination Check**: While an allowlist is enforced, a TLS connection to port 443 is only allowed when its destination IP is an address the SNI name resolves to. Without an enforced allowlist, connections are not inspected and this check does not run. Addresses the embedded DNS handler answered for that name within the last 10 minutes, from upstream or from a local zone, are accepted directly, so CDNs that rotate their answers do not cause false blocks. Otherwise the name is resolved with the host's resolver. An answer is recorded just before its reply is sent, so a VM that connects as soon as it has the reply finds it recorded; if sending the reply fails, the answer still counts, although the VM never received it. The allowlist and the exact address comparison still apply. The check compares the SNI name with the address the VM dialed. If a NAT mapping translates that address, gvproxy then connects to the translated endpoint, so a NAT entry the operator configured is honoured, and the name-to-address check says nothing about where that entry points. An embedder that must also restrict the translated endpoint can refuse it with `DialFilter`, which receives both addresses and runs before the TLS inspection.
- **DNS Caches**: The IP→domain cache (used for labeling and domain blocking) and the record of DNS answers (used for the SNI check) are each capped at `maxFilterHistory` entries, evicting the oldest. DNS answers also expire after 10 minutes. The IP→domain cache does not expire with time. It keeps up to 32 names per address, so a domain block still applies when another name, such as a CDN alias, resolves to the same address; records are labeled with the name answered most recently. Domain blocks keep their own addresses (see Blocklist Management), so evicting an entry from this cache does not lift a block.
- **TLS Inspection Limit**: Connections to port 443 that wait for their ClientHello under an enforced allowlist count against `tcpMaxInFlight` until gvproxy has dialed the destination, like connections still being dialed. A ClientHello may be up to 64 KiB, split into up to 64 TLS records (smaller ones into more records, within the same total size); larger ones are blocked as an `SNI parse error`.
- **SSE Buffering**: SSE subscriber channels are buffered. Slow consumers may miss events.
- **Thread Safety**: All API operations are thread-safe
