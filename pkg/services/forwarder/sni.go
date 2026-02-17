package forwarder

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net"
	"regexp"
	"strings"
)

var (
	// ErrNotTLS is returned when the connection does not appear to be TLS.
	ErrNotTLS = errors.New("not a TLS handshake")
	// ErrNoSNI is returned when a valid TLS ClientHello contains no SNI extension
	// or the SNI hostname is empty.
	ErrNoSNI = errors.New("no SNI extension found")
	// ErrECH is returned when the ClientHello contains an Encrypted Client Hello
	// (or legacy ESNI) extension. Deprecated: the parser no longer returns this
	// error — ECH extensions are ignored and the outer SNI is returned normally
	// per RFC 9849 Section 8.1.2. Kept for backward compatibility.
	ErrECH = errors.New("encrypted client hello detected")
	// ErrShortRead is returned when the data is too short to parse.
	ErrShortRead = errors.New("short read")
	// ErrAmbiguousSNI is returned when a ClientHello names more than one
	// host: two server_name extensions, or two host_name entries in one.
	ErrAmbiguousSNI = errors.New("more than one SNI host name")
)

const (
	// TLS record and handshake constants
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsMaxRecordLen         = 16384
	// maxClientHelloLen is the maximum accepted handshake body length.
	// A real ClientHello rarely exceeds a few KB; 65536 is generous.
	// This prevents an attacker from forcing huge Peek calls via a
	// crafted 3-byte length field (which could encode up to 16 MB).
	maxClientHelloLen = 65536
	// maxClientHelloRecords is how many TLS records a ClientHello of
	// maxClientHelloLen may be split into. Each record adds a 5-byte header
	// on the wire.
	maxClientHelloRecords = 64
	// maxClientHelloWireLen bounds the bytes read to find the whole
	// ClientHello: the handshake header and maximum body plus the record
	// headers allowed for above. Smaller ClientHellos may use more, smaller
	// records within the same total. The TCP forwarder sizes its buffer to
	// this, so anything that fits is never cut short.
	maxClientHelloWireLen = 4 + maxClientHelloLen + 5*maxClientHelloRecords

	// TLS extension types
	extServerName           = 0x0000
	extALPN                 = 0x0010
	extEncryptedClientHello = 0xfe0d
	extLegacyESNI           = 0xffce

	// SNI name types
	sniNameTypeHostName = 0x00
)

// PeekSNI peeks at TLS ClientHello bytes from br without consuming them,
// extracts the SNI hostname and ALPN protocol list. It returns the hostname,
// ALPN protocols, the number of bytes peeked, and any error. The bufio.Reader
// is left with all peeked bytes available for subsequent reads.
//
// The parser handles ClientHello messages split across multiple TLS records
// (TLS record fragmentation) and performs bounds checking at every field
// boundary. ECH/ESNI extensions are ignored per RFC 9849 Section 8.1.2.
func PeekSNI(br *bufio.Reader) (sni string, alpn []string, peeked int, err error) {
	// Peek at the first byte to check if it looks like TLS.
	hdr, err := br.Peek(1)
	if err != nil || len(hdr) < 1 {
		return "", nil, 0, ErrNotTLS
	}
	if hdr[0] != tlsContentTypeHandshake {
		return "", nil, 1, ErrNotTLS
	}

	// Walk the TLS records and collect their payloads until the whole
	// handshake message is available. Each payload is appended once. The
	// 4-byte handshake header (type and length) may itself be split across
	// records.
	var hs []byte
	hsLen := -1
	totalPeeked := 0
	for hsLen < 0 || len(hs) < 4+hsLen {
		hdrEnd := totalPeeked + 5
		// Check the limit before peeking: a caller's reader may buffer
		// more than the limit.
		if hdrEnd > maxClientHelloWireLen {
			return "", nil, totalPeeked, ErrNotTLS
		}
		data, err := br.Peek(hdrEnd)
		if err != nil || len(data) < hdrEnd {
			return "", nil, len(data), ErrShortRead
		}
		recHdr := data[totalPeeked:hdrEnd]
		if recHdr[0] != tlsContentTypeHandshake {
			return "", nil, hdrEnd, ErrNotTLS
		}
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen == 0 || recLen > tlsMaxRecordLen {
			return "", nil, hdrEnd, ErrNotTLS
		}

		recEnd := hdrEnd + recLen
		// Refuse framing past the wire-size limit outright: callers size
		// their buffer to it, so peeking further would only fail as a
		// short read.
		if recEnd > maxClientHelloWireLen {
			return "", nil, hdrEnd, ErrNotTLS
		}
		data, err = br.Peek(recEnd)
		if err != nil || len(data) < recEnd {
			return "", nil, len(data), ErrShortRead
		}
		hs = append(hs, data[hdrEnd:recEnd]...)
		totalPeeked = recEnd

		if hsLen < 0 && len(hs) >= 4 {
			if hs[0] != tlsHandshakeClientHello {
				return "", nil, totalPeeked, ErrNotTLS
			}
			// Handshake message length (3 bytes, big-endian).
			hsLen = int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen > maxClientHelloLen {
				return "", nil, totalPeeked, ErrNotTLS
			}
		}
	}

	sni, alpn, err = parseClientHello(hs[4 : 4+hsLen])
	return sni, alpn, totalPeeked, err
}

// parseClientHello parses the ClientHello body (after the 4-byte handshake
// header) and extracts the SNI hostname and ALPN protocols. It returns
// ErrNoSNI if no SNI is present. ECH/ESNI extensions are silently ignored
// per RFC 9849 Section 8.1.2.
func parseClientHello(body []byte) (string, []string, error) {
	off := 0

	// Version (2 bytes).
	if off+2 > len(body) {
		return "", nil, ErrShortRead
	}
	off += 2

	// Random (32 bytes).
	if off+32 > len(body) {
		return "", nil, ErrShortRead
	}
	off += 32

	// Session ID (variable length, 1-byte length prefix).
	if off+1 > len(body) {
		return "", nil, ErrShortRead
	}
	sidLen := int(body[off])
	off++
	if off+sidLen > len(body) {
		return "", nil, ErrShortRead
	}
	off += sidLen

	// Cipher Suites (variable length, 2-byte length prefix).
	if off+2 > len(body) {
		return "", nil, ErrShortRead
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen > len(body) {
		return "", nil, ErrShortRead
	}
	off += csLen

	// Compression Methods (variable length, 1-byte length prefix).
	if off+1 > len(body) {
		return "", nil, ErrShortRead
	}
	cmLen := int(body[off])
	off++
	if off+cmLen > len(body) {
		return "", nil, ErrShortRead
	}
	off += cmLen

	// Extensions (2-byte total length prefix).
	if off+2 > len(body) {
		// No extensions at all.
		return "", nil, ErrNoSNI
	}
	extsLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extsLen > len(body) {
		return "", nil, ErrShortRead
	}
	// Extensions are the last field: the block must end the ClientHello.
	if off+extsLen != len(body) {
		return "", nil, ErrNotTLS
	}

	extsEnd := off + extsLen
	var foundSNI string
	var foundALPN []string
	sawServerName := false

	for off+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extsEnd {
			return "", nil, ErrShortRead
		}
		extData := body[off : off+extLen]

		switch extType {
		case extServerName:
			// TLS allows each extension once (RFC 8446 §4.2). With two,
			// the filter and the server could act on different names.
			if sawServerName {
				return "", nil, ErrAmbiguousSNI
			}
			sawServerName = true
			name, err := parseSNIExtension(extData)
			if errors.Is(err, ErrAmbiguousSNI) {
				return "", nil, err
			}
			if err == nil {
				foundSNI = name
			}
		case extALPN:
			if foundALPN == nil {
				foundALPN = parseALPNExtension(extData)
			}
		}

		off += extLen
	}
	// A partial extension header at the end is malformed framing.
	if off != extsEnd {
		return "", nil, ErrNotTLS
	}

	if foundSNI == "" {
		return "", nil, ErrNoSNI
	}
	return foundSNI, foundALPN, nil
}

// parseSNIExtension parses the server_name extension data and returns the
// first host_name type entry.
func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", ErrShortRead
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return "", ErrShortRead
	}
	// The list is the whole extension (RFC 6066 §3).
	if 2+listLen != len(data) {
		return "", ErrNoSNI
	}

	// Read the whole list first: RFC 6066 §3 allows one name per name_type,
	// and with two host names the filter and the server could act on
	// different ones.
	var hostname []byte
	sawHostName := false
	off := 2
	end := 2 + listLen
	for off+3 <= end {
		nameType := data[off]
		nameLen := int(binary.BigEndian.Uint16(data[off+1 : off+3]))
		off += 3
		if off+nameLen > end {
			return "", ErrShortRead
		}
		if nameType == sniNameTypeHostName {
			if sawHostName {
				return "", ErrAmbiguousSNI
			}
			sawHostName = true
			hostname = data[off : off+nameLen]
		}
		off += nameLen
	}
	// A partial entry header at the end is malformed framing.
	if off != end {
		return "", ErrNoSNI
	}
	return validSNIHostname(string(hostname)), nil
}

// validSNIHostname returns the policy form of a host_name entry: lowercased,
// without a trailing dot. It returns "" for names that cannot be used:
// empty, with invalid characters, or IP literals.
func validSNIHostname(hostname string) string {
	// Normalize: strip trailing dot (FQDN form).
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" {
		return ""
	}
	// Reject hostnames with invalid characters (null bytes, control chars,
	// non-ASCII). Valid: [a-zA-Z0-9._-]. This must run on the raw bytes:
	// lowercasing first would turn some non-ASCII characters, such as
	// U+212A KELVIN SIGN, into ASCII.
	if !isValidSNIHostname(hostname) {
		return ""
	}
	// DNS is case-insensitive (RFC 4343).
	hostname = strings.ToLower(hostname)
	// Reject IP literals per RFC 6066 §3: "Literal IPv4 and IPv6 addresses
	// are not permitted in HostName."
	if net.ParseIP(hostname) != nil {
		return ""
	}
	return hostname
}

// parseALPNExtension parses the ALPN extension data and returns the list of
// protocol names. Returns nil on malformed data (no error, just no ALPN).
func parseALPNExtension(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	// The protocol list is the whole extension (RFC 7301 §3.1).
	list := data[2:]
	if int(binary.BigEndian.Uint16(data[0:2])) != len(list) {
		return nil
	}

	var protocols []string
	for len(list) > 0 {
		nameLen := int(list[0])
		list = list[1:]
		// RFC 7301 protocol names are at least one byte long.
		if nameLen == 0 || nameLen > len(list) {
			return nil
		}
		protocols = append(protocols, string(list[:nameLen]))
		list = list[nameLen:]
	}
	return protocols
}

// isValidSNIHostname checks that s contains only characters valid in a DNS
// hostname: ASCII letters, digits, hyphens, dots, and underscores. This
// rejects null bytes, control characters, non-ASCII bytes, and other special
// characters that could be used in bypass attacks.
func isValidSNIHostname(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// MatchesAllowlist checks whether the given domain matches at least one of
// the compiled regex patterns. Returns false if the allowlist is empty.
func MatchesAllowlist(domain string, allowlist []*regexp.Regexp) bool {
	for _, re := range allowlist {
		if re.MatchString(domain) {
			return true
		}
	}
	return false
}
