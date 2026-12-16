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
)

const (
	// TLS record and handshake constants
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsMaxRecordLen         = 16384
	tlsRecordHeaderLen      = 5
	handshakeHeaderLen      = 4
	// maxClientHelloLen is the maximum accepted handshake body length.
	// A real ClientHello rarely exceeds a few KB; 65536 is generous.
	// This prevents an attacker from forcing huge Peek calls via a
	// crafted 3-byte length field (which could encode up to 16 MB).
	maxClientHelloLen = 65536
	// maxClientHelloWireLen is the maximum accepted size of a ClientHello with
	// its TLS record headers, which must all fit in the reader given to PeekSNI.
	// It lets a message of maximum size use up to 64 records. A smaller message
	// may use more of them, within the same total.
	maxClientHelloWireLen = handshakeHeaderLen + maxClientHelloLen + 64*tlsRecordHeaderLen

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

	// Collect the handshake message one TLS record at a time, until the 4-byte
	// handshake header (type + 24-bit length) and then the body it announces
	// are complete. RFC 8446 section 5.1 allows a record boundary anywhere in
	// the message, including inside that header.
	//
	// The payloads are copied into hs: the slices returned by Peek alias the
	// buffer of br, whose content the caller replays to the server.
	var hs []byte
	msgLen := handshakeHeaderLen
	for len(hs) < msgLen {
		hdrEnd := peeked + tlsRecordHeaderLen
		data, err := br.Peek(hdrEnd)
		if err != nil {
			return "", nil, len(data), ErrShortRead
		}
		recHdr := data[peeked:]
		if recHdr[0] != tlsContentTypeHandshake {
			return "", nil, hdrEnd, ErrNotTLS
		}
		recordLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recordLen == 0 || recordLen > tlsMaxRecordLen {
			return "", nil, hdrEnd, ErrNotTLS
		}

		recEnd := hdrEnd + recordLen
		data, err = br.Peek(recEnd)
		if err != nil {
			return "", nil, len(data), ErrShortRead
		}
		hs = append(hs, data[hdrEnd:recEnd]...)
		peeked = recEnd

		if hs[0] != tlsHandshakeClientHello {
			return "", nil, peeked, ErrNotTLS
		}
		if len(hs) >= handshakeHeaderLen {
			bodyLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if bodyLen > maxClientHelloLen {
				return "", nil, peeked, ErrNotTLS
			}
			msgLen = handshakeHeaderLen + bodyLen
		}
	}

	sni, alpn, err = parseClientHello(hs[handshakeHeaderLen:msgLen])
	return sni, alpn, peeked, err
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

	extsEnd := off + extsLen
	var foundSNI string
	var foundALPN []string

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
			if foundSNI == "" {
				name, err := parseSNIExtension(extData)
				if err == nil && name != "" {
					foundSNI = name
				}
			}
		case extALPN:
			if foundALPN == nil {
				foundALPN = parseALPNExtension(extData)
			}
		}

		off += extLen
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
			hostname := string(data[off : off+nameLen])
			if hostname == "" {
				return "", nil
			}
			// Strip the trailing dot (FQDN form).
			hostname = strings.TrimSuffix(hostname, ".")
			if hostname == "" {
				return "", nil
			}
			// Reject hostnames with invalid characters (null bytes,
			// control chars, non-ASCII). Valid: [a-zA-Z0-9._-]
			// This must see the bytes the server will see: ToLower maps
			// some non-ASCII characters to ASCII, such as U+212A to "k".
			if !isValidSNIHostname(hostname) {
				return "", nil
			}
			// DNS is case-insensitive per RFC 4343.
			hostname = strings.ToLower(hostname)
			// Reject IP literals per RFC 6066 §3: "Literal IPv4 and IPv6
			// addresses are not permitted in HostName."
			if net.ParseIP(hostname) != nil {
				return "", nil
			}
			return hostname, nil
		}
		off += nameLen
	}
	return "", nil
}

// parseALPNExtension parses the ALPN extension data and returns the list of
// protocol names. Returns nil on malformed data (no error, just no ALPN).
func parseALPNExtension(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return nil
	}

	var protocols []string
	off := 2
	end := 2 + listLen
	for off < end {
		if off+1 > end {
			return nil
		}
		nameLen := int(data[off])
		off++
		if off+nameLen > end {
			return nil
		}
		protocols = append(protocols, string(data[off:off+nameLen]))
		off += nameLen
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
