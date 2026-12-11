package egress

import (
	"errors"
	"fmt"
	"io"
)

// After a CONNECT is accepted, the first thing the app sends through the
// tunnel must be a TLS ClientHello whose server_name (SNI) is the host it
// asked the proxy for. That stops the cheapest kind of domain fronting: a
// CONNECT to an allowed name on a shared front end (a CDN, a cloud
// provider's API endpoint) carrying a TLS session for a different name on
// that front end. Nothing is decrypted: the proxy reads the ClientHello,
// passes it on byte for byte, and from then on only copies.
//
// What this does not see is the HTTP Host header inside the TLS session;
// see the README's residual risks.

// maxHelloSize bounds the ClientHello (the handshake message, not counting
// record headers). Real ones are 0.5 to 2 KiB; post-quantum key shares make
// them bigger but nowhere near this.
const maxHelloSize = 64 << 10

const (
	recordTypeHandshake   = 22
	handshakeClientHello  = 1
	extServerName         = 0
	extEncryptedHello     = 0xfe0d // ECH (draft-ietf-tls-esni)
	serverNameTypeHostDNS = 0
)

// Hello is what the proxy needs from a ClientHello.
type Hello struct {
	// ServerName is the SNI host name, as sent; "" when there is none.
	ServerName string
	// ECH is set when the hello carries an encrypted_client_hello
	// extension: the real server name is then encrypted, and ServerName
	// is only the front end's public name.
	ECH bool
}

var errNotTLS = errors.New("not a TLS handshake")

// ReadClientHello reads one TLS ClientHello from r, which may be spread
// over several records. It returns every byte it read, so the caller can
// pass them on unchanged, also when it fails.
func ReadClientHello(r io.Reader) ([]byte, Hello, error) {
	var raw, hs []byte
	for {
		hdr := make([]byte, 5)
		n, err := io.ReadFull(r, hdr)
		raw = append(raw, hdr[:n]...)
		if n > 0 && hdr[0] != recordTypeHandshake {
			return raw, Hello{}, errNotTLS
		}
		if err != nil {
			return raw, Hello{}, fmt.Errorf("reading a TLS record: %w", err)
		}
		if hdr[1] != 3 {
			return raw, Hello{}, errNotTLS
		}
		length := int(hdr[3])<<8 | int(hdr[4])
		if length == 0 || length > 1<<14 {
			return raw, Hello{}, fmt.Errorf("TLS record of %d bytes", length)
		}
		body := make([]byte, length)
		n, err = io.ReadFull(r, body)
		raw = append(raw, body[:n]...)
		if err != nil {
			return raw, Hello{}, fmt.Errorf("reading a TLS record: %w", err)
		}
		hs = append(hs, body...)
		if len(hs) >= 4 {
			if hs[0] != handshakeClientHello {
				return raw, Hello{}, errors.New("the first handshake message is not a ClientHello")
			}
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if msgLen > maxHelloSize {
				return raw, Hello{}, fmt.Errorf("ClientHello of %d bytes", msgLen)
			}
			if len(hs) >= 4+msgLen {
				h, err := parseClientHello(hs[4 : 4+msgLen])
				return raw, h, err
			}
		}
		// Every record carries at least one byte, and the message is at
		// most maxHelloSize: this many records is someone stalling.
		if len(hs) > maxHelloSize+4 {
			return raw, Hello{}, errors.New("ClientHello too large")
		}
	}
}

var errMalformed = errors.New("malformed ClientHello")

// parseClientHello parses the body of a ClientHello handshake message
// (RFC 8446 4.1.2, the same layout since TLS 1.0).
func parseClientHello(b []byte) (Hello, error) {
	c := cursor(b)
	var h Hello
	if !c.skip(2 + 32) { // legacy_version, random
		return h, errMalformed
	}
	sid, ok := c.vec8()
	if !ok || len(sid) > 32 {
		return h, errMalformed
	}
	if _, ok := c.vec16(); !ok { // cipher_suites
		return h, errMalformed
	}
	if _, ok := c.vec8(); !ok { // legacy_compression_methods
		return h, errMalformed
	}
	if len(c) == 0 {
		return h, nil // no extensions at all (very old clients)
	}
	exts, ok := c.vec16()
	if !ok || len(c) != 0 {
		return h, errMalformed
	}
	seen := map[uint16]bool{}
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return h, errMalformed
		}
		// A repeated extension is forbidden (RFC 8446 4.2) and would leave
		// it to the server which one counts.
		if seen[typ] {
			return h, fmt.Errorf("ClientHello repeats extension %d", typ)
		}
		seen[typ] = true
		switch typ {
		case extServerName:
			name, err := parseServerName(data)
			if err != nil {
				return h, err
			}
			h.ServerName = name
		case extEncryptedHello:
			h.ECH = true
		}
	}
	return h, nil
}

// parseServerName parses the server_name extension (RFC 6066 3): exactly
// one host_name entry.
func parseServerName(d cursor) (string, error) {
	list, ok := d.vec16()
	if !ok || len(d) != 0 {
		return "", errMalformed
	}
	name := ""
	for len(list) > 0 {
		typ, ok1 := list.u8()
		n, ok2 := list.vec16()
		if !ok1 || !ok2 {
			return "", errMalformed
		}
		if typ != serverNameTypeHostDNS {
			continue
		}
		if name != "" {
			return "", errors.New("ClientHello names more than one server")
		}
		if len(n) == 0 {
			return "", errMalformed
		}
		name = string(n)
	}
	if name == "" {
		return "", errors.New("server_name extension without a host name")
	}
	return name, nil
}

// cursor reads big-endian TLS structures; each method reports false when
// the input is too short and then consumes nothing useful.
type cursor []byte

func (c *cursor) skip(n int) bool {
	if len(*c) < n {
		return false
	}
	*c = (*c)[n:]
	return true
}

func (c *cursor) u8() (byte, bool) {
	if len(*c) < 1 {
		return 0, false
	}
	v := (*c)[0]
	*c = (*c)[1:]
	return v, true
}

func (c *cursor) u16() (uint16, bool) {
	if len(*c) < 2 {
		return 0, false
	}
	v := uint16((*c)[0])<<8 | uint16((*c)[1])
	*c = (*c)[2:]
	return v, true
}

func (c *cursor) bytes(n int) (cursor, bool) {
	if len(*c) < n {
		return nil, false
	}
	v := (*c)[:n]
	*c = (*c)[n:]
	return v, true
}

func (c *cursor) vec8() (cursor, bool) {
	n, ok := c.u8()
	if !ok {
		return nil, false
	}
	return c.bytes(int(n))
}

func (c *cursor) vec16() (cursor, bool) {
	n, ok := c.u16()
	if !ok {
		return nil, false
	}
	return c.bytes(int(n))
}
