package egress

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// realHello is the ClientHello Go's crypto/tls sends with this config:
// every record the client writes before it gives up waiting for an answer.
func realHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c := tls.Client(client, cfg)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Handshake() // fails once server is closed
	}()
	var buf bytes.Buffer
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	// One ClientHello: read the first record's header and body.
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	buf.Write(hdr)
	buf.Write(body)
	server.Close()
	<-done
	return buf.Bytes()
}

func TestReadClientHelloReal(t *testing.T) {
	for _, name := range []string{"api.resend.com", "Mixed.Case.Example"} {
		raw := realHello(t, &tls.Config{ServerName: name})
		got, h, err := ReadClientHello(bytes.NewReader(append(append([]byte{}, raw...), "after"...)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.ServerName != name || h.ECH {
			t.Errorf("%s: got %+v", name, h)
		}
		if !bytes.Equal(got, raw) {
			t.Errorf("%s: returned %d bytes, want exactly the %d of the hello", name, len(got), len(raw))
		}
	}

	// No SNI: Go sends none when ServerName is empty.
	raw := realHello(t, &tls.Config{InsecureSkipVerify: true})
	if _, h, err := ReadClientHello(bytes.NewReader(raw)); err != nil || h.ServerName != "" {
		t.Errorf("no SNI: %+v, %v", h, err)
	}
}

// TestReadClientHelloFragmented splits a real hello's handshake message
// over several records, as a client may.
func TestReadClientHelloFragmented(t *testing.T) {
	raw := realHello(t, &tls.Config{ServerName: "s3.example.com"})
	msg := raw[5:]
	for _, size := range []int{1, 3, 4, 7, 100} {
		var frag []byte
		for i := 0; i < len(msg); i += size {
			end := min(i+size, len(msg))
			frag = append(frag, 22, 3, 1, byte((end-i)>>8), byte(end-i))
			frag = append(frag, msg[i:end]...)
		}
		got, h, err := ReadClientHello(bytes.NewReader(frag))
		if err != nil || h.ServerName != "s3.example.com" {
			t.Errorf("records of %d: %+v, %v", size, h, err)
		}
		if !bytes.Equal(got, frag) {
			t.Errorf("records of %d: did not return every byte read", size)
		}
	}
}

// hello builds a ClientHello record with these extensions (type, data).
func hello(exts ...[]byte) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // one cipher suite
	body = append(body, 1, 0)                // null compression
	var e []byte
	for _, x := range exts {
		e = append(e, x...)
	}
	body = append(body, byte(len(e)>>8), byte(len(e)))
	body = append(body, e...)
	msg := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func ext(typ uint16, data []byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(data) >> 8), byte(len(data))}, data...)
}

func sni(entries ...[]byte) []byte {
	var list []byte
	for _, e := range entries {
		list = append(list, e...)
	}
	return ext(0, append([]byte{byte(len(list) >> 8), byte(len(list))}, list...))
}

func hostName(typ byte, name string) []byte {
	return append([]byte{typ, byte(len(name) >> 8), byte(len(name))}, name...)
}

func TestReadClientHelloCrafted(t *testing.T) {
	cases := []struct {
		what    string
		in      []byte
		name    string
		ech     bool
		wantErr string
	}{
		{"plain SNI", hello(sni(hostName(0, "a.example"))), "a.example", false, ""},
		{"empty extensions", hello(), "", false, ""},
		{"ECH", hello(sni(hostName(0, "public.example")), ext(0xfe0d, []byte{1, 2, 3})), "public.example", true, ""},
		{"two host names", hello(sni(hostName(0, "a.example"), hostName(0, "b.example"))), "", false, "more than one"},
		{"unknown name type ignored", hello(sni(hostName(7, "x"), hostName(0, "a.example"))), "a.example", false, ""},
		{"only an unknown name type", hello(sni(hostName(7, "x"))), "", false, "without a host name"},
		{"empty host name", hello(sni(hostName(0, ""))), "", false, "malformed"},
		{"repeated SNI extension", hello(sni(hostName(0, "a.example")), sni(hostName(0, "b.example"))), "", false, "repeats"},
		{"repeated other extension", hello(ext(10, nil), ext(10, nil)), "", false, "repeats"},
		{"not a handshake", []byte("GET / HTTP/1.1\r\n\r\n"), "", false, "not a TLS"},
		{"SSLv2-ish version", []byte{22, 2, 0, 0, 5, 1, 0, 0, 1, 0}, "", false, "not a TLS"},
		{"zero-length record", []byte{22, 3, 1, 0, 0}, "", false, "record of 0"},
		{"oversized record", []byte{22, 3, 1, 0x40, 0x01}, "", false, "record of"},
		{"server hello first", []byte{22, 3, 3, 0, 4, 2, 0, 0, 0}, "", false, "not a ClientHello"},
		{"huge hello", []byte{22, 3, 3, 0, 4, 1, 0x10, 0, 0}, "", false, "ClientHello of"},
		{"empty", nil, "", false, "EOF"},
	}
	for _, c := range cases {
		got, h, err := ReadClientHello(bytes.NewReader(c.in))
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err %v, want one containing %q", c.what, err, c.wantErr)
			}
		} else if err != nil {
			t.Errorf("%s: %v", c.what, err)
		} else if h.ServerName != c.name || h.ECH != c.ech {
			t.Errorf("%s: got %+v", c.what, h)
		}
		if !bytes.HasPrefix(c.in, got) {
			t.Errorf("%s: returned bytes that were not read", c.what)
		}
	}
}

// Every truncation of a real hello is an error, never a panic or a hang.
func TestReadClientHelloTruncated(t *testing.T) {
	raw := realHello(t, &tls.Config{ServerName: "a.example"})
	for i := 0; i < len(raw); i++ {
		got, _, err := ReadClientHello(bytes.NewReader(raw[:i]))
		if err == nil {
			t.Fatalf("truncated at %d: no error", i)
		}
		if !bytes.Equal(got, raw[:i]) {
			t.Fatalf("truncated at %d: returned %d bytes, read %d", i, len(got), i)
		}
	}
	// Corrupt each byte of the body in turn: errors are fine, panics not.
	for i := 5; i < len(raw); i++ {
		b := append([]byte{}, raw...)
		b[i] ^= 0xff
		ReadClientHello(bytes.NewReader(b))
	}
}

func TestReadClientHelloStall(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	go client.Write([]byte{22, 3, 1}) // half a header, then nothing
	got, _, err := ReadClientHello(server)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("err = %v, want a timeout", err)
	}
	if len(got) != 3 {
		t.Errorf("returned %d bytes, want the 3 read", len(got))
	}
}
