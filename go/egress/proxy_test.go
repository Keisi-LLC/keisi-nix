package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// waitLog waits for a log line containing every one of want.
func (s *syncBuffer) waitLog(t *testing.T, want ...string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(s.String(), "\n") {
			ok := true
			for _, w := range want {
				if !strings.Contains(line, w) {
					ok = false
					break
				}
			}
			if ok {
				return line
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no log line with %q in:\n%s", want, s.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	// The proxy looks names up rooted, so search domains never apply.
	name, rooted := strings.CutSuffix(host, ".")
	if !rooted {
		return nil, fmt.Errorf("lookup of %q without the trailing dot", host)
	}
	if a, ok := f[name]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// testCert is a self-signed certificate for these names.
func testCert(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type fixture struct {
	srv   *Server
	logs  *syncBuffer
	pool  *x509.CertPool
	mu    sync.Mutex
	dials []string // what the proxy asked to dial
}

const loopback = "127.0.0.1"

// newFixture runs a proxy whose apps all listen on 127.0.0.1 (free ports),
// whatever their configured address, and whose upstream "public" hosts
// are one TLS server on 127.0.0.1 (dials to port 443 go there; others
// are dialled as asked).
func newFixture(t *testing.T, cfgJSON string, names fakeResolver) *fixture {
	t.Helper()
	cert, pool := testCert(t, "allowed.test", "denied.test", "other.test")
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s", r.Host)
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	up.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshakes
	up.StartTLS()
	t.Cleanup(up.Close)
	upAddr := up.Listener.Addr().String()

	cfg, apps, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{logs: &syncBuffer{}, pool: pool}
	f.srv = New(cfg, apps, Options{
		Resolver: names,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			f.dials = append(f.dials, addr)
			f.mu.Unlock()
			if strings.HasSuffix(addr, ":443") {
				addr = upAddr
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		Listen: func(network, addr string) (net.Listener, error) {
			return net.Listen(network, loopback+":0")
		},
		Log: slog.New(slog.NewTextHandler(f.logs, nil)),
	})
	if err := f.srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.srv.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return f
}

func (f *fixture) proxyURL(app string) *url.URL {
	return &url.URL{Scheme: "http", Host: f.srv.Addr(app, 0).String()}
}

// get fetches https://<host>/ through app's proxy.
func (f *fixture) get(app, host string) (string, error) {
	tr := &http.Transport{
		Proxy:           http.ProxyURL(f.proxyURL(app)),
		TLSClientConfig: &tls.Config{RootCAs: f.pool},
	}
	// The proxy logs a tunnel when it ends: do not keep it alive.
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	resp, err := c.Get("https://" + host + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// connect sends a CONNECT for target on app's proxy and returns the
// connection and the status line.
func (f *fixture) connect(t *testing.T, app, target string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("tcp", f.srv.Addr(app, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
	}
	return c, br, resp.Status
}

const testApps = `{
	"proxyPort": 3128, "maxConnsPerApp": 8, "handshakeTimeoutSeconds": 2,
	"dialTimeoutSeconds": 2, "idleTimeoutSeconds": 60,
	"apps": [
		{"name": "alpha", "address": "127.0.10.1", "mode": "enforce",
		 "allow": ["allowed.test", "203.0.113.7"], "privateNetworks": ["127.0.0.0/8"], "forwards": []},
		{"name": "beta", "address": "127.0.10.2", "mode": "enforce",
		 "allow": ["allowed.test", "other.test"], "privateNetworks": [], "forwards": []},
		{"name": "gamma", "address": "127.0.10.3", "mode": "log",
		 "allow": ["allowed.test"], "privateNetworks": ["127.0.0.0/8"], "forwards": []}
	]}`

var testNames = fakeResolver{
	"allowed.test": {netip.MustParseAddr("127.0.0.1")},
	"denied.test":  {netip.MustParseAddr("127.0.0.1")},
	// beta may not reach loopback; other.test also has a "public" address
	// it may reach (the test dialer sends every :443 to the upstream).
	// (as Go's resolver returns /etc/hosts entries: IPv4-mapped)
	"other.test": {netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:1.1.1.1")},
}

func TestEnforce(t *testing.T) {
	f := newFixture(t, testApps, testNames)

	body, err := f.get("alpha", "allowed.test")
	if err != nil || body != "hello from allowed.test" {
		t.Fatalf("allowed: %q, %v", body, err)
	}
	f.logs.waitLog(t, "app=alpha", "mode=enforce", "kind=connect", "target=allowed.test:443", "decision=allowed", "remote=127.0.0.1:")

	if _, err := f.get("alpha", "denied.test"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("denied: err %v, want Forbidden", err)
	}
	f.logs.waitLog(t, "app=alpha", "target=denied.test:443", "decision=refused", `reason="not in the allowlist"`)

	// The denied name was never looked up or dialled.
	f.mu.Lock()
	for _, d := range f.dials {
		if strings.Contains(d, "denied") {
			t.Errorf("dialled %s", d)
		}
	}
	f.mu.Unlock()

	// An IP literal not listed.
	_, _, status := f.connect(t, "alpha", "127.0.0.1:443")
	if !strings.HasPrefix(status, "403") {
		t.Errorf("IP literal: %s", status)
	}
	f.logs.waitLog(t, "app=alpha", "target=127.0.0.1:443", "decision=refused", "an IP address not in the allowlist")

	// A listed IP literal in a documentation range: allowed by the list,
	// refused as not public (alpha's privateNetworks are 127/8 only).
	_, _, status = f.connect(t, "alpha", "203.0.113.7:443")
	if !strings.HasPrefix(status, "403") {
		t.Errorf("listed private literal: %s", status)
	}
	f.logs.waitLog(t, "app=alpha", "target=203.0.113.7:443", "decision=refused", "non-public", "documentation")

	// The other port of an allowed host.
	_, _, status = f.connect(t, "alpha", "allowed.test:80")
	if !strings.HasPrefix(status, "403") {
		t.Errorf("other port: %s", status)
	}
}

func TestPrivateAddresses(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	// beta has no privateNetworks: allowed.test resolves only to loopback.
	if _, err := f.get("beta", "allowed.test"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("beta allowed.test: err %v, want Forbidden", err)
	}
	f.logs.waitLog(t, "app=beta", "target=allowed.test:443", "decision=refused", "resolves only to non-public addresses: 127.0.0.1 (loopback)")
	if _, err := f.get("beta", "other.test"); err != nil {
		t.Fatalf("beta other.test: %v", err)
	}
	f.logs.waitLog(t, "app=beta", "target=other.test:443", "decision=allowed", "remote=127.0.0.1:") // the test dialer's upstream

	// other.test has public and private addresses: only the public one
	// is dialled.
	f.mu.Lock()
	f.dials = nil
	f.mu.Unlock()
	body, err := f.get("beta", "other.test")
	if err != nil || body != "hello from other.test" {
		t.Fatalf("beta other.test: %q, %v", body, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.dials) != 1 || f.dials[0] != "1.1.1.1:443" { // unmapped, and not 127.0.0.1 or 192.0.2.1
		t.Errorf("dialled %v, want only 1.1.1.1:443", f.dials)
	}
}

func TestSNI(t *testing.T) {
	f := newFixture(t, testApps, testNames)

	handshake := func(serverName string, cfg *tls.Config) error {
		c, br, status := f.connect(t, "alpha", "allowed.test:443")
		if !strings.HasPrefix(status, "200") {
			t.Fatalf("CONNECT: %s", status)
		}
		if br.Buffered() != 0 {
			t.Fatal("bytes after the 200")
		}
		if cfg == nil {
			cfg = &tls.Config{ServerName: serverName, RootCAs: f.pool}
		}
		tc := tls.Client(c, cfg)
		return tc.Handshake()
	}

	if err := handshake("allowed.test", nil); err != nil {
		t.Fatalf("matching SNI: %v", err)
	}
	// The cert covers denied.test too: only the SNI check stops this.
	if err := handshake("denied.test", nil); err == nil {
		t.Fatal("SNI denied.test through a CONNECT to allowed.test: handshake succeeded")
	}
	f.logs.waitLog(t, "app=alpha", "target=allowed.test:443", "decision=refused", `server name (SNI) \"denied.test\" is not \"allowed.test\"`)

	if err := handshake("", &tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Fatal("no SNI: handshake succeeded")
	}
	f.logs.waitLog(t, "app=alpha", "decision=refused", "no server name (SNI)")

	// Not TLS at all.
	c, _, _ := f.connect(t, "alpha", "allowed.test:443")
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: anything.example\r\n\r\n")
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("plain text through the tunnel got an answer: %q", b)
	}
	f.logs.waitLog(t, "app=alpha", "decision=refused", "no TLS ClientHello: not a TLS handshake")

	// Silence after the CONNECT: cut after the handshake timeout.
	c, _, _ = f.connect(t, "alpha", "allowed.test:443")
	start := time.Now()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("silent tunnel: read %v, want EOF", err)
	}
	if d := time.Since(start); d < time.Second || d > 4*time.Second {
		t.Errorf("silent tunnel cut after %v, want about 2s", d)
	}
}

func TestNotConnect(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(f.proxyURL("gamma"))}}
	resp, err := c.Get("http://allowed.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("plain HTTP through the proxy: %d, want 405 (even in log mode)", resp.StatusCode)
	}
	f.logs.waitLog(t, "app=gamma", "decision=refused", "not CONNECT")

	// Garbage instead of a request.
	conn, err := net.Dial("tcp", f.srv.Addr("alpha", 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("\x16\x03\x01\x00\x05hello\r\n\r\n"))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(b), "HTTP/1.1 400") {
		t.Errorf("garbage: %q", b)
	}
}

func TestLogMode(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	body, err := f.get("gamma", "denied.test")
	if err != nil || body != "hello from denied.test" {
		t.Fatalf("log mode, unlisted host: %q, %v", body, err)
	}
	f.logs.waitLog(t, "app=gamma", "mode=log", "target=denied.test:443", "decision=would-refuse", "not in the allowlist")

	// A mismatched SNI goes through too, and is logged.
	c, _, status := f.connect(t, "gamma", "allowed.test:443")
	if !strings.HasPrefix(status, "200") {
		t.Fatal(status)
	}
	if err := tls.Client(c, &tls.Config{ServerName: "denied.test", RootCAs: f.pool}).Handshake(); err != nil {
		t.Fatalf("log mode, SNI mismatch: %v", err)
	}
	c.Close()
	f.logs.waitLog(t, "app=gamma", "target=allowed.test:443", "decision=would-refuse", "server name (SNI)")

	body, err = f.get("gamma", "allowed.test")
	if err != nil || body != "hello from allowed.test" {
		t.Fatalf("log mode, listed host: %q, %v", body, err)
	}
	f.logs.waitLog(t, "app=gamma", "target=allowed.test:443", "decision=allowed")
}

func TestLookupFailure(t *testing.T) {
	cfg := strings.Replace(testApps, `"allowed.test", "other.test"`, `"allowed.test", "nowhere.test"`, 1)
	f := newFixture(t, cfg, testNames)
	_, _, status := f.connect(t, "beta", "nowhere.test:443")
	if !strings.HasPrefix(status, "502") {
		t.Errorf("unresolvable: %s", status)
	}
	f.logs.waitLog(t, "app=beta", "target=nowhere.test:443", "decision=allowed", "error=", "lookup")
}

// echoServer answers each connection by copying back what it gets.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", loopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func TestForwardCapIdle(t *testing.T) {
	echo := echoServer(t)
	cfg := fmt.Sprintf(`{
		"proxyPort": 3128, "maxConnsPerApp": 2, "handshakeTimeoutSeconds": 2,
		"dialTimeoutSeconds": 2, "idleTimeoutSeconds": 1,
		"apps": [{"name": "mailer", "address": "127.0.10.9", "mode": "enforce", "allow": [],
		 "privateNetworks": [], "forwards": [{"port": 1025, "target": %q}]}]}`, echo)
	f := newFixture(t, cfg, nil)
	fwd := f.srv.Addr("mailer", 1025).String()

	// The forward copies both ways and passes a half-close on.
	c1, err := net.Dial("tcp", fwd)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c1.SetDeadline(time.Now().Add(5 * time.Second))
	c1.Write([]byte("EHLO me\r\n"))
	c1.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c1)
	if err != nil || string(b) != "EHLO me\r\n" {
		t.Fatalf("forward: %q, %v", b, err)
	}
	f.logs.waitLog(t, "app=mailer", "kind=forward", "target="+echo, "decision=allowed", "bytes_up=9", "bytes_down=9")

	// Two connections held open, the third is closed at once.
	hold := func() net.Conn {
		c, err := net.Dial("tcp", fwd)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.Write([]byte("x"))
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	h1, h2 := hold(), hold()
	c3, err := net.Dial("tcp", fwd)
	if err != nil {
		t.Fatal(err)
	}
	c3.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Error("a third connection was served with maxConnsPerApp 2")
	}
	c3.Close()
	f.logs.waitLog(t, "app=mailer", "decision=refused", `reason="too many connections"`, "limit=2")

	// Both held connections go idle and are cut after about a second.
	start := time.Now()
	for _, c := range []net.Conn{h1, h2} {
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("idle connection: %v, want EOF", err)
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("idle connections cut after %v", d)
	}
	f.logs.waitLog(t, "app=mailer", "kind=forward", `error="idle timeout"`)

	// With the slots free again, a new connection is served.
	hold()
}

// Connections are told apart by the address they arrive on: each app's
// listener is its own, and serves that app's policy only.
func TestAppsAreSeparate(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	if f.srv.Addr("alpha", 0).String() == f.srv.Addr("beta", 0).String() {
		t.Fatal("alpha and beta share a listener")
	}
	// other.test is on beta's list, not alpha's.
	_, _, status := f.connect(t, "alpha", "other.test:443")
	if !strings.HasPrefix(status, "403") {
		t.Errorf("alpha other.test: %s", status)
	}
	f.logs.waitLog(t, "app=alpha", "target=other.test:443", "decision=refused")
	if f.srv.Addr("nobody", 0) != nil || f.srv.Addr("alpha", 1025) != nil {
		t.Error("Addr invented a listener")
	}
}

// Listen binds all or nothing.
func TestListenAllOrNothing(t *testing.T) {
	cfg, apps, err := ParseConfig([]byte(testApps))
	if err != nil {
		t.Fatal(err)
	}
	var bound []net.Listener
	n := 0
	s := New(cfg, apps, Options{Listen: func(network, addr string) (net.Listener, error) {
		n++
		if n == 3 {
			return nil, errors.New("address in use")
		}
		ln, err := net.Listen(network, loopback+":0")
		bound = append(bound, ln)
		return ln, err
	}})
	if err := s.Listen(); err == nil || !strings.Contains(err.Error(), "gamma") {
		t.Fatalf("Listen: %v, want gamma's failure", err)
	}
	for _, ln := range bound {
		if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("listener %s left open", ln.Addr())
		}
	}
}

// A connection that closes without sending anything leaves no line (the
// unit's start probe does this); one that sends garbage does.
func TestSilentClose(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	c, err := net.Dial("tcp", f.srv.Addr("alpha", 0).String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c, err = net.Dial("tcp", f.srv.Addr("alpha", 0).String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("x\r\n\r\n"))
	io.ReadAll(c)
	c.Close()
	f.logs.waitLog(t, "app=alpha", "unreadable request")
	if n := strings.Count(f.logs.String(), "app=alpha"); n != 1 {
		t.Errorf("%d lines for alpha, want 1:\n%s", n, f.logs.String())
	}
}

// Refusals are limited per app; allowed connections are not; what was
// held back is counted.
func TestRefusalLimit(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	const n = refusalBurst + 30
	for i := 0; i < n; i++ {
		_, _, status := f.connect(t, "alpha", "denied.test:443")
		if !strings.HasPrefix(status, "403") {
			t.Fatal(status)
		}
	}
	// Every refusal is answered; only the burst is logged.
	time.Sleep(200 * time.Millisecond)
	got := strings.Count(f.logs.String(), "target=denied.test:443")
	if got < refusalBurst || got > refusalBurst+3 {
		t.Errorf("%d refusal lines for %d refusals, want about %d", got, n, refusalBurst)
	}
	// beta has its own budget.
	f.connect(t, "beta", "denied.test:443")
	f.logs.waitLog(t, "app=beta", "target=denied.test:443", "decision=refused")
	// Allowed connections are still logged, every one.
	for i := 0; i < 3; i++ {
		if _, err := f.get("alpha", "allowed.test"); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(f.logs.String(), "target=allowed.test:443 decision=allowed") < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("allowed lines missing:\n%s", f.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Once tokens are back, the next refusal line carries the count.
	time.Sleep(time.Second)
	f.connect(t, "alpha", "other.test:443")
	f.logs.waitLog(t, "app=alpha", "target=other.test:443", "suppressed=", "suppressed_targets=denied.test:443")
}

// An app looping connect/close on its forward cannot log at loopback
// speed: allowed forward lines have a (generous) limit of their own.
func TestForwardLimit(t *testing.T) {
	echo := echoServer(t)
	cfg := fmt.Sprintf(`{
		"proxyPort": 3128, "maxConnsPerApp": 4096, "handshakeTimeoutSeconds": 2,
		"dialTimeoutSeconds": 2, "idleTimeoutSeconds": 5,
		"apps": [{"name": "mailer", "address": "127.0.10.9", "mode": "enforce", "allow": [],
		 "privateNetworks": [], "forwards": [{"port": 1025, "target": %q}]}]}`, echo)
	f := newFixture(t, cfg, nil)
	fwd := f.srv.Addr("mailer", 1025).String()
	const n = forwardBurst + 300
	start := time.Now()
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", fwd)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	elapsed := time.Since(start)
	time.Sleep(500 * time.Millisecond)
	got := strings.Count(f.logs.String(), "kind=forward")
	max := forwardBurst + int((elapsed+500*time.Millisecond).Seconds()*forwardRate) + 5
	if got < forwardBurst || got > max || got >= n {
		t.Errorf("%d forward lines for %d connections in %v, want %d to %d", got, n, elapsed, forwardBurst, max)
	}
	// A refusal is not held back by the forwards' flood: separate budgets.
	c, _, status := f.connect(t, "mailer", "denied.test:443")
	c.Close()
	if !strings.HasPrefix(status, "403") {
		t.Fatal(status)
	}
	f.logs.waitLog(t, "app=mailer", "target=denied.test:443", "decision=refused")
	// Once tokens are back, the next forward line carries the count.
	time.Sleep(200 * time.Millisecond)
	c, err := net.Dial("tcp", fwd)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	f.logs.waitLog(t, "app=mailer", "kind=forward", "suppressed=", "suppressed_targets="+echo)
}

// Log mode's would-refuse lines for connections that went through are
// what a rollout is read from: never limited.
func TestWouldRefuseNotLimited(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	const n = refusalBurst + 10
	for i := 0; i < n; i++ {
		if _, err := f.get("gamma", "denied.test"); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(f.logs.String(), "target=denied.test:443 decision=would-refuse") < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d would-refuse lines, want %d", strings.Count(f.logs.String(), "target=denied.test:443 decision=would-refuse"), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(f.logs.String(), "suppressed") {
		t.Errorf("lines suppressed:\n%s", f.logs.String())
	}
}

func TestLimiterSummary(t *testing.T) {
	l := newLimiter(refusalBurst, refusalRate)
	now := time.Unix(1000, 0)
	for i := 0; i < refusalBurst; i++ {
		if _, ok := l.allow(now, "x"); !ok {
			t.Fatalf("line %d held back inside the burst", i)
		}
	}
	// 9 lines held back, 8 distinct targets: the first four and the last
	// are kept, each once.
	for _, target := range []string{"t0", "t1", "t0", "t2", "t3", "t4", "t5", "t6", "t7"} {
		if _, ok := l.allow(now, target); ok {
			t.Fatal("past the burst, a line went through")
		}
	}
	if h := l.quietFor(now.Add(5*time.Second), 10*time.Second); h.N != 0 {
		t.Errorf("summary after 5 s: %+v, want none yet", h)
	}
	h := l.quietFor(now.Add(11*time.Second), 10*time.Second)
	if h.N != 9 || strings.Join(h.Targets, ",") != "t0,t1,t2,t3,t7" {
		t.Errorf("summary after 11 s: %+v, want 9 lines, t0,t1,t2,t3,t7", h)
	}
	if h := l.quietFor(now.Add(30*time.Second), 10*time.Second); h.N != 0 {
		t.Errorf("a second summary: %+v", h)
	}
	// 2 s later, 10 tokens are back.
	if h, ok := l.allow(now.Add(13*time.Second), "x"); !ok || h.N != 0 {
		t.Errorf("after refilling: %+v %v", h, ok)
	}
	// Held back, then let through: the line carries what was held.
	l2 := newLimiter(1, 1)
	l2.allow(now, "a")
	l2.allow(now, "denied.example:443")
	if h, ok := l2.allow(now.Add(2*time.Second), "b"); !ok || h.N != 1 || len(h.Targets) != 1 || h.Targets[0] != "denied.example:443" {
		t.Errorf("next line: %+v %v", h, ok)
	}
}

// The summary line names what was held back.
func TestSummaryLine(t *testing.T) {
	f := newFixture(t, testApps, testNames)
	for i := 0; i < refusalBurst+20; i++ {
		c, _, _ := f.connect(t, "beta", "denied.test:443")
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	f.srv.flushSuppressed(time.Now().Add(time.Minute))
	f.logs.waitLog(t, "app=beta", "decision=suppressed", "reason=\"refused and failed lines held back by the per-app limit\"",
		"suppressed=", "suppressed_targets=denied.test:443")
}

// Socket activation: the listeners systemd passes must be exactly the
// configured ones.
func TestAdopt(t *testing.T) {
	listen := func() net.Listener {
		ln, err := net.Listen("tcp4", loopback+":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	proxy, fwd, extra := listen(), listen(), listen()
	port := func(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }
	cfgJSON := fmt.Sprintf(`{"proxyPort": %d, "maxConnsPerApp": 4, "handshakeTimeoutSeconds": 2,
		"dialTimeoutSeconds": 2, "idleTimeoutSeconds": 60,
		"apps": [{"name": "a", "address": "127.0.0.1", "mode": "enforce", "allow": [],
		 "privateNetworks": [], "forwards": [{"port": %d, "target": "127.0.0.1:1"}]}]}`, port(proxy), port(fwd))
	cfg, apps, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	if err := New(cfg, apps, Options{}).Adopt([]net.Listener{proxy}); err == nil || !strings.Contains(err.Error(), "no listener passed") {
		t.Errorf("a missing forward: %v", err)
	}
	if err := New(cfg, apps, Options{}).Adopt([]net.Listener{proxy, fwd, extra}); err == nil || !strings.Contains(err.Error(), "does not have") {
		t.Errorf("an extra listener: %v", err)
	}
	if err := New(cfg, apps, Options{}).Adopt([]net.Listener{proxy, proxy, fwd}); err == nil {
		t.Error("the same listener twice: accepted")
	}
	s := New(cfg, apps, Options{})
	if err := s.Adopt([]net.Listener{fwd, proxy}); err != nil {
		t.Fatal(err)
	}
	if s.Addr("a", 0).String() != proxy.Addr().String() || s.Addr("a", port(fwd)).String() != fwd.Addr().String() {
		t.Errorf("adopted %v and %v", s.Addr("a", 0), s.Addr("a", port(fwd)))
	}
}
