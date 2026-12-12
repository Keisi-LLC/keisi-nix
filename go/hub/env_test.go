package hub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/internal/softauthn"
)

const (
	testOrigin = "https://hub.test.ts.net"
	testRPID   = "hub.test.ts.net"
	testRepo   = "Keisi-LLC/demo"
	testApp    = "demo"
	testTarget = "box"
	testToken  = "github_pat_TESTTOKEN0123456789"
)

// clock is a settable clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// fakeRemote is a server's shiphub user: `live` from its record, and a
// deploy that does what keisi-receive-hub, keisi-hub-deploy and
// keisi-ship-deploy do (verify, check expect, check the SHA-256, record).
type fakeRemote struct {
	mu      sync.Mutex
	clk     *clock
	keys    []approve.Key
	live    map[string]string // "app target" -> "<commit> <tag>" | "none" | "unknown"
	down    map[string]bool   // target unreachable
	liveN   int
	deploys []string
	nonces  map[string]time.Time // issued, unused: "app nonce" -> issued
	nonceN  int
	// nonceExit, if set, is the exit status of `nonce`; nonceReply
	// replaces its reply.
	nonceExit  int
	nonceReply string
	// exit, if set, is returned by every deploy instead of deploying.
	exit int
	// hold, if set, keeps a deploy running until it is closed or ctx ends.
	hold chan struct{}
	// afterDeploy, if set, runs after a deploy that worked.
	afterDeploy func()
	// when is the time of each live record, "app target"; none: an old one.
	when map[string]string
	// sha is the installed binary of each, as `build` says it; build, if it
	// has the target, replaces the answer (buildErr: it fails).
	sha      map[string]string
	build    map[string]string
	buildErr error
	// backup is the answer to `backup`, "app target"; none: "off".
	// backupErr, if it has the target, is instead of one.
	backup    map[string]string
	backupErr map[string]error
	// binary is what GitHub's build of a commit holds now.
	binary func(commit string) string
	// autos are the automatic requests ("<target> <line>"), and autoExit,
	// if set, what they end with; autoVerified: after the upload was
	// checked. autoErr cuts the connection instead.
	autos        []string
	autoExit     int
	autoVerified bool
	autoErr      error
}

func (f *fakeRemote) Live(ctx context.Context, target, app string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.liveN++
	if f.down[target] {
		return nil, ErrRemote
	}
	st, ok := f.live[app+" "+target]
	if !ok {
		st = "none"
	}
	if st == "none" || st == "unknown" {
		return []byte("keisi-live " + app + " " + st + "\n"), nil
	}
	when := "2026-12-01T10:00:00Z"
	if w := f.when[app+" "+target]; w != "" {
		when = w
	}
	return []byte("keisi-live " + app + " " + st + " " + when + "\n"), nil
}

func (f *fakeRemote) Build(ctx context.Context, target, app string) ([]byte, error) {
	f.mu.Lock()
	b, replaced, err := f.build[target], f.build[target] != "", f.buildErr
	sha := f.sha[app+" "+target]
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if replaced {
		return []byte(b), nil
	}
	l, err := f.Live(ctx, target, app)
	line := strings.Replace(strings.TrimSuffix(string(l), "\n"), "keisi-live", "keisi-build", 1)
	if len(strings.Fields(line)) > 3 {
		line += " " + sha
	}
	return []byte(line + "\n"), err
}

func (f *fakeRemote) Backup(ctx context.Context, target, app string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down[target] {
		return nil, ErrRemote
	}
	if err := f.backupErr[target]; err != nil {
		return nil, err
	}
	b := f.backup[app+" "+target]
	if b == "" {
		b = "off"
	}
	return []byte("keisi-backup " + app + " " + b + "\n"), nil
}

func (f *fakeRemote) Nonce(ctx context.Context, target, app string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nonceN++
	if f.down[target] {
		return nil, nil, 255, nil
	}
	if f.nonceExit != 0 {
		return nil, []byte("keisi-receive-hub: no nonce: \x1b[31m64 unused nonces\n"), f.nonceExit, nil
	}
	if f.nonceReply != "" {
		return []byte(f.nonceReply), nil, 0, nil
	}
	n := randomHex(16)
	f.nonces[app+" "+n] = f.clk.now()
	return []byte("keisi-nonce " + app + " " + n + "\n"), nil, 0, nil
}

// setLive: GitHub's build of commit, as it is now, went live on target.
func (f *fakeRemote) setLive(app, target, commit, tag string) {
	f.setBuild(app, target, commit, tag, f.binary(commit))
}

func (f *fakeRemote) setBuild(app, target, commit, tag, sha string) {
	f.mu.Lock()
	f.sha[app+" "+target] = sha
	f.live[app+" "+target] = commit + " " + tag
	if f.when == nil {
		f.when = map[string]string{}
	}
	f.when[app+" "+target] = f.clk.now().UTC().Format("2006-01-02T15:04:05Z")
	f.mu.Unlock()
}

// DeployAutomatic is keisi-hub-auto-deploy: as Deploy, with nothing to
// verify. Like SSHRemote, it only knows the configured target.
func (f *fakeRemote) DeployAutomatic(ctx context.Context, target string, req AutoRequest, bin io.Reader, out io.Writer) (int, error) {
	line, err := req.Line()
	if err != nil {
		return -1, err
	}
	f.mu.Lock()
	f.autos = append(f.autos, target+" "+line)
	hold, exit, verified, cut := f.hold, f.autoExit, f.autoVerified, f.autoErr
	cur := strings.Fields(f.live[req.App+" "+target])
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	if verified {
		fmt.Fprintln(out, "keisi-ship: upload verified; deploying")
	}
	if cut != nil {
		return -1, cut
	}
	if exit != 0 {
		fmt.Fprintf(out, "keisi-ship: refused with %d\n", exit)
		return exit, nil
	}
	if len(cur) != 2 || cur[0] != req.Expect {
		return 76, nil
	}
	data, _ := io.ReadAll(bin)
	if h := sha256.Sum256(data); hex.EncodeToString(h[:]) != req.SHA256 {
		return 97, nil
	}
	fmt.Fprintln(out, "keisi-ship: upload verified; deploying")
	f.setBuild(req.App, target, req.Commit, req.Tag, req.SHA256)
	if f.afterDeploy != nil {
		f.afterDeploy()
	}
	return 0, nil
}

func (f *fakeRemote) Deploy(ctx context.Context, target, line string, bin io.Reader, out io.Writer) (int, error) {
	f.mu.Lock()
	f.deploys = append(f.deploys, line)
	hold, exit := f.hold, f.exit
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	if exit != 0 {
		fmt.Fprintf(out, "keisi-ship: refused with %d\n", exit)
		return exit, nil
	}
	req, err := approve.ParseRequest(line)
	if err != nil {
		fmt.Fprintln(out, "keisi-receive-hub: refused: malformed command")
		return 2, nil
	}
	cfg := approve.Config{RPID: testRPID, Origin: testOrigin, RequireUserVerification: true}
	if _, err := approve.VerifyRequest(cfg, f.keys, target, req, f.clk.now()); err != nil {
		fmt.Fprintf(out, "keisi-approve-verify: %v\n", err)
		return 77, nil
	}
	// The nonce is consumed here, whatever happens next.
	f.mu.Lock()
	issued, ok := f.nonces[req.App+" "+req.Nonce]
	delete(f.nonces, req.App+" "+req.Nonce)
	f.mu.Unlock()
	if !ok || f.clk.now().Sub(issued) > 900*time.Second {
		fmt.Fprintf(out, "keisi-hub-deploy: refused: nonce %s is not known (never issued, or already used)\n", req.Nonce)
		return 77, nil
	}
	f.mu.Lock()
	cur := strings.Fields(f.live[req.App+" "+target])
	f.mu.Unlock()
	if len(cur) != 2 || cur[0] != req.Expect {
		fmt.Fprintf(out, "keisi-ship: expected %s; nothing deployed\n", req.Expect)
		return 76, nil
	}
	data, _ := io.ReadAll(bin)
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != req.SHA256 {
		fmt.Fprintln(out, "keisi-ship: the upload does not match")
		return 97, nil
	}
	fmt.Fprintln(out, "keisi-ship: upload verified; deploying")
	fmt.Fprintf(out, "keisi-deploy: \x1b[31mdeployed\x1b[0m <b>%s</b>\n", req.App)
	f.setBuild(req.App, target, req.Commit, req.Tag, req.SHA256)
	fmt.Fprintf(out, "keisi-ship: recorded %s %s as live for %s\n", req.Commit, req.Tag, req.App)
	if f.afterDeploy != nil {
		f.afterDeploy()
	}
	return 0, nil
}

type env struct {
	t     *testing.T
	s     *Server
	clk   *clock
	gh    *fakegithub.Server
	ghsrv *httptest.Server
	rm    *fakeRemote
	key   *softauthn.Authenticator // enrolled
	other *softauthn.Authenticator // not enrolled
	cfg   *Config
	deps  Deps
	logs  *logBuffer
}

// logBuffer is what the hub logged.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func testConfig(dir, keysFile string) *Config {
	return &Config{
		Listen: "127.0.0.1:8470", Origin: testOrigin, RPID: testRPID, StateDir: dir,
		Apps:                    map[string]AppConfig{testApp: {Repo: testRepo, Targets: []string{testTarget}}},
		Targets:                 map[string]TargetConfig{testTarget: {Host: "box.test", KnownHostsFile: "/etc/keisi-hub/known_hosts"}},
		SSH:                     "/run/current-system/sw/bin/ssh",
		SSHKeyFile:              "/run/credentials/keisi-hub.service/ssh-key",
		GitHubTokenFiles:        map[string]string{"Keisi-LLC": "/run/credentials/keisi-hub.service/github-Keisi-LLC"},
		EnrolledKeysFile:        keysFile,
		RequireUserVerification: true,
		PollSeconds:             300,
		GitHubPollSeconds:       300,
		AutomaticPollSeconds:    60,
		ReviewSocket:            "/run/keisi-hub-review/socket",
		ReviewInputLimit:        400_000,
		Links:                   []LinkConfig{},
	}
}

func newEnv(t *testing.T) *env { return newEnvWith(t, nil) }

// newEnvWith is newEnv with the configuration, the dependencies and the
// servers changed before the hub starts.
func newEnvWith(t *testing.T, change func(e *env)) *env {
	t.Helper()
	e := &env{t: t, clk: &clock{t: time.Now().Truncate(time.Second)}, logs: &logBuffer{}}
	var err error
	if e.key, err = softauthn.New(); err != nil {
		t.Fatal(err)
	}
	if e.other, err = softauthn.New(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	k := approve.Key{Name: "yubikey-a", CredentialID: e.key.CredentialID, PublicKey: &e.key.Key.PublicKey}
	line, _ := approve.FormatKey(k)
	keysFile := filepath.Join(dir, "keys")
	os.WriteFile(keysFile, []byte(line), 0o600)
	keys, _ := approve.ParseKeys([]byte(line))

	e.gh = fakegithub.New(fakegithub.Options{Repo: testRepo, App: testApp, Token: testToken})
	e.ghsrv = httptest.NewTLSServer(e.gh)
	t.Cleanup(e.ghsrv.Close)
	ghc, err := github.New(github.Options{Tokens: map[string]string{"Keisi-LLC": testToken}, BaseURL: e.ghsrv.URL, Transport: e.ghsrv.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	e.rm = &fakeRemote{clk: e.clk, keys: keys, live: map[string]string{testApp + " " + testTarget: fakegithub.Base + " " + fakegithub.BaseTag}, down: map[string]bool{},
		nonces: map[string]time.Time{}, sha: map[string]string{}, binary: e.gh.BinarySHA256}
	e.cfg = testConfig(filepath.Join(dir, "state"), keysFile)
	e.deps = Deps{GitHub: ghc, Remote: e.rm, Now: e.clk.now, PushAnyEndpoint: true, Logf: e.logs.logf}
	if change != nil {
		change(e)
	}
	e.start()
	return e
}

func (e *env) start() {
	if e.s != nil {
		e.s.Shutdown(time.Second) // two hubs never share a state directory
	}
	s, err := New(e.cfg, e.deps)
	if err != nil {
		e.t.Fatal(err)
	}
	e.s = s
	e.t.Cleanup(func() { s.Shutdown(time.Second) })
}

// resp is a response, read.
type resp struct {
	Code   int
	Header http.Header
	Body   string
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.Body), &m); err != nil {
		t.Fatalf("not JSON (%d): %s", r.Code, r.Body)
	}
	return m
}

// browser is a browser: a cookie, and the session's CSRF token.
type browser struct {
	e      *env
	cookie string
	csrf   string
}

func (e *env) anon() *browser { return &browser{e: e} }

// do sends a request. body: url.Values (a form), or anything else as JSON,
// or nil. hdr: extra headers ("Origin" defaults to the configured origin
// for non-GET requests; set it to "-" to leave it out).
func (c *browser) do(method, path string, body any, hdr map[string]string) resp {
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case url.Values:
		rd, ct = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	case string:
		rd, ct = strings.NewReader(b), "application/json"
	default:
		j, _ := json.Marshal(b)
		rd, ct = bytes.NewReader(j), "application/json"
	}
	req := httptest.NewRequest(method, "http://hub.internal"+path, rd)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", testOrigin)
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", cookieName+"="+c.cookie)
	}
	for k, v := range hdr {
		if v == "-" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	c.e.s.Handler().ServeHTTP(w, req)
	res := w.Result()
	b, _ := io.ReadAll(res.Body)
	return resp{Code: res.StatusCode, Header: res.Header, Body: string(b)}
}

// form posts a form with the client's CSRF token.
func (c *browser) form(path string, v url.Values) resp {
	if v == nil {
		v = url.Values{}
	}
	if v.Get("csrf") == "" {
		v.Set("csrf", c.csrf)
	}
	return c.do("POST", path, v, nil)
}

// api posts JSON with the CSRF header.
func (c *browser) api(path string, body any) resp {
	return c.do("POST", path, body, map[string]string{"X-CSRF-Token": c.csrf})
}

func sign(a *softauthn.Authenticator, challenge []byte, o softauthn.Options) assertionJSON {
	if o.RPID == "" {
		o.RPID = testRPID
	}
	if o.Origin == "" {
		o.Origin = testOrigin
	}
	if o.Flags == 0 {
		o.Flags = 0x05 // user present and verified: the hub and servers require UV
	}
	o.Challenge = challenge
	as, err := a.Assert(o)
	if err != nil {
		panic(err)
	}
	return assertionJSON{
		CredentialID: approve.EncodeB64(as.CredentialID), AuthenticatorData: approve.EncodeB64(as.AuthenticatorData),
		ClientDataJSON: approve.EncodeB64(as.ClientDataJSON), Signature: approve.EncodeB64(as.Signature),
	}
}

func b64d(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var csrfMeta = regexp.MustCompile(`<meta name="csrf" content="([0-9a-f]{64})">`)

// login signs in with key (the enrolled one by default).
func (e *env) login() *browser {
	e.t.Helper()
	c := e.anon()
	r := c.do("POST", "/login/begin", "{}", nil)
	m := r.json(e.t)
	if m["ok"] != true {
		e.t.Fatalf("begin: %s", r.Body)
	}
	a := sign(e.key, b64d(e.t, m["challenge"].(string)), softauthn.Options{})
	r = c.do("POST", "/login/finish", map[string]any{"id": m["id"], "credentialId": a.CredentialID,
		"authenticatorData": a.AuthenticatorData, "clientDataJSON": a.ClientDataJSON, "signature": a.Signature}, nil)
	if r.Code != 200 {
		e.t.Fatalf("finish: %d %s", r.Code, r.Body)
	}
	for _, ck := range (&http.Response{Header: r.Header}).Cookies() {
		if ck.Name == cookieName {
			c.cookie = ck.Value
		}
	}
	if c.cookie == "" {
		e.t.Fatal("no session cookie")
	}
	d := c.do("GET", "/", nil, nil)
	mm := csrfMeta.FindStringSubmatch(d.Body)
	if mm == nil {
		e.t.Fatalf("no CSRF token on the dashboard (%d): %s", d.Code, d.Body)
	}
	c.csrf = mm[1]
	return c
}

var locRe = regexp.MustCompile(`^/review/([0-9a-f]{32})$`)

// openReview asks for a review of the release tag and returns its id.
func (c *browser) openReview(tag string) string {
	t := c.e.t
	t.Helper()
	r := c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {tag}})
	if r.Code != http.StatusSeeOther {
		t.Fatalf("POST /review: %d %s", r.Code, r.Body)
	}
	m := locRe.FindStringSubmatch(r.Header.Get("Location"))
	if m == nil {
		t.Fatalf("redirect to %q", r.Header.Get("Location"))
	}
	return m[1]
}

// waitJob waits for a job to leave "running".
func (e *env) waitJob(id string) *jobRecord {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, err := e.s.loadJob(id)
		if err == nil && j.State != jobRunning {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatalf("job %s still running", id)
	return nil
}

// prepareAndSign prepares and returns the statement's challenge.
func (c *browser) prepare(id string) map[string]any {
	c.e.t.Helper()
	r := c.api("/review/"+id+"/prepare", map[string]any{})
	m := r.json(c.e.t)
	return m
}

func (c *browser) approve(id string, a assertionJSON) resp {
	return c.api("/review/"+id+"/approve", a)
}

func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
