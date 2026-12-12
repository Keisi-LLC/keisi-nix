package hub

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/internal/softauthn"
	"keisi.dev/keisi-nix/go/review"
)

// ---- the two kinds of page -------------------------------------------------------

// walkView fails for any field, anywhere in a script page's view type,
// that is not one of package safe's types, a number, a boolean, or a struct
// or slice of those: no string (review.Text is a string), no interface, no
// map, no pointer.
func walkView(t *testing.T, path string, typ reflect.Type) {
	safePkg := reflect.TypeOf(safe.App{}).PkgPath()
	if typ.PkgPath() == safePkg {
		return
	}
	switch typ.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return
	case reflect.Slice, reflect.Array:
		walkView(t, path+"[]", typ.Elem())
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			walkView(t, path+"."+f.Name, f.Type)
		}
	default:
		t.Errorf("script page view %s has type %s (kind %s): only safe types, numbers and booleans may reach a page with a script", path, typ, typ.Kind())
	}
}

func TestScriptViewsHoldNoText(t *testing.T) {
	if len(scriptViews) != 4 {
		t.Fatalf("script pages: %d", len(scriptViews))
	}
	for page, v := range scriptViews {
		walkView(t, string(page), reflect.TypeOf(v))
	}
	// And the walker catches what it must.
	type bad1 struct{ X review.Text }
	type bad2 struct{ Y []struct{ Z string } }
	type bad3 struct{ M map[string]int }
	for _, b := range []any{bad1{}, bad2{}, bad3{}} {
		ft := &testing.T{}
		walkView(ft, "bad", reflect.TypeOf(b))
		if !ft.Failed() {
			t.Errorf("%T not caught", b)
		}
	}
	// The safe types cannot be made from a string without their check.
	for _, typ := range []reflect.Type{reflect.TypeOf(safe.App{}), reflect.TypeOf(safe.Commit{}), reflect.TypeOf(safe.B64{})} {
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).IsExported() {
				t.Errorf("%s has an exported field", typ)
			}
		}
	}
}

// Every JSON answer to a script is a typed reply holding only safe types,
// numbers and booleans; a safe type marshals as its string.
func TestRepliesHoldNoText(t *testing.T) {
	if len(replyTypes) != 6 {
		t.Fatalf("reply types: %d", len(replyTypes))
	}
	for _, v := range replyTypes {
		walkView(t, reflect.TypeOf(v).Name(), reflect.TypeOf(v))
	}
	id, _ := safe.ParseID(strings.Repeat("a", 32))
	nonce, _ := safe.ParseNonce(strings.Repeat("b", 32))
	b, err := json.Marshal(prepareReply{OK: true, Nonce: nonce, NotAfter: 7, CredentialIDs: []safe.B64{}})
	if err != nil || !strings.Contains(string(b), `"nonce":"`+nonce.String()+`"`) || !strings.Contains(string(b), `"notAfter":7`) {
		t.Fatalf("%s %v", b, err)
	}
	if b, _ := json.Marshal(approveReply{OK: true, Job: id}); string(b) != `{"ok":true,"job":"`+id.String()+`"}` {
		t.Fatal(string(b))
	}
	// A code word that is not one is never sent.
	w := httptestRecorder()
	jsonError(w, 409, "Not <a> code")
	if w.Code != 500 || strings.TrimSpace(w.Body.String()) != `{"ok":false,"code":"internal"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	r, _ := safe.ParseToken(strings.Repeat("c", 64))
	if !strings.HasPrefix(safe.LoginStatement(r).String(), LoginPrefix) {
		t.Fatal("safe.LoginStatement does not start with LoginPrefix")
	}
}

var (
	scriptTag  = regexp.MustCompile(`(?i)<script`)
	eventAttr  = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	jsURL      = regexp.MustCompile(`(?i)javascript:`)
	scriptSrc  = regexp.MustCompile(`<script src="/static/([a-z]+\.js)" defer></script>`)
	styleAttr  = regexp.MustCompile(`(?i)\sstyle\s*=`)
	inlineCode = regexp.MustCompile(`(?is)<script[^>]*>\s*[^<\s]`)
)

func TestTemplatesKinds(t *testing.T) {
	files, err := fs.Glob(assets, "templates/*/*.html")
	if err != nil || len(files) != len(scriptViews)+len(textPages) {
		t.Fatalf("templates: %v %v", files, err)
	}
	files = append(files, "templates/layout.html")
	for _, f := range files {
		b, _ := assets.ReadFile(f)
		s := string(b)
		if eventAttr.MatchString(s) || jsURL.MatchString(s) || styleAttr.MatchString(s) || inlineCode.MatchString(s) {
			t.Errorf("%s: an event handler, javascript: URL, style attribute or inline script", f)
		}
		hasScript := scriptTag.MatchString(s)
		inScriptSet := strings.HasPrefix(f, "templates/script/")
		if hasScript && !inScriptSet {
			t.Errorf("%s has a <script but is not a script page", f)
		}
		if inScriptSet {
			m := scriptSrc.FindAllStringSubmatch(s, -1)
			if len(m) != 1 || len(scriptTag.FindAllString(s, -1)) != 1 {
				t.Errorf("%s: a script page loads exactly one static script", f)
				continue
			}
			if _, err := assets.ReadFile("static/" + m[0][1]); err != nil {
				t.Errorf("%s: %s is not embedded", f, m[0][1])
			}
		}
	}
	// The scripts themselves never use innerHTML, eval or document.write.
	js, _ := fs.Glob(assets, "static/*.js")
	for _, f := range js {
		b, _ := assets.ReadFile(f)
		for _, bad := range []string{"innerHTML", "outerHTML", "eval(", "document.write", "new Function", "insertAdjacentHTML"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
}

func TestRenderScriptRefusesOtherViews(t *testing.T) {
	e := newEnv(t)
	defer func() {
		if recover() == nil {
			t.Fatal("renderScript rendered a dashboard with the login view")
		}
	}()
	e.s.renderScript(httptestRecorder(), 200, pageDashboard, loginView{})
}

func TestHeaders(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	for path, csp := range map[string]string{
		"/login":                     cspScript,
		"/enroll":                    cspScript,
		"/":                          cspScript,
		"/review/" + id + "/approve": cspScript,
		"/review/" + id:              cspText,
		"/review/" + id + "/file/1":  cspText,
		"/review/" + id + "/diff":    cspText,
		"/history":                   cspText,
		"/healthz":                   cspNone,
		"/static/app.css":            cspNone,
		"/sw.js":                     cspNone,
	} {
		r := c.do("GET", path, nil, nil)
		if r.Code != 200 {
			t.Errorf("%s: %d", path, r.Code)
		}
		h := r.Header
		if h.Get("Content-Security-Policy") != csp || h.Get("Cache-Control") != "no-store" ||
			h.Get("Strict-Transport-Security") != "max-age=63072000" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" ||
			!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: headers %v", path, h)
		}
		// A page must not ask for no-referrer, in its header or a meta tag:
		// browsers then send "Origin: null" with a form POST, and the hub
		// refuses its own forms (Origin must be exactly the configured one).
		if csp != cspNone {
			head, _, _ := strings.Cut(r.Body, "</head>")
			if strings.Contains(head, "no-referrer") || !strings.Contains(head, `<meta name="referrer" content="same-origin">`) {
				t.Errorf("%s: the page's referrer policy is not same-origin", path)
			}
		}
	}
	// Errors and redirects too.
	for _, r := range []resp{c.do("GET", "/nope", nil, nil), e.anon().do("GET", "/", nil, nil), e.anon().do("POST", "/login/begin", "{}", map[string]string{"Origin": "-"})} {
		if r.Header.Get("Strict-Transport-Security") != "max-age=63072000" {
			t.Errorf("%d: no HSTS", r.Code)
		}
	}
	if !strings.Contains(cspText, "default-src 'none'") || strings.Contains(cspText, "script-src") {
		t.Fatal(cspText)
	}
}

// ---- sessions, CSRF, Origin --------------------------------------------------------

func TestSessionRules(t *testing.T) {
	e := newEnv(t)
	anon := e.anon()
	if r := anon.do("GET", "/", nil, nil); r.Code != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
		t.Fatalf("GET / without a session: %d %v", r.Code, r.Header)
	}
	for _, p := range []string{"/history", "/review/" + strings.Repeat("a", 32), "/job/" + strings.Repeat("a", 32), "/nope"} {
		if r := anon.do("GET", p, nil, nil); r.Code != http.StatusSeeOther {
			t.Errorf("GET %s without a session: %d", p, r.Code)
		}
	}
	for _, p := range []string{"/refresh", "/review", "/logout", "/push/subscribe", "/review/" + strings.Repeat("a", 32) + "/prepare"} {
		if r := anon.do("POST", p, url.Values{}, nil); r.Code != http.StatusUnauthorized {
			t.Errorf("POST %s without a session: %d", p, r.Code)
		}
	}
	for _, p := range []string{"/healthz", "/login", "/enroll", "/static/app.css", "/static/login.js", "/manifest.webmanifest", "/sw.js", "/apple-touch-icon.png", "/static/icon-192.png"} {
		if r := anon.do("GET", p, nil, nil); r.Code != 200 {
			t.Errorf("public GET %s: %d", p, r.Code)
		}
	}
	c := e.login()
	// A stolen cookie without the CSRF token, or with another session's.
	thief := &browser{e: e, cookie: c.cookie}
	if r := thief.form("/refresh", url.Values{}); r.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF: %d", r.Code)
	}
	thief.csrf = strings.Repeat("0", 64)
	if r := thief.form("/refresh", url.Values{}); r.Code != http.StatusForbidden {
		t.Fatalf("POST with a wrong CSRF: %d", r.Code)
	}
	// Origin must be exactly the configured one.
	for _, o := range []string{"-", "https://evil.test.ts.net", testOrigin + "/", "null", "http://hub.test.ts.net"} {
		r := c.do("POST", "/refresh", url.Values{"csrf": {c.csrf}}, map[string]string{"Origin": o})
		if r.Code != http.StatusForbidden {
			t.Errorf("Origin %q: %d", o, r.Code)
		}
		if r := c.do("POST", "/login/begin", "{}", map[string]string{"Origin": o}); r.Code != http.StatusForbidden {
			t.Errorf("login/begin with Origin %q: %d", o, r.Code)
		}
	}
	if r := c.form("/refresh", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("POST with CSRF: %d %s", r.Code, r.Body)
	}
	if r := c.do("POST", "/push/unsubscribe", map[string]string{"endpoint": "x"}, map[string]string{"X-CSRF-Token": c.csrf}); r.Code != 200 {
		t.Fatalf("JSON POST with the CSRF header: %d", r.Code)
	}
	// Methods.
	if r := c.do("PUT", "/refresh", nil, map[string]string{"X-CSRF-Token": c.csrf}); r.Code == 200 || r.Code == http.StatusSeeOther {
		t.Fatalf("PUT /refresh: %d", r.Code)
	}
	// Body caps.
	big := url.Values{"csrf": {c.csrf}, "x": {strings.Repeat("a", 20000)}}
	if r := c.do("POST", "/refresh", big, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("large form: %d", r.Code)
	}
	// The cookie.
	setc := ""
	{
		cc := e.anon()
		r := cc.do("POST", "/login/begin", "{}", nil)
		m := r.json(t)
		a := sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{})
		r = cc.do("POST", "/login/finish", map[string]any{"id": m["id"], "credentialId": a.CredentialID,
			"authenticatorData": a.AuthenticatorData, "clientDataJSON": a.ClientDataJSON, "signature": a.Signature}, nil)
		setc = r.Header.Get("Set-Cookie")
	}
	for _, want := range []string{cookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=2592000"} {
		if !strings.Contains(setc, want) {
			t.Errorf("cookie %q lacks %s", setc, want)
		}
	}
	// The sessions file holds hashes, not cookies.
	b, _ := os.ReadFile(filepath.Join(e.cfg.StateDir, "sessions.json"))
	if strings.Contains(string(b), c.cookie) || !strings.Contains(string(b), hashCookie(c.cookie)) {
		t.Fatal("sessions.json holds the cookie, or not its hash")
	}
	// Sessions survive a restart; logout ends one.
	e.start()
	if r := c.do("GET", "/", nil, nil); r.Code != 200 {
		t.Fatalf("session after restart: %d", r.Code)
	}
	if r := c.form("/logout", nil); r.Code != http.StatusSeeOther {
		t.Fatal(r.Code)
	}
	if r := c.do("GET", "/", nil, nil); r.Code != http.StatusSeeOther {
		t.Fatalf("session after logout: %d", r.Code)
	}
	// Expiry.
	c2 := e.login()
	e.clk.add(31 * 24 * time.Hour)
	if r := c2.do("GET", "/", nil, nil); r.Code != http.StatusSeeOther {
		t.Fatalf("session after 31 days: %d", r.Code)
	}
}

// ---- login ---------------------------------------------------------------------------

func beginLogin(t *testing.T, c *browser) (string, []byte, map[string]any) {
	r := c.do("POST", "/login/begin", "{}", nil)
	m := r.json(t)
	ch := b64d(t, m["challenge"].(string))
	st := m["statement"].(string)
	if sum := sha256.Sum256([]byte(st)); string(sum[:]) != string(ch) || !strings.HasPrefix(st, LoginPrefix) {
		t.Fatal("the login challenge is not SHA-256 of a keisi-hub-login-v1 text")
	}
	return m["id"].(string), ch, m
}

func finishLogin(c *browser, id string, a assertionJSON) resp {
	return c.do("POST", "/login/finish", map[string]any{"id": id, "credentialId": a.CredentialID,
		"authenticatorData": a.AuthenticatorData, "clientDataJSON": a.ClientDataJSON, "signature": a.Signature}, nil)
}

func TestLogin(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	id, ch, m := beginLogin(t, c)
	if m["rpId"] != testRPID || m["userVerification"] != "required" {
		t.Fatal(m)
	}
	ids := m["credentialIds"].([]any)
	if len(ids) != 1 || ids[0] != approve.EncodeB64(e.key.CredentialID) {
		t.Fatal(ids)
	}
	cases := []struct {
		name string
		mk   func(ch []byte) assertionJSON
	}{
		{"unenrolled key", func(ch []byte) assertionJSON { return sign(e.other, ch, softauthn.Options{}) }},
		{"wrong origin", func(ch []byte) assertionJSON {
			return sign(e.key, ch, softauthn.Options{Origin: "https://evil.test.ts.net"})
		}},
		{"wrong rpId", func(ch []byte) assertionJSON { return sign(e.key, ch, softauthn.Options{RPID: "evil.test.ts.net"}) }},
		{"no user presence", func(ch []byte) assertionJSON { return sign(e.key, ch, softauthn.Options{Flags: 0x04}) }},
		{"no user verification", func(ch []byte) assertionJSON { return sign(e.key, ch, softauthn.Options{Flags: 0x01}) }},
		{"synced passkey", func(ch []byte) assertionJSON { return sign(e.key, ch, softauthn.Options{Flags: 0x0d}) }},
		{"webauthn.create", func(ch []byte) assertionJSON { return sign(e.key, ch, softauthn.Options{Type: "webauthn.create"}) }},
		{"other challenge", func(ch []byte) assertionJSON { return sign(e.key, make([]byte, 32), softauthn.Options{}) }},
	}
	for _, cs := range cases {
		id, ch2, _ := beginLogin(t, c)
		if r := finishLogin(c, id, cs.mk(ch2)); r.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", cs.name, r.Code, r.Body)
		}
		// Single use: even the right assertion is now refused.
		if r := finishLogin(c, id, sign(e.key, ch2, softauthn.Options{})); r.Code != http.StatusForbidden {
			t.Errorf("%s: login usable after a failed attempt: %d", cs.name, r.Code)
		}
	}
	// A good one, once.
	a := sign(e.key, ch, softauthn.Options{})
	if r := finishLogin(c, id, a); r.Code != 200 {
		t.Fatalf("login: %d %s", r.Code, r.Body)
	}
	if r := finishLogin(c, id, a); r.Code != http.StatusForbidden {
		t.Fatalf("the same login again: %d", r.Code)
	}
	// Expired.
	id, ch, _ = beginLogin(t, c)
	e.clk.add(6 * time.Minute)
	if r := finishLogin(c, id, sign(e.key, ch, softauthn.Options{})); r.Code != http.StatusForbidden {
		t.Fatalf("expired login: %d", r.Code)
	}
	// Malformed.
	id, ch, _ = beginLogin(t, c)
	bad := sign(e.key, ch, softauthn.Options{})
	bad.Signature += "="
	if r := finishLogin(c, id, bad); r.Code != http.StatusBadRequest {
		t.Fatalf("padded signature: %d", r.Code)
	}
	if r := c.do("POST", "/login/finish", `{"id":"`+id+`","x":1}`, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	xff := func(v string) map[string]string { return map[string]string{"X-Forwarded-For": v} }
	begin := func(addr string) resp { return c.do("POST", "/login/begin", "{}", xff(addr)) }
	// One client spends its budget, keeping its last challenge.
	var last map[string]any
	n := 0
	for i := 0; i < 100; i++ {
		r := begin("100.64.0.9")
		if r.Code == http.StatusTooManyRequests {
			break
		}
		last = r.json(t)
		n++
	}
	if n != beginPerMinute {
		t.Fatalf("rate limit after %d", n)
	}
	// Forged addresses before the one Caddy appends change nothing.
	if r := begin("1.2.3.4, 100.64.0.9"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("a forged X-Forwarded-For got a fresh budget: %d", r.Code)
	}
	// Another client (the operator) is not locked out.
	if r := begin("100.64.0.10"); r.Code != 200 {
		t.Fatalf("another client: %d", r.Code)
	}
	// /login/finish is not charged: the limited client can still finish.
	a := sign(e.key, b64d(t, last["challenge"].(string)), softauthn.Options{})
	if r := c.do("POST", "/login/finish", map[string]any{"id": last["id"], "credentialId": a.CredentialID,
		"authenticatorData": a.AuthenticatorData, "clientDataJSON": a.ClientDataJSON, "signature": a.Signature},
		xff("100.64.0.9")); r.Code != 200 {
		t.Fatalf("finish while begin is limited: %d %s", r.Code, r.Body)
	}
	// /enroll/parse has its own budget.
	if r := c.do("POST", "/enroll/parse", "{}", xff("100.64.0.9")); r.Code == http.StatusTooManyRequests {
		t.Fatal("enroll/parse limited by login/begin's budget")
	}
	en := 0
	for i := 0; i < 100; i++ {
		if c.do("POST", "/enroll/parse", "{}", xff("100.64.0.11")).Code == http.StatusTooManyRequests {
			break
		}
		en++
	}
	if en != enrollPerMinute {
		t.Fatalf("enroll/parse limit after %d", en)
	}
	// No address (or not an IP address): one shared budget.
	shared := 0
	for i := 0; i < 100; i++ {
		h := map[string]string(nil)
		if i%2 == 1 {
			h = xff("garbage")
		}
		if c.do("POST", "/login/begin", "{}", h).Code == http.StatusTooManyRequests {
			break
		}
		shared++
	}
	if shared != beginPerMinute {
		t.Fatalf("shared budget after %d", shared)
	}
	e.clk.add(2 * time.Minute)
	if r := begin("100.64.0.9"); r.Code != 200 {
		t.Fatalf("after the window: %d", r.Code)
	}
}

func TestClientAddr(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"100.64.0.1":             "100.64.0.1",
		"1.2.3.4, 100.64.0.1":    "100.64.0.1",
		"1.2.3.4,100.64.0.1 ":    "100.64.0.1",
		"100.64.0.1, junk":       "",
		"::ffff:100.64.0.1":      "100.64.0.1",
		"fd7a:115c:a1e0::1":      "fd7a:115c:a1e0::1",
		"fe80::1%eth0":           "fe80::1",
		"100.64.0.1:443":         "",
		"[fd7a:115c:a1e0::1]:80": "",
	} {
		r := httptest.NewRequest("POST", "/", nil)
		if in != "" {
			r.Header.Set("X-Forwarded-For", in)
		}
		if got := clientAddr(r); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// Several header lines: the last line's last address.
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Add("X-Forwarded-For", "100.64.0.1")
	r.Header.Add("X-Forwarded-For", "100.64.0.2")
	if got := clientAddr(r); got != "100.64.0.2" {
		t.Errorf("two lines: %q", got)
	}
}

func TestLimiterTableIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLimiter(1, time.Minute, 3)
	for i, k := range []string{"a", "b", "c", "d"} {
		if !l.allow(k, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("%s refused", k)
		}
	}
	if len(l.m) != 3 {
		t.Fatalf("table holds %d", len(l.m))
	}
	if _, ok := l.m["a"]; ok {
		t.Fatal("the oldest entry was not the one dropped")
	}
	if l.allow("d", now.Add(5*time.Second)) {
		t.Fatal("d allowed twice in its window")
	}
}

// A login assertion is never an approval, nor an approval a login.
func TestLoginAndApprovalAreSeparate(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	m := c.prepare(id)
	if m["ok"] != true {
		t.Fatalf("prepare: %v", m)
	}
	stmt := m["statement"].(string)
	if !strings.HasPrefix(stmt, approve.StatementPrefix+" ") {
		t.Fatal(stmt)
	}
	approvalCh := b64d(t, m["challenge"].(string))

	// The approval's assertion, at login: refused.
	lid, _, _ := beginLogin(t, e.anon())
	if r := finishLogin(e.anon(), lid, sign(e.key, approvalCh, softauthn.Options{})); r.Code != http.StatusForbidden {
		t.Fatalf("approval assertion accepted as a login: %d", r.Code)
	}
	// A login's assertion, as the approval: refused, and the approval is
	// used up.
	lid, loginCh, _ := beginLogin(t, e.anon())
	_ = lid
	r := c.approve(id, sign(e.key, loginCh, softauthn.Options{}))
	if r.Code != http.StatusForbidden {
		t.Fatalf("login assertion accepted as an approval: %d %s", r.Code, r.Body)
	}
	if r := c.approve(id, sign(e.key, approvalCh, softauthn.Options{})); r.Code != http.StatusConflict || r.json(t)["code"] != "no-pending" {
		t.Fatalf("the burned approval was still usable: %d %s", r.Code, r.Body)
	}
	if len(e.rm.deploys) != 0 {
		t.Fatal("something was deployed")
	}
}

// ---- review, prepare, approve, job ---------------------------------------------

func TestShipThroughTheHub(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	// Asking again gives the same review.
	if id2 := c.openReview(fakegithub.ReleaseTag); id2 != id {
		t.Fatalf("a second review %s for the same release (%s)", id2, id)
	}
	page := c.do("GET", "/review/"+id+"/diff", nil, nil)
	if page.Code != 200 || page.Header.Get("Content-Security-Policy") != cspText {
		t.Fatal(page.Code)
	}
	// Repo text is escaped, and scrubbed.
	if strings.Contains(page.Body, "<script>alert") || !strings.Contains(page.Body, "&lt;script&gt;alert(1)&lt;/script&gt;") ||
		strings.Contains(page.Body, "\x1b") {
		t.Fatalf("hostile text on the review page: %s", page.Body)
	}
	// It never reaches a script page.
	for _, p := range []string{"/", "/review/" + id + "/approve"} {
		b := c.do("GET", p, nil, nil).Body
		for _, bad := range []string{"alert", "waitlist", "Agent", "&lt;script"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s shows repo text %q", p, bad)
			}
		}
	}
	// The review leads to the approve page at once, whatever was said.
	if !strings.Contains(c.do("GET", "/review/"+id, nil, nil).Body, "href=\"/review/"+id+"/approve\"") {
		t.Fatal("no way to the approve page")
	}

	m := c.prepare(id)
	if m["ok"] != true {
		t.Fatalf("prepare: %v", m)
	}
	sha := e.gh.BinarySHA256(fakegithub.Release)
	if m["sha256"] != sha {
		t.Fatalf("sha256 %v, want %s", m["sha256"], sha)
	}
	na := int64(m["notAfter"].(float64))
	if na != e.clk.now().Unix()+600 {
		t.Fatalf("notafter %d", na)
	}
	nonce, _ := m["nonce"].(string)
	if !idRe.MatchString(nonce) {
		t.Fatalf("nonce %q", nonce)
	}
	want := approve.Statement{Target: testTarget, App: testApp, SHA256: sha, Commit: fakegithub.Release, Tag: fakegithub.ReleaseTag,
		Expect: fakegithub.Base, NotAfter: na, Nonce: nonce}
	if m["statement"] != want.String() || m["challenge"] != approve.EncodeB64(want.Challenge()) {
		t.Fatalf("statement %v", m["statement"])
	}
	ap := c.do("GET", "/review/"+id+"/approve", nil, nil).Body
	if !strings.Contains(ap, sha) || !strings.Contains(ap, want.String()) || !strings.Contains(ap, approve.EncodeB64(want.Challenge())) {
		t.Fatalf("approve page does not show what will be signed: %s", ap)
	}
	r := c.approve(id, sign(e.key, want.Challenge(), softauthn.Options{}))
	if r.Code != 200 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	jobID := r.json(t)["job"].(string)
	j := e.waitJob(jobID)
	if j.State != jobLive || j.Exit != 0 || j.Signer != "yubikey-a" || j.Note != "" {
		t.Fatalf("job %+v", j)
	}
	// The request line: built from validated fields; the server's view.
	if len(e.rm.deploys) != 1 {
		t.Fatal(e.rm.deploys)
	}
	req, err := approve.ParseRequest(e.rm.deploys[0])
	if err != nil || req.Commit != fakegithub.Release || req.Expect != fakegithub.Base || req.SHA256 != sha || req.NotAfter != na || req.Nonce != nonce {
		t.Fatalf("request %v %+v", err, req)
	}
	// The binary is gone; the approval too.
	if ents, _ := filepath.Glob(filepath.Join(e.s.reviewDir(id), "dl-*")); len(ents) != 0 {
		t.Fatalf("download left behind: %v", ents)
	}
	if r := c.approve(id, sign(e.key, want.Challenge(), softauthn.Options{})); r.Code != http.StatusConflict {
		t.Fatalf("approval reused: %d", r.Code)
	}
	// The job page: output scrubbed and escaped, outcome in words.
	jp := c.do("GET", "/job/"+jobID, nil, nil)
	if jp.Header.Get("Content-Security-Policy") != cspText || strings.Contains(jp.Body, "\x1b") || strings.Contains(jp.Body, "<b>demo") ||
		!strings.Contains(jp.Body, "is live on box") || !strings.Contains(jp.Body, "?[31mdeployed") {
		t.Fatalf("job page: %s", jp.Body)
	}
	// History and dashboard.
	h := c.do("GET", "/history", nil, nil).Body
	if !strings.Contains(h, fakegithub.Release) || !strings.Contains(h, "yubikey-a") {
		t.Fatalf("history: %s", h)
	}
	d := c.do("GET", "/", nil, nil).Body
	if !strings.Contains(d, "/job/"+jobID) {
		t.Fatal("dashboard has no history row")
	}
	// The review is done: a new POST /review for the same tag is refused
	// (identical: base is now the release).
	r = c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "not-ahead") {
		t.Fatalf("review after ship: %d %s", r.Code, r.Body)
	}
	if m := c.prepare(id); m["code"] != "done" {
		t.Fatalf("prepare after ship: %v", m)
	}
}

func TestReviewRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	for _, v := range []url.Values{
		{"app": {"nope"}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}},
		{"app": {testApp}, "target": {"other"}, "tag": {fakegithub.ReleaseTag}},
		{"app": {testApp}, "target": {testTarget}, "tag": {"v2026.12.10;id"}},
	} {
		if r := c.form("/review", v); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", v, r.Code)
		}
	}
	e.rm.live[testApp+" "+testTarget] = "none"
	r := c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "keisi-ship in the terminal") ||
		r.Header.Get("Content-Security-Policy") != cspText {
		t.Fatalf("live none: %d %s", r.Code, r.Body)
	}
	e.rm.down[testTarget] = true
	r = c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "could not be asked") {
		t.Fatalf("unreachable: %d %s", r.Code, r.Body)
	}
}

// prepare's checks, in order, each refusing before the next is made.
func TestPrepareOrder(t *testing.T) {
	t.Run("moved tag", func(t *testing.T) {
		e := newEnv(t)
		c := e.login()
		id := c.openReview(fakegithub.ReleaseTag)
		e.gh.SetTag(fakegithub.ReleaseTag, fakegithub.Later, true)
		before := e.rm.liveN
		m := c.prepare(id)
		if m["code"] != "tag" || e.rm.liveN != before || e.rm.nonceN != 0 {
			t.Fatalf("%v (live asked %d times)", m, e.rm.liveN-before)
		}
		if b := c.do("GET", "/review/"+id, nil, nil).Body; !strings.Contains(b, "moved while you were reading") {
			t.Fatal("no moved-tag reason on the review page")
		}
	})
	t.Run("live changed", func(t *testing.T) {
		e := newEnv(t)
		c := e.login()
		id := c.openReview(fakegithub.ReleaseTag)
		e.rm.setLive(testApp, testTarget, fakegithub.Later, "v2026.12.11")
		m := c.prepare(id)
		if m["code"] != "stale" || e.rm.nonceN != 0 {
			t.Fatal(m, e.rm.nonceN)
		}
		for _, u := range e.gh.Requests() {
			if strings.Contains(u, "actions/") {
				t.Fatalf("artifact looked up after a stale live: %s", u)
			}
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		e := newEnv(t)
		c := e.login()
		id := c.openReview(fakegithub.ReleaseTag)
		e.rm.down[testTarget] = true
		if m := c.prepare(id); m["code"] != "unreachable" || e.rm.nonceN != 0 {
			t.Fatal(m)
		}
	})
	t.Run("no build", func(t *testing.T) {
		e := newEnv(t)
		e.gh.SetTag("v2026.12.11", fakegithub.Later, false)
		c := e.login()
		id := c.openReview("v2026.12.11")
		if m := c.prepare(id); m["code"] != "artifact" || e.rm.nonceN != 0 {
			t.Fatal(m)
		}
	})
}

func TestApprovalRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	prep := func() []byte {
		m := c.prepare(id)
		if m["ok"] != true {
			t.Fatalf("prepare: %v", m)
		}
		return b64d(t, m["challenge"].(string))
	}
	for _, cs := range []struct {
		name string
		mk   func(ch []byte) assertionJSON
		code int
	}{
		{"unenrolled key", func(ch []byte) assertionJSON { return sign(e.other, ch, softauthn.Options{}) }, 403},
		{"wrong origin", func(ch []byte) assertionJSON {
			return sign(e.key, ch, softauthn.Options{Origin: "https://x.test.ts.net"})
		}, 403},
		{"statement for another binary", func(ch []byte) assertionJSON {
			bad := approve.Statement{Target: testTarget, App: testApp, SHA256: strings.Repeat("a", 64), Commit: fakegithub.Release,
				Tag: fakegithub.ReleaseTag, Expect: fakegithub.Base, NotAfter: e.clk.now().Unix() + 600, Nonce: strings.Repeat("0", 32)}
			return sign(e.key, bad.Challenge(), softauthn.Options{})
		}, 403},
		{"garbage", func(ch []byte) assertionJSON {
			a := sign(e.key, ch, softauthn.Options{})
			a.ClientDataJSON = "!!"
			return a
		}, 403},
	} {
		ch := prep()
		r := c.approve(id, cs.mk(ch))
		if r.Code != cs.code {
			t.Errorf("%s: %d %s", cs.name, r.Code, r.Body)
		}
		// Burned: the right assertion now finds nothing.
		if r := c.approve(id, sign(e.key, ch, softauthn.Options{})); r.Code != http.StatusConflict {
			t.Errorf("%s: approval still usable after a failed one: %d", cs.name, r.Code)
		}
	}
	// Expired.
	ch := prep()
	e.clk.add(601 * time.Second)
	if r := c.approve(id, sign(e.key, ch, softauthn.Options{})); r.Code != http.StatusForbidden || !strings.Contains(c.do("GET", "/review/"+id, nil, nil).Body, "approval expired") {
		t.Fatalf("expired approval: %d", r.Code)
	}
	// A new prepare replaces the old one (the old challenge is dead).
	old := prep()
	e.clk.add(time.Second)
	newer := prep()
	if string(old) == string(newer) {
		t.Fatal("same challenge twice")
	}
	if r := c.approve(id, sign(e.key, old, softauthn.Options{})); r.Code != http.StatusForbidden {
		t.Fatalf("an older prepare's challenge: %d", r.Code)
	}
	if len(e.rm.deploys) != 0 {
		t.Fatal("deployed")
	}
	if ents, _ := filepath.Glob(filepath.Join(e.s.reviewDir(id), "dl-*")); len(ents) != 0 {
		t.Fatalf("downloads left after burned approvals: %v", ents)
	}
}

func TestJobStates(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	ship := func() string {
		id := c.openReview(fakegithub.ReleaseTag)
		m := c.prepare(id)
		if m["ok"] != true {
			t.Fatalf("prepare: %v", m)
		}
		r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{}))
		if r.Code != 200 {
			t.Fatalf("approve: %d %s", r.Code, r.Body)
		}
		return r.json(t)["job"].(string)
	}
	for code, words := range map[int]string{76: "changed while you were reviewing", 75: "is busy: another deploy", 77: "its nonce is unknown, expired or already used", 78: "could not check the approval",
		74: "There was no good backup of demo on box, so nothing was deployed", 97: "arrived damaged", 2: "refused the request", 1: "is NOT confirmed live"} {
		e.rm.exit = code
		j := e.waitJob(ship())
		if j.State != jobFailed || j.Exit != code {
			t.Fatalf("%d: %+v", code, j)
		}
		if b := c.do("GET", "/job/"+j.ID, nil, nil).Body; !strings.Contains(b, words) {
			t.Errorf("exit %d: page lacks %q", code, words)
		}
	}
	e.rm.exit = 255
	if j := e.waitJob(ship()); j.State != jobUnknown {
		t.Fatalf("255: %+v", j)
	}
	e.rm.exit = 0

	// A running job: the page refreshes itself; one job per app and
	// target; prepare refuses meanwhile.
	e.rm.hold = make(chan struct{})
	jid := ship()
	jp := c.do("GET", "/job/"+jid, nil, nil).Body
	if !strings.Contains(jp, `<meta http-equiv="refresh" content="3">`) {
		t.Fatal("running job page does not refresh")
	}
	id := c.openReview(fakegithub.ReleaseTag)
	if m := c.prepare(id); m["code"] != "busy" {
		t.Fatalf("prepare while a job runs: %v", m)
	}
	if !strings.Contains(c.do("GET", "/", nil, nil).Body, "/job/"+jid) {
		t.Fatal("dashboard does not show the running job")
	}
	// The hub stops mid-deploy: outcome unknown.
	e.s.Shutdown(50 * time.Millisecond)
	j := e.waitJob(jid)
	if j.State != jobUnknown || j.Note != "stopped" {
		t.Fatalf("job after shutdown: %+v", j)
	}
	// And a job recorded as running when the hub starts.
	j.State, j.Note, j.Ended = jobRunning, "", time.Time{}
	e.s.saveJob(j)
	e.rm.hold = nil
	e.start()
	j2, _ := e.s.loadJob(jid)
	if j2.State != jobUnknown || j2.Note != "stopped" {
		t.Fatalf("job after restart: %+v", j2)
	}
	if b := c.do("GET", "/job/"+jid, nil, nil).Body; !strings.Contains(b, "Outcome unknown: check the server") {
		t.Fatal("unknown outcome not explained")
	}
}

func TestTamperedReviewDoesNotLoad(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	// A tampered snapshot does not load.
	p := filepath.Join(e.s.reviewDir(id), "review.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"class":"a"`, `"class":"c"`, 1)), 0o600)
	if r := c.do("GET", "/review/"+id, nil, nil); r.Code != 500 {
		t.Fatalf("tampered review: %d", r.Code)
	}
	if !strings.Contains(c.do("GET", "/problems", nil, nil).Body, "review "+id+" is damaged") {
		t.Fatal("damage not reported")
	}
}

func TestCorruptState(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	os.WriteFile(filepath.Join(e.cfg.StateDir, "sessions.json"), []byte(`{"version":1,"sessions":[],"extra":1}`), 0o600)
	os.WriteFile(filepath.Join(e.cfg.StateDir, "dashboard.json"), []byte(`garbage`), 0o600)
	os.WriteFile(filepath.Join(e.cfg.StateDir, "history.jsonl"), []byte("{\"version\":1}\nnot json\n"), 0o600)
	e.start() // starts anyway
	if r := c.do("GET", "/", nil, nil); r.Code != http.StatusSeeOther {
		t.Fatal("sessions survived a damaged sessions.json")
	}
	c = e.login()
	d := c.do("GET", "/", nil, nil).Body
	if !strings.Contains(d, "problem(s)") {
		t.Fatal("dashboard does not show problems")
	}
	h := c.do("GET", "/history", nil, nil).Body
	if !strings.Contains(h, "damaged lines: 1 2") {
		t.Fatalf("history: %s", h)
	}
	p := c.do("GET", "/problems", nil, nil).Body
	for _, want := range []string{"sessions.json is damaged", "dashboard.json is damaged", "history.jsonl has 2 damaged lines"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems lack %q", want)
		}
	}
	// Ids from requests are matched before use.
	for _, p := range []string{"/review/..%2f..%2fetc", "/review/" + strings.Repeat("A", 32), "/job/x", "/review/" + strings.Repeat("a", 32) + "/file/01"} {
		if r := c.do("GET", p, nil, nil); r.Code != 404 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	// Modes.
	filepath.Walk(e.cfg.StateDir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if fi.IsDir() && fi.Mode().Perm() != 0o700 || !fi.IsDir() && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", p, fi.Mode())
		}
		return nil
	})
}

func TestConfig(t *testing.T) {
	good := testConfig("/var/lib/keisi-hub", "/etc/keys")
	b, _ := json.Marshal(good)
	if _, err := ParseConfig(b); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	mut := func(f func(map[string]any)) []byte {
		c := map[string]any{}
		json.Unmarshal(b, &c)
		f(c)
		out, _ := json.Marshal(c)
		return out
	}
	app := func(automatic, checks any) map[string]any {
		a := map[string]any{"repo": "Keisi-LLC/demo", "targets": []string{"box"}, "goModGuards": nil, "automatic": automatic}
		if checks != nil {
			a["checks"] = checks
		}
		return map[string]any{"demo": a}
	}
	for name, data := range map[string][]byte{
		"unknown field":        mut(func(c map[string]any) { c["extra"] = 1 }),
		"missing field":        mut(func(c map[string]any) { delete(c, "allowLarge") }),
		"missing test url":     mut(func(c map[string]any) { delete(c, "testGitHubBaseURL") }),
		"public listen":        mut(func(c map[string]any) { c["listen"] = "0.0.0.0:80" }),
		"tailnet listen":       mut(func(c map[string]any) { c["listen"] = "100.64.0.1:80" }),
		"relative unix":        mut(func(c map[string]any) { c["listen"] = "unix:run/x" }),
		"origin off rpId":      mut(func(c map[string]any) { c["origin"] = "https://evil.ts.net" }),
		"http origin":          mut(func(c map[string]any) { c["origin"] = "http://hub.test.ts.net" }),
		"relative keys file":   mut(func(c map[string]any) { c["enrolledKeysFile"] = "keys" }),
		"missing keys file":    mut(func(c map[string]any) { delete(c, "enrolledKeysFile") }),
		"relative state":       mut(func(c map[string]any) { c["stateDir"] = "state" }),
		"short poll":           mut(func(c map[string]any) { c["pollSeconds"] = 1 }),
		"no token":             mut(func(c map[string]any) { c["githubTokenFiles"] = map[string]string{"other": "/x"} }),
		"http test url":        mut(func(c map[string]any) { c["testGitHubBaseURL"] = "http://x" }),
		"short automatic poll": mut(func(c map[string]any) { c["automaticPollSeconds"] = 5 }),
		"missing socket":       mut(func(c map[string]any) { delete(c, "reviewSocket") }),
		"relative socket":      mut(func(c map[string]any) { c["reviewSocket"] = "run/x" }),
		"socket, no limit":     mut(func(c map[string]any) { c["reviewInputLimit"] = 0 }),
		"limit, no socket":     mut(func(c map[string]any) { c["reviewSocket"] = "" }),
		"huge limit":           mut(func(c map[string]any) { c["reviewInputLimit"] = client.HardInputLimit + 1 }),
		"automatic elsewhere": mut(func(c map[string]any) {
			c["apps"] = app(map[string]any{"branch": "main", "target": "nope"}, nil)
		}),
		"automatic without a branch": mut(func(c map[string]any) {
			c["apps"] = app(map[string]any{"branch": "", "target": "box"}, nil)
		}),
		"automatic, bad branch": mut(func(c map[string]any) {
			c["apps"] = app(map[string]any{"branch": "-x", "target": "box"}, nil)
		}),
		"bad check pattern": mut(func(c map[string]any) {
			c["apps"] = app(nil, map[string]any{"paths": []string{"("}, "words": []string{}})
		}),
		"unknown target": mut(func(c map[string]any) {
			c["apps"] = map[string]any{"demo": map[string]any{"repo": "Keisi-LLC/demo", "targets": []string{"nope"}, "goModGuards": nil}}
		}),
		"bad app name": mut(func(c map[string]any) {
			c["apps"] = map[string]any{"9demo": map[string]any{"repo": "Keisi-LLC/demo", "targets": []string{"box"}, "goModGuards": nil}}
		}),
		"bad host": mut(func(c map[string]any) {
			c["targets"] = map[string]any{"box": map[string]any{"host": "-oProxyCommand=x", "knownHostsFile": "/k"}}
		}),
		"missing expected":   mut(func(c map[string]any) { delete(c, "reviewExpected") }),
		"bad expected name":  mut(func(c map[string]any) { c["reviewExpected"] = []string{"<b>"} }),
		"the same one twice": mut(func(c map[string]any) { c["reviewExpected"] = []string{"GPT", "GPT"} }),
		"trailing data":      append(append([]byte{}, b...), []byte(" {}")...),
		"wrong type":         mut(func(c map[string]any) { c["allowLarge"] = "yes" }),
		"missing links":      mut(func(c map[string]any) { delete(c, "links") }),
		"link label": mut(func(c map[string]any) {
			c["links"] = []any{map[string]any{"name": "App Shelf", "host": "a.ts.net", "port": 0}}
		}),
		"link host": mut(func(c map[string]any) {
			c["links"] = []any{map[string]any{"name": "A", "host": "evil.test/x", "port": 0}}
		}),
		"link bare host": mut(func(c map[string]any) {
			c["links"] = []any{map[string]any{"name": "A", "host": "localhost", "port": 0}}
		}),
		"link port": mut(func(c map[string]any) {
			c["links"] = []any{map[string]any{"name": "A", "host": "a.ts.net", "port": 70000}}
		}),
		"link extra": mut(func(c map[string]any) {
			c["links"] = []any{map[string]any{"name": "A", "host": "a.ts.net", "port": 1, "url": "javascript:x"}}
		}),
	} {
		if _, err := ParseConfig(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_ = m
	got, err := ParseConfig(mut(func(c map[string]any) {
		c["apps"] = app(map[string]any{"branch": "main", "target": "box"}, map[string]any{"paths": []string{"^auth/"}, "words": []string{"session"}})
	}))
	if err != nil || got.AutomaticTargets()["demo"] != "box" || len(got.AutomaticTargets()) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
	// "" is the enrol-only state.
	if _, err := ParseConfig(mut(func(c map[string]any) { c["enrolledKeysFile"] = "" })); err != nil {
		t.Fatal(err)
	}
}

func TestSSHArguments(t *testing.T) {
	r := &SSHRemote{SSH: "/bin/ssh", KeyFile: "/k", Targets: map[string]TargetConfig{"box": {Host: "box.test", KnownHostsFile: "/kh"}}}
	line := "approved demo " + strings.Repeat("a", 64) + " " + strings.Repeat("b", 40) + " v2026.12.10 " + strings.Repeat("c", 40) + " 1999999999 " + strings.Repeat("d", 32) + " AA AA AA AA"
	if _, err := approve.ParseRequest(line); err != nil {
		t.Fatal(err)
	}
	args, err := r.args("box", line)
	if err != nil {
		t.Fatal(err)
	}
	n := len(args)
	if args[n-1] != line || args[n-2] != "--" || args[n-3] != "shiphub@box.test" {
		t.Fatalf("tail %q", args[n-3:])
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"BatchMode=yes", "IdentitiesOnly=yes", "-i /k", "UserKnownHostsFile=/kh", "GlobalKnownHostsFile=/dev/null",
		"StrictHostKeyChecking=yes", "UpdateHostKeys=no", "ControlMaster=no", "ControlPath=none", "ForwardAgent=no", "ConnectTimeout=15",
		"ServerAliveInterval=15", "ServerAliveCountMax=4", "-F none", "-T"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %s", want)
		}
	}
	if args, _ := r.args("box", "nonce demo"); args[len(args)-1] != "nonce demo" || args[len(args)-2] != "--" {
		t.Fatal(args)
	}
	if _, err := r.args("other", line); err == nil {
		t.Fatal("unknown target accepted")
	}
	cmd, _ := r.command(t.Context(), "box", line)
	if len(cmd.Env) != 0 || cmd.Env == nil {
		t.Fatal("ssh inherits the environment")
	}
	// An automatic request goes to the app's automatic target and nowhere
	// else, whatever the caller asks for.
	r.Targets["prod"] = TargetConfig{Host: "prod.test", KnownHostsFile: "/kh"}
	r.Automatic = map[string]string{"demo": "box"}
	r.SSH = filepath.Join(t.TempDir(), "ssh")
	os.WriteFile(r.SSH, []byte("#!/bin/sh\nfor a; do :; done\necho \"$a\"\nwhile read -r l; do echo \"$l\"; done\n"), 0o700)
	req := AutoRequest{App: "demo", SHA256: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40), Tag: "v2026.12.10.101", Expect: strings.Repeat("c", 40)}
	var out bytes.Buffer
	if code, err := r.DeployAutomatic(t.Context(), "box", req, strings.NewReader("binary\n"), &out); err != nil || code != 0 ||
		out.String() != "auto demo "+req.SHA256+" "+req.Commit+" "+req.Tag+" "+req.Expect+"\nbinary\n" {
		t.Fatalf("%d %v %q", code, err, out.String())
	}
	// The requests without input: one argument, and the server's status kept
	// apart from ssh's.
	asks := map[string]func() ([]byte, error){
		"live":   func() ([]byte, error) { return r.Live(t.Context(), "box", "demo") },
		"build":  func() ([]byte, error) { return r.Build(t.Context(), "box", "demo") },
		"backup": func() ([]byte, error) { return r.Backup(t.Context(), "box", "demo") },
	}
	for verb, ask := range asks {
		if b, err := ask(); err != nil || string(b) != verb+" demo\n" {
			t.Errorf("%s: %q %v", verb, b, err)
		}
	}
	ssh := r.SSH
	for status, want := range map[string]error{"2": ErrOldServer, "1": ErrRemote, "255": ErrRemote} {
		r.SSH = filepath.Join(t.TempDir(), "ssh")
		os.WriteFile(r.SSH, []byte("#!/bin/sh\necho keisi-build demo none\nexit "+status+"\n"), 0o700)
		for verb, ask := range asks {
			want := want
			if verb == "live" {
				want = ErrRemote
			}
			if b, err := ask(); !errors.Is(err, want) || b != nil {
				t.Errorf("%s, exit %s: %q %v", verb, status, b, err)
			}
		}
	}
	r.SSH = ssh
	other := req
	other.App = "other"
	for name, f := range map[string]func() (int, error){
		"production":  func() (int, error) { return r.DeployAutomatic(t.Context(), "prod", req, strings.NewReader(""), &out) },
		"another app": func() (int, error) { return r.DeployAutomatic(t.Context(), "box", other, strings.NewReader(""), &out) },
		"expect none": func() (int, error) {
			x := req
			x.Expect = "none"
			return r.DeployAutomatic(t.Context(), "box", x, strings.NewReader(""), &out)
		},
		"two words": func() (int, error) {
			x := req
			x.Tag = "v2026.12.10 x"
			return r.DeployAutomatic(t.Context(), "box", x, strings.NewReader(""), &out)
		},
	} {
		out.Reset()
		if _, err := f(); err == nil || out.Len() != 0 {
			t.Errorf("%s: sent", name)
		}
	}
	// Deploy refuses a line that is not a valid request.
	if _, err := r.Deploy(t.Context(), "box", line+" extra", strings.NewReader(""), &capped{max: 10}); err == nil {
		t.Fatal("malformed line sent")
	}
}

func TestEnroll(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	a, _ := softauthn.New()
	other, _ := softauthn.New()
	pub := a.PublicKey()
	spki := mustSPKI(t, a)
	att := attestationObject(t, a, testRPID)
	cred := approve.EncodeB64(a.CredentialID)
	enroll := func(name, cred, spki, att string) resp {
		return c.do("POST", "/enroll/parse", map[string]string{"name": name, "credentialId": cred, "publicKey": spki, "attestationObject": att}, nil)
	}
	want := `{ name = "yubikey-b"; credentialId = "` + cred + `"; publicKey = "` + approve.EncodeB64(pub) + `"; }`
	// Both (a browser with getPublicKey()), and the attestationObject alone.
	for _, k := range []string{approve.EncodeB64(spki), ""} {
		r := enroll("yubikey-b", cred, k, approve.EncodeB64(att))
		if r.json(t)["nix"] != want {
			t.Fatalf("%v\nwant %s", r.Body, want)
		}
	}
	for name, cs := range map[string]struct {
		r    resp
		code string
	}{
		// getPublicKey() alone is not enough: the flags are in authData.
		"no attestationObject": {enroll("k", cred, approve.EncodeB64(spki), ""), "attestation"},
		"synced passkey (BE)":  {enroll("k", cred, "", approve.EncodeB64(attestationObjectFlags(t, a, testRPID, 0x4d))), "synced"},
		"backed up (BS)":       {enroll("k", cred, "", approve.EncodeB64(attestationObjectFlags(t, a, testRPID, 0x55))), "synced"},
		"no PIN (UV)":          {enroll("k", cred, "", approve.EncodeB64(attestationObjectFlags(t, a, testRPID, 0x41))), "no-uv"},
		"key mismatch":         {enroll("k", cred, approve.EncodeB64(mustSPKI(t, other)), approve.EncodeB64(att)), "key-mismatch"},
		"rpId":                 {enroll("k", cred, "", approve.EncodeB64(attestationObject(t, a, "evil.test"))), "attestation"},
		"credid":               {enroll("k", "AAAA", "", approve.EncodeB64(att)), "credential"},
		"name":                 {enroll("Key A", cred, approve.EncodeB64(spki), approve.EncodeB64(att)), "name"},
		"garbage":              {enroll("k", "AAAA", "", "oWFhYWI"), "attestation"},
	} {
		if cs.r.Code != http.StatusBadRequest || cs.r.json(t)["code"] != cs.code {
			t.Errorf("%s: %d %s (want %s)", name, cs.r.Code, cs.r.Body, cs.code)
		}
	}
	// The page says what is needed.
	p := c.do("GET", "/enroll", nil, nil).Body
	for _, want := range []string{"with a PIN", "must report that the credential cannot be backed up", "a synced passkey",
		"only once its entry is in the reviewed configuration"} {
		if !strings.Contains(p, want) {
			t.Errorf("the enrol page does not say %q", want)
		}
	}
	js, _ := assets.ReadFile("static/enroll.js")
	if strings.Contains(p, "hardware keys only") || strings.Contains(string(js), "hardware keys only") {
		t.Error("the enrol page claims the servers check for hardware")
	}
	// The enrolment stored nothing.
	ents, _ := os.ReadDir(e.cfg.StateDir)
	for _, x := range ents {
		if strings.Contains(x.Name(), "enroll") || strings.Contains(x.Name(), "key") {
			t.Fatal(x.Name())
		}
	}
}

func TestCBORNeverPanics(t *testing.T) {
	a, _ := softauthn.New()
	att := attestationObject(t, a, testRPID)
	for i := 0; i < len(att); i++ {
		for _, b := range []byte{0x00, 0xff, 0x1b, 0x5b, 0xbf, 0x9f} {
			m := append([]byte{}, att...)
			m[i] = b
			parseAttestationObject(m, testRPID) // results ignored: it must only not panic
			parseAttestationObject(m[:i], testRPID)
		}
	}
}

// ---- the poller and Web Push ------------------------------------------------------

func TestPollerNotifies(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var got []*http.Request
	status := 201
	push := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		got = append(got, r)
		st := status
		mu.Unlock()
		w.WriteHeader(st)
	}))
	defer push.Close()
	e.deps.PushClient = push.Client()
	e.start()
	c := e.login()
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	sub := map[string]string{"endpoint": push.URL + "/push/1", "p256dh": approve.EncodeB64(ua.PublicKey().Bytes()), "auth": approve.EncodeB64(auth)}
	if r := c.api("/push/subscribe", sub); r.Code != 200 {
		t.Fatalf("subscribe: %d %s", r.Code, r.Body)
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	// First poll: the release is built and newer than live, but the hub has
	// never polled before, so it only records it.
	c.form("/refresh", nil)
	if n := count(); n != 0 {
		t.Fatalf("first poll sent %d", n)
	}
	d := c.do("GET", "/", nil, nil).Body
	if !strings.Contains(d, fakegithub.ReleaseTag) {
		t.Fatal("dashboard lacks the release")
	}
	// A new build: one push, once.
	e.gh.SetTag("v2026.12.11", fakegithub.Later, true)
	c.form("/refresh", nil)
	c.form("/refresh", nil)
	if n := count(); n != 1 {
		t.Fatalf("pushes %d", n)
	}
	r := got[0]
	if r.Header.Get("Content-Encoding") != "aes128gcm" || !strings.HasPrefix(r.Header.Get("Authorization"), "vapid t=") || r.Header.Get("TTL") == "" {
		t.Fatalf("push headers %v", r.Header)
	}
	// A tag with no build yet: nothing.
	e.gh.SetTag("v2026.12.12", fakegithub.Later, false)
	c.form("/refresh", nil)
	if n := count(); n != 1 {
		t.Fatalf("pushed for an unbuilt tag: %d", n)
	}
	// The subscription is gone (410): dropped.
	mu.Lock()
	status = 410
	mu.Unlock()
	e.gh.SetTag("v2026.12.13", fakegithub.Later, true)
	c.form("/refresh", nil)
	if n := count(); n != 2 {
		t.Fatalf("pushes %d", n)
	}
	b, _ := os.ReadFile(filepath.Join(e.cfg.StateDir, "push", "subscriptions.json"))
	if strings.Contains(string(b), "/push/1") {
		t.Fatal("gone subscription kept")
	}
	// Nothing is sent again after a restart.
	e.start()
	c.form("/refresh", nil)
	if n := count(); n != 2 {
		t.Fatalf("pushes after restart %d", n)
	}
}

func TestPushAllowlist(t *testing.T) {
	e := newEnv(t)
	e.deps.PushAnyEndpoint = false
	e.start()
	c := e.login()
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	for ep, want := range map[string]int{
		"https://web.push.apple.com/QGuQyavXutnMPgmY": 200,
		"https://evil.test/push":                      400,
		"http://web.push.apple.com/x":                 400,
		"https://169.254.169.254/latest":              400,
		"https://fcm.googleapis.com.evil.test/x":      400,
	} {
		sub := map[string]string{"endpoint": ep, "p256dh": approve.EncodeB64(ua.PublicKey().Bytes()), "auth": approve.EncodeB64(make([]byte, 16))}
		if r := c.api("/push/subscribe", sub); r.Code != want {
			t.Errorf("%s: %d", ep, r.Code)
		}
	}
	// The dashboard's key is the VAPID public key.
	d := c.do("GET", "/", nil, nil).Body
	if !strings.Contains(d, `name="vapid" content="`+approve.EncodeB64(e.s.vapid.Public())+`"`) {
		t.Fatal("no VAPID key on the dashboard")
	}
}

// The nonce: asked for last, parsed strictly, one per prepare, and spent by
// any deploy attempt.
func TestNonce(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	// None could be issued (75).
	e.rm.nonceExit = 75
	if m := c.prepare(id); m["code"] != "nonce-busy" {
		t.Fatal(m)
	}
	b := c.do("GET", "/review/"+id, nil, nil).Body
	if !strings.Contains(b, "could not issue a nonce") || strings.Contains(b, "\x1b") || !strings.Contains(b, "64 unused nonces") {
		t.Fatalf("review page: %s", b)
	}
	if ents, _ := filepath.Glob(filepath.Join(e.s.reviewDir(id), "dl-*")); len(ents) != 0 {
		t.Fatalf("download kept after a refused nonce: %v", ents)
	}
	e.rm.nonceExit = 2
	if m := c.prepare(id); m["code"] != "nonce-unexpected" {
		t.Fatal(m)
	}
	e.rm.nonceExit = 0
	n := strings.Repeat("a", 32)
	for _, reply := range []string{
		"keisi-nonce other " + n + "\n",
		"keisi-nonce demo " + n,
		"keisi-nonce demo " + n + "\nkeisi-nonce demo " + n + "\n",
		"keisi-nonce demo " + strings.ToUpper(n) + "\n",
		"keisi-nonce demo " + n[:31] + "\n",
		"keisi-nonce  demo " + n + "\n",
		"keisi-live demo " + n + "\n",
		"",
	} {
		e.rm.nonceReply = reply
		if reply == "" {
			e.rm.nonceReply = "\n"
		}
		if m := c.prepare(id); m["code"] != "nonce-unexpected" {
			t.Errorf("%q: %v", reply, m)
		}
	}
	if b := c.do("GET", "/review/"+id, nil, nil).Body; !strings.Contains(b, "gave an unexpected answer") {
		t.Fatal("no unexpected-answer reason on the review page")
	}
	e.rm.nonceReply = ""
	e.rm.down[testTarget] = false
	// Two prepares: two nonces, and the page shows the line with it.
	m1 := c.prepare(id)
	m2 := c.prepare(id)
	if m1["ok"] != true || m2["ok"] != true || m1["nonce"] == m2["nonce"] {
		t.Fatalf("%v %v", m1, m2)
	}
	if !strings.HasSuffix(m2["statement"].(string), " "+m2["nonce"].(string)) {
		t.Fatal(m2["statement"])
	}
	ap := c.do("GET", "/review/"+id+"/approve", nil, nil).Body
	if !strings.Contains(ap, m2["statement"].(string)) {
		t.Fatalf("the approve page does not show the line with the nonce: %s", ap)
	}
	// The first nonce's statement is not the one prepared now.
	if r := c.approve(id, sign(e.key, b64d(t, m1["challenge"].(string)), softauthn.Options{})); r.Code != http.StatusForbidden {
		t.Fatalf("an earlier prepare's statement: %d", r.Code)
	}
	// A deploy that fails after the server consumed the nonce: the job and
	// the review say the approval is used up; the job records the nonce.
	m := c.prepare(id)
	e.rm.setLive(testApp, testTarget, fakegithub.Later, "v2026.12.11") // after prepare: the server refuses with 76
	r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{}))
	if r.Code != 200 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	j := e.waitJob(r.json(t)["job"].(string))
	if j.Exit != 76 || j.Nonce != m["nonce"] {
		t.Fatalf("%+v", j)
	}
	if jp := c.do("GET", "/job/"+j.ID, nil, nil).Body; !strings.Contains(jp, "This approval is used up") || !strings.Contains(jp, j.Nonce) {
		t.Fatalf("job page: %s", jp)
	}
	if b := c.do("GET", "/review/"+id, nil, nil).Body; !strings.Contains(b, "each touch of the key is good for one deploy") {
		t.Fatal("review page does not say a new approval is needed")
	}
	// The same request again (a replay) is refused by the server: its nonce
	// is gone.
	e.rm.setLive(testApp, testTarget, fakegithub.Base, fakegithub.BaseTag)
	code, _ := e.rm.Deploy(t.Context(), testTarget, e.rm.deploys[len(e.rm.deploys)-1], strings.NewReader(string(e.gh.Binary(fakegithub.Release))), &capped{max: 4096})
	if code != 77 {
		t.Fatalf("replay: %d", code)
	}
}

// runBriefly runs the server's poll loop (Run) for a moment.
func runBriefly(t *testing.T, s *Server) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, s.NewHTTPServer(), func() error { <-ctx.Done(); return http.ErrServerClosed })
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
}

// The first install: no approval key enrolled yet.
func TestEnrolOnly(t *testing.T) {
	e := newEnv(t)
	old := e.login() // a session from when a key was enrolled
	e.cfg.EnrolledKeysFile = ""
	e.start()
	if !e.s.enrolOnly() {
		t.Fatal("not enrol-only")
	}
	c := e.anon()
	for _, p := range []string{"/healthz", "/enroll", "/static/app.css", "/static/enroll.js", "/sw.js", "/manifest.webmanifest", "/apple-touch-icon.png"} {
		if r := c.do("GET", p, nil, nil); r.Code != 200 {
			t.Errorf("GET %s: %d", p, r.Code)
		}
	}
	a, _ := softauthn.New()
	r := c.do("POST", "/enroll/parse", map[string]string{"name": "yubikey-a", "credentialId": approve.EncodeB64(a.CredentialID),
		"publicKey": "", "attestationObject": approve.EncodeB64(attestationObject(t, a, testRPID))}, nil)
	if r.Code != 200 || r.json(t)["ok"] != true {
		t.Fatalf("enroll/parse: %d %s", r.Code, r.Body)
	}
	lp := c.do("GET", "/login", nil, nil)
	if lp.Code != 200 || !strings.Contains(lp.Body, "No key is enrolled on this hub yet. Enrol one, add it to the configuration, rebuild.") ||
		!strings.Contains(lp.Body, `href="/enroll"`) || strings.Contains(lp.Body, "login.js") {
		t.Fatalf("login page: %s", lp.Body)
	}
	r = c.do("POST", "/login/begin", "{}", nil)
	if m := r.json(t); r.Code != http.StatusConflict || m["code"] != "no-keys" || m["challenge"] != nil {
		t.Fatalf("login/begin: %d %s", r.Code, r.Body)
	}
	if r := c.do("POST", "/login/finish", map[string]any{"id": strings.Repeat("a", 32)}, nil); r.Code == 200 {
		t.Fatal("login/finish accepted")
	}
	// Everything else needs a session, and the old one no longer counts.
	for _, p := range []string{"/", "/history", "/problems"} {
		if r := old.do("GET", p, nil, nil); r.Code != http.StatusSeeOther {
			t.Errorf("GET %s with a session from before: %d", p, r.Code)
		}
	}
	if r := old.form("/refresh", nil); r.Code != http.StatusUnauthorized {
		t.Errorf("POST /refresh: %d", r.Code)
	}
	// The poller does not run.
	ghBefore := len(e.gh.Requests())
	runBriefly(t, e.s)
	if e.rm.liveN != 0 || e.rm.nonceN != 0 || len(e.gh.Requests()) != ghBefore {
		t.Fatalf("enrol-only polled: live %d, nonce %d, github %d", e.rm.liveN, e.rm.nonceN, len(e.gh.Requests())-ghBefore)
	}
	// With a key it does (the check above means something).
	e.cfg.EnrolledKeysFile = filepath.Join(filepath.Dir(e.cfg.StateDir), "keys")
	e.start()
	runBriefly(t, e.s)
	if e.rm.liveN == 0 || len(e.gh.Requests()) == ghBefore {
		t.Fatal("the poller did not run with a key enrolled")
	}
	// A configured keys file must load: missing or empty is an error.
	for _, f := range []string{filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "empty")} {
		if strings.HasSuffix(f, "empty") {
			os.WriteFile(f, nil, 0o600)
		}
		cfg := *e.cfg
		cfg.EnrolledKeysFile = f
		if _, err := New(&cfg, e.deps); err == nil {
			t.Errorf("%s: accepted", f)
		}
	}
}

// The dashboard reads every page of tags: the fake pages as GitHub does (30
// a page unless asked), and the newest tag sorts last.
func TestNewestTagsReadsEveryPage(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= 140; i++ {
		if err := e.gh.SetTag(fmt.Sprintf("v2026.11.%02d.%d", 1+i%28, i), fakegithub.Base, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.gh.SetTag("v2026.12.20", fakegithub.Later, false); err != nil {
		t.Fatal(err)
	}
	tags, err := e.s.dash.newestTags(t.Context(), testRepo)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 143 || tags[0] != "v2026.12.20" {
		t.Fatalf("%d tags, newest %v", len(tags), tags[:3])
	}
}

// A damaged review does not block its release: asking again makes a new
// review, and the damage is reported once.
func TestDamagedReviewIsSkipped(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	p := filepath.Join(e.s.reviewDir(id), "review.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"class":"a"`, `"class":"c"`, 1)), 0o600)
	id2 := c.openReview(fakegithub.ReleaseTag)
	if id2 == id {
		t.Fatal("the damaged review was given again")
	}
	if r := c.do("GET", "/review/"+id2, nil, nil); r.Code != 200 {
		t.Fatalf("the new review: %d", r.Code)
	}
	if id3 := c.openReview(fakegithub.ReleaseTag); id3 != id2 {
		t.Fatalf("a third review %s (want %s)", id3, id2)
	}
	if n := strings.Count(strings.Join(e.s.problemList(), "\n"), "review "+id+" is damaged and was skipped"); n != 1 {
		t.Fatalf("reported %d times: %v", n, e.s.problemList())
	}
}

// A review the hub could not read back, or one with a diff past
// keisi-ship's page limit, is refused and never stored.
func TestReviewSizeCaps(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	reviews := func() int {
		ents, _ := os.ReadDir(filepath.Join(e.cfg.StateDir, "reviews"))
		return len(ents)
	}
	e.gh.EditDiff(func(d string) string { return d + strings.Repeat(" x\n", review.PageMaxLines) })
	r := c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "too large for the hub; use keisi-ship") || reviews() != 0 {
		t.Fatalf("a diff over %d lines: %d %s", review.PageMaxLines, r.Code, r.Body)
	}
	e.gh.EditDiff(nil)

	old := maxReviewFile
	t.Cleanup(func() { maxReviewFile = old })
	maxReviewFile = 4096
	r = c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "too large for the hub; use keisi-ship") || reviews() != 0 {
		t.Fatalf("a review over the read cap: %d %s", r.Code, r.Body)
	}
	maxReviewFile = old
	c.openReview(fakegithub.ReleaseTag)
	if reviews() != 1 {
		t.Fatal("no review stored")
	}
}

// Exit 0 is not "live": only a live record that names the commit, asked
// afterwards, ticks the last step, colours the outcome as good, counts the
// review as done and makes a plain history entry.
func TestJobLiveNotConfirmed(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	ship := func() (string, string) {
		id := c.openReview(fakegithub.ReleaseTag)
		m := c.prepare(id)
		r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{}))
		if r.Code != 200 {
			t.Fatalf("approve: %d %s", r.Code, r.Body)
		}
		return id, r.json(t)["job"].(string)
	}
	check := func(name, rid, jid, note, step string, history bool) {
		t.Helper()
		j := e.waitJob(jid)
		if j.State != jobLive || j.Note != note {
			t.Fatalf("%s: %+v", name, j)
		}
		b := c.do("GET", "/job/"+jid, nil, nil).Body
		if !strings.Contains(b, "NOT confirmed live") || strings.Contains(b, `class="notice ok"`) ||
			strings.Contains(b, "&#10003; Deployed and recorded as live") || !strings.Contains(b, step) ||
			!strings.Contains(b, "box reported: approval and upload checked") {
			t.Errorf("%s: job page: %s", name, b)
		}
		// No row of the page says "live" for it, and the approval is said
		// to be used up (the server consumed the nonce).
		if strings.Contains(b, "<dd>live") || !strings.Contains(b, "<dd>ended, not confirmed live (exit 0)</dd>") ||
			!strings.Contains(b, "This approval is used up") {
			t.Errorf("%s: job page state: %s", name, b)
		}
		lr, _ := e.s.loadReview(rid)
		if e.s.reviewDeployed(lr.meta) {
			t.Errorf("%s: the review counts as deployed", name)
		}
		if !strings.Contains(c.do("GET", "/review/"+rid, nil, nil).Body, "not confirmed live") {
			t.Errorf("%s: the review page says the job is live", name)
		}
		h := c.do("GET", "/history", nil, nil).Body
		if strings.Contains(h, "/job/"+jid) != history {
			t.Errorf("%s: in history: %v", name, !history)
		}
		if history && !strings.Contains(h, "Not confirmed:</strong> demo") {
			t.Errorf("%s: history entry not marked: %s", name, h)
		}
	}
	// The server cannot be asked afterwards.
	e.rm.afterDeploy = func() { e.rm.mu.Lock(); e.rm.down[testTarget] = true; e.rm.mu.Unlock() }
	rid, jid := ship()
	check("live-unchecked", rid, jid, "live-unchecked", "? Deployed (exit 0); not confirmed live: box could not be asked afterwards", true)

	// The server's record names something else afterwards.
	e.rm.mu.Lock()
	e.rm.down[testTarget] = false
	e.rm.live[testApp+" "+testTarget] = fakegithub.Base + " " + fakegithub.BaseTag
	e.rm.mu.Unlock()
	e.rm.afterDeploy = func() { e.rm.setLive(testApp, testTarget, fakegithub.Later, "v2026.12.11") }
	rid, jid = ship()
	check("live-differs", rid, jid, "live-differs", "&#10007; Deployed (exit 0); not confirmed live: box&#39;s record names something else", false)
}

// A review made under allowLarge is not approved once the configuration
// turns allowLarge off.
func TestAllowLargeTurnedOff(t *testing.T) {
	e := newEnv(t)
	e.cfg.AllowLarge = true
	e.start()
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	e.cfg.AllowLarge = false
	e.start()
	before := e.rm.nonceN
	if m := c.prepare(id); m["code"] != "large" {
		t.Fatalf("prepare: %v", m)
	}
	if e.rm.nonceN != before {
		t.Fatal("a nonce was asked for")
	}
	e.cfg.AllowLarge = true
	e.start()
	m := c.prepare(id)
	if m["ok"] != true {
		t.Fatalf("prepare with allowLarge on: %v", m)
	}
	// Turned off between prepare and approve: refused at approve too, and
	// the approval is used up.
	e.cfg.AllowLarge = false
	e.start()
	if r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{})); r.Code != http.StatusForbidden || r.json(t)["code"] != "large" {
		t.Fatalf("approve with allowLarge off: %d %s", r.Code, r.Body)
	}
	if _, err := os.Stat(e.s.pendingPath(id)); err == nil {
		t.Fatal("the refused approval was kept")
	}
	if len(e.rm.deploys) != 0 {
		t.Fatal("a deploy was started")
	}
}

// GET changes nothing: a damaged pending.json is reported, not removed,
// by the approve page; prepare (a POST) drops it.
func TestGetApproveHasNoSideEffects(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	os.WriteFile(e.s.pendingPath(id), []byte(`{"version":1,"bogus":true}`), 0o600)
	os.Mkdir(filepath.Join(e.s.reviewDir(id), "dl-"+strings.Repeat("e", 32)), 0o700)
	for i := 0; i < 2; i++ {
		if r := c.do("GET", "/review/"+id+"/approve", nil, nil); r.Code != 200 {
			t.Fatalf("approve page: %d", r.Code)
		}
	}
	if _, err := os.Stat(e.s.pendingPath(id)); err != nil {
		t.Fatal("GET removed pending.json")
	}
	if _, err := os.Stat(filepath.Join(e.s.reviewDir(id), "dl-"+strings.Repeat("e", 32))); err != nil {
		t.Fatal("GET removed a download")
	}
	if n := strings.Count(strings.Join(e.s.problemList(), "\n"), "the prepared approval of review "+id+" is damaged"); n != 1 {
		t.Fatalf("reported %d times", n)
	}
	// cleanup (at start) drops it, and the stray download.
	e.start()
	if _, err := os.Stat(e.s.pendingPath(id)); err == nil {
		t.Fatal("cleanup kept a damaged pending.json")
	}
	if _, err := os.Stat(filepath.Join(e.s.reviewDir(id), "dl-"+strings.Repeat("e", 32))); err == nil {
		t.Fatal("cleanup kept the stray download")
	}
	// So does prepare.
	os.WriteFile(e.s.pendingPath(id), []byte(`garbage`), 0o600)
	if m := c.prepare(id); m["ok"] != true {
		t.Fatalf("prepare: %v", m)
	}
}

// Text no file page would show is refused: a diff preamble, and a diff
// whose files are not the comparison's.
func TestDiffMustMatchTheFileList(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	try := func(edit func(string) string) resp {
		e.gh.EditDiff(edit)
		return c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}})
	}
	for name, tc := range map[string]struct {
		edit func(string) string
		code string
		says []string
	}{
		"preamble": {func(d string) string { return "hidden text\n" + d }, "diff-preamble", []string{"1 line(s) before its first file"}},
		"extra file": {func(d string) string {
			return d + "diff --git a/hidden.go b/hidden.go\n--- a/hidden.go\n+++ b/hidden.go\n@@ -1 +1 @@\n-a\n+b\n"
		}, "diff-files", []string{"Not matched to a file GitHub lists: diff --git a/hidden.go b/hidden.go"}},
		"renamed in the diff": {func(d string) string {
			return strings.Replace(d, "diff --git a/main.go b/main.go", "diff --git a/main.go b/other.go", 1)
		}, "diff-files", []string{"GitHub lists main.go; the diff has no such file.", "diff --git a/main.go b/other.go"}},
		"file missing": {func(d string) string {
			i := strings.Index(d, "diff --git a/main.go")
			j := strings.Index(d[i+1:], "diff --git ")
			return d[:i] + d[i+1+j:]
		}, "diff-files", []string{"GitHub lists main.go; the diff has no such file."}},
	} {
		r := try(tc.edit)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, tc.code) {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
			continue
		}
		for _, s := range tc.says {
			if !strings.Contains(r.Body, s) {
				t.Errorf("%s: the page does not say %q: %s", name, s, r.Body)
			}
		}
	}
	ents, _ := os.ReadDir(filepath.Join(e.cfg.StateDir, "reviews"))
	if len(ents) != 0 {
		t.Fatal("a refused review was stored")
	}
	e.gh.EditDiff(nil)
	c.openReview(fakegithub.ReleaseTag)
}

func TestDiffMismatchNames(t *testing.T) {
	long := strings.Repeat("d/", 60) + "f.go" // the header wraps
	diff := "diff --git a/" + long + " b/" + long + "\n@@ -1 +1 @@\n-a\n+b\n" +
		"diff --git a/old.go b/new.go\nsimilarity index 100%\n" +
		"diff --git \"a/sp\\303\\251cial\" \"b/sp\\303\\251cial\"\n@@ -1 +1 @@\n-a\n+b\n"
	rv := &review.Review{Diff: review.SplitDiff(review.Scrub([]byte(diff), "| ", true)), Compare: &review.Comparison{Files: []review.File{
		{Name: review.Text(long)},
		{Name: "new.go", PreviousName: "old.go", Renamed: true},
		{Name: "sp??cial"},
	}}}
	if !rv.Diff.Files[0].Continues {
		t.Fatal("the long header does not wrap")
	}
	if m := diffMismatch(rv); len(m) != 0 {
		t.Fatalf("matching lists: %v", m)
	}
	rv.Compare.Files = append(rv.Compare.Files, review.File{Name: "also weird"})
	if m := diffMismatch(rv); len(m) != 2 || !strings.Contains(m[0], "cannot be compared") || !strings.Contains(m[1], `"a/sp\303\251cial"`) {
		t.Fatalf("one unplain name too many: %v", m)
	}
	// A short commit list does not turn the file check off; a file list at
	// GitHub's limit (it may be cut) does.
	rv.Compare.Truncated = "GitHub listed only 250 of 300 commits"
	rv.Compare.Files = rv.Compare.Files[:1]
	if m := diffMismatch(rv); len(m) != 2 {
		t.Fatalf("a whole file list with a short commit list is compared: %v", m)
	}
	rv.Compare.FilesListed = review.CompareMaxFiles
	if m := diffMismatch(rv); len(m) != 0 {
		t.Fatalf("a cut file list is not compared: %v", m)
	}
}

// Configured links are on the dashboard, built from checked parts.
func TestDashboardLinks(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	if strings.Contains(c.do("GET", "/", nil, nil).Body, "Also on the tailnet") {
		t.Fatal("links line with no links")
	}
	e.cfg.Links = []LinkConfig{{Name: "AppShelf", Host: "keisi-forge.taila70b3f.ts.net", Port: 4160}, {Name: "Other", Host: "x.ts.net"}}
	e.start()
	b := c.do("GET", "/", nil, nil).Body
	if !strings.Contains(b, `<a href="https://keisi-forge.taila70b3f.ts.net:4160/">AppShelf</a>`) || !strings.Contains(b, `<a href="https://x.ts.net/">Other</a>`) {
		t.Fatalf("dashboard links: %s", b)
	}
}

// A test GitHub in the configuration is said on the login page and the
// dashboard, in fixed words.
func TestTestGitHubBanner(t *testing.T) {
	e := newEnv(t)
	const banner = "This hub talks to a test GitHub"
	c := e.login()
	if strings.Contains(e.anon().do("GET", "/login", nil, nil).Body, banner) || strings.Contains(c.do("GET", "/", nil, nil).Body, banner) {
		t.Fatal("banner without a test GitHub")
	}
	e.cfg.TestGitHubBaseURL = e.ghsrv.URL
	e.start()
	if !strings.Contains(e.anon().do("GET", "/login", nil, nil).Body, banner) || !strings.Contains(c.do("GET", "/", nil, nil).Body, banner) {
		t.Fatal("no banner with a test GitHub")
	}
	if strings.Contains(c.do("GET", "/", nil, nil).Body, e.ghsrv.URL) {
		t.Fatal("the page shows the configured URL")
	}
	// And where the decision is made: the review and approve pages.
	id := c.openReview(fakegithub.ReleaseTag)
	for _, path := range []string{"/review/" + id, "/review/" + id + "/approve"} {
		if !strings.Contains(c.do("GET", path, nil, nil).Body, banner) {
			t.Fatalf("no banner on %s", path)
		}
	}
}

// One client address cannot push another's login challenge out: each holds
// at most maxLoginsPerAddr, replacing its own oldest.
func TestPendingLoginsPerAddress(t *testing.T) {
	ls := newLoginStore()
	now := time.Unix(1_700_000_000, 0)
	ls.add("victim", pendingLogin{expires: now.Add(loginLife), addr: "100.64.0.1"}, now)
	for i := 0; i < 500; i++ {
		at := now.Add(time.Duration(i) * time.Millisecond)
		ls.add(fmt.Sprintf("a%d", i), pendingLogin{expires: at.Add(loginLife), addr: "100.64.0.2"}, at)
		ls.add(fmt.Sprintf("b%d", i), pendingLogin{expires: at.Add(loginLife), addr: ""}, at)
	}
	if len(ls.m) != 1+2*maxLoginsPerAddr {
		t.Fatalf("%d challenges held", len(ls.m))
	}
	if _, ok := ls.take("a0", now); ok {
		t.Fatal("an address kept more than its own newest challenges")
	}
	if _, ok := ls.take("a499", now); !ok {
		t.Fatal("an address lost its newest challenge")
	}
	if _, ok := ls.take("victim", now.Add(time.Minute)); !ok {
		t.Fatal("another address's challenges pushed this one out")
	}
}

// cleanup drops a prepared approval that reads but is not this review's,
// and reports a review whose meta.json does not read.
func TestCleanupDamagedState(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	if m := c.prepare(id); m["ok"] != true {
		t.Fatalf("prepare: %v", m)
	}
	var p pendingApproval
	if err := readJSONFile(e.s.pendingPath(id), maxSmallFile, &p); err != nil {
		t.Fatal(err)
	}
	p.Review = strings.Repeat("f", 32)
	if err := writeJSONFile(e.s.pendingPath(id), &p); err != nil {
		t.Fatal(err)
	}
	e.s.cleanup()
	if _, err := os.Stat(e.s.pendingPath(id)); err == nil {
		t.Fatal("cleanup kept an approval that is not this review's")
	}
	if _, err := os.Stat(filepath.Join(e.s.reviewDir(id), p.Dir)); err == nil {
		t.Fatal("cleanup kept its download")
	}
	os.WriteFile(filepath.Join(e.s.reviewDir(id), "meta.json"), []byte("garbage"), 0o600)
	e.s.cleanup()
	e.s.cleanup()
	if n := strings.Count(strings.Join(e.s.problemList(), "\n"), "review "+id+" has a damaged meta.json"); n != 1 {
		t.Fatalf("reported %d times", n)
	}
	if _, err := os.Stat(e.s.reviewDir(id)); err != nil {
		t.Fatal("a new damaged review was removed at once")
	}
	old := e.s.now().Add(-reviewMaxAge - time.Hour)
	os.Chtimes(e.s.reviewDir(id), old, old)
	e.s.cleanup()
	if _, err := os.Stat(e.s.reviewDir(id)); err == nil {
		t.Fatal("an old damaged review was kept")
	}
}

// A panic while the dashboard is built (net/http recovers it) must not
// leave the dashboard's lock held.
func TestDashboardLockReleasedOnPanic(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.s.dash.mu.Lock()
	e.s.dash.f.Cells = append([]*cellState{nil}, e.s.dash.f.Cells...)
	e.s.dash.mu.Unlock()
	func() {
		defer func() { recover() }()
		c.do("GET", "/", nil, nil)
		t.Fatal("no panic")
	}()
	if !e.s.dash.mu.TryLock() {
		t.Fatal("the dashboard lock is still held")
	}
	e.s.dash.f.Cells = e.s.dash.f.Cells[1:]
	e.s.dash.mu.Unlock()
	if r := c.do("GET", "/", nil, nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
}

// A logout whose save fails says so (500), clears the cookie anyway, and
// logs it.
func TestLogoutSaveFails(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.s.sessions.path = filepath.Join(t.TempDir(), "gone", "sessions.json")
	r := c.form("/logout", nil)
	if r.Code != http.StatusInternalServerError || !strings.Contains(r.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("%d %v", r.Code, r.Header)
	}
	if !strings.Contains(e.logs.String(), "logout: cannot save sessions.json") {
		t.Fatal("not logged")
	}
	if r := c.do("GET", "/", nil, nil); r.Code != http.StatusSeeOther {
		t.Fatal("the session still works in this run")
	}
}
