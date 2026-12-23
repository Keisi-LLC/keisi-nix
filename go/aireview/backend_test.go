package aireview

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/aireview/fakeai"
)

func read(f func(*events) ([]byte, error), stream string) (string, error) {
	doc, err := f(&events{br: bufio.NewReader(strings.NewReader(stream))})
	return string(doc), err
}

func sse(evs ...string) string {
	var b strings.Builder
	for _, e := range evs {
		b.WriteString("data: " + e + "\n\n")
	}
	return b.String()
}

const (
	aStart = `{"type":"message_start","message":{}}`
	aText  = `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
	aDoc   = `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"DOC"}}`
	aEnd   = `{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`
	aStop  = `{"type":"message_stop"}`
)

func TestReadAnthropic(t *testing.T) {
	stop := func(r string) string { return strings.Replace(aEnd, "end_turn", r, 1) }
	good := sse(aStart, `{"type":"ping"}`, aText, aDoc, aDoc, aEnd, aStop)
	if doc, err := read(readAnthropic, good); err != nil || doc != "DOCDOC" {
		t.Errorf("%q, %v", doc, err)
	}
	if doc, err := read(readAnthropic, "event: x\r\n"+strings.ReplaceAll(good, "\n", "\r\n")); err != nil || doc != "DOCDOC" {
		t.Errorf("CRLF: %q, %v", doc, err)
	}
	fb := `{"type":"content_block_start","index":0,"content_block":{"type":"fallback"}}`
	if doc, err := read(readAnthropic, sse(aStart, fb, aText, aDoc, aEnd, aStop)); err != nil || doc != "DOC" {
		t.Errorf("fallback first: %q, %v", doc, err)
	}
	for name, c := range map[string]struct {
		stream string
		want   client.Code
	}{
		"nothing":        {"", client.CodeBadReply},
		"no stop reason": {sse(aStart, aText, aDoc, aStop), client.CodeBadReply},
		"max_tokens":     {sse(aStart, aText, aDoc, stop("max_tokens"), aStop), client.CodeBadReply},
		"pause_turn":     {sse(aStart, aText, aDoc, stop("pause_turn"), aStop), client.CodeBadReply},
		"new reason":     {sse(aStart, aText, aDoc, stop("whatever"), aStop), client.CodeBadReply},
		"refusal":        {sse(aStart, aText, aDoc, stop("refusal"), aStop), client.CodeRefused},
		"context":        {sse(aStart, aText, aDoc, stop("model_context_window_exceeded"), aStop), client.CodeTooLarge},
		"no text":        {sse(aStart, aEnd, aStop), client.CodeBadReply},
		"no start":       {sse(aText, aDoc, aEnd, aStop), client.CodeBadReply},
		"two":            {sse(aStart, aText, aDoc, aStart, aEnd, aStop), client.CodeBadReply},
		"tool":           {sse(aStart, strings.Replace(aText, `"text","text":""`, `"tool_use"`, 1), aEnd, aStop), client.CodeBadReply},
		"late fallback":  {sse(aStart, aText, aDoc, fb, aText, aDoc, aEnd, aStop), client.CodeRefused},
		"not JSON":       {sse(aStart, "DOC"), client.CodeBadReply},
		"overloaded":     {sse(aStart, `{"type":"error","error":{"type":"overloaded_error"}}`), client.CodeUnavailable},
		"rate":           {sse(aStart, `{"type":"error","error":{"type":"rate_limit_error"}}`), client.CodeLimit},
		"auth":           {sse(aStart, `{"type":"error","error":{"type":"authentication_error"}}`), client.CodeAuth},
		"no last line":   {strings.TrimRight(good, "\n"), client.CodeBadReply},
		"huge":           {"data: " + strings.Repeat("x", maxEvent+10) + "\n\n", client.CodeBadReply},
	} {
		doc, err := read(readAnthropic, c.stream)
		wantCode(t, name, err, c.want)
		if doc != "" {
			t.Errorf("%s: a document", name)
		}
	}
	for i := range len(good) - 1 { // cut anywhere
		if doc, err := read(readAnthropic, good[:i]); err == nil {
			t.Fatalf("cut at %d: %q", i, doc)
		}
	}
}

func TestReadOpenAI(t *testing.T) {
	msg := func(status, phase, content string) string {
		return `{"type":"message","role":"assistant","status":"` + status + `","phase":"` + phase + `","content":[` + content + `]}`
	}
	const out = `{"type":"output_text","text":"DOC"}`
	resp := func(typ, status, output string) string {
		return sse(`{"type":"response.created","response":{"status":"in_progress"}}`,
			`{"type":"`+typ+`","response":{"status":"`+status+`","error":null,"incomplete_details":null,"output":[`+output+`]}}`)
	}
	done := func(output string) string { return resp("response.completed", "completed", output) }
	final := msg("completed", "final_answer", out)
	for name, s := range map[string]string{
		"plain":      done(final),
		"no phase":   done(strings.Replace(final, `"phase":"final_answer",`, "", 1)),
		"reasoning":  done(`{"type":"reasoning"},` + final),
		"commentary": done(msg("completed", "commentary", `{"type":"output_text","text":"hm"}`) + "," + final),
	} {
		if doc, err := read(readOpenAI, s); err != nil || doc != "DOC" {
			t.Errorf("%s: %q, %v", name, doc, err)
		}
	}
	for name, c := range map[string]struct {
		stream string
		want   client.Code
	}{
		"nothing":         {"", client.CodeBadReply},
		"deltas only":     {sse(`{"type":"response.output_text.delta","delta":"DOC"}`), client.CodeBadReply},
		"no message":      {done(`{"type":"reasoning"}`), client.CodeBadReply},
		"only commentary": {done(msg("completed", "commentary", out)), client.CodeBadReply},
		"empty text":      {done(msg("completed", "final_answer", `{"type":"output_text","text":""}`)), client.CodeBadReply},
		"two messages":    {done(final + "," + final), client.CodeBadReply},
		"item incomplete": {done(msg("incomplete", "final_answer", out)), client.CodeBadReply},
		"status":          {resp("response.completed", "incomplete", final), client.CodeBadReply},
		"incomplete":      {resp("response.incomplete", "incomplete", final), client.CodeBadReply},
		"tool":            {done(`{"type":"function_call"},` + final), client.CodeBadReply},
		"refusal":         {done(msg("completed", "final_answer", `{"type":"refusal","refusal":"no"}`)), client.CodeRefused},
		"filter":          {sse(`{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"}}}`), client.CodeRefused},
		"failed":          {sse(`{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error"}}}`), client.CodeUnavailable},
		"failed, why?":    {sse(`{"type":"response.failed","response":{"status":"failed"}}`), client.CodeUnavailable},
		"rate":            {sse(`{"type":"response.failed","response":{"error":{"code":"rate_limit_exceeded"}}}`), client.CodeLimit},
		"policy":          {sse(`{"type":"response.failed","response":{"error":{"code":"bio_policy"}}}`), client.CodeRefused},
		"error":           {sse(`{"type":"error","code":"context_length_exceeded"}`), client.CodeTooLarge},
		"error object":    {sse(`{"type":"error","error":{"type":"x","code":"insufficient_quota"}}`), client.CodeLimit},
	} {
		doc, err := read(readOpenAI, c.stream)
		wantCode(t, name, err, c.want)
		if doc != "" {
			t.Errorf("%s: a document", name)
		}
	}
}

// fixture is the whole service in front of the fake provider, through a
// CONNECT proxy.
type fixture struct {
	fake *fakeai.Server
	cfg  *Config
	srv  *Server
	log  *syncBuffer
	cl   *client.Client
	// connects are the targets the proxy was asked for.
	mu       sync.Mutex
	connects []string
	roots    *x509.CertPool
	web      *httptest.Server
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// connectProxy is a CONNECT proxy to anywhere that notes what it was asked.
func (f *fixture) connectProxy(t *testing.T) string {
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", 405)
			return
		}
		f.mu.Lock()
		f.connects = append(f.connects, r.Host)
		f.mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "no", 502)
			return
		}
		w.WriteHeader(200)
		c, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		// From buf: the start of the TLS handshake may already be in it.
		go func() { io.Copy(up, buf); up.Close() }()
		go func() { io.Copy(c, up); c.Close() }()
	}))
	t.Cleanup(p.Close)
	return p.URL
}

func newFixture(t *testing.T, change func(*Config)) *fixture {
	t.Helper()
	f := &fixture{fake: &fakeai.Server{}, cfg: testConfig(t), log: &syncBuffer{}}
	f.web = httptest.NewUnstartedServer(f.fake)
	f.web.EnableHTTP2 = true
	f.web.StartTLS()
	t.Cleanup(f.web.Close)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(f.web.Certificate())
	f.cfg.Proxy = f.connectProxy(t)
	f.cfg.TestBaseURL = f.web.URL
	if change != nil {
		change(f.cfg)
	}
	var err error
	f.srv, err = New(f.cfg, Options{Log: slog.New(slog.NewTextHandler(f.log, nil)), Roots: f.roots})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.srv.reviewers {
		short := func(int) time.Duration { return time.Millisecond }
		switch b := r.backend.(type) {
		case *anthropic:
			b.api.backoff = short
		case *openai:
			b.api.backoff = short
		}
	}
	sock := t.TempDir() + "/s"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.srv.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	f.cl = client.New(sock)
	return f
}

// Every way a provider can answer, through the whole service: only the two
// complete ones are reviews, and only one of them is "no concerns".
func TestModes(t *testing.T) {
	want := map[string]client.Code{
		"findings": client.CodeReviewed, "none": client.CodeReviewed, "once-500": client.CodeReviewed,
		"could-not": client.CodeRefused, "refusal": client.CodeRefused,
		"miscounted": client.CodeBadReply, "no-marker": client.CodeBadReply, "empty-object": client.CodeBadReply,
		"garbage": client.CodeBadReply, "fenced": client.CodeBadReply, "half": client.CodeBadReply, "empty": client.CodeBadReply,
		"max-tokens": client.CodeBadReply, "cut": client.CodeBadReply, "leak": client.CodeBadReply,
		"redirect": client.CodeUnavailable, "error-500": client.CodeUnavailable,
		"error-401": client.CodeAuth, "error-429": client.CodeLimit,
	}
	for _, id := range []string{"claude", "gpt"} {
		for mode, code := range want {
			t.Run(id+"/"+mode, func(t *testing.T) {
				f := newFixture(t, nil)
				req := testRequest(client.KindSecurity, mode)
				req.Reviewer = id
				o, err := f.cl.Run(context.Background(), req)
				if o.Code != code || (err == nil) != (code == client.CodeReviewed) {
					t.Errorf("%+v, %v; want %s\n%s", o, err, code, f.log)
				}
				if o.NoConcerns() != (mode == "none" || mode == "once-500") {
					t.Errorf("NoConcerns is %v", o.NoConcerns())
				}
				if r := f.fake.Refused(); r != nil {
					t.Errorf("the fake refused: %v", r)
				}
				log := f.log.String()
				for _, secret := range []string{"fake-anthropic", "fake-openai", "PROVIDER-TEXT", "FAKE-MODE", "elsewhere", "admin page"} {
					if strings.Contains(log, secret) || err != nil && strings.Contains(err.Error(), secret) {
						t.Errorf("%q is in the log or the error:\n%s", secret, log)
					}
				}
				host := strings.TrimPrefix(f.web.URL, "https://")
				for _, c := range f.connects {
					if c != host {
						t.Errorf("connected to %s", c)
					}
				}
				wantTries := 1
				switch mode {
				case "error-500", "error-429", "cut":
					wantTries = maxAttempts
				case "once-500":
					wantTries = 2
				}
				if n := len(f.fake.Requests()); n != wantTries {
					t.Errorf("%d requests, want %d", n, wantTries)
				}
			})
		}
	}
}

func TestSummaryThroughTheService(t *testing.T) {
	f := newFixture(t, nil)
	for _, id := range []string{"claude", "gpt"} {
		req := testRequest(client.KindSummary, "findings")
		req.Reviewer = id
		o, err := f.cl.Run(context.Background(), req)
		if err != nil || !strings.HasPrefix(o.Summary, "The start page") || o.NoConcerns() {
			t.Errorf("%s: %+v, %v", id, o, err)
		}
	}
	rs := f.fake.Requests()
	if rs[0].Model != "claude-opus-5-5" || rs[1].Model != DefaultModel(KindOpenAI) {
		t.Errorf("models %s, %s", rs[0].Model, rs[1].Model)
	}
	if h := rs[0].Header; h.Get("Authorization") != "" || h.Get("Anthropic-Version") != anthropicVersion || h.Get("User-Agent") != "keisi-hub-review" {
		t.Errorf("%v", h)
	}
	// The credential is in one header and not in the body.
	for _, r := range rs {
		b, _ := json.Marshal(r.Body)
		if strings.Contains(string(b), "fake-") {
			t.Error("a credential is in the body")
		}
	}
	l, err := f.cl.Reviewers(context.Background())
	if err != nil || len(l.Reviewers) != 2 || l.Reviewers[1] != (client.Reviewer{ID: "gpt", Name: "GPT"}) || l.Summarizer != "claude" {
		t.Errorf("%+v, %v", l, err)
	}
}

func TestUntrustedCertificateAndDeadProxy(t *testing.T) {
	f := newFixture(t, nil)
	b := f.srv.reviewers["claude"].backend.(*anthropic)
	p := buildPrompt(testRequest(client.KindSecurity, "none"), "tag")
	proxy, _ := parseProxy(f.cfg.Proxy)
	b.api.hc = newHTTPClient(proxy, x509.NewCertPool())
	_, err := b.ask(context.Background(), p)
	wantCode(t, "untrusted", err, client.CodeUnavailable)
	if !strings.Contains(err.Error(), "not trusted") {
		t.Error(err)
	}
	dead, _ := parseProxy("http://127.0.0.1:1")
	b.api.hc = newHTTPClient(dead, f.roots)
	_, err = b.ask(context.Background(), p)
	wantCode(t, "no proxy", err, client.CodeUnavailable)
	if len(f.fake.Requests()) != 0 {
		t.Error("the provider was reached")
	}
}

func TestRetryAfter(t *testing.T) {
	a := api{backoff: func(int) time.Duration { return 0 }, logf: func(string, ...any) {}}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	a.hc, a.url, a.header = srv.Client(), srv.URL, http.Header{}
	_, err := a.stream(context.Background(), nil, readAnthropic)
	wantCode(t, "a long wait", err, client.CodeLimit)
	if calls != 1 {
		t.Errorf("%d calls", calls)
	}
	var r *retryable
	if errors.As(err, &r) {
		t.Error("retryable goes out")
	}
}
