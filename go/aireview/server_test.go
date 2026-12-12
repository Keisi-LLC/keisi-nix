package aireview

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// post sends a raw body, as a hub with a bug would.
func (f *fixture) post(t *testing.T, path, body string) (int, string) {
	t.Helper()
	w := &recorder{}
	h := f.srv.Handler()
	r, err := http.NewRequest("POST", "http://x"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	h.ServeHTTP(w, r)
	return w.code, w.body.String()
}

type recorder struct {
	code int
	body strings.Builder
	h    http.Header
}

func (r *recorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}
func (r *recorder) WriteHeader(c int) { r.code = c }
func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	return r.body.Write(b)
}

func TestServerRefusesMalformed(t *testing.T) {
	f := newFixture(t, nil)
	good, _ := json.Marshal(testRequest(client.KindSecurity, "none"))
	if code, body := f.post(t, "/v1/run", string(good)); code != 200 || body != `{"ok":true,"findings":[]}` {
		t.Fatalf("%d %s", code, body)
	}
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"empty":      {"", 400},
		"unknown":    {strings.Replace(string(good), `"app"`, `"tools":[],"app"`, 1), 400},
		"twice":      {strings.Replace(string(good), `"app"`, `"kind":"summary","app"`, 1), 400},
		"missing":    {strings.Replace(string(good), `"app":"shop",`, ``, 1), 400},
		"kind":       {strings.Replace(string(good), `"security"`, `"praise"`, 1), 400},
		"commit":     {strings.Replace(string(good), strings.Repeat("b", 40), "main", 1), 400},
		"trailing":   {string(good) + "{}", 400},
		"nobody":     {strings.Replace(string(good), `"claude"`, `"nobody"`, 1), 404},
		"empty diff": {`{"reviewer":"claude","kind":"security","app":"shop","base":"` + strings.Repeat("a", 40) + `","commit":"` + strings.Repeat("b", 40) + `","diff":"","files":[]}`, 400},
	} {
		code, body := f.post(t, "/v1/run", c.body)
		if code != c.want || strings.Contains(body, `"ok"`) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, _ := f.post(t, "/v1/reviewers", ""); code != 405 {
		t.Errorf("POST /v1/reviewers: %d", code)
	}
	if code, _ := f.post(t, "/", ""); code != 404 {
		t.Errorf("POST /: %d", code)
	}
	if n := len(f.fake.Requests()); n != 1 {
		t.Errorf("%d requests reached the provider", n)
	}
}

func TestServerTooLarge(t *testing.T) {
	f := newFixture(t, nil)
	req := testRequest(client.KindSecurity, "none")
	for _, size := range []int{f.cfg.InputLimit + 1, client.HardInputLimit - 1000} {
		req.Files[0].Content = strings.Repeat("x", size)
		o, err := f.cl.Run(context.Background(), req)
		if o.Code != client.CodeTooLarge || err == nil {
			t.Errorf("%d: %+v, %v", size, o, err)
		}
	}
	// Exactly at the limit goes, whole.
	req.Files[0].Content = ""
	req.Files[0].Content = strings.Repeat("y", f.cfg.InputLimit-req.Size())
	if o, err := f.cl.Run(context.Background(), req); !o.NoConcerns() {
		t.Errorf("%+v, %v", o, err)
	}
	rs := f.fake.Requests()
	if len(rs) != 1 || !strings.Contains(rs[0].User, req.Files[0].Content) {
		t.Error("not sent whole, or something too large was sent")
	}
}

func TestServerDailyLimit(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.DailyLimit = 1 })
	run := func() client.Code {
		o, _ := f.cl.Run(context.Background(), testRequest(client.KindSecurity, "none"))
		return o.Code
	}
	if a, b := run(), run(); a != client.CodeReviewed || b != client.CodeLimit {
		t.Errorf("%s, %s", a, b)
	}
	if len(f.fake.Requests()) != 1 {
		t.Error("a request went out over the limit")
	}
}

func TestServerTimeoutCancelAndQueue(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxConcurrent, c.TimeoutSeconds = 1, 2 })
	f.srv.bodyTimeout = 100 * time.Millisecond // shorter than the run: must not end it
	start := time.Now()
	o, _ := f.cl.Run(context.Background(), testRequest(client.KindSecurity, "hang"))
	if d := time.Since(start); o.Code != client.CodeTimeout || d < 1900*time.Millisecond {
		t.Errorf("%+v after %s", o, d)
	}

	// Going away ends the run and frees its slot.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.cl.Run(ctx, testRequest(client.KindSecurity, "hang"))
	start = time.Now()
	if o, err := f.cl.Run(context.Background(), testRequest(client.KindSecurity, "none")); !o.NoConcerns() || time.Since(start) > time.Second {
		t.Errorf("%+v, %v after %s", o, err, time.Since(start))
	}

	// One runs, four may be held; the others are sent away at once, and
	// those that waited in vain hear timeout.
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[client.Code]int{}
	for range 7 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, _ := f.cl.Run(context.Background(), testRequest(client.KindSecurity, "hang"))
			mu.Lock()
			got[o.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if got[client.CodeTimeout] != 4 || got[client.CodeUnavailable] != 3 {
		t.Errorf("%v", got)
	}
}

func TestServerSlowBody(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.bodyTimeout = 100 * time.Millisecond
	a, b := net.Pipe()
	ln := &oneListener{c: b, done: make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	go f.srv.Serve(ctx, ln)
	defer stop()
	io.WriteString(a, "POST /v1/run HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "HTTP/1.1 400" {
		t.Errorf("%q, %v", buf, err)
	}
	go io.Copy(io.Discard, a)
}

type oneListener struct {
	c    net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneListener) Accept() (net.Conn, error) {
	if c := l.c; c != nil {
		l.c = nil
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneListener) Addr() net.Addr { return &net.UnixAddr{} }

// Stopping the service ends the runs, and none of them as a review.
func TestServerStop(t *testing.T) {
	f := newFixture(t, nil)
	sock := t.TempDir() + "/s"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.srv.Serve(ctx, ln) }()
	got := make(chan client.Outcome, 1)
	go func() {
		o, _ := client.New(sock).Run(context.Background(), testRequest(client.KindSecurity, "hang"))
		got <- o
	}()
	for len(f.fake.Requests()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if o := <-got; o.Code != client.CodeTimeout {
		t.Errorf("%+v", o)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}
