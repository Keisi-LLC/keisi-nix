package github

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	tokOrg = "github_pat_TESTTOKEN0123456789abcdef"
	tokKC  = "github_pat_KCFANCHERTOKEN0123456789"
)

type logged struct {
	host, uri, auth, accept, version string
}

type recorder struct {
	mu  sync.Mutex
	log []logged
}

func (r *recorder) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.log = append(r.log, logged{req.Host, req.RequestURI, req.Header.Get("Authorization"), req.Header.Get("Accept"), req.Header.Get("X-GitHub-Api-Version")})
}

func (r *recorder) all() []logged {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]logged(nil), r.log...)
}

// servers: an API server and a "storage" server on another port, both TLS.
func servers(t *testing.T, api http.HandlerFunc) (*httptest.Server, *httptest.Server, *recorder, *recorder) {
	t.Helper()
	ra, rs := &recorder{}, &recorder{}
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.add(r)
		switch r.URL.Path {
		case "/blob":
			w.Write([]byte("ZIPBYTES"))
		case "/again":
			http.Redirect(w, r, "/blob", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(storage.Close)
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ra.add(r)
		api(w, r)
	}))
	t.Cleanup(apiSrv.Close)
	return apiSrv, storage, ra, rs
}

func client(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := New(Options{
		Tokens:    map[string]string{"Keisi-LLC": tokOrg, "kcfancher": tokKC},
		BaseURL:   srv.URL,
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func noToken(t *testing.T, logs []logged, errs ...error) {
	t.Helper()
	for _, l := range logs {
		if strings.Contains(l.uri, tokOrg) || strings.Contains(l.uri, tokKC) || strings.Contains(l.host, "pat_") {
			t.Errorf("token in a request URL: %q", l.uri)
		}
	}
	for _, e := range errs {
		if e != nil && (strings.Contains(e.Error(), tokOrg) || strings.Contains(e.Error(), tokKC)) {
			t.Errorf("token in an error: %v", e)
		}
	}
}

func TestGetHeadersAndTokenPerOwner(t *testing.T) {
	api, _, ra, _ := servers(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"ok":true}`)) })
	c := client(t, api)
	ctx := context.Background()
	if _, err := c.Get(ctx, "Keisi-LLC/HaHRegistration", "git/ref/tags/v2026.12.04", "", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "kcfancher/weighttracking", "compare/a...b", MediaDiff, 1<<20); err != nil {
		t.Fatal(err)
	}
	l := ra.all()
	if len(l) != 2 {
		t.Fatalf("%d requests", len(l))
	}
	want := []logged{
		{"", "/repos/Keisi-LLC/HaHRegistration/git/ref/tags/v2026.12.04", "Bearer " + tokOrg, MediaJSON, APIVersion},
		{"", "/repos/kcfancher/weighttracking/compare/a...b", "Bearer " + tokKC, MediaDiff, APIVersion},
	}
	for i := range want {
		got := l[i]
		got.host = ""
		if got != want[i] {
			t.Errorf("request %d: %+v, want %+v", i, got, want[i])
		}
	}
	noToken(t, l)
	if _, err := c.Get(ctx, "Other/repo", "x", "", 10); !errors.Is(err, ErrForbidden) {
		t.Errorf("unknown owner: %v", err)
	}
}

func TestGetStatusKindsAndCaps(t *testing.T) {
	api, _, ra, _ := servers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Keisi-LLC/r/404":
			http.NotFound(w, r)
		case "/repos/Keisi-LLC/r/403":
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(403)
		case "/repos/Keisi-LLC/r/429":
			w.WriteHeader(429)
		case "/repos/Keisi-LLC/r/401":
			w.WriteHeader(401)
		case "/repos/Keisi-LLC/r/500":
			w.WriteHeader(500)
		case "/repos/Keisi-LLC/r/302":
			http.Redirect(w, r, "https://elsewhere.example/x", http.StatusFound)
		case "/repos/Keisi-LLC/r/big":
			w.Write(bytes.Repeat([]byte("a"), 101))
		case "/repos/Keisi-LLC/r/exact":
			w.Write(bytes.Repeat([]byte("a"), 100))
		case "/repos/Keisi-LLC/r/chunked":
			// No Content-Length: the cap must hold while reading.
			for i := 0; i < 50; i++ {
				w.Write(bytes.Repeat([]byte("b"), 10))
				w.(http.Flusher).Flush()
			}
		}
	})
	c := client(t, api)
	ctx := context.Background()
	cases := []struct {
		rel  string
		kind error
	}{
		{"404", ErrNotFound}, {"403", ErrForbidden}, {"429", ErrForbidden}, {"401", ErrForbidden},
		{"500", ErrUnexpected}, {"302", ErrUnexpected}, {"big", ErrTooLarge}, {"exact", nil}, {"chunked", ErrTooLarge},
	}
	var errs []error
	for _, tc := range cases {
		b, err := c.Get(ctx, "Keisi-LLC/r", tc.rel, "", 100)
		errs = append(errs, err)
		if tc.kind == nil {
			if err != nil || len(b) != 100 {
				t.Errorf("%s: %v, %d bytes", tc.rel, err, len(b))
			}
			continue
		}
		if !errors.Is(err, tc.kind) {
			t.Errorf("%s: %v, want %v", tc.rel, err, tc.kind)
		}
		var ge *Error
		if !errors.As(err, &ge) {
			t.Errorf("%s: not an *Error", tc.rel)
		}
	}
	// Count keeps a prefix and counts the rest.
	kept, n, err := c.Count(ctx, "Keisi-LLC/r", "chunked", "", 7, 1000)
	if err != nil || string(kept) != "bbbbbbb" || n != 500 {
		t.Errorf("Count: %q %d %v", kept, n, err)
	}
	if _, _, err := c.Count(ctx, "Keisi-LLC/r", "chunked", "", 7, 499); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Count over max: %v", err)
	}
	noToken(t, ra.all(), errs...)
}

func TestBadPaths(t *testing.T) {
	api, _, ra, _ := servers(t, func(w http.ResponseWriter, r *http.Request) {})
	c := client(t, api)
	for _, tc := range []struct{ repo, rel string }{
		{"Keisi-LLC/HaH", "../../x"}, {"Keisi-LLC/HaH", "a/../b"}, {"Keisi-LLC/HaH", "a//b"},
		{"Keisi-LLC/HaH", "a b"}, {"Keisi-LLC/HaH", "a#b"}, {"Keisi-LLC/HaH", "a%2fb"},
		{"Keisi-LLC", "x"}, {"Keisi-LLC/..", "x"}, {"Keisi LLC/x", "x"}, {"Keisi-LLC/x/y", "z"},
		{"Keisi-LLC", ""}, {"Keisi-LLC/..", ""}, {"Keisi-LLC/HaH", "/x"}, {"Keisi-LLC/HaH", "/"}, {"Keisi-LLC/HaH", "?a=b"}, {"Keisi-LLC/HaH", "x/"},
	} {
		if _, err := c.Get(context.Background(), tc.repo, tc.rel, "", 10); !errors.Is(err, ErrUnexpected) {
			t.Errorf("%q %q: %v", tc.repo, tc.rel, err)
		}
	}
	if n := len(ra.all()); n != 0 {
		t.Errorf("%d requests sent for bad paths", n)
	}
	// "" is the repository itself.
	c.Get(context.Background(), "Keisi-LLC/HaH", "", "", 10)
	if n := ra.all(); len(n) != 1 || n[0].uri != "/repos/Keisi-LLC/HaH" {
		t.Errorf("%+v", n)
	}
}

func TestNewRefuses(t *testing.T) {
	for _, o := range []Options{
		{BaseURL: "http://api.github.com"},
		{BaseURL: "https://u:p@api.github.com"},
		{BaseURL: "https://api.github.com?x=1"},
		{Tokens: map[string]string{"Keisi-LLC": "bad token"}},
		{Tokens: map[string]string{"Keisi-LLC": ""}},
		{Tokens: map[string]string{"bad owner": "abc"}},
	} {
		_, err := New(o)
		if err == nil {
			t.Errorf("accepted %+v", o.BaseURL)
			continue
		}
		if strings.Contains(err.Error(), "bad token") {
			t.Errorf("the token is in the error: %v", err)
		}
	}
}

func TestDownloadRedirects(t *testing.T) {
	var storageURL string
	api, storage, ra, rs := servers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Keisi-LLC/r/actions/artifacts/1/zip":
			http.Redirect(w, r, storageURL+"/blob", http.StatusFound)
		case "/repos/Keisi-LLC/r/actions/artifacts/2/zip":
			http.Redirect(w, r, "http://"+strings.TrimPrefix(storageURL, "https://")+"/blob", http.StatusFound)
		case "/repos/Keisi-LLC/r/actions/artifacts/3/zip":
			// Same host: the header stays (as curl keeps it).
			http.Redirect(w, r, "/repos/Keisi-LLC/r/actions/artifacts/1/zip", http.StatusFound)
		case "/repos/Keisi-LLC/r/actions/artifacts/4/zip":
			http.Redirect(w, r, "/repos/Keisi-LLC/r/actions/artifacts/4/zip", http.StatusFound)
		case "/repos/Keisi-LLC/r/actions/artifacts/5/zip":
			http.Redirect(w, r, storageURL+"/again", http.StatusTemporaryRedirect)
		case "/repos/Keisi-LLC/r/actions/artifacts/6/zip":
			w.Write(bytes.Repeat([]byte("z"), 50))
		}
	})
	storageURL = storage.URL
	c := client(t, api)
	ctx := context.Background()

	var buf bytes.Buffer
	n, err := c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/1/zip", &buf, 1<<20)
	if err != nil || n != 8 || buf.String() != "ZIPBYTES" {
		t.Fatalf("download: %d %q %v", n, buf.String(), err)
	}
	sl := rs.all()
	if len(sl) != 1 || sl[0].auth != "" || sl[0].accept != MediaJSON || sl[0].version != APIVersion {
		t.Errorf("storage saw %+v; want no Authorization, the same Accept and version", sl)
	}
	if al := ra.all(); len(al) != 1 || al[0].auth != "Bearer "+tokOrg {
		t.Errorf("api saw %+v", al)
	}

	var errs []error
	_, err = c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/2/zip", &bytes.Buffer{}, 1<<20)
	errs = append(errs, err)
	if !errors.Is(err, ErrUnexpected) || !strings.Contains(err.Error(), "non-https") {
		t.Errorf("http redirect: %v", err)
	}
	if len(rs.all()) != 1 {
		t.Errorf("an http redirect was followed")
	}

	buf.Reset()
	if _, err := c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/3/zip", &buf, 1<<20); err != nil || buf.String() != "ZIPBYTES" {
		t.Errorf("same-host redirect then storage: %v", err)
	}
	al := ra.all()
	if l := al[len(al)-1]; l.uri != "/repos/Keisi-LLC/r/actions/artifacts/1/zip" || l.auth != "Bearer "+tokOrg {
		t.Errorf("same-host hop: %+v", l)
	}

	_, err = c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/4/zip", &bytes.Buffer{}, 1<<20)
	errs = append(errs, err)
	if !errors.Is(err, ErrUnexpected) || !strings.Contains(err.Error(), "too many redirects") {
		t.Errorf("redirect loop: %v", err)
	}

	// api -> storage/again -> storage/blob: still no header on the second storage hop.
	buf.Reset()
	if _, err := c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/5/zip", &buf, 1<<20); err != nil || buf.String() != "ZIPBYTES" {
		t.Errorf("two storage hops: %v", err)
	}
	for _, l := range rs.all() {
		if l.auth != "" {
			t.Errorf("storage got Authorization on %s", l.uri)
		}
	}

	_, err = c.Download(ctx, "Keisi-LLC/r", "actions/artifacts/6/zip", &bytes.Buffer{}, 49)
	errs = append(errs, err)
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized download: %v", err)
	}
	noToken(t, append(ra.all(), rs.all()...), errs...)
}
