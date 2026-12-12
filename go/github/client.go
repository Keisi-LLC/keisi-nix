// Package github is the minimal GitHub REST client keisi-hub's review needs:
// GET a path under /repos/<owner>/<name>/ and download an artifact, with the
// same request shape as keisi-ship's curl calls (tools/keisi-ship, gh_get and
// gh_download, lines 346-366):
//
//   - https only, TLS 1.2 or later, connect timeout 15 s, 120 s per request
//     (900 s for a download);
//   - headers Accept (application/vnd.github+json unless the caller names
//     another media type) and X-GitHub-Api-Version: 2022-11-28;
//   - the token as "Authorization: Bearer <token>", chosen by the repository's
//     owner (keisi-ship keeps one token per owner: Keisi-LLC and kcfancher),
//     sent only to the API host, never in a URL, never in an error;
//   - Get follows no redirect (curl without -L); Download follows at most 3
//     (curl -L --max-redirs 3), https only (--proto-redir =https), and drops
//     the Authorization header on any hop to another scheme, host or port, as
//     curl does, keeping the Accept and API version headers.
//
// Unlike keisi-ship's curl calls, every response body is size-capped by the
// caller, and no proxy from the environment is used.
//
// Errors are *Error values that wrap one of ErrNotFound, ErrForbidden,
// ErrTooLarge or ErrUnexpected (test with errors.Is). They name the request
// path and the HTTP status, never the token or the response body.
package github

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The API keisi-ship talks to (tools/keisi-ship line 90).
const DefaultBaseURL = "https://api.github.com"

// Media types keisi-ship sends.
const (
	MediaJSON = "application/vnd.github+json"
	MediaRaw  = "application/vnd.github.raw+json"
	MediaDiff = "application/vnd.github.diff"
)

// APIVersion is the X-GitHub-Api-Version keisi-ship sends.
const APIVersion = "2022-11-28"

// Timeouts, as keisi-ship's curl: --connect-timeout 15, --max-time 120 (900
// for gh_download), --max-redirs 3.
const (
	ConnectTimeout  = 15 * time.Second
	GetTimeout      = 120 * time.Second
	DownloadTimeout = 900 * time.Second
	MaxRedirects    = 3
)

var (
	// ErrNotFound: HTTP 404 (or 410).
	ErrNotFound = errors.New("not found")
	// ErrForbidden: HTTP 401, 403 or 429: a bad or missing token, missing
	// permissions, or a rate limit.
	ErrForbidden = errors.New("forbidden or rate limited")
	// ErrTooLarge: the response is larger than the caller's cap.
	ErrTooLarge = errors.New("response too large")
	// ErrUnexpected: anything else (another status, a redirect where none is
	// followed or one that is refused, a transport failure, a bad request).
	ErrUnexpected = errors.New("unexpected reply")
)

// Error is every error this package returns.
type Error struct {
	Kind   error  // one of ErrNotFound, ErrForbidden, ErrTooLarge, ErrUnexpected
	Path   string // the request path below the API root, never with the token
	Status int    // the HTTP status, 0 if there was no response
	Detail string // fixed text written by this package
}

func (e *Error) Error() string {
	s := "github: " + e.Path + ": " + e.Kind.Error()
	if e.Status != 0 {
		s += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

func (e *Error) Unwrap() error { return e.Kind }

// Options configures a Client.
type Options struct {
	// Tokens maps a repository owner (Keisi-LLC, kcfancher) to its token.
	// Each token must match [A-Za-z0-9_]+, as keisi-ship checks (line 1033).
	Tokens map[string]string
	// UserAgent defaults to "keisi-hub".
	UserAgent string

	// BaseURL and Transport are for tests only: the API root (it must still be
	// https) and the transport to reach it (to trust a test certificate).
	BaseURL   string
	Transport http.RoundTripper
}

// Client is safe for concurrent use.
type Client struct {
	base   *url.URL
	tokens map[string]string
	ua     string
	hc     *http.Client
}

var (
	tokenRE = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	// An owner or repository name, as GitHub allows them.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// The characters a request path below /repos/<owner>/<name>/ may hold.
	// Everything put in one is a fixed word, a validated SHA, tag, app name
	// or number.
	pathRE = regexp.MustCompile(`^[A-Za-z0-9._~/?&=+-]+$`)
)

// New makes a Client.
func New(o Options) (*Client, error) {
	base := o.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("github: the base URL must be an https URL with a host and nothing else")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	toks := make(map[string]string, len(o.Tokens))
	for owner, t := range o.Tokens {
		if !nameRE.MatchString(owner) {
			return nil, errors.New("github: bad repository owner in Tokens")
		}
		if !tokenRE.MatchString(t) {
			// Never print the token, nor which characters were wrong.
			return nil, fmt.Errorf("github: the token for %s does not look like a GitHub token", owner)
		}
		toks[owner] = t
	}
	rt := o.Transport
	if rt == nil {
		rt = &http.Transport{
			Proxy:                 nil, // nothing from the environment
			DialContext:           (&net.Dialer{Timeout: ConnectTimeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   ConnectTimeout,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: GetTimeout,
		}
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "keisi-hub"
	}
	return &Client{
		base:   u,
		tokens: toks,
		ua:     ua,
		hc: &http.Client{
			Transport: rt,
			// Redirects are followed by hand (Download) or not at all (Get).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// HasToken reports whether there is a token for the owner of repo
// ("owner/name").
func (c *Client) HasToken(repo string) bool {
	owner, _, ok := strings.Cut(repo, "/")
	_, have := c.tokens[owner]
	return ok && have
}

// target checks repo and rel and returns the request URL, the path for
// errors and the token. rel "" is the repository itself.
func (c *Client) target(repo, rel string) (*url.URL, string, string, error) {
	p := "repos/" + repo + "/" + rel
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !nameRE.MatchString(owner) || !nameRE.MatchString(name) || name == "." || name == ".." {
		return nil, "", "", &Error{Kind: ErrUnexpected, Path: "repos/?", Detail: "bad repository name"}
	}
	if rel != "" && !pathRE.MatchString(rel) {
		return nil, "", "", &Error{Kind: ErrUnexpected, Path: "repos/" + repo + "/?", Detail: "bad request path"}
	}
	for _, seg := range strings.Split(strings.SplitN(rel, "?", 2)[0], "/") {
		if seg == "" && rel != "" || seg == "." || seg == ".." {
			return nil, "", "", &Error{Kind: ErrUnexpected, Path: "repos/" + repo + "/?", Detail: "bad request path"}
		}
	}
	tok, ok := c.tokens[owner]
	if !ok {
		return nil, "", "", &Error{Kind: ErrForbidden, Path: p, Detail: "no token for the owner " + owner}
	}
	pathPart, query, _ := strings.Cut(rel, "?")
	u := *c.base
	u.Path = strings.TrimSuffix(c.base.Path+"/repos/"+owner+"/"+name+"/"+pathPart, "/")
	u.RawPath = ""
	u.RawQuery = query
	return &u, p, tok, nil
}

func (c *Client) newRequest(ctx context.Context, u *url.URL, accept, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", APIVersion)
	req.Header.Set("User-Agent", c.ua)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func statusError(p string, status int) error {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return &Error{Kind: ErrNotFound, Path: p, Status: status}
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests:
		return &Error{Kind: ErrForbidden, Path: p, Status: status}
	case status >= 300 && status < 400:
		return &Error{Kind: ErrUnexpected, Path: p, Status: status, Detail: "redirect not followed"}
	default:
		return &Error{Kind: ErrUnexpected, Path: p, Status: status}
	}
}

// transportError hides whatever the transport said (it may quote a URL; ours
// never hold the token, but a redirect target is GitHub's text).
func transportError(ctx context.Context, p string, err error) error {
	d := "request failed"
	var ne net.Error
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		d = "request timed out or was cancelled"
	}
	return &Error{Kind: ErrUnexpected, Path: p, Detail: d}
}

// Get fetches repos/<repo>/<rel> with the given Accept media type ("" means
// MediaJSON) and returns the body if the status is 2xx and the body is at
// most max bytes. It follows no redirect.
func (c *Client) Get(ctx context.Context, repo, rel, accept string, max int64) ([]byte, error) {
	if accept == "" {
		accept = MediaJSON
	}
	u, p, tok, err := c.target(repo, rel)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, GetTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, u, accept, tok)
	if err != nil {
		return nil, &Error{Kind: ErrUnexpected, Path: p, Detail: "bad request"}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, transportError(ctx, p, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, statusError(p, resp.StatusCode)
	}
	if resp.ContentLength > max {
		return nil, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, transportError(ctx, p, err)
	}
	if int64(len(b)) > max {
		return nil, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
	}
	return b, nil
}

// Count is Get's streaming form: it reads the body, keeps at most keep bytes
// of it, and counts it in full up to max bytes (ErrTooLarge past that). It
// lets a caller report a file's exact size without holding it.
func (c *Client) Count(ctx context.Context, repo, rel, accept string, keep, max int64) ([]byte, int64, error) {
	if accept == "" {
		accept = MediaJSON
	}
	u, p, tok, err := c.target(repo, rel)
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, GetTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, u, accept, tok)
	if err != nil {
		return nil, 0, &Error{Kind: ErrUnexpected, Path: p, Detail: "bad request"}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, transportError(ctx, p, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, 0, statusError(p, resp.StatusCode)
	}
	if resp.ContentLength > max {
		return nil, 0, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
	}
	kept, err := io.ReadAll(io.LimitReader(resp.Body, keep))
	if err != nil {
		return nil, 0, transportError(ctx, p, err)
	}
	rest, err := io.Copy(io.Discard, io.LimitReader(resp.Body, max-int64(len(kept))+1))
	if err != nil {
		return nil, 0, transportError(ctx, p, err)
	}
	n := int64(len(kept)) + rest
	if n > max {
		return nil, 0, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
	}
	return kept, n, nil
}

// Download fetches repos/<repo>/<rel> (Accept: MediaJSON), following at most
// MaxRedirects redirects, all https, into w; at most max bytes. The
// Authorization header goes only to the API's own scheme, host and port.
// It returns the number of bytes written.
func (c *Client) Download(ctx context.Context, repo, rel string, w io.Writer, max int64) (int64, error) {
	u, p, tok, err := c.target(repo, rel)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	for hop := 0; ; hop++ {
		send := ""
		if sameOrigin(u, c.base) {
			send = tok
		}
		req, err := c.newRequest(ctx, u, MediaJSON, send)
		if err != nil {
			return 0, &Error{Kind: ErrUnexpected, Path: p, Detail: "bad request"}
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return 0, transportError(ctx, p, err)
		}
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			loc := resp.Header.Get("Location")
			resp.Body.Close()
			if hop >= MaxRedirects {
				return 0, &Error{Kind: ErrUnexpected, Path: p, Status: resp.StatusCode, Detail: "too many redirects"}
			}
			next, err := u.Parse(loc)
			if err != nil || loc == "" {
				return 0, &Error{Kind: ErrUnexpected, Path: p, Status: resp.StatusCode, Detail: "bad redirect"}
			}
			if next.Scheme != "https" || next.Host == "" || next.User != nil {
				return 0, &Error{Kind: ErrUnexpected, Path: p, Status: resp.StatusCode, Detail: "redirect to a non-https URL refused"}
			}
			u = next
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return 0, statusError(p, resp.StatusCode)
		}
		if resp.ContentLength > max {
			return 0, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
		}
		n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
		if err != nil {
			return n, transportError(ctx, p, err)
		}
		if n > max {
			return n, &Error{Kind: ErrTooLarge, Path: p, Status: resp.StatusCode}
		}
		return n, nil
	}
}

// sameOrigin: the same scheme, host and port (curl keeps a custom
// Authorization header only for those).
func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
