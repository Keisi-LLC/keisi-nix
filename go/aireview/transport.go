package aireview

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// A backend asks one model one question and returns the JSON document it
// answered with. Errors are *runError. A backend returns a document only
// when the provider said that the message is complete.
type backend interface {
	ask(ctx context.Context, p prompt) ([]byte, error)
}

// The providers' hosts, fixed here; the egress proxy's allowlist
// (modules/hub-review.nix) has the same ones.
const (
	anthropicBase = "https://api.anthropic.com"
	openaiBase    = "https://api.openai.com"
)

const (
	// maxReply bounds one response's body. The longest valid answer is far
	// smaller; most of a stream is events about thinking.
	maxReply = 16 << 20
	// maxEvent bounds one server-sent event. OpenAI's last one holds the
	// whole response.
	maxEvent = 8 << 20

	maxAttempts = 3
)

// api is the HTTP side both API backends share: https to one fixed host
// through the proxy, no redirects, capped bodies, a few retries, and the
// key in one header and nowhere else.
type api struct {
	hc     *http.Client
	url    string
	header http.Header // holds the credential: never logged
	// backoff is the wait before attempt n+1 (tests make it short).
	backoff func(n int) time.Duration
	logf    func(format string, a ...any)
}

// newHTTPClient: proxy nil (never from the environment) is for unit tests;
// Config requires one.
func newHTTPClient(proxy *url.URL, roots *x509.CertPool) *http.Client {
	t := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 20 * time.Second,
		ForceAttemptHTTP2:   true,
		DisableCompression:  true, // the size caps count what is received
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		// Headers can wait for the model to start; the run's own deadline
		// bounds it.
		MaxResponseHeaderBytes: 64 << 10,
	}
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func defaultBackoff(n int) time.Duration { return time.Duration(n*n) * 5 * time.Second }

// retryable marks an error another attempt may fix, with the wait the
// provider asked for (0: none).
type retryable struct {
	err   error
	after time.Duration
}

func (r *retryable) Error() string { return r.err.Error() }
func (r *retryable) Unwrap() error { return r.err }

// maxRetryAfter: a provider that asks for a longer wait is not waited for.
const maxRetryAfter = time.Minute

// stream posts body and hands the response's events to read, with up to
// maxAttempts attempts. read returns the document.
func (a *api) stream(ctx context.Context, body []byte, read func(*events) ([]byte, error)) ([]byte, error) {
	for n := 1; ; n++ {
		doc, err := a.attempt(ctx, body, read)
		if err == nil {
			return doc, nil
		}
		if ctx.Err() != nil {
			return nil, fail(client.CodeTimeout, "no complete answer in time, or the hub went away")
		}
		var r *retryable
		if !errors.As(err, &r) {
			return nil, err
		}
		if n >= maxAttempts || r.after > maxRetryAfter {
			return nil, r.err
		}
		wait := max(a.backoff(n), r.after)
		a.logf("attempt %d of %d: %v; again in %s", n, maxAttempts, r.err, wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, fail(client.CodeTimeout, "no complete answer in time, or the hub went away")
		case <-t.C:
		}
	}
}

func (a *api) attempt(ctx context.Context, body []byte, read func(*events) ([]byte, error)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url, bytes.NewReader(body))
	if err != nil {
		return nil, fail(client.CodeUnavailable, "cannot make the request")
	}
	req.Header = a.header.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "keisi-hub-review")
	resp, err := a.hc.Do(req)
	if err != nil {
		return nil, &retryable{err: fail(client.CodeUnavailable, transportDetail(err))}
	}
	defer resp.Body.Close()
	lr := io.LimitReader(resp.Body, maxReply)
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(lr, 64<<10))
		return nil, statusError(resp, b)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "text/event-stream" {
		return nil, badReply("the answer is not an event stream")
	}
	return read(&events{br: bufio.NewReaderSize(lr, 64<<10)})
}

// transportDetail says what kind of failure it was. Not err itself: it can
// quote what the other side sent.
func transportDetail(err error) string {
	var (
		ne  net.Error
		cve *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &cve):
		return "the provider's certificate is not trusted"
	case errors.As(err, &ne) && ne.Timeout():
		return "the connection timed out"
	case strings.Contains(err.Error(), "proxyconnect"):
		return "cannot connect to the egress proxy"
	case strings.HasSuffix(err.Error(), "Forbidden"):
		return "the egress proxy refused the connection"
	}
	return "the connection failed"
}

// errWordRe: the only things of a provider's error that are logged are its
// type and code, when they are such a word, and the request id.
var (
	errWordRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,60}$`)
	reqIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
)

// providerError is the error object of both APIs:
// {"error": {"type": "...", "code": "...", "message": "..."}}.
type providerError struct {
	Error struct {
		Type string `json:"type"`
		Code any    `json:"code"`
	} `json:"error"`
}

func errorWords(typ string, code any) string {
	var ws []string
	if errWordRe.MatchString(typ) {
		ws = append(ws, typ)
	}
	if c, ok := code.(string); ok && errWordRe.MatchString(c) && c != typ {
		ws = append(ws, c)
	}
	if len(ws) == 0 {
		return "no reason given"
	}
	return strings.Join(ws, ", ")
}

// statusError maps a response that is not 200. The codes are those of
// https://platform.claude.com/docs/en/api/errors and
// https://developers.openai.com/api/docs/guides/error-codes.
func statusError(resp *http.Response, body []byte) error {
	var pe providerError
	json.Unmarshal(body, &pe) // best effort, for the words only
	code, _ := pe.Error.Code.(string)
	detail := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, errorWords(pe.Error.Type, pe.Error.Code))
	for _, h := range []string{"Request-Id", "X-Request-Id"} {
		if id := resp.Header.Get(h); reqIDRe.MatchString(id) {
			detail += ", request " + id
			break
		}
	}
	var after time.Duration
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		after = time.Duration(min(s, 86400)) * time.Second
	}
	switch st := resp.StatusCode; {
	case st == 401 || st == 403:
		return fail(client.CodeAuth, detail)
	case st == 402:
		return fail(client.CodeLimit, detail)
	case st == 413:
		return fail(client.CodeTooLarge, detail)
	case st == 429 && (pe.Error.Type == "insufficient_quota" || code == "insufficient_quota"):
		return fail(client.CodeLimit, detail) // the account is out of credit: waiting does not help
	case st == 429:
		return &retryable{err: fail(client.CodeLimit, detail), after: after}
	case st == 400 && code == "context_length_exceeded":
		return fail(client.CodeTooLarge, detail)
	case st == 408 || st == 409 || st >= 500:
		return &retryable{err: fail(client.CodeUnavailable, detail), after: after}
	case st >= 300 && st < 400:
		return fail(client.CodeUnavailable, "HTTP "+strconv.Itoa(st)+": a redirect, not followed")
	}
	return fail(client.CodeUnavailable, detail)
}

// events reads server-sent events.
type events struct {
	br *bufio.Reader
}

var errCut = &retryable{err: badReply("the answer was cut short")}

// next returns the data of the next event that has any. The end of the
// stream is an error: both APIs have a last event, after which next is not
// called.
func (e *events) next() ([]byte, error) {
	var data []byte
	have := false
	for {
		line, err := e.line()
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			if have {
				return data, nil
			}
			continue
		}
		if v, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			if have {
				data = append(data, '\n')
			}
			data = append(data, bytes.TrimPrefix(v, []byte(" "))...)
			have = true
			if len(data) > maxEvent {
				return nil, badReply("an event is too large")
			}
		}
		// event:, id:, retry: and comments: every event's data names its type.
	}
}

func (e *events) line() ([]byte, error) {
	var out []byte
	for {
		part, err := e.br.ReadSlice('\n')
		out = append(out, part...)
		if len(out) > maxEvent {
			return nil, badReply("an event is too large")
		}
		if err == nil {
			return bytes.TrimRight(out, "\r\n"), nil
		}
		if err != bufio.ErrBufferFull {
			// EOF (or maxReply reached), or the connection broke.
			return nil, errCut
		}
	}
}
