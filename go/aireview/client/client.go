package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Service is what the hub uses: a Client, or a Fake in its tests.
type Service interface {
	// Reviewers lists the configured reviewers.
	Reviewers(ctx context.Context) (Reviewers, error)
	// Run asks one reviewer and waits for the answer (minutes). The error
	// is nil exactly when the Outcome is Reviewed; it is for the log (it
	// never holds a model's or a provider's text). The Outcome is valid and
	// may be stored either way.
	Run(ctx context.Context, r Request) (Outcome, error)
}

const (
	// RunTimeout is the longest Run waits: the service's own limit on a run
	// (timeoutSeconds, at most 30 minutes) is what normally ends one.
	RunTimeout = 31 * time.Minute
	// ListTimeout bounds Reviewers.
	ListTimeout = 10 * time.Second

	maxReply = 1 << 20
)

// Client talks to keisi-hub-review over its unix socket. Safe for
// concurrent use.
type Client struct {
	hc *http.Client
}

var _ Service = (*Client)(nil)

// New makes a client for the service's socket
// (config.services.keisi-hub.review.socket). It does not connect.
func New(socket string) *Client {
	return &Client{hc: &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
			},
			DisableCompression: true,
			// A connection per request: closing it is how a run is cancelled.
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do sends a request and returns the body of a 200 answer.
func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("aireview: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aireview: the service answered HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, fmt.Errorf("aireview: reading the answer: %w", err)
	}
	if len(b) > maxReply {
		return nil, errors.New("aireview: the answer is too large")
	}
	return b, nil
}

// Reviewers lists the configured reviewers.
func (c *Client) Reviewers(ctx context.Context) (Reviewers, error) {
	ctx, cancel := context.WithTimeout(ctx, ListTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://keisi-hub-review/v1/reviewers", nil)
	if err != nil {
		return Reviewers{}, err
	}
	b, err := c.do(req)
	if err != nil {
		return Reviewers{}, err
	}
	var r Reviewers
	if err := DecodeStrict(b, &r); err != nil {
		return Reviewers{}, fmt.Errorf("aireview: %w", err)
	}
	if err := r.check(); err != nil {
		return Reviewers{}, fmt.Errorf("aireview: %w", err)
	}
	return r, nil
}

// Run asks one reviewer; see Service. Cancelling ctx cancels the run at the
// service too.
func (c *Client) Run(ctx context.Context, r Request) (Outcome, error) {
	if err := r.Validate(); err != nil {
		return Failed(r.kind(), CodeUnavailable), fmt.Errorf("aireview: %w", err)
	}
	if r.Size() > HardInputLimit {
		return Failed(r.Kind, CodeTooLarge), errors.New("aireview: the request is too large")
	}
	if r.Files == nil {
		r.Files = []File{}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return Failed(r.Kind, CodeUnavailable), fmt.Errorf("aireview: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://keisi-hub-review/v1/run", bytes.NewReader(body))
	if err != nil {
		return Failed(r.Kind, CodeUnavailable), fmt.Errorf("aireview: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	b, err := c.do(req)
	if err != nil {
		code := CodeUnavailable
		if ctx.Err() != nil {
			code = CodeTimeout
		}
		return Failed(r.Kind, code), err
	}
	var rep Reply
	if err := DecodeStrict(b, &rep); err != nil {
		return Failed(r.Kind, CodeBadReply), fmt.Errorf("aireview: %w", err)
	}
	o, err := rep.Outcome(r.Kind)
	if err != nil {
		return o, fmt.Errorf("aireview: %w", err)
	}
	return o, nil
}

// kind is r.Kind, or KindSecurity when it is not valid (an Outcome always
// has a valid kind).
func (r Request) kind() Kind {
	if r.Kind == KindSummary {
		return KindSummary
	}
	return KindSecurity
}
