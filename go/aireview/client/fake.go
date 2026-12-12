package client

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Fake is a Service for the hub's tests. It checks requests and outcomes as
// the real Client does, so a test cannot rely on something the service
// would not do.
type Fake struct {
	// List is what Reviewers answers.
	List Reviewers
	// Answer decides a run's outcome. nil, or an invalid Outcome, is
	// CodeUnavailable or CodeBadReply.
	Answer func(ctx context.Context, r Request) Outcome

	mu       sync.Mutex
	requests []Request
}

var _ Service = (*Fake)(nil)

// Requests are the valid requests Run got so far.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// Reviewers returns List.
func (f *Fake) Reviewers(context.Context) (Reviewers, error) {
	return f.List, f.List.check()
}

// Run records the request and returns Answer's outcome, checked.
func (f *Fake) Run(ctx context.Context, r Request) (Outcome, error) {
	if err := r.Validate(); err != nil {
		return Failed(r.kind(), CodeUnavailable), err
	}
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	if f.Answer == nil {
		return Failed(r.Kind, CodeUnavailable), errors.New("no answer configured")
	}
	o := f.Answer(ctx, r)
	o.Kind = r.Kind
	if err := o.Check(); err != nil {
		return Failed(r.Kind, CodeBadReply), err
	}
	if !o.Reviewed() {
		return o, fmt.Errorf("not reviewed: %s", o.Code)
	}
	return o, nil
}
