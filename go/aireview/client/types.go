// Package client is how keisi-hub talks to keisi-hub-review, the isolated
// service that asks AI models for a second opinion on a release (package
// aireview, modules/hub-review.nix), over its unix socket.
//
// The one thing this package is careful about: an answer that is missing,
// cut short, malformed or refused must never look like "no concerns". So
// the result is an Outcome whose zero value is "not reviewed", and only
// Reviewed and NoConcerns say otherwise. They look at a code that nothing
// but a complete, valid and explicit answer sets.
//
// Everything in an Outcome came from a model that read untrusted code. It
// is plain text (printable ASCII, one line, length-capped, web addresses
// made inert), checked here again whatever the service did; a page must
// still HTML-escape it, show it only as text, and never make a link of it.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Kind is what is asked of a model.
type Kind string

const (
	// KindSecurity: look for security problems; the answer is findings.
	KindSecurity Kind = "security"
	// KindSummary: say what changed in a few plain sentences.
	KindSummary Kind = "summary"
)

// Code says how a run ended. Only CodeReviewed is an answer; the zero value
// and every other code mean "not reviewed".
type Code string

const (
	// CodeReviewed: a complete, valid, explicit answer.
	CodeReviewed Code = "reviewed"

	// CodeUnavailable: the service or the provider could not be reached, or
	// failed.
	CodeUnavailable Code = "unavailable"
	// CodeRefused: the model declined, or said it could not do the review.
	CodeRefused Code = "refused"
	// CodeLimit: the daily limit here, or the provider's rate, usage or
	// spending limit.
	CodeLimit Code = "limit"
	// CodeTooLarge: the diff and files are over the input limit. Nothing
	// was sent: a review of part of a change is not offered as a review.
	CodeTooLarge Code = "too-large"
	// CodeBadReply: an answer that was cut short, malformed or incomplete.
	CodeBadReply Code = "bad-reply"
	// CodeAuth: the provider did not accept the credential.
	CodeAuth Code = "auth"
	// CodeTimeout: no complete answer in time, or the caller went away.
	CodeTimeout Code = "timeout"
)

// failure reports whether c is one of the codes of a failed run.
func (c Code) failure() bool {
	switch c {
	case CodeUnavailable, CodeRefused, CodeLimit, CodeTooLarge, CodeBadReply, CodeAuth, CodeTimeout:
		return true
	}
	return false
}

// Severity of a finding.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
)

func (s Severity) valid() bool { return s == High || s == Medium || s == Low }

// Finding is one concern a reviewer raised.
type Finding struct {
	Severity Severity `json:"severity"`
	File     string   `json:"file"` // "" when it is not about one file
	Line     int      `json:"line"` // 0 when not known
	Title    string   `json:"title"`
	Why      string   `json:"why"`
}

// Limits on an answer. The service cuts texts to these and sends at most
// MaxFindings findings (the last one then says how many were left out).
const (
	MaxFindings = 20
	MaxTitle    = 160
	MaxWhy      = 600
	MaxPath     = 300
	MaxSummary  = 1500
)

// Outcome is how a run ended. It marshals to JSON and back (the hub stores
// it); unmarshalling refuses anything that is not a valid Outcome, so a
// damaged file cannot turn into "no concerns" either.
type Outcome struct {
	Kind Kind `json:"kind"`
	Code Code `json:"code"`
	// Findings, for a KindSecurity answer: never nil when Reviewed, and
	// empty when the model said it has none. Use NoConcerns, not len.
	Findings []Finding `json:"findings"`
	// Summary, for a KindSummary answer.
	Summary string `json:"summary"`
}

// Failed is the Outcome of a run that ended without an answer.
func Failed(k Kind, c Code) Outcome {
	if !c.failure() {
		c = CodeUnavailable
	}
	return Outcome{Kind: k, Code: c}
}

// Reviewed reports whether this is a complete and valid answer.
func (o Outcome) Reviewed() bool { return o.Code == CodeReviewed && o.Check() == nil }

// NoConcerns reports whether a security review was completed and the model
// explicitly said it found nothing. False for everything else: no answer,
// a failed run, a summary, the zero value.
func (o Outcome) NoConcerns() bool {
	return o.Kind == KindSecurity && o.Reviewed() && len(o.Findings) == 0
}

// Check validates every field.
func (o Outcome) Check() error {
	if o.Kind != KindSecurity && o.Kind != KindSummary {
		return errors.New("bad kind")
	}
	if o.Code.failure() {
		if o.Findings != nil || o.Summary != "" {
			return errors.New("a failed run with an answer")
		}
		return nil
	}
	if o.Code != CodeReviewed {
		return errors.New("bad code")
	}
	if o.Kind == KindSummary {
		if o.Findings != nil {
			return errors.New("a summary with findings")
		}
		return checkText("summary", o.Summary, MaxSummary)
	}
	if o.Summary != "" {
		return errors.New("a security review with a summary")
	}
	if o.Findings == nil {
		return errors.New("no list of findings")
	}
	if len(o.Findings) > MaxFindings {
		return errors.New("too many findings")
	}
	for _, f := range o.Findings {
		if !f.Severity.valid() {
			return errors.New("bad severity")
		}
		if f.Line < 0 {
			return errors.New("bad line")
		}
		if f.File != "" {
			if err := checkText("file", f.File, MaxPath); err != nil {
				return err
			}
		}
		if err := checkText("title", f.Title, MaxTitle); err != nil {
			return err
		}
		if err := checkText("why", f.Why, MaxWhy); err != nil {
			return err
		}
	}
	return nil
}

// UnmarshalJSON accepts only a valid Outcome.
func (o *Outcome) UnmarshalJSON(b []byte) error {
	type plain Outcome
	var p plain
	if err := DecodeStrict(b, &p); err != nil {
		return err
	}
	if err := Outcome(p).Check(); err != nil {
		return fmt.Errorf("aireview: %w", err)
	}
	*o = Outcome(p)
	return nil
}

// checkText: one line of printable ASCII, not empty, not longer than max
// bytes, and without a web address something could turn into a link.
func checkText(what, s string, max int) error {
	if strings.TrimSpace(s) == "" || len(s) > max {
		return fmt.Errorf("%s is empty or too long", what)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return fmt.Errorf("%s is not printable ASCII", what)
		}
	}
	if strings.Contains(s, "://") {
		return fmt.Errorf("%s holds a web address", what)
	}
	return nil
}

// File is a changed file's full new content, as context for the diff.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Request is one run. Whatever must not go to an AI provider (files that
// hold secrets) must have been taken out of Diff and Files before: the
// service sends them as they are.
type Request struct {
	Reviewer string `json:"reviewer"` // an id from Reviewers
	Kind     Kind   `json:"kind"`
	App      string `json:"app"`
	Base     string `json:"base"`   // the commit that is live
	Commit   string `json:"commit"` // the commit on offer
	Diff     string `json:"diff"`
	Files    []File `json:"files"`
}

// MaxFiles bounds Request.Files.
const MaxFiles = 2000

// HardInputLimit bounds the size of a request whatever the service's
// inputLimit is (which is at most this).
const HardInputLimit = 3_000_000

var (
	idRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ValidID reports whether s can be a reviewer's id.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidName reports whether s can be a reviewer's display name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Size is what counts against the input limit: the bytes of the diff and of
// every file's path and content.
func (r Request) Size() int {
	n := len(r.Diff)
	for _, f := range r.Files {
		n += len(f.Path) + len(f.Content)
	}
	return n
}

// Validate checks everything but the size. An empty diff is refused: a
// model asked about nothing would truthfully answer "no concerns".
func (r Request) Validate() error {
	switch {
	case !ValidID(r.Reviewer):
		return errors.New("bad reviewer id")
	case r.Kind != KindSecurity && r.Kind != KindSummary:
		return errors.New("bad kind")
	case !idRe.MatchString(r.App):
		return errors.New("bad app name")
	case !commitRe.MatchString(r.Base) || !commitRe.MatchString(r.Commit):
		return errors.New("base and commit must be full commit hashes")
	case r.Base == r.Commit:
		return errors.New("base and commit are the same")
	case strings.TrimSpace(r.Diff) == "":
		return errors.New("the diff is empty")
	case len(r.Files) > MaxFiles:
		return errors.New("too many files")
	}
	for _, f := range r.Files {
		if f.Path == "" || len(f.Path) > 4096 {
			return errors.New("bad file path")
		}
	}
	return nil
}

// Reviewer is one configured reviewer.
type Reviewer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Reviewers is what GET /v1/reviewers answers.
type Reviewers struct {
	Reviewers []Reviewer `json:"reviewers"`
	// Summarizer is the id of the reviewer that writes summaries, "" for
	// none.
	Summarizer string `json:"summarizer"`
}

func (r Reviewers) check() error {
	ids := map[string]bool{}
	for _, v := range r.Reviewers {
		if !ValidID(v.ID) || !ValidName(v.Name) || ids[v.ID] {
			return errors.New("bad list of reviewers")
		}
		ids[v.ID] = true
	}
	if r.Summarizer != "" && !ids[r.Summarizer] {
		return errors.New("the summarizer is not a reviewer")
	}
	return nil
}

// Reply is the body of a 200 answer to POST /v1/run. Exactly one of three
// shapes is valid (Outcome checks which).
type Reply struct {
	OK       bool       `json:"ok"`
	Code     Code       `json:"code,omitempty"`
	Summary  *string    `json:"summary,omitempty"`
	Findings *[]Finding `json:"findings,omitempty"`
}

// NewReply is the wire form of a checked Outcome.
func NewReply(o Outcome) Reply {
	if !o.Reviewed() {
		c := o.Code
		if !c.failure() {
			c = CodeBadReply
		}
		return Reply{Code: c}
	}
	if o.Kind == KindSummary {
		return Reply{OK: true, Summary: &o.Summary}
	}
	return Reply{OK: true, Findings: &o.Findings}
}

// Outcome is what a reply to a request of the given kind means. Anything
// but a valid answer is a failure, never an empty review.
func (r Reply) Outcome(k Kind) (Outcome, error) {
	if !r.OK {
		if !r.Code.failure() || r.Summary != nil || r.Findings != nil {
			return Failed(k, CodeBadReply), errors.New("the service sent a malformed failure")
		}
		return Failed(k, r.Code), fmt.Errorf("not reviewed: %s", r.Code)
	}
	o := Outcome{Kind: k, Code: CodeReviewed}
	switch {
	case r.Code != "":
		return Failed(k, CodeBadReply), errors.New("the service sent an answer with a failure code")
	case k == KindSecurity && r.Findings != nil && *r.Findings != nil && r.Summary == nil:
		o.Findings = *r.Findings
	case k == KindSummary && r.Summary != nil && r.Findings == nil:
		o.Summary = *r.Summary
	default:
		return Failed(k, CodeBadReply), errors.New("the service sent an answer of another shape than asked for")
	}
	if err := o.Check(); err != nil {
		return Failed(k, CodeBadReply), fmt.Errorf("the service sent an invalid answer: %w", err)
	}
	return o, nil
}

// compile-time check that Outcome round-trips through its own methods.
var _ json.Unmarshaler = (*Outcome)(nil)
