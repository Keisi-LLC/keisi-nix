package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/checks"
	"keisi.dev/keisi-nix/go/review"
)

// What is said about a review before anybody approves it: the fixed checks
// (package checks), and what the AI reviewers found (keisi-hub-review,
// through aireview/client). Both run in the background, once per review, and
// are kept beside it, each file bound to the review's fingerprint:
//
//	checks.json                the fixed checks' flags
//	asked.json                 which reviewers were asked, and what was kept
//	                           from them
//	run-<kind>-<reviewer>.json one reviewer's answer, and how often it was
//	                           asked
//
// They inform; nothing here ever stops an approval. What matters is that the
// absence of an answer never looks like an answer: a file that is missing,
// damaged or about another review, a run that failed or was cut short, all
// read as "not reviewed" (verdictOf), and only client.Outcome.NoConcerns
// says "no concerns".

const (
	runMaxAttempts = 3
	// askReviews is how many reviews' inputs are held at once, each at most
	// ReviewInputLimit bytes and once more per reviewer while it is sent.
	askReviews = 3
)

// Waits, variables for tests.
var (
	runWaits = []time.Duration{time.Minute, 10 * time.Minute} // before another try
	// notifyAfter: the operator is told a review is ready when the reviewers
	// are done, or after this long without them.
	notifyAfter = 20 * time.Minute
)

type checksFile struct {
	Version     int           `json:"version"`
	Fingerprint string        `json:"fingerprint"`
	Flags       []checks.Flag `json:"flags"`
}

// Why no reviewer was asked (askedFile.Skip).
const (
	skipNone     = "none"        // the service has no reviewers
	skipDown     = "unreachable" // the service could not be reached
	skipTooLarge = "too-large"   // the change alone is over the input limit
	skipNothing  = "nothing"     // nothing in the change may or can be sent
	skipInput    = "input"       // the request could not be made
)

type askedFile struct {
	Version     int                   `json:"version"`
	Fingerprint string                `json:"fingerprint"`
	Skip        string                `json:"skip"`
	Reviewers   []client.Reviewer     `json:"reviewers"`
	Summarizer  string                `json:"summarizer"`
	Withheld    []checks.WithheldFile `json:"withheld"`
	Hidden      []review.Text         `json:"hidden"`
	LeftOut     []review.LeftOut      `json:"leftOut"`
	Generated   []review.Text         `json:"generated"`
}

// unseen is how many files' change no reviewer was shown.
func (f *askedFile) unseen() int { return len(f.Withheld) + len(f.Generated) }

type runFile struct {
	Version     int             `json:"version"`
	Fingerprint string          `json:"fingerprint"`
	Kind        client.Kind     `json:"kind"`
	Reviewer    string          `json:"reviewer"`
	Attempts    int             `json:"attempts"` // without those that met a limit
	Outcome     *client.Outcome `json:"outcome"`  // null: not answered yet
}

// readBound reads one of these files strictly. os.ErrNotExist: there is
// none.
func (s *Server) readBound(m *reviewMeta, name string, v any, ok func() bool) error {
	path := filepath.Join(s.reviewDir(m.ID), name)
	if err := readJSONFile(path, 4<<20, v); err != nil {
		return err
	}
	if !ok() {
		return fmt.Errorf("%w: %s: bad values, or about another review", errCorrupt, path)
	}
	return nil
}

func (s *Server) loadChecks(m *reviewMeta) ([]checks.Flag, error) {
	var f checksFile
	err := s.readBound(m, "checks.json", &f, func() bool {
		if f.Version != 1 || f.Fingerprint != m.Fingerprint || f.Flags == nil {
			return false
		}
		for _, x := range f.Flags {
			if x.ID == "" || x.Title == "" || !printableLines(x.ID+x.Title) || x.Severity != checks.Look && x.Severity != checks.Notice {
				return false
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	return f.Flags, nil
}

func (s *Server) loadAsked(m *reviewMeta) (*askedFile, error) {
	var f askedFile
	err := s.readBound(m, "asked.json", &f, func() bool {
		switch f.Skip {
		case "":
			if len(f.Reviewers) == 0 {
				return false
			}
		case skipNone, skipDown:
		case skipTooLarge, skipNothing, skipInput:
			if len(f.Reviewers) == 0 {
				return false
			}
		default:
			return false
		}
		known := f.Summarizer == ""
		seen := map[string]bool{}
		for _, r := range f.Reviewers {
			if !client.ValidID(r.ID) || !client.ValidName(r.Name) || seen[r.ID] {
				return false
			}
			seen[r.ID] = true
			known = known || r.ID == f.Summarizer
		}
		return f.Version == 1 && f.Fingerprint == m.Fingerprint && known
	})
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func runName(kind client.Kind, reviewer string) string {
	return "run-" + string(kind) + "-" + reviewer + ".json"
}

// loadRun reads a reviewer's answer; nil if it was never asked.
func (s *Server) loadRun(m *reviewMeta, kind client.Kind, reviewer string) (*runFile, error) {
	var f runFile
	err := s.readBound(m, runName(kind, reviewer), &f, func() bool {
		return f.Version == 1 && f.Fingerprint == m.Fingerprint && f.Kind == kind && f.Reviewer == reviewer && (f.Attempts >= 1 || f.Attempts == 0 && f.limited()) &&
			(f.Outcome == nil || f.Outcome.Kind == kind && f.Outcome.Check() == nil)
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// again: a failure that may pass.
func again(c client.Code) bool {
	switch c {
	case client.CodeUnavailable, client.CodeTimeout, client.CodeBadReply, client.CodeLimit:
		return true
	}
	return false
}

// limited: the last answer was that the day's or the provider's limit is
// reached. That ends by itself, so it uses up no attempt and is never final:
// otherwise whoever uses up the limit decides that nobody looks.
func (f *runFile) limited() bool { return f.Outcome != nil && f.Outcome.Code == client.CodeLimit }

// final: the reviewer will not be asked again by itself.
func (f *runFile) final() bool {
	if f.limited() {
		return false
	}
	if f.Attempts >= runMaxAttempts {
		return true
	}
	return f.Outcome != nil && (f.Outcome.Reviewed() || !again(f.Outcome.Code))
}

// ---- running ------------------------------------------------------------------------

// reviewInBackground runs what a review still lacks, unless that is under
// way.
func (s *Server) reviewInBackground(id string) { s.startReview(id, false) }

// startReview is reviewInBackground; with again, whoever did not answer is
// asked from the start, however often they were.
func (s *Server) startReview(id string, again bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, on := s.runs[id]; on || s.closing {
		return
	}
	ctx, cancel := context.WithCancel(s.bgCtx)
	s.runs[id] = cancel
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.runs, id)
			s.mu.Unlock()
		}()
		if again {
			s.forgetUnanswered(id)
		}
		s.backgroundReview(ctx, id)
	}()
}

// stopRuns ends a superseded review's runs, at the AI service too.
func (s *Server) stopRuns(id string) {
	s.mu.Lock()
	cancel := s.runs[id]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) runsActive(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, on := s.runs[id]
	return on
}

// forgetUnanswered removes the record of every reviewer that gave no answer.
// If none did, also who was asked, so that a reviewer set up since is asked
// too. An answer stays, with what its reviewer was shown.
func (s *Server) forgetUnanswered(id string) {
	m, err := s.loadMeta(id)
	if err != nil {
		return
	}
	asked, err := s.loadAsked(m)
	answered := false
	names, _ := filepath.Glob(filepath.Join(s.reviewDir(id), "run-*.json"))
	if err == nil {
		keep := map[string]bool{}
		have := func(kind client.Kind, who string) {
			if f, err := s.loadRun(m, kind, who); err == nil && f != nil && f.Outcome != nil && f.Outcome.Reviewed() {
				keep[runName(kind, who)] = true
			}
		}
		for _, r := range asked.Reviewers {
			have(client.KindSecurity, r.ID)
		}
		if asked.Summarizer != "" {
			have(client.KindSummary, asked.Summarizer)
		}
		answered = len(keep) > 0
		names = slices.DeleteFunc(names, func(n string) bool { return keep[filepath.Base(n)] })
	}
	if !answered {
		names = append(names, filepath.Join(s.reviewDir(id), "asked.json"))
	}
	for _, n := range names {
		if err := os.Remove(n); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logf("keisi-hub: review %s: %v", id, err)
		}
	}
}

// postAsk is "Ask again".
func (s *Server) postAsk(w http.ResponseWriter, r *http.Request, sess *session) {
	id, ok := pathID(r)
	if !ok {
		s.textError(w, r, http.StatusNotFound, "There is no such review.")
		return
	}
	m, err := s.loadMeta(id)
	if err != nil {
		s.textError(w, r, http.StatusNotFound, "There is no such review.")
		return
	}
	if !s.canAsk(m, s.verdictOf(m)) {
		s.textError(w, r, http.StatusConflict, "There is nobody to ask again.")
		return
	}
	s.logf("keisi-hub: review %s: the operator asked the reviewers again", id)
	s.startReview(id, true)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// canAsk: a review can still be shipped, an AI reviewer's answer is missing,
// and it can be asked for again.
func (s *Server) canAsk(m *reviewMeta, v *verdict) bool {
	return s.reviewers != nil && m.Kind != reviewBack && v.Unanswered && !v.Running &&
		m.Superseded.IsZero() && !s.cellsMoved(m) && !s.reviewDeployed(m) && s.approvable(m) == nil
}

// resumeReviews goes on, after a start and every recheckReview, with the
// reviews that were not finished. Nobody waits for a tag's after a day.
func (s *Server) resumeReviews() {
	s.eachMeta(func(m *reviewMeta) {
		if m.Kind == reviewTag && s.now().Sub(m.Created) > 24*time.Hour {
			return
		}
		if m.Superseded.IsZero() && !s.reviewDeployed(m) && s.approvable(m) == nil {
			s.reviewInBackground(m.ID)
		}
	})
}

// sleep waits, false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) backgroundReview(ctx context.Context, id string) {
	m, err := s.loadMeta(id)
	if err != nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); s.runOpinions(ctx, m) }()
	wait := time.NewTimer(notifyAfter - s.now().Sub(m.Created))
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
		s.tellReady(ctx, id, true)
		<-done
	}
	if ctx.Err() == nil {
		s.tellReady(ctx, id, false)
	}
}

// runOpinions runs the fixed checks and asks every reviewer that has not
// answered yet.
func (s *Server) runOpinions(ctx context.Context, m *reviewMeta) {
	_, cerr := s.loadChecks(m)
	needChecks := cerr != nil
	// Going back needs no AI: the build was live there before. The checks do
	// run: a migration since then is what makes going back hurt.
	ask := s.reviewers != nil && m.Kind != reviewBack
	var asked *askedFile
	if ask {
		var err error
		asked, err = s.loadAsked(m)
		if err == nil && asked.Skip == skipDown {
			asked = nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			// Who was asked is not known, so neither is who answered.
			s.problemOnce("asked "+m.ID, "review %s: what the AI reviewers were asked is damaged; they count as not heard (%v)", m.ID, err)
			ask = false
		}
		if asked != nil && !s.openRuns(m, asked) {
			ask = false
		}
	}
	if !needChecks && !ask {
		return
	}
	var who client.Reviewers
	down := false
	if ask {
		if asked != nil {
			who = client.Reviewers{Reviewers: asked.Reviewers, Summarizer: asked.Summarizer}
		} else {
			who, down = s.listReviewers(ctx)
		}
	}
	// What is held from here on is bounded: at most askReviews inputs.
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-ctx.Done():
		return
	}
	in := s.opinionInput(ctx, m, needChecks, ask, who, down)
	if in == nil {
		return
	}
	var wg sync.WaitGroup
	start := func(kind client.Kind, reviewer string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := *in
			r.Kind, r.Reviewer = kind, reviewer
			s.askReviewer(ctx, m, r)
		}()
	}
	for _, r := range who.Reviewers {
		start(client.KindSecurity, r.ID)
	}
	if who.Summarizer != "" {
		start(client.KindSummary, who.Summarizer)
	}
	wg.Wait()
}

// openRuns: somebody who was asked may still answer.
func (s *Server) openRuns(m *reviewMeta, a *askedFile) bool {
	if a.Skip != "" {
		return false
	}
	open := func(kind client.Kind, id string) bool {
		r, err := s.loadRun(m, kind, id)
		return err == nil && (r == nil || !r.final())
	}
	for _, r := range a.Reviewers {
		if open(client.KindSecurity, r.ID) {
			return true
		}
	}
	return a.Summarizer != "" && open(client.KindSummary, a.Summarizer)
}

func (s *Server) listReviewers(ctx context.Context) (who client.Reviewers, down bool) {
	for i := 0; ; i++ {
		who, err := s.reviewers.Reviewers(ctx)
		if err == nil {
			return who, false
		}
		s.logf("keisi-hub: the AI review service cannot be asked: %v", err)
		if i >= len(runWaits) || !sleep(ctx, runWaits[i]) {
			return client.Reviewers{}, true
		}
	}
}

// opinionInput does the part that needs the whole review in memory, one
// review at a time: the fixed checks, and the request for the reviewers (nil
// if they are not to be asked).
func (s *Server) opinionInput(ctx context.Context, m *reviewMeta, needChecks, ask bool, who client.Reviewers, down bool) *client.Request {
	s.heavy.Lock()
	defer s.heavy.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	lr, err := s.loadReview(m.ID)
	if err != nil {
		s.problemOnce("opinions "+m.ID, "review %s is damaged: nothing about it was checked (%v)", m.ID, err)
		return nil
	}
	fs, err := s.rev.ChangedFiles(ctx, lr.rv, review.FileOptions{})
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		// The checks then work from the diff alone, and say so.
		s.logf("keisi-hub: review %s: the changed files could not be read: %v", m.ID, err)
		fs = nil
	}
	save := func(name string, v any) bool {
		if err := writeJSONFile(filepath.Join(s.reviewDir(m.ID), name), v); err != nil {
			s.logf("keisi-hub: review %s: cannot save %s: %v", m.ID, name, err)
			return false
		}
		return true
	}
	if needChecks {
		c := s.cfg.Apps[m.App].Checks
		p, err := checks.CompilePatterns(c.Paths, c.Words)
		if err != nil {
			s.logf("keisi-hub: %v", err) // checked when the configuration was read
			return nil
		}
		save("checks.json", &checksFile{Version: 1, Fingerprint: m.Fingerprint, Flags: checks.Run(checks.Input{Review: lr.rv, Files: fs, Patterns: p})})
	}
	if !ask {
		return nil
	}
	f := &askedFile{Version: 1, Fingerprint: m.Fingerprint, Reviewers: who.Reviewers, Summarizer: who.Summarizer}
	in, err := checks.ReviewInput(lr.rv, fs, s.cfg.ReviewInputLimit)
	var req *client.Request
	switch {
	case down:
		f.Skip = skipDown
	case len(who.Reviewers) == 0:
		f.Skip = skipNone
	case err != nil:
		s.logf("keisi-hub: review %s: %v", m.ID, err)
		f.Skip = skipInput
	default:
		f.Withheld, f.Hidden, f.LeftOut, f.Generated = in.Withheld, in.Hidden, in.LeftOut, in.Generated
		req = &client.Request{Kind: client.KindSecurity, Reviewer: who.Reviewers[0].ID, App: m.App, Base: lr.rv.Base, Commit: lr.rv.Commit,
			Diff: in.Diff, Files: []client.File{}}
		for _, x := range in.Files {
			req.Files = append(req.Files, client.File{Path: x.Path, Content: x.Content})
		}
		switch {
		case in.Shown == 0:
			f.Skip, req = skipNothing, nil
		case len(in.Diff) > s.cfg.ReviewInputLimit:
			f.Skip, req = skipTooLarge, nil
		default:
			// Somebody may have answered already, about an input in which other
			// files were missing: what one of them did not see stays said.
			if old, err := s.loadAsked(m); err == nil && old.Skip == "" {
				f.Withheld = union(old.Withheld, f.Withheld)
				f.Hidden = union(old.Hidden, f.Hidden)
				f.LeftOut = union(old.LeftOut, f.LeftOut)
				f.Generated = union(old.Generated, f.Generated)
			}
			if err := req.Validate(); err != nil {
				s.logf("keisi-hub: review %s: %v", m.ID, err)
				f.Skip, req = skipInput, nil
			}
		}
	}
	if !save("asked.json", f) {
		return nil // who was asked must be on record before anybody is
	}
	return req
}

func union[T comparable](a, b []T) []T {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// askReviewer asks one reviewer until it answers, at most runMaxAttempts
// times, counted on disk before each: a hub that keeps restarting does not
// keep asking. A limit is not counted: after the same waits it is over for
// now, and resumeReviews comes back to it every hour.
func (s *Server) askReviewer(ctx context.Context, m *reviewMeta, req client.Request) {
	f, err := s.loadRun(m, req.Kind, req.Reviewer)
	if err != nil {
		s.problemOnce("run "+m.ID+req.Reviewer+string(req.Kind), "review %s: an AI reviewer's answer is damaged; it counts as not heard (%v)", m.ID, err)
		return
	}
	if f == nil {
		f = &runFile{Version: 1, Fingerprint: m.Fingerprint, Kind: req.Kind, Reviewer: req.Reviewer}
	}
	save := func() bool {
		if err := writeJSONFile(filepath.Join(s.reviewDir(m.ID), runName(req.Kind, req.Reviewer)), f); err != nil {
			s.logf("keisi-hub: review %s: cannot save an answer: %v", m.ID, err)
			return false
		}
		return true
	}
	for try := 0; !f.final(); try++ {
		if try > len(runWaits) || try > 0 && !sleep(ctx, runWaits[try-1]) {
			return
		}
		f.Attempts++
		f.Outcome = nil
		if !save() {
			return
		}
		o, err := s.reviewers.Run(ctx, req)
		if ctx.Err() != nil {
			return // stopping, or superseded: no answer
		}
		if err != nil {
			s.logf("keisi-hub: review %s: %s (%s): %v", m.ID, req.Reviewer, req.Kind, err)
		}
		f.Outcome = &o
		if f.limited() {
			f.Attempts--
		}
		if !save() {
			return
		}
	}
}

// ---- what it adds up to ----------------------------------------------------------------

// rowState is how a reviewer's line reads.
type rowState int

const (
	rowNot        rowState = iota // not reviewed: Why
	rowRunning                    // may still answer
	rowNoConcerns                 // said so, explicitly
	rowConcerns                   // N of them
)

type reviewerRow struct {
	Name  string
	State rowState
	N     int
	Why   string
	// Unseen is how many files' change the reviewer was not shown: its answer
	// does not cover them.
	Unseen int
}

// flagRow is one flag on the review page. Everything in it may be repo text
// or a model's: text pages only.
type flagRow struct {
	Look  bool // worth a look; else a notice
	rank  int
	Title string
	Why   string
	Where string
	Files []string
	By    string
}

// verdict is everything that was said about a review. The numbers are the
// only part that goes on a page with a script or in a notification.
type verdict struct {
	Flags   []flagRow
	Rows    []reviewerRow
	Missing []string // whose opinion is missing
	// Unanswered: an AI reviewer gave no answer, so it can be asked again.
	Unanswered bool
	Running    bool
	Summary    string
	// NoSummary is why there is none.
	NoSummary string
	// Unseen are the files whose whole content the reviewers did not get.
	Unseen []string
}

// notReviewed words a run that gave no answer.
func notReviewed(c client.Code) string {
	switch c {
	case client.CodeUnavailable:
		return "it can't be reached"
	case client.CodeRefused:
		return "it declined"
	case client.CodeLimit:
		return "the limit was reached"
	case client.CodeTooLarge:
		return "too large"
	case client.CodeBadReply:
		return "its answer was incomplete"
	case client.CodeAuth:
		return "its key was not accepted"
	case client.CodeTimeout:
		return "no answer in time"
	}
	return "no answer"
}

func skipWord(skip string) string {
	switch skip {
	case skipNone:
		return "none are set up"
	case skipDown:
		return "the review service can't be reached"
	case skipTooLarge:
		return "too large"
	case skipNothing:
		return "there is nothing it may be shown"
	}
	return "the request could not be made"
}

const (
	aiReviewers = "AI reviewers"
	noReviewers = "no AI reviewer is set up"
	noKey       = "no key set up"
)

// verdictOf reads what was said about a review.
func (s *Server) verdictOf(m *reviewMeta) *verdict { return s.verdictWhile(m, s.runsActive(m.ID)) }

// verdictWhile is verdictOf for somebody who knows whether the reviewers are
// still at it (active).
func (s *Server) verdictWhile(m *reviewMeta, active bool) *verdict {
	v := &verdict{}
	if m.Kind == reviewTag && !s.triesBuilds(m.Target) {
		s.tagFlags(v, m)
	}

	// The fixed checks.
	row := reviewerRow{Name: "Fixed checks"}
	flags, err := s.loadChecks(m)
	switch {
	case err == nil && len(flags) == 0:
		row.State = rowNoConcerns
	case err == nil:
		row.State, row.N = rowConcerns, len(flags)
		for _, f := range flags {
			fr := flagRow{Look: f.Severity == checks.Look, rank: 3, Title: f.Title, Why: string(f.Detail), By: "Fixed check"}
			for _, n := range f.Files {
				if !strings.Contains(fr.Why, string(n)) { // most say it themselves
					fr.Files = append(fr.Files, string(n))
				}
			}
			if fr.Look {
				fr.rank = 1
			}
			v.Flags = append(v.Flags, fr)
		}
	case active:
		row.State, v.Running = rowRunning, true
	case errors.Is(err, os.ErrNotExist):
		row.Why = "they did not run"
	default:
		row.Why = "the result was damaged on the hub"
	}
	if row.State == rowNot {
		v.Missing = append(v.Missing, "the fixed checks")
	}
	checksRow := row

	asked, err := s.loadAsked(m)
	switch {
	case m.Kind == reviewBack:
		v.Rows = append(v.Rows, reviewerRow{Name: aiReviewers, Why: "not needed to go back"})
		v.NoSummary = "this release was live before"
	case err == nil && asked.Skip == "":
		s.heard(v, m, asked, active)
		unseen(v, asked)
		v.Unanswered = slices.ContainsFunc(v.Rows, func(r reviewerRow) bool { return r.State == rowNot })
		s.withoutKey(v, asked.Reviewers)
	case err == nil && asked.Skip == skipNone, s.reviewers == nil && errors.Is(err, os.ErrNotExist):
		if len(s.cfg.ReviewExpected) == 0 {
			v.Rows = append(v.Rows, reviewerRow{Name: aiReviewers, Why: skipWord(skipNone)})
		}
		s.withoutKey(v, nil)
		v.Unanswered, v.NoSummary = true, noReviewers
	case err == nil && asked.Skip != skipDown:
		why := skipWord(asked.Skip)
		for _, r := range asked.Reviewers {
			v.Rows = append(v.Rows, reviewerRow{Name: r.Name, Why: why})
			v.Missing = append(v.Missing, r.Name+"'s review")
		}
		v.Unanswered, v.NoSummary = true, why
		unseen(v, asked)
		s.withoutKey(v, asked.Reviewers)
	case active && (err == nil || errors.Is(err, os.ErrNotExist)):
		for _, n := range s.reviewerNames() {
			v.Rows = append(v.Rows, reviewerRow{Name: n, State: rowRunning})
		}
		v.Running, v.NoSummary = true, "still being written"
	default:
		why := "they were not asked"
		switch {
		case err == nil:
			why = skipWord(skipDown)
		case !errors.Is(err, os.ErrNotExist):
			why = "the result was damaged on the hub"
		}
		for _, n := range s.reviewerNames() {
			v.Rows = append(v.Rows, reviewerRow{Name: n, Why: why})
			if n == aiReviewers {
				v.Missing = append(v.Missing, "the AI reviewers")
			} else {
				v.Missing = append(v.Missing, n+"'s review")
			}
		}
		v.Unanswered, v.NoSummary = true, why
	}
	v.Rows = append(v.Rows, checksRow)
	sortFlags(v.Flags)
	return v
}

// reviewerNames is whom to list while it isn't known who could be asked: the
// expected reviewers, or all of them in one line.
func (s *Server) reviewerNames() []string {
	if len(s.cfg.ReviewExpected) > 0 {
		return s.cfg.ReviewExpected
	}
	return []string{aiReviewers}
}

// withoutKey lists the expected reviewers that are not among those who could
// be asked, as missing. Asking again does not help them, a key does.
func (s *Server) withoutKey(v *verdict, have []client.Reviewer) {
	for _, n := range s.cfg.ReviewExpected {
		if !slices.ContainsFunc(have, func(r client.Reviewer) bool { return r.Name == n }) {
			v.Rows = append(v.Rows, reviewerRow{Name: n, Why: noKey})
			v.Missing = append(v.Missing, n+"'s review")
		}
	}
}

// tagFlags says what stands between a tag and real users. An automatic app's
// build was merged and has run before it is offered; a tag can be put on
// anything.
func (s *Server) tagFlags(v *verdict, m *reviewMeta) {
	add := func(title, why string) {
		v.Flags = append(v.Flags, flagRow{Look: true, Title: title, Why: why, By: "keisi-hub"})
	}
	switch m.OnBranch {
	case onBranchYes:
	case onBranchNo:
		add("This version was never merged", "Its code is not in the repository's main branch. Ship it only if you know why.")
	default:
		add("It isn't known whether this version was merged", "GitHub could not be asked whether its code is in the repository's main branch.")
	}
	if t := s.notTried(m.App, m.Commit); len(t) > 0 {
		add("This version isn't what runs on "+strings.Join(t, " or "), "So what you tried there is not what would be shipped.")
	}
}

// heard adds what the asked reviewers answered.
func (s *Server) heard(v *verdict, m *reviewMeta, asked *askedFile, active bool) {
	// state of one run: nil outcome unless it is a complete answer.
	run := func(kind client.Kind, id string) (*client.Outcome, rowState, string) {
		f, err := s.loadRun(m, kind, id)
		switch {
		case err != nil:
			return nil, rowNot, "its answer was damaged on the hub"
		case f != nil && f.Outcome != nil && f.Outcome.Reviewed():
			return f.Outcome, rowConcerns, ""
		case active && (f == nil || !f.final() || f.Outcome == nil):
			return nil, rowRunning, ""
		case f != nil && f.Outcome != nil:
			return nil, rowNot, notReviewed(f.Outcome.Code)
		}
		return nil, rowNot, "it did not finish"
	}
	for _, r := range asked.Reviewers {
		row := reviewerRow{Name: r.Name, Unseen: asked.unseen()}
		var o *client.Outcome
		o, row.State, row.Why = run(client.KindSecurity, r.ID)
		switch {
		case o != nil && o.NoConcerns():
			row.State = rowNoConcerns
		case o != nil && len(o.Findings) > 0:
			row.N = len(o.Findings)
			for _, f := range o.Findings {
				fr := flagRow{Look: f.Severity != client.Low, Title: f.Title, Why: f.Why, Where: f.File, By: "Raised by " + r.Name}
				if f.File != "" && f.Line > 0 {
					fr.Where += ", line " + strconv.Itoa(f.Line)
				}
				fr.rank = map[client.Severity]int{client.High: 0, client.Medium: 1}[f.Severity]
				if f.Severity == client.Low {
					fr.rank = 2
				}
				v.Flags = append(v.Flags, fr)
			}
		case o != nil:
			row.State, row.Why = rowNot, "no answer" // cannot happen: Reviewed without either
		}
		switch row.State {
		case rowRunning:
			v.Running = true
		case rowNot:
			v.Missing = append(v.Missing, r.Name+"'s review")
		}
		v.Rows = append(v.Rows, row)
	}
	// Whoever answered did not answer for these.
	if n := asked.unseen(); n > 0 && slices.ContainsFunc(v.Rows, func(r reviewerRow) bool { return r.State > rowRunning }) {
		v.Missing = append(v.Missing, "an AI review of "+count(n, "file", "files"))
	}
	if asked.Summarizer == "" {
		v.NoSummary = "nobody is set up to write one"
	} else if o, st, why := run(client.KindSummary, asked.Summarizer); o != nil {
		v.Summary = o.Summary
	} else if st == rowRunning {
		v.Running, v.NoSummary = true, "still being written"
	} else {
		v.NoSummary = why
	}
}

// unseen adds what no reviewer saw, as flags of their own: "no concerns" does
// not cover it.
func unseen(v *verdict, asked *askedFile) {
	if n := len(asked.Withheld); n > 0 {
		f := flagRow{Look: true, rank: 1, Title: count(n, "file was", "files were") + " not shown to the AI reviewers", By: "keisi-hub",
			Why: "They look like they hold a password or key, so they were not sent. Nobody but the fixed checks looked at them."}
		for _, w := range asked.Withheld {
			f.Files = append(f.Files, string(w.Name))
		}
		v.Flags = append(v.Flags, f)
	}
	if n := len(asked.Generated); n > 0 {
		f := flagRow{Look: true, rank: 1, Title: count(n, "generated file was", "generated files were") + " not shown to the AI reviewers", By: "keisi-hub",
			Why: "The change is too large with them. A tool should have made them from files that were shown, but nobody checked that it did."}
		for _, g := range asked.Generated {
			f.Files = append(f.Files, string(g))
		}
		v.Flags = append(v.Flags, f)
	}
	if n := len(asked.Hidden); n > 0 {
		f := flagRow{rank: 2, Title: "What looks like a password or key was blanked out for the AI reviewers", By: "keisi-hub",
			Why: "They saw the code around it, in " + count(n, "file", "files") + "."}
		for _, h := range asked.Hidden {
			f.Files = append(f.Files, string(h))
		}
		v.Flags = append(v.Flags, f)
	}
	for _, l := range asked.LeftOut {
		why := map[review.LeftReason]string{review.LeftBinary: "not text", review.LeftTooLarge: "too large", review.LeftTotal: "too much in all",
			review.LeftTooMany: "too many files", review.LeftNotAFile: "a link or submodule"}[l.Reason]
		v.Unseen = append(v.Unseen, string(l.Name)+" ("+why+")")
	}
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// tellReady sends the one notification of a production review: its app, how
// many flags, how many opinions are missing. Nothing a repo, a model or a
// server said is in it. active: the reviewers are still at it.
func (s *Server) tellReady(ctx context.Context, id string, active bool) {
	mu := s.reviewLock(id)
	mu.Lock()
	m, err := s.loadMeta(id)
	if err != nil || m.Kind != reviewCandidate || m.Notified || !m.Superseded.IsZero() || s.reviewDeployed(m) {
		mu.Unlock()
		return
	}
	m.Notified = true
	err = s.saveMeta(m) // first: rather no notification than one every few minutes
	mu.Unlock()
	if err != nil {
		s.logf("keisi-hub: review %s: cannot save: %v", id, err)
		return
	}
	if s.wasLive(m) {
		return // production was put back from this very build: no news
	}
	v := s.verdictWhile(m, active)
	// "No flags" alone only if everybody answered, for everything.
	var say []string
	if n := len(v.Flags); n > 0 {
		say = append(say, count(n, "flag", "flags"))
	}
	if n := len(v.Missing); n > 0 {
		say = append(say, count(n, "review", "reviews")+" missing")
	}
	body := "Tap to look at it."
	if v.Running {
		say = append(say, "not fully reviewed yet")
		body = "Not every reviewer is done yet. Tap to look at it."
	}
	if len(say) == 0 {
		say = []string{"no flags"}
	}
	s.pushAll(ctx, m.App+" is ready for production: "+strings.Join(say, ", "), body, "/review/"+id)
}

// wasLive: the review's commit was live on its target before.
func (s *Server) wasLive(m *reviewMeta) bool {
	rows, _, err := s.readHistory()
	if err != nil {
		return false
	}
	for i := range rows {
		if rows[i].App == m.App && rows[i].Target == m.Target && rows[i].Commit == m.Commit && !rows[i].Unconfirmed {
			return true
		}
	}
	return false
}
