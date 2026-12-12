package hub

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/review"
)

// What an automatic app's other targets ("production") may be approved for:
//
//   - the one build that is live on the automatic target right now, if it is
//     not what is live in production (a review of kind reviewCandidate, which
//     the hub makes by itself: candidateStep);
//   - going back to a release that was confirmed live there before
//     (reviewBack, from the history page).
//
// The hub decides both from what the servers say and from its own history;
// the browser names an app and a target, or a history entry, and nothing
// else. At prepare everything is asked again (stillOffered), and the binary
// must be, by its SHA-256, the one the automatic target says it runs, or the
// one the hub sent when the release was live before.

// candidate is what the hub knows about one (app, target) of an automatic
// app, in memory: the pair of commits it last looked at, and the review of
// it or why there is none.
type candidate struct {
	Commit, Base string // "": nothing to offer
	Review       string
	Code, Msg    string // a refusal: no review
	Making       bool
	Next         time.Time // of another try, or (Review) another look at what is missing
	Tries        int
}

// recheckReview: how often a review on offer is looked at for opinions that
// are still missing.
const recheckReview = time.Hour

type candidates struct {
	step sync.Mutex // one candidateStep at a time
	mu   sync.Mutex
	m    map[string]candidate // "<app> <target>"
	kick chan struct{}
}

func (c *candidates) get(app, target string) candidate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[app+" "+target]
}

func (c *candidates) set(app, target string, v candidate) {
	c.mu.Lock()
	c.m[app+" "+target] = v
	c.mu.Unlock()
}

func (s *Server) kickCandidates() {
	select {
	case s.cands.kick <- struct{}{}:
	default:
	}
}

// automatic is the app's automatic configuration, nil if it ships tags.
func (s *Server) automatic(app string) *AutomaticConfig { return s.cfg.Apps[app].Automatic }

// otherTargets are an automatic app's targets that need an approval.
func (s *Server) otherTargets(app string) []string {
	var out []string
	a := s.cfg.Apps[app]
	for _, t := range a.Targets {
		if a.Automatic != nil && t != a.Automatic.Target {
			out = append(out, t)
		}
	}
	return out
}

// triesBuilds: target is where builds are tried first, some app's automatic
// target, not a place with real users.
func (s *Server) triesBuilds(target string) bool {
	for _, a := range s.cfg.Apps {
		if a.Automatic != nil && a.Automatic.Target == target {
			return true
		}
	}
	return false
}

// notTried are the places app's builds are tried on where commit is not what
// runs, as far as the hub knows; nil if it runs on one of them, or there is
// none.
func (s *Server) notTried(app, commit string) []string {
	var out []string
	for _, t := range s.cfg.Apps[app].Targets {
		if !s.triesBuilds(t) {
			continue
		}
		if c, ok := s.dash.freshCell(app, t); ok && c.Commit == commit {
			return nil
		}
		out = append(out, t)
	}
	return out
}

// candidateLoop keeps the production reviews up to date until ctx ends. It
// is woken after every look at the servers and after every deploy.
func (s *Server) candidateLoop(ctx context.Context) {
	s.resumeReviews()
	resumed := s.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.cands.kick:
		}
		if s.now().Sub(resumed) >= recheckReview {
			resumed = s.now()
			s.resumeReviews()
		}
		for app := range s.auto {
			for _, t := range s.otherTargets(app) {
				s.candidateStep(ctx, app, t)
			}
		}
	}
}

// candidateStep makes the review of what production could be shipped now, if
// there is none yet, and supersedes every other one.
func (s *Server) candidateStep(ctx context.Context, app, target string) {
	s.cands.step.Lock()
	defer s.cands.step.Unlock()
	auto := s.automatic(app)
	home, ok1 := s.dash.freshCell(app, auto.Target)
	prod, ok2 := s.dash.freshCell(app, target)
	if !ok1 || !ok2 {
		return // not known now: what is there stays, and prepare asks again
	}
	if _, busy := s.appTargetBusy(app, target); busy {
		return
	}
	s.supersede(app, target, home.Commit, prod.Commit)
	if home.Commit == prod.Commit {
		s.cands.set(app, target, candidate{})
		return
	}
	now := s.now()
	c := s.cands.get(app, target)
	if c.Commit != home.Commit || c.Base != prod.Commit {
		c = candidate{Commit: home.Commit, Base: prod.Commit}
	}
	if c.Review != "" {
		if m, err := s.loadMeta(c.Review); err == nil && m.Superseded.IsZero() {
			// What is missing is asked for again now and then (the AI service
			// was down); what was answered, or asked often enough, is not.
			if !now.Before(c.Next) {
				c.Next = now.Add(recheckReview)
				s.cands.set(app, target, c)
				s.reviewInBackground(c.Review)
			}
			return
		}
		c = candidate{Commit: c.Commit, Base: c.Base} // gone, or over: look again now
	}
	if now.Before(c.Next) {
		return
	}
	c.Making = true
	s.cands.set(app, target, c)
	c.Making = false
	// What prepare would refuse whatever the review says is not offered.
	id, code, msg, passing := "", "", "", true
	if _, prob := s.installed(ctx, app, auto.Target, liveOf(home)); prob != nil {
		code, msg = prob.code, prob.msg
	} else if id = s.openCandidate(app, target, home.Commit, prod.Commit); id == "" {
		id, code, msg, passing = s.makeCandidate(ctx, app, target, home, prod)
	}
	if ctx.Err() != nil {
		return
	}
	if id != "" {
		s.cands.set(app, target, candidate{Commit: c.Commit, Base: c.Base, Review: id, Next: now.Add(recheckReview)})
		s.reviewInBackground(id)
		return
	}
	c.Code, c.Msg = code, msg
	c.Tries++
	c.Next = now.Add(time.Hour) // the same answer until something changes, as good as certainly
	if passing {
		c.Next = now.Add(autoBackoff(c.Tries))
	}
	s.cands.set(app, target, c)
	s.logf("keisi-hub: %s %s cannot be offered for %s (%s)", app, home.Tag, target, code)
}

// liveOf is a fresh cell as the review package takes it.
func liveOf(c cellState) review.LiveState {
	return review.LiveState{Kind: review.LiveCommit, Commit: c.Commit, Tag: c.Tag, When: c.When}
}

// makeCandidate reviews home's live build against prod's. passing: the
// refusal is trouble that may pass, worth another try soon.
func (s *Server) makeCandidate(ctx context.Context, app, target string, home, prod cellState) (id, code, msg string, passing bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	b := review.Build{Commit: home.Commit, Label: home.Tag}
	if review.IsBranchLabel(home.Tag) {
		b.Branch = s.automatic(app).Branch
	}
	s.heavy.Lock()
	defer s.heavy.Unlock()
	rv, err := s.rev.PlanCommit(ctx, app, target, b, liveOf(prod), review.PlanOptions{AllowLarge: s.cfg.AllowLarge, MaxDiffLines: review.PageMaxLines})
	if err != nil {
		code, msg = refusalText(err, target)
		var rf *review.Refusal
		if errors.As(err, &rf) && rf.Code == review.CodeNotAhead {
			msg = home.Target + " runs a build that isn't newer than what is live on " + target + ". There is nothing to ship until " + home.Target + " has a newer one."
		}
		return "", code, msg, !errors.As(err, &rf) || rf.Err != nil
	}
	if code, msg := diffRefusal(rv); code != "" {
		return "", code, msg, false
	}
	m := &reviewMeta{Kind: reviewCandidate, Home: home.Target, HomeWhen: home.When}
	if id, err = s.storeReview(rv, m); err != nil {
		if errors.Is(err, errReviewTooLarge) {
			return "", "too-large", tooLargeText(), false
		}
		s.logf("keisi-hub: cannot store a review: %v", err)
		return "", "internal", "The review could not be saved on the hub.", true
	}
	s.logf("keisi-hub: review %s: %s %s is ready to look at for %s (live there: %s)", id, app, home.Tag, target, prod.Commit)
	return id, "", "", false
}

func tooLargeText() string {
	return "This review is larger than the hub stores (" + strconv.Itoa(maxReviewFile>>20) + " MiB): too large for the hub; use keisi-ship."
}

// refusalText is why a review could not be made, for a text page.
func refusalText(err error, target string) (code, msg string) {
	var rf *review.Refusal
	switch {
	case errors.As(err, &rf):
		return string(rf.Code), rf.Msg
	case errors.Is(err, ErrRemote):
		return "unreachable", target + " could not be asked what is live (ssh failed). Nothing was reviewed."
	}
	return "error", "The review could not be made: " + string(review.Scrub([]byte(err.Error()), "", false))
}

// eachMeta calls f for every review whose meta.json reads.
func (s *Server) eachMeta(f func(m *reviewMeta)) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "reviews"))
	if err != nil {
		return
	}
	for _, e := range ents {
		if m, err := s.loadMeta(e.Name()); err == nil {
			f(m)
		}
	}
}

// openCandidate is the review of exactly this offer, if there is one that
// reads back whole.
func (s *Server) openCandidate(app, target, commit, base string) string {
	found := ""
	s.eachMeta(func(m *reviewMeta) {
		if found != "" || m.Kind != reviewCandidate || m.App != app || m.Target != target || m.Commit != commit || m.Base != base ||
			!m.Superseded.IsZero() || s.reviewDeployed(m) {
			return
		}
		s.heavy.Lock()
		_, err := s.loadReview(m.ID)
		s.heavy.Unlock()
		if err != nil {
			s.problemOnce("review "+m.ID, "review %s is damaged and was skipped; a new review was made instead (%v)", m.ID, err)
			return
		}
		found = m.ID
	})
	return found
}

// supersede ends every review of (app, target) that is not of commit on top
// of base any more: it can't be approved, and its AI runs are stopped. One
// that was shipped is history, not superseded.
func (s *Server) supersede(app, target, commit, base string) {
	s.eachMeta(func(m *reviewMeta) {
		if m.App != app || m.Target != target || m.Kind == reviewTag || !m.Superseded.IsZero() ||
			m.Base == base && (m.Kind == reviewBack || m.Commit == commit) || s.reviewDeployed(m) {
			return
		}
		mu := s.reviewLock(m.ID)
		mu.Lock()
		defer mu.Unlock()
		m, err := s.loadMeta(m.ID)
		if err != nil {
			return
		}
		m.Superseded = s.now().UTC()
		if err := s.saveMeta(m); err != nil {
			s.logf("keisi-hub: review %s: cannot save: %v", m.ID, err)
		}
		s.stopRuns(m.ID)
		s.logf("keisi-hub: review %s is superseded", m.ID)
	})
}

// currentCandidate: the review is one production may still be shipped from,
// so it is kept however old it is.
func (s *Server) currentCandidate(m *reviewMeta) bool {
	return m.Kind == reviewCandidate && m.Superseded.IsZero() && !s.reviewDeployed(m)
}

// sentBuild is the SHA-256 of the binary the hub itself sent to target and
// that is live there as commit since when. false: what is live there is not
// known to be the hub's (keisi-ship shipped it, perhaps the same commit
// again).
func (s *Server) sentBuild(app, target, commit, when string) (string, bool) {
	t, err := time.Parse(time.RFC3339, when)
	if err != nil {
		return "", false
	}
	rows, _, err := s.readHistory()
	if err != nil {
		return "", false
	}
	for i := range rows {
		h := &rows[i]
		if h.App != app || h.Target != target {
			continue
		}
		// Newest first: only the hub's last deploy there can be what is live.
		// The server writes its record during the job; the two clocks may
		// differ a little.
		if d := h.Time.Sub(t); h.Commit == commit && d < 15*time.Minute && d > -15*time.Minute {
			return h.SHA256, true
		}
		return "", false
	}
	return "", false
}

// offerProblem is a refusal of prepare: a code for the script, a message for
// the review page. superseded: the review is over.
type offerProblem struct {
	code, msg  string
	superseded bool
}

// approvable refuses what no approval may be made for, by the configuration
// alone: an automatic app's automatic target, a review from before the app
// was automatic, or one from when it was.
func (s *Server) approvable(m *reviewMeta) *offerProblem {
	a, ok := s.cfg.Apps[m.App]
	auto := a.Automatic
	switch {
	case !ok || !contains(a.Targets, m.Target):
		return &offerProblem{code: "config", msg: m.App + " does not ship to " + m.Target + " in this hub's configuration any more."}
	case auto == nil && m.Kind != reviewTag, auto != nil && m.Kind == reviewTag:
		return &offerProblem{code: "config", msg: "The way " + m.App + " ships was changed in this hub's configuration since this review. Go back to the dashboard."}
	case auto != nil && m.Target == auto.Target:
		return &offerProblem{code: "config", msg: m.Target + " gets new builds of " + m.App + " automatically; nothing is approved for it."}
	}
	return nil
}

// askTrouble is why a server did not say what it runs.
func askTrouble(home string, err error) *offerProblem {
	switch {
	case errors.Is(err, ErrRemote):
		return &offerProblem{code: "unreachable", msg: home + " can't be reached, so it can't say which build it runs. Only the build that runs there can be shipped. Try again when it can be reached."}
	case errors.Is(err, ErrOldServer):
		return &offerProblem{code: "old-server", msg: home + " needs an update first: it can't say yet exactly which build it runs. Update that server, then try again."}
	}
	return &offerProblem{code: "bad-reply", msg: home + " gave an unexpected answer when asked which build it runs. Look at that server."}
}

// installed asks the automatic target exactly which binary it runs, and
// returns its SHA-256. It must be the build that live, the same server's
// answer to `live`, names; and the one the hub sent there, if the hub knows
// what it sent. Without a clear answer there is nothing to ship: the same
// commit can be built twice, and only one of the two was tried.
func (s *Server) installed(ctx context.Context, app, home string, live review.LiveState) (string, *offerProblem) {
	refuse := func(code, msg string) (string, *offerProblem) { return "", &offerProblem{code: code, msg: msg} }
	build, sha, err := askBuild(ctx, s.remote, home, app)
	switch {
	case err != nil:
		return "", askTrouble(home, err)
	case live.Kind != review.LiveCommit || build.Kind != review.LiveCommit:
		return refuse("unknown", home+" doesn't know which build of "+app+" it runs: something was changed there by hand. Ship "+app+" to it once with keisi-ship.")
	case build != live:
		return refuse("moved", home+" changed while it was being asked. Try again in a minute.")
	}
	if sent, known := s.sentBuild(app, home, live.Commit, live.When); known && sent != sha {
		s.logf("keisi-hub: %s: %s runs %s with SHA-256 %s, but the hub sent %s", app, home, live.Commit, sha, sent)
		return refuse("mismatch", home+" runs another build than the one the hub sent there. The next merge makes a build that can be shipped.")
	}
	return sha, nil
}

// stillOffered asks the automatic target again, right before an approval is
// prepared and once more before it is sent: the build on offer must be what
// runs there this moment. sha is the SHA-256 the binary must have ("": a
// tag's, which has nothing to be compared with).
func (s *Server) stillOffered(ctx context.Context, m *reviewMeta) (sha string, prob *offerProblem) {
	switch m.Kind {
	case reviewBack:
		h := s.historyEntry(m.BackTo)
		if h == nil || !goBackTo(h, m.App, m.Target) || h.Commit != m.Commit {
			return "", &offerProblem{code: "history", msg: "The hub's history no longer says this release was live on " + m.Target + "."}
		}
		return h.SHA256, nil
	case reviewCandidate:
	default:
		return "", nil
	}
	home := s.automatic(m.App).Target
	if _, busy := s.appTargetBusy(m.App, home); busy {
		return "", &offerProblem{code: "busy", msg: "A new build of " + m.App + " is on its way to " + home + ". Wait for it, then look at the dashboard."}
	}
	live, err := askLive(ctx, s.remote, home, m.App)
	s.dash.setLive(m.App, home, live, err)
	if err != nil {
		return "", askTrouble(home, err)
	}
	if live.Kind == review.LiveCommit && live.Commit != m.Commit {
		return "", &offerProblem{code: "superseded", superseded: true, msg: home + " runs another build now. Look at the dashboard for the new review."}
	}
	return s.installed(ctx, m.App, home, live)
}

// endReview ends a review whose offer is over.
func (s *Server) endReview(m *reviewMeta) {
	m.Superseded = s.now().UTC()
	s.saveMeta(m)
	s.stopRuns(m.ID)
	s.kickCandidates()
}

// cellsMoved: what the hub last heard from the servers already says that
// this review's offer is over. (No server is asked.)
func (s *Server) cellsMoved(m *reviewMeta) bool {
	if m.Kind == reviewTag {
		return false
	}
	if c, ok := s.dash.freshCell(m.App, m.Target); ok && c.Commit != m.Base {
		return true
	}
	if auto := s.automatic(m.App); m.Kind == reviewCandidate && auto != nil {
		if c, ok := s.dash.freshCell(m.App, auto.Target); ok && c.Commit != m.Commit {
			return true
		}
	}
	return false
}

// getOffer is where the dashboard sends the operator for an (app, target):
// the review on offer, or why there is none.
func (s *Server) getOffer(w http.ResponseWriter, r *http.Request, sess *session) {
	app, target := r.PathValue("app"), r.PathValue("target")
	if !contains(s.otherTargets(app), target) {
		s.textError(w, r, http.StatusNotFound, "There is no such page.")
		return
	}
	c := s.cands.get(app, target)
	if c.Review != "" {
		http.Redirect(w, r, "/review/"+c.Review, http.StatusSeeOther)
		return
	}
	v := refusedView{textCommon: textCommon{CSRF: sess.CSRF}, App: app, Target: target, Code: c.Code, Message: c.Msg}
	if c.Code == "" {
		s.textError(w, r, http.StatusNotFound, "There is nothing to ship to "+target+" right now. If "+app+" was just deployed, its review appears on the dashboard in a minute.")
		return
	}
	s.renderText(w, http.StatusOK, pageRefused, v)
}

// ---- going back -----------------------------------------------------------------

// goBackTo: the entry is a release that was confirmed live on target.
func goBackTo(h *historyEntry, app, target string) bool {
	return h.App == app && h.Target == target && !h.Unconfirmed
}

// canGoBack: the history page offers going back to this entry.
func (s *Server) canGoBack(h *historyEntry) bool {
	if h.Unconfirmed || !contains(s.otherTargets(h.App), h.Target) {
		return false
	}
	c, ok := s.dash.freshCell(h.App, h.Target)
	return ok && c.Commit != h.Commit
}

// historyEntry finds the entry of a job.
func (s *Server) historyEntry(job string) *historyEntry {
	rows, _, err := s.readHistory()
	if err != nil || !idRe.MatchString(job) {
		return nil
	}
	for i := range rows {
		if rows[i].Job == job {
			return &rows[i]
		}
	}
	return nil
}

// postBack makes the review of going back to a release that was live before,
// named by its history entry's job.
func (s *Server) postBack(w http.ResponseWriter, r *http.Request, sess *session) {
	h := s.historyEntry(r.PostForm.Get("job"))
	if h == nil || !contains(s.otherTargets(h.App), h.Target) || !goBackTo(h, h.App, h.Target) {
		s.textError(w, r, http.StatusBadRequest, "That is not a release this hub can go back to.")
		return
	}
	s.createMu.Lock()
	defer s.createMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	refused := func(code, msg string) {
		s.renderText(w, http.StatusUnprocessableEntity, pageRefused, refusedView{textCommon: textCommon{CSRF: sess.CSRF},
			App: h.App, Target: h.Target, Tag: h.Tag, Code: code, Message: msg})
	}
	live, err := askLive(ctx, s.remote, h.Target, h.App)
	s.dash.setLive(h.App, h.Target, live, err)
	if err != nil {
		refused(refusalText(err, h.Target))
		return
	}
	if live.Kind == review.LiveCommit && live.Commit == h.Commit {
		refused("live", "That release is what is live on "+h.Target+" now.")
		return
	}
	var open string
	s.eachMeta(func(m *reviewMeta) {
		if m.Kind == reviewBack && m.BackTo == h.Job && m.Base == live.Commit && m.Superseded.IsZero() && !s.reviewDeployed(m) {
			if _, err := s.loadReview(m.ID); err == nil {
				open = m.ID
			}
		}
	})
	if open != "" {
		http.Redirect(w, r, "/review/"+open, http.StatusSeeOther)
		return
	}
	s.heavy.Lock()
	defer s.heavy.Unlock()
	rv, err := s.rev.PlanCommit(ctx, h.App, h.Target, h.build(), live, review.PlanOptions{AllowLarge: s.cfg.AllowLarge, MaxDiffLines: review.PageMaxLines, AllowRollback: true})
	if err != nil {
		refused(refusalText(err, h.Target))
		return
	}
	if !rv.Rollback {
		// Forward is the candidate's way, with its reviews.
		refused("not-back", "That release is newer than what is live on "+h.Target+" now, so this would not be going back.")
		return
	}
	if code, msg := diffRefusal(rv); code != "" {
		refused(code, msg)
		return
	}
	id, err := s.storeReview(rv, &reviewMeta{Kind: reviewBack, BackTo: h.Job})
	switch {
	case errors.Is(err, errReviewTooLarge):
		refused("too-large", tooLargeText())
		return
	case err != nil:
		s.logf("keisi-hub: cannot store a review: %v", err)
		s.textError(w, r, 500, "The review could not be saved on the hub.")
		return
	}
	s.logf("keisi-hub: review %s: going back to %s %s on %s (live: %s)", id, h.App, h.Tag, h.Target, rv.Base)
	s.reviewInBackground(id)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// validHome checks a reviewMeta's home fields.
func validHome(name, when string) bool {
	return approve.ValidTarget(name) && review.ValidWhen(when) && !strings.ContainsAny(when, "\n")
}
