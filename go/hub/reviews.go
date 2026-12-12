package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"keisi.dev/keisi-nix/go/review"
)

// A review snapshot lives in reviews/<id>/:
//
//	review.json   exactly as review.Marshal wrote it (read back with
//	              review.UnmarshalReview, which checks every digest)
//	meta.json     the hub's record: what it is for, its fingerprint, the
//	              last refusal, the deploy job
//	checks.json, asked.json, run-<kind>-<reviewer>.json
//	              what the fixed checks and the AI reviewers said
//	              (opinions.go), each bound to the fingerprint
//	pending.json  a prepared approval waiting for the key (single use)
//	dl-<hex>/     the downloaded artifact of that approval

const (
	maxSmallFile = 1 << 20
	reviewMaxAge = 14 * 24 * time.Hour
)

// maxReviewFile caps review.json, read and written alike: a review that
// would be larger is refused, never stored. (A variable for tests.)
var maxReviewFile = 128 << 20

// errReviewTooLarge: the review's JSON is over maxReviewFile.
var errReviewTooLarge = errors.New("the review is too large for the hub")

// A review's kinds.
const (
	reviewTag       = ""          // a git tag the operator picked (an app without automatic deploys)
	reviewCandidate = "candidate" // the build that is live on the automatic target (candidates.go)
	reviewBack      = "back"      // going back to a release that was live before
)

// reviewMeta.OnBranch.
const (
	onBranchYes = "yes"
	onBranchNo  = "no"
)

type reviewMeta struct {
	Version     int       `json:"version"`
	ID          string    `json:"id"`
	Kind        string    `json:"kind,omitempty"`
	App         string    `json:"app"`
	Target      string    `json:"target"`
	Tag         string    `json:"tag"`
	Commit      string    `json:"commit"`
	Base        string    `json:"base"`
	Created     time.Time `json:"created"`
	Fingerprint string    `json:"fingerprint"`
	// LastError is the last prepare or approve refusal (text page only).
	LastError   string    `json:"lastError"`
	LastErrorAt time.Time `json:"lastErrorAt"`
	// Jobs started from this review, oldest first.
	Jobs []string `json:"jobs"`

	// A candidate's: the automatic target, and since when the build was
	// live there.
	Home     string `json:"home,omitempty"`
	HomeWhen string `json:"homeWhen,omitempty"`
	// HomeSent: the hub sent it there itself, so its SHA-256 is known.
	HomeSent bool `json:"homeSent,omitempty"`
	// OnBranch, of a tag for production: onBranchYes or onBranchNo, whether
	// its commit is on the repository's default branch; "": not known.
	OnBranch string `json:"onBranch,omitempty"`
	// BackTo is the job of the history entry reviewBack goes back to.
	BackTo string `json:"backTo,omitempty"`
	// Superseded: production or the build on offer changed; never approved.
	Superseded time.Time `json:"superseded,omitzero"`
	// Notified: the operator was told that it is ready.
	Notified bool `json:"notified,omitempty"`
}

// check is what meta.json must hold on its own.
func (m *reviewMeta) check(id string) bool {
	ok := m.Version == 1 && m.ID == id && printableLines(m.LastError) && hex64.MatchString(m.Fingerprint) &&
		(m.OnBranch == "" || m.Kind == reviewTag && (m.OnBranch == onBranchYes || m.OnBranch == onBranchNo))
	switch m.Kind {
	case reviewTag:
		ok = ok && m.Home == "" && m.HomeWhen == "" && !m.HomeSent && m.BackTo == ""
	case reviewCandidate:
		ok = ok && validHome(m.Home, m.HomeWhen) && m.BackTo == ""
	case reviewBack:
		ok = ok && m.Home == "" && m.HomeWhen == "" && !m.HomeSent && idRe.MatchString(m.BackTo)
	default:
		return false
	}
	for _, j := range m.Jobs {
		ok = ok && idRe.MatchString(j)
	}
	return ok
}

// loadedReview is a review read back and checked.
type loadedReview struct {
	meta *reviewMeta
	rv   *review.Review
}

func (s *Server) reviewDir(id string) string { return filepath.Join(s.dir, "reviews", id) }

// loadMeta reads a review's meta.json alone.
func (s *Server) loadMeta(id string) (*reviewMeta, error) {
	if !idRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	path := filepath.Join(s.reviewDir(id), "meta.json")
	var m reviewMeta
	if err := readJSONFile(path, maxSmallFile, &m); err != nil {
		return nil, err
	}
	if !m.check(id) {
		return nil, fmt.Errorf("%w: %s: bad values", errCorrupt, path)
	}
	return &m, nil
}

func (s *Server) loadReview(id string) (*loadedReview, error) {
	meta, err := s.loadMeta(id)
	if err != nil {
		return nil, err
	}
	dir := s.reviewDir(id)
	data, err := readCapped(filepath.Join(dir, "review.json"), int64(maxReviewFile))
	if err != nil {
		return nil, err
	}
	rv, err := review.UnmarshalReview(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errCorrupt, filepath.Join(dir, "review.json"), err)
	}
	fp, _ := rv.Fingerprint()
	if meta.App != rv.App || meta.Target != rv.Target || meta.Tag != rv.Tag || meta.Commit != rv.Commit || meta.Base != rv.Base ||
		meta.Fingerprint != fp || rv.Rollback != (meta.Kind == reviewBack) {
		return nil, fmt.Errorf("%w: %s: does not match review.json", errCorrupt, filepath.Join(dir, "meta.json"))
	}
	return &loadedReview{meta: meta, rv: rv}, nil
}

// printableLines: printable ASCII and newlines (a refusal's message).
func printableLines(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 0x20 || s[i] > 0x7e) && s[i] != '\n' {
			return false
		}
	}
	return true
}

func (s *Server) saveMeta(m *reviewMeta) error {
	return writeJSONFile(filepath.Join(s.reviewDir(m.ID), "meta.json"), m)
}

func (s *Server) setLastError(id, msg string) {
	m, err := s.loadMeta(id)
	if err != nil {
		return
	}
	m.LastError = msg
	m.LastErrorAt = s.now().UTC()
	if err := s.saveMeta(m); err != nil {
		s.logf("keisi-hub: cannot save review %s: %v", id, err)
	}
}

// findOpenReview is the tag review for (app, target, commit, base) that has
// not gone live and loads (every check of loadReview), if any.
func (s *Server) findOpenReview(app, target, commit, base string) string {
	found := ""
	s.eachMeta(func(m *reviewMeta) {
		if found != "" || m.Kind != reviewTag || m.App != app || m.Target != target || m.Commit != commit || m.Base != base {
			return
		}
		// A review that does not load is skipped (a new one is made), and
		// reported once.
		lr, err := s.loadReview(m.ID)
		if err != nil {
			s.problemOnce("review "+m.ID, "review %s is damaged and was skipped; a new review was made instead (%v)", m.ID, err)
			return
		}
		if !s.reviewDeployed(lr.meta) {
			found = m.ID
		}
	})
	return found
}

// reviewDeployed: one of the review's jobs went live, as the server's
// record confirmed afterwards.
func (s *Server) reviewDeployed(m *reviewMeta) bool {
	for _, j := range m.Jobs {
		if jr, err := s.loadJob(j); err == nil && jobConfirmed(jr) {
			return true
		}
	}
	return false
}

// postReview starts (or finds) a review of app at tag for target: it asks
// the server what is live afresh, and runs keisi-ship's review.
func (s *Server) postReview(w http.ResponseWriter, r *http.Request, sess *session) {
	app, target, tag := r.PostForm.Get("app"), r.PostForm.Get("target"), r.PostForm.Get("tag")
	a, ok := s.cfg.Apps[app]
	if !ok || !contains(a.Targets, target) || !review.ValidTag(tag) {
		s.textError(w, r, http.StatusBadRequest, "That is not an app, target and tag this hub ships.")
		return
	}
	if a.Automatic != nil {
		s.textError(w, r, http.StatusBadRequest, app+" ships its default branch, not tags: the dashboard offers what can be shipped.")
		return
	}
	s.createMu.Lock()
	defer s.createMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	refused := func(err error) {
		v := refusedView{textCommon: textCommon{CSRF: sess.CSRF}, App: app, Target: target, Tag: tag}
		v.Code, v.Message = refusalText(err, target)
		s.renderText(w, http.StatusUnprocessableEntity, pageRefused, v)
	}
	live, err := askLive(ctx, s.remote, target, app)
	if err != nil {
		refused(err)
		return
	}
	s.dash.setLive(app, target, live, nil)
	if live.Kind == review.LiveCommit {
		if commit, err := s.rev.ResolveTag(ctx, a.Repo, tag); err == nil {
			if id := s.findOpenReview(app, target, commit, live.Commit); id != "" {
				http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
				return
			}
		}
	}
	rv, err := s.rev.Plan(ctx, app, target, tag, live, review.PlanOptions{AllowLarge: s.cfg.AllowLarge, MaxDiffLines: review.PageMaxLines})
	if err != nil {
		refused(err)
		return
	}
	if code, msg := diffRefusal(rv); code != "" {
		s.renderText(w, http.StatusUnprocessableEntity, pageRefused, refusedView{textCommon: textCommon{CSRF: sess.CSRF},
			App: app, Target: target, Tag: tag, Code: code, Message: msg})
		return
	}
	if id := s.findOpenReview(app, target, rv.Commit, rv.Base); id != "" {
		http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
		return
	}
	m := &reviewMeta{}
	if !s.triesBuilds(target) {
		// Not a refusal: verdictOf flags it.
		var rf *review.Refusal
		switch err := s.rev.OnDefaultBranch(ctx, a.Repo, rv.Commit); {
		case err == nil:
			m.OnBranch = onBranchYes
		case errors.As(err, &rf) && rf.Code == review.CodeBranchMoved:
			m.OnBranch = onBranchNo
		default:
			s.logf("keisi-hub: %s %s: is it on the default branch: %v", app, tag, err)
		}
	}
	id, err := s.storeReview(rv, m)
	if errors.Is(err, errReviewTooLarge) {
		s.renderText(w, http.StatusUnprocessableEntity, pageRefused, refusedView{textCommon: textCommon{CSRF: sess.CSRF},
			App: app, Target: target, Tag: tag, Code: "too-large",
			Message: tooLargeText()})
		return
	}
	if err != nil {
		s.logf("keisi-hub: cannot store a review: %v", err)
		s.textError(w, r, 500, "The review could not be saved on the hub.")
		return
	}
	s.logf("keisi-hub: review %s: %s %s to %s (base %s)", id, app, tag, target, rv.Base)
	s.reviewInBackground(id)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// storeReview saves a review. m holds its kind and what belongs to it; the
// rest is filled in from rv.
func (s *Server) storeReview(rv *review.Review, m *reviewMeta) (string, error) {
	data, err := rv.Marshal()
	if err != nil {
		return "", err
	}
	// What loadReview could not read back is not written.
	if len(data) > maxReviewFile {
		return "", errReviewTooLarge
	}
	sum := sha256.Sum256(data) // rv.Fingerprint(), without a second Marshal
	fp := hex.EncodeToString(sum[:])
	id := newID()
	dir := s.reviewDir(id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := writeAtomic(filepath.Join(dir, "review.json"), data); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	m.Version, m.ID, m.App, m.Target, m.Tag, m.Commit, m.Base = 1, id, rv.App, rv.Target, rv.Tag, rv.Commit, rv.Base
	m.Created, m.Fingerprint, m.Jobs = s.now().UTC(), fp, []string{}
	if err := s.saveMeta(m); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return id, nil
}

// loadReviewOr loads a review, or answers with an error page.
func (s *Server) loadReviewOr(w http.ResponseWriter, r *http.Request) (*loadedReview, bool) {
	id, ok := pathID(r)
	if !ok {
		s.textError(w, r, http.StatusNotFound, "There is no such review.")
		return nil, false
	}
	lr, err := s.loadReview(id)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.textError(w, r, http.StatusNotFound, "There is no such review (old reviews are removed after 14 days).")
		return nil, false
	case err != nil:
		s.problem("review %s is damaged: %v", id, err)
		s.textError(w, r, http.StatusInternalServerError, "This review's files on the hub are damaged; see /problems. Start a new review.")
		return nil, false
	}
	return lr, true
}

func (s *Server) getItem(w http.ResponseWriter, r *http.Request, sess *session) {
	kind := r.PathValue("kind")
	if kind != "file" && kind != "sensitive" {
		s.textError(w, r, http.StatusNotFound, "There is no such page.")
		return
	}
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	n, ok := pathN(r)
	id := lr.meta.ID
	v := itemPageView{textCommon: textCommon{CSRF: sess.CSRF}, ID: id, Kind: kind, N: n, ReviewRef: "/review/" + id + "/diff", Review: lr.rv}
	if kind == "file" {
		if !ok || n > len(lr.rv.Diff.Files) {
			s.textError(w, r, http.StatusNotFound, "There is no such file in this review.")
			return
		}
		f := &lr.rv.Diff.Files[n-1]
		v.Count, v.Name, v.Sub, v.Lines = len(lr.rv.Diff.Files), f.Name, f.Size(), f.Lines
	} else {
		if !ok || n > len(lr.rv.Sensitive.Entries) {
			s.textError(w, r, http.StatusNotFound, "There is no such sensitive file in this review.")
			return
		}
		e := &lr.rv.Sensitive.Entries[n-1]
		v.Count, v.Name, v.Sub, v.Lines, v.Entry = len(lr.rv.Sensitive.Entries), e.Path, e.Status, patchLines(e.Patch), e
	}
	if n > 1 {
		v.PrevHref = "/review/" + id + "/" + kind + "/" + strconv.Itoa(n-1)
	}
	if n < v.Count {
		v.NextHref = "/review/" + id + "/" + kind + "/" + strconv.Itoa(n+1)
	}
	s.renderText(w, http.StatusOK, pageItem, v)
}

// patchLines numbers and classes a sensitive file's patch ("| " lines, and
// "+ " continuations that keep the class of the line before) as the diff
// pages do: the "+", "-" and "|" characters stay, so colour is never the
// only signal.
func patchLines(p []review.Text) []review.DiffLine {
	out := make([]review.DiffLine, 0, len(p))
	class := "c"
	for i, t := range p {
		s := string(t)
		switch {
		case len(s) >= 2 && s[:2] == "+ ":
			// continuation: same class
		case len(s) >= 4 && s[:4] == "| @@":
			class = "k"
		case len(s) >= 3 && s[:3] == "| +":
			class = "a"
		case len(s) >= 3 && s[:3] == "| -":
			class = "d"
		default:
			class = "c"
		}
		out = append(out, review.DiffLine{N: i + 1, Class: class, Text: t})
	}
	return out
}
