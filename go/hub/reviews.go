package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
//	marks.json    the items marked reviewed, each bound to its digest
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

type reviewMeta struct {
	Version     int       `json:"version"`
	ID          string    `json:"id"`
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
}

type marksFile struct {
	Version   int               `json:"version"`
	Files     map[string]string `json:"files"`
	Sensitive map[string]string `json:"sensitive"`
}

// loadedReview is a review read back and checked.
type loadedReview struct {
	meta  *reviewMeta
	rv    *review.Review
	marks *marksFile
	sens  []string // digest of each sensitive entry
}

func (s *Server) reviewDir(id string) string { return filepath.Join(s.dir, "reviews", id) }

// sensitiveDigest binds a mark to a sensitive entry's whole content (its
// modes, SHAs, path and every patch line).
func sensitiveDigest(e review.SensitiveEntry) string {
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Server) loadReview(id string) (*loadedReview, error) {
	if !idRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	dir := s.reviewDir(id)
	var meta reviewMeta
	if err := readJSONFile(filepath.Join(dir, "meta.json"), maxSmallFile, &meta); err != nil {
		return nil, err
	}
	data, err := readCapped(filepath.Join(dir, "review.json"), int64(maxReviewFile))
	if err != nil {
		return nil, err
	}
	rv, err := review.UnmarshalReview(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errCorrupt, filepath.Join(dir, "review.json"), err)
	}
	fp, _ := rv.Fingerprint()
	if meta.Version != 1 || meta.ID != id || meta.App != rv.App || meta.Target != rv.Target || meta.Tag != rv.Tag ||
		meta.Commit != rv.Commit || meta.Base != rv.Base || meta.Fingerprint != fp || !printableLines(meta.LastError) {
		return nil, fmt.Errorf("%w: %s: does not match review.json", errCorrupt, filepath.Join(dir, "meta.json"))
	}
	for _, j := range meta.Jobs {
		if !idRe.MatchString(j) {
			return nil, fmt.Errorf("%w: %s: bad job id", errCorrupt, filepath.Join(dir, "meta.json"))
		}
	}
	lr := &loadedReview{meta: &meta, rv: rv}
	for _, e := range rv.Sensitive.Entries {
		lr.sens = append(lr.sens, sensitiveDigest(e))
	}
	var m marksFile
	if err := readJSONFile(filepath.Join(dir, "marks.json"), maxSmallFile, &m); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		m = marksFile{Version: 1}
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("%w: %s: bad version", errCorrupt, filepath.Join(dir, "marks.json"))
	}
	if m.Files == nil {
		m.Files = map[string]string{}
	}
	if m.Sensitive == nil {
		m.Sensitive = map[string]string{}
	}
	lr.marks = &m
	return lr, nil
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

// fileMarked: item n of the diff is marked for exactly its content.
func (lr *loadedReview) fileMarked(n int) bool {
	d, ok := lr.marks.Files[strconv.Itoa(n)]
	return ok && n >= 1 && n <= len(lr.rv.Diff.Files) && d == lr.rv.Diff.Files[n-1].Digest
}

func (lr *loadedReview) sensitiveMarked(n int) bool {
	d, ok := lr.marks.Sensitive[strconv.Itoa(n)]
	return ok && n >= 1 && n <= len(lr.sens) && d == lr.sens[n-1]
}

// counts: items in all, items marked.
func (lr *loadedReview) counts() (int, int) {
	total := len(lr.rv.Diff.Files) + len(lr.sens)
	marked := 0
	for i := 1; i <= len(lr.rv.Diff.Files); i++ {
		if lr.fileMarked(i) {
			marked++
		}
	}
	for i := 1; i <= len(lr.sens); i++ {
		if lr.sensitiveMarked(i) {
			marked++
		}
	}
	return total, marked
}

// nextUnmarked is the first unmarked item's page (sensitive first), or "".
func (lr *loadedReview) nextUnmarked() string {
	for i := 1; i <= len(lr.sens); i++ {
		if !lr.sensitiveMarked(i) {
			return "/review/" + lr.meta.ID + "/sensitive/" + strconv.Itoa(i)
		}
	}
	for i := 1; i <= len(lr.rv.Diff.Files); i++ {
		if !lr.fileMarked(i) {
			return "/review/" + lr.meta.ID + "/file/" + strconv.Itoa(i)
		}
	}
	return ""
}

func (s *Server) saveMeta(m *reviewMeta) error {
	return writeJSONFile(filepath.Join(s.reviewDir(m.ID), "meta.json"), m)
}

func (s *Server) setLastError(id, msg string) {
	lr, err := s.loadReview(id)
	if err != nil {
		return
	}
	lr.meta.LastError = msg
	lr.meta.LastErrorAt = s.now().UTC()
	if err := s.saveMeta(lr.meta); err != nil {
		s.logf("keisi-hub: cannot save review %s: %v", id, err)
	}
}

// findOpenReview is the review for (app, target, commit, base) that has
// not gone live and loads (every check of loadReview), if any.
func (s *Server) findOpenReview(app, target, commit, base string) string {
	ents, err := os.ReadDir(filepath.Join(s.dir, "reviews"))
	if err != nil {
		return ""
	}
	for _, e := range ents {
		if !idRe.MatchString(e.Name()) {
			continue
		}
		var m reviewMeta
		if readJSONFile(filepath.Join(s.reviewDir(e.Name()), "meta.json"), maxSmallFile, &m) != nil {
			continue
		}
		if m.App != app || m.Target != target || m.Commit != commit || m.Base != base || m.ID != e.Name() {
			continue
		}
		// A review that does not load is skipped (a new one is made), and
		// reported once.
		lr, err := s.loadReview(m.ID)
		if err != nil {
			s.problemOnce("review "+m.ID, "review %s is damaged and was skipped; a new review was made instead (%v)", m.ID, err)
			continue
		}
		if !s.reviewDeployed(lr.meta) {
			return m.ID
		}
	}
	return ""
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
	s.createMu.Lock()
	defer s.createMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	refused := func(err error) {
		v := refusedView{textCommon: textCommon{CSRF: sess.CSRF}, App: app, Target: target, Tag: tag}
		var rf *review.Refusal
		switch {
		case errors.As(err, &rf):
			v.Code, v.Message = string(rf.Code), rf.Msg
		case errors.Is(err, ErrRemote):
			v.Code, v.Message = "unreachable", target+" could not be asked what is live (ssh failed). Nothing was reviewed."
		default:
			v.Code, v.Message = "error", "The review could not be made: "+string(review.Scrub([]byte(err.Error()), "", false))
		}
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
	id, err := s.storeReview(rv)
	if errors.Is(err, errReviewTooLarge) {
		s.renderText(w, http.StatusUnprocessableEntity, pageRefused, refusedView{textCommon: textCommon{CSRF: sess.CSRF},
			App: app, Target: target, Tag: tag, Code: "too-large",
			Message: "This review is larger than the hub stores (" + strconv.Itoa(maxReviewFile>>20) + " MiB): too large for the hub; use keisi-ship."})
		return
	}
	if err != nil {
		s.logf("keisi-hub: cannot store a review: %v", err)
		s.textError(w, r, 500, "The review could not be saved on the hub.")
		return
	}
	s.logf("keisi-hub: review %s: %s %s to %s (base %s)", id, app, tag, target, rv.Base)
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

func (s *Server) storeReview(rv *review.Review) (string, error) {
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
	m := &reviewMeta{Version: 1, ID: id, App: rv.App, Target: rv.Target, Tag: rv.Tag, Commit: rv.Commit, Base: rv.Base,
		Created: s.now().UTC(), Fingerprint: fp, Jobs: []string{}}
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

func (s *Server) getReview(w http.ResponseWriter, r *http.Request, sess *session) {
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	id := lr.meta.ID
	v := reviewPageView{textCommon: textCommon{CSRF: sess.CSRF}, ID: id, Meta: lr.meta, Review: lr.rv, LastError: lr.meta.LastError}
	for i, e := range lr.rv.Sensitive.Entries {
		n := i + 1
		v.Sensitive = append(v.Sensitive, itemRow{N: n, Name: e.Path, Sub: e.Status, Marked: lr.sensitiveMarked(n),
			Href: "/review/" + id + "/sensitive/" + strconv.Itoa(n)})
	}
	for i := range lr.rv.Diff.Files {
		f := &lr.rv.Diff.Files[i]
		v.Files = append(v.Files, itemRow{N: f.Index, Name: f.Name, Sub: f.Size(), Marked: lr.fileMarked(i + 1),
			Href: "/review/" + id + "/file/" + strconv.Itoa(i+1)})
	}
	v.Items, v.Marked = lr.counts()
	v.AllMarked = v.Items == v.Marked
	v.NextHref = lr.nextUnmarked()
	if n := len(lr.meta.Jobs); n > 0 {
		v.JobID = lr.meta.Jobs[n-1]
		if jr, err := s.loadJob(v.JobID); err == nil {
			v.JobState = jr.State
			if jr.State == jobLive && !jobConfirmed(jr) {
				v.JobState = "ended (exit 0), not confirmed live"
			}
			v.JobSpent = nonceSpent(jr)
		}
	}
	s.renderText(w, http.StatusOK, pageReview, v)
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
	v := itemPageView{textCommon: textCommon{CSRF: sess.CSRF}, ID: id, Kind: kind, N: n, ReviewRef: "/review/" + id, Review: lr.rv}
	if kind == "file" {
		if !ok || n > len(lr.rv.Diff.Files) {
			s.textError(w, r, http.StatusNotFound, "There is no such file in this review.")
			return
		}
		f := &lr.rv.Diff.Files[n-1]
		v.Count, v.Name, v.Sub, v.Lines, v.Marked, v.Digest = len(lr.rv.Diff.Files), f.Name, f.Size(), f.Lines, lr.fileMarked(n), f.Digest
	} else {
		if !ok || n > len(lr.sens) {
			s.textError(w, r, http.StatusNotFound, "There is no such sensitive file in this review.")
			return
		}
		e := &lr.rv.Sensitive.Entries[n-1]
		v.Count, v.Name, v.Sub, v.Lines, v.Entry, v.Marked, v.Digest = len(lr.sens), e.Path, e.Status, patchLines(e.Patch), e, lr.sensitiveMarked(n), lr.sens[n-1]
	}
	if n > 1 {
		v.PrevHref = "/review/" + id + "/" + kind + "/" + strconv.Itoa(n-1)
	}
	if n < v.Count {
		v.NextHref = "/review/" + id + "/" + kind + "/" + strconv.Itoa(n+1)
	}
	s.renderText(w, http.StatusOK, pageItem, v)
}

// postMark marks an item reviewed (bound to the snapshot's digest of it,
// which the form must also name) or clears the mark, then goes to the next
// unmarked item, or to the summary.
func (s *Server) postMark(w http.ResponseWriter, r *http.Request, sess *session) {
	kind, mark := r.PathValue("kind"), r.PathValue("mark")
	if (kind != "file" && kind != "sensitive") || (mark != "reviewed" && mark != "unreviewed") {
		s.textError(w, r, http.StatusNotFound, "There is no such action.")
		return
	}
	id, ok := pathID(r)
	n, okN := pathN(r)
	if !ok || !okN {
		s.textError(w, r, http.StatusNotFound, "There is no such item.")
		return
	}
	mu := s.reviewLock(id)
	mu.Lock()
	defer mu.Unlock()
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	var digest string
	var set map[string]string
	if kind == "file" {
		if n > len(lr.rv.Diff.Files) {
			s.textError(w, r, http.StatusNotFound, "There is no such file in this review.")
			return
		}
		digest, set = lr.rv.Diff.Files[n-1].Digest, lr.marks.Files
	} else {
		if n > len(lr.sens) {
			s.textError(w, r, http.StatusNotFound, "There is no such sensitive file in this review.")
			return
		}
		digest, set = lr.sens[n-1], lr.marks.Sensitive
	}
	old, had := set[strconv.Itoa(n)]
	if mark == "reviewed" {
		if r.PostForm.Get("digest") != digest {
			s.textError(w, r, http.StatusConflict, "This page is not the review's content any more; reload it and read it again.")
			return
		}
		set[strconv.Itoa(n)] = digest
	} else {
		delete(set, strconv.Itoa(n))
	}
	if changed := had != (mark == "reviewed") || (had && old != digest); changed {
		// What was prepared was prepared for the marks as they were: any
		// change drops the prepared approval and its download first.
		if p := s.loadPending(lr, true); p != nil {
			s.dropPending(id, p.Dir)
			s.logf("keisi-hub: review %s: marks changed; the prepared approval is dropped", id)
		}
		if err := writeJSONFile(filepath.Join(s.reviewDir(id), "marks.json"), lr.marks); err != nil {
			s.logf("keisi-hub: cannot save marks of %s: %v", id, err)
			s.textError(w, r, 500, "The mark could not be saved on the hub.")
			return
		}
	}
	next := "/review/" + id
	if mark == "reviewed" {
		if u := lr.nextUnmarked(); u != "" {
			next = u
		}
	} else {
		next = "/review/" + id + "/" + kind + "/" + strconv.Itoa(n)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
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
