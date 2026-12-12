package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"keisi.dev/keisi-nix/go/review"
)

// A deploy job lives in jobs/<id>/: job.json (its record) and output.log
// (what the server said, raw, capped; shown scrubbed and escaped).

const (
	jobRunning = "running"
	jobLive    = "live"    // exit 0 and the server's live record names the commit
	jobFailed  = "failed"  // the server refused or the deploy failed: see the exit code
	jobUnknown = "unknown" // the hub stopped, or lost the connection, mid-deploy

	maxJobOutput = 1 << 20
	jobMaxAge    = 90 * 24 * time.Hour
)

// kindAutomatic is the Kind of a deploy nobody approved (automatic.go). It
// is a field of its own, not a special signer: a key may be called
// "automatic". Records from before it, and approved deploys, have none.
const kindAutomatic = "automatic"

// exitNoBackup is keisi-deploy's refusal to deploy without a good backup.
const exitNoBackup = 74

// jobRecord is a deploy. An automatic one has no review, nonce, signer or
// notAfter.
type jobRecord struct {
	Version  int       `json:"version"`
	ID       string    `json:"id"`
	Kind     string    `json:"kind,omitempty"`
	Review   string    `json:"review"`
	App      string    `json:"app"`
	Target   string    `json:"target"`
	Tag      string    `json:"tag"`
	Commit   string    `json:"commit"`
	Base     string    `json:"base"`
	SHA256   string    `json:"sha256"`
	NotAfter int64     `json:"notAfter"`
	Nonce    string    `json:"nonce"` // the target's nonce the approval names
	Signer   string    `json:"signer"`
	Dir      string    `json:"dir"` // the review's dl-<hex> it uploads
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended"`
	State    string    `json:"state"`
	Exit     int       `json:"exit"` // -1: none
	// Note is a fixed word for what the hub saw: "", "uploaded",
	// "binary-changed", "live-differs", "live-unchecked", "stopped".
	Note string `json:"note"`
	// Branch is the default branch the build is of ("": Tag is a git tag);
	// Rollback: the deploy went back to an earlier release.
	Branch   string `json:"branch,omitempty"`
	Rollback bool   `json:"rollback,omitempty"`
}

func (j *jobRecord) check(id string) error {
	switch {
	case j.Version != 1 || j.ID != id:
		return errCorrupt
	case j.Kind == "" && (!idRe.MatchString(j.Review) || !idRe.MatchString(j.Nonce)):
		return errCorrupt
	case j.Kind == kindAutomatic && (j.Review != "" || j.Nonce != "" || j.Signer != "" || j.NotAfter != 0):
		return errCorrupt
	case j.Kind != "" && j.Kind != kindAutomatic:
		return errCorrupt
	case j.State != jobRunning && j.State != jobLive && j.State != jobFailed && j.State != jobUnknown:
		return errCorrupt
	case !review.ValidTag(j.Tag) || !review.ValidSHA(j.Commit) || !review.ValidSHA(j.Base) || !hex64.MatchString(j.SHA256):
		return errCorrupt
	case !dlDirRe.MatchString(j.Dir) || j.Branch != "" && !review.ValidBranch(j.Branch):
		return errCorrupt
	}
	if _, err := ParseAppName(j.App); err != nil {
		return errCorrupt
	}
	return nil
}

// jobBinDir is the directory holding the binary a job sends.
func (s *Server) jobBinDir(j *jobRecord) string {
	if j.Kind == kindAutomatic {
		return filepath.Join(s.autoDir(j.App), j.Dir)
	}
	return filepath.Join(s.reviewDir(j.Review), j.Dir)
}

func (s *Server) jobDir(id string) string { return filepath.Join(s.dir, "jobs", id) }

func (s *Server) loadJob(id string) (*jobRecord, error) {
	if !idRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	var j jobRecord
	if err := readJSONFile(filepath.Join(s.jobDir(id), "job.json"), maxSmallFile, &j); err != nil {
		return nil, err
	}
	if err := j.check(id); err != nil {
		return nil, fmt.Errorf("%w: job %s", errCorrupt, id)
	}
	return &j, nil
}

func (s *Server) saveJob(j *jobRecord) error {
	return writeJSONFile(filepath.Join(s.jobDir(j.ID), "job.json"), j)
}

// jobUsesDir: a running job uploads that download.
func (s *Server) jobUsesDir(reviewID, dir string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, jid := range s.running {
		if j, err := s.loadJob(jid); err == nil && j.Review == reviewID && j.Dir == dir {
			return true
		}
	}
	return false
}

// errBusy: another deploy of the app to the target is under way.
var errBusy = errors.New("a deploy is running")

// beginJob takes the (app, target), approved or automatic: one job at a time
// for each; and records the job as running. release frees it again.
func (s *Server) beginJob(j *jobRecord) (release func(), err error) {
	key := j.App + " " + j.Target
	s.mu.Lock()
	if other, busy := s.running[key]; busy {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s to %s (job %s)", errBusy, j.App, j.Target, other)
	}
	s.running[key] = j.ID
	s.mu.Unlock()
	release = func() { s.mu.Lock(); delete(s.running, key); s.mu.Unlock() }
	j.Version, j.Started, j.State, j.Exit = 1, s.now().UTC(), jobRunning, -1
	if err := mkdirs(s.jobDir(j.ID)); err != nil {
		release()
		return nil, err
	}
	if err := s.saveJob(j); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// startJob records and starts an approved deploy.
func (s *Server) startJob(lr *loadedReview, p *pendingApproval, signer, line string) (string, error) {
	id := newID()
	j := &jobRecord{ID: id, Review: lr.meta.ID, App: p.App, Target: p.Target, Tag: p.Tag, Commit: p.Commit,
		Base: p.Expect, SHA256: p.SHA256, NotAfter: p.NotAfter, Nonce: p.Nonce, Signer: signer, Dir: p.Dir,
		Branch: lr.rv.Branch, Rollback: lr.rv.Rollback}
	release, err := s.beginJob(j)
	if err != nil {
		return "", err
	}
	lr.meta.Jobs = append(lr.meta.Jobs, id)
	lr.meta.LastError = ""
	if err := s.saveMeta(lr.meta); err != nil {
		s.logf("keisi-hub: review %s: cannot record job %s: %v", lr.meta.ID, id, err)
	}
	s.logf("keisi-hub: job %s: deploying %s %s (%s) to %s, approved by %s", id, p.App, p.Tag, p.Commit, p.Target, signer)
	s.jobsWG.Add(1)
	go func() {
		defer s.jobsWG.Done()
		s.runJob(j, release, func(ctx context.Context, bin io.Reader, out io.Writer) (int, error) {
			return s.remote.Deploy(ctx, j.Target, line, bin, out)
		})
		s.kickCandidates()
	}()
	return id, nil
}

// fileWriter appends to the job's output, at most maxJobOutput bytes.
type fileWriter struct {
	f    *os.File
	n    int
	lost bool
}

func (w *fileWriter) Write(p []byte) (int, error) {
	if room := maxJobOutput - w.n; room > 0 {
		q := p
		if len(q) > room {
			q, w.lost = q[:room], true
		}
		k, _ := w.f.Write(q)
		w.n += k
	} else {
		w.lost = true
	}
	return len(p), nil
}

// sendFunc sends a job's request to its target, as Remote.Deploy does.
type sendFunc func(ctx context.Context, bin io.Reader, out io.Writer) (int, error)

// runJob deploys. Whatever happens, finish runs exactly once, and in this
// order: the binary is removed, a deploy is added to the history, the (app,
// target) is free again, and only then is the end recorded, so whoever sees
// the job ended sees all of that done. (An automatic deploy's binary is kept:
// the same one is sent again after a passing trouble. automatic.go removes
// it.)
func (s *Server) runJob(j *jobRecord, release func(), send sendFunc) {
	binDir := s.jobBinDir(j)
	finish := func(state string, exit int, note string) {
		j.State, j.Exit, j.Note, j.Ended = state, exit, note, s.now().UTC()
		if j.Kind != kindAutomatic {
			if err := os.RemoveAll(binDir); err != nil {
				s.logf("keisi-hub: job %s: cannot remove the binary: %v", j.ID, err)
			}
		}
		// Confirmed live: a history entry. Not checked: an entry marked
		// not confirmed. Something else live: none.
		if state == jobLive && (note == "" || note == "live-unchecked") {
			s.appendHistory(j)
		}
		release()
		if err := s.saveJob(j); err != nil {
			s.logf("keisi-hub: job %s: cannot save: %v", j.ID, err)
		}
		s.logf("keisi-hub: job %s: %s (exit %d %s)", j.ID, state, exit, note)
	}
	out, err := os.OpenFile(filepath.Join(s.jobDir(j.ID), "output.log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		finish(jobFailed, -1, "")
		return
	}
	defer out.Close()
	ow := &fileWriter{f: out}

	bin, err := os.Open(filepath.Join(binDir, j.App+".bin"))
	if err != nil {
		finish(jobFailed, -1, "binary-changed")
		return
	}
	defer bin.Close()
	// The file the hub hashed at prepare is the file it sends.
	h := sha256.New()
	if _, err := io.Copy(h, bin); err != nil || hex.EncodeToString(h.Sum(nil)) != j.SHA256 {
		finish(jobFailed, -1, "binary-changed")
		return
	}
	if _, err := bin.Seek(0, io.SeekStart); err != nil {
		finish(jobFailed, -1, "binary-changed")
		return
	}
	ctx, cancel := context.WithTimeout(s.jobsCtx, DeployTimeout)
	defer cancel()
	code, err := send(ctx, bin, ow)
	if err != nil {
		// Stopped (the hub is shutting down) or ssh could not run: the
		// server may or may not have deployed.
		note := "stopped"
		if s.jobsCtx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
			note = ""
		}
		finish(jobUnknown, -1, note)
		return
	}
	switch code {
	case 0:
	case 255:
		finish(jobUnknown, code, "")
		return
	default:
		finish(jobFailed, code, "")
		return
	}
	// Deployed: what does the server's record say now?
	lctx, lcancel := context.WithTimeout(context.Background(), LiveTimeout)
	defer lcancel()
	live, err := askLive(lctx, s.remote, j.Target, j.App)
	s.dash.setLive(j.App, j.Target, live, err)
	note := ""
	switch {
	case err != nil:
		note = "live-unchecked"
	case live.Kind != review.LiveCommit || live.Commit != j.Commit:
		note = "live-differs"
	}
	finish(jobLive, 0, note)
}

// recoverJobs runs at start: a job recorded as running did not finish
// under this process, so its outcome is unknown.
func (s *Server) recoverJobs() {
	ents, err := os.ReadDir(filepath.Join(s.dir, "jobs"))
	if err != nil {
		return
	}
	for _, e := range ents {
		if !idRe.MatchString(e.Name()) {
			continue
		}
		j, err := s.loadJob(e.Name())
		if err != nil {
			s.problem("job %s is damaged: %v", e.Name(), err)
			continue
		}
		if j.State == jobRunning {
			j.State, j.Note, j.Ended = jobUnknown, "stopped", s.now().UTC()
			if err := s.saveJob(j); err != nil {
				s.problem("job %s: cannot record its unknown outcome: %v", j.ID, err)
			}
			s.logf("keisi-hub: job %s was running when the hub stopped: outcome unknown, check %s", j.ID, j.Target)
			if j.Kind != kindAutomatic {
				os.RemoveAll(s.jobBinDir(j))
			}
		}
	}
}

// cleanup removes old reviews (and their downloads), old jobs, and
// downloads whose approval expired.
func (s *Server) cleanup() {
	now := s.now()
	ents, _ := os.ReadDir(filepath.Join(s.dir, "reviews"))
	for _, e := range ents {
		if !idRe.MatchString(e.Name()) {
			continue
		}
		id := e.Name()
		mu := s.reviewLock(id)
		mu.Lock()
		var m reviewMeta
		err := readJSONFile(filepath.Join(s.reviewDir(id), "meta.json"), maxSmallFile, &m)
		busy := false
		if err == nil {
			_, busy = s.appTargetBusy(m.App, m.Target)
		}
		switch {
		case err == nil && now.Sub(m.Created) > reviewMaxAge && !busy && !s.currentCandidate(&m):
			os.RemoveAll(s.reviewDir(id))
		case err == nil && !busy:
			var p pendingApproval
			perr := readJSONFile(s.pendingPath(id), maxSmallFile, &p)
			if perr == nil && (p.Version != pendingVersion || p.Review != id || p.Target != m.Target || p.App != m.App || p.Commit != m.Commit || p.Tag != m.Tag ||
				p.Expect != m.Base || !dlDirRe.MatchString(p.Dir) || p.statement().Validate() != nil) {
				perr = errCorrupt
			}
			switch {
			case perr == nil && p.NotAfter < now.Unix():
				s.dropPending(id, p.Dir)
			case errors.Is(perr, os.ErrNotExist):
				s.dropPending(id, "")
			case perr != nil:
				// Damaged (the pages only report it): dropped here.
				s.problem("the prepared approval of review %s was damaged and is dropped: %v", id, perr)
				s.dropPending(id, "")
			}
		case err != nil && !errors.Is(err, os.ErrNotExist):
			// A review whose meta.json does not read: no page shows it.
			// Reported once, and removed when the directory is as old as
			// any review may get.
			s.problemOnce("meta "+id, "review %s has a damaged meta.json (%v); it is removed when it is %d days old", id, err, int(reviewMaxAge/(24*time.Hour)))
			if fi, serr := os.Stat(s.reviewDir(id)); serr == nil && now.Sub(fi.ModTime()) > reviewMaxAge {
				os.RemoveAll(s.reviewDir(id))
			}
		}
		mu.Unlock()
	}
	jents, _ := os.ReadDir(filepath.Join(s.dir, "jobs"))
	for _, e := range jents {
		if j, err := s.loadJob(e.Name()); err == nil && j.State != jobRunning && now.Sub(j.Started) > jobMaxAge {
			os.RemoveAll(s.jobDir(e.Name()))
		}
	}
}

// ---- history ----------------------------------------------------------------------

type historyEntry struct {
	Version int       `json:"version"`
	Time    time.Time `json:"time"`
	App     string    `json:"app"`
	Target  string    `json:"target"`
	Tag     string    `json:"tag"`
	Commit  string    `json:"commit"`
	Base    string    `json:"base"`
	SHA256  string    `json:"sha256"`
	Signer  string    `json:"signer"`
	Job     string    `json:"job"`
	// Unconfirmed: the deploy exited 0 but the hub could not ask the
	// server what is live afterwards.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
	// Kind is the job's: kindAutomatic (then there is no Signer), or "".
	Kind string `json:"kind,omitempty"`
	// Branch and Rollback: as in jobRecord.
	Branch   string `json:"branch,omitempty"`
	Rollback bool   `json:"rollback,omitempty"`
}

// By is who shipped it, as the pages say it.
func (h *historyEntry) By() string {
	if h.Kind == kindAutomatic {
		return "automatically"
	}
	return "by " + h.Signer
}

// build is the build the entry is of.
func (h *historyEntry) build() review.Build {
	return review.Build{Commit: h.Commit, Label: h.Tag, Branch: h.Branch}
}

func (h *historyEntry) check() bool {
	_, errApp := ParseAppName(h.App)
	return h.Version == 1 && errApp == nil && review.ValidTag(h.Tag) && review.ValidSHA(h.Commit) &&
		review.ValidSHA(h.Base) && hex64.MatchString(h.SHA256) && idRe.MatchString(h.Job) &&
		(h.Kind == "" && keyNameRe.MatchString(h.Signer) || h.Kind == kindAutomatic && h.Signer == "") &&
		targetNameRe.MatchString(h.Target) && h.build().Validate() == nil
}

func (s *Server) appendHistory(j *jobRecord) {
	b, _ := json.Marshal(historyEntry{Version: 1, Time: j.Ended, App: j.App, Target: j.Target, Tag: j.Tag, Commit: j.Commit,
		Base: j.Base, SHA256: j.SHA256, Signer: j.Signer, Job: j.ID, Unconfirmed: j.Note != "", Kind: j.Kind, Branch: j.Branch, Rollback: j.Rollback})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := appendLine(filepath.Join(s.dir, "history.jsonl"), b); err != nil {
		s.logf("keisi-hub: cannot append to history.jsonl: %v", err)
	}
}

// readHistory returns every entry, newest first, and the line numbers of
// damaged lines.
func (s *Server) readHistory() ([]historyEntry, []int, error) {
	s.mu.Lock()
	data, err := readCapped(filepath.Join(s.dir, "history.jsonl"), 64<<20)
	s.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var out []historyEntry
	var bad []int
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	n := 0
	for sc.Scan() {
		n++
		var h historyEntry
		if decodeStrict(sc.Bytes(), &h) != nil || !h.check() {
			bad = append(bad, n)
			continue
		}
		out = append(out, h)
	}
	if sc.Err() != nil {
		bad = append(bad, n+1)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		bad = append(bad, n)
	}
	sort.SliceStable(out, func(i, k int) bool { return out[i].Time.After(out[k].Time) })
	return out, bad, nil
}

func (s *Server) getHistory(w http.ResponseWriter, r *http.Request, sess *session) {
	rows, bad, err := s.readHistory()
	if err != nil {
		s.problem("history.jsonl cannot be read: %v", err)
	}
	if len(bad) > 0 {
		s.problem("history.jsonl has %d damaged lines (%v)", len(bad), bad)
	}
	v := historyPageView{textCommon: textCommon{CSRF: sess.CSRF}, Damaged: bad}
	offered := map[string]bool{}
	for i := range rows {
		h := &rows[i]
		hv := historyRow{historyEntry: h}
		// One button for each release, at its latest ship.
		if key := h.App + " " + h.Target + " " + h.Commit; !offered[key] && s.canGoBack(h) {
			offered[key] = true
			hv.Back = true
		}
		v.Rows = append(v.Rows, hv)
	}
	s.renderText(w, http.StatusOK, pageHistory, v)
}

func (s *Server) getProblems(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderText(w, http.StatusOK, pageProblems, problemsView{textCommon: textCommon{CSRF: sess.CSRF}, Problems: s.problemList()})
}

// ---- the job page -------------------------------------------------------------------

// exitMeaning is keisi-ship's explanation of an exit status (tools/
// keisi-ship, step 7), for the hub.
func exitMeaning(j *jobRecord) string {
	switch {
	case j.State == jobRunning:
		return "Deploying. This page reloads itself."
	case j.Kind == kindAutomatic && j.Note == "binary-changed":
		return "The downloaded binary is not the one the hub checked (or is gone); nothing was sent. The hub downloads it again."
	case j.State == jobUnknown && j.Note == "stopped":
		return "The hub stopped while this deploy was running. Outcome unknown: check the server " + j.Target +
			" (journalctl -t keisi-deploy) and the live state on the dashboard."
	case j.State == jobUnknown && j.Exit == 255:
		return "ssh failed or the connection was lost (exit 255). No \"upload verified\" line above: almost certainly nothing was deployed (key refused, host key mismatch, no route). " +
			"\"upload verified\" above: deploy state unknown; check " + j.Target + " (journalctl -t keisi-deploy)."
	case j.State == jobUnknown:
		return "ssh could not be run or did not finish. Outcome unknown: check " + j.Target + " (journalctl -t keisi-deploy)."
	case j.Note == "binary-changed":
		return "The downloaded binary is not the one that was approved (or is gone); nothing was sent. Prepare again."
	case j.State == jobLive && j.Note == "live-differs":
		return "NOT confirmed live. The deploy exited 0, but afterwards " + j.Target + "'s record of what is live for " + j.App +
			" does not name " + j.Commit + ": something else may be live. Check the server (journalctl -t keisi-deploy) and the dashboard."
	case j.State == jobLive && j.Note == "live-unchecked":
		return "NOT confirmed live. The deploy exited 0, but the hub could not ask " + j.Target + " what is live afterwards, so it does not know whether " +
			j.App + " " + j.Tag + " is live. Check the dashboard (it asks again) or the server."
	case j.State == jobLive && j.Note != "":
		return "NOT confirmed live (" + j.Note + "). Check the server."
	case j.State == jobLive:
		return j.App + " " + j.Tag + " (" + j.Commit + ") is live on " + j.Target + "."
	}
	if j.Exit == exitNoBackup {
		again := "approve it again."
		if j.Kind == kindAutomatic {
			again = "tap \"Try again\" on the dashboard."
		}
		return "There was no good backup of " + j.App + " on " + j.Target + ", so nothing was deployed and the old version kept running. " +
			"What it said is below. If it is about the off-site backup, sudo keisi-backup-check on " + j.Target + " says more. Once the backup is good again, " + again +
			" In an emergency, sudo keisi-deploy-without-backup " + j.App + " there allows one deploy without a backup within the hour."
	}
	if j.Kind == kindAutomatic {
		switch j.Exit {
		case 79:
			return "Paused: a production copy is on " + j.Target + ", or the server could not rule it out. Nothing deployed. The hub tries again by itself."
		case 76:
			return "Something else was shipped to " + j.Target + " meanwhile. Nothing deployed. The hub asks what is live and tries again."
		case 75:
			return j.Target + " is busy with another deploy of " + j.App + ". Nothing deployed. The hub tries again."
		case 2:
			return j.Target + " does not take automatic deploys of " + j.App + " (keisi.shipHub.automatic is off there, or the request was refused: see what it said). Nothing deployed."
		case 97, -1:
		default:
			return fmt.Sprintf("%s did not keep the new version (keisi-deploy exited %d: usually the health check failed), and puts back what ran before. What it said is below. "+
				"The hub does not try this version again by itself; the dashboard has \"Try again\".", j.Target, j.Exit)
		}
	}
	switch j.Exit {
	case 76:
		return j.Target + "'s record of what is live for " + j.App + " changed while you were reviewing: it is no longer " + j.Base +
			" (another ship of " + j.App + " landed; its line above says what is live now). Nothing deployed. Review again against it."
	case 97:
		return "The upload to " + j.Target + " arrived damaged; nothing deployed."
	case 2:
		return j.Target + " refused the request (see its \"refused\" line above); nothing deployed."
	case 75:
		return j.Target + " is busy: another deploy of " + j.App + " is under way there. Nothing deployed."
	case 77:
		return j.Target + " refused the approval: the assertion is not valid or has expired, or its nonce is unknown, expired or already used (see its line above). Nothing deployed."
	case 78:
		return j.Target + " could not check the approval: its own configuration (keys file, rpId or origin) is wrong; see its line above and journalctl -t keisi-hub there. Nothing deployed."
	case -1:
		return "The deploy did not start."
	}
	return fmt.Sprintf("keisi-deploy on %s exited %d; %s %s is NOT confirmed live (see its output above; it rolls back on a failed health check).",
		j.Target, j.Exit, j.App, j.Tag)
}

// nonceSpent reports whether a job that did not end confirmed live reached the
// server with its approval, so the target may have consumed the nonce: any
// deploy attempt does (except when the hub never sent it).
func nonceSpent(j *jobRecord) bool {
	return j.Kind == "" && j.State != jobRunning && !jobConfirmed(j) && j.Note != "binary-changed" && !(j.State == jobFailed && j.Exit == -1)
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request, sess *session) {
	id, ok := pathID(r)
	if !ok {
		s.textError(w, r, http.StatusNotFound, "There is no such job.")
		return
	}
	j, err := s.loadJob(id)
	if errors.Is(err, os.ErrNotExist) {
		s.textError(w, r, http.StatusNotFound, "There is no such job.")
		return
	}
	if err != nil {
		s.problem("job %s is damaged: %v", id, err)
		s.textError(w, r, 500, "This job's record is damaged; see /problems. Check the server.")
		return
	}
	v := jobPageView{textCommon: textCommon{CSRF: sess.CSRF}, Job: j, Running: j.State == jobRunning, Confirmed: jobConfirmed(j), StateWord: jobStateWord(j),
		Outcome: exitMeaning(j), ReviewID: j.Review, Again: nonceSpent(j)}
	v.Automatic = j.Kind == kindAutomatic
	if raw, err := readCapped(filepath.Join(s.jobDir(id), "output.log"), maxJobOutput); err == nil {
		v.Lost = len(raw) >= maxJobOutput
		for _, l := range strings.Split(strings.TrimSuffix(string(review.Scrub(raw, "", false)), "\n"), "\n") {
			if l != "" || len(raw) > 0 {
				v.Output = append(v.Output, review.Text(l))
			}
		}
		if len(raw) == 0 {
			v.Output = nil
		}
	}
	out := strings.Join(textStrings(v.Output), "\n")
	verified := strings.Contains(out, "keisi-ship: upload verified")
	first, second := "The hub verified the approval (signed by "+j.Signer+")", j.Target+" reported: approval and upload checked"
	if j.Kind == kindAutomatic {
		first, second = "The hub downloaded and checked the build", j.Target+" reported: upload checked"
	}
	v.Steps = []jobStep{
		{Done: true, Label: first},
		{Done: verified || j.State == jobLive, Fail: !verified && j.State != jobRunning && j.State != jobLive, Label: second},
		lastStep(j),
	}
	s.renderText(w, http.StatusOK, pageJob, v)
}

// jobConfirmed: the deploy exited 0 and the server's record, asked
// afterwards, names the commit.
func jobConfirmed(j *jobRecord) bool { return j.State == jobLive && j.Note == "" }

// jobStateWord is a job's state as the pages say it: "live" only when
// confirmed.
func jobStateWord(j *jobRecord) string {
	if j.State == jobLive && !jobConfirmed(j) {
		return "ended, not confirmed live"
	}
	return j.State
}

// lastStep is the job page's last step: ticked only when confirmed.
func lastStep(j *jobRecord) jobStep {
	switch {
	case jobConfirmed(j):
		return jobStep{Done: true, Label: "Deployed and recorded as live"}
	case j.State == jobLive && j.Note == "live-unchecked":
		return jobStep{Unsure: true, Label: "Deployed (exit 0); not confirmed live: " + j.Target + " could not be asked afterwards"}
	case j.State == jobLive:
		return jobStep{Fail: true, Label: "Deployed (exit 0); not confirmed live: " + j.Target + "'s record names something else"}
	}
	return jobStep{Fail: j.State == jobFailed || j.State == jobUnknown, Label: "Deployed and recorded as live"}
}

func textStrings(t []review.Text) []string {
	out := make([]string, len(t))
	for i, x := range t {
		out[i] = string(x)
	}
	return out
}
