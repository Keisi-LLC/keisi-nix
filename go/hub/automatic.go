package hub

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/review"
)

// Automatic deploys (AppConfig.Automatic): every commit that becomes the head
// of an app's default branch, once its release.yml build has succeeded, goes
// to the app's one automatic target without an approval (Remote.
// DeployAutomatic, `auto ...`). Nothing here can reach any other target.
//
// Each commit is handled once. Its state is written to automatic/<app>/
// state.json before anything is sent, so neither a restart nor a second look
// deploys it again: after an operator has rolled keisi-home back by hand, it
// stays rolled back until the next merge. A deploy that failed (health
// check, damaged upload, refused, no good backup) is not tried again on its
// own either; the dashboard offers "Try again". What is only in the way (the server cannot
// be reached, is busy, holds a production copy) is waited out.
//
// One goroutine per app (autoLoop) runs autoStep, which is the only writer of
// the app's state but for "Try again" (both hold autoApp.step).

// An automatic app's phases.
const (
	autoIdle        = ""             // no commit looked at yet
	autoWaiting     = "waiting"      // its build has not finished, or not started
	autoBuildFailed = "build-failed" // the build failed, or left nothing to deploy; looked at again in case it is re-run
	autoReady       = "ready"        // built; to be sent at Next (Reason: what was in the way)
	autoFirst       = "first"        // the server says none or unknown: keisi-ship's
	autoSending     = "sending"      // a deploy job is running
	autoUnsure      = "unsure"       // sent, outcome unknown: ask the server what is live
	autoLive        = "live"         // handled: it went live
	autoFailed      = "failed"       // handled: it did not
)

// Why a commit waits in autoReady, or ended in autoFailed or autoBuildFailed.
const (
	whyNone        = ""
	whyUnreachable = "unreachable" // the server could not be asked
	whyBadReply    = "bad-reply"   // it answered something keisi-ship would refuse
	whyBusy        = "busy"        // another deploy there (75)
	whyMoved       = "moved"       // something else went live meanwhile (76)
	whyCopy        = "copy"        // a production copy is there (79)
	whyLost        = "lost"        // the connection broke before the upload was checked
	whyDownload    = "download"    // the build could not be downloaded
	whyExpired     = "expired"     // GitHub no longer has the build
	whyUnusable    = "unusable"    // the build is not one keisi-ship would take
	whyRefused     = "refused"     // exit 2
	whyDamaged     = "damaged"     // exit 97
	whyBackup      = "backup"      // there was no good backup, so nothing was deployed (74)
	whyHealth      = "health"      // any other status: keisi-deploy failed and rolled back
	whyDiffers     = "differs"     // exit 0, but the server says something else is live
	whyUnknown     = "unknown"     // the outcome could not be learned
	whyTries       = "tries"       // too many passing troubles
	whyState       = "state"       // the hub lost its record of what it handled
)

var autoPhases = map[string]bool{autoIdle: true, autoWaiting: true, autoBuildFailed: true, autoReady: true, autoFirst: true,
	autoSending: true, autoUnsure: true, autoLive: true, autoFailed: true}

var autoReasons = map[string]bool{whyNone: true, whyUnreachable: true, whyBadReply: true, whyBusy: true, whyMoved: true, whyCopy: true,
	whyLost: true, whyDownload: true, whyExpired: true, whyUnusable: true, whyRefused: true, whyDamaged: true, whyBackup: true, whyHealth: true,
	whyDiffers: true, whyUnknown: true, whyTries: true, whyState: true}

const (
	// autoLate: after this long without a deploy, say so once.
	autoLate = 2 * time.Hour
	// autoRecheck: how often a failed or very late build is looked at again.
	autoRecheck = 10 * time.Minute
	autoPaused  = 5 * time.Minute  // until asking again after a 79
	autoSettled = 15 * time.Minute // a deploy of unknown outcome has ended by then
	// autoMaxSends bounds the uploads of one commit; a paused one does not
	// count.
	autoMaxSends = 10
	// maxHandled is how many handled commits are remembered.
	maxHandled = 200
)

// autoState is what the hub knows about an app's automatic deploys: the
// newest commit it has looked at, and every commit it is done with.
type autoState struct {
	Version int    `json:"version"`
	App     string `json:"app"`
	Branch  string `json:"branch"`
	Target  string `json:"target"`

	Commit  string    `json:"commit"`
	Label   string    `json:"label"` // "" until its build is found
	Phase   string    `json:"phase"`
	Reason  string    `json:"reason"`
	Since   time.Time `json:"since"`   // when the commit was first seen, or tried again
	Changed time.Time `json:"changed"` // of Phase
	Next    time.Time `json:"next"`    // nothing is tried before
	Tries   int       `json:"tries"`   // troubles in a row, for the backoff
	Sends   int       `json:"sends"`   // uploads begun
	Job     string    `json:"job"`     // the last deploy job
	Told    bool      `json:"told"`    // "this is taking long" was said

	// The downloaded binary, kept until the commit is handled.
	SHA256 string `json:"sha256"`
	Dir    string `json:"dir"`

	Handled []string `json:"handled"` // oldest first
}

func (st *autoState) check(app string) bool {
	ok := st.Version == 1 && st.App == app && review.ValidBranch(st.Branch) && targetNameRe.MatchString(st.Target) &&
		autoPhases[st.Phase] && autoReasons[st.Reason] && st.Tries >= 0 && st.Sends >= 0 &&
		(st.Commit == "") == (st.Phase == autoIdle) && (st.Commit == "" || review.ValidSHA(st.Commit)) &&
		(st.Label == "" || review.ValidTag(st.Label)) && (st.Job == "" || idRe.MatchString(st.Job)) &&
		(st.SHA256 == "") == (st.Dir == "") && (st.Dir == "" || dlDirRe.MatchString(st.Dir) && hex64.MatchString(st.SHA256)) &&
		len(st.Handled) <= maxHandled
	for _, c := range st.Handled {
		ok = ok && review.ValidSHA(c)
	}
	return ok
}

// done: the commit is handled; only a new one, or "Try again", goes on.
func (st *autoState) done() bool { return st.Phase == autoLive || st.Phase == autoFailed }

func (st *autoState) handled() {
	if !contains(st.Handled, st.Commit) {
		st.Handled = append(st.Handled, st.Commit)
	}
	if n := len(st.Handled); n > maxHandled {
		st.Handled = append([]string(nil), st.Handled[n-maxHandled:]...)
	}
}

// begin starts over for commit.
func (st *autoState) begin(commit string, now time.Time) {
	*st = autoState{Version: 1, App: st.App, Branch: st.Branch, Target: st.Target, Handled: st.Handled,
		Commit: commit, Phase: autoWaiting, Since: now, Changed: now}
}

// autoApp is one automatic app at run time.
type autoApp struct {
	app  string
	step sync.Mutex // held by whoever changes the state
	kick chan struct{}

	mu sync.Mutex
	st autoState
	// lost: the state file was damaged, so which commits were handled is not
	// known. The next head is taken for handled.
	lost bool
	// GitHub trouble, in memory: what it was and when to ask again.
	ghErr  ghErr
	ghWait time.Duration
	ghNext time.Time
}

func (a *autoApp) get() autoState {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.st
	st.Handled = append([]string(nil), a.st.Handled...)
	return st
}

func (a *autoApp) wake() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

func (s *Server) autoDir(app string) string { return filepath.Join(s.dir, "automatic", app) }

// setAuto writes the state, then shows it. Whoever is about to send must not
// go on when it cannot be written.
func (s *Server) setAuto(a *autoApp, st *autoState) error {
	if err := writeJSONFile(filepath.Join(s.autoDir(a.app), "state.json"), st); err != nil {
		s.logf("keisi-hub: %s: cannot save the automatic deploys' state: %v", a.app, err)
		return err
	}
	a.mu.Lock()
	a.st = *st
	a.st.Handled = append([]string(nil), st.Handled...)
	a.mu.Unlock()
	return nil
}

// loadAuto reads the state of every automatic app back. A deploy that was
// under way when the hub stopped has an unknown outcome: the server is asked
// before anything else.
func (s *Server) loadAuto() error {
	s.auto = map[string]*autoApp{}
	for app, c := range s.cfg.Apps {
		if c.Automatic == nil {
			continue
		}
		if err := mkdirs(s.autoDir(app)); err != nil {
			return err
		}
		a := &autoApp{app: app, kick: make(chan struct{}, 1)}
		fresh := autoState{Version: 1, App: app, Branch: c.Automatic.Branch, Target: c.Automatic.Target}
		var st autoState
		err := readJSONFile(filepath.Join(s.autoDir(app), "state.json"), maxSmallFile, &st)
		switch {
		case errors.Is(err, os.ErrNotExist):
			st = fresh
		case err != nil || !st.check(app):
			s.problem("the state of %s's automatic deploys is damaged: what is on its default branch now is not deployed by itself (use \"Try again\")", app)
			st, a.lost = fresh, true
		case st.Target != fresh.Target:
			// Another server: nothing was handled there.
			st = fresh
		case st.Branch != fresh.Branch:
			fresh.Handled = st.Handled
			st = fresh
		}
		if st.Phase == autoSending {
			s.autoAfterStop(&st)
		}
		// Downloads nothing names any more.
		ents, _ := os.ReadDir(s.autoDir(app))
		for _, e := range ents {
			if dlDirRe.MatchString(e.Name()) && e.Name() != st.Dir {
				os.RemoveAll(filepath.Join(s.autoDir(app), e.Name()))
			}
		}
		a.st = st
		s.auto[app] = a
	}
	return nil
}

// uploadVerified: the job's output says the server had the whole binary, so
// it may have deployed it. Without that line nothing was.
func (s *Server) uploadVerified(job string) bool {
	if !idRe.MatchString(job) {
		return false
	}
	out, err := readCapped(filepath.Join(s.jobDir(job), "output.log"), maxJobOutput)
	return err == nil && strings.Contains(string(out), "keisi-ship: upload verified")
}

// autoAfterStop settles a deploy the hub did not see the end of.
func (s *Server) autoAfterStop(st *autoState) {
	st.Changed, st.Next = s.now(), time.Time{}
	if s.uploadVerified(st.Job) {
		st.Phase, st.Reason = autoUnsure, whyUnknown
	} else {
		st.Phase, st.Reason = autoReady, whyLost
	}
}

// autoLoop looks after one app until ctx ends.
func (s *Server) autoLoop(ctx context.Context, app string) {
	a := s.auto[app]
	t := time.NewTicker(time.Duration(s.cfg.AutomaticPollSeconds) * time.Second)
	defer t.Stop()
	for {
		s.autoStep(ctx, a)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.kick:
		}
	}
}

// autoStep does what can be done now for an app's newest commit. It waits for
// a deploy it starts.
//
// GitHub requests: one when there is nothing to do (the branch's head); four
// while its build runs, five and the download once it has finished.
func (s *Server) autoStep(ctx context.Context, a *autoApp) {
	a.step.Lock()
	defer a.step.Unlock()
	st := a.get()
	now := s.now()
	if st.Phase == autoUnsure {
		if now.Before(st.Next) {
			return
		}
		if !s.autoSettle(ctx, a, &st) {
			return
		}
	}
	a.mu.Lock()
	wait := now.Before(a.ghNext)
	a.mu.Unlock()
	if wait {
		return
	}
	head, err := s.rev.BranchHead(ctx, a.app)
	if !s.autoGitHub(ctx, a, err) {
		return
	}
	switch {
	case a.lost:
		st.begin(head, now)
		st.Phase, st.Reason = autoFailed, whyState
		st.handled()
		if s.setAuto(a, &st) == nil {
			a.lost = false
		}
		return
	case head == st.Commit:
		if st.done() {
			return
		}
	case contains(st.Handled, head):
		// Done with once already: the branch was put back, or GitHub answered
		// from a copy that is behind. Neither deploys it again.
		return
	default:
		s.autoDropBinary(&st)
		st.begin(head, now)
		if s.setAuto(a, &st) != nil {
			return
		}
		s.logf("keisi-hub: %s: %s is the new head of %s", a.app, head, st.Branch)
	}
	if now.Before(st.Next) {
		return
	}
	s.autoDeploy(ctx, a, &st)
}

// autoGitHub notes whether GitHub could be asked: true if err is nil.
func (s *Server) autoGitHub(ctx context.Context, a *autoApp, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case err == nil:
		a.ghErr, a.ghWait, a.ghNext = ghOK, 0, time.Time{}
		return true
	case errors.Is(err, github.ErrForbidden):
		// The token or the rate limit: asking on makes it worse.
		a.ghErr = ghForbidden
		a.ghWait = min(a.ghWait*2+time.Minute, time.Hour)
		a.ghNext = s.now().Add(a.ghWait)
	default:
		a.ghErr = ghFailed
	}
	s.logf("keisi-hub: %s: GitHub could not be asked about the default branch: %v", a.app, err)
	return false
}

// autoBackoff is 1, 2, 4 ... 30 minutes.
func autoBackoff(tries int) time.Duration {
	if tries > 5 {
		tries = 5
	}
	return min(time.Minute<<max(tries-1, 0), 30*time.Minute)
}

// autoTrouble waits a passing trouble out.
func (s *Server) autoTrouble(ctx context.Context, a *autoApp, st *autoState, why string) {
	if ctx.Err() != nil && why != whyLost {
		return // the hub is stopping: that is what was in the way
	}
	now := s.now()
	if st.Phase != autoReady {
		st.Changed = now
	}
	st.Tries++
	st.Phase, st.Reason, st.Next = autoReady, why, now.Add(autoBackoff(st.Tries))
	s.logf("keisi-hub: %s %s: not deployed yet (%s), next try in %s", a.app, st.Commit, why, autoBackoff(st.Tries))
	s.autoTellLate(ctx, a, st, st.Target+" doesn't have the new build yet.")
	s.setAuto(a, st)
}

// autoTellLate says once that a commit has not gone live for autoLate.
func (s *Server) autoTellLate(ctx context.Context, a *autoApp, st *autoState, body string) {
	if st.Told || s.now().Sub(st.Since) < autoLate {
		return
	}
	st.Told = true
	if s.setAuto(a, st) != nil {
		return // it would be said again and again
	}
	s.pushAll(ctx, a.app+" is taking long", body, "/")
}

// autoEnd is the end of a commit: live, or not.
func (s *Server) autoEnd(ctx context.Context, a *autoApp, st *autoState, phase, why string) {
	st.Phase, st.Reason, st.Changed, st.Next, st.Tries = phase, why, s.now(), time.Time{}, 0
	st.handled()
	s.autoDropBinary(st)
	saved := s.setAuto(a, st) == nil
	s.logf("keisi-hub: %s %s: %s on %s %s", a.app, st.Commit, phase, st.Target, why)
	if phase == autoLive {
		s.kickCandidates()
		return
	}
	if saved {
		url := "/"
		if st.Job != "" {
			url = "/job/" + st.Job
		}
		body := "The new build is not live on " + st.Target + ". Tap to see why."
		if why == whyBackup {
			body = "There is no good backup, so " + st.Target + " keeps the old version. Tap to see what to do."
		}
		s.pushAll(ctx, a.app+": deploy failed", body, url)
	}
}

func (s *Server) autoDropBinary(st *autoState) {
	if dlDirRe.MatchString(st.Dir) {
		os.RemoveAll(filepath.Join(s.autoDir(st.App), st.Dir))
	}
	st.Dir, st.SHA256 = "", ""
}

// autoBuildEnded records a build there is nothing to deploy from. It is
// looked at again later: a re-run gives the same commit another chance.
func (s *Server) autoBuildEnded(ctx context.Context, a *autoApp, st *autoState, why string, err error) {
	news := st.Phase != autoBuildFailed
	if news {
		st.Changed = s.now()
		s.logf("keisi-hub: %s %s: no build to deploy: %v", a.app, st.Commit, err)
	}
	st.Phase, st.Reason, st.Next = autoBuildFailed, why, s.now().Add(autoRecheck)
	if s.setAuto(a, st) == nil && news {
		s.pushAll(ctx, a.app+": build failed", "Nothing new went to "+st.Target+". Look at the build on GitHub.", "/")
	}
}

// autoDeploy takes st's commit, the branch's head, as far as it goes now.
func (s *Server) autoDeploy(ctx context.Context, a *autoApp, st *autoState) {
	var ref review.ArtifactRef
	if st.SHA256 == "" {
		bb, err := s.rev.FindBranchBuild(ctx, a.app, st.Commit)
		var rf *review.Refusal
		asked := errors.As(err, &rf) && rf.Err == nil
		switch {
		case err == nil:
			ref, st.Label = bb.Artifact, bb.Label
			s.autoGitHub(ctx, a, nil)
		case !asked:
			s.autoGitHub(ctx, a, err)
			return
		case rf.Code == review.CodeBranchMoved:
			return // a newer commit: the next look takes it
		case rf.Code == review.CodeBuildNotStarted || rf.Code == review.CodeBuildRunning:
			if st.Phase == autoBuildFailed {
				st.Since, st.Told = s.now(), false // a re-run
			}
			if st.Phase != autoWaiting {
				st.Phase, st.Reason, st.Changed, st.Next = autoWaiting, whyNone, s.now(), time.Time{}
				s.setAuto(a, st)
			}
			if s.now().Sub(st.Since) >= autoLate {
				st.Next = s.now().Add(autoRecheck)
				s.autoTellLate(ctx, a, st, "Its build has not finished. Look at it on GitHub.")
				s.setAuto(a, st)
			}
			return
		case rf.Code == review.CodeBuildFailed:
			s.autoBuildEnded(ctx, a, st, whyNone, err)
			return
		case rf.Code == review.CodeArtifactExpired:
			s.autoBuildEnded(ctx, a, st, whyExpired, err)
			return
		default:
			s.autoBuildEnded(ctx, a, st, whyUnusable, err)
			return
		}
	}

	live, err := askLive(ctx, s.remote, st.Target, a.app)
	if ctx.Err() != nil {
		return
	}
	s.dash.setLive(a.app, st.Target, live, err)
	switch {
	case errors.Is(err, ErrRemote):
		s.autoTrouble(ctx, a, st, whyUnreachable)
		return
	case err != nil:
		s.autoTrouble(ctx, a, st, whyBadReply)
		return
	case live.Kind != review.LiveCommit:
		// `auto` takes no "none" or "unknown": the first release is a
		// keisi-ship one. Nothing to report; the dashboard says it.
		if st.Phase != autoFirst {
			st.Changed = s.now()
		}
		st.Phase, st.Reason, st.Next = autoFirst, whyNone, s.now().Add(autoRecheck)
		s.setAuto(a, st)
		return
	case live.Commit == st.Commit:
		st.Label = live.Tag
		s.autoEnd(ctx, a, st, autoLive, whyNone)
		return
	}

	if st.SHA256 == "" && !s.autoDownload(ctx, a, st, ref) {
		return
	}
	s.autoSend(ctx, a, st, live.Commit)
}

// autoDownload fetches the build and records its SHA-256.
func (s *Server) autoDownload(ctx context.Context, a *autoApp, st *autoState, ref review.ArtifactRef) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	name := "dl-" + newID()
	dir := filepath.Join(s.autoDir(a.app), name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		s.logf("keisi-hub: %s: %v", a.app, err)
		s.autoTrouble(ctx, a, st, whyDownload)
		return false
	}
	art, err := s.rev.DownloadArtifact(ctx, a.app, ref, dir)
	if err != nil {
		os.RemoveAll(dir)
		var rf *review.Refusal
		if errors.As(err, &rf) && rf.Err == nil {
			s.logf("keisi-hub: %s %s: %v", a.app, st.Commit, err)
			st.Job = ""
			s.autoEnd(ctx, a, st, autoFailed, whyUnusable)
			return false
		}
		s.logf("keisi-hub: %s %s: download: %v", a.app, st.Commit, err)
		s.autoTrouble(ctx, a, st, whyDownload)
		return false
	}
	os.Remove(art.ZipPath)
	st.Dir, st.SHA256 = name, art.SHA256
	return true
}

// autoSend sends the downloaded binary and waits for the end. The state says
// "sending" on disk before the first byte leaves.
func (s *Server) autoSend(ctx context.Context, a *autoApp, st *autoState, expect string) {
	if ctx.Err() != nil || !s.addWork() {
		return // stopping
	}
	defer s.jobsWG.Done()
	old := st.Job
	paused := time.Time{} // since when a production copy has been in the way
	if st.Phase == autoReady && st.Reason == whyCopy {
		paused = st.Changed
	}
	j := &jobRecord{ID: newID(), Kind: kindAutomatic, App: a.app, Target: st.Target, Tag: st.Label, Commit: st.Commit, Base: expect,
		SHA256: st.SHA256, Dir: st.Dir, Branch: st.Branch}
	release, err := s.beginJob(j)
	if err != nil {
		s.autoTrouble(ctx, a, st, whyBusy)
		return
	}
	st.Phase, st.Reason, st.Job, st.Changed = autoSending, whyNone, j.ID, s.now()
	st.Sends++
	if s.setAuto(a, st) != nil {
		// Not written: not sent.
		release()
		os.RemoveAll(s.jobDir(j.ID))
		st.Job = old
		return
	}
	// The job of a try that only met a passing trouble makes room for this
	// one (a production copy can stay for days).
	if idRe.MatchString(old) {
		os.RemoveAll(s.jobDir(old))
	}
	s.logf("keisi-hub: job %s: deploying %s %s (%s) to %s automatically, sha256 %s", j.ID, a.app, st.Label, st.Commit, st.Target, st.SHA256)
	req := AutoRequest{App: j.App, SHA256: j.SHA256, Commit: j.Commit, Tag: j.Tag, Expect: j.Base}
	s.runJob(j, release, func(ctx context.Context, bin io.Reader, out io.Writer) (int, error) {
		return s.remote.DeployAutomatic(ctx, j.Target, req, bin, out)
	})

	passing := func(why string) {
		if st.Sends >= autoMaxSends {
			s.autoEnd(ctx, a, st, autoFailed, whyTries)
			return
		}
		s.autoTrouble(ctx, a, st, why)
	}
	unsure := func() {
		st.Phase, st.Reason, st.Changed, st.Next = autoUnsure, whyUnknown, s.now(), time.Time{}
		s.setAuto(a, st)
		a.wake()
	}
	switch {
	case jobConfirmed(j):
		s.autoEnd(ctx, a, st, autoLive, whyNone)
	case j.State == jobLive && j.Note == "live-unchecked":
		unsure()
	case j.State == jobLive:
		s.autoEnd(ctx, a, st, autoFailed, whyDiffers)
	case j.State == jobUnknown:
		if s.uploadVerified(j.ID) {
			unsure()
		} else {
			passing(whyLost)
		}
	case j.Exit == -1:
		s.autoDropBinary(st)
		passing(whyDownload)
	case j.Exit == 79:
		st.Sends--
		st.Tries = 0
		if st.Changed = paused; paused.IsZero() {
			st.Changed = s.now()
		}
		st.Phase, st.Reason, st.Next = autoReady, whyCopy, s.now().Add(autoPaused)
		s.setAuto(a, st)
	case j.Exit == 75:
		passing(whyBusy)
	case j.Exit == 76:
		passing(whyMoved)
	case j.Exit == 2:
		s.autoEnd(ctx, a, st, autoFailed, whyRefused)
	case j.Exit == 97:
		s.autoEnd(ctx, a, st, autoFailed, whyDamaged)
	case j.Exit == exitNoBackup:
		s.autoEnd(ctx, a, st, autoFailed, whyBackup)
	default:
		s.autoEnd(ctx, a, st, autoFailed, whyHealth)
	}
}

// autoSettle finds out how a deploy of unknown outcome ended, by asking what
// is live. false: not known yet.
func (s *Server) autoSettle(ctx context.Context, a *autoApp, st *autoState) bool {
	live, err := askLive(ctx, s.remote, st.Target, a.app)
	if ctx.Err() != nil {
		return false
	}
	s.dash.setLive(a.app, st.Target, live, err)
	switch {
	case err == nil && live.Kind == review.LiveCommit && live.Commit == st.Commit:
		s.jobWentLive(st.Job, live.When)
		s.autoEnd(ctx, a, st, autoLive, whyNone)
		return true
	case err == nil && s.now().Sub(st.Changed) >= autoSettled:
		// It had the binary and something else is live: the deploy failed, or
		// somebody has gone back since. Either way not again on its own.
		s.autoEnd(ctx, a, st, autoFailed, whyUnknown)
		return true
	}
	st.Next = s.now().Add(2 * time.Minute)
	s.setAuto(a, st)
	return false
}

// jobWentLive corrects the record of an automatic job whose end the hub did
// not see: the server had its whole binary, and recorded its commit as live
// while the job was running. Anything else leaves the record as it is.
func (s *Server) jobWentLive(id, when string) {
	j, err := s.loadJob(id)
	t, terr := time.Parse(time.RFC3339, when)
	if err != nil || terr != nil || j.Kind != kindAutomatic || j.State != jobUnknown ||
		t.Before(j.Started.Add(-5*time.Minute)) || t.After(j.Started.Add(DeployTimeout+5*time.Minute)) {
		return
	}
	j.State, j.Note, j.Ended = jobLive, "", t.UTC()
	if err := s.saveJob(j); err != nil {
		s.logf("keisi-hub: job %s: cannot save: %v", id, err)
		return
	}
	s.appendHistory(j)
	s.logf("keisi-hub: job %s: went live after all", id)
}

// postRetry is "Try again": the newest commit gets another chance, from the
// start. It changes nothing about where it goes, and needs no key for the
// same reason the first try did not.
func (s *Server) postRetry(w http.ResponseWriter, r *http.Request, sess *session) {
	a, ok := s.auto[r.PathValue("app")]
	if !ok {
		s.textError(w, r, http.StatusNotFound, "That app has no automatic deploys.")
		return
	}
	if !a.step.TryLock() {
		s.textError(w, r, http.StatusConflict, "The hub is working on this app right now. Look at the dashboard.")
		return
	}
	defer a.step.Unlock()
	st := a.get()
	if st.Phase != autoFailed && st.Phase != autoBuildFailed && st.Phase != autoReady && st.Phase != autoFirst {
		s.textError(w, r, http.StatusConflict, "There is nothing to try again.")
		return
	}
	s.autoDropBinary(&st)
	var keep []string
	for _, c := range st.Handled {
		if c != st.Commit {
			keep = append(keep, c)
		}
	}
	st.Handled = keep
	st.begin(st.Commit, s.now())
	if s.setAuto(a, &st) != nil {
		s.textError(w, r, 500, "The hub could not save that.")
		return
	}
	s.logf("keisi-hub: %s %s: the operator asked to try again", a.app, st.Commit)
	a.wake()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
