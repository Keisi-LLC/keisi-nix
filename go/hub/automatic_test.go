package hub

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/internal/fakegithub"
)

func (e *env) liveOn(target string) string {
	e.rm.mu.Lock()
	defer e.rm.mu.Unlock()
	return e.rm.live[testApp+" "+target]
}

func (e *env) sent() []string {
	e.rm.mu.Lock()
	defer e.rm.mu.Unlock()
	return append([]string(nil), e.rm.autos...)
}

// remote changes the fake servers under their lock.
func (e *env) remote(f func(*fakeRemote)) {
	e.rm.mu.Lock()
	defer e.rm.mu.Unlock()
	f(e.rm)
}

func TestAutomaticDeploy(t *testing.T) {
	e := newAutoEnv(t, nil)
	st := e.step()
	label := e.gh.BranchLabel(fakegithub.Release)
	if st.Phase != autoLive || st.Label != label || !contains(st.Handled, fakegithub.Release) {
		t.Fatalf("%+v", st)
	}
	want := home + " auto " + testApp + " " + e.gh.BinarySHA256(fakegithub.Release) + " " + fakegithub.Release + " " + label + " " + fakegithub.Base
	if s := e.sent(); len(s) != 1 || s[0] != want {
		t.Fatalf("sent %q, want %q", s, want)
	}
	if e.liveOn(prod) != fakegithub.Base+" "+fakegithub.BaseTag || len(e.rm.deploys) != 0 {
		t.Fatal("production was touched")
	}
	j, err := e.s.loadJob(st.Job)
	if err != nil || j.Kind != kindAutomatic || !jobConfirmed(j) || j.Signer != "" || j.Branch != "main" {
		t.Fatalf("%+v %v", j, err)
	}
	// The binary is not kept, and nobody was told: nothing went wrong.
	if m, _ := filepath.Glob(filepath.Join(e.s.autoDir(testApp), "dl-*")); len(m) != 0 {
		t.Fatal(m)
	}
	if p := e.pushes(); len(p) != 0 {
		t.Fatal(p)
	}
	c := e.login()
	wantIn(t, "history", c.page("/history"), "automatically", label)
	wantIn(t, "dashboard", c.page("/"), "automatic, <a", label)
	wantIn(t, "job", c.page("/job/"+st.Job), "nobody: automatic", "is live on "+home)

	// Handled: one request to GitHub a look, and nothing sent, also after a
	// restart.
	n := len(e.gh.Requests())
	e.step()
	if got := e.gh.Requests()[n:]; len(got) != 1 || !strings.Contains(got[0], "git/ref/heads/main") {
		t.Fatalf("an idle look asks %v", got)
	}
	e.start()
	e.step()
	if s := e.sent(); len(s) != 1 {
		t.Fatalf("sent again: %v", s)
	}
}

// After an operator has rolled the automatic server back by hand, the hub
// leaves it there until the next merge.
func TestRollbackOnHomeSticks(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.step()
	e.rm.setLive(testApp, home, fakegithub.Base, fakegithub.BaseTag)
	for i := 0; i < 3; i++ {
		e.clk.add(time.Hour)
		e.look()
		if st := e.step(); st.Phase != autoLive {
			t.Fatalf("%+v", st)
		}
	}
	e.start()
	e.step()
	if s := e.sent(); len(s) != 1 {
		t.Fatalf("undone: %v", s)
	}
	next := e.merge("Next", map[string]string{"main.go": "package main\n"})
	if st := e.step(); st.Phase != autoLive || !strings.HasPrefix(e.liveOn(home), next) {
		t.Fatalf("%+v, live %s", st, e.liveOn(home))
	}
	// The branch is put back to a commit that was handled: not deployed.
	e.gh.SetBranch(fakegithub.Release, "")
	e.step()
	if s := e.sent(); len(s) != 2 {
		t.Fatalf("a handled commit was sent again: %v", s)
	}
}

// What is in the way passes: the hub waits, and the binary is kept.
func TestAutomaticWaitsTroubleOut(t *testing.T) {
	cases := []struct {
		name   string
		set    func(*fakeRemote)
		reason string
		word   string
	}{
		{"copy", func(f *fakeRemote) { f.autoExit = 79 }, whyCopy, "Paused: a production copy is here"},
		{"busy", func(f *fakeRemote) { f.autoExit = 75 }, whyBusy, "This server is busy"},
		{"moved", func(f *fakeRemote) { f.autoExit = 76 }, whyMoved, "about to be deployed"},
		{"lost before the upload", func(f *fakeRemote) { f.autoExit = 255 }, whyLost, "The connection broke"},
		{"unreachable", func(f *fakeRemote) { f.down[home] = true }, whyUnreachable, "reach this server; trying again"},
	}
	for _, cs := range cases {
		t.Run(cs.name, func(t *testing.T) {
			e := newAutoEnv(t, nil)
			e.remote(cs.set)
			st := e.step()
			if st.Phase != autoReady || st.Reason != cs.reason || contains(st.Handled, fakegithub.Release) || !st.Next.After(e.clk.now()) {
				t.Fatalf("%+v", st)
			}
			c := e.login()
			wantIn(t, "dashboard", c.page("/"), cs.word, "Try again")
			// Not before its time.
			n := len(e.sent())
			e.step()
			if len(e.sent()) != n {
				t.Fatal("no backoff")
			}
			if len(e.pushes()) != 0 {
				t.Fatalf("a passing trouble was reported: %v", e.pushes())
			}
			e.remote(func(f *fakeRemote) { f.autoExit = 0; f.down = map[string]bool{} })
			e.clk.add(30 * time.Minute)
			if st := e.step(); st.Phase != autoLive {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// A production copy can stay for days: never a failure, never a message, and
// one job's record, not hundreds.
func TestAutomaticPausedForDays(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoExit = 79 })
	var since time.Time
	for i := 0; i < 3*autoMaxSends; i++ {
		e.clk.add(autoPaused)
		st := e.step()
		if i == 0 {
			since = st.Changed
		}
		if st.Phase != autoReady || st.Reason != whyCopy || !st.Changed.Equal(since) {
			t.Fatalf("look %d: %+v", i, st)
		}
	}
	jobs, _ := os.ReadDir(filepath.Join(e.cfg.StateDir, "jobs"))
	if len(jobs) != 1 || len(e.pushes()) != 0 || len(e.sent()) != 3*autoMaxSends {
		t.Fatalf("%d jobs, %v, %d sent", len(jobs), e.pushes(), len(e.sent()))
	}
}

// Other troubles end some time, and are said once when they last.
func TestAutomaticGivesUp(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoExit = 75 })
	var st autoState
	for i := 0; i < autoMaxSends+3; i++ {
		e.clk.add(31 * time.Minute)
		st = e.step()
	}
	if st.Phase != autoFailed || st.Reason != whyTries || len(e.sent()) != autoMaxSends {
		t.Fatalf("%+v, %d sent", st, len(e.sent()))
	}
	p := e.pushes()
	if len(p) != 2 || p[0] != "demo is taking long | home doesn't have the new build yet. | /" || !strings.HasPrefix(p[1], "demo: deploy failed | The new build is not live on home. Tap to see why. | /job/") {
		t.Fatalf("%q", p)
	}
}

// A failed deploy is final for its commit until the operator says otherwise.
func TestAutomaticFailureIsFinal(t *testing.T) {
	for exit, why := range map[int]string{1: whyHealth, 2: whyRefused, 97: whyDamaged} {
		e := newAutoEnv(t, nil)
		e.remote(func(f *fakeRemote) { f.autoExit = exit })
		st := e.step()
		if st.Phase != autoFailed || st.Reason != why {
			t.Fatalf("exit %d: %+v", exit, st)
		}
		e.remote(func(f *fakeRemote) { f.autoExit = 0 })
		for i := 0; i < 3; i++ {
			e.clk.add(time.Hour)
			e.step()
		}
		e.start()
		e.step()
		if len(e.sent()) != 1 {
			t.Fatalf("exit %d: sent again by itself", exit)
		}
		if p := e.pushes(); len(p) != 1 || p[0] != "demo: deploy failed | The new build is not live on home. Tap to see why. | /job/"+st.Job {
			t.Fatalf("exit %d: %q", exit, p)
		}
		c := e.login()
		d := c.page("/")
		wantIn(t, "dashboard", d, "Try again", "/job/"+st.Job, `action="/app/demo/retry"`)

		// "Try again" needs the session, the form's token and the origin.
		if r := e.anon().form("/app/demo/retry", nil); r.Code == http.StatusSeeOther && r.Header.Get("Location") == "/" {
			t.Fatal("no session needed")
		}
		if r := c.do("POST", "/app/demo/retry", map[string][]string{}, nil); r.Code == http.StatusSeeOther {
			t.Fatal("no CSRF token needed")
		}
		if r := c.form("/app/nope/retry", nil); r.Code != http.StatusNotFound {
			t.Fatal(r.Code)
		}
		if got := e.s.auto[testApp].get(); got.Phase != autoFailed {
			t.Fatalf("%+v", got)
		}
		if r := c.form("/app/demo/retry", nil); r.Code != http.StatusSeeOther {
			t.Fatal(r.Code, r.Body)
		}
		if st := e.step(); st.Phase != autoLive || len(e.sent()) != 2 {
			t.Fatalf("exit %d: after Try again: %+v", exit, st)
		}
		if r := c.form("/app/demo/retry", nil); r.Code != http.StatusConflict {
			t.Fatalf("Try again on a live commit: %d", r.Code)
		}
	}
}

// No good backup on the server: nothing was deployed, which is said, with
// what to do; and "Try again" is enough once the backup is good again.
func TestAutomaticWithoutABackup(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoExit, f.autoVerified = exitNoBackup, true })
	st := e.step()
	if st.Phase != autoFailed || st.Reason != whyBackup {
		t.Fatalf("%+v", st)
	}
	// It does not go round by itself, also not after a restart.
	for range 3 {
		e.clk.add(time.Hour)
		e.step()
	}
	e.start()
	e.step()
	if p := e.pushes(); len(e.sent()) != 1 || len(p) != 1 ||
		p[0] != "demo: deploy failed | There is no good backup, so home keeps the old version. Tap to see what to do. | /job/"+st.Job {
		t.Fatalf("%d sent, %q", len(e.sent()), p)
	}
	c := e.login()
	wantIn(t, "dashboard", c.page("/"), "Not deployed: there is no good backup", "Try again")
	wantIn(t, "job", c.page("/job/"+st.Job), "There was no good backup of demo on home, so nothing was deployed and the old version kept running.",
		"If it is about the off-site backup, sudo keisi-backup-check on home says more.", "tap &#34;Try again&#34; on the dashboard",
		"sudo keisi-deploy-without-backup demo there allows one deploy")
	e.remote(func(f *fakeRemote) { f.autoExit = 0 })
	if r := c.form("/app/demo/retry", nil); r.Code != http.StatusSeeOther {
		t.Fatal(r.Code)
	}
	if st := e.step(); st.Phase != autoLive || len(e.sent()) != 2 {
		t.Fatalf("%+v", st)
	}
}

// The next merge goes on after a failure by itself.
func TestNewMergeAfterFailure(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoExit = 1 })
	e.step()
	e.remote(func(f *fakeRemote) { f.autoExit = 0 })
	next := e.merge("Fix", map[string]string{"main.go": "package main\n// fixed\n"})
	if st := e.step(); st.Phase != autoLive || st.Commit != next {
		t.Fatalf("%+v", st)
	}
}

func TestAutomaticBuilds(t *testing.T) {
	e := newAutoEnv(t, func(e *env) { e.gh.SetBranch(fakegithub.Release, fakegithub.Running) })
	st := e.step()
	if st.Phase != autoWaiting || len(e.sent()) != 0 {
		t.Fatalf("%+v", st)
	}
	wantIn(t, "dashboard", e.login().page("/"), "Building a new version")
	// Said once after two hours, however long it takes.
	for i := 0; i < 30; i++ {
		e.clk.add(11 * time.Minute)
		e.step()
	}
	if p := e.pushes(); len(p) != 1 || p[0] != "demo is taking long | Its build has not finished. Look at it on GitHub. | /" {
		t.Fatalf("%q", p)
	}
	// It fails: said once, nothing sent.
	e.gh.AddRun("main", fakegithub.Release, fakegithub.Failure)
	for i := 0; i < 5; i++ {
		e.clk.add(11 * time.Minute)
		st = e.step()
	}
	if p := e.pushes(); st.Phase != autoBuildFailed || len(p) != 2 || p[1] != "demo: build failed | Nothing new went to home. Look at the build on GitHub. | /" {
		t.Fatalf("%+v %q", st, p)
	}
	wantIn(t, "dashboard", e.login().page("/"), "The newest build failed", "Try again")
	// Run again on GitHub, it goes live by itself.
	e.gh.AddRun("main", fakegithub.Release, fakegithub.Success)
	e.clk.add(11 * time.Minute)
	if st = e.step(); st.Phase != autoLive || len(e.sent()) != 1 {
		t.Fatalf("%+v", st)
	}

	// Gone from GitHub.
	e = newAutoEnv(t, func(e *env) { e.gh.SetBranch(fakegithub.Release, fakegithub.Expired) })
	if st := e.step(); st.Phase != autoBuildFailed || st.Reason != whyExpired || len(e.pushes()) != 1 {
		t.Fatalf("%+v", st)
	}
}

// A tag called like the branch, or a tag's own build, is not the branch's
// build.
func TestAutomaticIgnoresOtherBuilds(t *testing.T) {
	e := newAutoEnv(t, func(e *env) {
		sha, _ := e.gh.AddCommit("", "Unbuilt", map[string]string{"x": "y\n"})
		e.gh.SetBranch(sha, "")
		e.gh.AddRun("refs/tags/main", sha, fakegithub.Success)
		e.gh.SetTag("v2026.12.12", sha, true)
	})
	if st := e.step(); st.Phase != autoWaiting || len(e.sent()) != 0 {
		t.Fatalf("%+v %v", st, e.sent())
	}
}

// A newer merge while a build runs: the older one is never sent.
func TestAutomaticTakesTheNewest(t *testing.T) {
	e := newAutoEnv(t, func(e *env) { e.gh.SetBranch(fakegithub.Release, fakegithub.Running) })
	e.step()
	next := e.merge("Next", map[string]string{"main.go": "package main\n"})
	e.gh.AddRun("main", fakegithub.Release, fakegithub.Success)
	if st := e.step(); st.Phase != autoLive || st.Commit != next || len(e.sent()) != 1 {
		t.Fatalf("%+v", st)
	}
}

// The first release is not the hub's to make.
func TestAutomaticFirstRelease(t *testing.T) {
	for _, live := range []string{"none", "unknown"} {
		e := newAutoEnv(t, func(e *env) { e.rm.live[testApp+" "+home] = live })
		for i := 0; i < 20; i++ {
			e.clk.add(autoRecheck)
			if st := e.step(); st.Phase != autoFirst {
				t.Fatalf("%+v", st)
			}
		}
		if len(e.sent()) != 0 || len(e.pushes()) != 0 {
			t.Fatalf("%v %v", e.sent(), e.pushes())
		}
		wantIn(t, "dashboard", e.login().page("/"), "First release: use keisi-ship")
		// Shipped with keisi-ship at this very commit: done.
		e.rm.setLive(testApp, home, fakegithub.Release, fakegithub.ReleaseTag)
		e.clk.add(autoRecheck)
		if st := e.step(); st.Phase != autoLive || len(e.sent()) != 0 {
			t.Fatalf("%+v", st)
		}
	}
}

// A deploy whose end nobody saw: the server is asked before anything else,
// and the commit is sent again only if its binary never arrived.
func TestAutomaticUnknownOutcome(t *testing.T) {
	// The connection broke after the upload, and it had gone live.
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoVerified, f.autoErr = true, errors.New("cut") })
	st := e.step()
	if st.Phase != autoUnsure {
		t.Fatalf("%+v", st)
	}
	wantIn(t, "dashboard", e.login().page("/"), "Checking how the last deploy ended")
	e.rm.setLive(testApp, home, fakegithub.Release, st.Label)
	e.remote(func(f *fakeRemote) { f.autoErr, f.autoVerified = nil, false })
	if st = e.step(); st.Phase != autoLive || len(e.sent()) != 1 {
		t.Fatalf("%+v", st)
	}
	if j, _ := e.s.loadJob(st.Job); !jobConfirmed(j) {
		t.Fatalf("%+v", j)
	}
	// It counts as sent by the hub.
	if sha, ok := e.s.sentBuild(testApp, home, fakegithub.Release, e.rm.when[testApp+" "+home]); !ok || sha != e.gh.BinarySHA256(fakegithub.Release) {
		t.Fatal(sha, ok)
	}

	// It had not: final, after long enough, and said.
	e = newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoVerified, f.autoErr = true, errors.New("cut") })
	e.step()
	e.clk.add(autoSettled)
	if st = e.step(); st.Phase != autoFailed || st.Reason != whyUnknown || len(e.sent()) != 1 || len(e.pushes()) != 1 {
		t.Fatalf("%+v %v", st, e.pushes())
	}

	// The connection broke before: sent again.
	e = newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoErr = errors.New("cut") })
	if st = e.step(); st.Phase != autoReady || st.Reason != whyLost {
		t.Fatalf("%+v", st)
	}
}

// The hub stops in the middle of a deploy.
func TestAutomaticRestartMidDeploy(t *testing.T) {
	for _, verified := range []bool{true, false} {
		e := newAutoEnv(t, nil)
		e.remote(func(f *fakeRemote) { f.hold = make(chan struct{}) })
		done := make(chan struct{})
		go func() { defer close(done); e.s.autoStep(t.Context(), e.s.auto[testApp]) }()
		for len(e.sent()) == 0 {
			time.Sleep(time.Millisecond)
		}
		// "Sending" is on disk before anything leaves.
		st := e.s.auto[testApp].get()
		b, _ := os.ReadFile(filepath.Join(e.s.autoDir(testApp), "state.json"))
		if st.Phase != autoSending || !strings.Contains(string(b), `"phase":"sending"`) && !strings.Contains(string(b), `"phase": "sending"`) {
			t.Fatalf("%+v %s", st, b)
		}
		if verified {
			f, _ := os.OpenFile(filepath.Join(e.s.jobDir(st.Job), "output.log"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("keisi-ship: upload verified; deploying\n")
			f.Close()
		}
		e.s.Shutdown(time.Millisecond)
		<-done
		// As if the process had died: the state still says "sending".
		os.WriteFile(filepath.Join(e.s.autoDir(testApp), "state.json"), b, 0o600)
		e.remote(func(f *fakeRemote) { f.hold = nil })
		e.start()
		got := e.s.auto[testApp].get()
		if verified {
			if got.Phase != autoUnsure {
				t.Fatalf("%+v", got)
			}
			n := e.rm.liveN
			e.step()
			if e.rm.liveN == n || len(e.sent()) != 1 {
				t.Fatal("the server was not asked first")
			}
			continue
		}
		if got.Phase != autoReady || got.Reason != whyLost {
			t.Fatalf("%+v", got)
		}
		if st := e.step(); st.Phase != autoLive {
			t.Fatalf("%+v", st)
		}
	}
}

// A damaged record of what was handled deploys nothing by itself.
func TestAutomaticDamagedState(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.step()
	e.rm.setLive(testApp, home, fakegithub.Base, fakegithub.BaseTag) // rolled back
	os.WriteFile(filepath.Join(e.s.autoDir(testApp), "state.json"), []byte(`{"version":1,"app":"demo"`), 0o600)
	e.start()
	for i := 0; i < 3; i++ {
		e.clk.add(time.Hour)
		if st := e.step(); st.Phase != autoFailed || st.Reason != whyState {
			t.Fatalf("%+v", st)
		}
	}
	if len(e.sent()) != 1 {
		t.Fatal("deployed over a rollback")
	}
	c := e.login()
	wantIn(t, "problems", c.page("/problems"), "automatic deploys is damaged")
	wantIn(t, "dashboard", c.page("/"), "The hub lost its notes", "Try again")
	e.merge("Next", map[string]string{"main.go": "package main\n"})
	if st := e.step(); st.Phase != autoLive {
		t.Fatalf("%+v", st)
	}
}

// GitHub says no: the rate limit is respected.
func TestAutomaticGitHubTrouble(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.gh.Fail(403)
	e.step()
	n := len(e.gh.Requests())
	e.step()
	if len(e.gh.Requests()) != n {
		t.Fatal("asked again at once")
	}
	wantIn(t, "dashboard", e.login().page("/"), "GitHub refused: token or rate limit")
	e.gh.Fail(0)
	e.clk.add(2 * time.Minute)
	if st := e.step(); st.Phase != autoLive {
		t.Fatalf("%+v", st)
	}
}

// One deploy at a time for an app and target, automatic or approved.
func TestAutomaticSharesTheSlot(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.s.mu.Lock()
	e.s.running[testApp+" "+home] = newID()
	e.s.mu.Unlock()
	if st := e.step(); st.Phase != autoReady || st.Reason != whyBusy || len(e.sent()) != 0 {
		t.Fatalf("%+v", st)
	}
}

// A download that is not the app's build is refused, not sent.
func TestAutomaticBinaryChangedOnDisk(t *testing.T) {
	e := newAutoEnv(t, nil)
	e.remote(func(f *fakeRemote) { f.autoExit = 75 })
	st := e.step()
	os.WriteFile(filepath.Join(e.s.autoDir(testApp), st.Dir, testApp+".bin"), []byte("other"), 0o600)
	e.remote(func(f *fakeRemote) { f.autoExit = 0 })
	e.clk.add(time.Hour)
	if st = e.step(); st.Phase != autoReady || len(e.sent()) != 1 {
		t.Fatalf("%+v %d", st, len(e.sent()))
	}
	e.clk.add(time.Hour)
	if st = e.step(); st.Phase != autoLive {
		t.Fatalf("%+v", st)
	}
}

// An app without `automatic` never deploys by itself, whatever is on its
// branch.
func TestNoAutomaticNoDeploy(t *testing.T) {
	e := newEnv(t)
	e.gh.SetBranch(fakegithub.Release, fakegithub.Success)
	if len(e.s.auto) != 0 {
		t.Fatal(e.s.auto)
	}
	e.login().form("/refresh", nil)
	if len(e.sent()) != 0 {
		t.Fatal(e.sent())
	}
	for _, u := range e.gh.Requests() {
		if strings.Contains(u, "heads/") {
			t.Fatalf("asked about the branch: %s", u)
		}
	}
	if r := e.login().form("/app/demo/retry", nil); r.Code != http.StatusNotFound {
		t.Fatal(r.Code)
	}
}
