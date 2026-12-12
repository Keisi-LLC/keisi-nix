package hub

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/internal/softauthn"
	"keisi.dev/keisi-nix/go/review"
)

// Merge, automatic deploy, review, approval, production.
func TestShipToProduction(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	// Nothing new yet.
	if id := e.look(); id != "" {
		t.Fatal("a review before anything new is live on home")
	}
	wantIn(t, "dashboard", c.page("/"), "up to date")
	if r := c.do("GET", "/offer/demo/prod", nil, nil); r.Code != http.StatusNotFound {
		t.Fatal(r.Code)
	}

	id := e.ship()
	m, _ := e.s.loadMeta(id)
	if m.Kind != reviewCandidate || m.Target != prod || m.Commit != fakegithub.Release || m.Base != fakegithub.Base || m.Home != home {
		t.Fatalf("%+v", m)
	}
	if again := e.look(); again != id {
		t.Fatal("a second review of the same offer")
	}
	wantIn(t, "dashboard", c.page("/"), "/review/"+id, "Ready: ")
	if r := c.do("GET", "/offer/demo/prod", nil, nil); r.Code != http.StatusSeeOther || r.Header.Get("Location") != "/review/"+id {
		t.Fatal(r.Code)
	}
	page := c.page("/review/" + id)
	wantIn(t, "review", page, "Ship demo to production?", "1 commit since what is live there", "On home", "Passed", `href="/review/`+id+`/approve"`, "/review/"+id+"/diff")
	wantNot(t, "review", page, "<script")

	ap := c.page("/review/" + id + "/approve")
	wantIn(t, "approve", ap, `id="prepare"`, "<span>Flags</span>")
	m1 := c.prepare(id)
	sha := e.gh.BinarySHA256(fakegithub.Release)
	want := approve.Statement{Target: prod, App: testApp, SHA256: sha, Commit: fakegithub.Release, Tag: e.gh.BranchLabel(fakegithub.Release),
		Expect: fakegithub.Base, NotAfter: int64(m1["notAfter"].(float64)), Nonce: m1["nonce"].(string)}
	if m1["statement"] != want.String() {
		t.Fatalf("%v, want %s", m1["statement"], want)
	}
	ap = c.page("/review/" + id + "/approve")
	wantIn(t, "approve", ap, want.String(), "Ship with your key")
	r := c.approve(id, sign(e.key, b64d(t, m1["challenge"].(string)), softauthn.Options{}))
	j := e.waitJob(r.json(t)["job"].(string))
	if !jobConfirmed(j) || j.Target != prod || j.Kind != "" || j.Branch != "main" || j.Rollback {
		t.Fatalf("%+v", j)
	}
	if !strings.HasPrefix(e.liveOn(prod), fakegithub.Release) {
		t.Fatal(e.liveOn(prod))
	}
	if id := e.look(); id != "" {
		t.Fatal("still something to ship")
	}
	wantIn(t, "dashboard", c.page("/"), "up to date")
	page = c.page("/review/" + id)
	wantIn(t, "shipped review", page, "Done: this was shipped")
	wantNot(t, "shipped review", page, "/approve\"", "out of date")
	if m := c.prepare(id); m["code"] != "done" {
		t.Fatal(m)
	}
	wantIn(t, "history", c.page("/history"), "by yubikey-a", "automatically")
}

// Only what the servers say decides what can be shipped where.
func TestOnlyTheOffer(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	for name, v := range map[string]url.Values{
		"a tag to production": {"app": {testApp}, "target": {prod}, "tag": {fakegithub.ReleaseTag}},
		"a tag to home":       {"app": {testApp}, "target": {home}, "tag": {fakegithub.ReleaseTag}},
	} {
		if r := c.form("/review", v); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	for _, p := range []string{"/offer/demo/home", "/offer/demo/nope", "/offer/nope/prod"} {
		if r := c.do("GET", p, nil, nil); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	// A review whose record names the automatic target does not load, let
	// alone get an approval.
	p := filepath.Join(e.s.reviewDir(id), "meta.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"target": "prod"`, `"target": "home"`, 1)), 0o600)
	if r := c.api("/review/"+id+"/prepare", map[string]any{}); r.Code != http.StatusNotFound {
		t.Fatal(r.Code, r.Body)
	}
	if e.rm.nonceN != 0 {
		t.Fatal("a nonce was asked for")
	}
	if p := e.s.approvable(&reviewMeta{Kind: reviewCandidate, App: testApp, Target: home}); p == nil {
		t.Fatal("the automatic target can be approved for")
	}
}

// A review from before the app's way of shipping changed is closed.
func TestModeChangeClosesReviews(t *testing.T) {
	e := newAutoEnv(t, nil)
	id := e.ship()
	a := e.cfg.Apps[testApp]
	a.Automatic = nil
	e.cfg.Apps[testApp] = a
	e.start()
	c := e.login()
	wantIn(t, "review", c.page("/review/"+id), "was changed in this hub")
	if m := c.prepare(id); m["code"] != "config" {
		t.Fatal(m)
	}
	if r := c.form("/back", url.Values{"job": {strings.Repeat("a", 32)}}); r.Code != http.StatusBadRequest {
		t.Fatal(r.Code)
	}
}

// GitHub's build must be the binary that went to the automatic target.
func TestMismatchIsRefused(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	e.gh.Rebuild(fakegithub.Release, "built again")
	if m := c.prepare(id); m["code"] != "mismatch" || e.rm.nonceN != 0 {
		t.Fatal(m)
	}
	wantIn(t, "review", c.page("/review/"+id), "GitHub&#39;s build of this version is not the one that runs on home", "The next merge makes a build that can be.")
	if d, _ := filepath.Glob(filepath.Join(e.s.reviewDir(id), "dl-*")); len(d) != 0 {
		t.Fatal("the download was kept")
	}
	if len(e.rm.deploys) != 0 {
		t.Fatal("deployed")
	}
}

// The hub's history is gone and GitHub has built the same commit again: the
// staging server still says which of the two binaries it runs, and only that
// one can be shipped.
func TestRebuiltWithoutHistory(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	if err := os.Remove(filepath.Join(e.cfg.StateDir, "history.jsonl")); err != nil {
		t.Fatal(err)
	}
	e.gh.Rebuild(fakegithub.Release, "built again")
	if m := c.prepare(id); m["code"] != "mismatch" || e.rm.nonceN != 0 {
		t.Fatal(m)
	}
	wantIn(t, "review", c.page("/review/"+id), "is not the one that runs on home")
	wantIn(t, "approve", c.page("/review/"+id+"/approve"), `id="prepare"`)
	// The build that runs there is fine, with or without the history.
	e.gh.Rebuild(fakegithub.Release, "")
	if j := c.approveIt(id); !jobConfirmed(j) || j.SHA256 != e.rm.sha[testApp+" "+home] {
		t.Fatalf("%+v", j)
	}
}

// Whoever shipped it to staging: what counts is the binary that is there.
func TestNotSentByTheHub(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	e.gh.SetBranch(fakegithub.Release, "")
	e.rm.setLive(testApp, home, fakegithub.Release, fakegithub.ReleaseTag)
	id := e.look()
	if j := c.approveIt(id); !jobConfirmed(j) {
		t.Fatalf("%+v", j)
	}

	// Another build of the same commit, long after the hub's.
	e = newAutoEnv(t, nil)
	c = e.login()
	id = e.ship()
	e.clk.add(time.Hour)
	e.rm.setBuild(testApp, home, fakegithub.Release, fakegithub.ReleaseTag, strings.Repeat("a", 64))
	if m := c.prepare(id); m["code"] != "mismatch" || e.rm.nonceN != 0 {
		t.Fatal(m)
	}
}

// What the hub knows it sent must be what the server says it runs.
func TestHistoryMustAgree(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	p := filepath.Join(e.cfg.StateDir, "history.jsonl")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.ReplaceAll(string(b), e.gh.BinarySHA256(fakegithub.Release), strings.Repeat("a", 64))), 0o600)
	if m := c.prepare(id); m["code"] != "mismatch" || e.rm.nonceN != 0 {
		t.Fatal(m)
	}
	wantIn(t, "review", c.page("/review/"+id), "home runs another build than the one the hub sent there")
}

// Without a clear answer about the binary on staging nothing is prepared, and
// nothing new is offered; both say why.
func TestNoClearAnswerAboutTheBuild(t *testing.T) {
	c40, a64, when := fakegithub.Release, strings.Repeat("a", 64), "2026-12-01T10:00:00Z"
	for name, cs := range map[string]struct {
		build string
		err   error
		code  string
		say   string
	}{
		"an old server":    {err: ErrOldServer, code: "old-server", say: "home needs an update first"},
		"unreachable":      {err: ErrRemote, code: "unreachable", say: "home can&#39;t be reached"},
		"none":             {build: "keisi-build demo none\n", code: "unknown", say: "home doesn&#39;t know which build of demo it runs"},
		"unknown":          {build: "keisi-build demo unknown\n", code: "unknown", say: "Ship demo to it once with keisi-ship."},
		"garbage":          {build: "hello\n", code: "bad-reply", say: "home gave an unexpected answer"},
		"without the hash": {build: "keisi-build demo " + c40 + " v2026.12.10 " + when + "\n", code: "bad-reply", say: "home gave an unexpected answer"},
		"another commit":   {build: "keisi-build demo " + fakegithub.Base + " v2026.12.10 " + when + " " + a64 + "\n", code: "moved", say: "home changed while it was being asked"},
		"another deploy":   {build: "keisi-build demo " + c40 + " v2026.12.10 " + when + " " + a64 + "\n", code: "moved", say: "Try again in a minute."},
	} {
		t.Run(name, func(t *testing.T) {
			broken := func(f *fakeRemote) { f.build, f.buildErr = map[string]string{home: cs.build}, cs.err }
			e := newAutoEnv(t, nil)
			c := e.login()
			id := e.ship()
			e.remote(broken)
			if m := c.prepare(id); m["code"] != cs.code || e.rm.nonceN != 0 {
				t.Fatal(m)
			}
			wantIn(t, "review", c.page("/review/"+id), cs.say, "Nothing was shipped.")
			// It passes: the same review can be approved.
			e.remote(func(f *fakeRemote) { f.build, f.buildErr = nil, nil })
			if m := c.prepare(id); m["ok"] != true {
				t.Fatal(m)
			}

			e = newAutoEnv(t, nil)
			c = e.login()
			e.remote(broken)
			e.step()
			if id := e.look(); id != "" {
				t.Fatal("offered what prepare refuses")
			}
			wantIn(t, "dashboard", c.page("/"), "/offer/demo/prod")
			wantIn(t, "offer", c.page("/offer/demo/prod"), cs.say)
			e.remote(func(f *fakeRemote) { f.build, f.buildErr = nil, nil })
			e.clk.add(2 * time.Minute)
			if id := e.look(); id == "" {
				t.Fatal("not looked at again")
			}
		})
	}
}

func TestParseBuild(t *testing.T) {
	a, sha, when := strings.Repeat("a", 40), strings.Repeat("b", 64), "2026-12-01T10:00:00Z"
	good := "keisi-build demo " + a + " v2026.12.10.2 " + when + " " + sha + "\n"
	if l, s, err := parseBuild("demo", []byte(good)); err != nil || s != sha ||
		l != (review.LiveState{Kind: review.LiveCommit, Commit: a, Tag: "v2026.12.10.2", When: when}) {
		t.Fatalf("%+v %s %v", l, s, err)
	}
	for r, k := range map[string]review.LiveKind{"keisi-build demo none\n": review.LiveNone, "keisi-build demo unknown\n": review.LiveUnknown} {
		if l, s, err := parseBuild("demo", []byte(r)); err != nil || s != "" || l != (review.LiveState{Kind: k}) {
			t.Fatalf("%q: %+v %s %v", r, l, s, err)
		}
	}
	for _, bad := range []string{"", "\n", strings.TrimSuffix(good, "\n"), good + "\n", good + good, " " + good, strings.Replace(good, "demo", "other", 1),
		strings.Replace(good, "demo ", "demo  ", 1), strings.Replace(good, "build", "live", 1), strings.ToUpper(good), strings.Replace(good, "bb", "b", 1),
		strings.Replace(good, sha, sha+"b", 1), strings.Replace(good, "v2026.12.10.2", "v2026.12.10.", 1), strings.Replace(good, when, "2026-12-01 10:00:00Z", 1),
		strings.Replace(good, "\n", "\r\n", 1), strings.Replace(good, "\n", " x\n", 1), "keisi-build demo none " + sha + "\n", "keisi-build demo none", "keisi-build demo\n"} {
		if l, s, err := parseBuild("demo", []byte(bad)); err == nil || s != "" || l != (review.LiveState{}) {
			t.Errorf("%q: accepted", bad)
		}
	}
}

// An approval that an older hub prepared, perhaps without comparing the
// binary, can't be used; nor can such a hub's review make trouble.
func TestOlderHubsApproval(t *testing.T) {
	for _, extra := range []string{"", ` "uncompared": true,`} {
		e := newAutoEnv(t, nil)
		c := e.login()
		id := e.ship()
		m := c.prepare(id)
		p := e.s.pendingPath(id)
		b, _ := os.ReadFile(p)
		old := strings.Replace(string(b), `"version": 2,`, `"version": 1,`+extra, 1)
		if old == string(b) {
			t.Fatal(old)
		}
		os.WriteFile(p, []byte(old), 0o600)
		mp := filepath.Join(e.s.reviewDir(id), "meta.json")
		mb, _ := os.ReadFile(mp)
		os.WriteFile(mp, []byte(strings.Replace(string(mb), `"home":`, `"homeSent": true, "home":`, 1)), 0o600)
		wantNot(t, "approve", c.page("/review/"+id+"/approve"), `id="approve"`)
		if r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{})); r.Code != http.StatusConflict || len(e.rm.deploys) != 0 {
			t.Fatal(r.Code, r.Body)
		}
		if j := c.approveIt(id); !jobConfirmed(j) {
			t.Fatalf("%+v", j)
		}
	}
}

// A newer build on the automatic target, or another release in production,
// ends a review.
func TestSuperseded(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	next := e.merge("Next", map[string]string{"main.go": "package main\n"})
	e.step()
	// Before the hub has looked again: the pages know already, from its own
	// deploy.
	wantIn(t, "review", c.page("/review/"+id), "This is out of date")
	if m := c.prepare(id); m["code"] != "superseded" {
		t.Fatal(m)
	}
	id2 := e.look()
	m, _ := e.s.loadMeta(id)
	m2, _ := e.s.loadMeta(id2)
	if id2 == id || m.Superseded.IsZero() || m2.Commit != next {
		t.Fatalf("%+v %+v", m, m2)
	}
	if m := c.prepare(id); m["code"] != "superseded" {
		t.Fatal(m)
	}
	page := c.page("/review/" + id)
	wantIn(t, "review", page, "This is out of date")
	wantNot(t, "review", page, "/approve\"")
	wantNot(t, "approve", c.page("/review/"+id+"/approve"), `id="prepare"`, `id="approve"`)

	// Home is rolled back by hand: the servers are asked at prepare.
	e.rm.setLive(testApp, home, fakegithub.Release, "v2026.12.10")
	if m := c.prepare(id2); m["code"] != "superseded" {
		t.Fatal(m)
	}
	if m, _ := e.s.loadMeta(id2); m.Superseded.IsZero() {
		t.Fatal("still open")
	}
	// The older build is on offer again, with a review of its own: the one
	// that was over stays over.
	id3 := e.look()
	if id3 == "" || id3 == id || id3 == id2 {
		t.Fatal(id3)
	}
	// Production changed.
	e.rm.setLive(testApp, prod, fakegithub.Release, "v2026.12.10")
	if m := c.prepare(id3); m["code"] != "stale" {
		t.Fatal(m)
	}
	if len(e.rm.deploys) != 0 {
		t.Fatal("deployed")
	}
}

// The candidate changes between the prepare and the touch.
func TestSupersededAtApprove(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	m := c.prepare(id)
	if m["ok"] != true {
		t.Fatal(m)
	}
	e.merge("Next", map[string]string{"main.go": "package main\n"})
	e.step()
	ch := b64d(t, m["challenge"].(string))
	if r := c.approve(id, sign(e.key, ch, softauthn.Options{})); r.Code != http.StatusForbidden || r.json(t)["code"] != "superseded" {
		t.Fatal(r.Code, r.Body)
	}
	if r := c.approve(id, sign(e.key, ch, softauthn.Options{})); r.Code != http.StatusConflict || len(e.rm.deploys) != 0 {
		t.Fatal("still usable")
	}
}

// Something else is shipped to staging between the prepare and the touch, and
// the hub has not looked since: it asks once more before it sends anything.
func TestStagingChangesBeforeTheTouch(t *testing.T) {
	for name, cs := range map[string]struct {
		change func(e *env)
		code   string
		over   bool
	}{
		"another commit": {func(e *env) { e.rm.setLive(testApp, home, fakegithub.Base, fakegithub.BaseTag) }, "superseded", true},
		"another build of it": {func(e *env) {
			e.clk.add(time.Minute) // in the history's reach: it disagrees
			e.rm.setBuild(testApp, home, fakegithub.Release, fakegithub.ReleaseTag, strings.Repeat("a", 64))
		}, "mismatch", false},
		"another build of it, no history": {func(e *env) {
			os.Remove(filepath.Join(e.cfg.StateDir, "history.jsonl"))
			e.rm.setBuild(testApp, home, fakegithub.Release, fakegithub.ReleaseTag, strings.Repeat("a", 64))
		}, "mismatch", false},
		"gone": {func(e *env) { e.remote(func(f *fakeRemote) { f.down[home] = true }) }, "unreachable", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAutoEnv(t, nil)
			c := e.login()
			id := e.ship()
			m := c.prepare(id)
			if m["ok"] != true {
				t.Fatal(m)
			}
			cs.change(e)
			a := sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{})
			if r := c.approve(id, a); r.Code != http.StatusForbidden || r.json(t)["code"] != cs.code {
				t.Fatal(r.Code, r.Body)
			}
			wantIn(t, "review", c.page("/review/"+id), "Nothing was shipped, and the approval is used up.")
			if r := c.approve(id, a); r.Code != http.StatusConflict || len(e.rm.deploys) != 0 {
				t.Fatal("still usable")
			}
			if m, _ := e.s.loadMeta(id); m.Superseded.IsZero() == cs.over {
				t.Fatalf("%+v", m)
			}
		})
	}
}

// Prepare asks the automatic target, and needs its answer.
func TestPrepareNeedsHome(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	e.remote(func(f *fakeRemote) { f.down[home] = true })
	if m := c.prepare(id); m["code"] != "unreachable" || e.rm.nonceN != 0 {
		t.Fatal(m)
	}
	e.remote(func(f *fakeRemote) { f.down[home] = false })
	// A deploy to it is under way.
	e.s.mu.Lock()
	e.s.running[testApp+" "+home] = newID()
	e.s.mu.Unlock()
	if m := c.prepare(id); m["code"] != "busy" {
		t.Fatal(m)
	}
	e.s.mu.Lock()
	delete(e.s.running, testApp+" "+home)
	e.s.mu.Unlock()
	// The run on GitHub is not the branch's any more.
	e.gh.AddRun("main", fakegithub.Release, fakegithub.Expired)
	if m := c.prepare(id); m["code"] != "artifact" {
		t.Fatal(m)
	}
}

// Nothing to offer, and why: production has something home does not.
func TestNoOffer(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	e.rm.setLive(testApp, prod, fakegithub.Release, fakegithub.ReleaseTag)
	if id := e.look(); id != "" {
		t.Fatal("offered something older")
	}
	wantIn(t, "dashboard", c.page("/"), "/offer/demo/prod")
	wantIn(t, "offer", c.page("/offer/demo/prod"), "home runs a build that isn&#39;t newer than what is live on prod")
	n := len(e.gh.Requests())
	e.look()
	if len(e.gh.Requests()) != n {
		t.Fatal("GitHub is asked again each time")
	}
	// GitHub away: tried again later.
	e = newAutoEnv(t, nil)
	e.step()
	e.gh.Fail(500)
	if id := e.look(); id != "" {
		t.Fatal(id)
	}
	e.gh.Fail(0)
	if id := e.look(); id != "" {
		t.Fatal("no backoff")
	}
	e.clk.add(2 * time.Minute)
	if id := e.look(); id == "" {
		t.Fatal("not tried again")
	}
}

// back posts "Go back to this" for production's history entry of commit.
func (c *browser) back(commit string) resp {
	c.e.t.Helper()
	rows, _, _ := c.e.s.readHistory()
	for _, h := range rows {
		if h.Target == prod && h.Commit == commit {
			return c.form("/back", url.Values{"job": {h.Job}})
		}
	}
	c.e.t.Fatal("no history entry")
	return resp{}
}

// twoShips puts Release and then a merge with a migration in production.
func (e *env) twoShips(c *browser) (next string) {
	e.t.Helper()
	if j := c.approveIt(e.ship()); !jobConfirmed(j) {
		e.t.Fatalf("%+v", j)
	}
	e.clk.add(time.Hour)
	next = e.merge("Next", map[string]string{"migrations/0002_drop.sql": "ALTER TABLE users DROP COLUMN name;\n"})
	if j := c.approveIt(e.ship()); !jobConfirmed(j) {
		e.t.Fatalf("%+v", j)
	}
	e.clk.add(time.Hour)
	e.look()
	return next
}

func TestGoingBack(t *testing.T) {
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = twoReviewers(nil) })
	c := e.login()
	next := e.twoShips(c)
	h := c.page("/history")
	// Only production's older release has the button: not what is live, not
	// the automatic target's.
	if n := strings.Count(h, "Go back to this"); n != 1 {
		t.Fatalf("%d buttons: %s", n, h)
	}
	r := c.back(fakegithub.Release)
	if r.Code != http.StatusSeeOther {
		t.Fatal(r.Code, r.Body)
	}
	id := strings.TrimPrefix(r.Header.Get("Location"), "/review/")
	e.quiet()
	m, _ := e.s.loadMeta(id)
	if m.Kind != reviewBack || m.Commit != fakegithub.Release || m.Base != next {
		t.Fatalf("%+v", m)
	}
	// Asked for twice, it is the same review.
	if r := c.back(fakegithub.Release); r.Header.Get("Location") != "/review/"+id {
		t.Fatal("a second review")
	}
	page := c.page("/review/" + id)
	wantIn(t, "review", page, "Go back to demo", "on production?", "database", "not needed to go back", "Go back with ", "0002_drop.sql")
	wantIn(t, "approve", c.page("/review/"+id+"/approve"), "Go back: demo on prod")
	// No notification about it.
	for _, p := range e.pushes() {
		if strings.Contains(p, id) {
			t.Fatal(p)
		}
	}
	j := c.approveIt(id)
	if !jobConfirmed(j) || !j.Rollback || !strings.HasPrefix(e.liveOn(prod), fakegithub.Release) {
		t.Fatalf("%+v", j)
	}
	if req, err := approve.ParseRequest(e.rm.deploys[2]); err != nil || req.Expect != next || req.SHA256 != e.gh.BinarySHA256(fakegithub.Release) {
		t.Fatalf("%+v %v", req, err)
	}
	wantIn(t, "history", c.page("/history"), "going back")
	// Production is offered the newer build again, without a notification.
	n := len(e.pushes())
	e.clk.add(time.Minute)
	if id := e.look(); id == "" || len(e.pushes()) != n {
		t.Fatalf("%q %v", id, e.pushes()[n:])
	}
}

func TestGoingBackRefusals(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	next := e.twoShips(c)
	rows, _, _ := e.s.readHistory()
	for _, h := range rows {
		if h.Target == home {
			if r := c.form("/back", url.Values{"job": {h.Job}}); r.Code != http.StatusBadRequest {
				t.Fatalf("going back on the automatic target: %d", r.Code)
			}
		}
	}
	for _, job := range []string{"", "x", strings.Repeat("a", 32)} {
		if r := c.form("/back", url.Values{"job": {job}}); r.Code != http.StatusBadRequest {
			t.Fatalf("%q: %d", job, r.Code)
		}
	}
	if r := c.back(next); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("back to what is live: %d", r.Code)
	}
	// The build on GitHub is not the one that ran there.
	id := strings.TrimPrefix(c.back(fakegithub.Release).Header.Get("Location"), "/review/")
	e.quiet()
	e.gh.Rebuild(fakegithub.Release, "!")
	if m := c.prepare(id); m["code"] != "mismatch" {
		t.Fatal(m)
	}
	wantIn(t, "review", c.page("/review/"+id), "is not the one that was live on prod before")
	e.gh.Rebuild(fakegithub.Release, "")
	// The history does not say so any more.
	p := filepath.Join(e.cfg.StateDir, "history.jsonl")
	b, _ := os.ReadFile(p)
	var kept []string
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if !strings.Contains(l, `"target":"prod"`) {
			kept = append(kept, l)
		}
	}
	os.WriteFile(p, []byte(strings.Join(kept, "\n")+"\n"), 0o600)
	if m := c.prepare(id); m["code"] != "history" {
		t.Fatal(m)
	}
	os.WriteFile(p, b, 0o600)
	// Something else went live there meanwhile.
	e.rm.setLive(testApp, prod, fakegithub.Base, fakegithub.BaseTag)
	if m := c.prepare(id); m["code"] != "stale" {
		t.Fatal(m)
	}
	if m := c.prepare(id); m["code"] != "superseded" {
		t.Fatal(m)
	}
	// Now the older release is ahead of what is live: not a way back.
	if r := c.back(fakegithub.Release); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "would not be going back") {
		t.Fatal(r.Code, r.Body)
	}
	if len(e.rm.deploys) != 2 {
		t.Fatal("deployed")
	}
}

// A release whose live state was never confirmed is none to go back to.
func TestNoGoingBackToUnconfirmed(t *testing.T) {
	e := newAutoEnv(t, nil)
	c := e.login()
	id := e.ship()
	e.rm.afterDeploy = func() { e.remote(func(f *fakeRemote) { f.down[prod] = true }) }
	if j := c.approveIt(id); j.Note != "live-unchecked" {
		t.Fatalf("%+v", j)
	}
	e.rm.afterDeploy = nil
	e.remote(func(f *fakeRemote) { f.down[prod] = false })
	e.rm.setLive(testApp, prod, fakegithub.Base, fakegithub.BaseTag)
	e.look()
	wantNot(t, "history", c.page("/history"), "Go back to this")
	if r := c.back(fakegithub.Release); r.Code != http.StatusBadRequest {
		t.Fatal(r.Code)
	}
}

// Records written before there were automatic deploys still load.
func TestOldRecordsLoad(t *testing.T) {
	e := newEnv(t)
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	job, rev, hash := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("c", 64)
	os.MkdirAll(e.s.jobDir(job), 0o700)
	os.WriteFile(filepath.Join(e.s.jobDir(job), "job.json"), []byte(`{"version":1,"id":"`+job+`","review":"`+rev+`","app":"demo","target":"box","tag":"v2026.12.10","commit":"`+a+`","base":"`+b+`","sha256":"`+hash+`","notAfter":1999999999,"nonce":"`+rev+`","signer":"automatic","dir":"dl-`+rev+`","started":"2026-12-10T10:00:00Z","ended":"2026-12-10T10:01:00Z","state":"live","exit":0,"note":""}`), 0o600)
	os.WriteFile(filepath.Join(e.cfg.StateDir, "history.jsonl"), []byte(`{"version":1,"time":"2026-12-10T10:01:00Z","app":"demo","target":"box","tag":"v2026.12.10","commit":"`+a+`","base":"`+b+`","sha256":"`+hash+`","signer":"automatic","job":"`+job+`"}`+"\n"), 0o600)
	j, err := e.s.loadJob(job)
	if err != nil || j.Kind != "" {
		t.Fatalf("%+v %v", j, err)
	}
	c := e.login()
	// A key may be called "automatic": it is still a key's name.
	wantIn(t, "history", c.page("/history"), "by automatic")
	wantIn(t, "job", c.page("/job/"+job), "approved by"[1:], "automatic")
	wantNot(t, "job", c.page("/job/"+job), "nobody: automatic")
	if p := e.s.problemList(); len(p) != 0 {
		t.Fatal(p)
	}
	// A record cannot claim both.
	j.Kind = kindAutomatic
	if j.check(job) == nil {
		t.Fatal("an automatic job with a signer")
	}
	h := historyEntry{Version: 1, App: "demo", Target: "box", Tag: "v2026.12.10", Commit: a, Base: b, SHA256: hash, Job: job}
	if h.check() {
		t.Fatal("an approved entry without a signer")
	}
}

// The current candidate's review is kept however old it is; others go.
func TestCandidateReviewIsKept(t *testing.T) {
	e := newAutoEnv(t, nil)
	id := e.ship()
	e.clk.add(reviewMaxAge + time.Hour)
	e.s.cleanup()
	if _, err := e.s.loadMeta(id); err != nil {
		t.Fatal(err)
	}
	e.merge("Next", map[string]string{"main.go": "package main\n"})
	e.step()
	e.look()
	e.s.cleanup()
	if _, err := e.s.loadMeta(id); err == nil {
		t.Fatal("a superseded review is kept for ever")
	}
}

// A damaged candidate review is replaced.
func TestDamagedCandidateReview(t *testing.T) {
	e := newAutoEnv(t, nil)
	id := e.ship()
	os.WriteFile(filepath.Join(e.s.reviewDir(id), "review.json"), []byte("{}"), 0o600)
	e.start()
	id2 := e.look()
	if id2 == "" || id2 == id {
		t.Fatal(id2)
	}
	if m := e.login().prepare(id2); m["ok"] != true {
		t.Fatal(m)
	}
}
