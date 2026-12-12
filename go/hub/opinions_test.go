package hub

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
)

// rows is the Reviewers card as "name=state".
func (e *env) rows(id string) map[string]rowState {
	e.t.Helper()
	m, err := e.s.loadMeta(id)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]rowState{}
	for _, r := range e.s.verdictOf(m).Rows {
		out[r.Name] = r.State
	}
	return out
}

func TestReviewersAnswer(t *testing.T) {
	ai := twoReviewers(func(_ context.Context, r client.Request) client.Outcome {
		if r.Reviewer == "gpt" {
			return client.Outcome{Code: client.CodeReviewed, Findings: []client.Finding{
				{Severity: client.Low, File: "main.go", Line: 3, Title: "A small thing.", Why: "It is small."},
				{Severity: client.High, File: "waitlist.html", Line: 2, Title: "Anyone can join <script>alert(1)</script>", Why: "No limit & no check."}}}
		}
		return clean()
	})
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = ai })
	c := e.login()
	id := e.ship()
	if r := e.rows(id); r["Claude"] != rowNoConcerns || r["GPT"] != rowConcerns || r["Fixed checks"] != rowConcerns {
		t.Fatal(r)
	}
	// Each was asked once, the same thing, with nothing of who wrote it.
	reqs := ai.Requests()
	if len(reqs) != 3 {
		t.Fatalf("%d requests", len(reqs))
	}
	for _, r := range reqs {
		if r.Diff != reqs[0].Diff || len(r.Files) != len(reqs[0].Files) || r.Base != fakegithub.Base || r.Commit != fakegithub.Release ||
			strings.Contains(r.Diff, "Release waitlist") || strings.Contains(r.Diff, "Agent") {
			t.Fatalf("%+v", r)
		}
	}
	page := c.page("/review/" + id)
	wantIn(t, "review", page, "Adds a waitlist page.", "Written by an AI from the code", "Raised by GPT", "waitlist.html, line 2",
		"Anyone can join &lt;script&gt;alert(1)&lt;/script&gt;", "No limit &amp; no check.", "No concerns", "2 concerns", "Fixed check")
	wantNot(t, "review", page, "<script", "http-equiv=\"refresh\"")
	// Worst first.
	if strings.Index(page, "Anyone can join") > strings.Index(page, "A small thing.") {
		t.Error("the worst flag is not first")
	}
	// No word of a model or the repo where a script runs, or in a
	// notification: only numbers.
	for _, p := range []string{"/", "/review/" + id + "/approve"} {
		wantNot(t, p, c.page(p), "Anyone can", "waitlist", "small thing", "alert(1)")
	}
	m, _ := e.s.loadMeta(id)
	n := len(e.s.verdictOf(m).Flags)
	p := e.pushes()
	if len(p) != 1 || p[0] != "demo is ready for production: "+count(n, "flag", "flags")+" | Tap to look at it. | /review/"+id {
		t.Fatalf("%q", p)
	}
	wantIn(t, "dashboard", c.page("/"), "Ready: "+count(n, "flag", "flags"))
	// Said once; asked once. Also after a restart.
	e.start()
	e.s.resumeReviews()
	e.look()
	e.quiet()
	if len(e.pushes()) != 1 || len(ai.Requests()) != 3 {
		t.Fatalf("%q, %d requests", e.pushes(), len(ai.Requests()))
	}
	// Flags do not stop anybody.
	wantIn(t, "review", page, "Ship with "+count(n, "flag", "flags"))
	if j := c.approveIt(id); !jobConfirmed(j) {
		t.Fatalf("%+v", j)
	}
}

// However a review fails, it never reads as one without concerns.
func TestNoAnswerIsNeverAPass(t *testing.T) {
	for code, why := range map[client.Code]string{
		client.CodeUnavailable: "it can&#39;t be reached", client.CodeRefused: "it declined", client.CodeLimit: "the limit was reached",
		client.CodeTooLarge: "too large", client.CodeBadReply: "its answer was incomplete", client.CodeAuth: "its key was not accepted",
		client.CodeTimeout: "no answer in time"} {
		ai := twoReviewers(func(_ context.Context, r client.Request) client.Outcome {
			if r.Reviewer == "gpt" {
				return client.Failed(client.KindSecurity, code)
			}
			return clean()
		})
		e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = ai })
		c := e.login()
		id := e.ship()
		if r := e.rows(id); r["GPT"] != rowNot || r["Claude"] != rowNoConcerns {
			t.Fatalf("%s: %v", code, r)
		}
		page := c.page("/review/" + id)
		wantIn(t, string(code), page, "Not reviewed: "+why, "without GPT&#39;s review")
		if n := strings.Count(page, "No concerns"); n != 1 {
			t.Errorf("%s: %d times \"No concerns\"", code, n)
		}
		// What may pass is asked again, three times at most; the rest once.
		n := 0
		for _, r := range ai.Requests() {
			if r.Reviewer == "gpt" {
				n++
			}
		}
		if want := map[bool]int{true: runMaxAttempts, false: 1}[again(code)]; n != want {
			t.Errorf("%s: asked %d times, want %d", code, n, want)
		}
		if p := e.pushes(); len(p) != 1 || !strings.Contains(p[0], "| 1 review is missing. Tap to look at it. |") {
			t.Errorf("%s: %q", code, p)
		}
		wantIn(t, "approve", c.page("/review/"+id+"/approve"), "Reviews missing")
		if m := c.prepare(id); m["ok"] != true {
			t.Errorf("%s: a missing review stops an approval: %v", code, m)
		}
	}
	// An answer that is not a valid one (as the fake and the client both
	// check) is none.
	ai := twoReviewers(func(context.Context, client.Request) client.Outcome {
		return client.Outcome{Code: client.CodeReviewed} // no findings list
	})
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = ai })
	if r := e.rows(e.ship()); r["GPT"] != rowNot || r["Claude"] != rowNot {
		t.Fatal(r)
	}
}

// A result file that is damaged, cut short, about another review or gone is
// "not reviewed".
func TestDamagedResults(t *testing.T) {
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = twoReviewers(nil) })
	id := e.ship()
	if r := e.rows(id); r["GPT"] != rowNoConcerns || r["Claude"] != rowNoConcerns {
		t.Fatal(r)
	}
	dir := e.s.reviewDir(id)
	m, _ := e.s.loadMeta(id)
	for name, row := range map[string]string{"run-security-gpt.json": "GPT", "checks.json": "Fixed checks", "asked.json": aiReviewers} {
		p := filepath.Join(dir, name)
		good, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		bad := map[string]string{
			"cut short":      string(good[:len(good)/2]),
			"empty":          "",
			"empty object":   "{}",
			"another review": strings.Replace(string(good), m.Fingerprint, strings.Repeat("0", 64), 1),
			"another field":  strings.Replace(string(good), `"version"`, `"extra": 1, "version"`, 1),
			"trailing":       string(good) + "{}",
		}
		if name == "run-security-gpt.json" {
			bad["no findings list"] = strings.Replace(string(good), `"findings": []`, `"findings": null`, 1)
			bad["another reviewer"] = strings.Replace(string(good), `"gpt"`, `"claude"`, 1)
			bad["another kind"] = strings.ReplaceAll(string(good), `"security"`, `"summary"`)
			bad["no outcome"] = string(good[:strings.Index(string(good), `"outcome"`)]) + `"outcome": null}`
		}
		for what, b := range bad {
			if b == string(good) {
				t.Fatalf("%s, %s: nothing changed", name, what)
			}
			os.WriteFile(p, []byte(b), 0o600)
			if r := e.rows(id); r[row] != rowNot {
				t.Errorf("%s, %s: %v", name, what, r)
			}
			if name == "asked.json" {
				if r := e.rows(id); r["GPT"] != rowNot || r["Claude"] != rowNot {
					t.Errorf("%s, %s: %v", name, what, r)
				}
			}
		}
		os.Remove(p)
		if r := e.rows(id); r[row] != rowNot {
			t.Errorf("%s gone: %v", name, r)
		}
		os.WriteFile(p, good, 0o600)
		if r := e.rows(id); r["GPT"] != rowNoConcerns {
			t.Fatalf("%s put back: %v", name, r)
		}
	}
	// A damaged answer is not asked for again (it stays "not heard"), and is
	// reported.
	os.WriteFile(filepath.Join(dir, "run-security-gpt.json"), []byte("{"), 0o600)
	os.Remove(filepath.Join(dir, "run-security-claude.json"))
	e.start()
	e.s.resumeReviews()
	e.quiet()
	if r := e.rows(id); r["GPT"] != rowNot || r["Claude"] != rowNoConcerns {
		t.Fatal(r)
	}
}

// A hub that stops and starts does not ask for ever, and goes on with what is
// missing.
func TestRunsSurviveRestarts(t *testing.T) {
	waits := runWaits
	defer func() { runWaits = waits }()
	var asked atomic.Int32
	ai := twoReviewers(func(ctx context.Context, r client.Request) client.Outcome {
		if r.Reviewer == "gpt" {
			asked.Add(1)
			<-ctx.Done() // the hub is stopped while it waits
			return client.Failed(client.KindSecurity, client.CodeTimeout)
		}
		return clean()
	})
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = ai })
	e.step()
	e.s.dash.pollLive(t.Context())
	e.s.candidateStep(t.Context(), testApp, prod)
	id := e.s.cands.get(testApp, prod).Review
	for i := 1; i <= runMaxAttempts; i++ {
		for end := time.Now().Add(10 * time.Second); asked.Load() < int32(i); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("not asked")
			}
		}
		if i == 1 {
			if r := e.rows(id); r["GPT"] != rowRunning {
				t.Fatal(r)
			}
			c := e.login()
			wantIn(t, "review", c.page("/review/"+id), "Still running", `http-equiv="refresh"`, "Ship before the reviews are done")
			wantIn(t, "dashboard", c.page("/"), "Reviewing")
			wantIn(t, "approve", c.page("/review/"+id+"/approve"), "not done yet")
		}
		e.start()
		e.s.resumeReviews()
	}
	e.quiet()
	if asked.Load() != runMaxAttempts {
		t.Fatalf("asked %d times", asked.Load())
	}
	if r := e.rows(id); r["GPT"] != rowNot || r["Claude"] != rowNoConcerns {
		t.Fatal(r)
	}
	wantIn(t, "review", e.login().page("/review/"+id), "Not reviewed: it did not finish")
}

// A newer candidate stops the older one's runs.
func TestSupersedeCancelsRuns(t *testing.T) {
	var cancelled atomic.Int32
	e := newAutoEnv(t, func(e *env) {
		e.deps.Reviewers = twoReviewers(func(ctx context.Context, r client.Request) client.Outcome {
			if r.Commit != fakegithub.Release {
				return clean()
			}
			<-ctx.Done()
			cancelled.Add(1)
			return clean() // too late: nobody wants it any more
		})
	})
	e.step()
	e.s.dash.pollLive(t.Context())
	e.s.candidateStep(t.Context(), testApp, prod)
	old := e.s.cands.get(testApp, prod).Review
	e.merge("Next", map[string]string{"main.go": "package main\n"})
	e.step()
	id := e.look()
	if cancelled.Load() != 2 {
		t.Fatalf("%d cancelled", cancelled.Load())
	}
	if r := e.rows(old); r["GPT"] != rowNot || r["Claude"] != rowNot {
		t.Fatal(r)
	}
	if r := e.rows(id); r["GPT"] != rowNoConcerns {
		t.Fatal(r)
	}
	if p := e.pushes(); len(p) != 1 || !strings.Contains(p[0], id) {
		t.Fatalf("%q", p)
	}
}

// The operator is told after a while even if somebody is still at it.
func TestNotifiedWithoutWaitingForEver(t *testing.T) {
	old := notifyAfter
	t.Cleanup(func() { notifyAfter = old })
	notifyAfter = 50 * time.Millisecond
	hold := make(chan struct{})
	e := newAutoEnv(t, func(e *env) {
		e.deps.Reviewers = twoReviewers(func(ctx context.Context, r client.Request) client.Outcome {
			select {
			case <-hold:
			case <-ctx.Done():
			}
			return clean()
		})
	})
	e.step()
	e.s.dash.pollLive(t.Context())
	e.s.candidateStep(t.Context(), testApp, prod)
	for end := time.Now().Add(10 * time.Second); len(e.pushes()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not told")
		}
	}
	if p := e.pushes()[0]; !strings.Contains(p, "Not every reviewer is done yet") {
		t.Fatal(p)
	}
	close(hold)
	e.quiet()
	if len(e.pushes()) != 1 {
		t.Fatalf("%q", e.pushes())
	}
}

// Files that look like secrets, and changes that are too large, are not
// sent; both are said, neither reads as a pass.
func TestWhatReviewersDoNotSee(t *testing.T) {
	ai := twoReviewers(nil)
	e := newAutoEnv(t, func(e *env) {
		e.deps.Reviewers = ai
		e.cfg.ReviewInputLimit = 20_000
	})
	c := e.login()
	e.merge("Env", map[string]string{".env": "PASSWORD=hunter2hunter2\n"})
	id := e.ship()
	for _, r := range ai.Requests() {
		if strings.Contains(r.Diff, "hunter2") {
			t.Fatal("a secret was sent")
		}
	}
	wantIn(t, "review", c.page("/review/"+id), "1 file was not shown to the AI reviewers", ".env")

	n := len(ai.Requests())
	e.merge("Big", map[string]string{"big.go": "package main\n" + strings.Repeat("// a line of a large change\n", 2000)})
	id = e.ship()
	if len(ai.Requests()) != n {
		t.Fatal("a change over the limit was sent")
	}
	if r := e.rows(id); r["GPT"] != rowNot || r["Claude"] != rowNot {
		t.Fatal(r)
	}
	wantIn(t, "review", c.page("/review/"+id), "Not reviewed: too large", "without 2 reviews")

	// Generated code goes first: then the rest fits.
	e = newAutoEnv(t, func(e *env) {
		e.deps.Reviewers = ai
		e.cfg.ReviewInputLimit = 20_000
	})
	c = e.login()
	e.merge("Page", map[string]string{"page.templ": "templ Page() {}\n", "page_templ.go": "package main\n" + strings.Repeat("// generated line of code\n", 2000)})
	id = e.ship()
	if r := e.rows(id); r["GPT"] != rowNoConcerns {
		t.Fatal(r)
	}
	wantIn(t, "review", c.page("/review/"+id), "1 generated file was not shown to the AI reviewers", "page_templ.go")
}

// Without reviewers every page says so, and the fixed checks still run.
func TestNoReviewers(t *testing.T) {
	for name, svc := range map[string]client.Service{
		"no service": nil, "none set up": &client.Fake{List: client.Reviewers{Reviewers: []client.Reviewer{}}}} {
		e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = svc })
		c := e.login()
		id := e.ship()
		if r := e.rows(id); r[aiReviewers] != rowNot || r["Fixed checks"] != rowConcerns {
			t.Fatalf("%s: %v", name, r)
		}
		wantIn(t, name, c.page("/review/"+id), "Not reviewed: none are set up", "No summary: no AI reviewer is set up.")
		wantNot(t, name, c.page("/review/"+id), "No concerns")
		if j := c.approveIt(id); !jobConfirmed(j) {
			t.Fatalf("%s: %+v", name, j)
		}
	}
}

// downService is an AI service that cannot be reached.
type downService struct{ n atomic.Int32 }

func (d *downService) Reviewers(context.Context) (client.Reviewers, error) {
	d.n.Add(1)
	return client.Reviewers{}, errors.New("no socket")
}
func (d *downService) Run(context.Context, client.Request) (client.Outcome, error) {
	panic("not listed, so not asked")
}

func TestReviewServiceDown(t *testing.T) {
	d := &downService{}
	e := newAutoEnv(t, func(e *env) { e.deps.Reviewers = d })
	c := e.login()
	id := e.ship()
	if r := e.rows(id); r[aiReviewers] != rowNot || d.n.Load() != int32(len(runWaits)+1) {
		t.Fatalf("%v, asked %d times", r, d.n.Load())
	}
	wantIn(t, "review", c.page("/review/"+id), "the review service can&#39;t be reached", "without the AI reviewers")
	if p := e.pushes(); len(p) != 1 || !strings.Contains(p[0], "1 review is missing") {
		t.Fatalf("%q", p)
	}
	// It is tried again an hour later, not at every look.
	n := d.n.Load()
	e.look()
	if d.n.Load() != n {
		t.Fatal("asked at every look")
	}
	e.clk.add(recheckReview)
	e.rm.setLive(testApp, prod, fakegithub.Base, fakegithub.BaseTag)
	e.look()
	if d.n.Load() == n || e.rows(id)[aiReviewers] != rowNot {
		t.Fatal("not asked again")
	}
	// Back after a restart of the hub: it is asked then.
	e.deps.Reviewers = twoReviewers(nil)
	e.start()
	e.s.resumeReviews()
	e.quiet()
	if r := e.rows(id); r["GPT"] != rowNoConcerns || len(e.pushes()) != 1 {
		t.Fatal(r, e.pushes())
	}
}

// The app's own patterns reach the fixed checks.
func TestAppChecks(t *testing.T) {
	e := newAutoEnv(t, func(e *env) {
		a := e.cfg.Apps[testApp]
		a.Checks = ChecksConfig{Paths: []string{"^waitlist\\.html$"}, Words: []string{}}
		e.cfg.Apps[testApp] = a
	})
	id := e.ship()
	m, _ := e.s.loadMeta(id)
	flags, err := e.s.loadChecks(m)
	found := false
	for _, f := range flags {
		for _, n := range f.Files {
			found = found || string(n) == "waitlist.html" && f.ID == "auth"
		}
	}
	if err != nil || !found {
		t.Fatalf("%v %+v", err, flags)
	}
}

// An app that ships tags gets the same checks on its reviews.
func TestTagReviewsAreCheckedToo(t *testing.T) {
	ai := twoReviewers(nil)
	e := newEnvWith(t, func(e *env) { e.deps.Reviewers = ai })
	c := e.login()
	id := c.openReview(fakegithub.ReleaseTag)
	e.quiet()
	if r := e.rows(id); r["GPT"] != rowNoConcerns || r["Fixed checks"] != rowConcerns {
		t.Fatal(r)
	}
	if p := e.pushes(); len(p) != 0 {
		t.Fatalf("a notification about a review somebody opened: %q", p)
	}
	if r := c.form("/back", url.Values{"job": {strings.Repeat("a", 32)}}); r.Code != 400 {
		t.Fatal(r.Code)
	}
}
