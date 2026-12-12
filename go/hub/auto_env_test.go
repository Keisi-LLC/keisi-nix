package hub

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/internal/softauthn"
)

// An automatic app: demo's default branch goes to "home" by itself, and
// "prod" is offered what is live there.
const (
	home = "home"
	prod = "prod"
)

// twoReviewers is an AI service with two reviewers, the first of which also
// writes the summary. answer decides the security reviews; nil: no concerns.
func twoReviewers(answer func(ctx context.Context, r client.Request) client.Outcome) *client.Fake {
	return &client.Fake{
		List: client.Reviewers{Reviewers: []client.Reviewer{{ID: "claude", Name: "Claude"}, {ID: "gpt", Name: "GPT"}}, Summarizer: "claude"},
		Answer: func(ctx context.Context, r client.Request) client.Outcome {
			if r.Kind == client.KindSummary {
				return client.Outcome{Code: client.CodeReviewed, Summary: "Adds a waitlist page."}
			}
			if answer == nil {
				return clean()
			}
			return answer(ctx, r)
		},
	}
}

func clean() client.Outcome {
	return client.Outcome{Kind: client.KindSecurity, Code: client.CodeReviewed, Findings: []client.Finding{}}
}

// newAutoEnv is an environment with demo automatic, live at Base on both
// servers; the default branch is at Release, built.
func newAutoEnv(t *testing.T, change func(e *env)) *env {
	t.Helper()
	waits := runWaits
	t.Cleanup(func() { runWaits = waits })
	runWaits = []time.Duration{time.Millisecond, time.Millisecond}
	return newEnvWith(t, func(e *env) {
		e.cfg.Apps[testApp] = AppConfig{Repo: testRepo, Targets: []string{home, prod}, Automatic: &AutomaticConfig{Branch: "main", Target: home}}
		e.cfg.Targets = map[string]TargetConfig{home: {Host: "home.test", KnownHostsFile: "/kh"}, prod: {Host: "prod.test", KnownHostsFile: "/kh"}}
		e.rm.live = map[string]string{}
		e.rm.setLive(testApp, home, fakegithub.Base, fakegithub.BaseTag)
		e.rm.setLive(testApp, prod, fakegithub.Base, fakegithub.BaseTag)
		e.gh.SetBranch(fakegithub.Release, fakegithub.Success)
		if change != nil {
			change(e)
		}
	})
}

// step is one look of the automatic deploys' loop.
func (e *env) step() autoState {
	e.t.Helper()
	a := e.s.auto[testApp]
	e.s.autoStep(e.t.Context(), a)
	return a.get()
}

// look asks the servers and makes production's review, as the loops do, and
// waits for what was said about it. It returns the review's id, or "".
func (e *env) look() string {
	e.t.Helper()
	e.s.dash.pollLive(e.t.Context())
	e.s.candidateStep(e.t.Context(), testApp, prod)
	e.quiet()
	return e.s.cands.get(testApp, prod).Review
}

// quiet waits until no background review runs.
func (e *env) quiet() {
	e.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		e.s.mu.Lock()
		n := len(e.s.runs)
		e.s.mu.Unlock()
		if n == 0 {
			return
		}
	}
	e.t.Fatal("background reviews still running")
}

// ship deploys the branch's head to home and returns production's review.
func (e *env) ship() string {
	e.t.Helper()
	if st := e.step(); st.Phase != autoLive {
		e.t.Fatalf("automatic deploy: %+v", st)
	}
	id := e.look()
	if id == "" {
		e.t.Fatalf("no review: %+v", e.s.cands.get(testApp, prod))
	}
	return id
}

// merge adds a commit on the default branch, built, and returns it.
func (e *env) merge(message string, files map[string]string) string {
	e.t.Helper()
	sha, err := e.gh.AddCommit("", message, files)
	if err == nil {
		err = e.gh.SetBranch(sha, fakegithub.Success)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return sha
}

// page is a page's body.
func (c *browser) page(path string) string {
	c.e.t.Helper()
	r := c.do("GET", path, nil, nil)
	if r.Code != http.StatusOK {
		c.e.t.Fatalf("GET %s: %d %s", path, r.Code, r.Body)
	}
	return r.Body
}

// approveIt prepares and approves a review, and waits for its job.
func (c *browser) approveIt(id string) *jobRecord {
	t := c.e.t
	t.Helper()
	m := c.prepare(id)
	if m["ok"] != true {
		t.Fatalf("prepare: %v: %s", m, c.page("/review/"+id))
	}
	r := c.approve(id, sign(c.e.key, b64d(t, m["challenge"].(string)), softauthn.Options{}))
	if r.Code != 200 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	return c.e.waitJob(r.json(t)["job"].(string))
}

var pushLine = regexp.MustCompile(`(?m)^keisi-hub: notified \d+ subscriptions: (.*)$`)

// pushes are the notifications sent so far, "title | body | url".
func (e *env) pushes() []string {
	var out []string
	for _, m := range pushLine.FindAllStringSubmatch(e.logs.String(), -1) {
		out = append(out, m[1])
	}
	return out
}

func wantIn(t *testing.T, what, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("%s: no %q in %s", what, w, page)
		}
	}
}

func wantNot(t *testing.T, what, page string, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(page, w) {
			t.Errorf("%s: %q in %s", what, w, page)
		}
	}
}
