package hub

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/internal/softauthn"
)

// TestSnapshots writes static copies of the pages, with app.css beside
// them, when KEISI_HUB_SNAPSHOTS names a directory. Scripts do not run in
// the copies (their src is left pointing at /static/).
func TestSnapshots(t *testing.T) {
	dir := os.Getenv("KEISI_HUB_SNAPSHOTS")
	if dir == "" {
		t.Skip("KEISI_HUB_SNAPSHOTS not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	css, _ := assets.ReadFile("static/app.css")
	os.WriteFile(filepath.Join(dir, "app.css"), css, 0o644)
	save := func(name string, r resp) {
		if r.Code != 200 && r.Code != 422 {
			t.Fatalf("%s: %d %s", name, r.Code, r.Body)
		}
		b := strings.ReplaceAll(r.Body, `href="/static/app.css"`, `href="app.css"`)
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(b), 0o644)
	}
	e := newEnv(t)
	anon := e.anon()
	save("login", anon.do("GET", "/login", nil, nil))
	save("enroll", anon.do("GET", "/enroll", nil, nil))
	c := e.login()
	c.form("/refresh", nil)
	id := c.openReview(fakegithub.ReleaseTag)
	save("review-summary", c.do("GET", "/review/"+id, nil, nil))
	save("file-page", c.do("GET", "/review/"+id+"/file/1", nil, nil))
	save("sensitive-page", c.do("GET", "/review/"+id+"/sensitive/1", nil, nil))
	e.rm.exit = 77
	mf := c.prepare(id)
	rf := c.approve(id, sign(e.key, b64d(t, mf["challenge"].(string)), softauthn.Options{}))
	jf := rf.json(t)["job"].(string)
	e.waitJob(jf)
	save("job-failed", c.do("GET", "/job/"+jf, nil, nil))
	e.rm.exit = 0
	m := c.prepare(id)
	save("approve", c.do("GET", "/review/"+id+"/approve", nil, nil))
	r := c.approve(id, sign(e.key, b64d(t, m["challenge"].(string)), softauthn.Options{}))
	jid := r.json(t)["job"].(string)
	e.waitJob(jid)
	save("job-finished", c.do("GET", "/job/"+jid, nil, nil))
	save("dashboard", c.do("GET", "/", nil, nil))
	save("history", c.do("GET", "/history", nil, nil))
	e.rm.live[testApp+" "+testTarget] = "none"
	save("review-refused", c.form("/review", url.Values{"app": {testApp}, "target": {testTarget}, "tag": {fakegithub.ReleaseTag}}))
	// An automatic app, from a merge to production and back.
	a := newAutoEnv(t, func(e *env) {
		e.deps.Reviewers = twoReviewers(func(_ context.Context, r client.Request) client.Outcome {
			if r.Reviewer == "gpt" {
				return client.Failed(client.KindSecurity, client.CodeLimit)
			}
			return client.Outcome{Code: client.CodeReviewed, Findings: []client.Finding{
				{Severity: client.Medium, File: "waitlist.html", Line: 2, Title: "The waitlist page runs a script from the page itself",
					Why: "Anyone who can change the text on this page can run code in a visitor's browser. Check where the text comes from."},
				{Severity: client.Low, File: "main.go", Line: 6, Title: "The greeting is printed on every start", Why: "Harmless, but it ends up in the log."}}}
		})
	})
	ac := a.login()
	save("auto-dashboard-building", ac.do("GET", "/", nil, nil))
	aid := a.ship()
	save("auto-dashboard-ready", ac.do("GET", "/", nil, nil))
	save("auto-review", ac.do("GET", "/review/"+aid, nil, nil))
	save("auto-diff", ac.do("GET", "/review/"+aid+"/diff", nil, nil))
	save("auto-approve-preparing", ac.do("GET", "/review/"+aid+"/approve", nil, nil))
	ac.prepare(aid)
	save("auto-approve", ac.do("GET", "/review/"+aid+"/approve", nil, nil))
	a.twoShips(ac)
	save("auto-history", ac.do("GET", "/history", nil, nil))
	back := strings.TrimPrefix(ac.back(fakegithub.Release).Header.Get("Location"), "/review/")
	a.quiet()
	save("auto-review-back", ac.do("GET", "/review/"+back, nil, nil))
	a.merge("Broken", map[string]string{"main.go": "package main\n// broken\n"})
	a.remote(func(f *fakeRemote) { f.autoExit = 1 })
	st := a.step()
	save("auto-dashboard-failed", ac.do("GET", "/", nil, nil))
	save("auto-job-failed", ac.do("GET", "/job/"+st.Job, nil, nil))
	a.merge("Copy", map[string]string{"main.go": "package main\n// copy\n"})
	a.remote(func(f *fakeRemote) { f.autoExit = 79 })
	a.step()
	save("auto-dashboard-paused", ac.do("GET", "/", nil, nil))
	b := newAutoEnv(t, nil)
	bc := b.login()
	old := b.ship()
	b.merge("Next", map[string]string{"main.go": "package main\n"})
	b.step()
	save("auto-review-superseded", bc.do("GET", "/review/"+old, nil, nil))

	// Backups that stopped, no good backup for a deploy, and a reviewer
	// without a key.
	n := newAutoEnv(t, func(e *env) {
		ai := twoReviewers(nil)
		ai.List.Reviewers = ai.List.Reviewers[:1]
		e.deps.Reviewers, e.cfg.ReviewExpected = ai, []string{"Claude", "GPT"}
		e.rm.backup = map[string]string{testApp + " " + prod: "bad 2026-12-03T04:00:00Z", testApp + " " + home: "ok " + e.when(2*time.Hour)}
	})
	nc := n.login()
	nid := n.ship()
	n.backups(1)
	n.look()
	save("backups-dashboard", nc.do("GET", "/", nil, nil))
	save("no-key-review", nc.do("GET", "/review/"+nid, nil, nil))
	n.gh.Rebuild(fakegithub.Release, "again")
	nc.prepare(nid)
	save("rebuilt-review", nc.do("GET", "/review/"+nid, nil, nil))
	n.merge("No backup", map[string]string{"main.go": "package main\n"})
	n.remote(func(f *fakeRemote) { f.autoExit, f.backupErr = exitNoBackup, map[string]error{prod: ErrRemote} })
	nst := n.step()
	n.backups(26)
	n.s.dash.pollLive(t.Context())
	save("no-backup-dashboard", nc.do("GET", "/", nil, nil))
	save("no-backup-job", nc.do("GET", "/job/"+nst.Job, nil, nil))

	// A first install: no key enrolled.
	e.cfg.EnrolledKeysFile = ""
	e.start()
	save("login-no-keys", e.anon().do("GET", "/login", nil, nil))
}
