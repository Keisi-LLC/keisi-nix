package hub

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	c.markAll(id)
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
	// A first install: no key enrolled.
	e.cfg.EnrolledKeysFile = ""
	e.start()
	save("login-no-keys", e.anon().do("GET", "/login", nil, nil))
}
