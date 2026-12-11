package review

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"keisi.dev/keisi-nix/go/github"
)

// The fixtures of tools/tests/keisi-ship-test.sh (lines 259-413), ported.
const (
	SHA       = "3f1c2a9d0e7b4c5a6f8e9d0c1b2a3f4e5d6c7b8a"
	BASE_SHA  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	TAGOBJ    = "cccccccccccccccccccccccccccccccccccccccc"
	OTHER_SHA = "dddddddddddddddddddddddddddddddddddddddd"
	C1        = "1111111111111111111111111111111111111111"
	C2        = "2222222222222222222222222222222222222222"
	TAG       = "v2026.12.04"
	BASE_TAG  = "v2026.12.01.10"
	BASE_WHEN = "2026-12-01T10:00:00Z"
	TOKEN     = "github_pat_TESTTOKEN0123456789abcdef"
	TOKEN_KC  = "github_pat_KCFANCHERTOKEN0123456789"

	T_OLD       = "0000000000000000000000000000000000000a01"
	T_NEW       = "0000000000000000000000000000000000000a02"
	B_GOMOD_OLD = "0000000000000000000000000000000000000b01"
	B_GOMOD_NEW = "0000000000000000000000000000000000000b02"
	B_GOSUM     = "0000000000000000000000000000000000000b03"
	B_H_OLD     = "0000000000000000000000000000000000000b04"
	B_H_NEW     = "0000000000000000000000000000000000000b05"
	B_CI        = "0000000000000000000000000000000000000b06"
	B_TGT_OLD   = "0000000000000000000000000000000000000b07"
	B_TGT_NEW   = "0000000000000000000000000000000000000b08"
	ESC         = "\x1b"
)

var LONG = strings.Repeat("0", 300)

// testConfig is keisi-ship's app_repo and app_targets (lines 138-159), and
// its Kirkpatrick guard (1190-1198), as data.
func testConfig() Config {
	both := []string{"keisi-ovh", "keisi-home"}
	return Config{Apps: map[string]App{
		"sharedgrove": {Repo: "Keisi-LLC/HaHRegistration", Targets: both},
		"citadel":     {Repo: "Keisi-LLC/Citadel", Targets: both},
		"kirkpatrick": {Repo: "Keisi-LLC/kirkpatrick", Targets: both, GoModGuards: []GoModGuard{
			{Target: "keisi-ovh", Contains: "github.com/jackc/pgx", Reason: "a PostgreSQL build; those go to keisi-home only"}}},
		"events":  {Repo: "Keisi-LLC/EventsApp", Targets: both},
		"purse":   {Repo: "Keisi-LLC/Purse", Targets: both},
		"bresson": {Repo: "Keisi-LLC/Bresson", Targets: []string{"keisi-home"}},
		"weight":  {Repo: "kcfancher/weighttracking", Targets: []string{"keisi-home"}},
	}}
}

type reqLog struct {
	Server string // "api" or "storage"
	URI    string
	Auth   string
	Accept string
}

// fake is the shell suite's curl stub as an https server: it serves
// fix[<path after repos/<repo>/, query dropped, / -> _>] (+ ".diff" for the
// diff media type), or <that>.<n> on the n-th call to the same name; a
// missing fixture is 404; a request without the owner's token is 401.
// Artifact zips are a redirect to a second ("storage") server, as GitHub's
// are.
type fake struct {
	t       *testing.T
	api     *httptest.Server
	storage *httptest.Server

	mu     sync.Mutex
	repo   string
	fix    map[string][]byte
	status map[string]int
	calls  map[string]int
	log    []reqLog
}

func newFake(t *testing.T, repo string) *fake {
	f := &fake{t: t, repo: repo, fix: map[string][]byte{}, status: map[string]int{}, calls: map[string]int{}}
	f.storage = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.log = append(f.log, reqLog{"storage", r.RequestURI, r.Header.Get("Authorization"), r.Header.Get("Accept")})
		body, ok := f.fix["storage"+r.URL.Path]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	f.api = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.api.Close)
	t.Cleanup(f.storage.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, reqLog{"api", r.RequestURI, r.Header.Get("Authorization"), r.Header.Get("Accept")})
	want := TOKEN
	if strings.HasPrefix(f.repo, "kcfancher/") {
		want = TOKEN_KC
	}
	if r.Header.Get("Authorization") != "Bearer "+want {
		w.WriteHeader(401)
		return
	}
	prefix := "/repos/" + f.repo + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	name := strings.ReplaceAll(strings.TrimPrefix(r.URL.Path, prefix), "/", "_")
	if r.Header.Get("Accept") == github.MediaDiff {
		name += ".diff"
	}
	f.calls[name]++
	n := f.calls[name]
	if st, ok := f.status[name]; ok {
		w.WriteHeader(st)
		return
	}
	body, ok := f.fix[name+"."+strconv.Itoa(n)]
	if !ok {
		body, ok = f.fix[name]
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(name, "actions_artifacts_") && strings.HasSuffix(name, "_zip") {
		f.fix["storage/blob/"+name] = body
		http.Redirect(w, r, f.storage.URL+"/blob/"+name+"?sig=storage-signature", http.StatusFound)
		return
	}
	w.Write(body)
}

func (f *fake) set(name string, body string) { f.mu.Lock(); f.fix[name] = []byte(body); f.mu.Unlock() }
func (f *fake) setb(name string, body []byte) {
	f.mu.Lock()
	f.fix[name] = body
	f.mu.Unlock()
}
func (f *fake) del(name string) { f.mu.Lock(); delete(f.fix, name); f.mu.Unlock() }
func (f *fake) get(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.fix[name])
}

func (f *fake) requests() []reqLog {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]reqLog(nil), f.log...)
}

// requested: some API request URI contains s.
func (f *fake) requested(s string) bool {
	for _, l := range f.requests() {
		if strings.Contains(l.URI, s) {
			return true
		}
	}
	return false
}

func (f *fake) reviewer(t *testing.T, o Options) *Reviewer {
	t.Helper()
	c, err := github.New(github.Options{
		Tokens:    map[string]string{"Keisi-LLC": TOKEN, "kcfancher": TOKEN_KC},
		BaseURL:   f.api.URL,
		Transport: f.api.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(c, testConfig(), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func treeJSON(lines string) string {
	type ent struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	tr := struct {
		SHA       string `json:"sha"`
		Truncated bool   `json:"truncated"`
		Tree      []ent  `json:"tree"`
	}{SHA: "t", Tree: []ent{}}
	for _, l := range strings.Split(strings.TrimSpace(lines), "\n") {
		p := strings.SplitN(l, " ", 4)
		tr.Tree = append(tr.Tree, ent{p[3], p[0], p[1], p[2]})
	}
	b, _ := json.Marshal(tr)
	return string(b)
}

func runJSON(id int, event, branch, sha, conclusion, path string) string {
	if path == "" {
		path = WorkflowPath
	}
	return fmt.Sprintf(`{"id":%d,"workflow_id":111,"path":"%s","event":"%s","status":"completed","conclusion":"%s","head_sha":"%s","head_branch":"%s","repository":{"id":7},"head_repository":{"id":7}}`,
		id, path, event, conclusion, sha, branch)
}

func artifactJSON(id int, name string, run int, expired bool, sha string) string {
	return fmt.Sprintf(`{"id":%d,"name":"%s","expired":%t,"workflow_run":{"id":%d,"head_sha":"%s","head_branch":"%s"}}`,
		id, name, expired, run, sha, TAG)
}

type zipEnt struct {
	name    string
	body    []byte
	symlink bool
	method  uint16
}

func mkzip(t *testing.T, ents ...zipEnt) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range ents {
		h := &zip.FileHeader{Name: e.name, Method: e.method}
		if e.symlink {
			h.SetMode(0o777 | 1<<27) // os.ModeSymlink
		} else if strings.HasSuffix(e.name, "/") {
			h.SetMode(0o755 | 1<<31) // os.ModeDir
		} else {
			h.SetMode(0o755)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(e.body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var elfBin = []byte("\177ELF fake static binary\n")

// newCase is the shell suite's new_case (lines 303-413): fixtures for a
// release that ships cleanly from BASE_SHA ($BASE_TAG).
func newCase(t *testing.T, app, repo string) *fake {
	if app == "" {
		app, repo = "sharedgrove", "Keisi-LLC/HaHRegistration"
	}
	f := newFake(t, repo)
	// Annotated tag -> tag object -> commit.
	f.set("git_ref_tags_"+TAG, `{"ref":"refs/tags/`+TAG+`","object":{"type":"tag","sha":"`+TAGOBJ+`"}}`)
	f.set("git_tags_"+TAGOBJ, `{"object":{"type":"commit","sha":"`+SHA+`"}}`)
	f.set("git_commits_"+SHA, `{"author":{"date":"2026-12-04T10:00:00Z"},"message":"Release the thing\n\nbody","tree":{"sha":"`+T_NEW+`"}}`)
	f.set("git_commits_"+BASE_SHA, `{"author":{"date":"2026-12-01T10:00:00Z"},"message":"Last release","tree":{"sha":"`+T_OLD+`"}}`)
	f.set("git_trees_"+T_OLD, treeJSON(`
100644 blob `+B_GOMOD_OLD+` go.mod
100644 blob `+B_GOSUM+` go.sum
040000 tree 0000000000000000000000000000000000000c01 internal
100644 blob `+B_H_OLD+` internal/web/handler.go
100644 blob `+B_CI+` .github/workflows/ci.yml
100644 blob `+B_TGT_OLD+` deploy/targets.yml`))
	f.set("git_trees_"+T_NEW, treeJSON(`
100644 blob `+B_GOMOD_NEW+` go.mod
100644 blob `+B_GOSUM+` go.sum
040000 tree 0000000000000000000000000000000000000c02 internal
100644 blob `+B_H_NEW+` internal/web/handler.go
100644 blob `+B_CI+` tools/x.go
100644 blob `+B_TGT_NEW+` deploy/targets.yml`))
	f.set("git_blobs_"+B_GOMOD_OLD, "module example.com/app\n\ngo 1.23\n\nrequire example.com/a v1.0.0\n")
	f.set("git_blobs_"+B_GOMOD_NEW, "module example.com/app\n\ngo 1.23\n\nrequire example.com/a v1.0.1\n")
	f.set("git_blobs_"+B_GOSUM, "example.com/a v1.0.0 h1:abc=\n")
	f.set("git_blobs_"+B_CI, "name: ci\n")
	f.set("git_blobs_"+B_TGT_OLD, "app: sharedgrove\n")
	f.set("git_blobs_"+B_TGT_NEW, "app: sharedgrove\n# x"+ESC+"[2Khidden\n# "+LONG+"\nnote: caf\303\251 \342\200\256evil\n")
	// A commit message carrying a terminal escape (clear line).
	f.set("compare_"+BASE_SHA+"..."+SHA, `{"status":"ahead","ahead_by":2,"behind_by":0,
 "commits":[
  {"sha":"`+C1+`","commit":{"author":{"name":"Agent","date":"2026-12-02T09:00:00Z"},"message":"Bump deps\u001b[2K\u001b[1Ahidden"}},
  {"sha":"`+C2+`","commit":{"author":{"name":"Agent","date":"2026-12-03T09:00:00Z"},"message":"Tidy handler\n\ndetails"}}],
 "files":[
  {"filename":"go.mod","status":"modified","additions":1,"deletions":1},
  {"filename":"internal/web/handler.go","status":"modified","additions":10,"deletions":2},
  {"filename":"deploy/targets.yml","status":"modified","additions":3,"deletions":0},
  {"filename":"tools/x.go","previous_filename":".github/workflows/ci.yml","status":"renamed","additions":0,"deletions":0}]}`)
	// The full diff (the hub always fetches it).
	f.set("compare_"+BASE_SHA+"..."+SHA+".diff", "diff --git a/go.mod b/go.mod\n@@ -5 +5 @@\n-require example.com/a v1.0.0\n+require example.com/a v1.0.1\n")
	// Tags: the base, one an agent interposed (lightweight, on C2), an
	// annotated one on C1, the release itself, and junk.
	f.set("git_matching-refs_tags_v", `[{"ref":"refs/tags/`+BASE_TAG+`","object":{"type":"commit","sha":"`+BASE_SHA+`"}},
 {"ref":"refs/tags/v2026.12.02","object":{"type":"tag","sha":"0000000000000000000000000000000000000d01"}},
 {"ref":"refs/tags/v2026.12.03","object":{"type":"commit","sha":"`+C2+`"}},
 {"ref":"refs/tags/`+TAG+`","object":{"type":"tag","sha":"`+TAGOBJ+`"}},
 {"ref":"refs/tags/vnext","object":{"type":"commit","sha":"`+C1+`"}}]`)
	f.set("git_tags_0000000000000000000000000000000000000d01", `{"object":{"type":"commit","sha":"`+C1+`"}}`)

	f.set("actions_workflows_release.yml", `{"id":111,"path":".github/workflows/release.yml","state":"active"}`)
	// 501 is the real run; the others must be filtered out.
	f.set("actions_workflows_111_runs", `{"workflow_runs":[`+
		runJSON(501, "push", TAG, SHA, "success", "")+","+
		runJSON(502, "workflow_dispatch", TAG, SHA, "success", "")+","+
		runJSON(503, "push", "main", SHA, "success", "")+","+
		runJSON(504, "push", TAG, SHA, "failure", "")+`]}`)
	f.set("actions_runs_501_artifacts", `{"total_count":1,"artifacts":[`+artifactJSON(9001, app+"-"+SHA, 501, false, SHA)+`]}`)
	// A repo-wide list with 150 other artifacts: never needed.
	var many []string
	for i := 1; i <= 150; i++ {
		many = append(many, artifactJSON(10000+i, fmt.Sprintf("other-%d", i), 20000+i, false, OTHER_SHA))
	}
	f.set("actions_artifacts", `{"total_count":150,"artifacts":[`+strings.Join(many, ",")+`]}`)
	f.setb("actions_artifacts_9001_zip", mkzip(t, zipEnt{name: app + ".bin", body: elfBin, method: zip.Deflate}))
	return f
}

var liveBase = LiveState{Kind: LiveCommit, Commit: BASE_SHA, Tag: BASE_TAG, When: BASE_WHEN}

// noTokenLeak: no request URL holds a token, and no error string does.
func noTokenLeak(t *testing.T, f *fake, errs ...error) {
	t.Helper()
	for _, l := range f.requests() {
		if strings.Contains(l.URI, TOKEN) || strings.Contains(l.URI, TOKEN_KC) || strings.Contains(l.URI, "github_pat") {
			t.Errorf("a token in a request URL: %s", l.URI)
		}
		if l.Server == "storage" && l.Auth != "" {
			t.Errorf("Authorization sent to storage: %s", l.URI)
		}
	}
	for _, e := range errs {
		if e == nil {
			continue
		}
		s := e.Error()
		for u := e; u != nil; {
			s += " " + u.Error()
			w, ok := u.(interface{ Unwrap() error })
			if !ok {
				break
			}
			u = w.Unwrap()
		}
		if strings.Contains(s, TOKEN) || strings.Contains(s, TOKEN_KC) || strings.Contains(s, "github_pat") {
			t.Errorf("a token in an error: %s", s)
		}
	}
}
