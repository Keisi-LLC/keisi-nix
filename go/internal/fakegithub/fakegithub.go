// Package fakegithub is a small fake of the GitHub REST API, FOR TESTS
// ONLY: keisi-hub's unit tests and keisi-hub-fakegithub (the NixOS VM test's
// GitHub) serve it. It holds one repository with a linear history of a few
// commits, tags on them, a release.yml workflow whose runs have built an
// artifact <app>-<commit> holding <app>.bin, and serves exactly the
// endpoints package review reads. Its content is hostile on purpose (an
// escape sequence and HTML in a commit message and in a file).
//
// Control endpoints (POST, JSON body), for a test to change the world:
//
//	/_control/tag    {"tag":"v2026.12.11","commit":"<sha>","built":true}
//	                 creates or moves a lightweight tag; built adds a
//	                 successful release.yml run with its artifact
//	/_control/build  {"tag":"v2026.12.11"} builds the tag's current commit
//	/_control/fail   {"status":403} makes every API call fail (0: stop)
package fakegithub

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/review"
)

// The repository's commits, oldest first: Base, Release, Later.
const (
	Base    = "1111111111111111111111111111111111111111"
	Release = "2222222222222222222222222222222222222222"
	Later   = "3333333333333333333333333333333333333333"

	BaseTag    = "v2026.12.01"
	ReleaseTag = "v2026.12.10"
	tagObject  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	WorkflowID = 111
)

// HostileSubject is the release commit's subject line, before scrubbing.
const HostileSubject = "Release waitlist \x1b[2K<script>alert(1)</script> & \"quotes\""

// Options configure a Server.
type Options struct {
	Repo  string // Owner/Name
	App   string
	Token string // the Bearer token every API call must carry
	// StorageURL, if set, is where artifact downloads redirect to
	// (https://<another host>); requests there carry no token. Empty: the
	// zip is served at the API's own /_storage/ path.
	StorageURL string
}

type commit struct {
	sha, parent, message, date string
	files                      map[string]string
}

type run struct {
	id          int
	tag, commit string
}

// Server is the fake.
type Server struct {
	o Options

	mu      sync.Mutex
	commits map[string]*commit
	order   []string
	tags    map[string]string // tag -> commit ("annotated" for ReleaseTag at first)
	annot   map[string]bool
	runs    []run
	fail    int
	log     []string
	// editDiff, if set, rewrites the diff the compare endpoint serves.
	editDiff func(string) string
}

// New makes the fake, with BaseTag on Base and ReleaseTag (annotated) on
// Release, both built.
func New(o Options) *Server {
	s := &Server{o: o, commits: map[string]*commit{}, tags: map[string]string{}, annot: map[string]bool{}}
	add := func(sha, parent, msg, date string, files map[string]string) {
		s.commits[sha] = &commit{sha, parent, msg, date, files}
		s.order = append(s.order, sha)
	}
	baseFiles := map[string]string{
		"go.mod":             "module example.com/" + o.App + "\n\ngo 1.26\n",
		"main.go":            "package main\n\nfunc main() {\n\tprintln(\"hello\")\n}\n",
		"README.md":          "# " + o.App + "\n",
		"deploy/targets.yml": "app: " + o.App + "\n",
	}
	relFiles := copyFiles(baseFiles)
	relFiles["go.mod"] = "module example.com/" + o.App + "\n\ngo 1.26\n\nrequire example.com/dep v1.2.3\n"
	relFiles["main.go"] = "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"hello, waitlist\")\n}\n"
	relFiles["waitlist.html"] = "<p>Join the waitlist</p>\n<script>alert('repo text')</script>\n\x1b]8;;https://evil.example\x07click\x1b]8;;\x07\n"
	relFiles[".github/workflows/ci.yml"] = "name: ci\non: push\n"
	laterFiles := copyFiles(relFiles)
	laterFiles["main.go"] = "package main\n\nfunc main() {\n\tprintln(\"moved tag\")\n}\n"
	add(Base, "", "Last release", "2026-12-01T10:00:00Z", baseFiles)
	add(Release, Base, HostileSubject+"\n\nbody", "2026-12-09T09:30:00Z", relFiles)
	add(Later, Release, "Something else", "2026-12-09T11:00:00Z", laterFiles)
	s.tags[BaseTag] = Base
	s.tags[ReleaseTag] = Release
	s.annot[ReleaseTag] = true
	s.runs = append(s.runs, run{501, BaseTag, Base}, run{502, ReleaseTag, Release})
	return s
}

func copyFiles(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func hash40(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])[:40]
}

func blobSHA(content string) string { return hash40("blob", content) }
func treeSHA(c *commit) string      { return hash40("tree", c.sha) }

// Binary is the <app>.bin the artifact of a build of commit holds.
func (s *Server) Binary(commitSHA string) []byte {
	return []byte("\x7fELF keisi-hub test binary for " + s.o.App + " at " + commitSHA + "\n")
}

// BinarySHA256 is its hex SHA-256.
func (s *Server) BinarySHA256(commitSHA string) string {
	h := sha256.Sum256(s.Binary(commitSHA))
	return hex.EncodeToString(h[:])
}

// SetTag creates or moves a lightweight tag; built adds a run for it.
func (s *Server) SetTag(tag, sha string, built bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !review.ValidTag(tag) || s.commits[sha] == nil {
		return fmt.Errorf("bad tag or unknown commit")
	}
	s.tags[tag] = sha
	delete(s.annot, tag)
	if built {
		s.runs = append(s.runs, run{600 + len(s.runs), tag, sha})
	}
	return nil
}

// Build adds a run for a tag's current commit.
func (s *Server) Build(tag string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sha, ok := s.tags[tag]
	if !ok {
		return fmt.Errorf("no such tag")
	}
	s.runs = append(s.runs, run{600 + len(s.runs), tag, sha})
	return nil
}

// EditDiff makes the diff endpoint serve f(the diff) (nil: the diff as it
// is), for a test of a diff that does not match the comparison's file list.
func (s *Server) EditDiff(f func(string) string) { s.mu.Lock(); s.editDiff = f; s.mu.Unlock() }

// Fail makes every API call answer status (0: normal again).
func (s *Server) Fail(status int) { s.mu.Lock(); s.fail = status; s.mu.Unlock() }

// Requests is the log of API request URIs.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// ServeHTTP serves the API, the storage path and the control endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/_control/") {
		s.control(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_storage/") {
		s.storage(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, r.RequestURI)
	if r.Method != http.MethodGet {
		http.Error(w, "method", 405)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.o.Token {
		w.WriteHeader(401)
		return
	}
	if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
		w.WriteHeader(400)
		return
	}
	if s.fail != 0 {
		w.WriteHeader(s.fail)
		return
	}
	prefix := "/repos/" + s.o.Repo + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, prefix)
	accept := r.Header.Get("Accept")
	switch {
	case strings.HasPrefix(rel, "git/ref/tags/"):
		t := strings.TrimPrefix(rel, "git/ref/tags/")
		sha, ok := s.tags[t]
		if !ok {
			http.NotFound(w, r)
			return
		}
		obj := map[string]string{"type": "commit", "sha": sha}
		if s.annot[t] {
			obj = map[string]string{"type": "tag", "sha": tagObject}
		}
		writeJSON(w, map[string]any{"ref": "refs/tags/" + t, "object": obj})
	case rel == "git/tags/"+tagObject:
		writeJSON(w, map[string]any{"object": map[string]string{"type": "commit", "sha": s.tags[ReleaseTag]}})
	case rel == "git/matching-refs/tags/v":
		names := make([]string, 0, len(s.tags))
		for t := range s.tags {
			names = append(names, t)
		}
		sort.Strings(names)
		// Paged as GitHub pages: per_page (default 30, at most 100) and
		// page (from 1), with a Link header naming the next and last pages.
		per, page := 30, 1
		if v := r.URL.Query().Get("per_page"); v != "" {
			per, _ = strconv.Atoi(v)
		}
		if v := r.URL.Query().Get("page"); v != "" {
			page, _ = strconv.Atoi(v)
		}
		if per < 1 || per > 100 || page < 1 {
			w.WriteHeader(422)
			return
		}
		out := []any{}
		for i := (page - 1) * per; i < len(names) && i < page*per; i++ {
			t := names[i]
			obj := map[string]string{"type": "commit", "sha": s.tags[t]}
			if s.annot[t] {
				obj = map[string]string{"type": "tag", "sha": tagObject}
			}
			out = append(out, map[string]any{"ref": "refs/tags/" + t, "object": obj})
		}
		if last := (len(names) + per - 1) / per; page < last {
			u := "https://" + r.Host + r.URL.Path + "?per_page=" + strconv.Itoa(per) + "&page="
			w.Header().Set("Link", "<"+u+strconv.Itoa(page+1)+">; rel=\"next\", <"+u+strconv.Itoa(last)+">; rel=\"last\"")
		}
		writeJSON(w, out)
	case strings.HasPrefix(rel, "git/commits/"):
		c := s.commits[strings.TrimPrefix(rel, "git/commits/")]
		if c == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{"sha": c.sha, "author": map[string]string{"name": "Agent", "date": c.date},
			"message": c.message, "tree": map[string]string{"sha": treeSHA(c)}})
	case strings.HasPrefix(rel, "git/trees/"):
		for _, c := range s.commits {
			if treeSHA(c) == strings.TrimPrefix(rel, "git/trees/") {
				var ents []any
				for _, p := range sortedKeys(c.files) {
					ents = append(ents, map[string]string{"path": p, "mode": "100644", "type": "blob", "sha": blobSHA(c.files[p])})
				}
				writeJSON(w, map[string]any{"sha": treeSHA(c), "truncated": false, "tree": ents})
				return
			}
		}
		http.NotFound(w, r)
	case strings.HasPrefix(rel, "git/blobs/"):
		want := strings.TrimPrefix(rel, "git/blobs/")
		for _, c := range s.commits {
			for _, content := range c.files {
				if blobSHA(content) == want {
					io.WriteString(w, content)
					return
				}
			}
		}
		http.NotFound(w, r)
	case rel == "contents/go.mod":
		c := s.commits[r.URL.Query().Get("ref")]
		if c == nil {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, c.files["go.mod"])
	case strings.HasPrefix(rel, "compare/"):
		base, head, ok := strings.Cut(strings.TrimPrefix(rel, "compare/"), "...")
		bc, hc := s.commits[base], s.commits[head]
		if !ok || bc == nil || hc == nil {
			http.NotFound(w, r)
			return
		}
		if accept == "application/vnd.github.diff" {
			d := s.diff(bc, hc)
			if s.editDiff != nil {
				d = s.editDiff(d)
			}
			io.WriteString(w, d)
			return
		}
		writeJSON(w, s.compare(bc, hc))
	case rel == "actions/workflows/release.yml":
		writeJSON(w, map[string]any{"id": WorkflowID, "path": ".github/workflows/release.yml", "state": "active"})
	case rel == "actions/workflows/"+strconv.Itoa(WorkflowID)+"/runs":
		head := r.URL.Query().Get("head_sha")
		runs := []any{}
		for _, x := range s.runs {
			if x.commit == head {
				runs = append(runs, map[string]any{"id": x.id, "workflow_id": WorkflowID, "path": ".github/workflows/release.yml",
					"event": "push", "status": "completed", "conclusion": "success", "head_sha": x.commit, "head_branch": x.tag,
					"repository": map[string]int{"id": 7}, "head_repository": map[string]int{"id": 7}})
			}
		}
		writeJSON(w, map[string]any{"total_count": len(runs), "workflow_runs": runs})
	case strings.HasPrefix(rel, "actions/runs/") && strings.HasSuffix(rel, "/artifacts"):
		id, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rel, "actions/runs/"), "/artifacts"))
		arts := []any{}
		for _, x := range s.runs {
			if x.id == id {
				arts = append(arts, map[string]any{"id": x.id + 9000, "name": s.o.App + "-" + x.commit, "expired": false,
					"workflow_run": map[string]any{"id": x.id, "head_sha": x.commit, "head_branch": x.tag}})
			}
		}
		writeJSON(w, map[string]any{"total_count": len(arts), "artifacts": arts})
	case strings.HasPrefix(rel, "actions/artifacts/") && strings.HasSuffix(rel, "/zip"):
		id, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rel, "actions/artifacts/"), "/zip"))
		for _, x := range s.runs {
			if x.id+9000 == id {
				base := s.o.StorageURL
				if base == "" {
					base = "https://" + r.Host
				}
				http.Redirect(w, r, base+"/_storage/"+strconv.Itoa(id)+"?sig=fake-storage-signature", http.StatusFound)
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) storage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.o.StorageURL != "" && r.Header.Get("Authorization") != "" {
		// The token must never reach artifact storage.
		http.Error(w, "token sent to storage", 400)
		return
	}
	id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/_storage/"))
	for _, x := range s.runs {
		if x.id+9000 == id {
			w.Write(s.zip(x.commit))
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) zip(commitSHA string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: s.o.App + ".bin", Method: zip.Deflate}
	h.SetMode(0o755)
	h.Modified = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	f, _ := zw.CreateHeader(h)
	f.Write(s.Binary(commitSHA))
	zw.Close()
	return buf.Bytes()
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", 405)
		return
	}
	var req struct {
		Tag    string `json:"tag"`
		Commit string `json:"commit"`
		Built  bool   `json:"built"`
		Status int    `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	var err error
	switch r.URL.Path {
	case "/_control/tag":
		err = s.SetTag(req.Tag, req.Commit, req.Built)
	case "/_control/build":
		err = s.Build(req.Tag)
	case "/_control/fail":
		s.Fail(req.Status)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	io.WriteString(w, "ok\n")
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for p := range m {
		k = append(k, p)
	}
	sort.Strings(k)
	return k
}

// ancestors of head after base (oldest first), and whether base is one.
func (s *Server) between(base, head *commit) ([]*commit, bool) {
	var list []*commit
	for c := head; c != nil; c = s.commits[c.parent] {
		if c.sha == base.sha {
			for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
				list[i], list[j] = list[j], list[i]
			}
			return list, true
		}
		list = append(list, c)
		if c.parent == "" {
			break
		}
	}
	return nil, false
}

type change struct {
	path, status, old, new string
	added, removed         int
}

func (s *Server) changes(base, head *commit) []change {
	paths := map[string]bool{}
	for p := range base.files {
		paths[p] = true
	}
	for p := range head.files {
		paths[p] = true
	}
	var out []change
	for _, p := range sortedKeys(map[string]string(toStrMap(paths))) {
		o, oldOK := base.files[p]
		n, newOK := head.files[p]
		if oldOK && newOK && o == n {
			continue
		}
		st := "modified"
		if !oldOK {
			st = "added"
		} else if !newOK {
			st = "removed"
		}
		c := change{path: p, status: st, old: o, new: n}
		for _, l := range strings.Split(string(review.UnifiedDiff([]byte(o), []byte(n))), "\n") {
			switch {
			case strings.HasPrefix(l, "+"):
				c.added++
			case strings.HasPrefix(l, "-"):
				c.removed++
			}
		}
		out = append(out, c)
	}
	return out
}

func toStrMap(m map[string]bool) map[string]string {
	o := make(map[string]string, len(m))
	for k := range m {
		o[k] = ""
	}
	return o
}

func (s *Server) compare(base, head *commit) any {
	status, ahead, behind := "identical", 0, 0
	var list []*commit
	if base.sha != head.sha {
		if l, ok := s.between(base, head); ok {
			status, ahead, list = "ahead", len(l), l
		} else if l, ok := s.between(head, base); ok {
			status, behind = "behind", len(l)
		} else {
			status = "diverged"
		}
	}
	commits := []any{}
	for _, c := range list {
		commits = append(commits, map[string]any{"sha": c.sha, "commit": map[string]any{
			"author": map[string]string{"name": "Agent <b>bold</b>", "date": c.date}, "message": c.message}})
	}
	files := []any{}
	for _, c := range s.changes(base, head) {
		files = append(files, map[string]any{"filename": c.path, "status": c.status, "additions": c.added, "deletions": c.removed})
	}
	return map[string]any{"status": status, "ahead_by": ahead, "behind_by": behind, "total_commits": ahead,
		"commits": commits, "files": files}
}

func (s *Server) diff(base, head *commit) string {
	var b strings.Builder
	for _, c := range s.changes(base, head) {
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", c.path, c.path)
		oldName, newName := "a/"+c.path, "b/"+c.path
		switch c.status {
		case "added":
			b.WriteString("new file mode 100644\n")
			oldName = "/dev/null"
		case "removed":
			b.WriteString("deleted file mode 100644\n")
			newName = "/dev/null"
		}
		fmt.Fprintf(&b, "index %s..%s 100644\n--- %s\n+++ %s\n", blobSHA(c.old)[:7], blobSHA(c.new)[:7], oldName, newName)
		b.Write(review.UnifiedDiff([]byte(c.old), []byte(c.new)))
	}
	return b.String()
}
