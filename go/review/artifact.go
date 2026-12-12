package review

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"keisi.dev/keisi-nix/go/github"
)

// WorkflowPath is the workflow every release comes from (line 89).
const WorkflowPath = ".github/workflows/release.yml"

// ArtifactRef is the artifact keisi-ship picks (steps 5, lines 1241-1295).
type ArtifactRef struct {
	Name  string `json:"name"` // <app>-<commit>
	ID    int64  `json:"id"`
	RunID int64  `json:"run_id"`
}

// Artifact is a downloaded and checked artifact (step 6, lines 1297-1316).
type Artifact struct {
	ArtifactRef
	// ZipPath and BinPath are files in the caller's directory, mode 0600.
	ZipPath string `json:"zip_path"`
	BinPath string `json:"bin_path"`
	SHA256  string `json:"sha256"` // lowercase hex of <app>.bin
	Size    int64  `json:"size"`
}

// FindArtifact is keisi-ship's step 5 (lines 1241-1295): the release.yml
// workflow (by id; its path checked), its successful push runs for the tag
// at the commit from the repo itself, each accepted run's own artifacts
// named <app>-<commit> (never the repo-wide list), and of those the newest
// (highest id) that is not expired and that names, as its run, the run it
// was listed under and the commit.
func (r *Reviewer) FindArtifact(ctx context.Context, app, tag, commit string) (ArtifactRef, error) {
	a, ok := r.cfg.Apps[app]
	if !ok {
		return ArtifactRef{}, refuse(CodeUnknownApp, "unknown app '%s'", printableOr(app))
	}
	if !ValidTag(tag) {
		return ArtifactRef{}, refuse(CodeBadTag, "bad tag '%s'", printableOr(tag))
	}
	if !ValidSHA(commit) {
		return ArtifactRef{}, refuse(CodeBadSHA, "bad commit SHA")
	}
	repo := a.Repo
	name := app + "-" + commit

	wfID, err := r.workflowID(ctx, repo)
	if err != nil {
		return ArtifactRef{}, err
	}
	// The query narrows the list; the checks below are the check.
	runs, err := r.listRuns(ctx, repo, wfID, commit, "&status=success")
	if err != nil {
		return ArtifactRef{}, err
	}
	var runIDs []int64
	for _, run := range runs {
		if !runOf(run, wfID, commit, tag) || !jsonEq(run["status"], "completed") || !jsonEq(run["conclusion"], "success") {
			continue
		}
		id, ok := intOf(run["id"])
		if !ok {
			return ArtifactRef{}, refuse(CodeNoRun, "bad run id")
		}
		runIDs = append(runIDs, id)
	}
	if len(runIDs) == 0 {
		return ArtifactRef{}, refuse(CodeNoRun, "no successful push run of %s for %s at %s; has the release build finished?", WorkflowPath, tag, commit)
	}
	return r.pickArtifact(ctx, repo, name, commit, runIDs, tag, "re-run release.yml for "+tag+" or tag a new release")
}

// workflowID is the id of the repo's release.yml workflow, its path checked.
func (r *Reviewer) workflowID(ctx context.Context, repo string) (int, error) {
	var wf struct {
		ID   json.RawMessage `json:"id"`
		Path *string         `json:"path"`
	}
	if err := r.getJSON(ctx, repo, "actions/workflows/release.yml", &wf); err != nil {
		return 0, refuseErr(CodeNoWorkflow, err, "%s has no %s workflow", repo, WorkflowPath)
	}
	if str(wf.Path) != WorkflowPath {
		return 0, refuse(CodeNoWorkflow, "workflow release.yml in %s has path '%s', expected %s", repo, scrubText(str(wf.Path)), WorkflowPath)
	}
	wfID, ok := count(wf.ID)
	if !ok {
		return 0, refuse(CodeNoWorkflow, "bad workflow id '%s'", scrubText(string(wf.ID)))
	}
	return wfID, nil
}

// listRuns is the workflow's push runs at commit, as GitHub filters them;
// more narrows the query further.
func (r *Reviewer) listRuns(ctx context.Context, repo string, wfID int, commit, more string) ([]map[string]any, error) {
	var runs struct {
		WorkflowRuns *[]map[string]any `json:"workflow_runs"`
	}
	rel := "actions/workflows/" + strconv.Itoa(wfID) + "/runs?head_sha=" + commit + "&event=push" + more + "&per_page=100"
	if err := r.getJSON(ctx, repo, rel, &runs); err != nil || runs.WorkflowRuns == nil {
		return nil, refuseErr(CodeNoRun, err, "cannot list release.yml runs for %s", commit)
	}
	return *runs.WorkflowRuns, nil
}

// runOf: a push run of the release.yml workflow, for this ref name at this
// commit, of the repo itself. Whether it finished, and how, is the caller's.
func runOf(run map[string]any, wfID int, commit, ref string) bool {
	return jsonEq(run["workflow_id"], float64(wfID)) && jsonEq(run["path"], WorkflowPath) &&
		jsonEq(run["event"], "push") && jsonEq(run["head_sha"], commit) && jsonEq(run["head_branch"], ref) &&
		// .head_repository.id == .repository.id: not from a fork.
		sameRepo(run)
}

// pickArtifact is the newest (highest id) artifact called name in the given
// runs that is not expired and names, as its run, the run it was listed
// under and the commit. what (the tag, or the branch) and again (what to do
// about an expired one) are for the messages.
func (r *Reviewer) pickArtifact(ctx context.Context, repo, name, commit string, runIDs []int64, what, again string) (ArtifactRef, error) {
	type cand struct {
		listedUnder int64
		id          string
		run         string
		expired     string
		headSHA     string
	}
	var cands []cand
	for _, runID := range runIDs {
		var arts struct {
			Artifacts *[]map[string]any `json:"artifacts"`
		}
		rel := "actions/runs/" + strconv.FormatInt(runID, 10) + "/artifacts?name=" + name + "&per_page=100"
		if err := r.getJSON(ctx, repo, rel, &arts); err != nil || arts.Artifacts == nil {
			return ArtifactRef{}, refuseErr(CodeNoArtifact, err, "cannot list the artifacts of run %d", runID)
		}
		for _, x := range *arts.Artifacts {
			if !jsonEq(x["name"], name) {
				continue
			}
			wr := x["workflow_run"]
			hs, _ := field(wr, "head_sha").(string) // .workflow_run.head_sha // ""
			cands = append(cands, cand{runID, jqToString(x["id"]), jqToString(field(wr, "id")), jqToString(x["expired"]), hs})
		}
	}
	if len(cands) == 0 {
		return ArtifactRef{}, refuse(CodeNoArtifact, "no artifact named %s in the release.yml runs for %s", name, what)
	}
	// The awk pick (lines 1277-1285).
	var best ArtifactRef
	found, expired := false, false
	for _, c := range cands {
		if c.run != strconv.FormatInt(c.listedUnder, 10) || c.headSHA != commit {
			continue // foreign
		}
		if c.expired != "false" {
			expired = true
			continue
		}
		id, err := strconv.ParseInt(c.id, 10, 64)
		if err != nil || id <= 0 || c.id != strconv.FormatInt(id, 10) {
			return ArtifactRef{}, refuse(CodeArtifactForeign, "bad artifact id")
		}
		if !found || id > best.ID {
			best, found = ArtifactRef{Name: name, ID: id, RunID: c.listedUnder}, true
		}
	}
	if !found {
		if expired {
			return ArtifactRef{}, refuse(CodeArtifactExpired, "artifact %s has expired (90-day retention); %s", name, again)
		}
		return ArtifactRef{}, refuse(CodeArtifactForeign, "artifact %s is listed under a release.yml run it does not belong to; refusing", name)
	}
	return best, nil
}

// jsonEq: jq's == between a decoded JSON value and a string or number.
func jsonEq(v any, want any) bool { return reflect.DeepEqual(v, want) }

// field is .k of an object; null otherwise (jq: .k of null is null).
// sameRepo: the run's head repository is the repository itself (not a
// fork). Stricter than keisi-ship's `.head_repository.id == .repository.id`,
// which also holds when both ids are missing: here both must be whole
// numbers.
func sameRepo(run map[string]any) bool {
	head, ok1 := intOf(field(run["head_repository"], "id"))
	repo, ok2 := intOf(field(run["repository"], "id"))
	return ok1 && ok2 && head == repo
}

func field(v any, k string) any {
	if m, ok := v.(map[string]any); ok {
		return m[k]
	}
	return nil
}

// intOf: a JSON number that is a whole number, as keisi-ship's run id check
// (digits only) accepts it.
func intOf(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f < 0 || f != float64(int64(f)) || f > 1<<53 {
		return 0, false
	}
	return int64(f), true
}

// jqToString is tostring of a decoded JSON value, for the values GitHub
// sends here (numbers, booleans, null).
func jqToString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case float64:
		if x == float64(int64(x)) && x >= -(1<<53) && x <= 1<<53 {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'g', 17, 64)
	case string:
		return x
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// DownloadArtifact is keisi-ship's step 6 (lines 1297-1316): download the
// artifact (following GitHub's redirect to storage without the token), into
// dir as artifact.zip, then check it holds exactly one entry, <app>.bin, a
// regular file, extract it as <app>.bin (both files mode 0600, created new),
// non-empty, an ELF binary; and hash it. The zip and the binary are capped
// (Options.MaxArtifactZip, MaxBinary), where keisi-ship has no cap.
func (r *Reviewer) DownloadArtifact(ctx context.Context, app string, ref ArtifactRef, dir string) (*Artifact, error) {
	a, ok := r.cfg.Apps[app]
	if !ok {
		return nil, refuse(CodeUnknownApp, "unknown app '%s'", printableOr(app))
	}
	if ref.ID <= 0 || !strings.HasPrefix(ref.Name, app+"-") || !ValidSHA(strings.TrimPrefix(ref.Name, app+"-")) {
		return nil, refuse(CodeArtifactForeign, "bad artifact reference")
	}
	zipPath := filepath.Join(dir, "artifact.zip")
	binName := app + ".bin"
	binPath := filepath.Join(dir, binName)

	zf, err := os.OpenFile(zipPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, refuseErr(CodeDownloadFailed, err, "cannot create the download file in the given directory")
	}
	defer zf.Close()
	n, err := r.gh.Download(ctx, a.Repo, "actions/artifacts/"+strconv.FormatInt(ref.ID, 10)+"/zip", zf, r.opts.MaxArtifactZip)
	if err != nil {
		if errors.Is(err, github.ErrTooLarge) {
			return nil, refuseErr(CodeArtifactTooLarge, err, "artifact %s is larger than %d bytes; refusing", ref.Name, r.opts.MaxArtifactZip)
		}
		return nil, refuseErr(CodeDownloadFailed, err, "download of artifact %s (id %d, run %d) failed", ref.Name, ref.ID, ref.RunID)
	}
	zr, err := zip.NewReader(zf, n)
	if err != nil {
		return nil, refuseErr(CodeArtifactBadZip, err, "artifact %s is not a readable zip file", ref.Name)
	}
	if len(zr.File) != 1 || zr.File[0].Name != binName {
		names := make([]string, len(zr.File))
		for i, f := range zr.File {
			names[i] = f.Name
		}
		return nil, refuse(CodeArtifactContents, "artifact %s must hold exactly %s; it holds: %s", ref.Name, binName, scrubText(strings.Join(names, " ")))
	}
	f := zr.File[0]
	if !f.Mode().IsRegular() {
		// keisi-ship: unzip -p prints a symlink's target, then "not an ELF binary".
		return nil, refuse(CodeArtifactContents, "%s in %s is not a regular file", binName, ref.Name)
	}
	if f.Method != zip.Store && f.Method != zip.Deflate {
		return nil, refuse(CodeArtifactBadZip, "cannot extract %s from %s", binName, ref.Name)
	}
	if f.UncompressedSize64 > uint64(r.opts.MaxBinary) {
		return nil, refuse(CodeArtifactTooLarge, "%s in %s is larger than %d bytes; refusing", binName, ref.Name, r.opts.MaxBinary)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, refuseErr(CodeArtifactBadZip, err, "cannot extract %s from %s", binName, ref.Name)
	}
	defer rc.Close()
	bf, err := os.OpenFile(binPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, refuseErr(CodeArtifactBadZip, err, "cannot create %s in the given directory", binName)
	}
	h := sha256.New()
	var head bytes.Buffer
	w := io.MultiWriter(bf, h, &headWriter{&head, 4})
	size, err := io.Copy(w, io.LimitReader(rc, r.opts.MaxBinary+1))
	if cerr := bf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// Includes a CRC or size mismatch (archive/zip checks both at EOF).
		return nil, refuseErr(CodeArtifactBadZip, err, "cannot extract %s from %s", binName, ref.Name)
	}
	if size > r.opts.MaxBinary {
		return nil, refuse(CodeArtifactTooLarge, "%s in %s is larger than %d bytes; refusing", binName, ref.Name, r.opts.MaxBinary)
	}
	if size == 0 {
		return nil, refuse(CodeArtifactEmpty, "%s in %s is empty", binName, ref.Name)
	}
	if !bytes.Equal(head.Bytes(), []byte{0x7f, 'E', 'L', 'F'}) {
		return nil, refuse(CodeArtifactNotELF, "%s in %s is not an ELF binary", binName, ref.Name)
	}
	return &Artifact{ArtifactRef: ref, ZipPath: zipPath, BinPath: binPath, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size}, nil
}

// headWriter keeps the first n bytes written.
type headWriter struct {
	b *bytes.Buffer
	n int
}

func (h *headWriter) Write(p []byte) (int, error) {
	if k := h.n - h.b.Len(); k > 0 {
		if k > len(p) {
			k = len(p)
		}
		h.b.Write(p[:k])
	}
	return len(p), nil
}
