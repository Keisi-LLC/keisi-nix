package review

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Builds of an app's default branch. Every merge to it is built by the same
// release.yml as a tag; such a build has no tag, so it gets a label made from
// its Actions run (BuildLabel) that fits everywhere a tag does.
//
// A run's head_branch is only a name, and a TAG called "main" gives a run
// whose head_branch is "main" too, on any commit its pusher likes. So the
// name is never enough: the commit itself must be the branch's current head
// (FindBranchBuild), or, for one chosen earlier, be contained in the branch
// (RecheckBranch), both asked of the exact ref refs/heads/<branch>.

var branchRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)

// ValidBranch: 1 to 100 of [A-Za-z0-9._/-], no "..", no leading "-" or "/",
// no trailing "/" and no empty or "." path segment (the GitHub client would
// refuse the request), and not the form of a release tag (a run's
// head_branch could then be either).
func ValidBranch(s string) bool {
	if !branchRE.MatchString(s) || strings.Contains(s, "..") || s[0] == '-' || ValidTag(s) {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." {
			return false
		}
	}
	return true
}

// firstBranchSuffix: a label's .N from here up means a branch build. Tags
// count up from 1 and never get there.
const firstBranchSuffix = 100

// BuildLabel is the label of a default-branch build, from its Actions run:
// v<created, UTC date as YYYY.MM.DD>.<100 + run number mod 900>. The same run
// (re-run or not) always gives the same label, and it is a ValidTag.
func BuildLabel(created string, runNumber int64) (string, error) {
	t, err := time.Parse(time.RFC3339, created)
	// GitHub always answers in UTC, to the second.
	if err != nil || !ValidWhen(created) {
		return "", decodeError("the run's creation time is not YYYY-MM-DDTHH:MM:SSZ")
	}
	if runNumber < 1 {
		return "", decodeError("the run's number is not a positive whole number")
	}
	l := "v" + t.UTC().Format("2006.01.02") + "." + strconv.FormatInt(firstBranchSuffix+runNumber%900, 10)
	if !IsBranchLabel(l) {
		return "", decodeError("the run gives no valid label")
	}
	return l, nil
}

// IsBranchLabel: a ValidTag whose suffix says "default-branch build".
func IsBranchLabel(s string) bool { return ValidTag(s) && len(s) == 15 && s[12] != '0' }

// Build names what a review or a deploy is of: a commit and its label.
// Branch is the default branch it was built from; empty, Label is a git tag.
type Build struct {
	Commit string `json:"commit"`
	Label  string `json:"label"`
	Branch string `json:"branch,omitempty"`
}

// Validate checks the Build's syntax.
func (b Build) Validate() error {
	switch {
	case !ValidSHA(b.Commit):
		return refuse(CodeBadSHA, "bad commit SHA")
	case !ValidTag(b.Label):
		return refuse(CodeBadTag, "bad tag '%s': expected vYYYY.MM.DD or vYYYY.MM.DD.N (N: 1 to 3 digits)", printableOr(b.Label))
	case b.Branch != "" && !ValidBranch(b.Branch):
		return refuse(CodeNoBranch, "bad branch name '%s'", printableOr(b.Branch))
	case b.Branch != "" && !IsBranchLabel(b.Label):
		return refuse(CodeBadTag, "'%s' is not a default-branch build's label", b.Label)
	}
	return nil
}

// BranchBuild is a finished default-branch build and its artifact.
type BranchBuild struct {
	Build
	Artifact ArtifactRef `json:"artifact"`
}

func (r *Reviewer) branchApp(app string) (App, error) {
	a, ok := r.cfg.Apps[app]
	if !ok {
		return App{}, refuse(CodeUnknownApp, "unknown app '%s'", printableOr(app))
	}
	if a.Branch == "" {
		return App{}, refuse(CodeNoBranch, "%s has no default branch configured", app)
	}
	return a, nil
}

// BranchHead is the commit the app's default branch points at now: GET
// git/ref/heads/<branch>, whose ref must be exactly refs/heads/<branch> and
// whose object must be a commit.
func (r *Reviewer) BranchHead(ctx context.Context, app string) (string, error) {
	a, err := r.branchApp(app)
	if err != nil {
		return "", err
	}
	return r.head(ctx, a.Repo, a.Branch)
}

func (r *Reviewer) head(ctx context.Context, repo, branch string) (string, error) {
	var ref refReply
	if err := r.getJSON(ctx, repo, "git/ref/heads/"+branch, &ref); err != nil {
		return "", refuseErr(CodeBranchUnresolvable, err, "cannot read branch %s of %s", branch, repo)
	}
	if str(ref.Ref) != "refs/heads/"+branch {
		return "", refuse(CodeBranchUnresolvable, "GitHub returned a different ref for branch %s", branch)
	}
	if str(ref.Object.Type) != "commit" || !ValidSHA(str(ref.Object.SHA)) {
		return "", refuse(CodeBranchUnresolvable, "branch %s does not point at a commit", branch)
	}
	return str(ref.Object.SHA), nil
}

// RecheckBranch checks that a commit chosen earlier is still part of the
// app's default branch: its head, or an ancestor of it (GitHub's comparison
// commit...head is "ahead", nothing behind, and their merge base is the
// commit). Otherwise CodeBranchMoved: the branch was rewritten, or the
// commit was never on it. The comparison is by SHA, never by name.
func (r *Reviewer) RecheckBranch(ctx context.Context, app, commit string) error {
	a, err := r.branchApp(app)
	if err != nil {
		return err
	}
	return r.onBranch(ctx, a.Repo, a.Branch, commit)
}

// OnDefaultBranch is RecheckBranch for an app that ships tags, so without a
// branch in its configuration: the branch is the one GitHub says is the
// repository's default. CodeBranchMoved: the commit is not on it; any other
// error: not known.
func (r *Reviewer) OnDefaultBranch(ctx context.Context, repo, commit string) error {
	var rep struct {
		DefaultBranch *string `json:"default_branch"`
	}
	if err := r.getJSON(ctx, repo, "", &rep); err != nil {
		return refuseErr(CodeBranchUnresolvable, err, "cannot ask which branch of %s is the default", repo)
	}
	b := str(rep.DefaultBranch)
	if !ValidBranch(b) {
		return refuse(CodeBranchUnresolvable, "unexpected name of the default branch of %s", repo)
	}
	return r.onBranch(ctx, repo, b, commit)
}

func (r *Reviewer) onBranch(ctx context.Context, repo, branch, commit string) error {
	if !ValidSHA(commit) {
		return refuse(CodeBadSHA, "bad commit SHA")
	}
	head, err := r.head(ctx, repo, branch)
	if err != nil {
		return err
	}
	if head == commit {
		return nil
	}
	var c struct {
		Status    *string         `json:"status"`
		BehindBy  json.RawMessage `json:"behind_by"`
		MergeBase *struct {
			SHA *string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	// One commit is enough: the answer is in the fields beside the list.
	if err := r.getJSON(ctx, repo, "compare/"+commit+"..."+head+"?per_page=1", &c); err != nil {
		return refuseErr(CodeCompareFailed, err, "cannot check that %s is on branch %s", commit, branch)
	}
	behind, ok := count(c.BehindBy)
	if !ok || c.MergeBase == nil {
		return refuse(CodeCompareFailed, "unexpected reply checking that %s is on branch %s", commit, branch)
	}
	if st := str(c.Status); (st != "ahead" && st != "identical") || behind != 0 || str(c.MergeBase.SHA) != commit {
		return refuse(CodeBranchMoved, "commit %s is not on branch %s (now at %s)", commit, branch, head)
	}
	return nil
}

// FindBranchBuild finds the finished build of commit, which must be the
// CURRENT head of the app's default branch (CodeBranchMoved if it is not, or
// not any more). Everything FindArtifact checks is checked, with the run's
// head_branch the branch. The label comes from the artifact's own run.
//
// The refusals a caller acts on:
//
//   - CodeBuildNotStarted, CodeBuildRunning: ask again later;
//   - CodeBuildFailed: the build ended without success, until it is re-run;
//   - CodeArtifactExpired: built, but GitHub no longer has the artifact;
//   - CodeBranchMoved: there is a newer head;
//   - any refusal whose Err is set: GitHub could not be asked.
func (r *Reviewer) FindBranchBuild(ctx context.Context, app, commit string) (BranchBuild, error) {
	a, err := r.branchApp(app)
	if err != nil {
		return BranchBuild{}, err
	}
	if !ValidSHA(commit) {
		return BranchBuild{}, refuse(CodeBadSHA, "bad commit SHA")
	}
	head, err := r.BranchHead(ctx, app)
	if err != nil {
		return BranchBuild{}, err
	}
	if head != commit {
		return BranchBuild{}, refuse(CodeBranchMoved, "commit %s is not the head of branch %s (now at %s)", commit, a.Branch, head)
	}
	return r.branchBuild(ctx, app, a, commit, "")
}

// FindChosenBranchBuild is FindBranchBuild for a build chosen earlier: the
// commit must still be on the branch (RecheckBranch) but need not be its
// head, and the run must be the one that gave it its label, so a run some
// other ref of the same name started later cannot take its place.
func (r *Reviewer) FindChosenBranchBuild(ctx context.Context, app, commit, label string) (BranchBuild, error) {
	a, err := r.branchApp(app)
	if err != nil {
		return BranchBuild{}, err
	}
	if err := (Build{Commit: commit, Label: label, Branch: a.Branch}).Validate(); err != nil {
		return BranchBuild{}, err
	}
	if err := r.RecheckBranch(ctx, app, commit); err != nil {
		return BranchBuild{}, err
	}
	return r.branchBuild(ctx, app, a, commit, label)
}

// branchBuild looks the build up. want, if not empty, is the label the run
// must give.
func (r *Reviewer) branchBuild(ctx context.Context, app string, a App, commit, want string) (BranchBuild, error) {
	none := BranchBuild{}
	wfID, err := r.workflowID(ctx, a.Repo)
	if err != nil {
		return none, err
	}
	// The query narrows the list; the checks below are the check. No status:
	// an unfinished or failed build is an answer too.
	runs, err := r.listRuns(ctx, a.Repo, wfID, commit, "&branch="+a.Branch)
	if err != nil {
		return none, err
	}
	labels := map[int64]string{}
	var ids []int64
	running, ended := false, ""
	for _, run := range runs {
		if !runOf(run, wfID, commit, a.Branch) {
			continue
		}
		id, ok := intOf(run["id"])
		if !ok {
			return none, refuse(CodeNoRun, "bad run id")
		}
		created, _ := run["created_at"].(string)
		num, ok := intOf(run["run_number"])
		if !ok {
			num = 0
		}
		label, err := BuildLabel(created, num)
		if err != nil {
			return none, refuseErr(CodeNoRun, err, "run %d gives no build label", id)
		}
		if want != "" && label != want {
			continue
		}
		// Only "completed" is finished; queued, in_progress, waiting,
		// requested, pending and anything new are not.
		if !jsonEq(run["status"], "completed") {
			running = true
			continue
		}
		if !jsonEq(run["conclusion"], "success") {
			ended = string(scrubText(jqToString(run["conclusion"])))
			continue
		}
		ids = append(ids, id)
		labels[id] = label
	}
	if len(ids) == 0 {
		switch {
		case running:
			return none, refuse(CodeBuildRunning, "the build of %s at %s is still running", app, commit)
		case ended != "":
			return none, refuse(CodeBuildFailed, "the build of %s at %s did not succeed (%s)", app, commit, ended)
		case want != "":
			return none, refuse(CodeNoRun, "no push run of %s on branch %s at %s is build %s", WorkflowPath, a.Branch, commit, want)
		}
		return none, refuse(CodeBuildNotStarted, "no push run of %s on branch %s at %s yet", WorkflowPath, a.Branch, commit)
	}
	ref, err := r.pickArtifact(ctx, a.Repo, app+"-"+commit, commit, ids, "branch "+a.Branch, "re-run release.yml")
	if err != nil {
		return none, err
	}
	return BranchBuild{Build: Build{Commit: commit, Label: labels[ref.RunID], Branch: a.Branch}, Artifact: ref}, nil
}

// RecheckBuild checks that a build is still what it was chosen as: a tag
// must still name the commit (RecheckTag), a branch must still contain it
// (RecheckBranch) and still be the one configured.
func (r *Reviewer) RecheckBuild(ctx context.Context, app string, b Build) error {
	if err := b.Validate(); err != nil {
		return err
	}
	a, ok := r.cfg.Apps[app]
	if !ok {
		return refuse(CodeUnknownApp, "unknown app '%s'", printableOr(app))
	}
	if b.Branch == "" {
		return r.RecheckTag(ctx, a.Repo, b.Label, b.Commit)
	}
	if b.Branch != a.Branch {
		return refuse(CodeBranchMoved, "this build is of branch %s, which is not %s's default branch any more", b.Branch, app)
	}
	return r.RecheckBranch(ctx, app, b.Commit)
}

// FindBuild is the artifact of a build chosen earlier, from a tag
// (FindArtifact) or the default branch (FindChosenBranchBuild).
func (r *Reviewer) FindBuild(ctx context.Context, app string, b Build) (ArtifactRef, error) {
	if err := b.Validate(); err != nil {
		return ArtifactRef{}, err
	}
	if b.Branch == "" {
		return r.FindArtifact(ctx, app, b.Label, b.Commit)
	}
	if a, ok := r.cfg.Apps[app]; ok && a.Branch != b.Branch {
		return ArtifactRef{}, refuse(CodeBranchMoved, "this build is of branch %s, which is not %s's default branch any more", b.Branch, app)
	}
	bb, err := r.FindChosenBranchBuild(ctx, app, b.Commit, b.Label)
	return bb.Artifact, err
}

// String is for logs: validated words only.
func (b Build) String() string {
	if b.Branch == "" {
		return fmt.Sprintf("%s (%s)", b.Label, b.Commit)
	}
	return fmt.Sprintf("%s (%s, branch %s)", b.Label, b.Commit, b.Branch)
}
