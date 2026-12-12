package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/github"
)

func TestValidBranch(t *testing.T) {
	for _, s := range []string{"main", "master", "release/2026", "a.b-c_d", strings.Repeat("a", 100)} {
		if !ValidBranch(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"", "-main", "/main", "main/", "a//b", "a/./b", ".", "a..b", "ma in", "main?x=1", "main#", "mаin", "main\n",
		"v2026.12.11", "v2026.12.11.101", strings.Repeat("a", 101)} {
		if ValidBranch(s) {
			t.Errorf("%q accepted", s)
		}
		c := testConfig()
		a := c.Apps["sharedgrove"]
		a.Branch = s
		c.Apps["sharedgrove"] = a
		if err := c.Validate(); (err == nil) != (s == "") {
			t.Errorf("config with branch %q: %v", s, err)
		}
	}
}

func TestBuildLabel(t *testing.T) {
	for _, tc := range []struct {
		created string
		n       int64
		want    string
	}{
		{"2026-12-10T02:30:05Z", 5, "v2026.12.10.105"},
		{"2026-12-10T23:59:59Z", 899, "v2026.12.10.999"},
		{"2026-12-10T23:59:59Z", 900, "v2026.12.10.100"},
		{"2026-12-10T23:59:59Z", 901, "v2026.12.10.101"},
	} {
		got, err := BuildLabel(tc.created, tc.n)
		if err != nil || got != tc.want || !ValidTag(got) || !IsBranchLabel(got) {
			t.Errorf("%s %d: %q %v", tc.created, tc.n, got, err)
		}
	}
	for _, tc := range []struct {
		created string
		n       int64
	}{{"", 1}, {"2026-12-10", 1}, {"2026-12-10T02:30:05+14:00", 1}, {"2026-12-10T02:30:05.5Z", 1}, {"2026-13-10T02:30:05Z", 1}, {"2026-02-30T02:30:05Z", 1},
		{"2026-12-10T02:30:05Z", 0}, {"2026-12-10T02:30:05Z", -1}} {
		if got, err := BuildLabel(tc.created, tc.n); err == nil {
			t.Errorf("%s %d: %q accepted", tc.created, tc.n, got)
		}
	}
	for s, want := range map[string]bool{"v2026.12.10.100": true, "v2026.12.10.999": true, "v2026.12.10": false, "v2026.12.10.99": false, "v2026.12.10.099": false, "x": false} {
		if IsBranchLabel(s) != want {
			t.Errorf("IsBranchLabel(%q) != %v", s, want)
		}
	}
}

const headRef = "git_ref_heads_main"

// branchCase is newCase with a default branch at SHA, whose build is run 503.
func branchCase(t *testing.T) (*fake, *Reviewer) {
	f := newCase(t, "", "")
	f.set(headRef, `{"ref":"refs/heads/main","object":{"type":"commit","sha":"`+SHA+`"}}`)
	f.set("actions_workflows_111_runs", `{"workflow_runs":[`+runJSON(501, "push", TAG, SHA, "success", "")+","+branchRun(503, "completed", `"success"`)+`]}`)
	f.set("actions_runs_503_artifacts", `{"artifacts":[`+artifactJSON(9003, "sharedgrove-"+SHA, 503, false, SHA)+`]}`)
	f.setb("actions_artifacts_9003_zip", []byte(f.get("actions_artifacts_9001_zip")))
	c := testConfig()
	a := c.Apps["sharedgrove"]
	a.Branch = "main"
	c.Apps["sharedgrove"] = a
	gh, err := github.New(github.Options{Tokens: map[string]string{"Keisi-LLC": TOKEN}, BaseURL: f.api.URL, Transport: f.api.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(gh, c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return f, r
}

// branchRun is a run of release.yml on main; number and creation time from id.
func branchRun(id int, status, conclusion string) string {
	s := runJSON(id, "push", "main", SHA, "success", "")
	s = strings.Replace(s, `"conclusion":"success"`, `"conclusion":`+conclusion, 1)
	s = strings.Replace(s, `"status":"completed"`, `"status":"`+status+`"`, 1)
	return strings.TrimSuffix(s, "}") + fmt.Sprintf(`,"run_number":%d,"created_at":"2026-12-10T02:30:05Z"}`, id-500)
}

func TestBranchHeadRefusals(t *testing.T) {
	for name, body := range map[string]string{
		"a longer ref":       `{"ref":"refs/heads/main2","object":{"type":"commit","sha":"` + SHA + `"}}`,
		"a tag of that name": `{"ref":"refs/tags/main","object":{"type":"commit","sha":"` + SHA + `"}}`,
		"no ref":             `{"object":{"type":"commit","sha":"` + SHA + `"}}`,
		"a list of matches":  `[{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + SHA + `"}}]`,
		"a tag object":       `{"ref":"refs/heads/main","object":{"type":"tag","sha":"` + SHA + `"}}`,
		"a bad SHA":          `{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + strings.ToUpper(SHA) + `"}}`,
		"an empty reply":     ``,
	} {
		t.Run(name, func(t *testing.T) {
			f, r := branchCase(t)
			f.set(headRef, body)
			_, err := r.BranchHead(ctx, "sharedgrove")
			wantCode(t, err, CodeBranchUnresolvable, "")
			_, err = r.FindBranchBuild(ctx, "sharedgrove", SHA)
			wantCode(t, err, CodeBranchUnresolvable, "")
		})
	}
	f, r := branchCase(t)
	f.del(headRef)
	_, err := r.BranchHead(ctx, "sharedgrove")
	wantCode(t, err, CodeBranchUnresolvable, "cannot read branch main")
	if !errors.Is(err, github.ErrNotFound) {
		t.Errorf("the cause is lost: %v", err)
	}
	_, err = r.BranchHead(ctx, "citadel")
	wantCode(t, err, CodeNoBranch, "no default branch")
	_, err = r.BranchHead(ctx, "nope")
	wantCode(t, err, CodeUnknownApp, "")
	noTokenLeak(t, f, err)
}

func TestFindBranchBuild(t *testing.T) {
	f, r := branchCase(t)
	bb, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
	if err != nil {
		t.Fatal(err)
	}
	if bb.Commit != SHA || bb.Branch != "main" || bb.Label != "v2026.12.10.103" || bb.Artifact != (ArtifactRef{"sharedgrove-" + SHA, 9003, 503}) {
		t.Errorf("%+v", bb)
	}
	// The tag's run at the same commit was not looked at.
	if f.requested("/actions/runs/501/") {
		t.Error("looked at the tag's run")
	}
	art, err := r.DownloadArtifact(ctx, "sharedgrove", bb.Artifact, t.TempDir())
	if err != nil || art.Size != int64(len(elfBin)) {
		t.Errorf("%+v %v", art, err)
	}
	// And a tag's lookup never takes the branch's run.
	if ref, err := r.FindArtifact(ctx, "sharedgrove", TAG, SHA); err != nil || ref.RunID != 501 {
		t.Errorf("%+v %v", ref, err)
	}
}

func TestFindBranchBuildStates(t *testing.T) {
	ok := branchRun(503, "completed", `"success"`)
	for _, tc := range []struct {
		name string
		runs []string
		code Code
		msg  string
	}{
		{"no run at all", nil, CodeBuildNotStarted, "yet"},
		{"only the tag's run", []string{runJSON(501, "push", TAG, SHA, "success", "")}, CodeBuildNotStarted, ""},
		{"in progress", []string{branchRun(503, "in_progress", "null")}, CodeBuildRunning, "still running"},
		{"queued", []string{branchRun(503, "queued", "null")}, CodeBuildRunning, ""},
		{"a status nobody knows", []string{branchRun(503, "odd", `"success"`)}, CodeBuildRunning, ""},
		{"failed", []string{branchRun(503, "completed", `"failure"`)}, CodeBuildFailed, "(failure)"},
		{"cancelled", []string{branchRun(503, "completed", `"cancelled"`)}, CodeBuildFailed, "(cancelled)"},
		{"completed, no conclusion", []string{branchRun(503, "completed", `null`)}, CodeBuildFailed, "(null)"},
		{"failed, and another running", []string{branchRun(503, "completed", `"failure"`), branchRun(504, "in_progress", "null")}, CodeBuildRunning, ""},
		{"a conclusion with an escape", []string{branchRun(503, "completed", `"bad\u001b[2K"`)}, CodeBuildFailed, "(bad?[2K)"},
		{"another event", []string{strings.Replace(ok, `"event":"push"`, `"event":"pull_request"`, 1)}, CodeBuildNotStarted, ""},
		{"another branch", []string{strings.Replace(ok, `"head_branch":"main"`, `"head_branch":"main2"`, 1)}, CodeBuildNotStarted, ""},
		{"another workflow", []string{strings.Replace(ok, WorkflowPath, ".github/workflows/x.yml", 1)}, CodeBuildNotStarted, ""},
		{"another workflow id", []string{strings.Replace(ok, `"workflow_id":111`, `"workflow_id":112`, 1)}, CodeBuildNotStarted, ""},
		{"another commit", []string{strings.Replace(ok, SHA, OTHER_SHA, 1)}, CodeBuildNotStarted, ""},
		{"a fork", []string{strings.Replace(ok, `"head_repository":{"id":7}`, `"head_repository":{"id":8}`, 1)}, CodeBuildNotStarted, ""},
		{"no run number", []string{strings.Replace(ok, `"run_number":3,`, ``, 1)}, CodeNoRun, "no build label"},
		{"a run number that is text", []string{strings.Replace(ok, `"run_number":3`, `"run_number":"3"`, 1)}, CodeNoRun, "no build label"},
		{"no creation time", []string{strings.Replace(ok, `"created_at"`, `"x"`, 1)}, CodeNoRun, "no build label"},
		{"a bad run id", []string{strings.Replace(ok, `"id":503`, `"id":"503"`, 1)}, CodeNoRun, "bad run id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := branchCase(t)
			f.set("actions_workflows_111_runs", `{"workflow_runs":[`+strings.Join(tc.runs, ",")+`]}`)
			_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
			wantCode(t, err, tc.code, tc.msg)
			if !printable(err.Error()) {
				t.Errorf("unprintable: %q", err)
			}
			if f.requested("/artifacts") {
				t.Error("went on to the artifacts")
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		f, r := branchCase(t)
		f.set("actions_runs_503_artifacts", `{"artifacts":[`+artifactJSON(9003, "sharedgrove-"+SHA, 503, true, SHA)+`]}`)
		_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
		wantCode(t, err, CodeArtifactExpired, "has expired")
	})
	t.Run("no artifact", func(t *testing.T) {
		f, r := branchCase(t)
		f.set("actions_runs_503_artifacts", `{"artifacts":[]}`)
		_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
		wantCode(t, err, CodeNoArtifact, "for branch main")
	})
	t.Run("another run's artifact", func(t *testing.T) {
		f, r := branchCase(t)
		f.set("actions_runs_503_artifacts", `{"artifacts":[`+artifactJSON(9001, "sharedgrove-"+SHA, 501, false, SHA)+`]}`)
		_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
		wantCode(t, err, CodeArtifactForeign, "")
	})
	t.Run("GitHub down", func(t *testing.T) {
		f, r := branchCase(t)
		f.status["actions_workflows_111_runs"] = 502
		_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
		wantCode(t, err, CodeNoRun, "cannot list")
		if !errors.Is(err, github.ErrUnexpected) {
			t.Errorf("the cause is lost: %v", err)
		}
	})
	t.Run("not the head", func(t *testing.T) {
		f, r := branchCase(t)
		f.set(headRef, `{"ref":"refs/heads/main","object":{"type":"commit","sha":"`+OTHER_SHA+`"}}`)
		_, err := r.FindBranchBuild(ctx, "sharedgrove", SHA)
		wantCode(t, err, CodeBranchMoved, "not the head")
		if f.requested("/actions/") {
			t.Error("went on to the runs")
		}
	})
}

// A head that moved on: the commit chosen earlier is good while it is an
// ancestor, and only from the run that gave it its label.
func TestRecheckBranchAndChosenBuild(t *testing.T) {
	const label = "v2026.12.10.103"
	moved := func(f *fake, cmp string) {
		f.set(headRef, `{"ref":"refs/heads/main","object":{"type":"commit","sha":"`+OTHER_SHA+`"}}`)
		if cmp != "" {
			f.set("compare_"+SHA+"..."+OTHER_SHA, cmp)
		}
	}
	good := `{"status":"ahead","ahead_by":3,"behind_by":0,"merge_base_commit":{"sha":"` + SHA + `"},"commits":[],"files":[]}`
	t.Run("contained", func(t *testing.T) {
		f, r := branchCase(t)
		moved(f, good)
		if err := r.RecheckBranch(ctx, "sharedgrove", SHA); err != nil {
			t.Fatal(err)
		}
		bb, err := r.FindChosenBranchBuild(ctx, "sharedgrove", SHA, label)
		if err != nil || bb.Label != label || bb.Artifact.RunID != 503 {
			t.Errorf("%+v %v", bb, err)
		}
		ref, err := r.FindBuild(ctx, "sharedgrove", bb.Build)
		if err != nil || ref != bb.Artifact {
			t.Errorf("%+v %v", ref, err)
		}
	})
	for name, cmp := range map[string]string{
		"diverged":         `{"status":"diverged","ahead_by":3,"behind_by":1,"merge_base_commit":{"sha":"` + BASE_SHA + `"}}`,
		"behind":           `{"status":"behind","ahead_by":0,"behind_by":1,"merge_base_commit":{"sha":"` + OTHER_SHA + `"}}`,
		"ahead but behind": strings.Replace(good, `"behind_by":0`, `"behind_by":1`, 1),
		"another base":     strings.Replace(good, `"sha":"`+SHA, `"sha":"`+BASE_SHA, 1),
	} {
		t.Run(name, func(t *testing.T) {
			f, r := branchCase(t)
			moved(f, cmp)
			wantCode(t, r.RecheckBranch(ctx, "sharedgrove", SHA), CodeBranchMoved, "is not on branch main")
			_, err := r.FindChosenBranchBuild(ctx, "sharedgrove", SHA, label)
			wantCode(t, err, CodeBranchMoved, "")
			_, err = r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", Build{SHA, label, "main"}, liveBase, PlanOptions{})
			wantCode(t, err, CodeBranchMoved, "")
		})
	}
	for name, cmp := range map[string]string{
		"no merge base": `{"status":"ahead","ahead_by":3,"behind_by":0}`,
		"no count":      `{"status":"ahead","merge_base_commit":{"sha":"` + SHA + `"}}`,
		"unreadable":    "",
	} {
		t.Run(name, func(t *testing.T) {
			f, r := branchCase(t)
			moved(f, cmp)
			wantCode(t, r.RecheckBranch(ctx, "sharedgrove", SHA), CodeCompareFailed, "")
		})
	}
	// A tag called "main", pushed later on the same commit, gives a run with
	// head_branch "main" too: it is another label, and never taken.
	t.Run("a later run of the same name", func(t *testing.T) {
		f, r := branchCase(t)
		moved(f, good)
		f.set("actions_workflows_111_runs", `{"workflow_runs":[`+branchRun(503, "completed", `"success"`)+","+branchRun(508, "completed", `"success"`)+`]}`)
		f.set("actions_runs_508_artifacts", `{"artifacts":[`+artifactJSON(9008, "sharedgrove-"+SHA, 508, false, SHA)+`]}`)
		bb, err := r.FindChosenBranchBuild(ctx, "sharedgrove", SHA, label)
		if err != nil || bb.Artifact.RunID != 503 {
			t.Errorf("%+v %v", bb, err)
		}
		_, err = r.FindChosenBranchBuild(ctx, "sharedgrove", SHA, "v2026.12.10.104")
		wantCode(t, err, CodeNoRun, "is build v2026.12.10.104")
	})
	t.Run("bad words", func(t *testing.T) {
		f, r := branchCase(t)
		for _, b := range []Build{{Commit: "x", Label: label, Branch: "main"}, {Commit: SHA, Label: "x", Branch: "main"},
			{Commit: SHA, Label: TAG, Branch: "main"}, {Commit: SHA, Label: label, Branch: "../x"}} {
			if _, err := r.FindBuild(ctx, "sharedgrove", b); err == nil {
				t.Errorf("%+v accepted", b)
			}
			if err := r.RecheckBuild(ctx, "sharedgrove", b); err == nil {
				t.Errorf("%+v accepted", b)
			}
			if _, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", b, liveBase, PlanOptions{}); err == nil {
				t.Errorf("%+v accepted", b)
			}
		}
		if n := len(f.requests()); n != 0 {
			t.Errorf("%d requests", n)
		}
		// A branch that is not (any more) the configured one.
		wantCode(t, r.RecheckBuild(ctx, "sharedgrove", Build{SHA, label, "master"}), CodeBranchMoved, "default branch any more")
		_, err := r.FindBuild(ctx, "sharedgrove", Build{SHA, label, "master"})
		wantCode(t, err, CodeBranchMoved, "default branch any more")
	})
}

// PlanCommit of a branch build is Plan's review, with the branch recorded.
func TestPlanCommitBranch(t *testing.T) {
	f, r := branchCase(t)
	b := Build{SHA, "v2026.12.10.103", "main"}
	rv, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", b, liveBase, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rv.Build() != b || rv.Rollback || f.requested("/git/ref/tags/") {
		t.Errorf("%+v", rv.Build())
	}
	fromTag, err := r.Plan(ctx, "sharedgrove", "keisi-ovh", TAG, liveBase, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if fromTag.Build() != (Build{Commit: SHA, Label: TAG}) {
		t.Errorf("%+v", fromTag.Build())
	}
	// The tag at that commit is in the list of one, its own in neither's.
	same := *rv
	same.Tag, same.Branch, same.RangeTags = fromTag.Tag, "", fromTag.RangeTags
	a, _ := same.Marshal()
	c, _ := fromTag.Marshal()
	if string(a) != string(c) {
		t.Errorf("the reviews differ:\n%s\n%s", a, c)
	}
	// It survives storage; a tag's review is stored exactly as before these
	// fields existed.
	raw, _ := rv.Marshal()
	back, err := UnmarshalReview(raw)
	if err != nil || back.Build() != b {
		t.Errorf("%v", err)
	}
	if strings.Contains(string(c), `"branch"`) || strings.Contains(string(c), `"rollback"`) {
		t.Error("a tag's review has new fields")
	}
	for _, edit := range [][2]string{{`"branch":"main"`, `"branch":"../x"`}, {`"tag":"v2026.12.10.103"`, `"tag":"v2026.12.10"`}, {`"branch":"main"`, `"branch":"main","x":1`}} {
		if _, err := UnmarshalReview([]byte(strings.Replace(string(raw), edit[0], edit[1], 1))); !errors.Is(err, CodeReviewBad) {
			t.Errorf("%v: %v", edit, err)
		}
	}
	// A tag through PlanCommit: it must still name the commit.
	if _, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", Build{Commit: SHA, Label: TAG}, liveBase, PlanOptions{}); err != nil {
		t.Error(err)
	}
	_, err = r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", Build{Commit: OTHER_SHA, Label: TAG}, liveBase, PlanOptions{})
	wantCode(t, err, CodeTagMoved, "")
	// The refusals before GitHub is asked.
	for _, tc := range []struct {
		app, target string
		live        LiveState
		code        Code
	}{{"nope", "keisi-ovh", liveBase, CodeUnknownApp}, {"sharedgrove", "elsewhere", liveBase, CodeTargetNotAllowed},
		{"sharedgrove", "keisi-ovh", LiveState{Kind: LiveNone}, CodeLiveNone}, {"sharedgrove", "keisi-ovh", LiveState{Kind: LiveUnknown}, CodeLiveUnknown},
		{"sharedgrove", "keisi-ovh", LiveState{}, CodeLiveBad}} {
		_, err := r.PlanCommit(ctx, tc.app, tc.target, b, tc.live, PlanOptions{AllowRollback: true})
		wantCode(t, err, tc.code, "")
	}
}

// An empty diff of commits whose trees differ is a refusal, not a review
// with nothing in it.
func TestPlanCommitEmptyDiff(t *testing.T) {
	f, r := branchCase(t)
	f.set("compare_"+BASE_SHA+"..."+SHA+".diff", "")
	_, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", Build{SHA, "v2026.12.10.103", "main"}, liveBase, PlanOptions{})
	wantCode(t, err, CodeDiffUnavailable, "diff is empty, but 5 file(s) differ")
	// The same tree twice really is no change.
	f.set("git_trees_"+T_NEW, f.get("git_trees_"+T_OLD))
	rv, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", Build{SHA, "v2026.12.10.103", "main"}, liveBase, PlanOptions{})
	if err != nil || len(rv.Diff.Files) != 0 {
		t.Errorf("%v", err)
	}
}

func TestPlanCommitRollbackRefusals(t *testing.T) {
	b := Build{SHA, "v2026.12.10.103", "main"}
	set := func(f *fake, from, to, status string, ahead, behind int) {
		v, _ := json.Marshal(map[string]any{"status": status, "ahead_by": ahead, "behind_by": behind, "commits": []any{}, "files": []any{}})
		f.setb("compare_"+from+"..."+to, v)
	}
	for _, tc := range []struct {
		name  string
		setup func(f *fake)
		allow bool
	}{
		{"not allowed", func(f *fake) { set(f, BASE_SHA, SHA, "behind", 0, 2) }, false},
		{"diverged", func(f *fake) { set(f, BASE_SHA, SHA, "diverged", 1, 2) }, true},
		{"identical", func(f *fake) { set(f, BASE_SHA, SHA, "identical", 0, 0) }, true},
		{"behind, with commits ahead", func(f *fake) { set(f, BASE_SHA, SHA, "behind", 1, 2) }, true},
		{"the other way is not ahead", func(f *fake) { set(f, BASE_SHA, SHA, "behind", 0, 2); set(f, SHA, BASE_SHA, "diverged", 2, 1) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := branchCase(t)
			tc.setup(f)
			_, err := r.PlanCommit(ctx, "sharedgrove", "keisi-ovh", b, liveBase, PlanOptions{AllowRollback: tc.allow, AllowLarge: true})
			wantCode(t, err, CodeNotAhead, "")
		})
	}
	// Plan never goes back, whatever the option says.
	f, r := branchCase(t)
	set(f, BASE_SHA, SHA, "behind", 0, 2)
	_, err := r.Plan(ctx, "sharedgrove", "keisi-ovh", TAG, liveBase, PlanOptions{AllowRollback: true})
	wantCode(t, err, CodeNotAhead, "")
}

// Links and submodules have no text of their own; a blob that cannot be
// read stops the whole set.
func TestChangedFilesLinks(t *testing.T) {
	f, r := branchCase(t)
	f.set("git_trees_"+T_NEW, treeJSON(`
120000 blob `+B_GOMOD_NEW+` go.mod
160000 commit `+OTHER_SHA+` sub
100644 blob `+B_H_NEW+` x.go`))
	f.set("git_blobs_"+B_H_NEW, "package x\n")
	rv := &Review{App: "sharedgrove", Repo: "Keisi-LLC/HaHRegistration", Base: BASE_SHA, Commit: SHA}
	fs, err := r.ChangedFiles(ctx, rv, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.Files) != 1 || len(fs.LeftOut) != 2 || fs.LeftOut[0].Reason != LeftNotAFile || fs.LeftOut[1].Reason != LeftNotAFile {
		t.Errorf("%+v", fs)
	}
	f.del("git_blobs_" + B_H_NEW)
	_, err = r.ChangedFiles(ctx, rv, FileOptions{})
	wantCode(t, err, CodeFilesFailed, "cannot read blob")
	f.set("git_trees_"+T_NEW, strings.Replace(f.get("git_trees_"+T_NEW), `"truncated":false`, `"truncated":true`, 1))
	_, err = r.ChangedFiles(ctx, rv, FileOptions{})
	wantCode(t, err, CodeTreeTruncated, "")
}
