package review_test

// The default-branch flow against the fake GitHub keisi-hub's tests use.

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/review"
)

func setup(t *testing.T) (*fakegithub.Server, *review.Reviewer) {
	t.Helper()
	gh := fakegithub.New(fakegithub.Options{Repo: "Example/App", App: "app", Token: "tok"})
	srv := httptest.NewTLSServer(gh)
	t.Cleanup(srv.Close)
	c, err := github.New(github.Options{Tokens: map[string]string{"Example": "tok"}, BaseURL: srv.URL, Transport: srv.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	r, err := review.New(c, review.Config{Apps: map[string]review.App{"app": {Repo: "Example/App", Targets: []string{"prod"}, Branch: "main"}}}, review.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return gh, r
}

func live(commit string) review.LiveState {
	return review.LiveState{Kind: review.LiveCommit, Commit: commit, Tag: fakegithub.BaseTag, When: "2026-12-01T10:00:00Z"}
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestBranchFlow(t *testing.T) {
	gh, r := setup(t)
	ctx := t.Context()
	want := func(code review.Code, err error) {
		t.Helper()
		if !errors.Is(err, code) {
			t.Fatalf("got %v, want %s", err, code)
		}
	}
	head := must[string](t)(r.BranchHead(ctx, "app"))
	if head != fakegithub.Release {
		t.Fatal(head)
	}
	// Release has a successful run, of its TAG: not a branch build.
	_, err := r.FindBranchBuild(ctx, "app", head)
	want(review.CodeBuildNotStarted, err)

	c1 := must[string](t)(gh.AddCommit("", "Merge something", map[string]string{"new.go": "package main\n"}))
	if err := gh.SetBranch(c1, fakegithub.Running); err != nil {
		t.Fatal(err)
	}
	_, err = r.FindBranchBuild(ctx, "app", head)
	want(review.CodeBranchMoved, err)
	_, err = r.FindBranchBuild(ctx, "app", c1)
	want(review.CodeBuildRunning, err)
	gh.AddRun("main", c1, fakegithub.Failure)
	_, err = r.FindBranchBuild(ctx, "app", c1)
	want(review.CodeBuildFailed, err)
	gh.AddRun("main", c1, fakegithub.Expired)
	_, err = r.FindBranchBuild(ctx, "app", c1)
	want(review.CodeArtifactExpired, err)
	gh.AddRun("main", c1, fakegithub.Success)
	bb := must[review.BranchBuild](t)(r.FindBranchBuild(ctx, "app", c1))
	if bb.Label != gh.BranchLabel(c1) || !review.IsBranchLabel(bb.Label) {
		t.Errorf("label %q", bb.Label)
	}
	art := must[*review.Artifact](t)(r.DownloadArtifact(ctx, "app", bb.Artifact, t.TempDir()))
	if art.SHA256 != gh.BinarySHA256(c1) {
		t.Error("another binary")
	}

	// A tag called "main" on an older commit makes a run with head_branch
	// "main" there: never the branch's build.
	gh.AddRun("main", fakegithub.Base, fakegithub.Success)
	_, err = r.FindBranchBuild(ctx, "app", fakegithub.Base)
	want(review.CodeBranchMoved, err)

	// The branch moves on: the chosen build stays good until the branch is
	// rewritten without it.
	c2 := must[string](t)(gh.AddCommit("", "Another", map[string]string{"new.go": "package main // 2\n"}))
	gh.SetBranch(c2, "")
	if err := r.RecheckBuild(ctx, "app", bb.Build); err != nil {
		t.Error(err)
	}
	if ref, err := r.FindBuild(ctx, "app", bb.Build); err != nil || ref != bb.Artifact {
		t.Errorf("%+v %v", ref, err)
	}
	rv := must[*review.Review](t)(r.PlanCommit(ctx, "app", "prod", bb.Build, live(fakegithub.Base), review.PlanOptions{}))
	if rv.Compare.AheadBy != 2 || rv.Rollback {
		t.Errorf("%+v", rv.Compare)
	}
	other := must[string](t)(gh.AddCommit(fakegithub.Release, "Rewritten", map[string]string{"x": "y"}))
	gh.SetBranch(other, fakegithub.Success)
	want(review.CodeBranchMoved, r.RecheckBuild(ctx, "app", rv.Build()))
	_, err = r.FindBuild(ctx, "app", bb.Build)
	want(review.CodeBranchMoved, err)
}

// Going back: GitHub's comparison live...commit is empty, so the review shows
// commit...live, and says which way round it is.
func TestRollback(t *testing.T) {
	gh, r := setup(t)
	ctx := t.Context()
	b := review.Build{Commit: fakegithub.Base, Label: fakegithub.BaseTag}
	_, err := r.PlanCommit(ctx, "app", "prod", b, live(fakegithub.Release), review.PlanOptions{})
	if !errors.Is(err, review.CodeNotAhead) {
		t.Fatalf("%v", err)
	}
	rv := must[*review.Review](t)(r.PlanCommit(ctx, "app", "prod", b, live(fakegithub.Release), review.PlanOptions{AllowRollback: true}))
	if !rv.Rollback || rv.Commit != fakegithub.Base || rv.Base != fakegithub.Release || rv.From() != fakegithub.Base || rv.To() != fakegithub.Release {
		t.Errorf("%+v", rv)
	}
	if rv.Compare.Status != "ahead" || rv.Compare.AheadBy != 1 || len(rv.Compare.Files) != 4 || len(rv.Diff.Files) != 4 {
		t.Errorf("%+v", rv.Compare)
	}
	if !strings.HasSuffix(rv.CompareURL, "/compare/"+fakegithub.Base+"..."+fakegithub.Release) {
		t.Error(rv.CompareURL)
	}
	// The sensitive files are the same way round: added since.
	if len(rv.Sensitive.Entries) != 2 || rv.Sensitive.Entries[0].Status != "added" {
		t.Errorf("%+v", rv.Sensitive.Entries)
	}
	back, err := review.UnmarshalReview(must[[]byte](t)(rv.Marshal()))
	if err != nil || !back.Rollback {
		t.Errorf("%v", err)
	}
	// The changed files are as they will be after going back.
	fs := must[*review.FileSet](t)(r.ChangedFiles(ctx, rv, review.FileOptions{}))
	var got []string
	for _, c := range fs.Changes {
		got = append(got, c.Status+" "+c.Path)
	}
	if strings.Join(got, ",") != "deleted .github/workflows/ci.yml,modified go.mod,modified main.go,deleted waitlist.html" || len(fs.Files) != 2 ||
		!strings.Contains(fs.Files[1].Content, `println("hello")`) {
		t.Errorf("%v %+v", got, fs.Files)
	}
	_ = gh
}

func TestChangedFiles(t *testing.T) {
	gh, r := setup(t)
	ctx := t.Context()
	sha := must[string](t)(gh.AddCommit("", "x", map[string]string{
		"a-big.txt": strings.Repeat("a", 3000), "b.txt": strings.Repeat("b", 900), "c.txt": strings.Repeat("c", 900), "d.txt": "small\n",
		"e.bin": "x\x00y", "f.bin": "\xff\xfe", "g\x1b[2K.txt": "odd name\n", "hé.txt": "café ‮\n",
	}, "README.md"))
	gh.SetBranch(sha, fakegithub.Success)
	bb := must[review.BranchBuild](t)(r.FindBranchBuild(ctx, "app", sha))
	rv := must[*review.Review](t)(r.PlanCommit(ctx, "app", "prod", bb.Build, live(fakegithub.Release), review.PlanOptions{}))

	describe := func(fs *review.FileSet) (files, left string) {
		for _, f := range fs.Files {
			files += string(f.Name) + ";"
		}
		for _, l := range fs.LeftOut {
			left += string(l.Name) + "=" + string(l.Reason) + ";"
		}
		return files, left
	}
	fs := must[*review.FileSet](t)(r.ChangedFiles(ctx, rv, review.FileOptions{MaxFileBytes: 1000, MaxTotalBytes: 1000}))
	files, left := describe(fs)
	if files != "b.txt;d.txt;g?[2K.txt;h?.txt;" || left != "a-big.txt=too-large;c.txt=total;e.bin=binary;f.bin=binary;" {
		t.Errorf("files %s left %s", files, left)
	}
	if len(fs.Changes) != 9 || fs.Changes[0].Path != "README.md" || fs.Changes[0].Status != "deleted" {
		t.Errorf("%+v", fs.Changes)
	}
	if last := fs.Files[3]; last.Path != "hé.txt" || last.Content != "café ‮\n" {
		t.Errorf("not the exact content: %+v", last)
	}
	fs = must[*review.FileSet](t)(r.ChangedFiles(ctx, rv, review.FileOptions{MaxFiles: 2}))
	files, left = describe(fs)
	if files != "a-big.txt;b.txt;" || strings.Count(left, "too-many") != 6 {
		t.Errorf("files %s left %s", files, left)
	}
	// A failure is an error, never a file left out.
	gh.Fail(502)
	if _, err := r.ChangedFiles(ctx, rv, review.FileOptions{}); err == nil {
		t.Error("no error")
	}
	gh.Fail(0)
	bad := *rv
	bad.Repo = "Other/App"
	if _, err := r.ChangedFiles(ctx, &bad, review.FileOptions{}); !errors.Is(err, review.CodeUnknownApp) {
		t.Errorf("%v", err)
	}
}
