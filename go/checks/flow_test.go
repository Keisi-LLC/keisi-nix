package checks_test

// The checks over reviews and files as GitHub gives them, here the fake
// GitHub keisi-hub's tests use.

import (
	"net/http/httptest"
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/checks"
	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/internal/fakegithub"
	"keisi.dev/keisi-nix/go/review"
)

func TestFlow(t *testing.T) {
	gh := fakegithub.New(fakegithub.Options{Repo: "Example/App", App: "app", Token: "tok"})
	srv := httptest.NewTLSServer(gh)
	defer srv.Close()
	ctx := t.Context()
	c, err := github.New(github.Options{Tokens: map[string]string{"Example": "tok"}, BaseURL: srv.URL, Transport: srv.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	r, err := review.New(c, review.Config{Apps: map[string]review.App{"app": {Repo: "Example/App", Targets: []string{"prod"}, Branch: "main"}}}, review.Options{})
	if err != nil {
		t.Fatal(err)
	}
	one, err := gh.AddCommit("", "One", map[string]string{"run.go": "package main\n"})
	if err != nil {
		t.Fatal(err)
	}
	two, err := gh.AddCommit(one, "Two", map[string]string{
		"run.go":                "package main\n\nimport \"os/exec\"\n\nvar cmd = exec.Command(\"id\")\n",
		"migrations/0002_x.sql": "-- +goose Up\nDROP TABLE people;\n",
		".env":                  "MADE_UP=not-a-real-value\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sha := range []string{one, two} {
		if err := gh.SetBranch(sha, fakegithub.Success); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name         string
		to, from     string
		back         bool
		has, lacks   []string
		diff, noDiff string
	}{
		{"forward", two, one, false, []string{checks.IDProcess, checks.IDMigrations, checks.IDSecrets}, nil, "+var cmd", "-var cmd"},
		{"back", one, two, true, []string{checks.IDMigrations}, []string{checks.IDProcess, checks.IDSecrets}, "-var cmd", "+var cmd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := review.Build{Commit: tc.to, Label: gh.BranchLabel(tc.to), Branch: "main"}
			live := review.LiveState{Kind: review.LiveCommit, Commit: tc.from, Tag: gh.BranchLabel(tc.from), When: "2026-12-01T10:00:00Z"}
			rv, err := r.PlanCommit(ctx, "app", "prod", b, live, review.PlanOptions{AllowRollback: tc.back})
			if err != nil {
				t.Fatal(err)
			}
			fs, err := r.ChangedFiles(ctx, rv, review.FileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, f := range checks.Run(checks.Input{Review: rv, Files: fs}) {
				ids[f.ID] = true
			}
			for _, id := range tc.has {
				if !ids[id] {
					t.Errorf("no %s flag: %v", id, ids)
				}
			}
			for _, id := range tc.lacks {
				if ids[id] {
					t.Errorf("a %s flag", id)
				}
			}
			if ids[checks.IDIncomplete] {
				t.Error("said to be incomplete")
			}
			ai, err := checks.ReviewInput(rv, fs, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(ai.Diff, "\n"+tc.diff) || strings.Contains(ai.Diff, "\n"+tc.noDiff) {
				t.Errorf("the diff is the wrong way round:\n%s", ai.Diff)
			}
			if len(ai.Withheld) != 1 || ai.Withheld[0].Name != ".env" || strings.Contains(ai.Diff, "MADE_UP") {
				t.Errorf("%+v\n%s", ai.Withheld, ai.Diff)
			}
		})
	}
}
