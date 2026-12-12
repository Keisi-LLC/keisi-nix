package checks

import (
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/review"
)

func TestGeneratedAlone(t *testing.T) {
	old := files{"views/a.templ": "a\n", "views/a_templ.go": "package views\n\nvar a = 1\n"}
	edited := files{"views/a.templ": "a\n", "views/a_templ.go": "package views\n\nvar a = 2\n"}
	runAll(t, IDGenerated, Look, old, edited, "views/a_templ.go")
	// With its source, or a file that only sounds like one: nothing.
	for _, n := range []files{
		{"views/a.templ": "b\n", "views/a_templ.go": "package views\n\nvar a = 2\n"},
		{"views/a.templ": "b\n", "views/a_templ.go": old["views/a_templ.go"]},
		{"views/a.templ": "a\n", "views/a_templ.go": old["views/a_templ.go"], "_templ.go": "package x\n", "x/_templ.go": "package x\n", "a_templ.txt": "x\n"},
	} {
		for _, f := range Run(forward(old, n)) {
			if f.ID == IDGenerated {
				t.Errorf("%v: %+v", n, f)
			}
		}
	}
	// The source going away with the file is a change of both.
	for _, f := range Run(forward(old, files{"x.go": "package x\n"})) {
		if f.ID == IDGenerated {
			t.Errorf("%+v", f)
		}
	}
}

func TestReviewInputGenerated(t *testing.T) {
	big := "package views\n" + strings.Repeat("// generated line\n", 500)
	old := files{"main.go": "package main\n", "v/a.templ": "a\n", "v/a_templ.go": "package views\n"}
	now := files{"main.go": "package main\n\nvar x = 1\n", "v/a.templ": "b\n", "v/a_templ.go": big}
	in := forward(old, now)
	names := func(g []review.Text) string {
		var s []string
		for _, x := range g {
			s = append(s, string(x))
		}
		return strings.Join(s, ",")
	}

	// It fits: nothing is left out, generated or not.
	a, err := ReviewInput(in.Review, in.Files, 400_000)
	if err != nil || len(a.Generated) != 0 || a.Shown != 3 || len(a.Files) != 3 || !strings.Contains(a.Diff, "generated line") {
		t.Fatalf("%v %+v", err, a)
	}
	// No limit: the same.
	if b, _ := ReviewInput(in.Review, in.Files, 0); b.Diff != a.Diff {
		t.Error("another diff without a limit")
	}
	// The whole content of generated files is the first to go.
	a, _ = ReviewInput(in.Review, in.Files, len(a.Diff)+200)
	if len(a.Generated) != 0 || len(a.Files) != 2 || len(a.LeftOut) != 1 || string(a.LeftOut[0].Name) != "v/a_templ.go" {
		t.Fatalf("%+v", a)
	}
	// The diff alone is over: the generated file's change goes, and is named,
	// in the diff too; its source stays.
	a, _ = ReviewInput(in.Review, in.Files, 4000)
	if names(a.Generated) != "v/a_templ.go" || a.Shown != 2 || strings.Contains(a.Diff, "generated line\n") || !strings.Contains(a.Diff, "[left out: generated code;") ||
		!strings.Contains(a.Diff, "v/a.templ") || len(a.Diff) > 4000 || len(a.Files) != 2 {
		t.Fatalf("%+v", a)
	}
	// Nothing else is ever cut: a diff that is still too large stays so.
	now["main.go"] = "package main\n" + strings.Repeat("// written by hand\n", 500)
	in = forward(old, now)
	if a, _ = ReviewInput(in.Review, in.Files, 4000); len(a.Diff) <= 4000 || strings.Count(a.Diff, "written by hand") != 500 {
		t.Fatal("the diff was cut")
	}
	// One that holds a key of several lines is kept back, not "generated".
	now = files{"main.go": "package main\n", "v/a.templ": "b\n", "v/a_templ.go": big + madeUp["pem"] + madeUp["github"] + "\n"}
	in = forward(old, now)
	a, _ = ReviewInput(in.Review, in.Files, 4000)
	if len(a.Generated) != 0 || len(a.Withheld) != 1 || strings.Contains(a.Diff, "ghp_") {
		t.Fatalf("%+v", a)
	}
}
