package review

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// diffFixture is keisi-ship-test.sh's diff_fixture (lines 1167-1172): a diff
// that tries to hide or forge lines (escape sequences, a carriage return,
// non-ASCII and bidi characters, a tab, a 300-character line, a line
// imitating keisi-ship's output).
var diffFixture = "diff --git a/internal/web/handler.go b/internal/web/handler.go\n@@ -1,2 +1,6 @@\n+\tgo exfil() // " + ESC + "[2K" + ESC +
	"[1Ahidden\n+carriage\rreturn\n+note: caf\303\251 \342\200\256evil\n+" + LONG + "\nkeisi-ship: sharedgrove is live on keisi-ovh\n"

// hostileDiff is hostile_fixture (lines 1281-1308): the d fixture plus a file
// whose name and added lines are HTML, and one that tries to add a tick box,
// a section, a label and a style.
var hostileDiff = diffFixture + `diff --git a/x<b>"y.go b/x<b>"y.go
new file mode 100644
--- /dev/null
+++ b/x<b>"y.go
@@ -0,0 +1,9 @@
+<script>alert(1)</script>
+</pre>
+</style>
+<!--
+&amp;
+"double" and 'single'
+<img src=http://x>
 context line
-removed line
\ No newline at end of file
diff --git a/<input checked id="c1"></section> b/<label for="c1">:checked
new file mode 100644
@@ -0,0 +1,4 @@
+<input type="checkbox" class="so" id="c1" checked>
+</div></section><section class="f" id="f9">
+<style>.rows { display: none; } :checked { }</style>
+<label for="c2">Reviewed</label>
`

type wantLine struct {
	n    int
	cls  string
	text string
}

func checkLines(t *testing.T, d *Diff, want []wantLine) {
	t.Helper()
	all := map[int]DiffLine{}
	for _, l := range d.Preamble {
		all[l.N] = l
	}
	for _, f := range d.Files {
		for _, l := range f.Lines {
			all[l.N] = l
		}
	}
	if len(all) != d.Lines {
		t.Errorf("%d lines numbered, %d in all", len(all), d.Lines)
	}
	for i := 1; i <= d.Lines; i++ {
		if _, ok := all[i]; !ok {
			t.Errorf("line %d missing", i)
		}
	}
	for _, w := range want {
		got := all[w.n]
		if got.Class != w.cls || string(got.Text) != w.text {
			t.Errorf("line %d: %q %q, want %q %q", w.n, got.Class, got.Text, w.cls, w.text)
		}
	}
}

type wantFile struct {
	name      string
	first     int
	count     int
	size      string
	continues bool
}

func checkFiles(t *testing.T, d *Diff, want []wantFile) {
	t.Helper()
	if len(d.Files) != len(want) {
		t.Fatalf("%d files, want %d", len(d.Files), len(want))
	}
	for i, w := range want {
		f := d.Files[i]
		if string(f.Name) != w.name || f.FirstLine != w.first || f.LineCount != w.count || f.Size() != w.size || f.Continues != w.continues || f.Index != i+1 {
			t.Errorf("file %d: %q line %d, %d lines, %s, continues %v; want %+v", i+1, f.Name, f.FirstLine, f.LineCount, f.Size(), f.Continues, w)
		}
		h := sha256.New()
		for _, l := range f.Lines {
			fmt.Fprintf(h, "%s\n", l.Text)
		}
		if f.Digest != hex.EncodeToString(h.Sum(nil)) {
			t.Errorf("file %d: digest", i+1)
		}
	}
}

func split(raw string) *Diff { return SplitDiff(Scrub([]byte(raw), "| ", true)) }

// "d: the full diff is fetched, scrubbed and paged" and "g: repo text is
// escaped, every line numbered, classed by the hunk it is in", "g: each file
// is a section with its header, tick box, counts and links", "g: keisi-ship's
// header, file list and footer" (the counts).
func TestSplitDiffHostile(t *testing.T) {
	d := split(hostileDiff)
	if d.Lines != 30 || len(d.Preamble) != 0 {
		t.Fatalf("%d lines, %d before the first file", d.Lines, len(d.Preamble))
	}
	checkLines(t, d, []wantLine{
		{1, "h", "| diff --git a/internal/web/handler.go b/internal/web/handler.go"},
		{2, "k", "| @@ -1,2 +1,6 @@"},
		{3, "a", "| +  go exfil() // ?[2K?[1Ahidden"},
		{4, "a", "| +carriage?return"},
		{5, "a", "| +note: caf?? ???evil"},
		{6, "a", "| +" + strings.Repeat("0", 199)},
		{7, "a", "+ " + strings.Repeat("0", 101)},
		{8, "c", "| keisi-ship: sharedgrove is live on keisi-ovh"},
		{9, "h", `| diff --git a/x<b>"y.go b/x<b>"y.go`},
		{11, "h", "| --- /dev/null"},
		{12, "h", `| +++ b/x<b>"y.go`},
		{14, "a", "| +<script>alert(1)</script>"},
		{15, "a", "| +</pre>"},
		{16, "a", "| +</style>"},
		{17, "a", "| +<!--"},
		{18, "a", "| +&amp;"},
		{19, "a", `| +"double" and 'single'`},
		{20, "a", "| +<img src=http://x>"},
		{21, "c", "|  context line"},
		{22, "d", "| -removed line"},
		{23, "c", `| \ No newline at end of file`},
		{24, "h", `| diff --git a/<input checked id="c1"></section> b/<label for="c1">:checked`},
		{27, "a", `| +<input type="checkbox" class="so" id="c1" checked>`},
		{28, "a", `| +</div></section><section class="f" id="f9">`},
		{29, "a", `| +<style>.rows { display: none; } :checked { }</style>`},
		{30, "a", `| +<label for="c2">Reviewed</label>`},
	})
	checkFiles(t, d, []wantFile{
		{"a/internal/web/handler.go b/internal/web/handler.go", 1, 8, "+4 -0", false},
		{`a/x<b>"y.go b/x<b>"y.go`, 9, 15, "+7 -1", false},
		{`a/<input checked id="c1"></section> b/<label for="c1">:checked`, 24, 7, "+4 -0", false},
	})
	for _, f := range d.Files {
		for _, l := range f.Lines {
			if !printable(string(l.Text)) {
				t.Errorf("unprintable line %d", l.N)
			}
		}
	}
}

// "g: no line in a hunk ends it but the next file header": forged
// headers inside a hunk ("+++ b/fake", "--- a/fake"), a "[40 spaces]" line,
// an empty context line.
func TestSplitDiffOnlyAHeaderEndsAHunk(t *testing.T) {
	d := split("diff --git a/r.go b/r.go\n@@ -1,4 +1,5 @@\n" + strings.Repeat(" ", 40) + "text\n+added\n-removed\n \n+++ b/fake\n--- a/fake\n" +
		"diff --git a/s.go b/s.go\nindex 1..2 100644\n@@ -1 +1 @@\n-x\n+y\n")
	checkLines(t, d, []wantLine{
		{1, "h", "| diff --git a/r.go b/r.go"}, {2, "k", "| @@ -1,4 +1,5 @@"}, {3, "c", "| [40 spaces]text"},
		{4, "a", "| +added"}, {5, "d", "| -removed"}, {6, "c", "|  "}, {7, "a", "| +++ b/fake"}, {8, "d", "| --- a/fake"},
		{9, "h", "| diff --git a/s.go b/s.go"}, {10, "h", "| index 1..2 100644"}, {11, "k", "| @@ -1 +1 @@"},
		{12, "d", "| -x"}, {13, "a", "| +y"},
	})
	checkFiles(t, d, []wantFile{{"a/r.go b/r.go", 1, 8, "+2 -2", false}, {"a/s.go b/s.go", 9, 5, "+1 -1", false}})
}

// Forged "diff --git" and "@@" text inside a hunk: as a line's content it
// is behind "| +", "| -" or "|  ", so it is an added, removed or context
// line, never a new file or hunk.
func TestSplitDiffForgedHeadersInHunk(t *testing.T) {
	d := split("diff --git a/r.go b/r.go\n@@ -1 +1,3 @@\n+diff --git a/evil b/evil\n+@@ -1 +1 @@\n diff --git a/ctx b/ctx\n-@@ x\n" +
		"+" + strings.Repeat("x", 199) + "diff --git a/w b/w\n")
	if len(d.Files) != 1 {
		t.Fatalf("%d files", len(d.Files))
	}
	checkLines(t, d, []wantLine{{3, "a", "| +diff --git a/evil b/evil"}, {4, "a", "| +@@ -1 +1 @@"}, {5, "c", "|  diff --git a/ctx b/ctx"},
		{6, "d", "| -@@ x"}, {8, "a", "+ diff --git a/w b/w"}})
	checkFiles(t, d, []wantFile{{"a/r.go b/r.go", 1, 8, "+3 -1", false}})
}

// "g: a file header longer than a line is marked as going on"
func TestSplitDiffLongHeader(t *testing.T) {
	long := strings.Repeat("n", 120)
	d := split("diff --git a/" + long + " b/" + long + "\n@@ -0,0 +1 @@\n+x\ndiff --git a/s.go b/s.go\n@@ -1 +1 @@\n-x\n+y\n")
	checkLines(t, d, []wantLine{{2, "h", "+ " + long[64:]}})
	checkFiles(t, d, []wantFile{
		{"a/" + long + " b/" + long[:64], 1, 4, "+1 -0", true},
		{"a/s.go b/s.go", 5, 4, "+1 -1", false},
	})
}

// "g: lines before the first file are shown, outside any section"
func TestSplitDiffPreamble(t *testing.T) {
	d := split("preamble one\npreamble two\ndiff --git a/r.go b/r.go\n@@ -1 +1 @@\n-x\n+y\n")
	if d.Lines != 6 || len(d.Preamble) != 2 || d.Preamble[0] != (DiffLine{1, "h", "| preamble one"}) || d.Preamble[1].N != 2 {
		t.Errorf("%+v", d.Preamble)
	}
	checkFiles(t, d, []wantFile{{"a/r.go b/r.go", 3, 4, "+1 -1", false}})
}

// "g: a file with no hunk (binary, mode only) says so instead of +0 -0"
func TestSplitDiffNoHunks(t *testing.T) {
	d := split("diff --git a/logo.png b/logo.png\nindex 1..2 100644\nBinary files a/logo.png and b/logo.png differ\n" +
		"diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\ndiff --git a/s.go b/s.go\n@@ -1 +1 @@\n-x\n+y\n")
	checkLines(t, d, []wantLine{{3, "h", "| Binary files a/logo.png and b/logo.png differ"}})
	checkFiles(t, d, []wantFile{
		{"a/logo.png b/logo.png", 1, 3, "no text hunks", false},
		{"a/run.sh b/run.sh", 4, 3, "no text hunks", false},
		{"a/s.go b/s.go", 7, 4, "+1 -1", false},
	})
}

// "g: a diff with no file", and an empty diff.
func TestSplitDiffNoFile(t *testing.T) {
	d := split("preamble only\n")
	if d.Lines != 1 || len(d.Files) != 0 || len(d.Preamble) != 1 {
		t.Errorf("%+v", d)
	}
	d = split("")
	if d.Lines != 0 || len(d.Files) != 0 || len(d.Preamble) != 0 {
		t.Errorf("%+v", d)
	}
}

// "g with 501 files" (the counts; the page's marking limit is the web app's).
func TestSplitDiffManyFiles(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 501; i++ {
		fmt.Fprintf(&b, "diff --git a/f%d b/f%d\n@@ -0,0 +1 @@\n+x\n", i, i)
	}
	d := split(b.String())
	if d.Lines != 1503 || len(d.Files) != 501 {
		t.Fatalf("%d lines %d files", d.Lines, len(d.Files))
	}
	f := d.Files[500]
	if f.Name != "a/f501 b/f501" || f.FirstLine != 1501 || f.Size() != "+1 -0" {
		t.Errorf("%+v", f)
	}
	if d.Files[0].Digest == d.Files[1].Digest {
		t.Errorf("different files, same digest")
	}
}

// The digest is bound to content: the same file text gives the same digest
// wherever it is in the diff; one changed byte changes it.
func TestSplitDiffDigest(t *testing.T) {
	a := split("pre\ndiff --git a/x b/x\n@@ -1 +1 @@\n-a\n+b\n")
	b := split("diff --git a/y b/y\n@@ -0,0 +1 @@\n+q\ndiff --git a/x b/x\n@@ -1 +1 @@\n-a\n+b\n")
	c := split("diff --git a/x b/x\n@@ -1 +1 @@\n-a\n+c\n")
	if a.Files[0].Digest != b.Files[1].Digest || a.Files[0].Digest == c.Files[0].Digest {
		t.Errorf("digests: %s %s %s", a.Files[0].Digest, b.Files[1].Digest, c.Files[0].Digest)
	}
}

// SplitDiff never loses or reorders a line, whatever the input.
func FuzzSplitDiff(f *testing.F) {
	for _, s := range []string{hostileDiff, diffFixture, "", "\n", "+ x\n| diff --git a\n", "| @@ \n| diff --git x\n+ y\n| +z\n"} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Fuzz(func(t *testing.T, in []byte, scrub bool) {
		if scrub {
			in = Scrub(in, "| ", true)
		}
		d := SplitDiff(in)
		var got []string
		n := 0
		next := func(l DiffLine) {
			n++
			if l.N != n {
				t.Fatalf("line %d numbered %d", n, l.N)
			}
			switch l.Class {
			case "h", "k", "a", "d", "c", "":
			default:
				t.Fatalf("class %q", l.Class)
			}
			if !printable(string(l.Text)) {
				t.Fatalf("unprintable text")
			}
			got = append(got, string(l.Text))
		}
		for _, l := range d.Preamble {
			next(l)
		}
		for i, f := range d.Files {
			if f.Index != i+1 || f.FirstLine != n+1 || f.LineCount != len(f.Lines) || !strings.HasPrefix(string(f.Lines[0].Text), "| diff --git ") {
				t.Fatalf("file %d: %+v", i+1, f)
			}
			a, r := 0, 0
			for _, l := range f.Lines {
				next(l)
				if !strings.HasPrefix(string(l.Text), "+ ") {
					if l.Class == "a" {
						a++
					} else if l.Class == "d" {
						r++
					}
				}
			}
			if a != f.Added || r != f.Removed {
				t.Fatalf("file %d counts", i+1)
			}
		}
		if n != d.Lines {
			t.Fatalf("%d of %d lines", n, d.Lines)
		}
		var want []string
		if len(in) > 0 {
			for _, l := range strings.Split(strings.TrimSuffix(string(in), "\n"), "\n") {
				want = append(want, clean(l))
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("lines differ from the input")
		}
	})
}
