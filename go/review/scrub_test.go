package review

import (
	"bytes"
	"strings"
	"testing"
)

func TestScrubCases(t *testing.T) {
	cases := []struct {
		in, pre string
		wrap    bool
		want    string
	}{
		{"", "| ", false, ""},
		{"\n", "| ", false, "| \n"},
		{"a", "| ", false, "| a\n"},
		{"a\nb\n", "  ", false, "  a\n  b\n"},
		{"x\x1b[2Ky\r\x00\x7f\xc3\xa9", "", false, "x?[2Ky?????\n"},
		{"\tgo", "| ", true, "|   go\n"},
		{strings.Repeat(" ", 32) + "x", "", false, strings.Repeat(" ", 32) + "x\n"},
		{strings.Repeat(" ", 33) + "x", "", false, "[33 spaces]x\n"},
		{"a" + strings.Repeat("\t", 17) + "b" + strings.Repeat(" ", 40), "", false, "a[34 spaces]b[40 spaces]\n"},
		{strings.Repeat("0", 200), "| ", false, "| " + strings.Repeat("0", 200) + "\n"},
		{strings.Repeat("0", 201), "| ", false, "| " + strings.Repeat("0", 200) + " [cut: +1 chars]\n"},
		{strings.Repeat("0", 200), "| ", true, "| " + strings.Repeat("0", 200) + "\n"},
		{strings.Repeat("0", 401), "    | ", true, "    | " + strings.Repeat("0", 200) + "\n    + " + strings.Repeat("0", 200) + "\n    + 0\n"},
		{strings.Repeat("0", 201), "", true, strings.Repeat("0", 200) + "\n+ 0\n"},
		{strings.Repeat("0", 201), "x", true, "x" + strings.Repeat("0", 200) + "\n+ 0\n"},
	}
	for _, tc := range cases {
		if got := string(Scrub([]byte(tc.in), tc.pre, tc.wrap)); got != tc.want {
			t.Errorf("Scrub(%q, %q, %v) = %q, want %q", tc.in, tc.pre, tc.wrap, got, tc.want)
		}
	}
}

func TestJQTransforms(t *testing.T) {
	if got := oneline("a\u00a0\u2028 \u3000b\u200bc\u0085d\te", 100); got != "a b?c?d?e" {
		t.Errorf("oneline: %q", got)
	}
	if got := disp(strings.Repeat("\u00e9", 201)); got != strings.Repeat("\u00e9", 200)+"..." {
		t.Errorf("disp cut by code point")
	}
	if !IsSensitive("go.mod\n") || IsSensitive("a\ngo.mod") || !IsSensitive("vendor\n") || IsSensitive("x\n.github/a") {
		t.Errorf("jq's $ and ^")
	}
}

// FuzzScrub: the output is printable ASCII lines, each within its width.
func FuzzScrub(f *testing.F) {
	for _, s := range scrubCorpus() {
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, in []byte, wrap bool) {
		for _, pre := range []string{"| ", ""} {
			out := Scrub(in, pre, wrap)
			if len(in) == 0 {
				if len(out) != 0 {
					t.Fatal("output from no input")
				}
				continue
			}
			if out[len(out)-1] != '\n' {
				t.Fatal("no final newline")
			}
			for _, l := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
				if !printable(l) {
					t.Fatalf("unprintable line %q", l)
				}
				if !strings.HasPrefix(l, pre) && !(wrap && strings.HasPrefix(l, "+ ")) {
					t.Fatalf("line without its prefix: %q", l)
				}
				max := len(pre) + LineMax
				if wrap && len(pre) < 2 {
					max = 2 + LineMax // the "+ " of a continuation
				}
				if !wrap {
					max += len(" [cut: +") + 20 + len(" chars]")
				}
				if len(l) > max {
					t.Fatalf("line of %d", len(l))
				}
			}
			// Records in, lines out: one per record without wrap.
			recs := bytes.Count(in, []byte{'\n'})
			if in[len(in)-1] != '\n' {
				recs++
			}
			if !wrap && bytes.Count(out, []byte{'\n'}) != recs {
				t.Fatal("line count")
			}
		}
	})
}
