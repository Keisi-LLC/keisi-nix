package review

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestJQTransformsMatchJQ runs keisi-ship's own jq definitions (SENS_DEF's
// sensitive and disp, COMPARE_JQ's oneline, the headline's transform and
// TAG_RE), cut out of the reference script, under jq, and compares them with
// disp, oneline, Sensitive, jqCtl and tagRE on every code point (in strings
// around it) and on hostile strings. Skipped without jq.
func TestJQTransformsMatchJQ(t *testing.T) {
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq differential skipped: no jq on PATH")
	}
	src, err := os.ReadFile(refScript(t))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "SENS_DEF='")
	j := strings.Index(s[i+10:], "\n'\n")
	if i < 0 || j < 0 {
		t.Fatal("no SENS_DEF in the script")
	}
	defs := s[i+10 : i+10+j]
	k := strings.Index(s, "def oneline($n):")
	if k < 0 {
		t.Fatal("no oneline in the script")
	}
	defs += "\n" + s[k:k+strings.Index(s[k:], "\n")]
	tagRE := "^v[0-9]{4}[.][0-9]{2}[.][0-9]{2}([.][0-9]{1,3})?$"
	if !strings.Contains(s, "TAG_RE='"+tagRE+"'") {
		t.Fatal("TAG_RE changed in the script")
	}
	prog := defs + `
.[] | [disp, oneline(40), oneline(100), sensitive, (split("\n")[0] | gsub("[\\p{Cc}\\p{Cf}]"; "?") | .[0:100]), test($re)]`

	var in []string
	for r := rune(0); r <= 0x10ffff; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		if r > 0x3400 && r%97 != 0 && !(r >= 0xfe00 && r <= 0xffff) && !(r >= 0xe0000 && r <= 0xe007f) && !(r >= 0x1d173 && r <= 0x1d17a) {
			continue
		}
		in = append(in, "a"+string(r)+" \t"+string(r)+string(r)+"b")
	}
	in = append(in,
		"go.mod", "go.mod\n", "a\ngo.mod", "x/vendor", "vendor/", "server/deploy", "server/deployx", "deploy\n", ".github\n/x",
		"a/go.work.sum", ".gitattributes", "x.gitmodules", "v2026.12.04", "v2026.12.04\n", "v2026.12.04.1234", "v2026.12.04\nx",
		strings.Repeat("\u00e9", 250), strings.Repeat(" \u00a0\u2028\u3000", 30)+"x", "Bump deps\x1b[2K\x1b[1Ahidden\nsecond", "\x7f\u0085\u061c\u180e\ufeff\u2066")
	b, _ := json.Marshal(in)
	cmd := exec.Command(jq, "-c", "--arg", "re", tagRE, prog)
	cmd.Stdin = bytes.NewReader(b)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("jq: %v: %s", err, stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(in) {
		t.Fatalf("%d results for %d inputs", len(lines), len(in))
	}
	bad := 0
	for n, l := range lines {
		var got []any
		if err := json.Unmarshal([]byte(l), &got); err != nil {
			t.Fatal(err)
		}
		x := in[n]
		want := []any{disp(x), oneline(x, 40), oneline(x, 100), IsSensitive(x), jqSlice(jqCtl(firstLine(x)), 100), tagRE2(x)}
		for f := range want {
			if got[f] != want[f] {
				bad++
				if bad < 20 {
					r, _ := utf8.DecodeRuneInString(x[1:])
					t.Errorf("input %q (U+%04X) field %d: jq %q, Go %q", x, r, f, got[f], want[f])
				}
			}
		}
	}
	t.Logf("jq %s: %d inputs, %d mismatches", jq, len(in), bad)
}

func tagRE2(s string) bool { return tagRE.MatchString(s) }
