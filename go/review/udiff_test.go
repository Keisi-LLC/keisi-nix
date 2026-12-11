package review

import (
	"bytes"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var hunkRE = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@$`)

// applyPatch applies UnifiedDiff's output to old and checks every context
// and removed line on the way.
func applyPatch(t *testing.T, old []byte, patch []byte) []byte {
	t.Helper()
	a := splitLines(old)
	var out []string
	pos := 0
	lines := strings.SplitAfter(string(patch), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i := 0; i < len(lines); i++ {
		m := hunkRE.FindStringSubmatch(strings.TrimSuffix(lines[i], "\n"))
		if m == nil {
			t.Fatalf("line %d is not a hunk header: %q", i, lines[i])
		}
		os, _ := strconv.Atoi(m[1])
		oc := 1
		if m[2] != "" {
			oc, _ = strconv.Atoi(m[2])
		}
		start := os - 1
		if oc == 0 {
			start = os
		}
		if start < pos {
			t.Fatalf("hunks overlap")
		}
		out = append(out, a[pos:start]...)
		pos = start
		for i+1 < len(lines) && !strings.HasPrefix(lines[i+1], "@@ ") {
			i++
			l := lines[i]
			noNL := i+1 < len(lines) && lines[i+1] == "\\ No newline at end of file\n"
			body := l[1:]
			if noNL {
				body = strings.TrimSuffix(body, "\n")
				i++
			}
			switch l[0] {
			case ' ', '-':
				if pos >= len(a) || a[pos] != body {
					t.Fatalf("hunk line %q does not match old line %d %q", body, pos, a[min(pos, len(a)-1)])
				}
				if l[0] == ' ' {
					out = append(out, body)
				}
				pos++
			case '+':
				out = append(out, body)
			default:
				t.Fatalf("bad line %q", l)
			}
		}
	}
	out = append(out, a[pos:]...)
	return []byte(strings.Join(out, ""))
}

func TestUnifiedDiff(t *testing.T) {
	cases := []struct{ old, new, want string }{
		{"", "", ""},
		{"a\n", "a\n", ""},
		{"", "a\nb\n", "@@ -0,0 +1,2 @@\n+a\n+b\n"},
		{"a\n", "", "@@ -1 +0,0 @@\n-a\n"},
		{"module example.com/app\n\ngo 1.23\n\nrequire example.com/a v1.0.0\n", "module example.com/app\n\ngo 1.23\n\nrequire example.com/a v1.0.1\n",
			"@@ -2,4 +2,4 @@\n \n go 1.23\n \n-require example.com/a v1.0.0\n+require example.com/a v1.0.1\n"},
		{"a", "a\n", "@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+a\n"},
		{"a\nb", "a\nc", "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n"},
		{"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n", "1\n2\nX\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\nY\n16\n",
			"@@ -1,6 +1,6 @@\n 1\n 2\n-3\n+X\n 4\n 5\n 6\n@@ -12,5 +12,5 @@\n 12\n 13\n 14\n-15\n+Y\n 16\n"},
		{"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", "1\n2\nX\n4\n5\n6\n7\n8\n9\nY\n",
			"@@ -1,10 +1,10 @@\n 1\n 2\n-3\n+X\n 4\n 5\n 6\n 7\n 8\n 9\n-10\n+Y\n"},
		{"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n", "1\n2\nX\n4\n5\n6\n7\n8\n9\n10\nY\n",
			"@@ -1,6 +1,6 @@\n 1\n 2\n-3\n+X\n 4\n 5\n 6\n@@ -8,4 +8,4 @@\n 8\n 9\n 10\n-11\n+Y\n"},
		{"a\x00b\n", "a\x00c\n", "@@ -1 +1 @@\n-a\x00b\n+a\x00c\n"},
	}
	for _, tc := range cases {
		got := string(UnifiedDiff([]byte(tc.old), []byte(tc.new)))
		if got != tc.want {
			t.Errorf("UnifiedDiff(%q, %q) =\n%s\nwant\n%s", tc.old, tc.new, got, tc.want)
		}
		if back := applyPatch(t, []byte(tc.old), []byte(got)); string(back) != tc.new {
			t.Errorf("patch does not apply: %q", back)
		}
	}
}

// Random edits: the patch always turns old into new; where diff(1) is
// installed, it is no longer than diff -u's (both minimal unless the bounds
// are hit).
func TestUnifiedDiffRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	diffBin, _ := exec.LookPath("diff")
	compared, identical := 0, 0
	for i := 0; i < 400; i++ {
		var a []string
		for j := rng.Intn(60); j > 0; j-- {
			a = append(a, string(rune('a'+rng.Intn(5)))+"\n")
		}
		b := append([]string(nil), a...)
		for e := rng.Intn(8); e > 0; e-- {
			k := rng.Intn(len(b) + 1)
			switch rng.Intn(3) {
			case 0:
				b = append(b[:k], append([]string{string(rune('a'+rng.Intn(7))) + "\n"}, b[k:]...)...)
			case 1:
				if k < len(b) {
					b = append(b[:k], b[k+1:]...)
				}
			case 2:
				if k < len(b) {
					b[k] = "z\n"
				}
			}
		}
		old, new := []byte(strings.Join(a, "")), []byte(strings.Join(b, ""))
		if rng.Intn(4) == 0 && len(old) > 0 {
			old = old[:len(old)-1]
		}
		if rng.Intn(4) == 0 && len(new) > 0 {
			new = new[:len(new)-1]
		}
		p := UnifiedDiff(old, new)
		if back := applyPatch(t, old, p); !bytes.Equal(back, new) {
			t.Fatalf("case %d: patch does not apply:\nold %q\nnew %q\npatch\n%s", i, old, new, p)
		}
		if diffBin != "" {
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "a"), old, 0o600)
			os.WriteFile(filepath.Join(dir, "b"), new, 0o600)
			ref, _ := exec.Command(diffBin, "-a", "-u", filepath.Join(dir, "a"), filepath.Join(dir, "b")).Output()
			if parts := bytes.SplitN(ref, []byte("\n"), 3); len(parts) == 3 {
				ref = parts[2]
			} else {
				ref = nil
			}
			changes := func(p []byte) int {
				n := 0
				for _, l := range strings.Split(string(p), "\n") {
					if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
						n++
					}
				}
				return n
			}
			if changes(p) != changes(ref) {
				t.Errorf("case %d: %d changed lines, diff -u has %d\n%s\n---\n%s", i, changes(p), changes(ref), p, ref)
			}
			compared++
			if bytes.Equal(p, ref) {
				identical++
			}
		}
	}
	t.Logf("compared with %q on %d cases: as minimal in all, byte-identical in %d", diffBin, compared, identical)
}

// Past the bounds, the middle is removed and added in full: still correct.
func TestUnifiedDiffBounds(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 5000; i++ {
		a.WriteString(strconv.Itoa(i) + "\n")
		b.WriteString("x" + strconv.Itoa(i) + "\n")
	}
	p := UnifiedDiff([]byte(a.String()), []byte(b.String()))
	if back := applyPatch(t, []byte(a.String()), p); string(back) != b.String() {
		t.Fatal("fallback patch does not apply")
	}
	if !bytes.HasPrefix(p, []byte("@@ -1,5000 +1,5000 @@\n-0\n")) {
		t.Errorf("fallback: %q", p[:40])
	}
}
