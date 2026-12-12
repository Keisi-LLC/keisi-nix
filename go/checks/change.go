package checks

import (
	"bytes"
	"fmt"
	"html"
	"path"
	"regexp"
	"strconv"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// change is a review's diff, read back and turned the way it takes effect:
// from what is live to the build on offer.
type change struct {
	in    Input
	files []*file
}

// file is one file of the diff.
type file struct {
	// old and new are its paths before and after: old is "" for a new file,
	// new for a deleted one.
	old, new string
	// odd: the diff's header could not be read as one or two paths.
	odd    bool
	binary bool
	hunks  bool
	// lines is the diff, unwrapped, in the effective direction.
	lines []line
	// text is the new side: the whole file if its content is known, else
	// what the diff shows of it; with which bytes are added.
	text marked
	// added and removed are the changed lines alone.
	added, removed []string
	// whole: text is the whole file.
	whole bool

	plainText *marked // text.plain(), once asked for
}

// line is one line of the diff: kind is 'h' header, 'k' hunk header, 'a'
// added, 'd' removed, 'c' context, '\\' git's note on a missing newline. text has
// no leading +, - or space.
type line struct {
	kind byte
	text string
}

// name is the path to show for the file.
func (f *file) name() string {
	if f.new != "" {
		return f.new
	}
	return f.old
}

// paths are both paths, those there are.
func (f *file) paths() []string { return unique([]string{f.new, f.old}) }

func (f *file) any(test func(string) bool) bool {
	for _, p := range f.paths() {
		if test(p) {
			return true
		}
	}
	return false
}

// isTest: a Go test file, which is never part of a build. Nothing else is
// taken for a test: a "testdata" directory can be embedded.
func (f *file) isTest() bool { return strings.HasSuffix(f.name(), "_test.go") }

// isOtherTest: named like a test in another language. Nothing keeps such a
// file out of a program, so this only softens what is said.
func isOtherTest(p string) bool { return otherTestRE.MatchString(p) }

var otherTestRE = regexp.MustCompile(`(?i)\.(?:test|spec)\.[cm]?[jt]sx?$`)

func newChange(in Input) *change {
	c := &change{in: in}
	content := map[string]*review.FileContent{}
	if in.Files != nil {
		twice := map[string]bool{}
		for i := range in.Files.Files {
			k := key(in.Files.Files[i].Path)
			if content[k] != nil {
				twice[k] = true
			}
			content[k] = &in.Files.Files[i]
		}
		for k := range twice {
			delete(content, k) // which is which can't be told
		}
	}
	for i := range in.Review.Diff.Files {
		f := readFile(&in.Review.Diff.Files[i], in.Review.Rollback)
		var fc *review.FileContent
		if f.new != "" && !f.odd {
			fc = content[key(f.new)]
		}
		f.mark(fc)
		c.files = append(c.files, f)
	}
	return c
}

// key is a path as the scrubbed diff would show it, byte by byte, so a path
// git wrote unquoted and one from the tree compare equal.
func key(p string) string {
	b := []byte(p)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// readFile reads one file back from the review's lines. back turns it
// round.
func readFile(d *review.DiffFile, back bool) *file {
	f := &file{hunks: d.HasHunks}
	for _, l := range d.Lines {
		t := string(l.Text)
		if len(t) < 2 {
			continue
		}
		if t[0] == '+' && len(f.lines) > 0 {
			// The rest of a line longer than the page's.
			f.lines[len(f.lines)-1].text += t[2:]
			continue
		}
		kind := byte('c')
		if l.Class != "" {
			kind = l.Class[0]
		}
		f.lines = append(f.lines, line{kind, t[2:]})
	}
	var header []string
	for i := range f.lines {
		l := &f.lines[i]
		switch l.kind {
		case 'h':
			header = append(header, l.text)
		case 'a', 'd', 'c':
			if strings.HasPrefix(l.text, "\\") {
				l.kind = '\\'
			} else if l.text != "" {
				l.text = l.text[1:]
			}
		}
	}
	f.old, f.new, f.binary, f.odd = readHeader(header)
	if back {
		f.turn()
	}
	for _, l := range f.lines {
		switch l.kind {
		case 'a':
			f.added = append(f.added, l.text)
		case 'd':
			f.removed = append(f.removed, l.text)
		}
	}
	return f
}

// turn makes the diff old...new one of new...old.
func (f *file) turn() {
	f.old, f.new = f.new, f.old
	var out, del, add []line
	flush := func() {
		out = append(append(out, del...), add...)
		del, add = nil, nil
	}
	last := byte('c')
	for _, l := range f.lines {
		switch l.kind {
		case 'h':
			flush()
			out = append(out, line{'h', turnHeader(l.text)})
		case 'k':
			flush()
			if m := hunkRE.FindStringSubmatch(l.text); m != nil {
				l.text = "@@ -" + m[2] + " +" + m[1] + " @@" + m[3]
			}
			out = append(out, l)
		case 'a':
			del = append(del, line{'d', l.text})
		case 'd':
			add = append(add, line{'a', l.text})
		case '\\':
			// Belongs to the line before it.
			switch last {
			case 'a':
				del = append(del, l)
			case 'd':
				add = append(add, l)
			default:
				out = append(out, l)
			}
			continue
		default:
			flush()
			out = append(out, l)
		}
		last = l.kind
	}
	flush()
	// "--- " comes before "+++ ", "rename from" before "rename to", "old
	// mode" before "new mode".
	for i := 1; i < len(out); i++ {
		for _, p := range [][2]string{{"+++ ", "--- "}, {"rename to ", "rename from "}, {"copy to ", "copy from "}, {"new mode ", "old mode "}} {
			if out[i].kind == 'h' && out[i-1].kind == 'h' && strings.HasPrefix(out[i-1].text, p[0]) && strings.HasPrefix(out[i].text, p[1]) {
				out[i-1], out[i] = out[i], out[i-1]
			}
		}
	}
	f.lines = out
}

var (
	hunkRE      = regexp.MustCompile(`^@@ -([0-9]+(?:,[0-9]+)?) \+([0-9]+(?:,[0-9]+)?) @@(.*)$`)
	indexLineRE = regexp.MustCompile(`^index ([0-9a-f]+)\.\.([0-9a-f]+)(.*)$`)
)

func turnHeader(s string) string {
	if m := indexLineRE.FindStringSubmatch(s); m != nil {
		return "index " + m[2] + ".." + m[1] + m[3]
	}
	// a/ and b/ stay with their side.
	swapSide := func(s string) string {
		switch {
		case strings.HasPrefix(s, "a/"), strings.HasPrefix(s, `"a/`):
			return strings.Replace(s, "a/", "b/", 1)
		case strings.HasPrefix(s, "b/"), strings.HasPrefix(s, `"b/`):
			return strings.Replace(s, "b/", "a/", 1)
		}
		return s
	}
	for _, p := range [][2]string{{"--- ", "+++ "}, {"+++ ", "--- "}} {
		if r, ok := strings.CutPrefix(s, p[0]); ok {
			return p[1] + swapSide(r)
		}
	}
	for _, p := range [][2]string{{"new file mode ", "deleted file mode "}, {"deleted file mode ", "new file mode "},
		{"rename from ", "rename to "}, {"rename to ", "rename from "}, {"old mode ", "new mode "}, {"new mode ", "old mode "}} {
		if r, ok := strings.CutPrefix(s, p[0]); ok {
			return p[1] + r
		}
	}
	if r, ok := strings.CutPrefix(s, "diff --git "); ok {
		if a, b, ok := twoPaths(r); ok {
			return "diff --git " + quote("a/"+b) + " " + quote("b/"+a)
		}
	}
	return s
}

// readHeader reads the paths of a file of git's diff: from its "rename",
// "---" and "+++" lines, else from its first line.
func readHeader(h []string) (old, new string, binary, odd bool) {
	var created, deleted, haveOld, haveNew bool
	for i, l := range h {
		if i == 0 {
			continue
		}
		for _, p := range []string{"rename from ", "copy from "} {
			if r, ok := strings.CutPrefix(l, p); ok {
				old, haveOld = unquote(r), true
			}
		}
		for _, p := range []string{"rename to ", "copy to "} {
			if r, ok := strings.CutPrefix(l, p); ok {
				new, haveNew = unquote(r), true
			}
		}
		if r, ok := strings.CutPrefix(l, "--- "); ok {
			if s, ok := side(r, "a/"); ok {
				old, haveOld = s, true
			}
		}
		if r, ok := strings.CutPrefix(l, "+++ "); ok {
			if s, ok := side(r, "b/"); ok {
				new, haveNew = s, true
			}
		}
		created = created || strings.HasPrefix(l, "new file mode ")
		deleted = deleted || strings.HasPrefix(l, "deleted file mode ")
		binary = binary || strings.HasPrefix(l, "Binary files ") || strings.HasPrefix(l, "GIT binary patch")
	}
	if !haveOld || !haveNew {
		first := ""
		if len(h) > 0 {
			first = strings.TrimPrefix(h[0], "diff --git ")
		}
		a, b, ok := twoPaths(first)
		if !ok {
			// Shown as it is, and reported; no path rule can be sure of it.
			return first, first, binary, true
		}
		if !haveOld {
			old = a
		}
		if !haveNew {
			new = b
		}
	}
	if created {
		old = ""
	}
	if deleted {
		new = ""
	}
	return old, new, binary, old == "" && new == ""
}

// side is the path of a "---" or "+++" line ("" for /dev/null). Git ends a
// name with a space in it with a tab, which the review shows as two spaces.
func side(s, prefix string) (string, bool) {
	if strings.TrimRight(s, " ") == "/dev/null" {
		return "", true
	}
	if !strings.HasPrefix(s, `"`) && strings.Contains(strings.TrimRight(s, " "), " ") {
		s = strings.TrimSuffix(s, "  ")
	}
	return strings.CutPrefix(unquote(s), prefix)
}

// twoPaths splits "a/<old> b/<new>". Unquoted names may hold " b/", so
// without quotes it is sure only when both are the same or there is one way
// to split.
func twoPaths(s string) (string, string, bool) {
	if n := len(s); n%2 == 1 && n >= 5 && s[n/2] == ' ' {
		if a, b := s[:n/2], s[n/2+1:]; unquote(a) != "" && strings.HasPrefix(unquote(a), "a/") && "b"+unquote(a)[1:] == unquote(b) {
			return unquote(a)[2:], unquote(b)[2:], true
		}
	}
	var a, b string
	found := 0
	for i := 0; i+1 < len(s); i++ {
		if s[i] != ' ' {
			continue
		}
		l, r := unquote(s[:i]), unquote(s[i+1:])
		if strings.HasPrefix(l, "a/") && strings.HasPrefix(r, "b/") {
			a, b, found = l[2:], r[2:], found+1
		}
	}
	return a, b, found == 1
}

// quote writes a path as git does: as it is, or quoted with octal escapes.
func quote(p string) string {
	var b strings.Builder
	plain := true
	for i := 0; i < len(p); i++ {
		switch ch := p[i]; {
		case ch == '"' || ch == '\\':
			b.WriteByte('\\')
			b.WriteByte(ch)
			plain = false
		case ch < 0x20 || ch > 0x7e:
			fmt.Fprintf(&b, "\\%03o", ch)
			plain = false
		default:
			b.WriteByte(ch)
		}
	}
	if plain {
		return p
	}
	return `"` + b.String() + `"`
}

// unquote undoes git's quoting of a name with unusual characters in it
// ("a/caf\303\251"); a name that is not quoted is itself.
func unquote(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	s = s[1 : len(s)-1]
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		if j := strings.IndexByte(`abtnvfr"\`, s[i]); j >= 0 {
			b = append(b, "\a\b\t\n\v\f\r\"\\"[j])
			continue
		}
		if i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i:i+3], 8, 8); err == nil {
				b = append(b, byte(n))
				i += 2
				continue
			}
		}
		b = append(b, '\\', s[i])
	}
	return string(b)
}

// ---- the new side, with what is added marked --------------------------------

// marked is text and, for each byte, whether it is on an added line.
type marked struct {
	b   []byte
	new []bool
}

func (m *marked) add(s string, isNew bool) {
	m.b = append(m.b, s...)
	for range len(s) {
		m.new = append(m.new, isNew)
	}
}

// fresh: the range holds something added (white space aside).
func (m *marked) fresh(from, to int) bool {
	for i := from; i < to; i++ {
		if m.new[i] && m.b[i] != ' ' && m.b[i] != '\n' && m.b[i] != '\t' {
			return true
		}
	}
	return false
}

// rewrite replaces each match of re by f(match) (nil: left alone); what is
// put in counts as added if any of the match was.
func (m marked) rewrite(re *regexp.Regexp, f func(s string) (string, bool)) marked {
	at := re.FindAllIndex(m.b, -1)
	if at == nil {
		return m
	}
	out := marked{b: make([]byte, 0, len(m.b)), new: make([]bool, 0, len(m.b))}
	pos := 0
	for _, r := range at {
		s, ok := f(string(m.b[r[0]:r[1]]))
		if !ok {
			continue
		}
		out.b = append(out.b, m.b[pos:r[0]]...)
		out.new = append(out.new, m.new[pos:r[0]]...)
		out.add(s, m.fresh(r[0], r[1]))
		pos = r[1]
	}
	out.b = append(out.b, m.b[pos:]...)
	out.new = append(out.new, m.new[pos:]...)
	return out
}

// mark builds f.text: the file's whole content with the added lines marked
// by number, or, when it is not known, the diff's new side.
func (f *file) mark(fc *review.FileContent) {
	var shown marked
	type num struct {
		n    int
		text string
	}
	var nums []num
	at := 0
	for _, l := range f.lines {
		switch l.kind {
		case 'k':
			at = 0
			if m := hunkRE.FindStringSubmatch(l.text); m != nil {
				n, _, _ := strings.Cut(m[2], ",")
				at, _ = strconv.Atoi(n)
			}
			// Hunks are apart: nothing matches across the gap.
			shown.add("\n\x00\n", false)
		case 'a', 'c':
			shown.add(l.text+"\n", l.kind == 'a')
			if l.kind == 'a' {
				nums = append(nums, num{at, l.text})
			}
			at++
		}
	}
	f.text = shown
	if fc == nil {
		return
	}
	lines := strings.SplitAfter(fc.Content, "\n")
	isNew := make([]bool, len(lines)+1)
	all := false
	for _, n := range nums {
		if n.n < 1 || n.n > len(lines) || asShown(lines[n.n-1]) != n.text {
			// The content is not what the diff is about. Take all of it as
			// added, and the diff's lines too.
			all = true
			break
		}
		isNew[n.n-1] = true
	}
	var m marked
	for i, l := range lines {
		m.add(l, all || isNew[i])
	}
	if all {
		m.add("\n\x00\n", false)
		m.b, m.new = append(m.b, shown.b...), append(m.new, shown.new...)
	}
	f.text, f.whole = m, true
}

// asShown is a line of a file as the review's diff shows it, unwrapped.
func asShown(l string) string {
	l = strings.TrimSuffix(l, "\n")
	out := review.Scrub([]byte(l+"\n"), "| ", true)
	var b strings.Builder
	for _, p := range bytes.Split(bytes.TrimSuffix(out, []byte("\n")), []byte("\n")) {
		if len(p) >= 2 {
			b.Write(p[2:])
		}
	}
	return b.String()
}

// ---- undoing what formatting can hide ----------------------------------------

var (
	escapeRE = regexp.MustCompile(`\\/|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}|\\U[0-9a-fA-F]{8}|\\[0-7]{3}|&#[0-9]{1,7};?|&#[xX][0-9a-fA-F]{1,6};?|&(?:colon|sol|bsol|period|hyphen|dash|quot|apos|commat|Tab|NewLine);`)
	// Two string pieces joined by + (or SQL's ||), over any white space and
	// comments.
	joinRE = regexp.MustCompile("(?s)[\"'`](?:\\s|/\\*.*?\\*/|//[^\n]*\n)*(?:\\+|\\|\\|)(?:\\s|/\\*.*?\\*/|//[^\n]*\n)*[\"'`]")
	// What the review makes of a long run of spaces.
	spacesRE = regexp.MustCompile(`\[[0-9]+ spaces\]`)
)

// plain is the text with escapes undone, strings built from pieces joined
// and the review's "[40 spaces]" a space again.
func (m marked) plain() marked {
	m = m.rewrite(spacesRE, func(string) (string, bool) { return " ", true })
	m = m.rewrite(escapeRE, unescape)
	return m.rewrite(joinRE, func(string) (string, bool) { return "", true })
}

// plain is text.plain(), kept.
func (f *file) plain() marked {
	if f.plainText == nil {
		m := f.text.plain()
		f.plainText = &m
	}
	return *f.plainText
}

func unescape(s string) (string, bool) {
	var r uint64
	var err error
	switch {
	case s == `\/`:
		return "/", true
	case s[0] == '&':
		u := html.UnescapeString(s)
		if !strings.HasSuffix(s, ";") && u == s {
			u = html.UnescapeString(s + ";")
		}
		if u == s || len(u) != 1 || u[0] >= 0x7f {
			return "", false
		}
		return u, true
	case strings.HasPrefix(s, `\u{`):
		r, err = strconv.ParseUint(s[3:len(s)-1], 16, 32)
	case s[1] == 'x' || s[1] == 'u' || s[1] == 'U':
		r, err = strconv.ParseUint(s[2:], 16, 32)
	default:
		r, err = strconv.ParseUint(s[1:], 8, 32)
	}
	if err != nil || r < 0x20 || r > 0x7e {
		return "", false
	}
	return string(rune(r)), true
}

// plainText is plain of unmarked text.
func plainText(s string) string {
	var m marked
	m.add(s, true)
	return string(m.plain().b)
}

// ---- kinds of files ------------------------------------------------------------

func base(p string) string { return strings.ToLower(path.Base(p)) }
func ext(p string) string  { return strings.ToLower(path.Ext(p)) }

// isProse: documentation, which no program runs.
func isProse(p string) bool {
	switch ext(p) {
	case ".md", ".markdown", ".rst", ".adoc", ".txt", ".pdf":
		return base(p) != "requirements.txt" && base(p) != "modules.txt"
	case ".html", ".htm":
		return strings.HasPrefix(strings.ToLower(p), "docs/")
	}
	return false
}

// isSums: lists of checksums, random by nature.
func isSums(p string) bool {
	switch base(p) {
	case "go.sum", "go.work.sum", "flake.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "composer.lock", "gemfile.lock":
		return true
	}
	return false
}
