package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LineMax is keisi-ship's LINE_MAX: characters per printed line of repo text
// (tools/keisi-ship line 94).
const LineMax = 200

// Text is repo-controlled text (or text GitHub returned about a repo) after
// Scrub: printable ASCII only (0x20-0x7e), no newline, no tab. It is still
// attacker-written: a page must HTML-escape it and show it only as the text
// of an element, and a page that carries a script must never show it.
type Text string

// UnmarshalJSON accepts only what Scrub can produce, so a Review read back
// from disk cannot carry anything else.
func (t *Text) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if !printable(s) {
		return errors.New("review: text outside printable ASCII")
	}
	*t = Text(s)
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Scrub is keisi-ship's scrub shell function (tools/keisi-ship lines
// 273-305), byte for byte:
//
//	tr -c '\011\012\040-\176' '?' | awk -v pre="$1" -v max=200 -v wrap="$2" '...'
//
// Every byte outside tab, newline and printable ASCII becomes '?'. Then, line
// by line (a last line without a newline counts; empty input gives nothing):
// each tab becomes two spaces; each run of 33 or more spaces becomes
// "[N spaces]"; then without wrap a line longer than 200 characters is cut to
// 200 and " [cut: +N chars]" added, and printed after prefix; with wrap it is
// printed in pieces of 200, the first after prefix, the others after prefix
// minus its last two characters plus "+ ". Every output line ends in a
// newline.
//
// prefix must be printable ASCII without a backslash (awk -v would interpret
// one); keisi-ship's prefixes are "| ", "    | ", "  ", "!!   " and "".
func Scrub(in []byte, prefix string, wrap bool) []byte {
	var out bytes.Buffer
	out.Grow(len(in) + len(in)/8 + 16)
	cont := ""
	if len(prefix) > 2 {
		cont = prefix[:len(prefix)-2]
	}
	cont += "+ "
	rest := in
	for len(rest) > 0 {
		var line []byte
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			line, rest = rest, nil
		}
		s := scrubLine(line)
		if wrap {
			p := prefix
			for len(s) > LineMax {
				out.WriteString(p)
				out.WriteString(s[:LineMax])
				out.WriteByte('\n')
				s = s[LineMax:]
				p = cont
			}
			out.WriteString(p)
			out.WriteString(s)
			out.WriteByte('\n')
			continue
		}
		out.WriteString(prefix)
		if len(s) > LineMax {
			out.WriteString(s[:LineMax])
			out.WriteString(" [cut: +")
			out.WriteString(strconv.Itoa(len(s) - LineMax))
			out.WriteString(" chars]")
		} else {
			out.WriteString(s)
		}
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// scrubLine: tr, the tab rule and the space-run rule, for one line (no
// newline in it).
func scrubLine(line []byte) string {
	var b strings.Builder
	b.Grow(len(line) + 8)
	for _, c := range line {
		switch {
		case c == '\t':
			b.WriteString("  ")
		case c < 0x20 || c > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteByte(c)
		}
	}
	s := b.String()
	run := strings.Repeat(" ", 33)
	if !strings.Contains(s, run) {
		return s
	}
	var o strings.Builder
	for {
		i := strings.Index(s, run)
		if i < 0 {
			break
		}
		j := i
		for j < len(s) && s[j] == ' ' {
			j++
		}
		o.WriteString(s[:i])
		o.WriteString("[")
		o.WriteString(strconv.Itoa(j - i))
		o.WriteString(" spaces]")
		s = s[j:]
	}
	o.WriteString(s)
	return o.String()
}

// scrubText is Scrub of one field with no prefix, without wrap, as one Text:
// a field is one line (jq's -r output of a string keisi-ship has already
// stripped of control characters); were there newlines, they are kept apart
// by " | ".
func scrubText(s string) Text {
	out := Scrub([]byte(s), "", false)
	out = bytes.TrimSuffix(out, []byte("\n"))
	return Text(strings.ReplaceAll(string(out), "\n", " | "))
}

// CleanText is s as one Text of at most max characters (more: cut, "..."):
// control and format characters and everything outside printable ASCII become
// '?', white space a space. For text another package quotes from a repo.
func CleanText(s string, max int) Text {
	s = jqCtl(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		return r
	}, s))
	s = jqCut(s, max)
	return Text(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s))
}

// scrubLines is Scrub(in, prefix, wrap) as one Text per output line.
func scrubLines(in []byte, prefix string, wrap bool) []Text {
	out := Scrub(in, prefix, wrap)
	if len(out) == 0 {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	ts := make([]Text, len(parts))
	for i, p := range parts {
		ts[i] = Text(p)
	}
	return ts
}

// ---- jq, as keisi-ship's programs use it --------------------------------------

// jqCtl is gsub("[\\p{Cc}\\p{Cf}]"; "?"): every control or format character
// (C0, DEL, C1, bidi controls, zero-width characters, ...) becomes one '?'.
func jqCtl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return '?'
		}
		return r
	}, s)
}

// jqCut is `if length > n then .[0:n] + "..." else . end`, by code point.
func jqCut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i, k := 0, 0
	for k < n {
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
		k++
	}
	return s[:i] + "..."
}

// jqSlice is .[0:n] on a string, by code point, with no "...".
func jqSlice(s string, n int) string {
	i, k := 0, 0
	for i < len(s) && k < n {
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
		k++
	}
	return s[:i]
}

// disp is keisi-ship's jq def disp (line 432).
func disp(s string) string { return jqCut(jqCtl(s), 200) }

// oneline is keisi-ship's jq def oneline($n) (line 453): control and format
// characters to '?', runs of white space to one space, cut at n code points.
func oneline(s string, n int) string {
	s = jqCtl(s)
	var b strings.Builder
	sp := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !sp {
				b.WriteByte(' ')
			}
			sp = true
			continue
		}
		sp = false
		b.WriteRune(r)
	}
	return jqCut(b.String(), n)
}

// firstLine is split("\n")[0].
func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
