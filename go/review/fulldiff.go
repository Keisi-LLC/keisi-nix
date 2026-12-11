package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"keisi.dev/keisi-nix/go/github"
)

// Diff is the full diff base...head as keisi-ship's d and g show it
// (fetch_full_diff, lines 616-648; review_page, 667-868): GitHub's diff
// (application/vnd.github.diff), at most DiffMaxBytes, scrubbed with prefix
// "| " and wrap, so every line of it starts "| " (a line of the diff) or
// "+ " (the 200-character continuation of the line before). Lines are
// numbered from 1 over the whole diff, as on keisi-ship's page.
type Diff struct {
	// Lines is the number of lines in all.
	Lines int `json:"lines"`
	// Preamble is the lines before the first file (normally none), kept.
	Preamble []DiffLine `json:"preamble,omitempty"`
	Files    []DiffFile `json:"files"`
}

// DiffLine is one line: its number, its class and its text, exactly as the
// page shows it (with its "| " or "+ ").
//
// Class is review_page's classify() (lines 713-732): "h" a header line (from
// a file's "| diff --git " line to its first "| @@ "), "k" a hunk header,
// "a" added, "d" removed, "c" context. Inside a hunk only the next
// "| diff --git " line ends it, so no repo text can turn the lines after it
// into header lines. A "+ " line keeps the class of the line before.
type DiffLine struct {
	N     int    `json:"n"`
	Class string `json:"class"`
	Text  Text   `json:"text"`
}

// DiffFile is one file of the diff: from its "| diff --git " line to the
// line before the next one.
type DiffFile struct {
	// Index is its number, from 1.
	Index int `json:"index"`
	// Name is the rest of its "| diff --git " line ("a/x b/x"): repo text.
	Name Text `json:"name"`
	// Continues: the header line goes on on a "+ " line (a name longer than a
	// line); Name is then only its first part.
	Continues bool `json:"continues"`
	// FirstLine is the number of its "| diff --git " line in the whole diff.
	FirstLine int `json:"first_line"`
	// LineCount is its number of lines, continuation lines included.
	LineCount int `json:"line_count"`
	// Added, Removed: its "a" and "d" lines, not counting "+ "
	// continuations.
	Added   int `json:"added"`
	Removed int `json:"removed"`
	// HasHunks is false for a binary file, a rename or a mode change: then
	// say "no text hunks", not "+0 -0".
	HasHunks bool `json:"has_hunks"`
	// Digest is the hex SHA-256 of its lines, each with a newline: what a
	// "reviewed" mark is bound to.
	Digest string     `json:"digest"`
	Lines  []DiffLine `json:"lines"`
}

// Size is keisi-ship's size(): "+A -D", or "no text hunks".
func (f *DiffFile) Size() string {
	if !f.HasHunks {
		return "no text hunks"
	}
	return "+" + strconv.Itoa(f.Added) + " -" + strconv.Itoa(f.Removed)
}

// FullDiff fetches the diff base...head and splits it. Where keisi-ship
// prints "GitHub did not give the full diff, or it is too large to show
// here" and carries on, this returns CodeDiffUnavailable; an empty diff is
// not an error (Lines 0, no files).
func (r *Reviewer) FullDiff(ctx context.Context, repo, base, head string) (*Diff, error) {
	return r.fullDiff(ctx, repo, base, head, 0)
}

// fullDiff is FullDiff, refusing more than maxLines lines (0: no cap),
// counted in the scrubbed diff before it is split.
func (r *Reviewer) fullDiff(ctx context.Context, repo, base, head string, maxLines int) (*Diff, error) {
	if !ValidSHA(base) || !ValidSHA(head) {
		return nil, refuse(CodeBadSHA, "a diff needs two full 40-character lowercase commit SHAs")
	}
	raw, err := r.gh.Get(ctx, repo, "compare/"+base+"..."+head, mediaDiff, DiffMaxBytes)
	if err != nil {
		msg := "GitHub did not give the full diff"
		if errors.Is(err, github.ErrTooLarge) {
			msg = "the full diff is larger than 16 MiB"
		}
		return nil, refuseErr(CodeDiffUnavailable, err, "%s; read it at https://github.com/%s/compare/%s...%s; %s", msg, repo, base, head, terminalOnly)
	}
	scrubbed := Scrub(raw, "| ", true)
	raw = nil
	if maxLines > 0 {
		n := bytes.Count(scrubbed, []byte{'\n'})
		if len(scrubbed) > 0 && scrubbed[len(scrubbed)-1] != '\n' {
			n++
		}
		if n > maxLines {
			return nil, refuse(CodeDiffTooLong, "the full diff has %d lines, more than %d: too large for the hub; use keisi-ship", n, maxLines)
		}
	}
	return SplitDiff(scrubbed), nil
}

// SplitDiff splits a scrubbed diff (Scrub(raw, "| ", true)) into files and
// classifies every line, as review_page's two passes do. It never fails:
// whatever the input, every line lands in the preamble or in one file, in
// order. Bytes outside printable ASCII (there are none after Scrub) would
// become '?' (review_page's tr, line 691).
func SplitDiff(scrubbed []byte) *Diff {
	d := &Diff{}
	if len(scrubbed) == 0 {
		return d
	}
	text := strings.TrimSuffix(string(scrubbed), "\n")
	lines := strings.Split(text, "\n")
	d.Lines = len(lines)
	hunk, prev := false, ""
	var cur *DiffFile
	var h = sha256.New()
	finish := func() {
		if cur != nil {
			cur.Digest = hex.EncodeToString(h.Sum(nil))
			d.Files = append(d.Files, *cur)
			cur = nil
		}
	}
	for i, raw := range lines {
		s := clean(raw)
		n := i + 1
		var cls string
		switch {
		case strings.HasPrefix(s, "+ "):
			cls = prev
		case strings.HasPrefix(s, "| diff --git "):
			hunk, cls = false, "h"
		case strings.HasPrefix(s, "| @@ "):
			hunk, cls = true, "k"
		case !hunk:
			cls = "h"
		default:
			switch {
			case len(s) >= 3 && s[2] == '+':
				cls = "a"
			case len(s) >= 3 && s[2] == '-':
				cls = "d"
			default:
				cls = "c"
			}
		}
		prev = cls
		// A file header longer than a line goes on on "+ " lines (line 822).
		if cur != nil && n == cur.FirstLine+1 && strings.HasPrefix(s, "+ ") {
			cur.Continues = true
		}
		if strings.HasPrefix(s, "| diff --git ") {
			finish()
			cur = &DiffFile{Index: len(d.Files) + 1, Name: Text(s[13:]), FirstLine: n}
			h.Reset()
		}
		l := DiffLine{N: n, Class: cls, Text: Text(s)}
		if cur == nil {
			d.Preamble = append(d.Preamble, l)
			continue
		}
		cur.Lines = append(cur.Lines, l)
		cur.LineCount++
		h.Write([]byte(s))
		h.Write([]byte{'\n'})
		if cls == "k" {
			cur.HasHunks = true
		}
		if !strings.HasPrefix(s, "+ ") {
			switch cls {
			case "a":
				cur.Added++
			case "d":
				cur.Removed++
			}
		}
	}
	finish()
	return d
}

// clean is review_page's tr -c '\012\040-\176' '?' for one line.
func clean(s string) string {
	if printable(s) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}
