package hub

import (
	"fmt"
	"sort"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// The hub shows a review as one page per file of GitHub's diff. Two things
// could put text out of sight of those pages, and each is refused rather
// than shown some other way:
//
//   - lines before the diff's first file (its preamble), which no file page
//     shows (GitHub's diff has none);
//   - a diff whose files are not the files GitHub's comparison lists (when
//     that list is whole): the summary would name one set of files and the
//     pages show another.

// maxMismatchLines caps the names a refusal lists.
const maxMismatchLines = 20

// diffRefusal is the refusal (code and message) of a review whose diff
// cannot be shown whole as file pages, or "" if there is none.
func diffRefusal(rv *review.Review) (string, string) {
	if n := len(rv.Diff.Preamble); n > 0 {
		return "diff-preamble", fmt.Sprintf("GitHub's diff has %d line(s) before its first file, which no page of the review would show. "+
			"Not reviewed here: read the release with keisi-ship.", n)
	}
	if lines := diffMismatch(rv); len(lines) > 0 {
		if len(lines) > maxMismatchLines {
			lines = append(lines[:maxMismatchLines], fmt.Sprintf("(and %d more)", len(lines)-maxMismatchLines))
		}
		return "diff-files", "The files of GitHub's diff are not the files its comparison lists, so the review pages would not show what the summary says. " +
			"Not reviewed here: read the release with keisi-ship.\n" + strings.Join(lines, "\n")
	}
	return "", ""
}

// diffMismatch compares the comparison's file list with the diff's files,
// when the list is whole (fewer than GitHub's limit of 300 files). A listed file whose names are
// plain (printable ASCII, no space, quote, backslash or '?', at most 200
// characters: git writes them unquoted and Scrub leaves them alone) must
// have the header "a/<previous name> b/<name>"; the other listed files are
// matched by count against the diff's files left over.
func diffMismatch(rv *review.Review) []string {
	if rv.Compare == nil || rv.Compare.FilesListed >= review.CompareMaxFiles {
		return nil
	}
	headers := map[string]int{}
	for i := range rv.Diff.Files {
		headers[fullHeader(&rv.Diff.Files[i])]++
	}
	var out, unplain []string
	for _, f := range rv.Compare.Files {
		name, prev := string(f.Name), string(f.Name)
		if f.Renamed {
			prev = string(f.PreviousName)
		}
		if !plainName(name) || !plainName(prev) {
			unplain = append(unplain, name)
			continue
		}
		h := "a/" + prev + " b/" + name
		if headers[h] > 0 {
			headers[h]--
			continue
		}
		out = append(out, "GitHub lists "+name+"; the diff has no such file.")
	}
	var left []string
	for h, n := range headers {
		for ; n > 0; n-- {
			left = append(left, h)
		}
	}
	sort.Strings(left)
	if len(left) != len(unplain) {
		if len(unplain) > 0 {
			out = append(out, fmt.Sprintf("GitHub lists %d file(s) with names that cannot be compared (%s); the diff has %d file(s) left to match them.",
				len(unplain), strings.Join(unplain, ", "), len(left)))
		}
		for _, h := range left {
			out = append(out, "Not matched to a file GitHub lists: diff --git "+h)
		}
	}
	return out
}

// fullHeader is a file's "diff --git" line after "diff --git ", with its
// continuation lines joined back.
func fullHeader(f *review.DiffFile) string {
	h := string(f.Name)
	if f.Continues {
		for _, l := range f.Lines[1:] {
			t := string(l.Text)
			if !strings.HasPrefix(t, "+ ") {
				break
			}
			h += t[2:]
		}
	}
	return h
}

func plainName(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for i := 0; i < len(s); i++ {
		// '?' is what scrubbing leaves of a byte outside printable ASCII.
		if c := s[i]; c <= ' ' || c > '~' || c == '"' || c == '\\' || c == '?' {
			return false
		}
	}
	return true
}
