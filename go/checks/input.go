package checks

import (
	"fmt"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// AIInput is what an AI reviewer may be given about a review: the diff, the
// changed files in full, and what was kept back. Both are the way the change
// takes effect, from what is live to the build on offer, for a rollback too.
type AIInput struct {
	// Diff is the change as a unified diff, printable ASCII: other characters
	// are "?", a tab two spaces, a run of 33 spaces or more "[N spaces]". A
	// file kept back has a line saying so in place of its hunks.
	Diff string `json:"diff"`
	// Files are the changed files in full, as they are in the new build.
	Files []AIFile `json:"files"`
	// Withheld are the files kept back because they look like they hold
	// secrets: not reviewed by any AI, and the page must say so.
	Withheld []WithheldFile `json:"withheld"`
	// LeftOut are the files whose full content is missing for another reason
	// (too large, binary). Their diff is in Diff.
	LeftOut []review.LeftOut `json:"left_out"`
}

// AIFile is one file's content. Path is printable ASCII.
type AIFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// WithheldFile names a file kept back; Reason is WithheldName or
// WithheldContent.
type WithheldFile struct {
	Name   review.Text `json:"name"`
	Reason string      `json:"reason"`
}

// ReviewInput makes the input for an AI reviewer. A file Withhold keeps back,
// by its name before or after, its content, or anything its hunks show (so
// also what is removed), is in neither Diff nor Files.
//
// maxBytes, if not 0, bounds Diff and Files together: files whose content
// does not fit any more are named in LeftOut. The diff is never cut; if it
// alone is larger, it is for the caller to see (len(Diff)) and not to send.
//
// Commit messages, tags and names of people are never in it.
func ReviewInput(rv *review.Review, fs *review.FileSet, maxBytes int) (*AIInput, error) {
	if rv == nil || rv.Diff == nil || rv.Compare == nil || rv.Sensitive == nil {
		return nil, fmt.Errorf("checks: not a whole review")
	}
	if len(rv.Diff.Preamble) > 0 {
		return nil, fmt.Errorf("checks: the diff has lines that belong to no file")
	}
	out := &AIInput{Files: []AIFile{}, Withheld: []WithheldFile{}, LeftOut: []review.LeftOut{}}
	c := newChange(Input{Review: rv, Files: fs})

	// First who is kept back, by path, so that each half knows of the other.
	held := map[string]string{}
	var order []string
	hold := func(p, why string) {
		if k := key(p); why != "" && p != "" && held[k] == "" {
			held[k] = why
			order = append(order, k)
		}
	}
	if fs != nil {
		for _, f := range fs.Files {
			hold(f.Path, Withhold(f.Path, f.Content))
		}
		for _, ch := range fs.Changes {
			hold(ch.Path, Withhold(ch.Path, ""))
		}
	}
	keep := make([]bool, len(c.files))
	for i, f := range c.files {
		var b strings.Builder
		for _, l := range f.lines {
			if l.kind == 'a' || l.kind == 'd' || l.kind == 'c' {
				b.WriteString(l.text)
				b.WriteByte('\n')
			}
		}
		why := ""
		for _, p := range f.paths() {
			if why == "" {
				why = held[key(p)]
			}
			if why == "" {
				why = Withhold(p, b.String())
			}
		}
		if why != "" {
			for _, p := range f.paths() {
				hold(p, why)
			}
		}
		keep[i] = why == ""
	}
	for _, k := range order {
		out.Withheld = append(out.Withheld, WithheldFile{review.CleanText(k, 200), held[k]})
	}

	var b strings.Builder
	for i, f := range c.files {
		if !keep[i] {
			first := "diff --git"
			if len(f.lines) > 0 {
				first = f.lines[0].text
			}
			fmt.Fprintf(&b, "%s\n[kept back: this file looks like it holds secrets; %d line(s) added, %d removed]\n", first, len(f.added), len(f.removed))
			continue
		}
		for _, l := range f.lines {
			switch l.kind {
			case 'a':
				b.WriteByte('+')
			case 'd':
				b.WriteByte('-')
			case 'c':
				b.WriteByte(' ')
			}
			b.WriteString(l.text)
			b.WriteByte('\n')
		}
	}
	out.Diff = b.String()
	if fs == nil {
		return out, nil
	}
	total := len(out.Diff)
	for _, f := range fs.Files {
		if held[key(f.Path)] != "" {
			continue
		}
		if maxBytes > 0 && total+len(f.Name)+len(f.Content) > maxBytes {
			out.LeftOut = append(out.LeftOut, review.LeftOut{Path: f.Path, Name: f.Name, Reason: review.LeftTotal})
			continue
		}
		total += len(f.Name) + len(f.Content)
		out.Files = append(out.Files, AIFile{string(f.Name), f.Content})
	}
	for _, l := range fs.LeftOut {
		if held[key(l.Path)] == "" {
			out.LeftOut = append(out.LeftOut, l)
		}
	}
	return out, nil
}
