package checks

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// AIInput is what an AI reviewer may be given about a review: the diff, the
// changed files in full, and what was kept back. Both are the way the change
// takes effect, from what is live to the build on offer, for a rollback too.
type AIInput struct {
	// Diff is the change as a unified diff, printable ASCII: other characters
	// are "?", a tab two spaces, a run of 33 spaces or more "[N spaces]". A
	// file kept back has a line saying so in place of its hunks, and so has
	// one in Generated.
	Diff string `json:"diff"`
	// Files are the changed files in full, as they are in the new build.
	Files []AIFile `json:"files"`
	// Withheld are the files kept back because they look like they hold
	// secrets: not reviewed by any AI, and the page must say so.
	Withheld []WithheldFile `json:"withheld"`
	// Hidden are the files that are shown with what looks like a password or
	// key in them blanked out ("[hidden]").
	Hidden []review.Text `json:"hidden"`
	// LeftOut are the files whose full content is missing for another reason
	// (too large, binary). Their diff is in Diff.
	LeftOut []review.LeftOut `json:"left_out"`
	// Generated are the generated files whose change was left out too,
	// because the diff with them is over maxBytes: not reviewed by any AI,
	// and the page must say so.
	Generated []review.Text `json:"generated"`
	// Shown is how many of the diff's files are in Diff with their change. 0:
	// there is nothing to ask a reviewer about.
	Shown int `json:"shown"`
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

// ReviewInput makes the input for an AI reviewer. What looks like a secret is
// blanked out, in the content and in what the hunks show (so also in what is
// removed), and the code around it stays: one made-up key must not be enough
// to keep a file from every reviewer. Only a file whose name, before or after,
// says it holds secrets, or whose secret can't be blanked out for sure, is
// kept back: it is in neither Diff nor Files. What is found is a best effort
// (eachSecret): that none is in the result is likely and not certain.
//
// maxBytes, if not 0, bounds Diff and Files together: files whose content
// does not fit any more are named in LeftOut, generated ones first. If the
// diff alone is larger, the changes of generated files are left out of it
// (Generated). Otherwise the diff is never cut; if it is still larger, it is
// for the caller to see (len(Diff)) and not to send.
//
// Commit messages, tags and names of people are never in it.
func ReviewInput(rv *review.Review, fs *review.FileSet, maxBytes int) (*AIInput, error) {
	if rv == nil || rv.Diff == nil || rv.Compare == nil || rv.Sensitive == nil {
		return nil, fmt.Errorf("checks: not a whole review")
	}
	if len(rv.Diff.Preamble) > 0 {
		return nil, fmt.Errorf("checks: the diff has lines that belong to no file")
	}
	out := &AIInput{Files: []AIFile{}, Withheld: []WithheldFile{}, Hidden: []review.Text{}, LeftOut: []review.LeftOut{}, Generated: []review.Text{}}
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
	blanked := map[string]bool{}
	content := map[int]string{} // fs.Files' content as it may be sent
	if fs != nil {
		for i, f := range fs.Files {
			why := ""
			if secretName(f.Path) {
				why = WithheldName
			} else {
				lines := strings.Split(f.Content, "\n")
				n, ok := hideSecrets(lines, kindOf(f.Path))
				if !ok {
					why = WithheldContent
				}
				if n > 0 {
					blanked[key(f.Path)] = true
				}
				content[i] = strings.Join(lines, "\n")
			}
			hold(f.Path, why)
		}
		for _, ch := range fs.Changes {
			hold(ch.Path, Withhold(ch.Path, ""))
		}
	}
	keep := make([]bool, len(c.files))
	for i, f := range c.files {
		why := ""
		for _, p := range f.paths() {
			if why == "" {
				why = held[key(p)]
			}
			if why == "" && secretName(p) {
				why = WithheldName
			}
		}
		if why == "" {
			// A hunk's header repeats a line of the file.
			var at []int
			var lines []string
			for j, l := range f.lines {
				if l.kind == 'a' || l.kind == 'd' || l.kind == 'c' || l.kind == 'k' {
					at, lines = append(at, j), append(lines, l.text)
				}
			}
			n, ok := hideSecrets(lines, kindOf(f.paths()...))
			if !ok {
				why = WithheldContent
			}
			if n > 0 {
				blanked[key(f.name())] = true
			}
			for k, j := range at {
				f.lines[j].text = lines[k]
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
	for _, k := range slices.Sorted(maps.Keys(blanked)) {
		if held[k] == "" {
			out.Hidden = append(out.Hidden, review.CleanText(k, 200))
		}
	}

	dropped := func(*file) bool { return false }
	out.Diff, out.Shown = diffText(c, keep, dropped)
	if maxBytes > 0 && len(out.Diff) > maxBytes {
		dropped = func(f *file) bool { return generatedFrom(f.name()) != "" }
		out.Diff, out.Shown = diffText(c, keep, dropped)
		for i, f := range c.files {
			if keep[i] && dropped(f) {
				out.Generated = append(out.Generated, review.CleanText(f.name(), 200))
			}
		}
	}
	if fs == nil {
		return out, nil
	}
	total := len(out.Diff)
	for _, made := range []bool{false, true} {
		if made && len(out.Generated) > 0 {
			continue
		}
		for i, f := range fs.Files {
			if held[key(f.Path)] != "" || (generatedFrom(f.Path) != "") != made {
				continue
			}
			if maxBytes > 0 && total+len(f.Name)+len(content[i]) > maxBytes {
				out.LeftOut = append(out.LeftOut, review.LeftOut{Path: f.Path, Name: f.Name, Reason: review.LeftTotal})
				continue
			}
			total += len(f.Name) + len(content[i])
			out.Files = append(out.Files, AIFile{string(f.Name), content[i]})
		}
	}
	for _, l := range fs.LeftOut {
		if held[key(l.Path)] == "" && (len(out.Generated) == 0 || generatedFrom(l.Path) == "") {
			out.LeftOut = append(out.LeftOut, l)
		}
	}
	return out, nil
}

// diffText is the diff for a reviewer, and how many files it shows the
// change of.
func diffText(c *change, keep []bool, dropped func(*file) bool) (string, int) {
	var b strings.Builder
	shown := 0
	for i, f := range c.files {
		first := "diff --git"
		if len(f.lines) > 0 {
			first = f.lines[0].text
		}
		if !keep[i] {
			fmt.Fprintf(&b, "%s\n[kept back: this file looks like it holds secrets; %d line(s) added, %d removed]\n", first, len(f.added), len(f.removed))
			continue
		}
		if dropped(f) {
			fmt.Fprintf(&b, "%s\n[left out: generated code; %d line(s) added, %d removed]\n", first, len(f.added), len(f.removed))
			continue
		}
		shown++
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
	return b.String(), shown
}
