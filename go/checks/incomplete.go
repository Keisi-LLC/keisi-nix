package checks

import (
	"fmt"
	"regexp"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// What could not be shown, or not be checked.

func incomplete(c *change) *Flag {
	rv, fs := c.in.Review, c.in.Files
	var files, say []string
	look := false
	serious := func(s string) { say, look = append(say, s), true }

	if rv.NotShown != "" {
		serious("The review was cut short: " + rv.NotShown + ".")
	} else {
		for _, s := range []string{rv.Compare.Truncated, rv.Sensitive.Cut} {
			if s != "" {
				serious("The review was cut short: " + s + ".")
			}
		}
	}
	if len(rv.Diff.Preamble) > 0 {
		serious("The diff starts with lines that belong to no file.")
	}

	inDiff := map[string]bool{}
	var odd, picture, program, goneProgram, silent, modes []string
	content := map[string]bool{}
	if fs != nil {
		for _, f := range fs.Files {
			if f.Content == "" {
				content[key(f.Path)] = true
			}
		}
	}
	for _, f := range c.files {
		for _, p := range f.paths() {
			inDiff[key(p)] = true
		}
		switch {
		case f.odd:
			odd = append(odd, f.name())
		case f.binary && f.any(isPicture):
			picture = append(picture, f.name())
		case f.binary && f.new == "":
			goneProgram = append(goneProgram, f.name())
		case f.binary:
			program = append(program, f.name())
		case f.hunks:
		case f.old != "" && f.new != "" && f.old != f.new:
			// A move, with nothing changed.
		case f.old != "" && f.new != "" && hasMode(f):
			modes = append(modes, f.name())
		case content[key(f.new)] || emptyBlob(f):
			// An empty file.
		default:
			silent = append(silent, f.name())
		}
	}
	if len(odd) > 0 {
		serious(about("The name of a file can't be read for sure:", odd))
	}
	if len(program) > 0 {
		serious(about("These are not text, so no change to them can be shown or checked:", program))
	}
	if len(silent) > 0 {
		serious(about("These changed, but GitHub shows no text for them:", silent))
	}

	var missing, large, unread []string
	if fs == nil {
		say = append(say, "The changed files could not be read in full, so the checks saw only the changed lines.")
	} else {
		for _, ch := range fs.Changes {
			if !inDiff[key(ch.Path)] {
				missing = append(missing, ch.Path)
			}
		}
		for _, l := range fs.LeftOut {
			switch l.Reason {
			case review.LeftTooLarge, review.LeftTotal, review.LeftTooMany:
				large = append(large, l.Path)
			case review.LeftBinary:
				// Not text, yet the diff showed it as text.
				if !contains(program, l.Path) && !contains(picture, l.Path) {
					unread = append(unread, l.Path)
				}
			}
		}
	}
	if len(missing) > 0 {
		serious(fmt.Sprintf("%d changed file(s) are missing from the diff: %s.", len(missing), list(missing)))
	}
	if len(large) > 0 {
		serious(about("Too large to check in full:", large))
	}
	if len(unread) > 0 {
		serious(about("These hold something other than plain text:", unread))
	}
	if len(c.files) == 0 && len(missing) == 0 {
		say = append(say, "No file changed at all.")
	}
	if len(picture) > 0 {
		say = append(say, about("Pictures, fonts and the like can't be shown as text:", picture))
	}
	if len(goneProgram) > 0 {
		say = append(say, about("Removed files that were not text:", goneProgram))
	}
	if len(modes) > 0 {
		say = append(say, about("Only the file's permissions changed:", modes))
	}
	if len(say) == 0 {
		return nil
	}
	for _, l := range [][]string{missing, odd, program, silent, large, unread, picture, goneProgram, modes} {
		files = append(files, l...)
	}
	sev, title := Notice, "Some of the change is not text"
	if look {
		sev, title = Look, "Not everything could be shown or checked"
	} else if fs == nil || len(c.files) == 0 {
		title = "Less was checked than usual"
		if len(c.files) == 0 {
			title = "No file changed"
		}
	}
	return flag(IDIncomplete, sev, title, files, say...)
}

func isPicture(p string) bool {
	switch ext(p) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".icns":
		return true
	}
	return false
}

func hasMode(f *file) bool {
	for _, l := range f.lines {
		if l.kind == 'h' && (strings.HasPrefix(l.text, "old mode ") || strings.HasPrefix(l.text, "new mode ")) {
			return true
		}
	}
	return false
}

// emptyBlob: one side is git's empty file and there is no other text.
func emptyBlob(f *file) bool {
	for _, l := range f.lines {
		if m := indexLineRE.FindStringSubmatch(l.text); l.kind == 'h' && m != nil {
			zero := func(s string) bool { return strings.Trim(s, "0") == "" || strings.HasPrefix(s, "e69de29") }
			return zero(m[1]) && zero(m[2])
		}
	}
	return false
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ---- text that hides ------------------------------------------------------------

var (
	// Bidirectional controls, invisible characters and tags. Not the joiners
	// U+200C and U+200D, which some languages and emoji need.
	invisibleRE = regexp.MustCompile(`[\x{00AD}\x{061C}\x{180E}\x{200B}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{3164}\x{FFA0}\x{FFF9}-\x{FFFB}\x{E0000}-\x{E007F}]|[\x01-\x08\x0b\x0e-\x1f\x7f]|.\x{FEFF}`)
	// Code pushed far to the right, past the edge of any screen.
	farRightRE = regexp.MustCompile(`[^\s][ \t]{80,}[^\s]|^[ \t]{200,}[^\s]`)
	farShownRE = regexp.MustCompile(`\[([0-9]+) spaces\]`)
)

// hiddenText: characters that make text read as something else than it is, or
// not show at all. The diff's own text has them as "?", so this needs the
// files' content.
func hiddenText(c *change) *Flag {
	var invisible, far []string
	for _, f := range c.files {
		if f.isTest() {
			continue
		}
		inv, right := false, false
		if f.whole {
			for _, m := range invisibleRE.FindAllIndex(f.text.b, -1) {
				inv = inv || f.text.fresh(m[0], m[1])
			}
		}
		for _, l := range f.added {
			right = right || farRightRE.MatchString(l)
			if m := farShownRE.FindStringSubmatchIndex(l); m != nil && len(l) > m[1] && len(l[m[2]:m[3]]) >= 2 && (len(l[m[2]:m[3]]) > 2 || l[m[2]:m[3]] >= "80") {
				right = true
			}
		}
		if inv {
			invisible = append(invisible, f.name())
		}
		if right && !f.any(isPicture) {
			far = append(far, f.name())
		}
	}
	if len(invisible)+len(far) == 0 {
		return nil
	}
	return flag(IDHiddenText, Look, "Some added text is made not to be seen", append(invisible, far...),
		about("Invisible or direction-changing characters, which make code read as something it is not:", invisible),
		about("Text far to the right, off the screen:", far))
}
