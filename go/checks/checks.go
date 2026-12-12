// Package checks looks at a review (package review) with plain rules, no AI,
// and says in plain language what the operator should know before shipping:
// Run returns a short list of flags, at most one per check, each with the
// files it is about. It also makes the input for an AI reviewer
// (ReviewInput), leaving out every file that looks like it holds a secret
// (Withhold).
//
// The flags inform; nothing here refuses. They are not a defence against
// somebody who sets out to hide: they are written so that ordinary
// formatting (case, line breaks, comments between words, strings built from
// pieces, escapes, aliased imports) does not hide anything, and so that
// doubt gives a flag rather than silence. What the rules can't judge is what
// the AI reviews and the diff are for. No flag never means "safe".
//
// Everything is judged the way it takes effect, from what is live to the
// build on offer. A rollback's review shows its change the other way round
// (Review.Rollback); it is turned back here first.
//
// All text in a flag is printable ASCII. Title is this package's own words;
// Detail and Files quote names from the repo, so they are review.Text: shown
// only as escaped text, never on a page that carries a script.
package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// Severity of a flag.
type Severity string

const (
	// Look: read this before shipping.
	Look Severity = "look"
	// Notice: good to know.
	Notice Severity = "notice"
)

// The flags' IDs, in the order Run gives them within a severity.
const (
	IDIncomplete   = "incomplete"
	IDSecrets      = "secrets"
	IDHiddenText   = "hidden-text"
	IDMigrations   = "migrations"
	IDAuth         = "auth"
	IDProcess      = "process"
	IDHosts        = "hosts"
	IDDependencies = "dependencies"
	IDSensitive    = "sensitive"
	IDGenerated    = "generated"
)

// Flag is one thing to know.
type Flag struct {
	ID       string        `json:"id"`
	Severity Severity      `json:"severity"`
	Title    string        `json:"title"`
	Detail   review.Text   `json:"detail"`
	Files    []review.Text `json:"files"` // at most maxFiles, then "and N more"
}

// Input is what Run looks at.
type Input struct {
	Review *review.Review
	// Files are the changed files in full (Reviewer.ChangedFiles). Without
	// them (nil) the checks see only the diff's lines, and say so.
	Files *review.FileSet
	// Patterns are the app's own additions; nil: none.
	Patterns *Patterns
}

// Patterns are an app's additions to the login and permission check.
type Patterns struct{ paths, words []*regexp.Regexp }

// CompilePatterns reads an app's extra patterns, regular expressions (RE2)
// matched without regard to case: paths against a changed file's path, words
// against its changed lines. At most 50 of each, 200 characters long.
func CompilePatterns(paths, words []string) (*Patterns, error) {
	p := &Patterns{}
	for _, set := range []struct {
		in  []string
		out *[]*regexp.Regexp
	}{{paths, &p.paths}, {words, &p.words}} {
		if len(set.in) > 50 {
			return nil, fmt.Errorf("checks: more than 50 patterns")
		}
		for _, s := range set.in {
			if s == "" || len(s) > 200 {
				return nil, fmt.Errorf("checks: a pattern must have 1 to 200 characters")
			}
			re, err := regexp.Compile("(?i)" + s)
			if err != nil {
				return nil, fmt.Errorf("checks: bad pattern %q: %w", s, err)
			}
			*set.out = append(*set.out, re)
		}
	}
	return p, nil
}

// Run makes the flags, the most severe first. The result is never nil.
func Run(in Input) []Flag {
	out := []Flag{}
	if in.Review == nil || in.Review.Diff == nil || in.Review.Compare == nil || in.Review.Sensitive == nil {
		return append(out, Flag{ID: IDIncomplete, Severity: Look, Title: "Nothing could be checked",
			Detail: "There is no readable review to run the checks on.", Files: []review.Text{}})
	}
	c := newChange(in)
	for _, check := range []func(*change) *Flag{
		incomplete, secrets, hiddenText, migrations, auth, process, hosts, dependencies, sensitive, generated,
	} {
		if f := check(c); f != nil {
			out = append(out, *f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity == Look && out[j].Severity != Look })
	return out
}

// ---- saying it ------------------------------------------------------------

const (
	maxFiles = 12  // names in Files
	maxNames = 6   // names in one sentence of a Detail
	maxName  = 100 // characters of one name in a Detail
)

// flag builds a Flag; sentences that are empty are dropped.
func flag(id string, sev Severity, title string, files []string, sentences ...string) *Flag {
	var ss []string
	for _, s := range sentences {
		if s != "" {
			ss = append(ss, s)
		}
	}
	f := &Flag{ID: id, Severity: sev, Title: title, Detail: review.CleanText(strings.Join(ss, " "), 4000), Files: []review.Text{}}
	files = unique(files)
	for i, p := range files {
		if i == maxFiles {
			f.Files = append(f.Files, review.Text(fmt.Sprintf("and %d more", len(files)-i)))
			break
		}
		f.Files = append(f.Files, review.CleanText(p, 200))
	}
	return f
}

// list is "a, b and 3 more", each name cut.
func list(names []string) string { return listN(names, maxNames) }

func listN(names []string, maxNames int) string {
	names = unique(names)
	more := 0
	if len(names) > maxNames {
		more = len(names) - maxNames
		names = names[:maxNames]
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = string(review.CleanText(n, maxName))
	}
	s := strings.Join(out, ", ")
	if more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

// about is "<lead> <list>.", or "" for no names.
func about(lead string, names []string) string {
	if len(names) == 0 {
		return ""
	}
	return lead + " " + list(names) + "."
}

// unique keeps the first of each, in order.
func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sorted(in []string) []string {
	out := unique(in)
	sort.Strings(out)
	return out
}
