package checks

import (
	"regexp"
	"strings"

	"keisi.dev/keisi-nix/go/review"
)

// Outside code: go.mod, go.sum and other languages' lists.

var (
	goModRE = regexp.MustCompile(`^\s*(?:(?:require|exclude)\s*)?\(?\s*["\x60]?([^\s"\x60()=]+\.[^\s"\x60()=]+|[^\s"\x60()=]+/[^\s"\x60()=]+)["\x60]?\s+["\x60]?(v[0-9][^\s"\x60()]*)`)
	otherRE = regexp.MustCompile(`^(?:package(?:-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[\w.-]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pipfile(?:\.lock)?|cargo\.(?:toml|lock)|gemfile(?:\.lock)?|composer\.(?:json|lock)|flake\.(?:nix|lock)|dockerfile[\w.-]*|.*\.dockerfile|deno\.(?:json|lock)|bun\.lockb?)$`)
)

// dependencies: modules added, changed and removed.
func dependencies(c *change) *Flag {
	var files, replaced, others, words []string
	before, after := map[string]string{}, map[string]string{}
	var order []string
	mod, sum := false, map[string]bool{}
	for _, f := range c.files {
		switch {
		case f.any(func(p string) bool { return base(p) == "go.mod" }):
			mod = true
			files = append(files, f.name())
			for i, set := range [][]string{f.removed, f.added} {
				into := []map[string]string{before, after}[i]
				for _, l := range set {
					l, _, _ = strings.Cut(l, "//")
					l = plainText(l)
					w := strings.Fields(l)
					switch {
					case len(w) == 0:
					case strings.Contains(l, "=>"):
						if i == 1 {
							replaced = append(replaced, strings.Join(w, " "))
						} else {
							words = append(words, "a replacement removed")
						}
					case goModRE.MatchString(l):
						m := goModRE.FindStringSubmatch(l)
						if into[m[1]] == "" {
							order = append(order, m[1])
						}
						into[m[1]] = m[2]
					case i == 1 && (w[0] == "go" || w[0] == "toolchain"):
						words = append(words, "the Go version: "+strings.Join(w, " "))
					case i == 1 && w[0] != ")" && w[len(w)-1] != "(":
						words = append(words, strings.Join(w, " "))
					}
				}
			}
		case f.any(func(p string) bool { return base(p) == "go.sum" || base(p) == "go.work.sum" }):
			files = append(files, f.name())
			for _, l := range append(append([]string{}, f.added...), f.removed...) {
				if w := strings.Fields(l); len(w) >= 2 {
					sum[w[0]] = true
				}
			}
		case f.any(func(p string) bool { return otherRE.MatchString(base(p)) }):
			files = append(files, f.name())
			others = append(others, f.name())
		}
	}
	if len(files) == 0 {
		return nil
	}
	var added, updated, removed []string
	for _, m := range unique(order) {
		was, is := before[m], after[m]
		switch {
		case was == "":
			added = append(added, m+" "+is)
		case is == "":
			removed = append(removed, m)
		case was != is:
			updated = append(updated, m+" "+was+" to "+is)
		}
	}
	// A checksum that changes while the list does not: the same version of
	// something, with other content.
	var sums []string
	if !mod && len(sum) > 0 {
		for m := range sum {
			sums = append(sums, m)
		}
		sums = sorted(sums)
	}
	// Something is always said: a list emptied or taken away shows nothing new.
	bare := ""
	if len(order)+len(replaced)+len(words)+len(sums)+len(others) == 0 {
		bare = "No module was added, removed or updated."
	}
	sev, title := Notice, "Outside code was updated"
	switch {
	case len(added) > 0 || len(replaced) > 0:
		sev, title = Look, "Uses outside code it did not use before"
	case len(sums) > 0:
		sev, title = Look, "Checksums of outside code changed on their own"
	case len(others) > 0:
		sev, title = Look, "Outside code changed"
	case len(updated) == 0 && len(removed) > 0:
		title = "Outside code was removed"
	case len(updated) == 0:
		title = "The list of outside code changed"
	}
	return flag(IDDependencies, sev, title, files,
		about("New:", added),
		about("Taken from somewhere else than usual:", replaced),
		about("New versions:", updated),
		about("No longer used:", removed),
		about("Also changed:", words),
		about("The checksums changed, but not the list they belong to:", sums),
		about("Other lists of outside code, not read here:", others),
		bare,
	)
}

// sensitive: what package review calls sensitive (build, deploy, vendored
// code, links), less go.mod and go.sum, which the check above reads.
func sensitive(c *change) *Flag {
	var files []string
	link := false
	for _, e := range c.in.Review.Sensitive.Entries {
		p := string(e.Path)
		isLink := e.OldMode == "120000" || e.NewMode == "120000" || e.OldMode == "160000" || e.NewMode == "160000"
		link = link || isLink
		if b := base(p); !isLink && (b == "go.mod" || b == "go.sum") {
			continue
		}
		files = append(files, p)
	}
	// The diff and GitHub's list too, should they name one the trees do not.
	extra := func(p string) {
		if b := base(p); review.IsSensitive(p) && b != "go.mod" && b != "go.sum" {
			files = append(files, p)
		}
	}
	for _, f := range c.files {
		for _, p := range f.paths() {
			extra(key(p))
		}
	}
	for _, f := range c.in.Review.Compare.Files {
		extra(string(f.Name))
		extra(string(f.PreviousName))
	}
	if files = unique(files); len(files) == 0 {
		return nil
	}
	has := func(part, say string) string {
		for _, p := range files {
			if strings.Contains("/"+strings.ToLower(p), part) {
				return say
			}
		}
		return ""
	}
	linkSay := ""
	if link {
		linkSay = "There are links to other files or other repositories."
	}
	return flag(IDSensitive, Look, "Build or deploy settings changed", files,
		has("/.github/", "How GitHub tests and builds the app changed."),
		has("/deploy/", "Deploy settings changed."),
		has("/vendor/", "Outside code copied into the app changed."),
		has("/.gitattributes", "The file that can make GitHub hide changes was changed."),
		has("/.gitmodules", "The list of linked repositories changed."),
		has("/go.work", "Where the build takes its code from changed."),
		linkSay)
}
