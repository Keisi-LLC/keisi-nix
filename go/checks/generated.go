package checks

import "strings"

// Code a tool writes from another file in the repo, and which is committed
// beside it. Only templ's is known here: "x_templ.go" from "x.templ".
//
// Such files make most of many diffs, and say again what their source says.
// But nothing proves that the committed file is what the tool would write,
// so they are not waved through: one that changed without its source is a
// flag, and an AI reviewer gets them like any other file unless the change
// is too large with them (ReviewInput), which the page then says.

// generatedFrom is the source of a generated file, "" if path is not one.
func generatedFrom(path string) string {
	if base, ok := strings.CutSuffix(path, "_templ.go"); ok && base != "" && !strings.HasSuffix(base, "/") {
		return base + ".templ"
	}
	return ""
}

// generated flags a generated file that changed while its source did not.
func generated(c *change) *Flag {
	changed := map[string]bool{}
	for _, f := range c.files {
		for _, p := range f.paths() {
			changed[key(p)] = true
		}
	}
	if c.in.Files != nil {
		for _, ch := range c.in.Files.Changes {
			changed[key(ch.Path)] = true
		}
	}
	var alone []string
	for _, f := range c.files {
		if src := generatedFrom(f.new); src != "" && !changed[key(src)] {
			alone = append(alone, f.new)
		}
	}
	if len(alone) == 0 {
		return nil
	}
	return flag(IDGenerated, Look, "Generated code changed, but not what it is made from", alone,
		"A tool writes these files from others, and those others did not change.",
		"That is normal after an update of the tool; otherwise somebody edited them by hand, where a change is easily missed.")
}
