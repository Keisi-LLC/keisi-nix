package review

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"unicode/utf8"

	"keisi.dev/keisi-nix/go/github"
)

// The files a review changes, from git's own trees and blobs rather than
// GitHub's comparison: the list is whole however many files changed, and the
// contents are the exact bytes, not scrubbed lines.

// FileOptions bound ChangedFiles; zero values take the defaults.
type FileOptions struct {
	MaxFileBytes  int64 // one file (default 512 KiB)
	MaxTotalBytes int64 // all files together (default 4 MiB)
	MaxFiles      int   // files fetched, one request each (default 300)
}

// FileSet is what ChangedFiles found. It is raw repo text, for code that
// reads it (package checks, an AI reviewer's input): nothing in it but the
// Text fields may be shown. Treat it as immutable.
type FileSet struct {
	// Changes is every path that differs between the review's Base and
	// Commit, by path. It is never cut. A rename is a deletion and an
	// addition.
	Changes []FileChange
	// Files are the contents at Commit of the changed text files, by path.
	Files []FileContent
	// LeftOut are the changed files at Commit that are not in Files, and why.
	// (A deleted file has no content at Commit: it is in neither.)
	LeftOut []LeftOut
}

// FileChange is one changed path. Path is as git has it; Name is for showing.
type FileChange struct {
	Path   string
	Name   Text
	Status string // added, deleted, modified or mode, going from Base to Commit
}

// FileContent is a changed text file as it is at the review's Commit.
type FileContent struct {
	Path    string
	Name    Text
	Content string // valid UTF-8, no NUL
}

// LeftOut is a changed file whose content is not given.
type LeftOut struct {
	Path   string     `json:"-"`
	Name   Text       `json:"name"`
	Reason LeftReason `json:"reason"`
}

// LeftReason is why a file was left out.
type LeftReason string

const (
	LeftBinary   LeftReason = "binary"     // a NUL byte, or not UTF-8
	LeftTooLarge LeftReason = "too-large"  // over MaxFileBytes
	LeftTotal    LeftReason = "total"      // the files together would be over MaxTotalBytes
	LeftTooMany  LeftReason = "too-many"   // after MaxFiles others
	LeftNotAFile LeftReason = "not-a-file" // a symlink or a submodule
)

// ChangedFiles lists what differs between a review's Base and Commit and
// fetches the full new content of the changed text files, within o. A file
// over a bound is left out whole, and reported, never cut; a later file that
// still fits is kept. A file GitHub does not give is a refusal
// (CodeFilesFailed), not a file left out.
func (r *Reviewer) ChangedFiles(ctx context.Context, rv *Review, o FileOptions) (*FileSet, error) {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 512 << 10
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = 4 << 20
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 300
	}
	if rv == nil || !ValidSHA(rv.Base) || !ValidSHA(rv.Commit) {
		return nil, refuse(CodeBadSHA, "the changed files need two full commit SHAs")
	}
	if a, ok := r.cfg.Apps[rv.App]; !ok || a.Repo != rv.Repo {
		return nil, refuse(CodeUnknownApp, "unknown app '%s'", printableOr(rv.App))
	}
	newT, err := r.tree(ctx, rv.Repo, rv.Commit)
	if err != nil {
		return nil, err
	}
	oldT, err := r.tree(ctx, rv.Repo, rv.Base)
	if err != nil {
		return nil, err
	}
	fs := &FileSet{Changes: treeChanges(oldT, newT)}
	var total int64
	fetched := 0
	for _, c := range fs.Changes {
		if c.Status == "deleted" {
			continue
		}
		e := newT[c.Path]
		left := func(why LeftReason) {
			fs.LeftOut = append(fs.LeftOut, LeftOut{Path: c.Path, Name: c.Name, Reason: why})
		}
		if str(e.Type) != "blob" || str(e.Mode) == "120000" {
			left(LeftNotAFile)
			continue
		}
		if fetched >= o.MaxFiles {
			left(LeftTooMany)
			continue
		}
		if !ValidSHA(str(e.SHA)) {
			return nil, refuse(CodeFilesFailed, "bad blob id")
		}
		fetched++
		b, err := r.gh.Get(ctx, rv.Repo, "git/blobs/"+str(e.SHA), mediaRaw, o.MaxFileBytes)
		if errors.Is(err, github.ErrTooLarge) {
			left(LeftTooLarge)
			continue
		}
		if err != nil {
			return nil, refuseErr(CodeFilesFailed, err, "cannot read blob %s", str(e.SHA))
		}
		if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
			left(LeftBinary)
			continue
		}
		if total+int64(len(b)) > o.MaxTotalBytes {
			left(LeftTotal)
			continue
		}
		total += int64(len(b))
		fs.Files = append(fs.Files, FileContent{Path: c.Path, Name: c.Name, Content: string(b)})
	}
	return fs, nil
}

// treeChanges is every path whose entry differs between two trees, by path.
func treeChanges(old, new map[string]treeEnt) []FileChange {
	var out []FileChange
	add := func(p, st string) {
		out = append(out, FileChange{Path: p, Name: CleanText(p, 200), Status: st})
	}
	for p, a := range old {
		b, ok := new[p]
		switch {
		case !ok:
			add(p, "deleted")
		case !eqp(a.SHA, b.SHA) || !eqp(a.Type, b.Type):
			add(p, "modified")
		case !eqp(a.Mode, b.Mode):
			add(p, "mode")
		}
	}
	for p := range new {
		if _, ok := old[p]; !ok {
			add(p, "added")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
