package review

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// SensitiveReport is keisi-ship's show_sensitive (lines 488-525): every
// sensitive entry that differs between the two git trees, and the change to
// each, within keisi-ship's limits.
type SensitiveReport struct {
	Entries []SensitiveEntry `json:"entries"`
	// Cut is keisi-ship's SENS_CUT: why not every change is shown; empty if
	// all are. Without AllowLarge, a non-empty Cut is a refusal.
	Cut string `json:"cut,omitempty"`
}

// SensitiveEntry is one line of SENS_JQ's output (lines 435-449) and its
// patch. Modes, types and SHAs are GitHub's ("-" where the entry is absent).
type SensitiveEntry struct {
	Status  string `json:"status"` // added, deleted, mode or modified
	OldMode Text   `json:"old_mode"`
	OldType Text   `json:"old_type"`
	OldSHA  Text   `json:"old_sha"`
	NewMode Text   `json:"new_mode"`
	NewType Text   `json:"new_type"`
	NewSHA  Text   `json:"new_sha"`
	// Path is the path, disp'ed and scrubbed (as keisi-ship's read leaves
	// it: leading and trailing spaces dropped).
	Path Text `json:"path"`
	// Shown: its patch was made (the first SensMaxFiles entries).
	Shown bool `json:"shown"`
	// Patch is the change, scrubbed with wrap, every line kept (a long line
	// goes on on "+ " lines): a "submodule commit: a -> b" line, or a
	// "file mode: a -> b" line, the symlink note, the "TOO LARGE" line, and
	// the unified diff (no ---/+++ lines), each line prefixed "| ". It holds
	// at most what fits in SensMaxLines over all entries.
	Patch []Text `json:"patch,omitempty"`
	// PatchCut: the line budget ran out inside this patch; the rest of it
	// (and every later entry's patch) is not shown.
	PatchCut bool `json:"patch_cut,omitempty"`
	// TooLarge: a side is over SensMaxBytes; not diffed. OldSize, NewSize:
	// the blobs' sizes in bytes (0 for an absent side), when fetched.
	TooLarge bool  `json:"too_large,omitempty"`
	OldSize  int64 `json:"old_size"`
	NewSize  int64 `json:"new_size"`
}

type treeEnt struct {
	Mode, Type, SHA *string
}

// tree is keisi-ship's commit_tree (lines 400-408): the commit's tree SHA,
// then its recursive listing, which must not be truncated.
func (r *Reviewer) tree(ctx context.Context, repo, commit string) (map[string]treeEnt, error) {
	var cm struct {
		Tree *struct {
			SHA *string `json:"sha"`
		} `json:"tree"`
	}
	if err := r.getJSON(ctx, repo, "git/commits/"+commit, &cm); err != nil {
		return nil, refuseErr(CodeCommitUnreadable, err, "cannot read commit %s", commit)
	}
	t := ""
	if cm.Tree != nil {
		t = str(cm.Tree.SHA)
	}
	if !ValidSHA(t) {
		return nil, refuse(CodeCommitUnreadable, "cannot read the tree of commit %s", commit)
	}
	b, err := r.gh.Get(ctx, repo, "git/trees/"+t+"?recursive=1", mediaJSON, MaxJSONBytes)
	if err != nil {
		return nil, refuseErr(CodeCommitUnreadable, err, "cannot list the files of commit %s", commit)
	}
	var tr struct {
		Truncated json.RawMessage `json:"truncated"`
		Tree      *[]struct {
			Path *string         `json:"path"`
			Mode json.RawMessage `json:"mode"`
			Type json.RawMessage `json:"type"`
			SHA  json.RawMessage `json:"sha"`
		} `json:"tree"`
	}
	if err := decode(b, &tr); err != nil {
		return nil, refuseErr(CodeCommitUnreadable, err, "cannot list the files of commit %s", commit)
	}
	if string(tr.Truncated) != "false" {
		return nil, refuse(CodeTreeTruncated, "GitHub truncated the file list of commit %s, so the sensitive files cannot be checked; refusing", commit)
	}
	if tr.Tree == nil {
		// .tree[] on null: jq fails, "cannot compare the file trees".
		return nil, refuse(CodeSensitiveFailed, "cannot compare the file trees")
	}
	m := make(map[string]treeEnt, len(*tr.Tree))
	for _, e := range *tr.Tree {
		mode, ok1 := optString(e.Mode)
		typ, ok2 := optString(e.Type)
		sha, ok3 := optString(e.SHA)
		if !ok1 || !ok2 || !ok3 || e.Path == nil {
			return nil, refuse(CodeSensitiveFailed, "cannot compare the file trees")
		}
		if typ != nil && *typ == "tree" {
			continue
		}
		m[*e.Path] = treeEnt{mode, typ, sha} // from_entries: the last one wins
	}
	return m, nil
}

// optString: a JSON string or null (absent).
func optString(raw json.RawMessage) (*string, bool) {
	if raw == nil || string(raw) == "null" {
		return nil, true
	}
	s, ok := jqString(raw)
	if !ok {
		return nil, false
	}
	return &s, true
}

func eqp(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }

func dash(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

// sensitiveChanges is SENS_JQ (lines 435-449): every path in either tree
// whose entry differs, and which is sensitive or a symlink or submodule on
// either side; in path order (jq's unique: by bytes).
func sensitiveChanges(old, new map[string]treeEnt) []SensitiveEntry {
	paths := make([]string, 0, len(old)+len(new))
	for p := range old {
		paths = append(paths, p)
	}
	for p := range new {
		if _, ok := old[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var out []SensitiveEntry
	for _, p := range paths {
		a, ina := old[p]
		b, inb := new[p]
		if ina && inb && eqp(a.Mode, b.Mode) && eqp(a.Type, b.Type) && eqp(a.SHA, b.SHA) {
			continue
		}
		link := func(e treeEnt, in bool) bool {
			return in && e.Mode != nil && (*e.Mode == "120000" || *e.Mode == "160000")
		}
		if !IsSensitive(p) && !link(a, ina) && !link(b, inb) {
			continue
		}
		var st string
		switch {
		case !ina:
			st = "added"
		case !inb:
			st = "deleted"
		case eqp(a.SHA, b.SHA):
			st = "mode"
		default:
			st = "modified"
		}
		e := SensitiveEntry{Status: st, OldMode: "-", OldType: "-", OldSHA: "-", NewMode: "-", NewType: "-", NewSHA: "-"}
		if ina {
			e.OldMode, e.OldType, e.OldSHA = scrubText(dash(a.Mode)), scrubText(dash(a.Type)), scrubText(dash(a.SHA))
		}
		if inb {
			e.NewMode, e.NewType, e.NewSHA = scrubText(dash(b.Mode)), scrubText(dash(b.Type)), scrubText(dash(b.SHA))
		}
		// `read ... ss_p` drops leading and trailing blanks of the last field.
		e.Path = scrubText(strings.Trim(disp(p), " "))
		out = append(out, e)
	}
	return out
}

// Sensitive is keisi-ship's show_sensitive for two commits (lines 488-525,
// with commit_tree, 400-408): both trees (neither truncated), the changed
// sensitive entries, and the patch of each within keisi-ship's limits. A
// blob that cannot be read is a refusal (fetch_blob dies, line 416).
func (r *Reviewer) Sensitive(ctx context.Context, repo, base, head string) (*SensitiveReport, error) {
	if !ValidSHA(base) || !ValidSHA(head) {
		return nil, refuse(CodeBadSHA, "the sensitive-file check needs two full commit SHAs")
	}
	newT, err := r.tree(ctx, repo, head)
	if err != nil {
		return nil, err
	}
	oldT, err := r.tree(ctx, repo, base)
	if err != nil {
		return nil, err
	}
	return r.sensitiveReport(ctx, repo, oldT, newT)
}

func (r *Reviewer) sensitiveReport(ctx context.Context, repo string, oldT, newT map[string]treeEnt) (*SensitiveReport, error) {
	rep := &SensitiveReport{Entries: sensitiveChanges(oldT, newT)}
	blobs := map[string]blob{}
	lines, large := 0, false
	for i := range rep.Entries {
		e := &rep.Entries[i]
		if i+1 > SensMaxFiles {
			rep.Cut = fmt.Sprintf("more than %d sensitive files changed; only the first %d are shown", SensMaxFiles, SensMaxFiles)
			break
		}
		patch, err := r.patch(ctx, repo, e, blobs)
		if err != nil {
			return nil, err
		}
		e.Shown = true
		if e.TooLarge {
			large = true
		}
		if large && rep.Cut == "" {
			rep.Cut = fmt.Sprintf("a sensitive file is larger than %d bytes and is not shown", SensMaxBytes)
		}
		if lines+len(patch) > SensMaxLines {
			if n := SensMaxLines - lines; n > 0 {
				e.Patch = patch[:n]
			}
			e.PatchCut = true
			rep.Cut = fmt.Sprintf("the sensitive changes run past %d lines; the rest is not shown", SensMaxLines)
			break
		}
		e.Patch = patch
		lines += len(patch)
	}
	return rep, nil
}

type blob struct {
	data []byte
	size int64
}

// patch is keisi-ship's sensitive_patch (lines 460-486) for one entry.
func (r *Reviewer) patch(ctx context.Context, repo string, e *SensitiveEntry, blobs map[string]blob) ([]Text, error) {
	note := func(s string) []Text { return scrubLines([]byte(s+"\n"), "| ", false) }
	if e.OldType == "commit" || e.NewType == "commit" {
		return note(fmt.Sprintf("submodule commit: %s -> %s", e.OldSHA, e.NewSHA)), nil
	}
	var out []Text
	if (e.Status == "modified" || e.Status == "mode") && e.OldMode != e.NewMode {
		out = append(out, note(fmt.Sprintf("file mode: %s -> %s", e.OldMode, e.NewMode))...)
	}
	if e.Status == "mode" {
		return out, nil
	}
	var old, new blob
	var err error
	if e.OldType == "blob" {
		if old, err = r.fetchBlob(ctx, repo, string(e.OldSHA), blobs); err != nil {
			return nil, err
		}
	}
	if e.NewType == "blob" {
		if new, err = r.fetchBlob(ctx, repo, string(e.NewSHA), blobs); err != nil {
			return nil, err
		}
	}
	e.OldSize, e.NewSize = old.size, new.size
	if strings.Contains(string(e.OldMode)+" "+string(e.NewMode), "120000") {
		out = append(out, note("(a symlink; its content is the path it points to)")...)
	}
	if old.size > SensMaxBytes || new.size > SensMaxBytes {
		e.TooLarge = true
		return append(out, note(fmt.Sprintf("TOO LARGE TO SHOW HERE: %d bytes -> %d bytes; read it on GitHub", old.size, new.size))...), nil
	}
	// diff -a -u, without its first two lines; scrub '    | ' wrap (here "| ").
	return append(out, scrubLines(UnifiedDiff(old.data, new.data), "| ", true)...), nil
}

// fetchBlob is keisi-ship's fetch_blob (lines 410-420): the raw blob; any
// failure is a refusal. A blob over SensMaxBytes is counted, not kept.
func (r *Reviewer) fetchBlob(ctx context.Context, repo, sha string, cache map[string]blob) (blob, error) {
	if !ValidSHA(sha) {
		return blob{}, refuse(CodeSensitiveFailed, "bad blob id")
	}
	if b, ok := cache[sha]; ok {
		return b, nil
	}
	data, n, err := r.gh.Count(ctx, repo, "git/blobs/"+sha, mediaRaw, SensMaxBytes+1, MaxBlobCount)
	if err != nil {
		return blob{}, refuseErr(CodeSensitiveFailed, err, "cannot read blob %s", sha)
	}
	if n > SensMaxBytes {
		data = nil
	}
	b := blob{data, n}
	cache[sha] = b
	return b, nil
}
