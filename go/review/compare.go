package review

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Comparison is GitHub's compare from a base to a release, as keisi-ship's
// show_changes reads it (COMPARE_JQ, lines 451-458; show_changes, 527-576).
type Comparison struct {
	// Status is GitHub's status: ahead, identical, diverged or behind
	// (scrubbed: it is GitHub's text).
	Status Text `json:"status"`
	// AheadBy, BehindBy: GitHub's counts. CommitsListed, FilesListed: the
	// lengths of the lists it gave. Additions, Deletions: summed over the
	// listed files.
	AheadBy       int      `json:"ahead_by"`
	BehindBy      int      `json:"behind_by"`
	CommitsListed int      `json:"commits_listed"`
	FilesListed   int      `json:"files_listed"`
	Additions     int      `json:"additions"`
	Deletions     int      `json:"deletions"`
	Commits       []Commit `json:"commits"`
	Files         []File   `json:"files"`
	// Truncated is keisi-ship's TRUNC (lines 560-565): why GitHub's listing
	// is not the whole comparison; empty if it is. Without AllowLarge, a
	// non-empty Truncated is a refusal (CodeTooLarge).
	Truncated string `json:"truncated,omitempty"`

	shas []string // every listed commit's full sha (the H lines), for RangeTags
}

// Commit is one "C" line: the first 12 characters of the SHA, the author's
// date (first 10 characters), name (oneline 40) and the first line of the
// message (oneline 100), each then scrubbed.
type Commit struct {
	SHA     Text `json:"sha"`
	Date    Text `json:"date"`
	Author  Text `json:"author"`
	Subject Text `json:"subject"`
}

// File is one "F" line: GitHub's status, the name (disp), the previous name
// for a rename (disp), +/- and whether either name is sensitive.
type File struct {
	Sensitive    bool `json:"sensitive"`
	Status       Text `json:"status"`
	Additions    int  `json:"additions"`
	Deletions    int  `json:"deletions"`
	Name         Text `json:"name"`
	PreviousName Text `json:"previous_name,omitempty"`
	Renamed      bool `json:"renamed"` // previous_filename was present (even if empty)
}

// The compare reply, with every field keisi-ship reads; null where jq
// allows null.
type cmpReply struct {
	Status   json.RawMessage `json:"status"`
	AheadBy  json.RawMessage `json:"ahead_by"`
	BehindBy json.RawMessage `json:"behind_by"`
	Commits  *[]struct {
		SHA    *string `json:"sha"`
		Commit *struct {
			Author *struct {
				Name *string `json:"name"`
				Date *string `json:"date"`
			} `json:"author"`
			Message *string `json:"message"`
		} `json:"commit"`
	} `json:"commits"`
	Files *[]struct {
		Filename         *string         `json:"filename"`
		PreviousFilename *string         `json:"previous_filename"`
		Status           json.RawMessage `json:"status"`
		Additions        json.RawMessage `json:"additions"`
		Deletions        json.RawMessage `json:"deletions"`
	} `json:"files"`
}

var digitsRE = regexp.MustCompile(`^[0-9]+$`)

// count is a JSON number keisi-ship would accept as a count: its text is
// digits only (lines 534-536). keisi-ship also takes "5" (a string); the port
// takes numbers only.
func count(raw json.RawMessage) (int, bool) {
	s := string(raw)
	if !digitsRE.MatchString(s) || len(s) > 15 {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// jqString is a JSON string's value, or "" and false.
func jqString(raw json.RawMessage) (string, bool) {
	var s string
	if raw == nil || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// IsSensitive is keisi-ship's jq def sensitive (lines 428-431), on a path as
// git stores it. jq's $ also matches before a final newline; so does this.
func IsSensitive(path string) bool { return sensitiveRE.MatchString(path) }

var sensitiveRE = regexp.MustCompile(`(?:(?:^|/)(?:go\.mod|go\.sum|go\.work|go\.work\.sum|\.gitmodules|\.gitattributes)\n?$)` +
	`|(?:^(?:server/)?(?:\.github|deploy)(?:/|\n?$))` +
	`|(?:(?:^|/)vendor(?:/|\n?$))`)

// Compare fetches GitHub's comparison base...head (one GET of
// compare/<base>...<head>) and reads it as keisi-ship does. Errors are
// CodeCompareFailed. It does not judge the status; Plan does.
func (r *Reviewer) Compare(ctx context.Context, repo, base, head string) (*Comparison, error) {
	if !ValidSHA(base) || !ValidSHA(head) {
		return nil, refuse(CodeBadSHA, "a compare needs two full 40-character lowercase commit SHAs")
	}
	b, err := r.gh.Get(ctx, repo, "compare/"+base+"..."+head, mediaJSON, MaxJSONBytes)
	if err != nil {
		return nil, refuseErr(CodeCompareFailed, err, "cannot compare %s...%s", base, head)
	}
	c, err := parseCompare(b)
	if err != nil {
		return nil, refuseErr(CodeCompareFailed, err, "unexpected reply comparing %s...%s", base, head)
	}
	return c, nil
}

func parseCompare(b []byte) (*Comparison, error) {
	var rep cmpReply
	if err := decode(b, &rep); err != nil {
		return nil, err
	}
	bad := decodeError("a field keisi-ship reads is missing or of the wrong type")
	c := &Comparison{}
	var ok bool
	// "S \(.status) ...": the status is any JSON value in keisi-ship; here a
	// string (all GitHub sends).
	st, ok := jqString(rep.Status)
	if !ok {
		return nil, bad
	}
	c.Status = scrubText(st)
	if c.AheadBy, ok = count(rep.AheadBy); !ok {
		return nil, bad
	}
	if c.BehindBy, ok = count(rep.BehindBy); !ok {
		return nil, bad
	}
	// .commits[] fails on null in jq.
	if rep.Commits == nil {
		return nil, bad
	}
	for _, cm := range *rep.Commits {
		// .sha[0:12], .commit.author.date[0:10]: null gives "null".
		sha := "null"
		if cm.SHA != nil {
			sha = *cm.SHA
		}
		var name, msg, date *string
		if cm.Commit != nil {
			msg = cm.Commit.Message
			if cm.Commit.Author != nil {
				name, date = cm.Commit.Author.Name, cm.Commit.Author.Date
			}
		}
		// oneline on null is a jq error: unexpected reply.
		if name == nil || msg == nil {
			return nil, bad
		}
		d := "null"
		if date != nil {
			d = jqSlice(*date, 10)
		}
		sha12 := sha
		if cm.SHA != nil {
			sha12 = jqSlice(sha, 12)
		}
		c.Commits = append(c.Commits, Commit{
			SHA:     scrubText(sha12),
			Date:    scrubText(d),
			Author:  scrubText(oneline(*name, 40)),
			Subject: scrubText(oneline(firstLine(*msg), 100)),
		})
		c.shas = append(c.shas, sha)
	}
	c.CommitsListed = len(*rep.Commits)
	if rep.Files != nil {
		for _, f := range *rep.Files {
			if f.Filename == nil {
				return nil, bad // sensitive on null is a jq error
			}
			st, ok := jqString(f.Status)
			if !ok {
				return nil, bad
			}
			add, ok1 := count(f.Additions)
			del, ok2 := count(f.Deletions)
			if !ok1 || !ok2 {
				return nil, bad
			}
			prev := str(f.PreviousFilename)
			c.Files = append(c.Files, File{
				Sensitive:    IsSensitive(*f.Filename) || IsSensitive(prev),
				Status:       scrubText(st),
				Additions:    add,
				Deletions:    del,
				Name:         scrubText(disp(*f.Filename)),
				PreviousName: scrubText(disp(prev)),
				Renamed:      f.PreviousFilename != nil,
			})
			c.Additions += add
			c.Deletions += del
		}
		c.FilesListed = len(*rep.Files)
	}
	// lines 560-565
	if c.FilesListed >= CompareMaxFiles {
		c.Truncated = fmt.Sprintf("GitHub lists at most 300 changed files and this comparison has %d", c.FilesListed)
	}
	if c.CommitsListed < c.AheadBy {
		if c.Truncated != "" {
			c.Truncated += "; "
		}
		c.Truncated += fmt.Sprintf("GitHub listed only %d of %d commits", c.CommitsListed, c.AheadBy)
	}
	return c, nil
}

// tagRE is keisi-ship's TAG_RE (line 192) as jq runs it ($ also before a
// final newline).
var tagRE = regexp.MustCompile(`^v[0-9]{4}[.][0-9]{2}[.][0-9]{2}(?:[.][0-9]{1,3})?\n?$`)

// RangeTags is keisi-ship's show_range_tags (lines 578-603): the other v*
// tags on the commits the comparison listed, for information only (anyone
// with push access can create, move or delete tags). ok is false when the
// tags cannot be listed ("(could not list tags)"), which is not a refusal.
//
// Unlike keisi-ship, which reads one page of git/matching-refs/tags/v, every
// page is read (ListTagRefs).
func (r *Reviewer) RangeTags(ctx context.Context, repo, releaseTag string, c *Comparison) (tags []string, ok bool) {
	raws, err := ListTagRefs(ctx, r.gh, repo)
	if err != nil {
		return nil, false
	}
	type refEnt struct {
		Ref    *string `json:"ref"`
		Object *struct {
			Type json.RawMessage `json:"type"`
			SHA  json.RawMessage `json:"sha"`
		} `json:"object"`
	}
	refs := make([]refEnt, len(raws))
	for i, raw := range raws {
		if decode(raw, &refs[i]) != nil {
			return nil, false
		}
	}
	type ent struct{ line, t, typ, sha string }
	var list []ent
	for _, x := range refs {
		// (.ref | ltrimstr("refs/tags/")) as $t | select($t | test($re)):
		// test on null is a jq error, so the listing fails.
		if x.Ref == nil {
			return nil, false
		}
		t := strings.TrimPrefix(*x.Ref, "refs/tags/")
		if !tagRE.MatchString(t) {
			continue
		}
		var typ, sha string
		if x.Object != nil {
			typ = jqInterp(x.Object.Type)
			sha = jqInterp(x.Object.SHA)
		} else {
			typ, sha = "null", "null"
		}
		list = append(list, ent{t + " " + typ + " " + sha, t, typ, sha})
	}
	// sort -r, in the C locale.
	sort.Slice(list, func(i, j int) bool { return list[i].line > list[j].line })
	inRange := func(s string) bool { return slices.Contains(c.shas, s) }
	deref := 0
	for _, e := range list {
		if e.t == "" || e.t == releaseTag || strings.Contains(e.t, "\n") {
			continue
		}
		sha := e.sha
		if e.typ == "tag" {
			deref++
			if deref > 30 || !ValidSHA(sha) {
				continue
			}
			var obj refReply
			if r.getJSON(ctx, repo, "git/tags/"+sha, &obj) != nil || str(obj.Object.Type) != "commit" {
				continue
			}
			sha = str(obj.Object.SHA)
		}
		if !ValidSHA(sha) {
			continue
		}
		if inRange(sha) {
			tags = append(tags, e.t)
		}
	}
	return tags, true
}

// CompareMaxFiles is the most files GitHub's comparison lists: a list this
// long may be cut.
const CompareMaxFiles = 300

// Tag listing pages: TagPageSize refs a page, at most TagMaxPages pages.
const (
	TagPageSize = 100
	TagMaxPages = 50
)

// ListTagRefs is every entry of git/matching-refs/tags/v, page by page
// (per_page=TagPageSize&page=1, 2, ...), each entry as GitHub sent it. It
// stops at a page shorter than TagPageSize, or one that adds no entry not
// already seen (an API that ignores the page number); more than TagMaxPages
// pages is an error, as is any page that fails or is not a JSON array. It
// builds each page's URL itself: it follows no URL GitHub sends.
func ListTagRefs(ctx context.Context, gh GitHub, repo string) ([]json.RawMessage, error) {
	var all []json.RawMessage
	seen := map[string]bool{}
	for page := 1; page <= TagMaxPages; page++ {
		rel := "git/matching-refs/tags/v?per_page=" + strconv.Itoa(TagPageSize) + "&page=" + strconv.Itoa(page)
		b, err := gh.Get(ctx, repo, rel, mediaJSON, MaxJSONBytes)
		if err != nil {
			return nil, err
		}
		var items []json.RawMessage
		if err := decode(b, &items); err != nil || items == nil {
			return nil, decodeError("the tag listing is not a JSON array")
		}
		fresh := 0
		for _, it := range items {
			if k := string(it); !seen[k] {
				seen[k] = true
				all = append(all, it)
				fresh++
			}
		}
		if len(items) < TagPageSize || fresh == 0 {
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than %d pages of tags", TagMaxPages)
}

// jqInterp is "\(.)" of a JSON value that is a string or null (what GitHub
// sends for these fields); anything else is shown as its JSON text.
func jqInterp(raw json.RawMessage) string {
	if raw == nil || string(raw) == "null" {
		return "null"
	}
	if s, ok := jqString(raw); ok {
		return s
	}
	return string(raw)
}
