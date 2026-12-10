package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// ReviewVersion is the Review JSON format's version.
const ReviewVersion = 1

// PlanOptions are a run's choices.
type PlanOptions struct {
	// AllowLarge is keisi-ship's --allow-large: go on when GitHub's
	// comparison is truncated or the sensitive patches are not all shown.
	// The hub has no flags: the caller must set it deliberately (after the
	// operator read the release on GitHub) and show it; the Review records
	// it, and what was not shown, in AllowLarge and NotShown.
	AllowLarge bool
	// MaxDiffLines, if not 0, refuses a full diff of more lines than this
	// (CodeDiffTooLong), counted before it is split: the hub keeps the whole
	// diff, in memory and on disk, where keisi-ship pages it.
	MaxDiffLines int
}

// Review is everything a keisi-ship run shows before its confirmation
// prompt, as data. Plan returns it; treat it as immutable (it is a snapshot
// of what the operator reviewed). It round-trips through JSON (Marshal,
// UnmarshalReview).
//
// Fields of type Text are repo-controlled (or GitHub's text about the repo),
// scrubbed to printable ASCII. The others are written by this package from
// validated words (app, repo, target, tag, SHAs, times) and numbers.
type Review struct {
	Version int    `json:"version"`
	App     string `json:"app"`
	Repo    string `json:"repo"`
	Target  string `json:"target"`
	Tag     string `json:"tag"`
	Commit  string `json:"commit"`
	// Base is the commit the target says is live, its tag and when it was
	// shipped (the server's record): the review starts there, and the
	// deploy's <expect> is this commit.
	Base     string `json:"base"`
	BaseTag  string `json:"base_tag"`
	BaseWhen string `json:"base_when"`
	// Headline is the release commit's author date (10 characters) and
	// message subject (control characters to '?', 100 code points), as
	// keisi-ship's "Commit:" line (line 1186).
	HeadlineDate    Text `json:"headline_date"`
	HeadlineSubject Text `json:"headline_subject"`
	// CompareURL is https://github.com/<repo>/compare/<base>...<commit>.
	CompareURL string      `json:"compare_url"`
	Compare    *Comparison `json:"compare"`
	// RangeTags: other v* tags on the listed commits (information only);
	// RangeTagsListed is false when they could not be listed.
	RangeTags       []string         `json:"range_tags"`
	RangeTagsListed bool             `json:"range_tags_listed"`
	Sensitive       *SensitiveReport `json:"sensitive"`
	Diff            *Diff            `json:"diff"`
	// AllowLarge as given; NotShown is keisi-ship's "Not everything could be
	// shown here" reason (TRUNC and SENS_CUT, line 1218), empty if
	// everything was shown.
	AllowLarge bool   `json:"allow_large"`
	NotShown   string `json:"not_shown,omitempty"`
}

// Plan runs keisi-ship's sequence up to its confirmation prompt (tools/
// keisi-ship lines 968-1234) for app, target and tag, given what the target
// says is live (which the caller asked it, `live <app>`), with the same
// refusals, and those the hub adds: a target that says none or unknown, and
// a comparison that is not "ahead" (identical, diverged, behind), are
// keisi-ship's terminal-only cases, refused with a message saying so; so is
// a full diff GitHub will not give.
//
// The order is keisi-ship's: tag; commit headline; go.mod guard; the
// release's tree; the comparison (status checked here, where keisi-ship
// shows everything and refuses at line 1225); the other tags in range; the
// base's tree; the sensitive files; then the --allow-large refusal; then the
// full diff (fetched only when the operator types d or g in keisi-ship).
func (r *Reviewer) Plan(ctx context.Context, app, target, tag string, live LiveState, o PlanOptions) (*Review, error) {
	a, err := r.cfg.app(app, target)
	if err != nil {
		return nil, err
	}
	if !ValidTag(tag) {
		return nil, refuse(CodeBadTag, "bad tag '%s': expected vYYYY.MM.DD or vYYYY.MM.DD.N (N: 1 to 3 digits)", printableOr(tag))
	}
	if err := live.Validate(); err != nil {
		return nil, err
	}
	switch live.Kind {
	case LiveNone:
		return nil, refuse(CodeLiveNone, "%s has never had %s deployed: a first release needs --first or --base; %s", target, app, terminalOnly)
	case LiveUnknown:
		return nil, refuse(CodeLiveUnknown, "%s has %s live but no record of which commit: that needs --base <sha>; %s", target, app, terminalOnly)
	}
	repo := a.Repo
	rv := &Review{
		Version: ReviewVersion, App: app, Repo: repo, Target: target, Tag: tag,
		Base: live.Commit, BaseTag: live.Tag, BaseWhen: live.When, AllowLarge: o.AllowLarge,
	}

	// 1. resolve the tag once
	sha, err := r.ResolveTag(ctx, repo, tag)
	if err != nil {
		return nil, err
	}
	rv.Commit = sha
	rv.CompareURL = "https://github.com/" + repo + "/compare/" + rv.Base + "..." + sha

	// The "Commit:" line (lines 1186-1188).
	var cm struct {
		Author *struct {
			Date *string `json:"date"`
		} `json:"author"`
		Message *string `json:"message"`
	}
	if err := r.getJSON(ctx, repo, "git/commits/"+sha, &cm); err != nil || cm.Message == nil {
		return nil, refuseErr(CodeCommitUnreadable, err, "cannot read commit %s", sha)
	}
	if cm.Author != nil && cm.Author.Date != nil {
		rv.HeadlineDate = scrubText(jqSlice(*cm.Author.Date, 10))
	}
	rv.HeadlineSubject = scrubText(jqSlice(jqCtl(firstLine(*cm.Message)), 100))

	// The go.mod guards (lines 1190-1198).
	for _, g := range a.GoModGuards {
		if g.Target != target {
			continue
		}
		b, err := r.gh.Get(ctx, repo, "contents/go.mod?ref="+sha, mediaRaw, MaxGoModBytes)
		if err != nil {
			return nil, refuseErr(CodeGoModUnreadable, err, "cannot read %s's go.mod at %s, so cannot rule out %s; refusing %s", app, sha, g.Reason, target)
		}
		if bytes.Contains(b, []byte(g.Contains)) {
			return nil, refuse(CodeGoModGuard, "refusing: %s %s: go.mod requires %s (%s); it does not ship to %s", app, tag, g.Contains, g.Reason, target)
		}
	}

	// 2. what changes
	newT, err := r.tree(ctx, repo, sha)
	if err != nil {
		return nil, err
	}
	cmp, err := r.Compare(ctx, repo, rv.Base, sha)
	if err != nil {
		return nil, err
	}
	if cmp.Status != "ahead" {
		return nil, refuse(CodeNotAhead, "the base %s is not an ancestor of %s, or is the same commit (%s: ahead %d, behind %d); %s",
			rv.Base, sha, cmp.Status, cmp.AheadBy, cmp.BehindBy, terminalOnly)
	}
	rv.Compare = cmp
	rv.RangeTags, rv.RangeTagsListed = r.RangeTags(ctx, repo, tag, cmp)
	oldT, err := r.tree(ctx, repo, rv.Base)
	if err != nil {
		return nil, err
	}
	rv.Sensitive, err = r.sensitiveReport(ctx, repo, oldT, newT)
	if err != nil {
		return nil, err
	}

	// lines 1217-1221
	var parts []string
	if cmp.Truncated != "" {
		parts = append(parts, cmp.Truncated)
	}
	if rv.Sensitive.Cut != "" {
		parts = append(parts, rv.Sensitive.Cut)
	}
	if len(parts) > 0 {
		rv.NotShown = strings.Join(parts, "; ")
		if !o.AllowLarge {
			return nil, refuse(CodeTooLarge, "not everything could be shown here: %s. Refusing a release too large to review here; read it in full on GitHub, then allow large releases", rv.NotShown)
		}
	}

	// The full diff, for the per-file pages.
	rv.Diff, err = r.fullDiff(ctx, repo, rv.Base, sha, o.MaxDiffLines)
	if err != nil {
		return nil, err
	}
	return rv, nil
}

// Marshal is the Review as JSON (what the hub stores on disk).
func (rv *Review) Marshal() ([]byte, error) { return json.Marshal(rv) }

// Fingerprint is the hex SHA-256 of Marshal's output: one value naming
// exactly what was reviewed.
func (rv *Review) Fingerprint() (string, error) {
	b, err := rv.Marshal()
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// UnmarshalReview reads a Review back (strictly: unknown fields, trailing
// data, a wrong version, text outside printable ASCII, a bad SHA, tag or
// name, or a file digest that does not match its lines are refused).
func UnmarshalReview(b []byte) (*Review, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var rv Review
	if err := d.Decode(&rv); err != nil {
		return nil, refuseErr(CodeReviewBad, err, "the stored review does not parse")
	}
	if d.More() {
		return nil, refuse(CodeReviewBad, "the stored review has trailing data")
	}
	if err := rv.check(); err != nil {
		return nil, err
	}
	return &rv, nil
}

func (rv *Review) check() error {
	bad := func(what string) error { return refuse(CodeReviewBad, "the stored review has a bad %s", what) }
	switch {
	case rv.Version != ReviewVersion:
		return bad("version")
	case !appRE.MatchString(rv.App) || !repoRE.MatchString(rv.Repo) || !targetRE.MatchString(rv.Target):
		return bad("app, repo or target")
	case !ValidTag(rv.Tag) || !ValidSHA(rv.Commit) || !ValidSHA(rv.Base) || !ValidTag(rv.BaseTag) || !ValidWhen(rv.BaseWhen):
		return bad("tag, commit or base")
	case rv.Compare == nil || rv.Sensitive == nil || rv.Diff == nil:
		return bad("structure")
	case !printable(rv.CompareURL) || !printable(rv.NotShown):
		return bad("text")
	}
	for _, t := range rv.RangeTags {
		if !ValidTag(t) {
			return bad("range tag")
		}
	}
	for _, e := range rv.Sensitive.Entries {
		if !printable(e.Status) {
			return bad("text")
		}
	}
	if !printable(rv.Sensitive.Cut) || !printable(rv.Compare.Truncated) {
		return bad("text")
	}
	for _, f := range rv.Diff.Files {
		h := sha256.New()
		for _, l := range f.Lines {
			h.Write([]byte(l.Text))
			h.Write([]byte{'\n'})
		}
		if hex.EncodeToString(h.Sum(nil)) != f.Digest || len(f.Lines) != f.LineCount {
			return bad("file digest")
		}
		for _, l := range f.Lines {
			if !validClass(l.Class) {
				return bad("line class")
			}
		}
	}
	for _, l := range rv.Diff.Preamble {
		if !validClass(l.Class) {
			return bad("line class")
		}
	}
	return nil
}

func validClass(c string) bool {
	switch c {
	case "h", "k", "a", "d", "c", "":
		return true
	}
	return false
}
