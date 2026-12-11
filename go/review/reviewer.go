package review

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
)

// GitHub is what the review needs from a GitHub client; *github.Client
// (keisi.dev/keisi-nix/go/github) implements it. repo is "Owner/Name", rel a
// path below /repos/<repo>/ (with any query), accept a media type ("" for
// application/vnd.github+json).
type GitHub interface {
	// Get returns the body of a 2xx reply of at most max bytes.
	Get(ctx context.Context, repo, rel, accept string, max int64) ([]byte, error)
	// Count reads the whole body, at most max bytes, keeps its first keep
	// bytes and returns them and the body's size.
	Count(ctx context.Context, repo, rel, accept string, keep, max int64) ([]byte, int64, error)
	// Download writes the body (following GitHub's redirect to artifact
	// storage) to w, at most max bytes.
	Download(ctx context.Context, repo, rel string, w io.Writer, max int64) (int64, error)
}

// Media types keisi-ship asks for.
const (
	mediaJSON = "application/vnd.github+json"
	mediaRaw  = "application/vnd.github.raw+json"
	mediaDiff = "application/vnd.github.diff"
)

// Limits. The first five are keisi-ship's (tools/keisi-ship lines 92-97); the
// others cap what keisi-ship's curl calls leave uncapped.
const (
	SensMaxFiles  = 60       // SENS_MAX_FILES: sensitive files whose patch is shown
	SensMaxLines  = 4000     // SENS_MAX_LINES: patch lines shown for them, in all
	SensMaxBytes  = 1048576  // SENS_MAX_BYTES: a larger sensitive file is not diffed
	DiffMaxBytes  = 16777216 // DIFF_MAX_BYTES: a larger full diff is not shown
	PageMaxLines  = 200000   // PAGE_MAX_LINES: keisi-ship makes no page past this (the hub refuses past it: PlanOptions.MaxDiffLines)
	MaxJSONBytes  = 64 << 20 // any API reply
	MaxBlobCount  = 256 << 20
	MaxGoModBytes = 16 << 20
)

// Options are the Reviewer's tunables; zero values take the defaults.
type Options struct {
	// MaxArtifactZip caps the artifact download (default 512 MiB).
	MaxArtifactZip int64
	// MaxBinary caps the unzipped <app>.bin (default 512 MiB, what the
	// servers' keisi-receive accepts: tools/README.md, "over 512 MiB").
	MaxBinary int64
}

// Reviewer runs keisi-ship's review against GitHub for the apps in a
// Config. It holds no mutable state; it is safe for concurrent use.
type Reviewer struct {
	gh   GitHub
	cfg  Config
	opts Options
}

// New makes a Reviewer.
func New(gh GitHub, cfg Config, opts Options) (*Reviewer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.MaxArtifactZip <= 0 {
		opts.MaxArtifactZip = 512 << 20
	}
	if opts.MaxBinary <= 0 {
		opts.MaxBinary = 512 << 20
	}
	// A copy, so the caller cannot change it afterwards.
	c := Config{Apps: make(map[string]App, len(cfg.Apps))}
	for k, a := range cfg.Apps {
		a.Targets = append([]string(nil), a.Targets...)
		a.GoModGuards = append([]GoModGuard(nil), a.GoModGuards...)
		c.Apps[k] = a
	}
	return &Reviewer{gh: gh, cfg: c, opts: opts}, nil
}

// getJSON GETs and decodes a JSON reply.
func (r *Reviewer) getJSON(ctx context.Context, repo, rel string, v any) error {
	b, err := r.gh.Get(ctx, repo, rel, mediaJSON, MaxJSONBytes)
	if err != nil {
		return err
	}
	return decode(b, v)
}

// decode is json.Unmarshal that also refuses trailing data (jq would read
// a second value as a second input).
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errTrailing
	}
	return nil
}

type decodeError string

func (e decodeError) Error() string { return string(e) }

const errTrailing = decodeError("trailing data after the JSON value")

// ---- tags ---------------------------------------------------------------------

type refReply struct {
	Ref    *string `json:"ref"`
	Object struct {
		Type *string `json:"type"`
		SHA  *string `json:"sha"`
	} `json:"object"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// ResolveTag is keisi-ship's resolve_tag (lines 375-398): the commit a tag
// points at. GET git/ref/tags/<tag>; its ref must be refs/tags/<tag>; while
// the object is an annotated tag (at most 5 deep), GET git/tags/<sha>; the
// end must be a commit with a valid SHA.
func (r *Reviewer) ResolveTag(ctx context.Context, repo, tag string) (string, error) {
	if !ValidTag(tag) {
		return "", refuse(CodeBadTag, "bad tag '%s': expected vYYYY.MM.DD or vYYYY.MM.DD.N (N: 1 to 3 digits)", printableOr(tag))
	}
	var ref refReply
	if err := r.getJSON(ctx, repo, "git/ref/tags/"+tag, &ref); err != nil {
		return "", refuseErr(CodeTagUnresolvable, err, "cannot resolve tag %s in %s", tag, repo)
	}
	if str(ref.Ref) != "refs/tags/"+tag {
		return "", refuse(CodeTagUnresolvable, "GitHub returned a different ref for tag %s", tag)
	}
	typ, sha := str(ref.Object.Type), str(ref.Object.SHA)
	for depth := 0; typ == "tag"; {
		depth++
		if depth > 5 {
			return "", refuse(CodeTagUnresolvable, "tag %s: too many nested annotated tags", tag)
		}
		if !ValidSHA(sha) {
			return "", refuse(CodeTagUnresolvable, "tag %s: bad tag object id", tag)
		}
		var obj refReply
		if err := r.getJSON(ctx, repo, "git/tags/"+sha, &obj); err != nil {
			return "", refuseErr(CodeTagUnresolvable, err, "cannot read annotated tag %s", tag)
		}
		typ, sha = str(obj.Object.Type), str(obj.Object.SHA)
	}
	if typ != "commit" {
		return "", refuse(CodeTagNotCommit, "tag %s does not point at a commit", tag)
	}
	if !ValidSHA(sha) {
		return "", refuse(CodeTagUnresolvable, "tag %s: bad commit id", tag)
	}
	return sha, nil
}

// RecheckTag is keisi-ship's step 4 (lines 1238-1239): the tag must still
// resolve to want.
func (r *Reviewer) RecheckTag(ctx context.Context, repo, tag, want string) error {
	got, err := r.ResolveTag(ctx, repo, tag)
	if err != nil {
		return err
	}
	if got != want {
		return refuse(CodeTagMoved, "tag %s moved while you were reading: was %s, now %s; nothing shipped", tag, want, got)
	}
	return nil
}
