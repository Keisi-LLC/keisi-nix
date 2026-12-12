// Package safe holds the only kinds of value a keisi-hub page that carries a
// script may show: words that passed a strict syntax check (app and target
// names, tags, commits, hashes, ids, key names, base64url) and times. Each
// type is a struct with an unexported field, so a value can only be made by
// its constructor, which checks the syntax; a review.Text, a server's reply
// or any other string cannot become one by a type conversion.
//
// The syntax is that of package approve (and keisi-ship): every value here
// is printable ASCII without '<', '>', '&', quotes or spaces, so it is inert
// in HTML text and attributes even before html/template escapes it. The one
// exception is Built: text this package itself joins from such values and
// fixed words (a statement, a keys-file line, a Nix entry), which holds
// spaces and, for Nix, quotes and braces, but nothing else.
//
// The same types are the only strings in the hub's JSON answers to its
// scripts: each marshals as its string (MarshalText).
package safe

import (
	"errors"
	"regexp"
	"strconv"
	"time"
)

var (
	appRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	targetRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tagRe    = regexp.MustCompile(`^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]{1,3})?$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hashRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	tokenRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyRe    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	b64Re    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	codeRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	labelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// ErrSyntax is returned by every constructor for a value that does not
// match its pattern.
var ErrSyntax = errors.New("safe: value does not match its syntax")

func check(re *regexp.Regexp, s string) error {
	if !re.MatchString(s) {
		return ErrSyntax
	}
	return nil
}

// App is an app name: [a-z][a-z0-9-]{0,31}.
type App struct{ s string }

// ParseApp checks an app name.
func ParseApp(s string) (App, error) {
	if err := check(appRe, s); err != nil {
		return App{}, err
	}
	return App{s}, nil
}

func (v App) String() string { return v.s }

// Target is a server's networking.hostName.
type Target struct{ s string }

// ParseTarget checks a target name.
func ParseTarget(s string) (Target, error) {
	if err := check(targetRe, s); err != nil {
		return Target{}, err
	}
	return Target{s}, nil
}

func (v Target) String() string { return v.s }

// Tag is a release tag: vYYYY.MM.DD or vYYYY.MM.DD.N.
type Tag struct{ s string }

// ParseTag checks a tag.
func ParseTag(s string) (Tag, error) {
	if err := check(tagRe, s); err != nil {
		return Tag{}, err
	}
	return Tag{s}, nil
}

func (v Tag) String() string { return v.s }

// IsZero reports whether the tag is unset.
func (v Tag) IsZero() bool { return v.s == "" }

// Commit is a git commit: 40 lowercase hex.
type Commit struct{ s string }

// ParseCommit checks a commit.
func ParseCommit(s string) (Commit, error) {
	if err := check(commitRe, s); err != nil {
		return Commit{}, err
	}
	return Commit{s}, nil
}

func (v Commit) String() string { return v.s }

// Short is the first 12 characters, as keisi-ship shows commits.
func (v Commit) Short() string {
	if len(v.s) < 12 {
		return v.s
	}
	return v.s[:12]
}

// IsZero reports whether the commit is unset.
func (v Commit) IsZero() bool { return v.s == "" }

// Hash is a SHA-256: 64 lowercase hex.
type Hash struct{ s string }

// ParseHash checks a hash.
func ParseHash(s string) (Hash, error) {
	if err := check(hashRe, s); err != nil {
		return Hash{}, err
	}
	return Hash{s}, nil
}

func (v Hash) String() string { return v.s }

// ID is an id the hub made: 32 lowercase hex (16 random bytes).
type ID struct{ s string }

// ParseID checks an id.
func ParseID(s string) (ID, error) {
	if err := check(idRe, s); err != nil {
		return ID{}, err
	}
	return ID{s}, nil
}

func (v ID) String() string { return v.s }

// Nonce is a server-issued approval nonce: 32 lowercase hex.
type Nonce struct{ s string }

// ParseNonce checks a nonce.
func ParseNonce(s string) (Nonce, error) {
	if err := check(idRe, s); err != nil {
		return Nonce{}, err
	}
	return Nonce{s}, nil
}

func (v Nonce) String() string { return v.s }

// Token is a CSRF token the hub made: 64 lowercase hex.
type Token struct{ s string }

// ParseToken checks a token.
func ParseToken(s string) (Token, error) {
	if err := check(tokenRe, s); err != nil {
		return Token{}, err
	}
	return Token{s}, nil
}

func (v Token) String() string { return v.s }

// KeyName is an enrolled key's name: [a-z0-9-]{1,32}.
type KeyName struct{ s string }

// ParseKeyName checks a key name.
func ParseKeyName(s string) (KeyName, error) {
	if err := check(keyRe, s); err != nil {
		return KeyName{}, err
	}
	return KeyName{s}, nil
}

func (v KeyName) String() string { return v.s }

// Label is a link's name on the dashboard ("AppShelf"):
// [A-Za-z0-9][A-Za-z0-9._-]{0,31}.
type Label struct{ s string }

// ParseLabel checks a label.
func ParseLabel(s string) (Label, error) {
	if err := check(labelRe, s); err != nil {
		return Label{}, err
	}
	return Label{s}, nil
}

func (v Label) String() string { return v.s }

// B64 is base64url without padding (a credential id, a challenge, a public
// key), at most 4096 characters.
type B64 struct{ s string }

// ParseB64 checks base64url text.
func ParseB64(s string) (B64, error) {
	if len(s) > 4096 {
		return B64{}, ErrSyntax
	}
	if err := check(b64Re, s); err != nil {
		return B64{}, err
	}
	return B64{s}, nil
}

func (v B64) String() string { return v.s }

// Host is a lower-case DNS name (the WebAuthn rpId).
type Host struct{ s string }

// ParseHost checks a host name.
func ParseHost(s string) (Host, error) {
	if len(s) > 253 {
		return Host{}, ErrSyntax
	}
	if err := check(hostRe, s); err != nil {
		return Host{}, err
	}
	return Host{s}, nil
}

func (v Host) String() string { return v.s }

// Time is an instant, shown in UTC to the minute.
type Time struct{ t time.Time }

// At wraps a time.
func At(t time.Time) Time { return Time{t.UTC()} }

// IsZero reports whether the time is unset.
func (v Time) IsZero() bool { return v.t.IsZero() }

// Unix is the time in unix seconds.
func (v Time) Unix() int64 { return v.t.Unix() }

func (v Time) String() string {
	if v.t.IsZero() {
		return "never"
	}
	return v.t.Format("2006-01-02 15:04 UTC")
}

// Seconds is the time to the second, for expiries.
func (v Time) Seconds() string {
	if v.t.IsZero() {
		return "never"
	}
	return v.t.Format("2006-01-02 15:04:05 UTC")
}

// Day is the day alone, without a year: "3 Dec".
func (v Time) Day() string {
	if v.t.IsZero() {
		return "never"
	}
	return v.t.Format("2 Jan")
}

// Ago is roughly how long before now t was: "2 h ago".
func Ago(t Time, now time.Time) Built {
	switch d := now.Sub(t.t); {
	case t.IsZero():
		return Built{"never"}
	case d < time.Hour:
		return Built{"less than 1 h ago"}
	case d < 48*time.Hour:
		return Built{Num(int64(d/time.Hour)) + " h ago"}
	default:
		return Built{Num(int64(d/(24*time.Hour))) + " days ago"}
	}
}

// Num formats an integer (for templates that want a string).
func Num(n int64) string { return strconv.FormatInt(n, 10) }

// Code is a fixed code word in an answer to a script ("rate", "superseded"):
// [a-z][a-z0-9-]{0,31}.
type Code struct{ s string }

// ParseCode checks a code word.
func ParseCode(s string) (Code, error) {
	if err := check(codeRe, s); err != nil {
		return Code{}, err
	}
	return Code{s}, nil
}

func (v Code) String() string { return v.s }

// Built is text joined here from values of this package's types, numbers
// and fixed words; nothing else can make one.
type Built struct{ s string }

func (v Built) String() string { return v.s }

// LoginStatement is "keisi-hub-login-v1 <r>": what a login challenge is the
// SHA-256 of.
func LoginStatement(r Token) Built { return Built{"keisi-hub-login-v1 " + r.s} }

// ApprovalStatement is package approve's statement:
// "keisi-approve-v1 <target> <app> <sha256> <commit> <tag> <expect>
// <notafter> <nonce>".
func ApprovalStatement(target Target, app App, sha Hash, commit Commit, tag Tag, expect Commit, notAfter int64, nonce Nonce) Built {
	return Built{"keisi-approve-v1 " + target.s + " " + app.s + " " + sha.s + " " + commit.s + " " + tag.s + " " + expect.s + " " +
		strconv.FormatInt(notAfter, 10) + " " + nonce.s}
}

// KeysFileLine is an enrolled-keys line, "<name> <credentialId> <publicKey>"
// (package approve's format, without the newline).
func KeysFileLine(name KeyName, credentialID, publicKey B64) Built {
	return Built{name.s + " " + credentialID.s + " " + publicKey.s}
}

// NixKeyEntry is the same key as an entry of services.keisi-hub.approvalKeys
// and keisi.shipHub.approvalKeys.
func NixKeyEntry(name KeyName, credentialID, publicKey B64) Built {
	return Built{`{ name = "` + name.s + `"; credentialId = "` + credentialID.s + `"; publicKey = "` + publicKey.s + `"; }`}
}

// MarshalText: in JSON each value is its string.
func (v App) MarshalText() ([]byte, error)     { return []byte(v.s), nil }
func (v Target) MarshalText() ([]byte, error)  { return []byte(v.s), nil }
func (v Tag) MarshalText() ([]byte, error)     { return []byte(v.s), nil }
func (v Commit) MarshalText() ([]byte, error)  { return []byte(v.s), nil }
func (v Hash) MarshalText() ([]byte, error)    { return []byte(v.s), nil }
func (v ID) MarshalText() ([]byte, error)      { return []byte(v.s), nil }
func (v Nonce) MarshalText() ([]byte, error)   { return []byte(v.s), nil }
func (v Token) MarshalText() ([]byte, error)   { return []byte(v.s), nil }
func (v KeyName) MarshalText() ([]byte, error) { return []byte(v.s), nil }
func (v Label) MarshalText() ([]byte, error)   { return []byte(v.s), nil }
func (v B64) MarshalText() ([]byte, error)     { return []byte(v.s), nil }
func (v Host) MarshalText() ([]byte, error)    { return []byte(v.s), nil }
func (v Code) MarshalText() ([]byte, error)    { return []byte(v.s), nil }
func (v Built) MarshalText() ([]byte, error)   { return []byte(v.s), nil }
func (v Time) MarshalText() ([]byte, error)    { return []byte(v.t.Format(time.RFC3339)), nil }
