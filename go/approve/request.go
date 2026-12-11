// Package approve is the server side of keisi-hub approvals (protocol
// version 1): the statement an enrolled WebAuthn key signs, the request the
// hub sends a server, the enrolled keys file, and the verification of an
// assertion. It does no I/O beyond reading the key file (LoadKeys), and it
// takes the time as an argument.
//
// The request, as sent to the server's shiphub user (one line, ASCII,
// single spaces, at most 4096 bytes):
//
//	approved <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>
//
// The statement the key signs:
//
//	keisi-approve-v1 <target> <app> <sha256> <commit> <tag> <expect> <notafter> <nonce>
//
// and the WebAuthn challenge is SHA-256(statement). <nonce> is issued by the
// server (`nonce <app>`) and consumed by it, once; this package only checks
// its syntax and that the signature covers it.
package approve

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// Field syntax, shared with the shell scripts (keisi-ship-state.sh,
// keisi-receive-hub.sh, keisi-hub-deploy.sh), which use the same patterns.
var (
	appRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	tagRe    = regexp.MustCompile(`^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]{1,3})?$`)
	// Ten digits, no leading zero: one spelling per value, so the statement
	// rebuilt from the parsed number is the text that was signed.
	notAfterRe = regexp.MustCompile(`^[1-9][0-9]{9}$`)
	nonceRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	b64urlRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// A host name label sequence, lower case: networking.hostName.
	targetRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	keyName  = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// Length caps, in base64url characters.
const (
	MaxCredentialIDChars = 1024
	MaxAuthDataChars     = 1024
	MaxClientDataChars   = 2048
	MaxSignatureChars    = 256
	MaxRequestBytes      = 4096
	// MaxValidity is how far ahead of now an approval's notafter may be.
	MaxValidity = 900
)

// StatementPrefix starts every version 1 statement.
const StatementPrefix = "keisi-approve-v1"

// RequestVerb is the first word of a deploy request.
const RequestVerb = "approved"

var b64 = base64.RawURLEncoding.Strict()

// Statement is what an approval key signs: which binary may go live where,
// on top of which live commit, until when.
type Statement struct {
	Target   string // the server's networking.hostName
	App      string
	SHA256   string // of the binary, 64 lowercase hex
	Commit   string // 40 lowercase hex
	Tag      string // vYYYY.MM.DD or vYYYY.MM.DD.N
	Expect   string // the live commit it replaces, 40 lowercase hex
	NotAfter int64  // unix seconds, 10 digits, no leading zero
	Nonce    string // issued by the server for this app, 32 lowercase hex
}

// ValidTarget reports whether t is a valid statement target: a lower-case
// host name label (networking.hostName).
func ValidTarget(t string) bool { return targetRe.MatchString(t) }

// Validate checks every field's syntax.
func (s Statement) Validate() error {
	switch {
	case !targetRe.MatchString(s.Target):
		return ErrTarget
	case !appRe.MatchString(s.App):
		return ErrApp
	case !sha256Re.MatchString(s.SHA256):
		return ErrSHA256
	case !commitRe.MatchString(s.Commit):
		return ErrCommit
	case !tagRe.MatchString(s.Tag):
		return ErrTag
	case !commitRe.MatchString(s.Expect):
		return ErrExpect
	case !notAfterRe.MatchString(strconv.FormatInt(s.NotAfter, 10)):
		return ErrNotAfter
	case !nonceRe.MatchString(s.Nonce):
		return ErrNonce
	}
	return nil
}

// String is the signed text: ASCII, single spaces, no newline. Only
// meaningful for a statement that passes Validate.
func (s Statement) String() string {
	return strings.Join([]string{
		StatementPrefix, s.Target, s.App, s.SHA256, s.Commit, s.Tag, s.Expect,
		strconv.FormatInt(s.NotAfter, 10), s.Nonce,
	}, " ")
}

// Challenge is the WebAuthn challenge for the statement: SHA-256 of its text.
func (s Statement) Challenge() []byte {
	sum := sha256.Sum256([]byte(s.String()))
	return sum[:]
}

// Assertion is a WebAuthn assertion, decoded.
type Assertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte // exactly as the browser produced it
	Signature         []byte // ASN.1 DER ECDSA
}

// Request is a parsed `approved ...` request: the statement without its
// target (the server supplies its own) and the assertion.
type Request struct {
	App, SHA256, Commit, Tag, Expect string
	NotAfter                         int64
	Nonce                            string
	Assertion                        Assertion
}

// Statement is the statement this request claims approval for, on target.
func (r Request) Statement(target string) Statement {
	return Statement{
		Target: target, App: r.App, SHA256: r.SHA256, Commit: r.Commit,
		Tag: r.Tag, Expect: r.Expect, NotAfter: r.NotAfter, Nonce: r.Nonce,
	}
}

// Fields is the request's eleven words after "approved", in order.
func (r Request) Fields() []string {
	return []string{
		r.App, r.SHA256, r.Commit, r.Tag, r.Expect,
		strconv.FormatInt(r.NotAfter, 10), r.Nonce,
		b64.EncodeToString(r.Assertion.CredentialID),
		b64.EncodeToString(r.Assertion.AuthenticatorData),
		b64.EncodeToString(r.Assertion.ClientDataJSON),
		b64.EncodeToString(r.Assertion.Signature),
	}
}

// Line is the request as the hub sends it (SSH_ORIGINAL_COMMAND).
func (r Request) Line() string {
	return RequestVerb + " " + strings.Join(r.Fields(), " ")
}

// ParseRequest parses a whole request line: "approved" and eleven fields,
// single spaces, at most MaxRequestBytes bytes.
func ParseRequest(line string) (Request, error) {
	if len(line) > MaxRequestBytes {
		return Request{}, ErrRequestTooLong
	}
	words := strings.Split(line, " ")
	if len(words) != 12 || words[0] != RequestVerb {
		return Request{}, ErrRequestSyntax
	}
	return ParseFields(words[1:])
}

// ParseFields parses the eleven fields after "approved", checking each one's
// syntax and length and decoding the base64url ones (without padding,
// canonical). It accepts nothing else: an empty field, a space or any other
// byte outside a field's alphabet is an error.
func ParseFields(f []string) (Request, error) {
	var r Request
	if len(f) != 11 {
		return r, ErrRequestSyntax
	}
	r.App, r.SHA256, r.Commit, r.Tag, r.Expect = f[0], f[1], f[2], f[3], f[4]
	switch {
	case !appRe.MatchString(r.App):
		return Request{}, ErrApp
	case !sha256Re.MatchString(r.SHA256):
		return Request{}, ErrSHA256
	case !commitRe.MatchString(r.Commit):
		return Request{}, ErrCommit
	case !tagRe.MatchString(r.Tag):
		return Request{}, ErrTag
	case !commitRe.MatchString(r.Expect):
		return Request{}, ErrExpect
	case !notAfterRe.MatchString(f[5]):
		return Request{}, ErrNotAfter
	}
	n, err := strconv.ParseInt(f[5], 10, 64)
	if err != nil { // cannot happen for 10 digits; kept for safety
		return Request{}, ErrNotAfter
	}
	r.NotAfter = n
	if !nonceRe.MatchString(f[6]) {
		return Request{}, ErrNonce
	}
	r.Nonce = f[6]
	a, err := ParseAssertion(f[7], f[8], f[9], f[10])
	if err != nil {
		return Request{}, err
	}
	r.Assertion = a
	return r, nil
}

// ParseAssertion decodes an assertion's four base64url fields (credential
// id, authenticatorData, clientDataJSON, signature) with exactly the checks
// ParseFields applies to them: alphabet, length caps, no padding, canonical.
// keisi-hub uses it for the assertions its pages post.
func ParseAssertion(credID, authData, clientData, sig string) (Assertion, error) {
	var a Assertion
	var err error
	if a.CredentialID, err = decodeField(credID, MaxCredentialIDChars); err != nil {
		return Assertion{}, ErrCredentialID
	}
	if a.AuthenticatorData, err = decodeField(authData, MaxAuthDataChars); err != nil {
		return Assertion{}, ErrAuthDataEncoding
	}
	if a.ClientDataJSON, err = decodeField(clientData, MaxClientDataChars); err != nil {
		return Assertion{}, ErrClientDataEnc
	}
	if a.Signature, err = decodeField(sig, MaxSignatureChars); err != nil {
		return Assertion{}, ErrSignatureEnc
	}
	return a, nil
}

// decodeField decodes one base64url field: non-empty, at most max
// characters, alphabet [A-Za-z0-9_-] only (no padding, no whitespace, which
// the decoder alone would skip), canonical (unused bits zero).
func decodeField(s string, max int) ([]byte, error) {
	if len(s) == 0 || len(s) > max || !b64urlRe.MatchString(s) {
		return nil, ErrRequestSyntax
	}
	b, err := b64.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, ErrRequestSyntax
	}
	return b, nil
}

// EncodeB64 encodes b as base64url without padding, the encoding of every
// binary field in requests and in the key file.
func EncodeB64(b []byte) string { return b64.EncodeToString(b) }
