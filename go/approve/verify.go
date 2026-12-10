package approve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"regexp"
	"time"
)

// Config is the relying party an assertion must be for. On a server it is
// fixed at build time (keisi.shipHub), never taken from a request.
type Config struct {
	RPID                    string // e.g. keisi-hub.taila70b3f.ts.net
	Origin                  string // e.g. https://keisi-hub.taila70b3f.ts.net
	RequireUserVerification bool
}

// Authenticator data flags.
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible: the credential can be synced (a passkey)
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data included (registration only)
	FlagED = 0x80 // extension data included
)

var (
	rpIDRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	originRe = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
)

// Validate checks the configuration's syntax: a lower-case host name for
// rpId, and an https origin with no path, no trailing slash.
func (c Config) Validate() error {
	if !rpIDRe.MatchString(c.RPID) {
		return ErrRPID
	}
	if !originRe.MatchString(c.Origin) {
		return ErrOriginConfig
	}
	return nil
}

// CheckTime checks now <= notAfter <= now + MaxValidity (unix seconds).
func CheckTime(notAfter int64, now time.Time) error {
	t := now.Unix()
	if notAfter < t {
		return ErrExpired
	}
	if notAfter > t+MaxValidity {
		return ErrNotAfterTooFar
	}
	return nil
}

// VerifyRequest is what a server does with an `approved` request, in order:
// the statement is built from the server's own target and the request's
// fields and checked; the time is checked; the assertion is verified over
// the statement's challenge. It returns the enrolled key that signed.
func VerifyRequest(cfg Config, keys []Key, target string, r Request, now time.Time) (Key, error) {
	st := r.Statement(target)
	if err := st.Validate(); err != nil {
		return Key{}, err
	}
	if err := CheckTime(st.NotAfter, now); err != nil {
		return Key{}, err
	}
	return Verify(cfg, keys, st.Challenge(), r.Assertion)
}

// Verify checks a WebAuthn assertion (ES256 only) for challenge, by one of
// keys:
//
//   - the credential id is an enrolled key's;
//   - clientDataJSON is one strict JSON object (ParseClientData) whose type
//     is "webauthn.get", whose challenge is base64url-nopad(challenge)
//     exactly, whose origin is cfg.Origin exactly, and whose crossOrigin,
//     if present, is false;
//   - authenticatorData is at least 37 bytes, starts with SHA-256(rpId),
//     and has UP set (and UV, if cfg.RequireUserVerification); BE and BS
//     clear (a hardware key, not a synced passkey whose private key lives
//     in a cloud account); AT clear (it belongs in registrations); and it is
//     exactly 37 bytes unless ED is set, then longer. Extension data (ED) is
//     accepted and not interpreted: it is covered by the signature, the hub
//     requests no extensions, and nothing here depends on it;
//   - the signature is ASN.1 DER ECDSA P-256 with SHA-256, by that key, over
//     authenticatorData || SHA-256(clientDataJSON); high and low S are both
//     accepted, as WebAuthn allows.
//
// It returns the key that signed. Signature counters are not checked.
func Verify(cfg Config, keys []Key, challenge []byte, a Assertion) (Key, error) {
	if err := cfg.Validate(); err != nil {
		return Key{}, err
	}
	key, ok := lookup(keys, a.CredentialID)
	if !ok {
		return Key{}, ErrUnknownCredential
	}

	cd, err := ParseClientData(a.ClientDataJSON)
	if err != nil {
		return Key{}, err
	}
	if !cd.HasType || cd.Type != "webauthn.get" {
		return Key{}, ErrType
	}
	if !cd.HasChallenge || cd.Challenge != b64.EncodeToString(challenge) {
		return Key{}, ErrChallenge
	}
	if !cd.HasOrigin || cd.Origin != cfg.Origin {
		return Key{}, ErrOrigin
	}
	if cd.HasCrossOrigin && cd.CrossOrigin {
		return Key{}, ErrCrossOrigin
	}

	ad := a.AuthenticatorData
	if len(ad) < 37 {
		return Key{}, ErrAuthDataShort
	}
	rpHash := sha256.Sum256([]byte(cfg.RPID))
	if !bytes.Equal(ad[:32], rpHash[:]) {
		return Key{}, ErrRPIDHash
	}
	flags := ad[32]
	if flags&FlagUP == 0 {
		return Key{}, ErrUserPresence
	}
	if cfg.RequireUserVerification && flags&FlagUV == 0 {
		return Key{}, ErrUserVerification
	}
	if flags&(FlagBE|FlagBS) != 0 {
		return Key{}, ErrBackup
	}
	if flags&FlagAT != 0 {
		return Key{}, ErrAttestedData
	}
	if (flags&FlagED != 0) != (len(ad) > 37) {
		return Key{}, ErrAuthDataLength
	}

	cdHash := sha256.Sum256(a.ClientDataJSON)
	signed := make([]byte, 0, len(ad)+len(cdHash))
	signed = append(append(signed, ad...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(key.PublicKey, digest[:], a.Signature) {
		return Key{}, ErrSignature
	}
	return key, nil
}
