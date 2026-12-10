package approve

import "errors"

// Every error this package returns is one of the values below, possibly
// wrapped with fmt.Errorf("...: %w") (key file errors carry their line
// number). Each value wraps exactly one of three categories, so a caller
// can tell them apart with errors.Is:
//
//	ErrMalformed  the request (or statement) is not well formed: exit 2
//	ErrInvalid    well formed, but not a valid, current approval: exit 77
//	ErrConfig     the server's own configuration is wrong (key file, rpId,
//	              origin, target): nothing can be approved until it is fixed
//
// The messages say which check failed and nothing else. Keys are public, so
// naming the check helps no forger; the messages never echo request bytes.
var (
	ErrMalformed = errors.New("malformed")
	ErrInvalid   = errors.New("invalid")
	ErrConfig    = errors.New("configuration")
)

type checkError struct {
	category error
	msg      string
}

func (e *checkError) Error() string { return e.msg }
func (e *checkError) Unwrap() error { return e.category }

func malformed(msg string) error { return &checkError{ErrMalformed, msg} }
func invalid(msg string) error   { return &checkError{ErrInvalid, msg} }
func config(msg string) error    { return &checkError{ErrConfig, msg} }

// Malformed request or statement fields.
var (
	ErrRequestSyntax    = malformed("malformed request")
	ErrRequestTooLong   = malformed("request longer than 4096 bytes")
	ErrApp              = malformed("bad app name")
	ErrSHA256           = malformed("bad sha256")
	ErrCommit           = malformed("bad commit")
	ErrTag              = malformed("bad tag")
	ErrExpect           = malformed("bad expect: a hub deploy expects a commit (none and unknown are terminal only)")
	ErrNotAfter         = malformed("bad notafter")
	ErrNonce            = malformed("bad nonce")
	ErrTarget           = malformed("bad target")
	ErrCredentialID     = malformed("bad credential id encoding")
	ErrAuthDataEncoding = malformed("bad authenticator data encoding")
	ErrClientDataEnc    = malformed("bad client data encoding")
	ErrSignatureEnc     = malformed("bad signature encoding")
)

// Well-formed requests that are not a valid, current approval.
var (
	ErrExpired             = invalid("approval expired")
	ErrNotAfterTooFar      = invalid("approval expiry more than 900 seconds ahead")
	ErrUnknownCredential   = invalid("credential id is not an enrolled key")
	ErrClientDataJSON      = invalid("client data is not a single JSON object")
	ErrClientDataDuplicate = invalid("client data has a duplicate member")
	ErrClientDataMember    = invalid("client data member has the wrong JSON type")
	ErrType                = invalid("client data type is not webauthn.get")
	ErrChallenge           = invalid("challenge does not match the statement")
	ErrOrigin              = invalid("origin does not match")
	ErrCrossOrigin         = invalid("crossOrigin is not false")
	ErrAuthDataShort       = invalid("authenticator data shorter than 37 bytes")
	ErrRPIDHash            = invalid("rpId hash does not match")
	ErrUserPresence        = invalid("user presence flag not set")
	ErrUserVerification    = invalid("user verification flag not set")
	ErrBackup              = invalid("backup flag set: a synced passkey, not a hardware key")
	ErrAttestedData        = invalid("attested credential data flag set in an assertion")
	ErrAuthDataLength      = invalid("authenticator data length does not match its extension flag")
	ErrSignature           = invalid("signature does not verify")
)

// Server configuration.
var (
	ErrKeyFile           = config("enrolled keys file")
	ErrKeyFileEmpty      = config("enrolled keys file: no keys")
	ErrKeyFileTooLarge   = config("enrolled keys file: larger than 1 MiB")
	ErrKeyLine           = config("enrolled keys file: line is not \"<name> <credid> <pubkey>\"")
	ErrKeyName           = config("enrolled keys file: bad key name")
	ErrKeyCredentialID   = config("enrolled keys file: bad credential id")
	ErrKeyPublicKey      = config("enrolled keys file: public key is not a P-256 point (65 bytes, 0x04 || X || Y)")
	ErrKeyDuplicateName  = config("enrolled keys file: duplicate key name")
	ErrKeyDuplicateCred  = config("enrolled keys file: duplicate credential id")
	ErrKeyDuplicatePoint = config("enrolled keys file: duplicate public key")
	ErrRPID              = config("bad rpId")
	ErrOriginConfig      = config("bad origin")
	ErrTargetConfig      = config("bad target hostname")
)
