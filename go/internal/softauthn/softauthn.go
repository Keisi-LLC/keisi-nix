// Package softauthn is a software WebAuthn authenticator, FOR TESTS ONLY:
// the unit tests of package approve and keisi-approve-testsign (the NixOS VM
// test's signer) use it. It makes ES256 assertions the way a browser and a
// security key together would, and, on request, deliberately wrong ones.
// Nothing that runs on a server imports it.
package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
)

var b64 = base64.RawURLEncoding

// Authenticator is one credential: a P-256 key and its credential id.
type Authenticator struct {
	Key          *ecdsa.PrivateKey
	CredentialID []byte
}

// New makes a fresh credential with a random 32-byte id.
func New() (*Authenticator, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &Authenticator{Key: k, CredentialID: id}, nil
}

// FromRaw rebuilds a credential from its 32-byte private scalar and id.
func FromRaw(d, id []byte) (*Authenticator, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, err
	}
	return &Authenticator{Key: k, CredentialID: id}, nil
}

// PublicKey is the 65-byte uncompressed point.
func (a *Authenticator) PublicKey() []byte {
	b, err := a.Key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

// SForm selects the signature's S.
type SForm int

const (
	SAsSigned SForm = iota // whatever the signer produced
	SLow                   // s <= n/2
	SHigh                  // s > n/2
)

// Options describe the assertion. The zero value of every "mutation" field
// means "as a browser would do it".
type Options struct {
	RPID      string
	Origin    string
	Challenge []byte
	Flags     byte // authenticator data flags; 0 means UP|UV (0x05)

	// Mutations of clientDataJSON.
	Type         string // "" means webauthn.get
	CrossOrigin  string // "" absent, or the raw JSON value, e.g. false, true, "x"
	DupChallenge bool   // a second "challenge" member (the same value)
	Trailing     string // appended after the closing brace
	Extra        string // raw members appended inside the object, e.g. `,"x":1`
	RawClient    []byte // if set, used as clientDataJSON instead

	// Mutations of authenticatorData and the signature.
	AuthDataLen   int    // if > 0, authenticatorData is cut to this length
	AuthDataExtra []byte // appended to authenticatorData (and signed)
	SignedAD      []byte // if set, the signature is over this authData instead
	SignedCD      []byte // if set, the signature is over this clientDataJSON instead
	S             SForm
}

// Assertion is the four fields the hub sends, raw.
type Assertion struct {
	CredentialID, AuthenticatorData, ClientDataJSON, Signature []byte
}

// Encoded is the four fields base64url without padding, space separated, in
// request order: credid authdata clientdata sig.
func (a Assertion) Encoded() string {
	return b64.EncodeToString(a.CredentialID) + " " + b64.EncodeToString(a.AuthenticatorData) + " " +
		b64.EncodeToString(a.ClientDataJSON) + " " + b64.EncodeToString(a.Signature)
}

// ClientData builds clientDataJSON the way browsers do (member order type,
// challenge, origin, crossOrigin), with o's mutations.
func ClientData(o Options) []byte {
	if o.RawClient != nil {
		return o.RawClient
	}
	typ := o.Type
	if typ == "" {
		typ = "webauthn.get"
	}
	ch := b64.EncodeToString(o.Challenge)
	s := `{"type":` + strconv.Quote(typ) + `,"challenge":` + strconv.Quote(ch) + `,"origin":` + strconv.Quote(o.Origin)
	if o.CrossOrigin != "" {
		s += `,"crossOrigin":` + o.CrossOrigin
	}
	if o.DupChallenge {
		s += `,"challenge":` + strconv.Quote(ch)
	}
	s += o.Extra + "}" + o.Trailing
	return []byte(s)
}

// AuthData builds authenticatorData: SHA-256(rpId), flags, a 4-byte counter.
func AuthData(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	return append(h[:], flags, 0, 0, 0, 7)
}

// Assert makes an assertion.
func (a *Authenticator) Assert(o Options) (Assertion, error) {
	flags := o.Flags
	if flags == 0 {
		flags = 0x05
	}
	ad := append(AuthData(o.RPID, flags), o.AuthDataExtra...)
	if o.AuthDataLen > 0 && o.AuthDataLen < len(ad) {
		ad = ad[:o.AuthDataLen]
	}
	cd := ClientData(o)
	sad, scd := ad, cd
	if o.SignedAD != nil {
		sad = o.SignedAD
	}
	if o.SignedCD != nil {
		scd = o.SignedCD
	}
	sig, err := a.Sign(sad, scd, o.S)
	if err != nil {
		return Assertion{}, err
	}
	return Assertion{CredentialID: a.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig}, nil
}

// Sign signs authData || SHA-256(clientData) with S in the form asked for.
func (a *Authenticator) Sign(authData, clientData []byte, form SForm) ([]byte, error) {
	cdh := sha256.Sum256(clientData)
	msg := append(append([]byte{}, authData...), cdh[:]...)
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		return nil, err
	}
	if form == SAsSigned {
		return sig, nil
	}
	return SetS(sig, form)
}

type ecdsaSig struct{ R, S *big.Int }

// SetS rewrites a DER signature so that S is low or high (both verify).
func SetS(sig []byte, form SForm) ([]byte, error) {
	var v ecdsaSig
	rest, err := asn1.Unmarshal(sig, &v)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("softauthn: not a DER signature")
	}
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	low := v.S
	if low.Cmp(half) > 0 {
		low = new(big.Int).Sub(n, low)
	}
	switch form {
	case SLow:
		v.S = low
	case SHigh:
		v.S = new(big.Int).Sub(n, low)
	default:
		return nil, fmt.Errorf("softauthn: bad S form %d", form)
	}
	return asn1.Marshal(v)
}

// IsHighS reports whether a DER signature's S is above n/2.
func IsHighS(sig []byte) bool {
	var v ecdsaSig
	if _, err := asn1.Unmarshal(sig, &v); err != nil {
		return false
	}
	return v.S.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0
}
