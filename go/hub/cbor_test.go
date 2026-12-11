package hub

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"testing"

	"keisi.dev/keisi-nix/go/internal/softauthn"
)

func mustSPKI(t *testing.T, a *softauthn.Authenticator) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(&a.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cborHead encodes a major type and argument.
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborInt(n int) []byte {
	if n < 0 {
		return cborHead(1, -1-n)
	}
	return cborHead(0, n)
}

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

// attestationObject is what a browser returns from create() with
// attestation "none" (fmt, attStmt, authData).
func attestationObject(t *testing.T, a *softauthn.Authenticator, rpID string) []byte {
	return attestationObjectFlags(t, a, rpID, 0x45) // UP, UV, AT
}

func attestationObjectFlags(t *testing.T, a *softauthn.Authenticator, rpID string, flags byte) []byte {
	t.Helper()
	pub := a.PublicKey()
	var key []byte
	key = append(key, cborHead(5, 5)...)
	key = append(append(key, cborInt(1)...), cborInt(2)...)
	key = append(append(key, cborInt(3)...), cborInt(-7)...)
	key = append(append(key, cborInt(-1)...), cborInt(1)...)
	key = append(append(key, cborInt(-2)...), cborBytes(pub[1:33])...)
	key = append(append(key, cborInt(-3)...), cborBytes(pub[33:65])...)

	rp := sha256.Sum256([]byte(rpID))
	ad := append(rp[:], flags, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...) // aaguid
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.CredentialID)))
	ad = append(ad, a.CredentialID...)
	ad = append(ad, key...)

	var out []byte
	out = append(out, cborHead(5, 3)...)
	out = append(append(out, cborText("fmt")...), cborText("none")...)
	out = append(append(out, cborText("attStmt")...), cborHead(5, 0)...)
	out = append(append(out, cborText("authData")...), cborBytes(ad)...)
	return out
}
