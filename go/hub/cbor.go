package hub

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Enrolment only: when a browser has no
// AuthenticatorAttestationResponse.getPublicKey(), the page posts the
// attestationObject and the hub reads the credential's public key from it.
// Nothing here is a security check (attestation is "none" and the key is
// trusted only once the operator puts it in the reviewed configuration);
// the parser just must not crash or loop on any input.

var errCBOR = errors.New("malformed CBOR")

type cborDecoder struct {
	b     []byte
	depth int
}

func (d *cborDecoder) head() (major byte, arg uint64, err error) {
	if len(d.b) == 0 {
		return 0, 0, errCBOR
	}
	ib := d.b[0]
	d.b = d.b[1:]
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24 && len(d.b) >= 1:
		arg = uint64(d.b[0])
		d.b = d.b[1:]
	case info == 25 && len(d.b) >= 2:
		arg = uint64(binary.BigEndian.Uint16(d.b))
		d.b = d.b[2:]
	case info == 26 && len(d.b) >= 4:
		arg = uint64(binary.BigEndian.Uint32(d.b))
		d.b = d.b[4:]
	case info == 27 && len(d.b) >= 8:
		arg = binary.BigEndian.Uint64(d.b)
		d.b = d.b[8:]
	default:
		return 0, 0, errCBOR // indefinite lengths and reserved values
	}
	return major, arg, nil
}

// value decodes one item: int64, []byte, string, []any, map[any]any, bool
// or nil.
func (d *cborDecoder) value() (any, error) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > 16 {
		return nil, errCBOR
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		v := d.b[:arg]
		d.b = d.b[arg:]
		if major == 3 {
			return string(v), nil
		}
		return v, nil
	case 4:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, err := d.value()
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, errCBOR
			}
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			if _, dup := out[k]; dup {
				return nil, errCBOR
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	return nil, errCBOR
}

// parseAttestationObject returns the credential id, the P-256 public key
// and the flags byte of an attestationObject's authenticator data, after
// checking the rpId hash and that credential data is present (AT).
func parseAttestationObject(att []byte, rpID string) ([]byte, *ecdsa.PublicKey, byte, error) {
	d := &cborDecoder{b: att}
	v, err := d.value()
	if err != nil || len(d.b) != 0 {
		return nil, nil, 0, errCBOR
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, nil, 0, errCBOR
	}
	ad, ok := m["authData"].([]byte)
	if !ok || len(ad) < 37+16+2 {
		return nil, nil, 0, errCBOR
	}
	rp := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], rp[:]) || ad[32]&0x40 == 0 {
		return nil, nil, 0, errors.New("not for this rpId, or no credential data")
	}
	rest := ad[37+16:]
	n := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if n == 0 || n > len(rest) {
		return nil, nil, 0, errCBOR
	}
	cred := rest[:n]
	kd := &cborDecoder{b: rest[n:]}
	kv, err := kd.value()
	if err != nil {
		return nil, nil, 0, err
	}
	key, ok := kv.(map[any]any)
	if !ok {
		return nil, nil, 0, errCBOR
	}
	x, _ := key[int64(-2)].([]byte)
	y, _ := key[int64(-3)].([]byte)
	if key[int64(1)] != int64(2) || key[int64(3)] != int64(-7) || key[int64(-1)] != int64(1) || len(x) != 32 || len(y) != 32 {
		return nil, nil, 0, errors.New("not an ES256 P-256 key")
	}
	point := append(append([]byte{4}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, nil, 0, err
	}
	return append([]byte(nil), cred...), pub, ad[32], nil
}
