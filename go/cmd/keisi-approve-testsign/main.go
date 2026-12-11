// keisi-approve-testsign is a software WebAuthn authenticator FOR TESTS
// ONLY (the NixOS VM test tests/keisi-ship-hub.nix). Its private keys are
// plain files. No NixOS module references it; it must never be installed on
// a server.
//
//	keisi-approve-testsign keygen <private-key-file> <name>
//	    makes a P-256 key and a random credential id, writes them to
//	    <private-key-file> (0600, must not exist), prints the enrolled keys
//	    file line "<name> <credid> <pubkey>"
//	keisi-approve-testsign pubkey <private-key-file> <name>
//	    prints the enrolled keys file line for an existing key
//	keisi-approve-testsign sign [options] <private-key-file> <rp-id> <origin> <statement>
//	    prints "<credid> <authdata> <clientdata> <sig>" (base64url, no
//	    padding): an assertion over SHA-256(<statement>) as a browser and a
//	    security key would make it, or, with the options, a deliberately
//	    wrong one
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"keisi.dev/keisi-nix/go/internal/softauthn"
)

var b64 = base64.RawURLEncoding

func die(err error) {
	fmt.Fprintf(os.Stderr, "keisi-approve-testsign: %v\n", err)
	os.Exit(1)
}

const keyMagic = "keisi-testsign-v1"

func load(path string) *softauthn.Authenticator {
	data, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	f := strings.Fields(string(data))
	if len(f) != 3 || f[0] != keyMagic {
		die(errors.New("not a keisi-approve-testsign key file"))
	}
	id, err1 := b64.DecodeString(f[1])
	d, err2 := b64.DecodeString(f[2])
	if err1 != nil || err2 != nil {
		die(errors.New("bad key file encoding"))
	}
	a, err := softauthn.FromRaw(d, id)
	if err != nil {
		die(err)
	}
	return a
}

func enrolledLine(name string, a *softauthn.Authenticator) string {
	return fmt.Sprintf("%s %s %s", name, b64.EncodeToString(a.CredentialID), b64.EncodeToString(a.PublicKey()))
}

func main() {
	if len(os.Args) < 2 {
		die(errors.New("usage: keisi-approve-testsign keygen|pubkey|sign ..."))
	}
	switch os.Args[1] {
	case "keygen":
		if len(os.Args) != 4 {
			die(errors.New("usage: keisi-approve-testsign keygen <private-key-file> <name>"))
		}
		a, err := softauthn.New()
		if err != nil {
			die(err)
		}
		d, err := a.Key.Bytes()
		if err != nil {
			die(err)
		}
		f, err := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			die(err)
		}
		if _, err := fmt.Fprintf(f, "%s %s %s\n", keyMagic, b64.EncodeToString(a.CredentialID), b64.EncodeToString(d)); err != nil {
			die(err)
		}
		if err := f.Close(); err != nil {
			die(err)
		}
		fmt.Println(enrolledLine(os.Args[3], a))
	case "pubkey":
		if len(os.Args) != 4 {
			die(errors.New("usage: keisi-approve-testsign pubkey <private-key-file> <name>"))
		}
		fmt.Println(enrolledLine(os.Args[3], load(os.Args[2])))
	case "sign":
		sign(os.Args[2:])
	default:
		die(errors.New("unknown command"))
	}
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	flags := fs.Uint("flags", 0x05, "authenticator data flags (UP 0x01, UV 0x04)")
	typ := fs.String("type", "", "clientDataJSON type (default webauthn.get)")
	crossOrigin := fs.String("cross-origin", "", "raw JSON value of crossOrigin (default: absent)")
	dupChallenge := fs.Bool("dup-challenge", false, "a second challenge member")
	trailing := fs.String("trailing", "", "bytes after the clientDataJSON object")
	extra := fs.String("extra", "", "raw members appended inside the clientDataJSON object")
	credID := fs.String("credid", "", "send this credential id (base64url) instead of the key's")
	authDataLen := fs.Int("authdata-len", 0, "cut authenticatorData to this many bytes")
	signFlags := fs.Int("sign-flags", -1, "sign authenticatorData with these flags, but send the real one")
	sForm := fs.String("s", "", "low or high: force the signature's S")
	garbageSig := fs.Bool("garbage-sig", false, "send a signature that is not DER")
	truncSig := fs.Bool("truncate-sig", false, "send the signature without its last byte")
	if err := fs.Parse(args); err != nil {
		die(err)
	}
	if fs.NArg() != 4 {
		die(errors.New("usage: keisi-approve-testsign sign [options] <private-key-file> <rp-id> <origin> <statement>"))
	}
	a := load(fs.Arg(0))
	ch := sha256.Sum256([]byte(fs.Arg(3)))
	o := softauthn.Options{
		RPID: fs.Arg(1), Origin: fs.Arg(2), Challenge: ch[:], Flags: byte(*flags),
		Type: *typ, CrossOrigin: *crossOrigin, DupChallenge: *dupChallenge, Trailing: *trailing,
		Extra: *extra, AuthDataLen: *authDataLen,
	}
	if *flags > 0xff {
		die(errors.New("-flags is one byte"))
	}
	if *flags == 0 {
		// softauthn reads 0 as "the default"; sign and send cleared flags.
		o.SignedAD = softauthn.AuthData(o.RPID, 0)
	}
	if *signFlags >= 0 {
		o.SignedAD = softauthn.AuthData(o.RPID, byte(*signFlags))
	}
	switch *sForm {
	case "":
	case "low":
		o.S = softauthn.SLow
	case "high":
		o.S = softauthn.SHigh
	default:
		die(errors.New("-s must be low or high"))
	}
	as, err := a.Assert(o)
	if err != nil {
		die(err)
	}
	if *flags == 0 {
		as.AuthenticatorData = softauthn.AuthData(o.RPID, 0)
	}
	if *credID != "" {
		if as.CredentialID, err = b64.DecodeString(*credID); err != nil {
			die(err)
		}
	}
	if *garbageSig {
		as.Signature = []byte("this is not a DER signature")
	}
	if *truncSig {
		as.Signature = as.Signature[:len(as.Signature)-1]
	}
	fmt.Println(as.Encoded())
}
