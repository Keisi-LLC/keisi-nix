// keisi-approve-verify checks a keisi-hub approval on a server. It is run by
// keisi-hub-deploy (as root) before a single byte of the binary is read, and
// by the Nix build to check an enrolled keys file.
//
//	keisi-approve-verify verify-v1 <keys-file> <rp-id> <origin> <require-uv> <target> \
//	    <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>
//	keisi-approve-verify check-keys <keys-file>
//
// Every argument is positional, in a fixed order, and there are no options:
// nothing is parsed as a flag, so a request field starting with "-" is just
// a (malformed) value. The first five after verify-v1 are the server's
// configuration, fixed when keisi-hub-deploy is built (keisi.shipHub and
// networking.hostName); <require-uv> is 0 or 1. The eleven after them are the
// request's fields, in request order; no argument is ever opened as a path
// except <keys-file>. Standard input is not read.
//
// verify-v1 builds the statement from <target> and the fields, checks now <=
// notafter <= now + 900, and verifies the assertion (package approve). It
// does not look at the nonce beyond its syntax: keisi-hub-deploy consumes
// it, after this succeeds. It needs no privileges and is run as an
// unprivileged user.
//
//	exit 0   valid: prints "ok <key name>" on stdout
//	exit 77  well formed, but not a valid, current approval
//	exit 2   malformed request (or wrong number of arguments)
//	exit 78  the configuration is wrong (key file, rpId, origin, target)
//
// Any failure prints one line, "keisi-approve-verify: <reason>", on stderr.
package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"keisi.dev/keisi-nix/go/approve"
)

const (
	exitValid     = 0
	exitConfig    = 78
	exitMalformed = 2
	exitInvalid   = 77
)

func fail(code int, err error) {
	fmt.Fprintf(os.Stderr, "keisi-approve-verify: %v\n", err)
	os.Exit(code)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fail(exitMalformed, errors.New("usage: keisi-approve-verify verify-v1 <16 arguments> | check-keys <keys-file>"))
	}
	switch args[0] {
	case "check-keys":
		if len(args) != 2 {
			fail(exitMalformed, errors.New("usage: keisi-approve-verify check-keys <keys-file>"))
		}
		keys, err := approve.LoadKeys(args[1])
		if err != nil {
			fail(exitConfig, err)
		}
		fmt.Printf("ok %d keys\n", len(keys))
	case "verify-v1":
		os.Exit(verify(args[1:], time.Now()))
	default:
		fail(exitMalformed, errors.New("unknown mode"))
	}
}

func verify(a []string, now time.Time) int {
	if len(a) != 16 {
		fail(exitMalformed, errors.New("verify-v1 takes exactly 16 arguments"))
	}
	keysFile, rpID, origin, uv, target := a[0], a[1], a[2], a[3], a[4]
	cfg := approve.Config{RPID: rpID, Origin: origin}
	switch uv {
	case "0":
	case "1":
		cfg.RequireUserVerification = true
	default:
		fail(exitConfig, errors.New("require-uv must be 0 or 1"))
	}
	if err := cfg.Validate(); err != nil {
		fail(exitConfig, err)
	}
	if !approve.ValidTarget(target) {
		fail(exitConfig, approve.ErrTargetConfig)
	}
	keys, err := approve.LoadKeys(keysFile)
	if err != nil {
		fail(exitConfig, err)
	}

	req, err := approve.ParseFields(a[5:])
	if err != nil {
		fail(exitMalformed, err)
	}
	key, err := approve.VerifyRequest(cfg, keys, target, req, now)
	switch {
	case err == nil:
		fmt.Printf("ok %s\n", key.Name)
		return exitValid
	case errors.Is(err, approve.ErrMalformed):
		fail(exitMalformed, err)
	case errors.Is(err, approve.ErrInvalid):
		fail(exitInvalid, err)
	default:
		fail(exitConfig, err)
	}
	return exitConfig // not reached
}
