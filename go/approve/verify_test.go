package approve_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/internal/softauthn"
)

const (
	testRPID   = "keisi-hub.example.ts.net"
	testOrigin = "https://keisi-hub.example.ts.net"
	testTarget = "keisi-ovh"
)

var testNow = time.Unix(1_800_000_000, 0)

func mustAuth(t testing.TB) *softauthn.Authenticator {
	t.Helper()
	a, err := softauthn.New()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func enrolled(name string, a *softauthn.Authenticator) approve.Key {
	return approve.Key{Name: name, CredentialID: a.CredentialID, PublicKey: &a.Key.PublicKey}
}

func baseStatement() approve.Statement {
	return approve.Statement{
		Target:   testTarget,
		App:      "demo",
		SHA256:   strings.Repeat("ab", 32),
		Commit:   strings.Repeat("c", 40),
		Tag:      "v2026.12.09",
		Expect:   strings.Repeat("e", 40),
		NotAfter: testNow.Unix() + 600,
		Nonce:    "0123456789abcdef0123456789abcdef",
	}
}

func requestFor(st approve.Statement, a softauthn.Assertion) approve.Request {
	return approve.Request{
		App: st.App, SHA256: st.SHA256, Commit: st.Commit, Tag: st.Tag, Expect: st.Expect,
		NotAfter: st.NotAfter, Nonce: st.Nonce,
		Assertion: approve.Assertion{
			CredentialID:      a.CredentialID,
			AuthenticatorData: a.AuthenticatorData,
			ClientDataJSON:    a.ClientDataJSON,
			Signature:         a.Signature,
		},
	}
}

// TestVerifyRequest: one valid assertion, then one mutation per check.
func TestVerifyRequest(t *testing.T) {
	auth := mustAuth(t)
	other := mustAuth(t)
	second := mustAuth(t)
	keys := []approve.Key{enrolled("yubikey-a", auth), enrolled("yubikey-b", second)}

	type tc struct {
		name   string
		signed func(*approve.Statement) // the statement the key signs
		opts   func(*softauthn.Options) // how it signs
		signer *softauthn.Authenticator // default auth
		req    func(*approve.Request)   // the request the server gets
		cfg    func(*approve.Config)    // the server's configuration
		now    time.Time                // default testNow
		want   error                    // nil: valid
		also   error                    // the category it must wrap, if want != nil
	}
	cases := []tc{
		{name: "valid"},
		{name: "valid, second enrolled key", signer: second},
		{name: "valid, low S", opts: func(o *softauthn.Options) { o.S = softauthn.SLow }},
		{name: "valid, high S", opts: func(o *softauthn.Options) { o.S = softauthn.SHigh }},
		{name: "valid, crossOrigin false", opts: func(o *softauthn.Options) { o.CrossOrigin = "false" }},
		{name: "valid, unknown extra members", opts: func(o *softauthn.Options) {
			o.Extra = `,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template","x":{"y":[1,2,null]}`
		}},
		{name: "valid, a TYPE member is not type", opts: func(o *softauthn.Options) { o.Extra = `,"TYPE":"webauthn.create","Challenge":"x"` }},
		{name: "valid, UV clear when not required", opts: func(o *softauthn.Options) { o.Flags = approve.FlagUP }},
		{name: "valid, UV set when required", cfg: func(c *approve.Config) { c.RequireUserVerification = true }},
		{name: "valid, reserved flag bits set (ignored)", opts: func(o *softauthn.Options) { o.Flags = 0x27 }},
		{name: "valid, ED with extension bytes", opts: func(o *softauthn.Options) { o.Flags = 0x85; o.AuthDataExtra = []byte{0xa0} }},
		{name: "BE set (synced passkey)", opts: func(o *softauthn.Options) { o.Flags = 0x0d }, want: approve.ErrBackup},
		{name: "BE and BS set", opts: func(o *softauthn.Options) { o.Flags = 0x1d }, want: approve.ErrBackup},
		{name: "BS set alone", opts: func(o *softauthn.Options) { o.Flags = 0x15 }, want: approve.ErrBackup},
		{name: "AT set", opts: func(o *softauthn.Options) { o.Flags = 0x45 }, want: approve.ErrAttestedData},
		{name: "AT set with data", opts: func(o *softauthn.Options) { o.Flags = 0x45; o.AuthDataExtra = make([]byte, 80) }, want: approve.ErrAttestedData},
		{name: "ED set, no extension bytes", opts: func(o *softauthn.Options) { o.Flags = 0x85 }, want: approve.ErrAuthDataLength},
		{name: "extra bytes without ED", opts: func(o *softauthn.Options) { o.AuthDataExtra = []byte{0xa0} }, want: approve.ErrAuthDataLength},

		// The statement signed differs from the one the server builds.
		{name: "signed for another target", signed: func(s *approve.Statement) { s.Target = "keisi-home" }, want: approve.ErrChallenge},
		{name: "signed for another app", signed: func(s *approve.Statement) { s.App = "other" }, want: approve.ErrChallenge},
		{name: "signed for another sha256", signed: func(s *approve.Statement) { s.SHA256 = strings.Repeat("cd", 32) }, want: approve.ErrChallenge},
		{name: "signed for another commit", signed: func(s *approve.Statement) { s.Commit = strings.Repeat("d", 40) }, want: approve.ErrChallenge},
		{name: "signed for another tag", signed: func(s *approve.Statement) { s.Tag = "v2026.12.09.1" }, want: approve.ErrChallenge},
		{name: "signed for another expect", signed: func(s *approve.Statement) { s.Expect = strings.Repeat("f", 40) }, want: approve.ErrChallenge},
		{name: "signed for another notafter", signed: func(s *approve.Statement) { s.NotAfter++ }, want: approve.ErrChallenge},
		{name: "signed for another nonce", signed: func(s *approve.Statement) { s.Nonce = "f123456789abcdef0123456789abcdef" }, want: approve.ErrChallenge},
		{name: "request with another nonce than signed", req: func(r *approve.Request) { r.Nonce = "00000000000000000000000000000000" }, want: approve.ErrChallenge},
		{name: "nonce upper case", req: func(r *approve.Request) { r.Nonce = strings.ToUpper(r.Nonce) }, want: approve.ErrNonce, also: approve.ErrMalformed},
		{name: "nonce missing", req: func(r *approve.Request) { r.Nonce = "" }, want: approve.ErrNonce, also: approve.ErrMalformed},
		{name: "request for another app than signed", req: func(r *approve.Request) { r.App = "other" }, want: approve.ErrChallenge},
		{name: "wrong challenge", opts: func(o *softauthn.Options) { o.Challenge = make([]byte, 32) }, want: approve.ErrChallenge},
		{name: "challenge with padding", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":"webauthn.get","challenge":"` + approve.EncodeB64(o.Challenge) + `=","origin":"` + o.Origin + `"}`)
		}, want: approve.ErrChallenge},
		{name: "challenge standard base64", opts: func(o *softauthn.Options) {
			c := strings.NewReplacer("-", "+", "_", "/").Replace(approve.EncodeB64(o.Challenge))
			o.RawClient = []byte(`{"type":"webauthn.get","challenge":"` + c + `","origin":"` + o.Origin + `"}`)
		}, want: approve.ErrChallenge},

		// clientDataJSON.
		{name: "wrong origin", opts: func(o *softauthn.Options) { o.Origin = "https://evil.example" }, want: approve.ErrOrigin},
		{name: "origin with trailing slash", opts: func(o *softauthn.Options) { o.Origin += "/" }, want: approve.ErrOrigin},
		{name: "origin http", opts: func(o *softauthn.Options) { o.Origin = "http://keisi-hub.example.ts.net" }, want: approve.ErrOrigin},
		{name: "type webauthn.create", opts: func(o *softauthn.Options) { o.Type = "webauthn.create" }, want: approve.ErrType},
		{name: "type missing", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"challenge":"` + approve.EncodeB64(o.Challenge) + `","origin":"` + o.Origin + `"}`)
		}, want: approve.ErrType},
		{name: "challenge missing", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":"webauthn.get","origin":"` + o.Origin + `"}`)
		}, want: approve.ErrChallenge},
		{name: "origin missing", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":"webauthn.get","challenge":"` + approve.EncodeB64(o.Challenge) + `"}`)
		}, want: approve.ErrOrigin},
		{name: "crossOrigin true", opts: func(o *softauthn.Options) { o.CrossOrigin = "true" }, want: approve.ErrCrossOrigin},
		{name: "crossOrigin a string", opts: func(o *softauthn.Options) { o.CrossOrigin = `"false"` }, want: approve.ErrClientDataMember},
		{name: "crossOrigin null", opts: func(o *softauthn.Options) { o.CrossOrigin = `null` }, want: approve.ErrClientDataMember},
		{name: "crossOrigin twice", opts: func(o *softauthn.Options) { o.CrossOrigin = "false"; o.Extra = `,"crossOrigin":false` }, want: approve.ErrClientDataDuplicate},
		{name: "duplicate challenge", opts: func(o *softauthn.Options) { o.DupChallenge = true }, want: approve.ErrClientDataDuplicate},
		{name: "duplicate type", opts: func(o *softauthn.Options) { o.Extra = `,"type":"webauthn.get"` }, want: approve.ErrClientDataDuplicate},
		{name: "duplicate origin", opts: func(o *softauthn.Options) { o.Extra = `,"origin":"` + testOrigin + `"` }, want: approve.ErrClientDataDuplicate},
		{name: "type a number", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":1,"challenge":"` + approve.EncodeB64(o.Challenge) + `","origin":"` + o.Origin + `"}`)
		}, want: approve.ErrClientDataMember},
		{name: "challenge an array", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":"webauthn.get","challenge":["` + approve.EncodeB64(o.Challenge) + `"],"origin":"` + o.Origin + `"}`)
		}, want: approve.ErrClientDataMember},
		{name: "trailing data", opts: func(o *softauthn.Options) { o.Trailing = `{}` }, want: approve.ErrClientDataJSON},
		{name: "trailing space", opts: func(o *softauthn.Options) { o.Trailing = ` ` }, want: approve.ErrClientDataJSON},
		{name: "trailing newline", opts: func(o *softauthn.Options) { o.Trailing = "\n" }, want: approve.ErrClientDataJSON},
		{name: "not an object", opts: func(o *softauthn.Options) { o.RawClient = []byte(`["webauthn.get"]`) }, want: approve.ErrClientDataJSON},
		{name: "a string", opts: func(o *softauthn.Options) { o.RawClient = []byte(`"x"`) }, want: approve.ErrClientDataJSON},
		{name: "truncated JSON", opts: func(o *softauthn.Options) {
			o.RawClient = []byte(`{"type":"webauthn.get","challenge":"` + approve.EncodeB64(o.Challenge) + `","origin":"` + o.Origin + `"`)
		}, want: approve.ErrClientDataJSON},
		{name: "bad JSON in an extra member", opts: func(o *softauthn.Options) { o.Extra = `,"x":[1,}` }, want: approve.ErrClientDataJSON},

		// authenticatorData.
		{name: "wrong rpId hash", opts: func(o *softauthn.Options) { o.RPID = "evil.example" }, want: approve.ErrRPIDHash},
		{name: "UP clear", opts: func(o *softauthn.Options) { o.Flags = approve.FlagUV }, want: approve.ErrUserPresence},
		{name: "UV clear when required", opts: func(o *softauthn.Options) { o.Flags = approve.FlagUP },
			cfg: func(c *approve.Config) { c.RequireUserVerification = true }, want: approve.ErrUserVerification},
		{name: "authData 36 bytes", opts: func(o *softauthn.Options) { o.AuthDataLen = 36 }, want: approve.ErrAuthDataShort},
		{name: "authData 32 bytes", opts: func(o *softauthn.Options) { o.AuthDataLen = 32 }, want: approve.ErrAuthDataShort},

		// The signature.
		{name: "signature by another key", signer: other, req: func(r *approve.Request) { r.Assertion.CredentialID = auth.CredentialID }, want: approve.ErrSignature},
		{name: "signature over different authData", opts: func(o *softauthn.Options) { o.SignedAD = softauthn.AuthData(o.RPID, 0x01) }, want: approve.ErrSignature},
		{name: "signature over different clientData", opts: func(o *softauthn.Options) { o.SignedCD = []byte(`{}`) }, want: approve.ErrSignature},
		{name: "signature truncated", req: func(r *approve.Request) { r.Assertion.Signature = r.Assertion.Signature[:len(r.Assertion.Signature)-1] }, want: approve.ErrSignature},
		{name: "signature with a trailing byte", req: func(r *approve.Request) { r.Assertion.Signature = append(r.Assertion.Signature, 0) }, want: approve.ErrSignature},
		{name: "signature garbage", req: func(r *approve.Request) { r.Assertion.Signature = []byte("not a signature at all, really") }, want: approve.ErrSignature},
		{name: "signature BER long-form length", req: func(r *approve.Request) {
			sig := r.Assertion.Signature
			r.Assertion.Signature = append([]byte{0x30, 0x81, sig[1]}, sig[2:]...)
		}, want: approve.ErrSignature},
		{name: "signature non-minimal integer", req: func(r *approve.Request) {
			sig := r.Assertion.Signature // 30 L 02 lr r 02 ls s
			lr := int(sig[3])
			body := append([]byte{0x02, byte(lr + 1), 0x00}, sig[4:]...)
			r.Assertion.Signature = append([]byte{0x30, byte(len(body))}, body...)
		}, want: approve.ErrSignature},
		{name: "signature empty", req: func(r *approve.Request) { r.Assertion.Signature = nil }, want: approve.ErrSignature},
		{name: "signature raw r||s (not DER)", req: func(r *approve.Request) { r.Assertion.Signature = make([]byte, 64) }, want: approve.ErrSignature},
		{name: "unknown credential id", req: func(r *approve.Request) { r.Assertion.CredentialID = other.CredentialID }, want: approve.ErrUnknownCredential},
		{name: "unenrolled key with its own id", signer: other, want: approve.ErrUnknownCredential},
		{name: "credential id prefix", req: func(r *approve.Request) { r.Assertion.CredentialID = r.Assertion.CredentialID[:31] }, want: approve.ErrUnknownCredential},

		// Time.
		{name: "expired", signed: func(s *approve.Statement) { s.NotAfter = testNow.Unix() - 1 },
			req: func(r *approve.Request) { r.NotAfter = testNow.Unix() - 1 }, want: approve.ErrExpired},
		{name: "expiry now (bound)", signed: func(s *approve.Statement) { s.NotAfter = testNow.Unix() },
			req: func(r *approve.Request) { r.NotAfter = testNow.Unix() }},
		{name: "expiry now + 900 (bound)", signed: func(s *approve.Statement) { s.NotAfter = testNow.Unix() + 900 },
			req: func(r *approve.Request) { r.NotAfter = testNow.Unix() + 900 }},
		{name: "expiry now + 901", signed: func(s *approve.Statement) { s.NotAfter = testNow.Unix() + 901 },
			req: func(r *approve.Request) { r.NotAfter = testNow.Unix() + 901 }, want: approve.ErrNotAfterTooFar},
		{name: "expiry far ahead", signed: func(s *approve.Statement) { s.NotAfter = 9_999_999_999 },
			req: func(r *approve.Request) { r.NotAfter = 9_999_999_999 }, want: approve.ErrNotAfterTooFar},
		{name: "valid, then the clock passes notafter", now: testNow.Add(601 * time.Second), want: approve.ErrExpired},

		// Malformed statements (the request's fields, rebuilt).
		{name: "expect none", req: func(r *approve.Request) { r.Expect = "none" }, want: approve.ErrExpect, also: approve.ErrMalformed},
		{name: "expect unknown", req: func(r *approve.Request) { r.Expect = "unknown" }, want: approve.ErrExpect, also: approve.ErrMalformed},
		{name: "upper-case commit", req: func(r *approve.Request) { r.Commit = strings.ToUpper(r.Commit) }, want: approve.ErrCommit, also: approve.ErrMalformed},

		// Server configuration.
		{name: "server origin config with path", cfg: func(c *approve.Config) { c.Origin += "/x" }, want: approve.ErrOriginConfig, also: approve.ErrConfig},
		{name: "server rpId empty", cfg: func(c *approve.Config) { c.RPID = "" }, want: approve.ErrRPID, also: approve.ErrConfig},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			signed := baseStatement()
			if c.signed != nil {
				c.signed(&signed)
			}
			cfg := approve.Config{RPID: testRPID, Origin: testOrigin}
			o := softauthn.Options{RPID: testRPID, Origin: testOrigin, Challenge: signed.Challenge()}
			if c.opts != nil {
				c.opts(&o)
			}
			signer := auth
			if c.signer != nil {
				signer = c.signer
			}
			a, err := signer.Assert(o)
			if err != nil {
				t.Fatal(err)
			}
			if o.S == softauthn.SHigh && !softauthn.IsHighS(a.Signature) {
				t.Fatal("test setup: S is not high")
			}
			if o.S == softauthn.SLow && softauthn.IsHighS(a.Signature) {
				t.Fatal("test setup: S is not low")
			}
			// The request names the base statement (or the signed
			// notafter, where the case changes both).
			sent := baseStatement()
			r := requestFor(sent, a)
			if c.req != nil {
				c.req(&r)
			}
			if c.cfg != nil {
				c.cfg(&cfg)
			}
			now := testNow
			if !c.now.IsZero() {
				now = c.now
			}
			k, err := approve.VerifyRequest(cfg, keys, testTarget, r, now)
			if c.want == nil {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if string(k.CredentialID) != string(signer.CredentialID) {
					t.Fatalf("returned key %q is not the signer", k.Name)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
			cat := c.also
			if cat == nil {
				cat = approve.ErrInvalid
			}
			if !errors.Is(err, cat) {
				t.Fatalf("%v: want category %v", err, cat)
			}
		})
	}
}

// The text of the statement and the challenge are exactly as specified.
func TestStatementText(t *testing.T) {
	st := baseStatement()
	want := "keisi-approve-v1 keisi-ovh demo " + strings.Repeat("ab", 32) + " " + strings.Repeat("c", 40) +
		" v2026.12.09 " + strings.Repeat("e", 40) + " 1800000600 0123456789abcdef0123456789abcdef"
	if st.String() != want {
		t.Fatalf("statement %q, want %q", st.String(), want)
	}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*approve.Statement){
		func(s *approve.Statement) { s.Target = "" },
		func(s *approve.Statement) { s.Target = "Keisi-ovh" },
		func(s *approve.Statement) { s.Target = "keisi ovh" },
		func(s *approve.Statement) { s.Target = "-keisi" },
		func(s *approve.Statement) { s.App = "Demo" },
		func(s *approve.Statement) { s.SHA256 = "" },
		func(s *approve.Statement) { s.Tag = "v2026.12.9" },
		func(s *approve.Statement) { s.NotAfter = 999_999_999 },
		func(s *approve.Statement) { s.NotAfter = 10_000_000_000 },
		func(s *approve.Statement) { s.NotAfter = -1 },
		func(s *approve.Statement) { s.Nonce = "0123456789abcdef0123456789abcde" },
		func(s *approve.Statement) { s.Nonce = "0123456789abcdef0123456789abcdeg" },
	} {
		s := baseStatement()
		bad(&s)
		if err := s.Validate(); !errors.Is(err, approve.ErrMalformed) {
			t.Errorf("%+v: want malformed, got %v", s, err)
		}
	}
}

func TestCheckTime(t *testing.T) {
	n := testNow.Unix()
	for _, c := range []struct {
		notAfter int64
		want     error
	}{
		{n - 1, approve.ErrExpired},
		{n, nil},
		{n + 1, nil},
		{n + 900, nil},
		{n + 901, approve.ErrNotAfterTooFar},
	} {
		if err := approve.CheckTime(c.notAfter, testNow); !errors.Is(err, c.want) && !(err == nil && c.want == nil) {
			t.Errorf("notafter now%+d: got %v, want %v", c.notAfter-n, err, c.want)
		}
	}
	// Sub-second: now is truncated to the second, so now+0.9s still
	// counts as now.
	if err := approve.CheckTime(n, testNow.Add(900*time.Millisecond)); err != nil {
		t.Errorf("within the same second: %v", err)
	}
}

func TestVerifyNoKeys(t *testing.T) {
	auth := mustAuth(t)
	st := baseStatement()
	a, err := auth.Assert(softauthn.Options{RPID: testRPID, Origin: testOrigin, Challenge: st.Challenge()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = approve.VerifyRequest(approve.Config{RPID: testRPID, Origin: testOrigin}, nil, testTarget, requestFor(st, a), testNow)
	if !errors.Is(err, approve.ErrUnknownCredential) {
		t.Fatalf("got %v", err)
	}
}

// A request line goes through ParseRequest and VerifyRequest.
func TestRequestLineEndToEnd(t *testing.T) {
	auth := mustAuth(t)
	keys := []approve.Key{enrolled("yubikey-a", auth)}
	st := baseStatement()
	a, err := auth.Assert(softauthn.Options{RPID: testRPID, Origin: testOrigin, Challenge: st.Challenge()})
	if err != nil {
		t.Fatal(err)
	}
	line := requestFor(st, a).Line()
	r, err := approve.ParseRequest(line)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve.VerifyRequest(approve.Config{RPID: testRPID, Origin: testOrigin}, keys, testTarget, r, testNow); err != nil {
		t.Fatal(err)
	}
	if got := "approved " + strings.Join(r.Fields(), " "); got != line {
		t.Fatalf("Fields: %q != %q", got, line)
	}
	if !strings.HasPrefix(line, "approved demo ") || !strings.Contains(line, " "+a.Encoded()) {
		t.Fatalf("line %q", line)
	}
}
