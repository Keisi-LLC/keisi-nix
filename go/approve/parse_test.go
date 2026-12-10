package approve_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/internal/softauthn"
)

// validLine is a well-formed request (its assertion need not verify).
func validLine(t testing.TB) (string, []string) {
	t.Helper()
	auth := mustAuth(t)
	st := baseStatement()
	a, err := auth.Assert(softauthn.Options{RPID: testRPID, Origin: testOrigin, Challenge: st.Challenge()})
	if err != nil {
		t.Fatal(err)
	}
	r := requestFor(st, a)
	return r.Line(), r.Fields()
}

func TestParseRequest(t *testing.T) {
	line, f := validLine(t)
	r, err := approve.ParseRequest(line)
	if err != nil {
		t.Fatalf("valid line: %v", err)
	}
	if r.Line() != line {
		t.Fatal("round trip changed the line")
	}

	with := func(i int, v string) string {
		g := append([]string{}, f...)
		g[i] = v
		return "approved " + strings.Join(g, " ")
	}
	const (
		iApp = iota
		iSHA
		iCommit
		iTag
		iExpect
		iNotAfter
		iNonce
		iCred
		iAuthData
		iClient
		iSig
	)
	cases := []struct {
		name string
		line string
		want error
	}{
		{"empty", "", approve.ErrRequestSyntax},
		{"verb only", "approved", approve.ErrRequestSyntax},
		{"live", "live demo", approve.ErrRequestSyntax},
		{"other verb", strings.Replace(line, "approved", "approve", 1), approve.ErrRequestSyntax},
		{"leading space", " " + line, approve.ErrRequestSyntax},
		{"trailing space", line + " ", approve.ErrRequestSyntax},
		{"double space", strings.Replace(line, " ", "  ", 2), approve.ErrRequestSyntax},
		{"tab", strings.Replace(line, " ", "\t", 1), approve.ErrRequestSyntax},
		{"newline at end", line + "\n", approve.ErrSignatureEnc},
		{"extra field", line + " x", approve.ErrRequestSyntax},
		{"missing field", line[:strings.LastIndex(line, " ")], approve.ErrRequestSyntax},
		{"4097 bytes", line + " " + strings.Repeat("A", approve.MaxRequestBytes-len(line)), approve.ErrRequestTooLong},
		{"app upper", with(iApp, "Demo"), approve.ErrApp},
		{"app leading dash", with(iApp, "-demo"), approve.ErrApp},
		{"app path", with(iApp, "../demo"), approve.ErrApp},
		{"app metachar", with(iApp, "demo;id"), approve.ErrApp},
		{"app too long", with(iApp, "a"+strings.Repeat("b", 32)), approve.ErrApp},
		{"sha upper", with(iSHA, strings.ToUpper(f[iSHA])), approve.ErrSHA256},
		{"sha short", with(iSHA, f[iSHA][:63]), approve.ErrSHA256},
		{"commit short", with(iCommit, f[iCommit][:39]), approve.ErrCommit},
		{"tag", with(iTag, "v2026.12.09-rc1"), approve.ErrTag},
		{"tag 4-digit suffix", with(iTag, "v2026.12.09.1234"), approve.ErrTag},
		{"expect none", with(iExpect, "none"), approve.ErrExpect},
		{"expect unknown", with(iExpect, "unknown"), approve.ErrExpect},
		{"expect short", with(iExpect, f[iExpect][:12]), approve.ErrExpect},
		{"notafter 9 digits", with(iNotAfter, "180000060"), approve.ErrNotAfter},
		{"notafter 11 digits", with(iNotAfter, "18000006000"), approve.ErrNotAfter},
		{"notafter leading zero", with(iNotAfter, "0180000060"), approve.ErrNotAfter},
		{"notafter sign", with(iNotAfter, "+180000060"), approve.ErrNotAfter},
		{"notafter dash", with(iNotAfter, "-180000060"), approve.ErrNotAfter},
		{"nonce short", with(iNonce, f[iNonce][:31]), approve.ErrNonce},
		{"nonce long", with(iNonce, f[iNonce]+"0"), approve.ErrNonce},
		{"nonce upper", with(iNonce, strings.ToUpper(f[iNonce])), approve.ErrNonce},
		{"nonce base64", with(iNonce, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), approve.ErrNonce},
		{"nonce missing (ten fields)", "approved " + strings.Join(append(append([]string{}, f[:iNonce]...), f[iNonce+1:]...), " "), approve.ErrRequestSyntax},
		{"credid padding", with(iCred, f[iCred]+"="), approve.ErrCredentialID},
		{"credid standard alphabet", with(iCred, f[iCred][:len(f[iCred])-1]+"+"), approve.ErrCredentialID},
		{"credid leading dash", with(iCred, "-"+f[iCred][1:]), nil}, // "-" is base64url
		{"credid non-canonical", with(iCred, "AB"), approve.ErrCredentialID},
		{"credid 1 char", with(iCred, "A"), approve.ErrCredentialID},
		{"credid too long", with(iCred, strings.Repeat("A", 1028)), approve.ErrCredentialID},
		{"credid at cap", with(iCred, strings.Repeat("A", 1024)), nil},
		{"authdata padding", with(iAuthData, f[iAuthData]+"=="), approve.ErrAuthDataEncoding},
		{"authdata too long", with(iAuthData, strings.Repeat("A", 1028)), approve.ErrAuthDataEncoding},
		{"clientdata too long", with(iClient, strings.Repeat("A", 2052)), approve.ErrClientDataEnc},
		{"clientdata dot", with(iClient, f[iClient]+"."), approve.ErrClientDataEnc},
		{"sig too long", with(iSig, strings.Repeat("A", 260)), approve.ErrSignatureEnc},
		{"sig empty", with(iSig, ""), approve.ErrSignatureEnc},
		{"sig shell", with(iSig, "$(id)"), approve.ErrSignatureEnc},
		{"non-ASCII", with(iApp, "dém"), approve.ErrApp},
		{"NUL", with(iApp, "demo\x00"), approve.ErrApp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := approve.ParseRequest(c.line)
			if c.want == nil {
				if err != nil {
					t.Fatalf("want ok, got %v", err)
				}
				return
			}
			if !errors.Is(err, c.want) || !errors.Is(err, approve.ErrMalformed) {
				t.Fatalf("want %v (malformed), got %v", c.want, err)
			}
		})
	}
}

func TestParseKeys(t *testing.T) {
	a, b := mustAuth(t), mustAuth(t)
	la, err := approve.FormatKey(enrolled("yubikey-a", a))
	if err != nil {
		t.Fatal(err)
	}
	lb, err := approve.FormatKey(enrolled("yubikey-b", b))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := approve.ParseKeys([]byte(la + lb))
	if err != nil {
		t.Fatalf("valid file: %v", err)
	}
	if len(keys) != 2 || keys[0].Name != "yubikey-a" || keys[1].Name != "yubikey-b" ||
		string(keys[1].CredentialID) != string(b.CredentialID) || !keys[0].PublicKey.Equal(&a.Key.PublicKey) {
		t.Fatalf("parsed %+v", keys)
	}

	fa := strings.Fields(la)
	pub := fa[2]
	line := func(name, cred, pk string) string { return name + " " + cred + " " + pk + "\n" }
	// A point not on the curve: flip a bit of Y.
	raw := a.PublicKey()
	raw[64] ^= 1
	offCurve := approve.EncodeB64(raw)
	// The compressed form of a point (33 bytes) and a 64-byte X||Y.
	compressed := approve.EncodeB64(append([]byte{0x02 | (a.PublicKey()[64] & 1)}, a.PublicKey()[1:33]...))
	noPrefix := approve.EncodeB64(a.PublicKey()[1:])
	infinity := approve.EncodeB64(append([]byte{0x04}, make([]byte, 64)...))

	cases := []struct {
		name string
		data string
		want error
	}{
		{"empty", "", approve.ErrKeyFileEmpty},
		{"no final newline", strings.TrimSuffix(la, "\n"), approve.ErrKeyLine},
		{"blank line", la + "\n" + lb, approve.ErrKeyLine},
		{"comment", "# keys\n" + la, approve.ErrKeyLine},
		{"two fields", fa[0] + " " + fa[1] + "\n", approve.ErrKeyLine},
		{"four fields", strings.TrimSuffix(la, "\n") + " extra\n", approve.ErrKeyLine},
		{"double space", strings.Replace(la, " ", "  ", 1), approve.ErrKeyLine},
		{"tab", strings.Replace(la, " ", "\t", 1), approve.ErrKeyLine},
		{"CRLF", strings.TrimSuffix(la, "\n") + "\r\n", approve.ErrKeyPublicKey},
		{"name upper", line("YubiKey", fa[1], pub), approve.ErrKeyName},
		{"name too long", line(strings.Repeat("a", 33), fa[1], pub), approve.ErrKeyName},
		{"name underscore", line("yubi_key", fa[1], pub), approve.ErrKeyName},
		{"credid padding", line(fa[0], fa[1]+"=", pub), approve.ErrKeyCredentialID},
		{"credid bad char", line(fa[0], fa[1][:10]+"+"+fa[1][11:], pub), approve.ErrKeyCredentialID},
		{"credid too long", line(fa[0], strings.Repeat("A", 1028), pub), approve.ErrKeyCredentialID},
		{"pubkey padding", line(fa[0], fa[1], pub+"="), approve.ErrKeyPublicKey},
		{"pubkey not on curve", line(fa[0], fa[1], offCurve), approve.ErrKeyPublicKey},
		{"pubkey compressed", line(fa[0], fa[1], compressed), approve.ErrKeyPublicKey},
		{"pubkey without 0x04", line(fa[0], fa[1], noPrefix), approve.ErrKeyPublicKey},
		{"pubkey zero point", line(fa[0], fa[1], infinity), approve.ErrKeyPublicKey},
		{"pubkey short", line(fa[0], fa[1], pub[:86]), approve.ErrKeyPublicKey},
		{"pubkey long", line(fa[0], fa[1], pub+"AA"), approve.ErrKeyPublicKey},
		{"duplicate line", la + la, approve.ErrKeyDuplicateName},
		{"duplicate name", la + line("yubikey-a", strings.Fields(lb)[1], strings.Fields(lb)[2]), approve.ErrKeyDuplicateName},
		{"duplicate credential id", la + line("yubikey-b", fa[1], strings.Fields(lb)[2]), approve.ErrKeyDuplicateCred},
		{"duplicate public key", la + line("yubikey-b", strings.Fields(lb)[1], pub), approve.ErrKeyDuplicatePoint},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := approve.ParseKeys([]byte(c.data))
			if !errors.Is(err, c.want) || !errors.Is(err, approve.ErrConfig) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
}

func TestLoadKeys(t *testing.T) {
	a := mustAuth(t)
	la, _ := approve.FormatKey(enrolled("yubikey-a", a))
	dir := t.TempDir()
	p := dir + "/keys"
	if err := writeFile(p, la); err != nil {
		t.Fatal(err)
	}
	if k, err := approve.LoadKeys(p); err != nil || len(k) != 1 {
		t.Fatalf("%v %v", k, err)
	}
	if _, err := approve.LoadKeys(dir + "/missing"); !errors.Is(err, approve.ErrKeyFile) {
		t.Fatalf("missing file: %v", err)
	}
	if err := writeFile(p, strings.Repeat(la, (1<<20)/len(la)+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := approve.LoadKeys(p); !errors.Is(err, approve.ErrKeyFileTooLarge) {
		t.Fatalf("large file: %v", err)
	}
}

// FuzzParseRequest: never panics; whatever it accepts is canonical (Line
// gives back exactly the input) and well formed field by field.
func FuzzParseRequest(f *testing.F) {
	line, fields := validLine(f)
	f.Add(line)
	f.Add("live demo")
	f.Add("approved")
	f.Add(strings.Replace(line, fields[5], "0000000000", 1))
	f.Add(strings.Replace(line, fields[6], fields[6]+"=", 1))
	f.Add(strings.Replace(line, fields[4], "none", 1))
	f.Add(line + " ")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := approve.ParseRequest(s)
		if err != nil {
			if !errors.Is(err, approve.ErrMalformed) {
				t.Fatalf("error %v is not malformed", err)
			}
			return
		}
		if r.Line() != s {
			t.Fatalf("accepted a non-canonical line:\n%q\n%q", s, r.Line())
		}
		if err := r.Statement(testTarget).Validate(); err != nil {
			t.Fatalf("accepted a request whose statement is invalid: %v", err)
		}
	})
}

// FuzzParseClientData: never panics; whatever it accepts is valid JSON,
// one object, whose checked members (by exact name) agree with what
// encoding/json reads.
func FuzzParseClientData(f *testing.F) {
	ch := make([]byte, 32)
	o := softauthn.Options{RPID: testRPID, Origin: testOrigin, Challenge: ch}
	f.Add(softauthn.ClientData(o))
	o.CrossOrigin = "false"
	o.Extra = `,"other_keys_can_be_added_here":"x","n":[1,{"a":null}]`
	f.Add(softauthn.ClientData(o))
	o.DupChallenge = true
	f.Add(softauthn.ClientData(o))
	f.Add([]byte(`{"type":"webauthn.get"} `))
	f.Add([]byte(`{"type":"webauthn.get"}{}`))
	f.Add([]byte(`{"type":"webauthn.get","TYPE":1,"crossOrigin":true}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"a":"\ud800"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cd, err := approve.ParseClientData(data)
		if err != nil {
			if !errors.Is(err, approve.ErrInvalid) {
				t.Fatalf("error %v is not invalid", err)
			}
			return
		}
		if !json.Valid(data) {
			t.Fatalf("accepted invalid JSON %q", data)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("accepted %q that is not an object: %v", data, err)
		}
		for name, got := range map[string]struct {
			v   any
			has bool
		}{
			"type":        {cd.Type, cd.HasType},
			"challenge":   {cd.Challenge, cd.HasChallenge},
			"origin":      {cd.Origin, cd.HasOrigin},
			"crossOrigin": {cd.CrossOrigin, cd.HasCrossOrigin},
		} {
			v, ok := m[name]
			if ok != got.has || (ok && v != got.v) {
				t.Fatalf("%q: member %s: parsed %v (%v), encoding/json %v (%v)", data, name, got.v, got.has, v, ok)
			}
		}
	})
}

func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o644) }
