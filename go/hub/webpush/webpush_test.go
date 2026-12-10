package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RFC 8291 Appendix A, with the whitespace removed.
const (
	rfcPlaintext  = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"
	rfcASPublic   = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
	rfcASPrivate  = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
	rfcUAPublic   = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	rfcUAPrivate  = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
	rfcSalt       = "DGv6ra1nlYgDCS1FRnbzlw"
	rfcAuth       = "BTBZMqHH6r4Tts7J_aSIgg"
	rfcECDH       = "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs"
	rfcPRKKey     = "Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k"
	rfcKeyInfo    = "V2ViUHVzaDogaW5mbwAEJXGyvs3942BVGq8e0PTNNmwRzr5VX4m8t7GGpTM5FzFo7OLr4BhZe9MEebhuPI-OztV3ylkYfpJGmQ22ggCLDgT-M_SrDepxkU21WCP3O1SUj0EwbZIHMtu5pZpTKGSCIA5Zent7wmC6HCJ5mFgJkuk5cwAvMBKiiujwa7t45ewP"
	rfcIKM        = "S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg"
	rfcPRK        = "09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc"
	rfcCEK        = "oIhVW04MRdy2XN9CiKLxTg"
	rfcNonce      = "4h_95klXJ5E_qnoN"
	rfcHeader     = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
	rfcPadded     = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24C"
	rfcCiphertext = "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
)

func d(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return b
}

func TestRFC8291AppendixA(t *testing.T) {
	as, err := ecdh.P256().NewPrivateKey(d(t, rfcASPrivate))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(as.PublicKey().Bytes(), d(t, rfcASPublic)) {
		t.Fatal("as_public does not match as_private")
	}
	k, err := derive(as, d(t, rfcUAPublic), d(t, rfcAuth), d(t, rfcSalt))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		got  []byte
		want string
	}{
		{"ecdh_secret", k.ECDHSecret, rfcECDH},
		{"PRK_key", k.PRKKey, rfcPRKKey},
		{"key_info", k.KeyInfo, rfcKeyInfo},
		{"IKM", k.IKM, rfcIKM},
		{"PRK", k.PRK, rfcPRK},
		{"CEK", k.CEK, rfcCEK},
		{"NONCE", k.Nonce, rfcNonce},
	} {
		if b64.EncodeToString(c.got) != c.want {
			t.Errorf("%s = %s, want %s", c.name, b64.EncodeToString(c.got), c.want)
		}
	}
	out, err := encrypt(as, d(t, rfcSalt), d(t, rfcUAPublic), d(t, rfcAuth), d(t, rfcPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	want := append(d(t, rfcHeader), d(t, rfcCiphertext)...)
	if !bytes.Equal(out, want) {
		t.Fatalf("message\n got %s\nwant %s", b64.EncodeToString(out), b64.EncodeToString(want))
	}
	if len(d(t, rfcHeader)) != 86 {
		t.Fatal("header is not 86 bytes")
	}
	// And the receiver's side: ua_private decrypts it.
	if got := decryptForTest(t, d(t, rfcUAPrivate), d(t, rfcAuth), out); !bytes.Equal(got, d(t, rfcPlaintext)) {
		t.Fatalf("decrypted %q", got)
	}
	if !bytes.Equal(append(d(t, rfcPlaintext), 2), d(t, rfcPadded)) {
		t.Fatal("padded plaintext")
	}
}

// decryptForTest is the user agent's side of RFC 8291, written apart from
// encrypt (from the RFC's text) so a round trip checks both.
func decryptForTest(t *testing.T, uaPriv, auth, msg []byte) []byte {
	t.Helper()
	if len(msg) < 21 {
		t.Fatal("short message")
	}
	salt := msg[:16]
	rs := binary.BigEndian.Uint32(msg[16:20])
	idlen := int(msg[20])
	asPub := msg[21 : 21+idlen]
	ct := msg[21+idlen:]
	if rs != 4096 || idlen != 65 {
		t.Fatalf("rs %d idlen %d", rs, idlen)
	}
	priv, err := ecdh.P256().NewPrivateKey(uaPriv)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ecdh.P256().NewPublicKey(asPub)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	info := append(append([]byte("WebPush: info\x00"), priv.PublicKey().Bytes()...), asPub...)
	ikm, _ := hkdf.Key(sha256.New, secret, auth, string(info), 32)
	cek, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	blk, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(blk)
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pt) == 0 || pt[len(pt)-1] != 2 {
		t.Fatal("no last-record delimiter")
	}
	return pt[:len(pt)-1]
}

func TestEncryptRoundTrip(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(nil)
	auth := bytes.Repeat([]byte{7}, 16)
	msg := []byte(`{"title":"citadel v2026.12.10 is built"}`)
	out, err := Encrypt(ua.PublicKey().Bytes(), auth, msg)
	if err != nil {
		t.Fatal(err)
	}
	if got := decryptForTest(t, ua.Bytes(), auth, out); !bytes.Equal(got, msg) {
		t.Fatalf("%q", got)
	}
	if _, err := Encrypt(ua.PublicKey().Bytes(), auth, make([]byte, MaxPlaintext+1)); err == nil {
		t.Fatal("over-long message accepted")
	}
	if _, err := Encrypt([]byte{4, 1, 2}, auth, msg); err == nil {
		t.Fatal("bad point accepted")
	}
	if _, err := Encrypt(ua.PublicKey().Bytes(), auth[:15], msg); err == nil {
		t.Fatal("short auth accepted")
	}
}

// RFC 8292 section 2.4's example: its JWT's first two parts are exactly what
// JWT writes for those claims, and its signature (raw r || s) verifies with
// its key, as VerifyJWT reads signatures.
func TestRFC8292Example(t *testing.T) {
	const token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE0NTM1MjM3NjgsInN1YiI6Im1haWx0bzpwdXNoQGV4YW1wbGUuY29tIn0.i3CYb7t4xfxCDquptFOepC9GAu_HLGkMlMuCGSK2rpiUfnK9ojFwDXb1JrErtmysazNjjvW2L9OkSSHzvoD1oA"
	const key = "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic-dRuU_RCPCfA5aq9ojSwk5Y2EmClBPs"
	if !VerifyJWT(token, d(t, key)) {
		t.Fatal("the RFC's JWT does not verify")
	}
	v, err := NewVAPID()
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := v.JWT("https://push.example.net", time.Unix(1453523768, 0), "mailto:push@example.com")
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(jwt, ".")
	q := strings.Split(token, ".")
	if p[0] != q[0] || p[1] != q[1] {
		t.Fatalf("JWT header/body\n got %s.%s\nwant %s.%s", p[0], p[1], q[0], q[1])
	}
	if !VerifyJWT(jwt, v.Public()) || VerifyJWT(jwt, d(t, key)) {
		t.Fatal("own JWT does not verify with its own key only")
	}
	if len(d(t, p[2])) != 64 {
		t.Fatal("signature is not raw r||s")
	}
	w, err := ParseVAPID(v.Private())
	if err != nil || !bytes.Equal(w.Public(), v.Public()) {
		t.Fatal("ParseVAPID")
	}
}

func TestValidEndpoint(t *testing.T) {
	good := []string{
		"https://web.push.apple.com/QGnZ1vY4n0aBcD",
		"https://fcm.googleapis.com/fcm/send/abc:def",
		"https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
		"https://web.push.apple.com:443/x",
	}
	bad := []string{
		"http://web.push.apple.com/x",
		"https://push.apple.com/x",
		"https://evil.com/.push.apple.com",
		"https://web.push.apple.com.evil.com/x",
		"https://web.push.apple.com:8443/x",
		"https://user@web.push.apple.com/x",
		"https://127.0.0.1/x",
		"https://fcm.googleapis.com.evil/x",
		"https://WEB.PUSH.APPLE.COM/x",
		"https://web.push.apple.com/x#y",
		"https://web.push.apple.com/x y",
		"https://web.push.apple.com/" + strings.Repeat("a", 1100),
		"javascript:alert(1)",
		"",
	}
	for _, e := range good {
		if err := ValidEndpoint(e); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	for _, e := range bad {
		if ValidEndpoint(e) == nil {
			t.Errorf("%s accepted", e)
		}
	}
}

func TestSend(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(nil)
	auth := bytes.Repeat([]byte{9}, 16)
	v, _ := NewVAPID()
	var got []byte
	var hdr http.Header
	status := 201
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		hdr = r.Header.Clone()
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := &Sender{Key: v, Subject: "https://keisi-hub.example.ts.net", Client: srv.Client(), AllowAnyEndpoint: true}
	sub := Subscription{Endpoint: srv.URL + "/push/1", P256dh: b64.EncodeToString(ua.PublicKey().Bytes()), Auth: b64.EncodeToString(auth)}
	msg, _ := json.Marshal(map[string]string{"title": "x"})
	if err := s.Send(context.Background(), sub, msg, 3600); err != nil {
		t.Fatal(err)
	}
	if pt := decryptForTest(t, ua.Bytes(), auth, got); !bytes.Equal(pt, msg) {
		t.Fatalf("%q", pt)
	}
	if hdr.Get("Content-Encoding") != "aes128gcm" || hdr.Get("TTL") != "3600" {
		t.Fatal(hdr)
	}
	a := hdr.Get("Authorization")
	if !strings.HasPrefix(a, "vapid t=") || !strings.HasSuffix(a, ", k="+b64.EncodeToString(v.Public())) {
		t.Fatal(a)
	}
	jwt := strings.TrimSuffix(strings.TrimPrefix(a, "vapid t="), ", k="+b64.EncodeToString(v.Public()))
	if !VerifyJWT(jwt, v.Public()) {
		t.Fatal("JWT does not verify")
	}
	body, _ := b64.DecodeString(strings.Split(jwt, ".")[1])
	var claims struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(body, &claims); err != nil || claims.Aud != srv.URL || claims.Sub != s.Subject ||
		claims.Exp <= time.Now().Unix() || claims.Exp > time.Now().Add(24*time.Hour).Unix() {
		t.Fatalf("%s %+v", body, claims)
	}
	status = 410
	if err := s.Send(context.Background(), sub, msg, 60); err != ErrGone {
		t.Fatal(err)
	}
	s.AllowAnyEndpoint = false
	if err := s.Send(context.Background(), sub, msg, 60); err == nil {
		t.Fatal("sent to an endpoint off the allowlist")
	}
}
