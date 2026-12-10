// Package webpush sends Web Push messages with the standard library only:
// message encryption as RFC 8291 (aes128gcm, RFC 8188, with ECDH P-256 and
// HKDF-SHA-256) and the application server's identity as RFC 8292 (VAPID:
// an ES256 JWT in "Authorization: vapid t=<jwt>, k=<public key>").
//
// The hub must not be usable to send requests anywhere: a subscription's
// endpoint must be https, on port 443, on one of the push services browsers
// use (ValidEndpoint), and redirects are not followed.
package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

// RecordSize is the aes128gcm record size the hub declares (RFC 8291 uses
// 4096 in its example; a push message is one record).
const RecordSize = 4096

// MaxPlaintext is the largest message RFC 8291 section 4 allows: a push
// message is at most 4096 bytes, of which 86 are the header, 16 the AES-GCM
// tag and 1 the padding delimiter (3993 bytes).
const MaxPlaintext = 4096 - 86 - 16 - 1

// keys is the derivation of RFC 8291 section 3.4 (and RFC 8188's CEK and
// nonce), kept apart so a test can compare every intermediate value with
// RFC 8291 Appendix A.
type keys struct {
	ECDHSecret, PRKKey, KeyInfo, IKM, PRK, CEK, Nonce []byte
}

func derive(asPriv *ecdh.PrivateKey, uaPublic, authSecret, salt []byte) (*keys, error) {
	ua, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errors.New("webpush: the subscription's p256dh is not a P-256 point")
	}
	if len(authSecret) != 16 {
		return nil, errors.New("webpush: the subscription's auth secret is not 16 bytes")
	}
	if len(salt) != 16 {
		return nil, errors.New("webpush: salt must be 16 bytes")
	}
	k := &keys{}
	if k.ECDHSecret, err = asPriv.ECDH(ua); err != nil {
		return nil, err
	}
	asPublic := asPriv.PublicKey().Bytes()
	// PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)
	if k.PRKKey, err = hkdf.Extract(sha256.New, k.ECDHSecret, authSecret); err != nil {
		return nil, err
	}
	// key_info = "WebPush: info" || 0x00 || ua_public || as_public
	k.KeyInfo = append(append([]byte("WebPush: info\x00"), uaPublic...), asPublic...)
	// IKM = HMAC-SHA-256(PRK_key, key_info || 0x01)
	if k.IKM, err = hkdf.Expand(sha256.New, k.PRKKey, string(k.KeyInfo), 32); err != nil {
		return nil, err
	}
	// PRK = HMAC-SHA-256(salt, IKM)
	if k.PRK, err = hkdf.Extract(sha256.New, k.IKM, salt); err != nil {
		return nil, err
	}
	if k.CEK, err = hkdf.Expand(sha256.New, k.PRK, "Content-Encoding: aes128gcm\x00", 16); err != nil {
		return nil, err
	}
	if k.Nonce, err = hkdf.Expand(sha256.New, k.PRK, "Content-Encoding: nonce\x00", 12); err != nil {
		return nil, err
	}
	return k, nil
}

// encrypt is Encrypt with the application server's key pair and the salt
// given, so the RFC 8291 example can be reproduced byte for byte.
func encrypt(asPriv *ecdh.PrivateKey, salt, uaPublic, authSecret, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, errors.New("webpush: message too long")
	}
	k, err := derive(asPriv, uaPublic, authSecret, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k.CEK)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	asPublic := asPriv.PublicKey().Bytes()
	// Header (RFC 8188 section 2.1): salt(16) || rs(4) || idlen(1) || keyid.
	var out bytes.Buffer
	out.Write(salt)
	var rs [4]byte
	binary.BigEndian.PutUint32(rs[:], RecordSize)
	out.Write(rs[:])
	out.WriteByte(byte(len(asPublic)))
	out.Write(asPublic)
	// One record, the last: plaintext || 0x02, no padding.
	rec := append(append([]byte{}, plaintext...), 0x02)
	return gcm.Seal(out.Bytes(), k.Nonce, rec, nil), nil
}

// Encrypt encrypts plaintext for a subscription (its p256dh key and auth
// secret, decoded) as RFC 8291, with a fresh key pair and salt.
func Encrypt(uaPublic, authSecret, plaintext []byte) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(as, salt, uaPublic, authSecret, plaintext)
}

// ---- VAPID (RFC 8292) -------------------------------------------------------

// VAPID is the application server's signing key.
type VAPID struct {
	key *ecdsa.PrivateKey
}

// NewVAPID makes a fresh key.
func NewVAPID() (*VAPID, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &VAPID{k}, nil
}

// ParseVAPID rebuilds a key from its 32-byte private scalar.
func ParseVAPID(d []byte) (*VAPID, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, errors.New("webpush: not a P-256 private key")
	}
	return &VAPID{k}, nil
}

// Private is the 32-byte private scalar (to store).
func (v *VAPID) Private() []byte {
	b, err := v.key.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

// Public is the 65-byte uncompressed public key: the applicationServerKey
// a browser subscribes with, and the k= of the Authorization header.
func (v *VAPID) Public() []byte {
	b, err := v.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

// JWT is the ES256 token for a push service's origin aud, expiring at exp
// (at most 24 hours ahead), with contact sub (a mailto: or https: URL).
// The signature is JWS's: the raw 32-byte r and s, concatenated (not DER).
func (v *VAPID) JWT(aud string, exp time.Time, sub string) (string, error) {
	// Members in a fixed order, as RFC 8292's example writes them.
	header := `{"typ":"JWT","alg":"ES256"}`
	body := `{"aud":` + strconv.Quote(aud) + `,"exp":` + strconv.FormatInt(exp.Unix(), 10) + `,"sub":` + strconv.Quote(sub) + `}`
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(body))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, v.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig), nil
}

// VerifyJWT checks an ES256 JWS signature (raw r || s) over a token's first
// two parts with the uncompressed public key pub. For tests.
func VerifyJWT(token string, pub []byte) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return false
	}
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(pk, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// ---- subscriptions ----------------------------------------------------------

// Subscription is what PushManager.subscribe gives a page (PushSubscription
// .toJSON()): the endpoint and the two keys, base64url.
type Subscription struct {
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

// pushHosts are the push services the hub sends to: Apple (Safari on iOS
// and macOS), Google (Chrome) and Mozilla (Firefox). Apple's endpoints are
// on web.push.apple.com and may be on other subdomains of push.apple.com.
func allowedHost(h string) bool {
	switch h {
	case "fcm.googleapis.com", "updates.push.services.mozilla.com":
		return true
	}
	return strings.HasSuffix(h, ".push.apple.com") && len(h) > len(".push.apple.com")
}

// MaxEndpoint caps an endpoint URL's length.
const MaxEndpoint = 1024

// ValidEndpoint checks that an endpoint is an https URL on port 443 of an
// allowed push service, with nothing that could change where it goes
// (user info, a fragment, an IP literal).
func ValidEndpoint(endpoint string) error {
	if len(endpoint) > MaxEndpoint {
		return errors.New("webpush: endpoint too long")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("webpush: endpoint is not a plain https URL")
	}
	if p := u.Port(); p != "" && p != "443" {
		return errors.New("webpush: endpoint is not on port 443")
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil || host != strings.ToLower(host) || !allowedHost(host) {
		return errors.New("webpush: endpoint is not on an allowed push service")
	}
	for i := 0; i < len(endpoint); i++ {
		if endpoint[i] <= 0x20 || endpoint[i] >= 0x7f {
			return errors.New("webpush: endpoint is not printable ASCII")
		}
	}
	return nil
}

// Validate checks a subscription: the endpoint, a P-256 p256dh and a 16-byte
// auth secret.
func (s Subscription) Validate() error {
	if err := ValidEndpoint(s.Endpoint); err != nil {
		return err
	}
	pk, err := b64.Strict().DecodeString(s.P256dh)
	if err != nil {
		return errors.New("webpush: p256dh is not base64url")
	}
	if _, err := ecdh.P256().NewPublicKey(pk); err != nil {
		return errors.New("webpush: p256dh is not a P-256 point")
	}
	auth, err := b64.Strict().DecodeString(s.Auth)
	if err != nil || len(auth) != 16 {
		return errors.New("webpush: auth is not 16 bytes of base64url")
	}
	return nil
}

// ErrGone is a subscription the push service says no longer exists (404,
// 410): drop it.
var ErrGone = errors.New("webpush: subscription gone")

// Sender sends messages.
type Sender struct {
	Key *VAPID
	// Subject is the VAPID "sub": a mailto: or https: URL (the hub's origin).
	Subject string
	// Client sends the requests; nil means a client that follows no
	// redirect, uses no proxy and gives up after 30 seconds.
	Client *http.Client
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// AllowAnyEndpoint is for tests only (an httptest server is not a push
	// service).
	AllowAnyEndpoint bool
}

// DefaultClient is a client for push services.
func DefaultClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout: 15 * time.Second,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Send encrypts payload for sub and posts it, with a TTL in seconds.
func (s *Sender) Send(ctx context.Context, sub Subscription, payload []byte, ttl int) error {
	if !s.AllowAnyEndpoint {
		if err := sub.Validate(); err != nil {
			return err
		}
	}
	pk, err1 := b64.DecodeString(sub.P256dh)
	auth, err2 := b64.DecodeString(sub.Auth)
	if err1 != nil || err2 != nil {
		return errors.New("webpush: bad subscription keys")
	}
	body, err := Encrypt(pk, auth, payload)
	if err != nil {
		return err
	}
	u, err := url.Parse(sub.Endpoint)
	if err != nil {
		return errors.New("webpush: bad endpoint")
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	jwt, err := s.Key.JWT(u.Scheme+"://"+u.Host, now().Add(12*time.Hour), s.Subject)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("webpush: bad endpoint")
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(ttl))
	req.Header.Set("Urgency", "normal")
	req.Header.Set("Authorization", "vapid t="+jwt+", k="+b64.EncodeToString(s.Key.Public()))
	c := s.Client
	if c == nil {
		c = DefaultClient()
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("webpush: the push service could not be reached")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == 404 || resp.StatusCode == 410:
		return ErrGone
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	}
	return fmt.Errorf("webpush: the push service answered HTTP %d", resp.StatusCode)
}
