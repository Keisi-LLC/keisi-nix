package hub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/hub/safe"
)

// Sessions. The cookie holds 32 random bytes (hex); the hub keeps only its
// SHA-256, so the sessions file does not hold usable cookies.
const (
	cookieName  = "__Host-keisi-hub"
	sessionLife = 30 * 24 * time.Hour
	maxSessions = 64
)

// LoginPrefix starts the text whose SHA-256 is a login challenge. An
// approval's challenge is SHA-256 of a statement starting
// approve.StatementPrefix ("keisi-approve-v1 "), so no login assertion can
// be an approval's and no approval's can be a login's; each is also checked
// only against its own single-use pending record.
const LoginPrefix = "keisi-hub-login-v1 "

type session struct {
	Hash    string    `json:"hash"` // hex SHA-256 of the cookie value
	CSRF    string    `json:"csrf"` // 64 hex
	Key     string    `json:"key"`  // the enrolled key that logged in
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

type sessionFile struct {
	Version  int        `json:"version"`
	Sessions []*session `json:"sessions"`
}

type sessionStore struct {
	path string
	now  func() time.Time
	mu   sync.Mutex
	byID map[string]*session
}

func newSessionStore(path string, now func() time.Time) *sessionStore {
	return &sessionStore{path: path, now: now, byID: map[string]*session{}}
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func loadSessions(path string, now func() time.Time) (*sessionStore, error) {
	st := newSessionStore(path, now)
	var f sessionFile
	if err := readJSONFile(path, 1<<20, &f); err != nil {
		if errors.Is(err, errNotExist) {
			return st, nil
		}
		return nil, err
	}
	if f.Version != 1 {
		return nil, errCorrupt
	}
	for _, x := range f.Sessions {
		if x == nil || !hex64.MatchString(x.Hash) || !hex64.MatchString(x.CSRF) {
			return nil, errCorrupt
		}
		if _, err := safe.ParseKeyName(x.Key); err != nil {
			return nil, errCorrupt
		}
		if x.Expires.After(now()) {
			st.byID[x.Hash] = x
		}
	}
	return st, nil
}

func (st *sessionStore) saveLocked() error {
	f := sessionFile{Version: 1, Sessions: []*session{}}
	for _, x := range st.byID {
		f.Sessions = append(f.Sessions, x)
	}
	sort.Slice(f.Sessions, func(i, j int) bool { return f.Sessions[i].Created.Before(f.Sessions[j].Created) })
	return writeJSONFile(st.path, f)
}

func hashCookie(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// create makes a session for key; it returns the cookie value.
func (st *sessionStore) create(key string) (string, *session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	for h, x := range st.byID {
		if !x.Expires.After(now) {
			delete(st.byID, h)
		}
	}
	for len(st.byID) >= maxSessions { // drop the oldest
		var oldest *session
		for _, x := range st.byID {
			if oldest == nil || x.Created.Before(oldest.Created) {
				oldest = x
			}
		}
		delete(st.byID, oldest.Hash)
	}
	v := randomHex(32)
	x := &session{Hash: hashCookie(v), CSRF: randomHex(32), Key: key, Created: now, Expires: now.Add(sessionLife)}
	st.byID[x.Hash] = x
	if err := st.saveLocked(); err != nil {
		delete(st.byID, x.Hash)
		return "", nil, err
	}
	return v, x, nil
}

func (st *sessionStore) lookup(v string) *session {
	if !hex64.MatchString(v) {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	x, ok := st.byID[hashCookie(v)]
	if !ok || !x.Expires.After(st.now()) {
		return nil
	}
	return x
}

// delete ends a session; it is gone from memory at once, and the error is
// that of saving the file.
func (st *sessionStore) delete(hash string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.byID, hash)
	return st.saveLocked()
}

// sessionFor is the request's session, or nil. Exactly one cookie of the
// hub's name is accepted.
func (s *Server) sessionFor(r *http.Request) *session {
	var val string
	n := 0
	for _, c := range r.Cookies() {
		if c.Name == cookieName {
			val = c.Value
			n++
		}
	}
	if n != 1 {
		return nil
	}
	sess := s.sessions.lookup(val)
	// A session lasts only while the key that opened it is enrolled (and
	// in the enrol-only state there is none).
	if sess == nil || !s.keyEnrolled(sess.Key) {
		return nil
	}
	return sess
}

func (s *Server) keyEnrolled(name string) bool {
	for _, k := range s.keys {
		if k.Name == name {
			return true
		}
	}
	return false
}

func setSessionCookie(w http.ResponseWriter, v string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: v, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// ---- login ------------------------------------------------------------------

const (
	loginLife = 5 * time.Minute
	// A client address holds at most maxLoginsPerAddr challenges (a new one
	// replaces its own oldest), so one device cannot push out another's.
	// The table holds that many for every address the limiter tracks.
	maxLoginsPerAddr = 4
	maxPendingLogin  = maxLoginsPerAddr * limiterClients
)

type pendingLogin struct {
	challenge []byte
	expires   time.Time
	addr      string // the client address that asked (clientAddr)
}

// loginStore holds login challenges in memory: single use, 5 minutes, at
// most maxLoginsPerAddr per client address.
type loginStore struct {
	mu sync.Mutex
	m  map[string]pendingLogin
}

func newLoginStore() *loginStore { return &loginStore{m: map[string]pendingLogin{}} }

// take removes and returns a pending login.
func (ls *loginStore) take(id string, now time.Time) (pendingLogin, bool) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	p, ok := ls.m[id]
	delete(ls.m, id)
	if !ok || now.After(p.expires) {
		return pendingLogin{}, false
	}
	return p, true
}

func (ls *loginStore) add(id string, p pendingLogin, now time.Time) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for k, x := range ls.m {
		if now.After(x.expires) {
			delete(ls.m, k)
		}
	}
	// The oldest of this address's, then (only with more addresses than
	// the limiter tracks) the oldest of all.
	for ls.evictOldest(func(x pendingLogin) bool { return x.addr == p.addr }, maxLoginsPerAddr) {
	}
	for ls.evictOldest(func(pendingLogin) bool { return true }, maxPendingLogin) {
	}
	ls.m[id] = p
}

// evictOldest removes the oldest entry that match accepts, if at least max
// of them are held; it reports whether it removed one.
func (ls *loginStore) evictOldest(match func(pendingLogin) bool, max int) bool {
	n, oldest, found := 0, "", false
	for k, x := range ls.m {
		if !match(x) {
			continue
		}
		n++
		if !found || x.expires.Before(ls.m[oldest].expires) {
			oldest, found = k, true
		}
	}
	if n < max || !found {
		return false
	}
	delete(ls.m, oldest)
	return true
}

// credentialIDs are the enrolled keys' credential ids, base64url.
func (s *Server) credentialIDs() []string {
	ids := make([]string, len(s.keys))
	for i, k := range s.keys {
		ids[i] = approve.EncodeB64(k.CredentialID)
	}
	return ids
}

func (s *Server) userVerification() string {
	if s.cfg.RequireUserVerification {
		return "required"
	}
	return "discouraged"
}

// assertionJSON is an assertion as the pages post it: base64url without
// padding, as the protocol encodes it.
type assertionJSON struct {
	CredentialID      string `json:"credentialId"`
	AuthenticatorData string `json:"authenticatorData"`
	ClientDataJSON    string `json:"clientDataJSON"`
	Signature         string `json:"signature"`
}

// decode checks the four fields as the server will (approve.ParseAssertion).
func (a assertionJSON) decode() (approve.Assertion, error) {
	return approve.ParseAssertion(a.CredentialID, a.AuthenticatorData, a.ClientDataJSON, a.Signature)
}

func (s *Server) postLoginBegin(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if !s.beginRL.allow(clientAddr(r), now) {
		jsonError(w, http.StatusTooManyRequests, "rate")
		return
	}
	if s.enrolOnly() {
		jsonError(w, http.StatusConflict, "no-keys")
		return
	}
	id, err1 := safe.ParseID(newID())
	random, err2 := safe.ParseToken(randomHex(32))
	text := safe.LoginStatement(random)
	ch := sha256.Sum256([]byte(text.String()))
	challenge, err3 := safe.ParseB64(approve.EncodeB64(ch[:]))
	creds, rpID, uv, err4 := s.webauthnParams()
	if err := errors.Join(err1, err2, err3, err4); err != nil || !strings.HasPrefix(text.String(), LoginPrefix) {
		s.logf("keisi-hub: login: a value does not check: %v", err)
		jsonError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.logins.add(id.String(), pendingLogin{challenge: ch[:], expires: now.Add(loginLife), addr: clientAddr(r)}, now)
	writeJSONResponse(w, http.StatusOK, loginBeginReply{
		OK: true, ID: id, Challenge: challenge, Statement: text,
		CredentialIDs: creds, RPID: rpID, UserVerification: uv,
		Timeout: int(loginLife / time.Millisecond),
	})
}

// webauthnParams are the enrolled credential ids, the rpId and the
// userVerification word, checked.
func (s *Server) webauthnParams() ([]safe.B64, safe.Host, safe.Code, error) {
	var errs []error
	ids := []safe.B64{}
	for _, c := range s.credentialIDs() {
		b, err := safe.ParseB64(c)
		errs = append(errs, err)
		ids = append(ids, b)
	}
	host, err := safe.ParseHost(s.cfg.RPID)
	errs = append(errs, err)
	uv, err := safe.ParseCode(s.userVerification())
	errs = append(errs, err)
	return ids, host, uv, errors.Join(errs...)
}

func (s *Server) postLoginFinish(w http.ResponseWriter, r *http.Request) {
	// Not rate limited: a finish needs a challenge from /login/begin, which
	// is, and each challenge is used once.
	now := s.now()
	var req struct {
		ID string `json:"id"`
		assertionJSON
	}
	if err := readJSON(r, &req); err != nil || !idRe.MatchString(req.ID) {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	p, ok := s.logins.take(req.ID, now)
	if !ok {
		jsonError(w, http.StatusForbidden, "expired")
		return
	}
	a, err := req.assertionJSON.decode()
	if err != nil {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	key, err := approve.Verify(s.acfg, s.keys, p.challenge, a)
	if err != nil {
		s.logf("keisi-hub: login refused: %v", err)
		jsonError(w, http.StatusForbidden, "refused")
		return
	}
	v, _, err := s.sessions.create(key.Name)
	if err != nil {
		s.logf("keisi-hub: cannot save the session: %v", err)
		jsonError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.logf("keisi-hub: login by %s", key.Name)
	setSessionCookie(w, v, int(sessionLife/time.Second))
	writeJSONResponse(w, http.StatusOK, okReply{OK: true})
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request, sess *session) {
	err := s.sessions.delete(sess.Hash)
	setSessionCookie(w, "", -1)
	if err != nil {
		// Ended for this run of the hub, but the file still holds it: it
		// would come back at the next start.
		s.logf("keisi-hub: logout: cannot save sessions.json: %v", err)
		s.problem("sessions.json could not be saved at a logout; the session may come back when the hub restarts (%v)", err)
		s.textError(w, r, http.StatusInternalServerError, "You are signed out here, but the hub could not save that; the session may come back when the hub restarts. See /problems.")
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	s.renderScript(w, http.StatusOK, pageLogin, loginView{SignedIn: s.sessionFor(r) != nil, RequireUV: s.cfg.RequireUserVerification, NoKeys: s.enrolOnly(),
		TestGitHub: s.cfg.TestGitHubBaseURL != ""})
}

// ---- enrolment ----------------------------------------------------------------

func (s *Server) getEnroll(w http.ResponseWriter, r *http.Request) {
	host, err := safe.ParseHost(s.cfg.RPID)
	if err != nil {
		s.textError(w, r, 500, "The hub's rpId is not a host name.")
		return
	}
	s.renderScript(w, http.StatusOK, pageEnroll, enrollView{RPID: host, RequireUV: s.cfg.RequireUserVerification})
}

// postEnrollParse turns what navigator.credentials.create gave into the
// lines to paste into the NixOS configuration. It stores nothing: a key
// works only once the operator adds it to the reviewed configuration.
func (s *Server) postEnrollParse(w http.ResponseWriter, r *http.Request) {
	if !s.enrollRL.allow(clientAddr(r), s.now()) {
		jsonError(w, http.StatusTooManyRequests, "rate")
		return
	}
	var req struct {
		Name              string `json:"name"`
		CredentialID      string `json:"credentialId"`
		PublicKey         string `json:"publicKey"`         // SPKI DER (getPublicKey()), or "" (checked against the attestationObject)
		AttestationObject string `json:"attestationObject"` // CBOR, always
	}
	if err := readJSON(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	if _, err := safe.ParseKeyName(req.Name); err != nil {
		jsonError(w, http.StatusBadRequest, "name")
		return
	}
	cred, err := decodeB64Field(req.CredentialID, approve.MaxCredentialIDChars)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "credential")
		return
	}
	// The attestationObject is required: its authenticator data says what
	// kind of credential this is (the flags), whatever getPublicKey() gave.
	if req.AttestationObject == "" {
		jsonError(w, http.StatusBadRequest, "attestation")
		return
	}
	att, err := decodeB64Field(req.AttestationObject, 16384)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "attestation")
		return
	}
	credFromAtt, pub, flags, err := parseAttestationObject(att, s.cfg.RPID)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "attestation")
		return
	}
	if subtle.ConstantTimeCompare(credFromAtt, cred) != 1 {
		jsonError(w, http.StatusBadRequest, "credential")
		return
	}
	// BE (backup eligible) or BS (backed up): a synced passkey (iCloud
	// Keychain, a phone), which the servers refuse (approve.ErrBackup).
	if flags&(approve.FlagBE|approve.FlagBS) != 0 {
		jsonError(w, http.StatusBadRequest, "synced")
		return
	}
	if s.cfg.RequireUserVerification && flags&approve.FlagUV == 0 {
		jsonError(w, http.StatusBadRequest, "no-uv")
		return
	}
	if req.PublicKey != "" {
		der, err := decodeB64Field(req.PublicKey, 1024)
		if err != nil {
			jsonError(w, http.StatusBadRequest, "key")
			return
		}
		k, err := x509.ParsePKIXPublicKey(der)
		ek, ok := k.(*ecdsa.PublicKey)
		if err != nil || !ok || ek.Curve != elliptic.P256() {
			jsonError(w, http.StatusBadRequest, "not-p256")
			return
		}
		if !ek.Equal(pub) {
			jsonError(w, http.StatusBadRequest, "key-mismatch")
			return
		}
	}
	line, err := approve.FormatKey(approve.Key{Name: req.Name, CredentialID: cred, PublicKey: pub})
	if err != nil {
		jsonError(w, http.StatusBadRequest, "key")
		return
	}
	// The same line must parse as the servers' keys file does.
	keys, err := approve.ParseKeys([]byte(line))
	if err != nil || len(keys) != 1 {
		jsonError(w, http.StatusBadRequest, "key")
		return
	}
	point, _ := pub.Bytes()
	name, err1 := safe.ParseKeyName(req.Name)
	credB, err2 := safe.ParseB64(approve.EncodeB64(cred))
	pubB, err3 := safe.ParseB64(approve.EncodeB64(point))
	keysLine := safe.KeysFileLine(name, credB, pubB)
	// The line must be exactly what package approve writes.
	if errors.Join(err1, err2, err3) != nil || keysLine.String()+"\n" != line {
		jsonError(w, http.StatusBadRequest, "key")
		return
	}
	writeJSONResponse(w, http.StatusOK, enrollReply{OK: true, Nix: safe.NixKeyEntry(name, credB, pubB), Line: keysLine})
}

var b64FieldRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// decodeB64Field decodes base64url without padding, canonical, non-empty,
// at most max characters.
func decodeB64Field(s string, max int) ([]byte, error) {
	if len(s) == 0 || len(s) > max || !b64FieldRe.MatchString(s) {
		return nil, errors.New("bad base64url")
	}
	b, err := b64.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("bad base64url")
	}
	return b, nil
}
