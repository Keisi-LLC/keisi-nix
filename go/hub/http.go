package hub

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/hub/safe"
)

// Body caps.
const (
	maxFormBody = 16 << 10
	maxJSONBody = 64 << 10
)

// cspNone is the policy of every response that is not a page.
const cspNone = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// handlerFunc is a handler that needs a session.
type handlerFunc func(w http.ResponseWriter, r *http.Request, sess *session)

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	// Public.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login/begin", s.public(s.postLoginBegin))
	mux.HandleFunc("POST /login/finish", s.public(s.postLoginFinish))
	mux.HandleFunc("GET /enroll", s.getEnroll)
	mux.HandleFunc("POST /enroll/parse", s.public(s.postEnrollParse))
	mux.HandleFunc("GET /static/{file}", s.getStatic)
	mux.HandleFunc("GET /sw.js", s.getServiceWorker)
	mux.HandleFunc("GET /manifest.webmanifest", s.getManifest)
	mux.HandleFunc("GET /apple-touch-icon.png", s.getTouchIcon)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })

	// Session required.
	mux.HandleFunc("GET /{$}", s.authed(s.getDashboard))
	mux.HandleFunc("GET /history", s.authed(s.getHistory))
	mux.HandleFunc("GET /problems", s.authed(s.getProblems))
	mux.HandleFunc("POST /review", s.authed(s.postReview))
	mux.HandleFunc("GET /review/{id}", s.authed(s.getReview))
	mux.HandleFunc("GET /review/{id}/{kind}/{n}", s.authed(s.getItem))
	mux.HandleFunc("GET /review/{id}/diff", s.authed(s.getDiff))
	mux.HandleFunc("GET /review/{id}/approve", s.authed(s.getApprove))
	mux.HandleFunc("POST /review/{id}/prepare", s.authed(s.postPrepare))
	mux.HandleFunc("POST /review/{id}/approve", s.authed(s.postApprove))
	mux.HandleFunc("POST /review/{id}/ask", s.authed(s.postAsk))
	mux.HandleFunc("GET /offer/{app}/{target}", s.authed(s.getOffer))
	mux.HandleFunc("POST /back", s.authed(s.postBack))
	mux.HandleFunc("POST /app/{app}/retry", s.authed(s.postRetry))
	mux.HandleFunc("GET /job/{id}", s.authed(s.getJob))
	mux.HandleFunc("POST /push/subscribe", s.authed(s.postPushSubscribe))
	mux.HandleFunc("POST /push/unsubscribe", s.authed(s.postPushUnsubscribe))
	mux.HandleFunc("POST /refresh", s.authed(s.postRefresh))
	mux.HandleFunc("POST /logout", s.authed(s.postLogout))
	mux.HandleFunc("/", s.authed(func(w http.ResponseWriter, r *http.Request, _ *session) {
		s.textError(w, r, http.StatusNotFound, "There is no such page.")
	}))
	return s.headers(mux)
}

// headers sets what every response carries; pages replace the CSP.
func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		// The hub is only ever https (Caddy, a tailnet certificate).
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: under no-referrer a browser sends
		// "Origin: null" with a form POST (Fetch, "append a request Origin
		// header"), and sameOrigin refuses every form the hub serves. Other
		// origins (the dashboard's tailnet links, e.g. AppShelf) still get no
		// Referer.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", cspNone)
		next.ServeHTTP(w, r)
	})
}

// sameOrigin checks a POST's Origin header against the configured origin,
// exactly.
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Values("Origin")
	return len(o) == 1 && o[0] == s.cfg.Origin
}

// public wraps a public POST: Origin checked, body capped.
func (s *Server) public(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sameOrigin(r) {
			jsonError(w, http.StatusForbidden, "origin")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		h(w, r)
	}
}

// authed wraps a handler that needs a session. Without one, a GET goes to
// /login and anything else is 401. A POST also needs the Origin header and
// the session's CSRF token (form field "csrf" or header X-CSRF-Token),
// compared in constant time.
func (s *Server) authed(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.sessionFor(r)
		if sess == nil {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			jsonError(w, http.StatusUnauthorized, "session")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sameOrigin(r) {
				jsonError(w, http.StatusForbidden, "origin")
				return
			}
			limit := int64(maxFormBody)
			if isJSON(r) {
				limit = maxJSONBody
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			token := r.Header.Get("X-CSRF-Token")
			if token == "" && !isJSON(r) {
				if err := r.ParseForm(); err != nil {
					jsonError(w, http.StatusBadRequest, "form")
					return
				}
				token = r.PostForm.Get("csrf")
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
				jsonError(w, http.StatusForbidden, "csrf")
				return
			}
		}
		h(w, r, sess)
	}
}

func isJSON(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	return ct == "application/json" || strings.HasPrefix(ct, "application/json;")
}

// jsonError answers a script (or curl) with a fixed code word.
func jsonError(w http.ResponseWriter, status int, code string) {
	c, err := safe.ParseCode(code)
	if err != nil {
		status, c = http.StatusInternalServerError, codeInternal
	}
	writeJSONResponse(w, status, codeReply{OK: false, Code: c})
}

var codeInternal, _ = safe.ParseCode("internal")

// reply is an answer to a script: one of the types below, whose fields are
// only package safe's types, numbers and booleans (TestRepliesHoldNoText
// walks replyTypes).
type reply interface{ isReply() }

type okReply struct {
	OK bool `json:"ok"`
}

type codeReply struct {
	OK   bool      `json:"ok"`
	Code safe.Code `json:"code"`
}

type loginBeginReply struct {
	OK               bool       `json:"ok"`
	ID               safe.ID    `json:"id"`
	Challenge        safe.B64   `json:"challenge"`
	Statement        safe.Built `json:"statement"` // what the challenge is the SHA-256 of
	CredentialIDs    []safe.B64 `json:"credentialIds"`
	RPID             safe.Host  `json:"rpId"`
	UserVerification safe.Code  `json:"userVerification"`
	Timeout          int        `json:"timeout"`
}

type enrollReply struct {
	OK   bool       `json:"ok"`
	Nix  safe.Built `json:"nix"`
	Line safe.Built `json:"line"`
}

type prepareReply struct {
	OK               bool       `json:"ok"`
	Statement        safe.Built `json:"statement"`
	Challenge        safe.B64   `json:"challenge"`
	CredentialIDs    []safe.B64 `json:"credentialIds"`
	RPID             safe.Host  `json:"rpId"`
	UserVerification safe.Code  `json:"userVerification"`
	SHA256           safe.Hash  `json:"sha256"`
	NotAfter         int64      `json:"notAfter"`
	Nonce            safe.Nonce `json:"nonce"`
}

type approveReply struct {
	OK  bool    `json:"ok"`
	Job safe.ID `json:"job"`
}

func (okReply) isReply()         {}
func (codeReply) isReply()       {}
func (loginBeginReply) isReply() {}
func (enrollReply) isReply()     {}
func (prepareReply) isReply()    {}
func (approveReply) isReply()    {}

// replyTypes lists every reply type, for the test.
var replyTypes = []reply{okReply{}, codeReply{}, loginBeginReply{}, enrollReply{}, prepareReply{}, approveReply{}}

func writeJSONResponse(w http.ResponseWriter, status int, v reply) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = 500, []byte(`{"ok":false,"code":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(append(b, '\n'))
}

// readJSON decodes a request body strictly into v.
func readJSON(r *http.Request, v any) error {
	if !isJSON(r) {
		return errors.New("not JSON")
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return decodeStrict(b, v)
}

// pathID is the {id} path value, if it is an id the hub could have made.
func pathID(r *http.Request) (string, bool) {
	id := r.PathValue("id")
	return id, idRe.MatchString(id)
}

// pathN is a positive item number (no sign, no leading zero).
func pathN(r *http.Request) (int, bool) {
	s := r.PathValue("n")
	if len(s) == 0 || len(s) > 6 || s[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0
}

// Rate limits on the public POSTs, per client address: /login/begin and
// /enroll/parse have separate budgets; /login/finish is not charged (it
// needs a challenge from /login/begin, which is).
const (
	beginPerMinute  = 30
	enrollPerMinute = 20
	limiterClients  = 256
)

// clientAddr is the client's address as Caddy reports it: the last address
// in X-Forwarded-For, which Caddy sets (it does not trust a client's own
// forwarding headers, and anything a client sent would come before the
// address Caddy appends). "" if there is none, or it is not an IP address:
// those requests share one budget.
func clientAddr(r *http.Request) string {
	v := r.Header.Values("X-Forwarded-For")
	if len(v) == 0 {
		return ""
	}
	last := v[len(v)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	a, err := netip.ParseAddr(strings.TrimSpace(last))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// limiter allows max events per window for each key; it keeps at most
// maxKeys keys, dropping the one whose window started first.
type limiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	maxKeys int
	m       map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

func newLimiter(max int, window time.Duration, maxKeys int) *limiter {
	return &limiter{max: max, window: window, maxKeys: maxKeys, m: map[string]*bucket{}}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.m[key]
	if !ok {
		for k, x := range l.m {
			if now.Sub(x.start) >= l.window {
				delete(l.m, k)
			}
		}
		for len(l.m) >= l.maxKeys {
			oldest, found := "", false
			for k, x := range l.m {
				if !found || x.start.Before(l.m[oldest].start) {
					oldest, found = k, true
				}
			}
			delete(l.m, oldest)
		}
		b = &bucket{start: now}
		l.m[key] = b
	}
	if now.Sub(b.start) >= l.window {
		b.start, b.n = now, 0
	}
	if b.n >= l.max {
		return false
	}
	b.n++
	return true
}
