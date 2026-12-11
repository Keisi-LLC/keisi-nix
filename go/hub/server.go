// Package hub is keisi-hub: a small web service that shows what is live on
// each server, reviews a release with keisi-ship's rules (package review),
// and sends a deploy that an enrolled WebAuthn key approved to the server's
// shiphub user, which verifies the approval itself (package approve).
//
// Two kinds of page, kept apart by structure (render.go, views.go):
//
//   - script pages (login, enroll, dashboard, approve) load one static
//     script from the hub and show only values of package safe's types,
//     numbers, booleans and times: never repo text or a server's output;
//   - text pages (review, files, jobs, history, refusals) show repo text
//     and server output, escaped by html/template, and carry no script: their
//     Content-Security-Policy forbids any.
//
// Every page but /login, /enroll, /healthz and the static files needs a
// session, which starts with a WebAuthn login by an enrolled key. Every POST
// needs an Origin header equal to the configured origin, and, with a
// session, its CSRF token.
package hub

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/hub/webpush"
	"keisi.dev/keisi-nix/go/review"
)

// Deps are what the hub talks to; cmd/keisi-hub makes the real ones, tests
// fakes.
type Deps struct {
	GitHub review.GitHub
	Remote Remote
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// PushClient sends Web Push requests (nil: webpush.DefaultClient()).
	PushClient *http.Client
	// PushAnyEndpoint is for tests only: accept a subscription endpoint off
	// the push-service allowlist.
	PushAnyEndpoint bool
	// Logf logs (nil: log.Printf). Nothing secret is ever passed to it.
	Logf func(format string, args ...any)
}

// Server is the hub.
type Server struct {
	cfg    *Config
	acfg   approve.Config
	keys   []approve.Key
	rev    *review.Reviewer
	gh     review.GitHub
	remote Remote
	now    func() time.Time
	logf   func(string, ...any)
	dir    string
	start  time.Time

	push       *webpush.Sender
	vapid      *webpush.VAPID
	pushAnyEnd bool

	scriptPages map[scriptPage]*template.Template
	textPages   map[textPage]*template.Template
	handler     http.Handler

	sessions *sessionStore
	logins   *loginStore
	beginRL  *limiter
	enrollRL *limiter

	mu          sync.Mutex
	reviewLocks map[string]*sync.Mutex
	running     map[string]string // "<app> <target>" -> job id
	createMu    sync.Mutex        // one POST /review at a time
	problems    []string          // damaged state found (hub-written text)
	reported    map[string]bool   // problemOnce keys already reported

	jobsCtx    context.Context
	jobsCancel context.CancelFunc
	jobsWG     sync.WaitGroup

	dash *dashboard
}

// New makes the hub: it reads the enrolled keys, makes the state
// directories, loads the state and recovers jobs that were running when the
// hub last stopped (their outcome is unknown).
func New(cfg *Config, d Deps) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if d.GitHub == nil || d.Remote == nil {
		return nil, errors.New("hub: GitHub and Remote are required")
	}
	s := &Server{
		cfg:         cfg,
		acfg:        approve.Config{RPID: cfg.RPID, Origin: cfg.Origin, RequireUserVerification: cfg.RequireUserVerification},
		gh:          d.GitHub,
		remote:      d.Remote,
		now:         d.Now,
		logf:        d.Logf,
		dir:         cfg.StateDir,
		pushAnyEnd:  d.PushAnyEndpoint,
		reviewLocks: map[string]*sync.Mutex{},
		running:     map[string]string{},
		logins:      newLoginStore(),
		beginRL:     newLimiter(beginPerMinute, time.Minute, limiterClients),
		enrollRL:    newLimiter(enrollPerMinute, time.Minute, limiterClients),
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	s.start = s.now()
	// No keys file configured: enrol-only (s.keys is empty). A configured
	// one must load; approve.LoadKeys refuses an empty file.
	if cfg.EnrolledKeysFile != "" {
		keys, err := approve.LoadKeys(cfg.EnrolledKeysFile)
		if err != nil {
			return nil, fmt.Errorf("hub: enrolled keys: %w", err)
		}
		s.keys = keys
	} else {
		s.logf("keisi-hub: no approval keys are enrolled: serving only /enroll (and /login, which says so) until one is added to the configuration")
	}
	rc, err := cfg.reviewConfig()
	if err != nil {
		return nil, err
	}
	if s.rev, err = review.New(d.GitHub, rc, review.Options{}); err != nil {
		return nil, err
	}
	for _, sub := range []string{"", "reviews", "jobs", "push"} {
		if err := mkdirs(filepath.Join(s.dir, sub)); err != nil {
			return nil, fmt.Errorf("hub: state directory: %w", err)
		}
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	if s.sessions, err = loadSessions(filepath.Join(s.dir, "sessions.json"), s.now); err != nil {
		s.problem("sessions.json is damaged; every session was dropped (%v)", err)
		s.sessions = newSessionStore(filepath.Join(s.dir, "sessions.json"), s.now)
	}
	if err := s.loadVAPID(); err != nil {
		return nil, err
	}
	s.push = &webpush.Sender{Key: s.vapid, Subject: cfg.Origin, Client: d.PushClient, Now: s.now, AllowAnyEndpoint: d.PushAnyEndpoint}
	s.dash = newDashboard(s)
	s.jobsCtx, s.jobsCancel = context.WithCancel(context.Background())
	s.recoverJobs()
	s.cleanup()
	s.handler = s.routes()
	return s, nil
}

// problem records damaged state for the operator (the /problems page) and
// the journal. The text is the hub's own (paths and fixed words).
func (s *Server) problem(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	s.logf("keisi-hub: problem: %s", msg)
	s.mu.Lock()
	s.problems = append(s.problems, s.now().UTC().Format(time.RFC3339)+" "+msg)
	if len(s.problems) > 100 {
		s.problems = s.problems[len(s.problems)-100:]
	}
	s.mu.Unlock()
}

// problemOnce is problem, once per key while the hub runs.
func (s *Server) problemOnce(key, format string, args ...any) {
	s.mu.Lock()
	if s.reported == nil {
		s.reported = map[string]bool{}
	}
	done := s.reported[key]
	s.reported[key] = true
	s.mu.Unlock()
	if !done {
		s.problem(format, args...)
	}
}

func (s *Server) problemList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.problems...)
}

// enrolOnly reports the first-install state: no approval key enrolled.
func (s *Server) enrolOnly() bool { return len(s.keys) == 0 }

// Handler is the hub's HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// Run serves until ctx ends, polling the servers and GitHub meanwhile; then
// it shuts down: no new requests, the running deploy jobs get grace to
// finish, then are cancelled (and recorded as outcome unknown).
func (s *Server) Run(ctx context.Context, srv *http.Server, serve func() error) error {
	pollCtx, stopPoll := context.WithCancel(ctx)
	var pollWG sync.WaitGroup
	// Enrol-only: nobody can sign in to see the dashboard, so nothing is
	// polled (no ssh to the servers, no GitHub calls).
	if s.enrolOnly() {
		s.logf("keisi-hub: enrol-only: not polling")
	} else {
		pollWG.Add(1)
		go func() { defer pollWG.Done(); s.dash.loop(pollCtx) }()
	}

	errc := make(chan error, 1)
	go func() { errc <- serve() }()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	stopPoll()
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	s.Shutdown(60 * time.Second)
	pollWG.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// Shutdown waits up to grace for running jobs, then cancels them.
func (s *Server) Shutdown(grace time.Duration) {
	done := make(chan struct{})
	go func() { s.jobsWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		s.jobsCancel()
		<-done
	}
	s.jobsCancel()
}

// NewHTTPServer is an http.Server for the hub with timeouts and caps.
func (s *Server) NewHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Prepare downloads the artifact while the request waits.
		WriteTimeout:   12 * time.Minute,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 32 << 10,
		ErrorLog:       log.New(os.Stderr, "keisi-hub: http: ", 0),
	}
}

func (s *Server) reviewLock(id string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.reviewLocks[id]
	if !ok {
		m = &sync.Mutex{}
		s.reviewLocks[id] = m
	}
	return m
}
