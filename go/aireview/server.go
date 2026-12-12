package aireview

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// Server answers the two requests of the socket API (package client).
type Server struct {
	cfg       *Config
	reviewers map[string]*reviewer
	secrets   []string
	daily     *daily
	// slots bounds the runs that go on, waiting the requests that are held
	// in memory.
	slots, waiting chan struct{}
	bodyTimeout    time.Duration
	log            *slog.Logger
}

type reviewer struct {
	ReviewerConfig
	backend backend
}

// Options are what main and the tests set besides the configuration.
type Options struct {
	Log *slog.Logger
	// Self is this program's path, which starts Claude Code's sandbox.
	Self string
	// Roots are the trusted certificates, nil for the system's.
	Roots *x509.CertPool
	// Now is the clock, nil for time.Now.
	Now func() time.Time
}

// New reads the credentials and makes the backends. It connects to nothing.
func New(cfg *Config, opt Options) (*Server, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	s := &Server{
		cfg:         cfg,
		reviewers:   map[string]*reviewer{},
		slots:       make(chan struct{}, cfg.MaxConcurrent),
		waiting:     make(chan struct{}, 4*cfg.MaxConcurrent),
		bodyTimeout: 2 * time.Minute,
		log:         opt.Log,
	}
	proxy, err := parseProxy(cfg.Proxy)
	if err != nil {
		return nil, err
	}
	base := func(production string) string {
		if cfg.TestBaseURL != "" {
			return cfg.TestBaseURL
		}
		return production
	}
	hc := newHTTPClient(proxy, opt.Roots)
	for _, rc := range cfg.Reviewers {
		key, err := ReadCredential(rc.CredentialFile)
		if err != nil {
			return nil, fmt.Errorf("reviewer %s: %w", rc.ID, err)
		}
		s.secrets = append(s.secrets, key)
		if rc.Model == "" {
			rc.Model = DefaultModel(rc.Kind)
		}
		a := api{hc: hc, backoff: defaultBackoff, logf: func(format string, a ...any) {
			s.log.Info("retry", "reviewer", rc.ID, "detail", fmt.Sprintf(format, a...))
		}}
		r := &reviewer{ReviewerConfig: rc}
		switch rc.Kind {
		case KindAnthropic:
			r.backend = newAnthropic(a, base(anthropicBase), key, rc.Model)
		case KindOpenAI:
			r.backend = newOpenAI(a, base(openaiBase), key, rc.Model)
		case KindClaudeCode:
			r.backend = &claudeCode{self: opt.Self, bin: cfg.ClaudeCode, runDir: cfg.RuntimeDir,
				token: key, model: rc.Model, proxy: cfg.Proxy, base: cfg.TestBaseURL}
		default:
			return nil, errors.New("unknown kind")
		}
		s.reviewers[rc.ID] = r
	}
	if cfg.ClaudeCode != "" {
		if err := clearRunDir(cfg.RuntimeDir); err != nil {
			return nil, fmt.Errorf("runtimeDir: %w", err)
		}
	}
	var damaged bool
	s.daily, damaged, err = openDaily(cfg.StateDir, cfg.DailyLimit, opt.Now)
	if err != nil {
		return nil, fmt.Errorf("stateDir: %w", err)
	}
	if damaged {
		s.log.Error("the run count was damaged: no more runs today")
	}
	return s, nil
}

// Serve answers on ln until ctx ends. Runs that are going on then are
// cancelled: the hub hears "timeout", and can ask again.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	run, cancel := context.WithCancel(context.Background())
	defer cancel()
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No ReadTimeout: it would go on after the request was read, and
		// end the run. run sets one for the body.
		MaxHeaderBytes: 16 << 10,
		BaseContext:    func(net.Listener) context.Context { return run },
		ErrorLog:       slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	done := make(chan error, 1)
	go func() { done <- hs.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	cancel()
	stop, cancelStop := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelStop()
	return hs.Shutdown(stop)
}

// Handler is the socket API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/reviewers", s.list)
	mux.HandleFunc("POST /v1/run", s.run)
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request) {
	l := client.Reviewers{Reviewers: []client.Reviewer{}, Summarizer: s.cfg.Summarizer}
	for _, r := range s.cfg.Reviewers {
		l.Reviewers = append(l.Reviewers, client.Reviewer{ID: r.ID, Name: r.Name})
	}
	writeJSON(w, l)
}

// run answers 400 or 404 to a request that is wrong (the hub's bug), and
// 200 with one of client.Reply's shapes to every other one.
func (s *Server) run(w http.ResponseWriter, hr *http.Request) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(hr.Context(), time.Duration(s.cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	select {
	case s.waiting <- struct{}{}:
		defer func() { <-s.waiting }()
	default:
		s.log.Warn("run", "code", client.CodeUnavailable, "detail", "too many requests at once")
		writeJSON(w, client.Reply{Code: client.CodeUnavailable})
		return
	}

	// JSON needs at most six bytes for one ("\u0001"), so a body over this
	// is over the input limit whatever is in it.
	limit := int64(6*s.cfg.InputLimit + 1<<20)
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(s.bodyTimeout))
	body, err := io.ReadAll(io.LimitReader(hr.Body, limit+1))
	if err != nil {
		http.Error(w, "cannot read the request", http.StatusBadRequest)
		return
	}
	if int64(len(body)) > limit {
		body = nil
		// Let the client finish, so that it reads the answer.
		io.Copy(io.Discard, io.LimitReader(hr.Body, 6*client.HardInputLimit+1<<20))
		s.log.Info("run", "code", client.CodeTooLarge)
		writeJSON(w, client.Reply{Code: client.CodeTooLarge})
		return
	}
	var req client.Request
	if err := client.DecodeStrict(body, &req); err != nil {
		http.Error(w, "the request is not valid", http.StatusBadRequest)
		return
	}
	body = nil
	// From here on a read only waits for the hub to go away, for as long as
	// the run takes.
	rc.SetReadDeadline(time.Time{})
	if err := req.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r := s.reviewers[req.Reviewer]
	if r == nil {
		http.Error(w, "no such reviewer", http.StatusNotFound)
		return
	}

	o, err := s.ask(ctx, r, req)
	if err == nil && !o.Reviewed() {
		err = badReply("the outcome is not valid")
	}
	attrs := []any{"reviewer", r.ID, "kind", req.Kind, "app", req.App, "commit", req.Commit,
		"bytes", req.Size(), "duration_ms", time.Since(start).Milliseconds()}
	if err != nil {
		o = client.Failed(req.Kind, codeOf(err))
		detail := "internal error"
		if re := (*runError)(nil); errors.As(err, &re) {
			detail = re.detail
		}
		s.log.Warn("run", append(attrs, "code", o.Code, "detail", detail)...)
	} else {
		s.log.Info("run", append(attrs, "code", o.Code, "findings", len(o.Findings))...)
	}
	writeJSON(w, client.NewReply(o))
}

// ask is one run: within the limits, one question, one checked answer.
func (s *Server) ask(ctx context.Context, r *reviewer, req client.Request) (client.Outcome, error) {
	var none client.Outcome
	if req.Size() > s.cfg.InputLimit {
		return none, fail(client.CodeTooLarge, "over the input limit")
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return none, fail(client.CodeTimeout, "still waiting for another run to end")
	}
	tag, err := newTag()
	if err != nil {
		return none, fail(client.CodeUnavailable, "no random numbers")
	}
	if err := s.daily.take(); err != nil {
		return none, err
	}
	doc, err := r.backend.ask(ctx, buildPrompt(req, tag))
	if err != nil {
		return none, err
	}
	o, err := parseReply(req, doc)
	if err != nil {
		return none, err
	}
	// As the model wrote it, and as it comes out (an escaped "sk-..."
	// is only visible there).
	out, err := json.Marshal(client.NewReply(o))
	if err != nil {
		return none, badReply("the outcome is not valid")
	}
	for _, secret := range s.secrets {
		if leaks(string(doc), secret) || leaks(string(out), secret) {
			return none, badReply("THE REPLY HOLDS A PIECE OF A CREDENTIAL; replace the credentials")
		}
	}
	return o, nil
}
