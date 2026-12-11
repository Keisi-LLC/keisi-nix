package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Resolver looks up a name's addresses (net.Resolver has this method).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options are the parts of a Server that tests replace.
type Options struct {
	// Resolver: nil is net.DefaultResolver (the box's /etc/hosts and DNS).
	Resolver Resolver
	// Dial connects to an upstream; nil is a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Listen binds one of the server's addresses; nil is net.Listen.
	Listen func(network, addr string) (net.Listener, error)
	// Log receives one record per connection; nil is slog.Default().
	Log *slog.Logger
}

// Server is the proxy and the forwards of every configured app.
type Server struct {
	cfg  *Config
	apps []*App
	opt  Options

	handshake, dial, idle time.Duration

	mu        sync.Mutex
	listeners []*listener
}

type listener struct {
	app     *App
	forward *forward // nil: the CONNECT proxy
	ln      net.Listener
}

// New makes a server for a checked configuration (ParseConfig's apps).
func New(cfg *Config, apps []*App, opt Options) *Server {
	if opt.Resolver == nil {
		opt.Resolver = net.DefaultResolver
	}
	if opt.Dial == nil {
		opt.Dial = (&net.Dialer{}).DialContext
	}
	if opt.Listen == nil {
		opt.Listen = net.Listen
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	return &Server{
		cfg: cfg, apps: apps, opt: opt,
		handshake: time.Duration(cfg.HandshakeTimeoutSeconds) * time.Second,
		dial:      time.Duration(cfg.DialTimeoutSeconds) * time.Second,
		idle:      time.Duration(cfg.IdleTimeoutSeconds) * time.Second,
	}
}

// Listen binds every app's proxy port and forwards. It fails, and binds
// nothing, if any of them cannot be bound.
func (s *Server) Listen() error {
	var ls []*listener
	bind := func(a *App, f *forward, port int) error {
		ln, err := s.opt.Listen("tcp4", net.JoinHostPort(a.Addr.String(), strconv.Itoa(port)))
		if err != nil {
			for _, l := range ls {
				l.ln.Close()
			}
			return fmt.Errorf("app %s: %w", a.Name, err)
		}
		ls = append(ls, &listener{app: a, forward: f, ln: ln})
		return nil
	}
	for _, a := range s.apps {
		if err := bind(a, nil, s.cfg.ProxyPort); err != nil {
			return err
		}
		for i := range a.forwards {
			f := &a.forwards[i]
			if err := bind(a, f, int(f.port)); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	s.listeners = ls
	s.mu.Unlock()
	return nil
}

// Adopt takes listeners that systemd bound (socket activation,
// SystemdListeners) instead of binding them itself. Each must be one of the
// server's addresses, once, and every one of them must be there: as with
// Listen, all or nothing.
//
// With socket activation the addresses stay bound by systemd while the
// proxy restarts, so nothing else can take one in the meantime.
func (s *Server) Adopt(lns []net.Listener) error {
	want := map[netip.AddrPort]*listener{}
	for _, a := range s.apps {
		want[netip.AddrPortFrom(a.Addr, uint16(s.cfg.ProxyPort))] = &listener{app: a}
		for i := range a.forwards {
			f := &a.forwards[i]
			want[netip.AddrPortFrom(a.Addr, f.port)] = &listener{app: a, forward: f}
		}
	}
	var ls []*listener
	for _, ln := range lns {
		ap, err := netip.ParseAddrPort(ln.Addr().String())
		if err != nil {
			return fmt.Errorf("a passed listener on %s: not an address and port", ln.Addr())
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		l, ok := want[ap]
		if !ok || l.ln != nil {
			return fmt.Errorf("a passed listener on %s that the configuration does not have (or has twice)", ap)
		}
		l.ln = ln
		ls = append(ls, l)
	}
	for ap, l := range want {
		if l.ln == nil {
			return fmt.Errorf("app %s: no listener passed for %s", l.app.Name, ap)
		}
	}
	s.mu.Lock()
	s.listeners = ls
	s.mu.Unlock()
	return nil
}

// Addr is where app's proxy (port 0) or forward (its configured port)
// actually listens, or nil.
func (s *Server) Addr(app string, port int) net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.listeners {
		if l.app.Name != app {
			continue
		}
		if (port == 0 && l.forward == nil) || (l.forward != nil && int(l.forward.port) == port) {
			return l.ln.Addr()
		}
	}
	return nil
}

// Serve accepts connections until ctx is done, then closes the listeners.
// Tunnels that are open then are cut when the process exits.
func (s *Server) Serve(ctx context.Context) {
	s.mu.Lock()
	ls := s.listeners
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, l := range ls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.accept(ctx, l)
		}()
	}
	// Say how many lines were held back once an app has gone quiet, so a
	// burst of refusals is never only visible as its first lines.
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case now := <-tick.C:
			s.flushSuppressed(now)
		}
	}
	for _, l := range ls {
		l.ln.Close()
	}
	wg.Wait()
	s.flushSuppressed(time.Now().Add(time.Hour))
}

func (s *Server) flushSuppressed(now time.Time) {
	for _, a := range s.apps {
		for _, b := range []struct {
			l    *limiter
			what string
		}{{&a.refusals, "refused and failed"}, {&a.fwdLines, "allowed forward"}} {
			if h := b.l.quietFor(now, 10*time.Second); h.N > 0 {
				attrs := append([]any{"app", a.Name, "mode", a.Mode(), "decision", "suppressed",
					"reason", b.what + " lines held back by the per-app limit"}, heldAttrs(h)...)
				s.opt.Log.Warn("egress", attrs...)
			}
		}
	}
}

// heldAttrs are the log attributes for what a limiter held back.
func heldAttrs(h Held) []any {
	if h.N == 0 {
		return nil
	}
	attrs := []any{"suppressed", h.N}
	if len(h.Targets) > 0 {
		attrs = append(attrs, "suppressed_targets", strings.Join(h.Targets, ","))
	}
	return attrs
}

func (s *Server) accept(ctx context.Context, l *listener) {
	backoff := 5 * time.Millisecond
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors or the like: wait a little, as
			// net/http does, rather than spin or give up.
			s.opt.Log.Warn("accept", "app", l.app.Name, "error", err.Error())
			time.Sleep(backoff)
			backoff = min(2*backoff, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		a := l.app
		select {
		case a.sem <- struct{}{}:
		default:
			// The app has MaxConnsPerApp connections open already.
			c.Close()
			if h, ok := a.refusals.allow(time.Now(), ""); ok {
				attrs := append([]any{"app", a.Name, "mode", a.Mode(), "decision", "refused",
					"reason", "too many connections", "limit", s.cfg.MaxConnsPerApp}, heldAttrs(h)...)
				s.opt.Log.Warn("egress", attrs...)
			}
			continue
		}
		go func() {
			defer func() { <-a.sem }()
			defer c.Close()
			if l.forward != nil {
				s.handleForward(ctx, a, l.forward, c)
			} else {
				s.handleConnect(ctx, a, c)
			}
		}()
	}
}

// event is one connection's log line.
type event struct {
	app      *App
	kind     string // "connect" or "forward"
	target   string
	decision string // "allowed", "refused" or "would-refuse"
	reasons  []string
	remote   string
	err      string
	up, down int64
	start    time.Time
	// silent: a connection that closed before sending a byte (the start
	// probe's, a port scan's). Nothing was asked or moved; no line.
	silent bool
}

// refuse records why a connection is refused (enforce) or would have
// been (log), and reports whether it must be refused now.
func (e *event) refuse(reason string) bool {
	e.reasons = append(e.reasons, reason)
	if e.app.Enforce {
		e.decision = "refused"
		return true
	}
	e.decision = "would-refuse"
	return false
}

func (s *Server) logEvent(e *event) {
	if e.silent {
		return
	}
	// CONNECTs that reached an upstream are always logged: allowed ones,
	// and log mode's would-refuse ones that went through (the lines a
	// rollout is read from). Allowed forwards go through the app's
	// generous forward limiter, everything else (refused, unreadable,
	// failed) through its refusal limiter: an app can make those as fast
	// as it can connect. What is held back is counted, with some of its
	// targets, on the next line, or in a summary (limit.go).
	ok := e.err == "" && (e.decision == "allowed" || (e.decision == "would-refuse" && e.remote != ""))
	var lim *limiter
	switch {
	case ok && e.kind == "forward":
		lim = &e.app.fwdLines
	case !ok:
		lim = &e.app.refusals
	}
	var held Held
	if lim != nil {
		h, pass := lim.allow(time.Now(), e.target)
		if !pass {
			return
		}
		held = h
	}
	attrs := []slog.Attr{
		slog.String("app", e.app.Name),
		slog.String("mode", e.app.Mode()),
		slog.String("kind", e.kind),
		slog.String("target", e.target),
		slog.String("decision", e.decision),
	}
	if len(e.reasons) > 0 {
		attrs = append(attrs, slog.String("reason", strings.Join(e.reasons, "; ")))
	}
	if e.remote != "" {
		attrs = append(attrs, slog.String("remote", e.remote))
	}
	if e.err != "" {
		attrs = append(attrs, slog.String("error", e.err))
	}
	attrs = append(attrs,
		slog.Int64("bytes_up", e.up),
		slog.Int64("bytes_down", e.down),
		slog.Int64("duration_ms", time.Since(e.start).Milliseconds()))
	if held.N > 0 {
		attrs = append(attrs, slog.Int("suppressed", held.N))
		if len(held.Targets) > 0 {
			attrs = append(attrs, slog.String("suppressed_targets", strings.Join(held.Targets, ",")))
		}
	}
	s.opt.Log.LogAttrs(context.Background(), slog.LevelInfo, "egress", attrs...)
}

// maxRequestHeader bounds the CONNECT request and its headers.
const maxRequestHeader = 16 << 10

func respond(c net.Conn, code int, msg string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		code, http.StatusText(code), len(msg)+len("keisi-egress: \n"), "keisi-egress: "+msg+"\n")
}

func (s *Server) handleConnect(ctx context.Context, a *App, c net.Conn) {
	e := &event{app: a, kind: "connect", decision: "allowed", start: time.Now()}
	defer s.logEvent(e)

	c.SetDeadline(time.Now().Add(s.handshake))
	lr := &io.LimitedReader{R: c, N: maxRequestHeader}
	br := bufio.NewReader(lr)
	req, err := http.ReadRequest(br)
	if err == io.EOF && lr.N == maxRequestHeader {
		e.silent = true // closed without sending anything
		return
	}
	if err != nil {
		e.decision = "refused"
		e.reasons = append(e.reasons, "unreadable request")
		e.err = err.Error()
		respond(c, http.StatusBadRequest, "unreadable request")
		return
	}
	if req.Method != http.MethodConnect {
		// Plain HTTP is never proxied, in either mode: the app gets only
		// HTTPS_PROXY, so this is something going around that.
		e.target = req.Method + " " + req.Host
		e.decision = "refused"
		e.reasons = append(e.reasons, "not CONNECT (only HTTPS, through CONNECT, is proxied)")
		respond(c, http.StatusMethodNotAllowed, "only CONNECT is proxied")
		return
	}
	// From here on the proxy may wait on DNS and the upstream; the client
	// gets its deadline again for the ClientHello.
	c.SetDeadline(time.Time{})
	e.target = req.RequestURI
	t, err := ParseTarget(req.RequestURI, 0)
	if err != nil {
		e.decision = "refused"
		e.reasons = append(e.reasons, "bad target")
		e.err = err.Error()
		respond(c, http.StatusBadRequest, "bad CONNECT target")
		return
	}
	e.target = t.String()

	// The allowlist first, before any lookup: in enforce mode a name the
	// app made up never reaches DNS, so lookups cannot carry data out.
	if !a.Allowed(t) {
		reason := "not in the allowlist"
		if t.IP.IsValid() {
			reason = "an IP address not in the allowlist"
		}
		if e.refuse(reason) {
			respond(c, http.StatusForbidden, t.String()+" is "+reason)
			return
		}
	}

	addrs := []netip.Addr{t.IP}
	if !t.IP.IsValid() {
		lctx, cancel := context.WithTimeout(ctx, s.handshake)
		// Rooted (a trailing dot), so the resolver's search domains are
		// never tried: the name looked up is exactly the one allowed.
		addrs, err = s.opt.Resolver.LookupNetIP(lctx, "ip", t.Host+".")
		cancel()
		if err != nil || len(addrs) == 0 {
			e.err = fmt.Sprintf("lookup: %v", err)
			respond(c, http.StatusBadGateway, "cannot resolve "+t.Host)
			return
		}
	}
	// Only the addresses the app may reach are dialled, and they are
	// dialled as resolved (no second lookup that a rebinding DNS server
	// could answer differently).
	var ok []netip.Addr
	var bad []string
	for i, ip := range addrs {
		// Go's resolver gives IPv4 addresses from /etc/hosts as
		// IPv4-mapped IPv6 (::ffff:a.b.c.d): judge, dial and log them as
		// the IPv4 addresses they are.
		ip = ip.Unmap()
		addrs[i] = ip
		if fine, why := a.MayDial(ip); fine {
			ok = append(ok, ip)
		} else {
			bad = append(bad, ip.String()+" ("+why+")")
		}
	}
	if len(ok) == 0 {
		if e.refuse("resolves only to non-public addresses: " + strings.Join(bad, ", ")) {
			respond(c, http.StatusForbidden, t.Host+" resolves only to non-public addresses")
			return
		}
		ok = addrs
	}

	up, err := s.dialAny(ctx, ok, t.Port)
	if err != nil {
		e.err = err.Error()
		respond(c, http.StatusBadGateway, "cannot connect to "+t.String())
		return
	}
	defer up.Close()
	e.remote = up.RemoteAddr().String()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		e.err = err.Error()
		return
	}

	// The tunnel must start with a ClientHello for the host asked for
	// (ReadClientHello bounds its size itself).
	lr.N = math.MaxInt64
	c.SetReadDeadline(time.Now().Add(s.handshake))
	raw, hello, herr := ReadClientHello(br)
	c.SetReadDeadline(time.Time{})
	reason := ""
	switch {
	case herr != nil:
		reason = "no TLS ClientHello: " + herr.Error()
	case hello.ECH:
		reason = "encrypted ClientHello (ECH) hides the server name"
	case t.IP.IsValid():
		// An allowed IP literal: there is no name to compare.
	case hello.ServerName == "":
		reason = "no server name (SNI) in the ClientHello"
	default:
		sni, err := normalizeName(hello.ServerName)
		if err != nil || sni != t.Host {
			reason = fmt.Sprintf("server name (SNI) %q is not %q", hello.ServerName, t.Host)
		}
	}
	if reason != "" && e.refuse(reason) {
		return // the ClientHello is not passed on
	}
	if len(raw) > 0 {
		if _, err := up.Write(raw); err != nil {
			e.err = err.Error()
			return
		}
		e.up = int64(len(raw))
	}

	up2, down, err := s.splice(br, c, up)
	e.up += up2
	e.down = down
	if err != nil {
		e.err = err.Error()
	}
}

// dialAny connects to the first address that answers.
func (s *Server) dialAny(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, error) {
	var errs []error
	for _, ip := range addrs {
		dctx, cancel := context.WithTimeout(ctx, s.dial)
		c, err := s.opt.Dial(dctx, "tcp", netip.AddrPortFrom(ip, port).String())
		cancel()
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (s *Server) handleForward(ctx context.Context, a *App, f *forward, c net.Conn) {
	e := &event{app: a, kind: "forward", target: f.target.String(), decision: "allowed", start: time.Now()}
	defer s.logEvent(e)
	dctx, cancel := context.WithTimeout(ctx, s.dial)
	up, err := s.opt.Dial(dctx, "tcp", f.target.String())
	cancel()
	if err != nil {
		e.err = err.Error()
		return
	}
	defer up.Close()
	e.remote = up.RemoteAddr().String()
	e.up, e.down, err = s.splice(c, c, up)
	if err != nil {
		e.err = err.Error()
	}
}

// splice copies both ways until both are done, passing a half-close on,
// and cuts the tunnel after IdleTimeoutSeconds with nothing sent either
// way. clientR is what to read the client from (a reader that may still
// hold buffered bytes); client is its connection.
func (s *Server) splice(clientR io.Reader, client, up net.Conn) (upBytes, downBytes int64, err error) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var idled atomic.Bool
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(max(s.idle/4, 10*time.Millisecond))
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				if now.UnixNano()-last.Load() > int64(s.idle) {
					idled.Store(true)
					client.Close()
					up.Close()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	var errUp, errDown error
	pipe := func(dst net.Conn, src io.Reader, n *int64, errp *error) {
		defer wg.Done()
		*n, *errp = io.Copy(dst, &activity{r: src, last: &last})
		if *errp != nil {
			// Something broke: stop the other direction too.
			client.Close()
			up.Close()
			return
		}
		closeWrite(dst)
	}
	wg.Add(2)
	go pipe(up, clientR, &upBytes, &errUp)
	go pipe(client, up, &downBytes, &errDown)
	wg.Wait()
	close(done)
	if idled.Load() {
		return upBytes, downBytes, errors.New("idle timeout")
	}
	// After one side failed the other is closed under it; report the first.
	if errUp != nil && !errors.Is(errUp, net.ErrClosed) {
		return upBytes, downBytes, errUp
	}
	if errDown != nil && !errors.Is(errDown, net.ErrClosed) {
		return upBytes, downBytes, errDown
	}
	return upBytes, downBytes, nil
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}

// activity notes the time of every read that returned data.
type activity struct {
	r    io.Reader
	last *atomic.Int64
}

func (a *activity) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last.Store(time.Now().UnixNano())
	}
	return n, err
}
