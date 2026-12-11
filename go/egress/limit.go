package egress

import (
	"sync"
	"time"
)

// limiter is a token bucket for one app's log lines other than
// "allowed": refusals, would-refuse, unreadable requests, failures and
// "too many connections". An app can make those as fast as it can
// connect; without a limit it could fill the journal and push the proxy's
// other lines out of journald's own rate limit. Connections that reached
// an upstream (allowed, and log mode's would-refuse that went through)
// are never limited: each needed a real upstream and a ClientHello.
//
// limitBurst lines at once, then limitRate per second. What it holds back
// is counted and reported on the next line it lets through, or in a
// summary line once the app has been quiet (Server.flushSuppressed).
type limiter struct {
	mu         sync.Mutex
	tokens     float64
	last       time.Time
	suppressed int
	lastDenied time.Time
}

const (
	limitBurst = 50
	limitRate  = 5.0 // lines per second, sustained
)

// allow reports whether a line may be written now, and how many were
// held back since the last one that was.
func (l *limiter) allow(now time.Time) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.IsZero() {
		l.tokens = limitBurst
	} else {
		l.tokens = min(limitBurst, l.tokens+now.Sub(l.last).Seconds()*limitRate)
	}
	l.last = now
	if l.tokens < 1 {
		l.suppressed++
		l.lastDenied = now
		return 0, false
	}
	l.tokens--
	n := l.suppressed
	l.suppressed = 0
	return n, true
}

// quietFor returns (and clears) the held-back count when nothing has been
// held back for at least d.
func (l *limiter) quietFor(now time.Time, d time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.suppressed == 0 || now.Sub(l.lastDenied) < d {
		return 0
	}
	n := l.suppressed
	l.suppressed = 0
	return n
}
