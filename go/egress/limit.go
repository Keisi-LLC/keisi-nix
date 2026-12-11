package egress

import (
	"sync"
	"time"
)

// limiter is a token bucket for one kind of an app's log lines. An app can
// make most lines as fast as it can connect to its own address; without a
// limit it could fill the journal and push other lines out of journald's
// own rate limit. Each app has two (App):
//
//   - refusals: refused, would-refuse that did not go through, unreadable
//     requests, failures and "too many connections" (refusalBurst,
//     refusalRate);
//   - forwards: allowed forward connections, which need no more than a
//     local service that accepts (forwardBurst, forwardRate: generous, as
//     they are real traffic).
//
// Connections that reached an upstream through CONNECT (allowed, and log
// mode's would-refuse that went through) are never limited: each needed
// a real upstream and a ClientHello for it.
//
// What a limiter holds back is counted, with a few of its targets, and
// reported on the next line it lets through, or in a summary line once
// the app has been quiet (Server.flushSuppressed), so that a real refused
// target is not lost behind a flood of others.
type limiter struct {
	burst, rate float64

	mu         sync.Mutex
	tokens     float64
	last       time.Time
	held       Held
	lastDenied time.Time
}

const (
	refusalBurst = 50
	refusalRate  = 5.0 // lines per second, sustained
	forwardBurst = 200
	forwardRate  = 50.0

	// heldTargets is how many distinct targets of held-back lines are kept
	// for the report: the first ones, then the most recent one.
	heldTargets = 5
)

// Held is what a limiter held back since its last report.
type Held struct {
	N       int      // lines
	Targets []string // up to heldTargets distinct targets of those lines
}

func newLimiter(burst, rate float64) limiter {
	return limiter{burst: burst, rate: rate}
}

// allow reports whether a line about target may be written now, and what
// was held back since the last one that was.
func (l *limiter) allow(now time.Time, target string) (Held, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.IsZero() {
		l.tokens = l.burst
	} else {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	}
	l.last = now
	if l.tokens < 1 {
		l.hold(target)
		l.lastDenied = now
		return Held{}, false
	}
	l.tokens--
	h := l.held
	l.held = Held{}
	return h, true
}

func (l *limiter) hold(target string) {
	l.held.N++
	if target == "" {
		return
	}
	for _, t := range l.held.Targets {
		if t == target {
			return
		}
	}
	if len(l.held.Targets) < heldTargets {
		l.held.Targets = append(l.held.Targets, target)
	} else {
		// Keep the first ones, and the latest in the last place.
		l.held.Targets[heldTargets-1] = target
	}
}

// quietFor returns (and clears) what was held back when nothing has been
// held back for at least d.
func (l *limiter) quietFor(now time.Time, d time.Duration) Held {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held.N == 0 || now.Sub(l.lastDenied) < d {
		return Held{}
	}
	h := l.held
	l.held = Held{}
	return h
}
