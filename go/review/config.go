package review

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Config is the allowlist keisi-ship has built in (app_repo, app_targets and
// the Kirkpatrick guard, tools/keisi-ship lines 138-159 and 1190-1198),
// given as data. Nothing a repo contains can change it.
type Config struct {
	Apps map[string]App
}

// App is one app.
type App struct {
	// Repo is "Owner/Name" on GitHub, e.g. "Keisi-LLC/HaHRegistration".
	Repo string
	// Targets are the servers (networking.hostName) it may ship to.
	Targets []string
	// GoModGuards are refusals by go.mod content at the release commit, like
	// keisi-ship's Kirkpatrick guard (a PostgreSQL build must not go to
	// keisi-ovh). They catch mistakes, not malice.
	GoModGuards []GoModGuard
	// Branch is the default branch whose builds may be shipped without a tag
	// (branch.go), e.g. "main". Empty: tags only.
	Branch string
}

// GoModGuard refuses Target when go.mod at the release commit contains
// Contains. Reason ends the refusal message.
type GoModGuard struct {
	Target   string
	Contains string
	Reason   string
}

var (
	appRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	repoRE   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	targetRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// Validate checks the Config's syntax.
func (c Config) Validate() error {
	if len(c.Apps) == 0 {
		return errors.New("review: no apps configured")
	}
	for name, a := range c.Apps {
		if !appRE.MatchString(name) {
			return fmt.Errorf("review: bad app name %q", name)
		}
		if !repoRE.MatchString(a.Repo) || strings.Contains(a.Repo, "..") {
			return fmt.Errorf("review: app %s: bad repo %q", name, a.Repo)
		}
		if len(a.Targets) == 0 {
			return fmt.Errorf("review: app %s: no targets", name)
		}
		for _, t := range a.Targets {
			if !targetRE.MatchString(t) {
				return fmt.Errorf("review: app %s: bad target %q", name, t)
			}
		}
		if a.Branch != "" && !ValidBranch(a.Branch) {
			return fmt.Errorf("review: app %s: bad branch %q", name, a.Branch)
		}
		for _, g := range a.GoModGuards {
			if !targetRE.MatchString(g.Target) || g.Contains == "" || !printable(g.Contains) || !printable(g.Reason) {
				return fmt.Errorf("review: app %s: bad go.mod guard", name)
			}
		}
	}
	return nil
}

// app looks an app up and checks the target, as keisi-ship lines 970-975.
func (c Config) app(name, target string) (App, error) {
	a, ok := c.Apps[name]
	if !ok {
		return App{}, refuse(CodeUnknownApp, "unknown app '%s'", printableOr(name))
	}
	if !slices.Contains(a.Targets, target) {
		return App{}, refuse(CodeTargetNotAllowed, "refusing: %s does not ship to %s (only: %s)", name, printableOr(target), strings.Join(a.Targets, " "))
	}
	return a, nil
}

// printableOr shows an argument in a message only if it is printable ASCII.
func printableOr(s string) string {
	if printable(s) && len(s) <= 100 {
		return s
	}
	return string(scrubText(jqSlice(s, 100)))
}

// ValidTag is keisi-ship's valid_tag (lines 182-191): vYYYY.MM.DD or
// vYYYY.MM.DD.N, N of 1 to 3 digits, ASCII digits only.
func ValidTag(s string) bool {
	if len(s) != 11 && (len(s) < 13 || len(s) > 15) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 0:
			if c != 'v' {
				return false
			}
		case i == 5 || i == 8 || i == 11:
			if c != '.' {
				return false
			}
		default:
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// ValidSHA is keisi-ship's valid_sha (lines 194-198): 40 lowercase hex.
func ValidSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidWhen is keisi-ship's valid_when (lines 200-206):
// YYYY-MM-DDTHH:MM:SSZ, digits where the pattern has them.
func ValidWhen(s string) bool {
	const pat = "0000-00-00T00:00:00Z"
	if len(s) != len(pat) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if pat[i] == '0' {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		} else if s[i] != pat[i] {
			return false
		}
	}
	return true
}

// LiveKind is what a server says is live for an app.
type LiveKind int

const (
	LiveInvalid LiveKind = iota
	// LiveCommit: a release it recorded after a deploy.
	LiveCommit
	// LiveNone: the app was never deployed there.
	LiveNone
	// LiveUnknown: live, but with no record of which commit.
	LiveUnknown
)

// LiveState is the server's answer to `live <app>`.
type LiveState struct {
	Kind   LiveKind
	Commit string // LiveCommit only: 40 lowercase hex
	Tag    string // LiveCommit only
	When   string // LiveCommit only: YYYY-MM-DDTHH:MM:SSZ
}

// ParseLive checks a server's reply to `live <app>` exactly as keisi-ship
// does (lines 1095-1120): exactly one line ending in a newline, at most 200
// bytes, printable ASCII, and one of
//
//	keisi-live <app> <commit> <tag> <when>
//	keisi-live <app> none
//	keisi-live <app> unknown
//
// Anything else is a *Refusal with CodeLiveBad whose message shows the reply
// as keisi-ship's live_bad does (first 1024 bytes, 5 lines, scrubbed).
func ParseLive(app string, reply []byte) (LiveState, error) {
	if len(reply) <= 200 && len(reply) > 0 && reply[len(reply)-1] == '\n' &&
		!strings.Contains(string(reply[:len(reply)-1]), "\n") && printable(string(reply[:len(reply)-1])) {
		line := string(reply[:len(reply)-1])
		switch {
		case line == "keisi-live "+app+" none":
			return LiveState{Kind: LiveNone}, nil
		case line == "keisi-live "+app+" unknown":
			return LiveState{Kind: LiveUnknown}, nil
		case strings.HasPrefix(line, "keisi-live "+app+" ") && len(line) > len("keisi-live "+app+" "):
			f := strings.Split(strings.TrimPrefix(line, "keisi-live "+app+" "), " ")
			if len(f) == 3 && ValidSHA(f[0]) && ValidTag(f[1]) && ValidWhen(f[2]) {
				return LiveState{Kind: LiveCommit, Commit: f[0], Tag: f[1], When: f[2]}, nil
			}
		}
	}
	shown := "(empty)"
	if len(reply) > 0 {
		r := reply
		if len(r) > 1024 {
			r = r[:1024]
		}
		// head -n 5
		n := 0
		for i, c := range r {
			if c == '\n' {
				n++
				if n == 5 {
					r = r[:i+1]
					break
				}
			}
		}
		shown = strings.TrimSuffix(string(Scrub(r, "  | ", false)), "\n")
	}
	return LiveState{}, refuse(CodeLiveBad, "the server gave an unexpected answer to \"live %s\"; nothing shipped. Its reply (scrubbed):\n%s", app, shown)
}

// Validate checks a LiveState built by the caller.
func (l LiveState) Validate() error {
	switch l.Kind {
	case LiveCommit:
		if ValidSHA(l.Commit) && ValidTag(l.Tag) && ValidWhen(l.When) {
			return nil
		}
	case LiveNone, LiveUnknown:
		if l.Commit == "" && l.Tag == "" && l.When == "" {
			return nil
		}
	}
	return refuse(CodeLiveBad, "the live state is not a valid commit, tag and time, none or unknown")
}
