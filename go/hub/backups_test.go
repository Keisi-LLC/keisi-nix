package hub

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// backups asks about the backups, as the loop does every hour.
func (e *env) backups(hours int) {
	e.t.Helper()
	for range hours {
		e.clk.add(backupEvery)
		e.s.dash.pollBackups(e.t.Context())
	}
}

func (e *env) when(ago time.Duration) string {
	return e.clk.now().Add(-ago).UTC().Format("2006-01-02T15:04:05Z")
}

func TestBackups(t *testing.T) {
	e := newAutoEnv(t, func(e *env) {
		e.clk.t = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		e.rm.backup = map[string]string{testApp + " " + prod: "ok 2026-12-05T11:00:00Z"}
	})
	c := e.login()
	says := func(want ...string) {
		t.Helper()
		p := c.page("/")
		wantIn(t, "dashboard", p, want...)
		// Staging has no check: nothing is said about it.
		if n := strings.Count(p, "Backups"); n != len(want) {
			t.Fatalf("%d lines about backups in %s", n, p)
		}
	}
	told := func(want ...string) {
		t.Helper()
		if p := e.pushes(); !slices.Equal(p, want) {
			t.Fatalf("told %q, want %q", p, want)
		}
	}
	answer := func(a string, err error) {
		e.remote(func(f *fakeRemote) {
			f.backup[testApp+" "+prod], f.backupErr = a, map[string]error{prod: err}
		})
	}
	says()
	e.backups(1) // 13:00
	says("Backups checked 2 h ago")
	told()

	const (
		bad   = "demo on prod: backups are not proven | Not proven since 3 Dec. On prod, sudo keisi-backup-check says what's wrong. | /"
		never = "demo on prod: backups are not proven | Never proven. On prod, sudo keisi-backup-check says what's wrong. | /"
		good  = "demo on prod: backups are good again | There is nothing to do. | /"
		lost  = "demo on prod: can't tell whether the backups run | No answer about them for over a day. Look at prod. | /"
	)
	answer("bad 2026-12-03T04:00:00Z", nil)
	e.backups(5)
	says("Backups: not proven since 3 Dec")
	told(bad)
	// A restart does not say it again; a day does, once.
	e.start()
	c = e.login()
	says("Backups: not proven since 3 Dec")
	e.backups(18)
	told(bad)
	e.backups(5)
	told(bad, bad)

	answer("ok "+e.when(0), nil)
	e.backups(3)
	says("Backups checked 3 h ago")
	told(bad, bad, good)
	e.start()
	e.backups(1)
	told(bad, bad, good)

	// Nobody can be asked: the last answer stands for a day.
	for _, err := range []error{ErrRemote, ErrOldServer} {
		n := len(e.pushes())
		answer("", err)
		e.backups(24)
		c = e.login()
		wantIn(t, "dashboard", c.page("/"), "Backups checked ")
		if len(e.pushes()) != n {
			t.Fatal(e.pushes()[n:])
		}
		e.backups(1)
		says("Backups: can't tell whether they run")
		e.start()
		e.backups(1)
		if p := e.pushes()[n:]; len(p) != 1 || p[0] != lost {
			t.Fatalf("%q", p)
		}
		answer("ok "+e.when(0), nil)
		e.backups(1)
		if p := e.pushes()[n:]; len(p) != 2 || p[1] != good {
			t.Fatalf("%q", p)
		}
	}

	n := len(e.pushes())
	answer("bad never", nil)
	e.backups(1)
	c = e.login()
	says("Backups: never proven")
	if p := e.pushes()[n:]; len(p) != 1 || p[0] != never {
		t.Fatalf("%q", p)
	}
	// The check was turned off there: nothing more to say.
	answer("off", nil)
	e.backups(30)
	says()
	if len(e.pushes()) != n+1 {
		t.Fatal(e.pushes()[n:])
	}
	if p := e.s.problemList(); len(p) != 0 {
		t.Fatal(p)
	}
}

// A server that never said anything about backups is none to worry about:
// one from before the request, one that cannot be reached, one that babbles.
func TestBackupsNeverAnswered(t *testing.T) {
	for _, err := range []error{ErrOldServer, ErrRemote, errors.New("x")} {
		e := newAutoEnv(t, func(e *env) { e.rm.backupErr = map[string]error{home: err, prod: err} })
		e.backups(50)
		wantNot(t, "dashboard", e.login().page("/"), "Backups")
		if p := e.pushes(); len(p) != 0 {
			t.Fatal(p)
		}
	}
	// An answer that isn't one never counts as a good one.
	e := newAutoEnv(t, func(e *env) { e.rm.backup = map[string]string{testApp + " " + prod: "ok"} })
	e.backups(1)
	wantNot(t, "dashboard", e.login().page("/"), "Backups")
	// "Refresh now" asks too, for an app that ships tags as well.
	e = newEnvWith(t, func(e *env) { e.rm.backup = map[string]string{testApp + " " + testTarget: "bad never"} })
	c := e.login()
	c.form("/refresh", nil)
	wantIn(t, "dashboard", c.page("/"), "Backups: never proven")
}

func TestParseBackup(t *testing.T) {
	const when = "2026-12-03T04:05:06Z"
	for r, want := range map[string][2]string{
		"keisi-backup demo off\n":              {"off", ""},
		"keisi-backup demo ok " + when + "\n":  {"ok", when},
		"keisi-backup demo bad " + when + "\n": {"bad", when},
		"keisi-backup demo bad never\n":        {"bad", ""},
	} {
		if s, w, err := parseBackup("demo", []byte(r)); err != nil || s != want[0] || w != want[1] {
			t.Errorf("%q: %q %q %v", r, s, w, err)
		}
	}
	for _, bad := range []string{"", "\n", "keisi-backup demo off", "keisi-backup other off\n", "keisi-backup demo\n", "keisi-backup demo ok\n",
		"keisi-backup demo ok never\n", "keisi-backup demo bad\n", "keisi-backup demo off never\n", "keisi-backup demo off " + when + "\n",
		"keisi-backup demo ok " + when + " x\n", "keisi-backup demo ok " + when + "\n\n", "keisi-backup demo ok 2026-13-03T04:05:06Z\n",
		"keisi-backup demo ok 2026-12-03 04:05:06Z\n", " keisi-backup demo off\n", "keisi-backup demo OK " + when + "\n", "keisi-backup demo off\r\n"} {
		if s, w, err := parseBackup("demo", []byte(bad)); err == nil || s != "" || w != "" {
			t.Errorf("%q: accepted", bad)
		}
	}
}
