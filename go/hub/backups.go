package hub

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/review"
)

// Backups: every hour each server is asked whether each of its apps' off-site
// backups were proven to be good lately (`backup <app>`; the server judges
// what is lately). The dashboard shows the answer at the app, and the
// operator is told when they stop, once a day while they stay stopped, and
// when they are good again. What was answered, and when the operator was last
// told, is in dashboard.json: a restart repeats nothing.

const (
	backupEvery = time.Hour
	// backupLost: an app that has answered before and can't be asked for this
	// long is a problem of its own.
	backupLost = 24 * time.Hour
	// backupRemind is a day, less half the time between two looks.
	backupRemind = 24*time.Hour - backupEvery/2
)

// What a server answers (cellState.Backup; "off" is stored as "").
const (
	backupAnswerOff = "off"
	backupAnswerOK  = "ok"
	backupAnswerBad = "bad"
)

// backupState is how an app's backups on a server look from here.
type backupState int

const (
	backupNone   backupState = iota // not checked there: nothing is shown
	backupGood                      // proven lately
	backupBad                       // not proven lately, or never
	backupNoWord                    // the server has not said for backupLost
)

var backupReplyRe = regexp.MustCompile(`^keisi-backup ([a-z][a-z0-9-]{0,31}) (?:(off)|(ok|bad) ([0-9TZ:-]{20})|(bad) never)\n$`)

// parseBackup checks the reply to `backup <app>`: exactly one of
//
//	keisi-backup <app> off
//	keisi-backup <app> ok <when>
//	keisi-backup <app> bad <when>
//	keisi-backup <app> bad never
//
// when is "" for the first and the last.
func parseBackup(app string, reply []byte) (state, when string, err error) {
	m := backupReplyRe.FindStringSubmatch(string(reply))
	switch {
	case m == nil || m[1] != app:
		return "", "", errBadReply
	case m[2] != "":
		return backupAnswerOff, "", nil
	case m[5] != "":
		return backupAnswerBad, "", nil
	}
	if !validInstant(m[4]) {
		return "", "", errBadReply
	}
	return m[3], m[4], nil
}

func validInstant(when string) bool {
	_, err := time.Parse(time.RFC3339, when)
	return err == nil && review.ValidWhen(when)
}

// backupValid checks a cell read back from dashboard.json.
func (c *cellState) backupValid() bool {
	switch c.Backup {
	case "":
		return c.BackupWhen == "" && c.BackupAsked.IsZero() && c.BackupTold.IsZero()
	case backupAnswerOK:
		return validInstant(c.BackupWhen) && !c.BackupAsked.IsZero()
	case backupAnswerBad:
		return (c.BackupWhen == "" || validInstant(c.BackupWhen)) && !c.BackupAsked.IsZero()
	}
	return false
}

func (c *cellState) backups(now time.Time) backupState {
	switch {
	case c.Backup == "":
		return backupNone
	case now.Sub(c.BackupAsked) > backupLost:
		return backupNoWord
	case c.Backup == backupAnswerBad:
		return backupBad
	}
	return backupGood
}

// provenAt is when the backups were last proven; zero: never.
func (c *cellState) provenAt() safe.Time {
	t, err := time.Parse(time.RFC3339, c.BackupWhen)
	if err != nil {
		return safe.Time{}
	}
	return safe.At(t)
}

// setBackup records an answer to `backup`. Without one (the server can't be
// reached, or says something else) the last answer stands, and gets old. A
// server from before the request counts as one that does not check, unless it
// has answered before.
func (d *dashboard) setBackup(app, target, state, when string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.cellLocked(app, target)
	switch {
	case errors.Is(err, ErrOldServer) && c.Backup == "":
	case err != nil:
		d.s.logf("keisi-hub: %s: %s could not be asked about the backups: %v", app, target, err)
	case state == backupAnswerOff:
		c.Backup, c.BackupWhen, c.BackupAsked, c.BackupTold = "", "", time.Time{}, time.Time{}
	default:
		c.Backup, c.BackupWhen, c.BackupAsked = state, when, d.s.now().UTC()
	}
}

// pollBackups asks every server about the backups of every app that ships to
// it, in parallel, and tells the operator what changed.
func (d *dashboard) pollBackups(ctx context.Context) {
	var wg sync.WaitGroup
	for app, a := range d.s.cfg.Apps {
		for _, t := range a.Targets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				reply, err := d.s.remote.Backup(ctx, t, app)
				var state, when string
				if err == nil {
					state, when, err = parseBackup(app, reply)
				}
				if ctx.Err() == nil {
					d.setBackup(app, t, state, when, err)
				}
			}()
		}
	}
	wg.Wait()
	if ctx.Err() == nil {
		d.tellBackups(ctx)
	}
}

// tellBackups sends what there is to say about the backups. That it was said
// is saved first: rather one notification too few than the same one again
// and again.
func (d *dashboard) tellBackups(ctx context.Context) {
	type msg struct{ title, body string }
	var send []msg
	now := d.s.now().UTC()
	d.mu.Lock()
	for app, a := range d.s.cfg.Apps {
		for _, t := range a.Targets {
			c := d.cellLocked(app, t)
			at := app + " on " + t + ": "
			st := c.backups(now)
			if st == backupGood && !c.BackupTold.IsZero() {
				c.BackupTold = time.Time{}
				send = append(send, msg{at + "backups are good again", "There is nothing to do."})
			}
			if st != backupBad && st != backupNoWord || now.Sub(c.BackupTold) < backupRemind {
				continue
			}
			c.BackupTold = now
			m := msg{at + "backups are not proven", "Never proven. On " + t + ", sudo keisi-backup-check says what's wrong."}
			if p := c.provenAt(); !p.IsZero() {
				m.body = "Not proven since " + p.Day() + ". On " + t + ", sudo keisi-backup-check says what's wrong."
			}
			if st == backupNoWord {
				m = msg{at + "can't tell whether the backups run", "No answer about them for over a day. Look at " + t + "."}
			}
			send = append(send, m)
		}
	}
	d.saveLocked()
	d.mu.Unlock()
	sort.Slice(send, func(i, k int) bool { return send[i].title < send[k].title })
	for _, m := range send {
		d.s.pushAll(ctx, m.title, m.body, "/")
	}
}
