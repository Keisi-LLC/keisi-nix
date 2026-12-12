package aireview

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/aireview/client"
)

// daily is the run cap per UTC day: what bounds the bill if the hub, or
// something in its place, asks without end. The count is on disk, so a
// restart does not reset it, and it is written before a run starts. If it
// cannot be read, the day's runs count as used up; if it cannot be written,
// nothing runs.
type daily struct {
	mu    sync.Mutex
	path  string
	limit int
	now   func() time.Time
	count dayCount
}

type dayCount struct {
	Day  string `json:"day"` // 2026-12-11
	Runs int    `json:"runs"`
}

func openDaily(dir string, limit int, now func() time.Time) (d *daily, damaged bool, err error) {
	d = &daily{path: filepath.Join(dir, "runs.json"), limit: limit, now: now}
	b, err := os.ReadFile(d.path)
	if errors.Is(err, fs.ErrNotExist) {
		return d, false, nil
	}
	if err == nil {
		err = client.DecodeStrict(b, &d.count)
	}
	if err == nil {
		_, err = time.Parse(time.DateOnly, d.count.Day)
	}
	if err != nil || d.count.Runs < 0 {
		d.count = dayCount{Day: d.today(), Runs: limit}
		// Written, so that it ends with the day.
		return d, true, d.save(d.count)
	}
	return d, false, nil
}

func (d *daily) today() string { return d.now().UTC().Format(time.DateOnly) }

// take counts one run, or fails with CodeLimit when the day's are used up.
func (d *daily) take() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := d.count
	if t := d.today(); next.Day != t {
		next = dayCount{Day: t}
	}
	if next.Runs >= d.limit {
		return fail(client.CodeLimit, "the daily limit is used up")
	}
	next.Runs++
	if err := d.save(next); err != nil {
		return fail(client.CodeUnavailable, "cannot write the run count")
	}
	d.count = next
	return nil
}

func (d *daily) save(c dayCount) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}
