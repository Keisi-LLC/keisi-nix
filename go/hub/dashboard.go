package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/hub/webpush"
	"keisi.dev/keisi-nix/go/review"
)

// The dashboard: what each server says is live for each of its apps, and
// each app's newest tags and builds, refreshed by a background loop and
// cached in dashboard.json. Every cell keeps the time it was last asked,
// and is shown stale when that is old: never as fresh.

type cellState struct {
	App     string    `json:"app"`
	Target  string    `json:"target"`
	Checked time.Time `json:"checked"`
	Kind    int       `json:"kind"` // liveKind
	Commit  string    `json:"commit"`
	Tag     string    `json:"tag"`
	When    string    `json:"when"`
	Err     int       `json:"err"` // cellErr

	// Backups (backups.go): the last answer to `backup`, "ok", "bad" or ""
	// (none, or not checked there), since when ("": never proven), when it
	// came, and when the operator was last told that something is wrong
	// (zero: nothing to take back).
	Backup      string    `json:"backup,omitempty"`
	BackupWhen  string    `json:"backupWhen,omitempty"`
	BackupAsked time.Time `json:"backupAsked,omitzero"`
	BackupTold  time.Time `json:"backupTold,omitzero"`
}

type tagState struct {
	App         string    `json:"app"`
	Checked     time.Time `json:"checked"`
	Err         int       `json:"err"` // ghErr
	Newest      string    `json:"newest"`
	NewestBuilt bool      `json:"newestBuilt"`
	Built       string    `json:"built"`
	BuiltCommit string    `json:"builtCommit"`
}

type dashFile struct {
	Version int          `json:"version"`
	Polled  time.Time    `json:"polled"`
	Cells   []*cellState `json:"cells"`
	Tags    []*tagState  `json:"tags"`
}

type dashboard struct {
	s     *Server
	path  string
	mu    sync.Mutex
	f     dashFile
	built map[string]bool // "<repo> <tag> <commit>" known to have a build
	// GitHub backoff per app after ErrForbidden.
	backoff map[string]time.Duration
	nextGH  map[string]time.Time
	kick    chan struct{}

	subs *pushStore
}

func newDashboard(s *Server) *dashboard {
	d := &dashboard{s: s, path: filepath.Join(s.dir, "dashboard.json"), built: map[string]bool{},
		backoff: map[string]time.Duration{}, nextGH: map[string]time.Time{}, kick: make(chan struct{}, 1)}
	var f dashFile
	err := readJSONFile(d.path, maxSmallFile, &f)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil || f.Version != 1 || !f.valid():
		s.problem("dashboard.json is damaged; it was started afresh (%v)", err)
	default:
		d.f = f
	}
	d.f.Version = 1
	d.subs = loadPushStore(s)
	return d
}

func (f *dashFile) valid() bool {
	for _, c := range f.Cells {
		if c == nil || !approve.ValidTarget(c.Target) || c.Kind < 0 || c.Kind > 3 || c.Err < 0 || c.Err > 2 || !c.backupValid() {
			return false
		}
		if _, err := ParseAppName(c.App); err != nil {
			return false
		}
		if c.Kind == int(liveCommit) && !(review.ValidSHA(c.Commit) && review.ValidTag(c.Tag) && review.ValidWhen(c.When)) {
			return false
		}
	}
	for _, t := range f.Tags {
		if t == nil || t.Err < 0 || t.Err > 2 || (t.Newest != "" && !review.ValidTag(t.Newest)) ||
			(t.Built != "" && (!review.ValidTag(t.Built) || !review.ValidSHA(t.BuiltCommit))) {
			return false
		}
		if _, err := ParseAppName(t.App); err != nil {
			return false
		}
	}
	return true
}

func (d *dashboard) saveLocked() {
	if err := writeJSONFile(d.path, d.f); err != nil {
		d.s.logf("keisi-hub: cannot save dashboard.json: %v", err)
	}
}

func (d *dashboard) cellLocked(app, target string) *cellState {
	for _, c := range d.f.Cells {
		if c.App == app && c.Target == target {
			return c
		}
	}
	c := &cellState{App: app, Target: target}
	d.f.Cells = append(d.f.Cells, c)
	return c
}

// freshCell is what target last said is live for app, if that is a commit
// and not old.
func (d *dashboard) freshCell(app, target string) (cellState, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := *d.cellLocked(app, target)
	return c, c.Err == int(cellOK) && c.Kind == int(liveCommit) && d.s.now().Sub(c.Checked) <= d.s.staleLive()
}

// staleLive is how old an answer to `live` may be and still count.
func (s *Server) staleLive() time.Duration {
	return time.Duration(2*s.cfg.PollSeconds+60) * time.Second
}

func (d *dashboard) tagLocked(app string) *tagState {
	for _, t := range d.f.Tags {
		if t.App == app {
			return t
		}
	}
	t := &tagState{App: app}
	d.f.Tags = append(d.f.Tags, t)
	return t
}

// setLive records an answer (or failure) to `live`.
func (d *dashboard) setLive(app, target string, l review.LiveState, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.cellLocked(app, target)
	c.Checked = d.s.now().UTC()
	switch {
	case errors.Is(err, ErrRemote):
		c.Err = int(cellUnreachable)
	case err != nil:
		c.Err = int(cellBadReply)
	default:
		c.Err = int(cellOK)
		c.Commit, c.Tag, c.When = "", "", ""
		switch l.Kind {
		case review.LiveCommit:
			c.Kind, c.Commit, c.Tag, c.When = int(liveCommit), l.Commit, l.Tag, l.When
		case review.LiveNone:
			c.Kind = int(liveNone)
		case review.LiveUnknown:
			c.Kind = int(liveUnknown)
		}
	}
	d.saveLocked()
}

// pollLive asks every server about every app that ships to it, in
// parallel.
func (d *dashboard) pollLive(ctx context.Context) {
	var wg sync.WaitGroup
	for app, a := range d.s.cfg.Apps {
		for _, t := range a.Targets {
			wg.Add(1)
			go func(app, t string) {
				defer wg.Done()
				l, err := askLive(ctx, d.s.remote, t, app)
				if ctx.Err() != nil {
					return
				}
				d.setLive(app, t, l, err)
			}(app, t)
		}
	}
	wg.Wait()
	d.mu.Lock()
	d.f.Polled = d.s.now().UTC()
	d.saveLocked()
	d.mu.Unlock()
	d.s.kickCandidates()
}

// tagOrder compares two valid tags: date, then the .N suffix (none first).
func tagLess(a, b string) bool {
	da, db := a[:11], b[:11]
	if da != db {
		return da < db
	}
	na, nb := -1, -1
	if len(a) > 12 {
		na, _ = strconv.Atoi(a[12:])
	}
	if len(b) > 12 {
		nb, _ = strconv.Atoi(b[12:])
	}
	return na < nb
}

// newestTags lists a repo's v* tags (git/matching-refs/tags/v, every
// page), newest first.
func (d *dashboard) newestTags(ctx context.Context, repo string) ([]string, error) {
	raws, err := review.ListTagRefs(ctx, d.s.gh, repo)
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, raw := range raws {
		var r struct {
			Ref string `json:"ref"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, errors.New("unexpected reply listing tags")
		}
		t, ok := strings.CutPrefix(r.Ref, "refs/tags/")
		if ok && review.ValidTag(t) {
			tags = append(tags, t)
		}
	}
	sort.Slice(tags, func(i, j int) bool { return tagLess(tags[j], tags[i]) })
	return tags, nil
}

// pollTags looks at each app's three newest tags: which is the newest, and
// which is the newest with a finished build.
func (d *dashboard) pollTags(ctx context.Context) {
	now := d.s.now()
	for app, a := range d.s.cfg.Apps {
		if a.Automatic != nil {
			continue // ships its default branch (automatic.go)
		}
		d.mu.Lock()
		skip := now.Before(d.nextGH[app])
		d.mu.Unlock()
		if skip {
			continue
		}
		ts := tagState{App: app, Checked: now.UTC()}
		tags, err := d.newestTags(ctx, a.Repo)
		for i := 0; err == nil && i < len(tags) && i < 3; i++ {
			commit, rerr := d.s.rev.ResolveTag(ctx, a.Repo, tags[i])
			if rerr != nil {
				if errors.Is(rerr, github.ErrForbidden) {
					err = rerr
				}
				continue
			}
			key := a.Repo + " " + tags[i] + " " + commit
			d.mu.Lock()
			built := d.built[key]
			d.mu.Unlock()
			if !built {
				_, ferr := d.s.rev.FindArtifact(ctx, app, tags[i], commit)
				if errors.Is(ferr, github.ErrForbidden) {
					err = ferr
					break
				}
				built = ferr == nil
				if built {
					d.mu.Lock()
					d.built[key] = true
					d.mu.Unlock()
				}
			}
			if i == 0 {
				ts.Newest, ts.NewestBuilt = tags[0], built
			}
			if built && ts.Built == "" {
				ts.Built, ts.BuiltCommit = tags[i], commit
			}
		}
		if ctx.Err() != nil {
			return
		}
		d.mu.Lock()
		cur := d.tagLocked(app)
		if err != nil {
			// Keep what was known, with its own (older) time; say why.
			cur.Err = int(ghFailed)
			if errors.Is(err, github.ErrForbidden) {
				cur.Err = int(ghForbidden)
				b := d.backoff[app]*2 + time.Minute
				if b > time.Hour {
					b = time.Hour
				}
				d.backoff[app], d.nextGH[app] = b, now.Add(b)
			}
		} else {
			*cur = ts
			delete(d.backoff, app)
			delete(d.nextGH, app)
		}
		d.saveLocked()
		d.mu.Unlock()
	}
}

// loop polls until ctx ends: servers every PollSeconds (their backups every
// hour), GitHub every GitHubPollSeconds, or at once when kicked.
func (d *dashboard) loop(ctx context.Context) {
	live := time.NewTicker(time.Duration(d.s.cfg.PollSeconds) * time.Second)
	gh := time.NewTicker(time.Duration(d.s.cfg.GitHubPollSeconds) * time.Second)
	hourly := time.NewTicker(backupEvery)
	defer live.Stop()
	defer gh.Stop()
	defer hourly.Stop()
	d.pollLive(ctx)
	d.pollBackups(ctx)
	d.pollTags(ctx)
	d.notify(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-live.C:
			d.pollLive(ctx)
			d.notify(ctx)
		case <-gh.C:
			d.pollTags(ctx)
			d.notify(ctx)
		case <-d.kick:
			d.pollLive(ctx)
			d.pollTags(ctx)
			d.notify(ctx)
		case <-hourly.C:
			d.s.cleanup()
			d.pollBackups(ctx)
		}
	}
}

// refresh polls now and waits (bounded) for the answers.
func (d *dashboard) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	d.mu.Lock()
	for app := range d.nextGH {
		delete(d.nextGH, app) // a deliberate refresh tries GitHub again
	}
	d.mu.Unlock()
	for _, a := range d.s.auto {
		a.mu.Lock()
		a.ghNext = time.Time{}
		a.mu.Unlock()
		a.wake()
	}
	d.pollLive(ctx)
	d.pollTags(ctx)
	d.notify(ctx)
	d.pollBackups(ctx)
}

// ---- Web Push ------------------------------------------------------------------------

type pushStore struct {
	s        *Server
	mu       sync.Mutex
	path     string
	notePath string
	Subs     []webpush.Subscription
	notified map[string]bool // "<app> <tag>"
	seeded   bool
}

type pushFile struct {
	Version       int                    `json:"version"`
	Subscriptions []webpush.Subscription `json:"subscriptions"`
}

type notifiedFile struct {
	Version  int      `json:"version"`
	Notified []string `json:"notified"`
}

const maxSubscriptions = 16

func loadPushStore(s *Server) *pushStore {
	p := &pushStore{s: s, path: filepath.Join(s.dir, "push", "subscriptions.json"),
		notePath: filepath.Join(s.dir, "push", "notified.json"), notified: map[string]bool{}}
	var f pushFile
	if err := readJSONFile(p.path, maxSmallFile, &f); err == nil && f.Version == 1 {
		for _, sub := range f.Subscriptions {
			if s.pushAnyEnd || sub.Validate() == nil {
				p.Subs = append(p.Subs, sub)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.problem("push/subscriptions.json is damaged; subscriptions were dropped (%v)", err)
	}
	var n notifiedFile
	err := readJSONFile(p.notePath, maxSmallFile, &n)
	switch {
	case err == nil && n.Version == 1:
		p.seeded = true
		for _, k := range n.Notified {
			p.notified[k] = true
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		s.problem("push/notified.json is damaged; it was started afresh (%v)", err)
	}
	return p
}

func (p *pushStore) saveLocked() error {
	return writeJSONFile(p.path, pushFile{Version: 1, Subscriptions: append([]webpush.Subscription{}, p.Subs...)})
}

func (p *pushStore) saveNotifiedLocked() {
	keys := make([]string, 0, len(p.notified))
	for k := range p.notified {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 1000 {
		keys = keys[len(keys)-1000:]
	}
	writeJSONFile(p.notePath, notifiedFile{Version: 1, Notified: keys})
}

// notify sends one push per subscription for each app whose newest built
// tag is newer than what is live on one of its targets, once per (app,
// tag). The first time (no notified.json), it only records what is built.
func (d *dashboard) notify(ctx context.Context) {
	type msg struct{ app, tag string }
	var send []msg
	d.mu.Lock()
	p := d.subs
	p.mu.Lock()
	for _, t := range d.f.Tags {
		if t.Built == "" || t.Err != int(ghOK) || d.s.cfg.Apps[t.App].Automatic != nil {
			continue
		}
		key := t.App + " " + t.Built
		if p.notified[key] {
			continue
		}
		newer := false
		for _, c := range d.f.Cells {
			if c.App == t.App && c.Err == int(cellOK) && c.Kind == int(liveCommit) && c.Commit != t.BuiltCommit && tagLess(c.Tag, t.Built) {
				newer = true
			}
		}
		if !newer && p.seeded {
			continue
		}
		p.notified[key] = true
		if p.seeded && newer {
			send = append(send, msg{t.App, t.Built})
		}
	}
	p.seeded = true
	p.saveNotifiedLocked()
	p.mu.Unlock()
	d.mu.Unlock()
	for _, m := range send {
		d.s.pushAll(ctx, m.app+" "+m.tag+" is built", "Ready to review in keisi-hub.", "/")
	}
}

// pushAll sends a notification to every subscribed device. title and body
// are fixed words, counts, and app, target and tag names, all validated:
// never text from a repo, a server or a model. url is a path on the hub that
// sw.js opens if it knows its form.
func (s *Server) pushAll(ctx context.Context, title, body, url string) {
	// A hub that is stopping still says what it came to know.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	p := s.dash.subs
	p.mu.Lock()
	subs := append([]webpush.Subscription(nil), p.Subs...)
	p.mu.Unlock()
	payload, _ := json.Marshal(map[string]string{"title": title, "body": body, "url": url})
	for _, sub := range subs {
		err := s.push.Send(ctx, sub, payload, 24*3600)
		switch {
		case errors.Is(err, webpush.ErrGone):
			s.logf("keisi-hub: push subscription gone; dropped")
			p.remove(sub.Endpoint)
		case err != nil:
			s.logf("keisi-hub: push failed: %v", err)
		}
	}
	s.logf("keisi-hub: notified %d subscriptions: %s | %s | %s", len(subs), title, body, url)
}

func (p *pushStore) remove(endpoint string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, s := range p.Subs {
		if s.Endpoint == endpoint {
			p.Subs = append(p.Subs[:i], p.Subs[i+1:]...)
			p.saveLocked()
			return true
		}
	}
	return false
}

func (s *Server) loadVAPID() error {
	path := filepath.Join(s.dir, "push", "vapid.json")
	var f struct {
		Version int    `json:"version"`
		Private string `json:"private"`
	}
	err := readJSONFile(path, maxSmallFile, &f)
	if err == nil && f.Version == 1 {
		d, derr := decodeB64Field(f.Private, 64)
		if derr == nil {
			if s.vapid, err = webpush.ParseVAPID(d); err == nil {
				return nil
			}
		}
		err = errCorrupt
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.problem("push/vapid.json is damaged; a new key was made, so every browser must subscribe again (%v)", err)
	}
	v, err := webpush.NewVAPID()
	if err != nil {
		return err
	}
	f.Version, f.Private = 1, approve.EncodeB64(v.Private())
	if err := writeJSONFile(path, f); err != nil {
		return err
	}
	s.vapid = v
	if err := writeJSONFile(filepath.Join(s.dir, "push", "subscriptions.json"), pushFile{Version: 1, Subscriptions: []webpush.Subscription{}}); err != nil {
		return err
	}
	return nil
}

func (s *Server) postPushSubscribe(w http.ResponseWriter, r *http.Request, sess *session) {
	var sub webpush.Subscription
	if err := readJSON(r, &sub); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	if !s.pushAnyEnd {
		if err := sub.Validate(); err != nil {
			jsonError(w, http.StatusBadRequest, "endpoint")
			return
		}
	}
	p := s.dash.subs
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.Subs {
		if x.Endpoint == sub.Endpoint {
			p.Subs = append(p.Subs[:i], p.Subs[i+1:]...)
			break
		}
	}
	if len(p.Subs) >= maxSubscriptions {
		p.Subs = p.Subs[1:]
	}
	p.Subs = append(p.Subs, sub)
	if err := p.saveLocked(); err != nil {
		jsonError(w, 500, "internal")
		return
	}
	writeJSONResponse(w, http.StatusOK, okReply{OK: true})
}

func (s *Server) postPushUnsubscribe(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Endpoint string `json:"endpoint"`
	}
	if err := readJSON(r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	s.dash.subs.remove(req.Endpoint)
	writeJSONResponse(w, http.StatusOK, okReply{OK: true})
}

func (s *Server) postRefresh(w http.ResponseWriter, r *http.Request, sess *session) {
	s.dash.refresh(r.Context())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- the dashboard page -------------------------------------------------------------

func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request, sess *session) {
	now := s.now()
	v := dashboardView{AllowLarge: s.cfg.AllowLarge, Problems: len(s.problemList()), TestGitHub: s.cfg.TestGitHubBaseURL != ""}
	for _, l := range s.cfg.Links {
		// Checked by ParseConfig; a link that does not check is left out.
		name, err1 := safe.ParseLabel(l.Name)
		host, err2 := safe.ParseHost(l.Host)
		if err1 == nil && err2 == nil && l.Port >= 0 && l.Port <= 65535 {
			v.Links = append(v.Links, linkView{Name: name, Host: host, Port: l.Port})
		}
	}
	v.CSRF, _ = safe.ParseToken(sess.CSRF)
	v.VAPIDKey, _ = safe.ParseB64(approve.EncodeB64(s.vapid.Public()))

	v.Polled, v.Apps = s.dashApps(now)
	s.addOffers(v.Apps)
	rows, _, _ := s.readHistory()
	for i, h := range rows {
		if i == 5 {
			break
		}
		hv := historyRowView{Time: safe.At(h.Time), Unconfirmed: h.Unconfirmed}
		hv.App, _ = safe.ParseApp(h.App)
		hv.Target, _ = safe.ParseTarget(h.Target)
		hv.Tag, _ = safe.ParseTag(h.Tag)
		hv.Commit, _ = safe.ParseCommit(h.Commit)
		hv.Signer, _ = safe.ParseKeyName(h.Signer)
		hv.Automatic, hv.Rollback = h.Kind == kindAutomatic, h.Rollback
		hv.Job, _ = safe.ParseID(h.Job)
		v.History = append(v.History, hv)
	}
	s.renderScript(w, http.StatusOK, pageDashboard, v)
}

// dashApps is the dashboard's apps and when the servers were last asked,
// read under the dashboard's lock.
func (s *Server) dashApps(now time.Time) (safe.Time, []dashAppView) {
	d := s.dash
	staleLive := s.staleLive()
	staleGH := time.Duration(2*s.cfg.GitHubPollSeconds+60) * time.Second
	apps := make([]string, 0, len(s.cfg.Apps))
	for a := range s.cfg.Apps {
		apps = append(apps, a)
	}
	sort.Strings(apps)
	d.mu.Lock()
	defer d.mu.Unlock()
	var polled safe.Time
	if !d.f.Polled.IsZero() {
		polled = safe.At(d.f.Polled)
	}
	var out []dashAppView
	for _, app := range apps {
		av := dashAppView{}
		av.App, _ = safe.ParseApp(app)
		if a := s.auto[app]; a != nil {
			av.Automatic, av.Auto = true, s.autoView(a)
		}
		auto := s.automatic(app)
		t := d.tagLocked(app)
		if !t.Checked.IsZero() {
			av.TagsChecked = safe.At(t.Checked)
			av.TagsStale = now.Sub(t.Checked) > staleGH
		}
		av.TagsErr = ghErr(t.Err)
		av.Newest, _ = safe.ParseTag(t.Newest)
		av.NewestBuilt = t.NewestBuilt
		av.Built, _ = safe.ParseTag(t.Built)
		av.BuiltCommit, _ = safe.ParseCommit(t.BuiltCommit)
		targets := append([]string(nil), s.cfg.Apps[app].Targets...)
		sort.Slice(targets, func(i, k int) bool {
			// The automatic one first: what runs there is what the others get.
			if auto != nil && (targets[i] == auto.Target) != (targets[k] == auto.Target) {
				return targets[i] == auto.Target
			}
			return targets[i] < targets[k]
		})
		for _, tg := range targets {
			c := d.cellLocked(app, tg)
			cv := dashCellView{State: liveKind(c.Kind), Err: cellErr(c.Err)}
			cv.Target, _ = safe.ParseTarget(tg)
			if !c.Checked.IsZero() {
				cv.Checked = safe.At(c.Checked)
				cv.Stale = now.Sub(c.Checked) > staleLive
			}
			if c.Kind == int(liveCommit) {
				cv.Commit, _ = safe.ParseCommit(c.Commit)
				cv.Tag, _ = safe.ParseTag(c.Tag)
				if when, err := time.Parse(time.RFC3339, c.When); err == nil {
					cv.When = safe.At(when)
				}
				if auto == nil && t.Built != "" && c.Err == int(cellOK) {
					cv.UpToDate = c.Commit == t.BuiltCommit
					cv.CanReview = !cv.UpToDate && tagLess(c.Tag, t.Built)
					cv.LiveNewer = !cv.UpToDate && !cv.CanReview
				}
			}
			cv.Backup, cv.BackupWhen, cv.BackupAsked = c.backups(now), c.provenAt(), safe.At(c.BackupAsked)
			cv.BackupAgo = safe.Ago(cv.BackupWhen, now)
			if j, busy := s.appTargetBusy(app, tg); busy {
				cv.HasJob = true
				cv.Job, _ = safe.ParseID(j)
			}
			if auto != nil {
				cv.Home, cv.Only = tg == auto.Target, len(targets) == 2
			}
			av.Cells = append(av.Cells, cv)
		}
		out = append(out, av)
	}
	return polled, out
}

// autoView words an automatic app's state.
func (s *Server) autoView(a *autoApp) autoView {
	st := a.get()
	a.mu.Lock()
	v := autoView{GitHub: a.ghErr}
	a.mu.Unlock()
	v.Label, _ = safe.ParseTag(st.Label)
	v.Commit, _ = safe.ParseCommit(st.Commit)
	if !st.Changed.IsZero() {
		v.Since = safe.At(st.Changed)
	}
	waits := map[string]autoWord{whyNone: wordSoon, whyUnreachable: wordUnreachable, whyBadReply: wordBadReply, whyBusy: wordBusy,
		whyMoved: wordSoon, whyCopy: wordCopy, whyLost: wordLost, whyDownload: wordDownload}
	fails := map[string]autoWord{whyUnusable: wordBuildUnusable, whyRefused: wordFailedRefused, whyDamaged: wordFailedDamaged,
		whyHealth: wordFailedHealth, whyBackup: wordFailedBackup, whyDiffers: wordFailedDiffers, whyUnknown: wordFailedUnknown, whyTries: wordFailedTries, whyState: wordState}
	switch st.Phase {
	case autoWaiting:
		v.Word = wordBuilding
	case autoBuildFailed:
		v.Word, v.Bad, v.CanRetry = wordBuildFailed, true, true
		if st.Reason == whyExpired {
			v.Word = wordBuildExpired
		} else if st.Reason == whyUnusable {
			v.Word = wordBuildUnusable
		}
	case autoReady:
		v.Word = waits[st.Reason]
		v.Wait = st.Reason != whyNone
		v.CanRetry = v.Wait
	case autoFirst:
		v.Word, v.Wait = wordFirst, true
	case autoSending:
		v.Word = wordDeploying
	case autoUnsure:
		v.Word, v.Wait = wordChecking, true
	case autoFailed:
		v.Word, v.Bad, v.CanRetry = fails[st.Reason], true, true
	}
	if st.Phase != autoLive && st.Job != "" {
		if _, err := os.Stat(s.jobDir(st.Job)); err == nil {
			v.Job, err = safe.ParseID(st.Job)
			v.HasJob = err == nil
		}
	}
	return v
}

// addOffers says what each automatic app's other targets can be shipped.
func (s *Server) addOffers(apps []dashAppView) {
	for i := range apps {
		app := apps[i].App.String()
		auto := s.automatic(app)
		if auto == nil {
			continue
		}
		home, ok1 := s.dash.freshCell(app, auto.Target)
		for k := range apps[i].Cells {
			cv := &apps[i].Cells[k]
			if cv.Home {
				continue
			}
			prod, ok2 := s.dash.freshCell(app, cv.Target.String())
			c := s.cands.get(app, cv.Target.String())
			switch {
			case !ok1 || !ok2:
			case home.Commit == prod.Commit:
				cv.Offer = offerUpToDate
			case c.Commit != home.Commit || c.Base != prod.Commit || c.Making || c.Review == "" && c.Code == "":
				cv.Offer = offerMaking
			case c.Review != "":
				m, err := s.loadMeta(c.Review)
				if err != nil {
					cv.Offer = offerMaking
					continue
				}
				vd := s.verdictOf(m)
				cv.Offer, cv.Flags, cv.Missing = offerReady, len(vd.Flags), len(vd.Missing)
				if vd.Running {
					cv.Offer = offerReviewing
				}
				cv.Review, err = safe.ParseID(c.Review)
				cv.HasReview = err == nil
			default:
				cv.Offer = offerNone
			}
		}
	}
}
