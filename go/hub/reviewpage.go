package hub

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The review page: one page that says what would be shipped, what is known
// about it and who raised what, and leads to the approve page. And the list
// of everything in the diff, for whoever wants to read it. Both are text
// pages: what a repo or a model wrote is on them, and no script.

func sortFlags(f []flagRow) {
	sort.SliceStable(f, func(i, k int) bool { return f[i].rank < f[k].rank })
}

// since says how long ago t was, in plain words.
func since(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 2*time.Minute:
		return "just now"
	case d < 2*time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " minutes ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " hours ago"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + " days ago"
}

func utc(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// shipLabel is the review page's button: it says what the operator is
// looking past.
func shipLabel(kind string, v *verdict) string {
	verb := "Ship"
	if kind == reviewBack {
		verb = "Go back"
	}
	if v.Running {
		return verb + " before the reviews are done"
	}
	var parts []string
	if n := len(v.Flags); n > 0 {
		parts = append(parts, "with "+count(n, "flag", "flags"))
	}
	switch n := len(v.Missing); {
	case n == 1:
		parts = append(parts, "without "+v.Missing[0])
	case n > 1:
		parts = append(parts, "without "+strconv.Itoa(n)+" reviews")
	}
	return strings.TrimSpace(verb + " " + strings.Join(parts, ", "))
}

// place is what the pages call a target: "production" for an automatic app's
// other server, if it has one; else its name.
func (s *Server) place(app, target string) string {
	if o := s.otherTargets(app); len(o) == 1 && o[0] == target {
		return "production"
	}
	return target
}

func (s *Server) getReview(w http.ResponseWriter, r *http.Request, sess *session) {
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	m, rv := lr.meta, lr.rv
	v := reviewPageView{textCommon: textCommon{CSRF: sess.CSRF, TestGitHub: s.cfg.TestGitHubBaseURL != ""}, ID: m.ID, Meta: m, Review: rv,
		Place: s.place(m.App, m.Target), Back: m.Kind == reviewBack, LastError: m.LastError,
		Commits: rv.Compare.AheadBy, Verdict: s.verdictOf(m), BaseSince: rv.BaseWhen[:10]}
	v.Ship = shipLabel(m.Kind, v.Verdict)
	if n := len(m.Jobs); n > 0 {
		v.JobID = m.Jobs[n-1]
		if jr, err := s.loadJob(v.JobID); err == nil {
			v.JobState = jobStateWord(jr)
			v.JobSpent = nonceSpent(jr)
		}
	}
	v.Shipped = s.reviewDeployed(m)
	if p := s.approvable(m); p != nil {
		v.Closed = p.msg
	} else if !v.Shipped && (!m.Superseded.IsZero() || s.cellsMoved(m)) {
		v.Superseded = true
	}
	v.Open = !v.Shipped && !v.Superseded && v.Closed == ""
	v.Reload = v.Open && v.Verdict.Running
	v.CanAsk = v.Open && s.canAsk(m, v.Verdict)
	if m.Kind == reviewCandidate {
		// Whoever shipped it there: a server records a build as live only
		// after its health check passed.
		v.Home = m.Home
		if t, err := time.Parse(time.RFC3339, m.HomeWhen); err == nil {
			v.HomeSince = utc(t) + " (" + since(t, s.now()) + ")"
		}
	}
	s.renderText(w, http.StatusOK, pageReview, v)
}

// getDiff lists the commits and files of a review, each file a page of its
// own.
func (s *Server) getDiff(w http.ResponseWriter, r *http.Request, sess *session) {
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	id := lr.meta.ID
	v := diffPageView{textCommon: textCommon{CSRF: sess.CSRF}, ID: id, Review: lr.rv, Back: lr.rv.Rollback}
	for i, e := range lr.rv.Sensitive.Entries {
		v.Sensitive = append(v.Sensitive, itemRow{Name: e.Path, Sub: e.Status, Href: "/review/" + id + "/sensitive/" + strconv.Itoa(i+1)})
	}
	for i := range lr.rv.Diff.Files {
		f := &lr.rv.Diff.Files[i]
		v.Files = append(v.Files, itemRow{Name: f.Name, Sub: f.Size(), Href: "/review/" + id + "/file/" + strconv.Itoa(i+1)})
	}
	s.renderText(w, http.StatusOK, pageDiff, v)
}
