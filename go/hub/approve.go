package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"keisi.dev/keisi-nix/go/approve"
	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/review"
)

// ApprovalValidity is how long a prepared approval may be signed and sent:
// the statement's notafter is now + this. The servers accept at most 900,
// and their nonce is good for 900 s from issue (asked for just before the
// statement is built), so the statement always expires first.
const ApprovalValidity = 600 * time.Second

// pendingApproval is a prepared approval: the statement the key must sign,
// built here from the snapshot and the artifact the hub downloaded and
// hashed. One per review; used (or burned) by the first POST .../approve.
type pendingApproval struct {
	Version    int       `json:"version"`
	Review     string    `json:"review"`
	Target     string    `json:"target"`
	App        string    `json:"app"`
	SHA256     string    `json:"sha256"`
	Commit     string    `json:"commit"`
	Tag        string    `json:"tag"`
	Expect     string    `json:"expect"`
	NotAfter   int64     `json:"notAfter"`
	Nonce      string    `json:"nonce"` // issued by Target for App
	Created    time.Time `json:"created"`
	Dir        string    `json:"dir"` // dl-<hex> under the review's directory
	Size       int64     `json:"size"`
	ArtifactID int64     `json:"artifactId"`
	RunID      int64     `json:"runId"`
}

// pendingVersion: 2, since a candidate's binary is always compared with what
// runs on the automatic target. What an older hub prepared is dropped.
const pendingVersion = 2

var dlDirRe = regexp.MustCompile(`^dl-[0-9a-f]{32}$`)

func (p *pendingApproval) statement() approve.Statement {
	return approve.Statement{Target: p.Target, App: p.App, SHA256: p.SHA256, Commit: p.Commit, Tag: p.Tag, Expect: p.Expect, NotAfter: p.NotAfter, Nonce: p.Nonce}
}

func (p *pendingApproval) check(lr *loadedReview) error {
	if p.Version != pendingVersion || p.Review != lr.meta.ID || p.Target != lr.rv.Target || p.App != lr.rv.App ||
		p.Commit != lr.rv.Commit || p.Tag != lr.rv.Tag || p.Expect != lr.rv.Base || !dlDirRe.MatchString(p.Dir) {
		return errCorrupt
	}
	return p.statement().Validate()
}

func (s *Server) pendingPath(id string) string { return filepath.Join(s.reviewDir(id), "pending.json") }

// loadPending reads a review's prepared approval, if any. A damaged one is
// reported and, if drop (POST paths only: a GET changes nothing), removed
// with its download; so is an older hub's.
func (s *Server) loadPending(lr *loadedReview, drop bool) *pendingApproval {
	var p pendingApproval
	err := readJSONFile(s.pendingPath(lr.meta.ID), maxSmallFile, &p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = p.check(lr)
	}
	if err != nil {
		if !drop {
			s.problemOnce("pending "+lr.meta.ID, "the prepared approval of review %s is damaged (%v); it is dropped at the next prepare or approve", lr.meta.ID, err)
			return nil
		}
		s.problem("the prepared approval of review %s was damaged and is dropped: %v", lr.meta.ID, err)
		s.dropPending(lr.meta.ID, "")
		return nil
	}
	return &p
}

// dropPending removes a review's pending approval and its download (dir:
// the download directory, if known).
func (s *Server) dropPending(id, dir string) {
	os.Remove(s.pendingPath(id))
	if dlDirRe.MatchString(dir) {
		os.RemoveAll(filepath.Join(s.reviewDir(id), dir))
	}
	// Any download no pending approval names.
	ents, _ := os.ReadDir(s.reviewDir(id))
	for _, e := range ents {
		if dlDirRe.MatchString(e.Name()) && !s.jobUsesDir(id, e.Name()) {
			os.RemoveAll(filepath.Join(s.reviewDir(id), e.Name()))
		}
	}
}

func (s *Server) appTargetBusy(app, target string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.running[app+" "+target]
	return j, ok
}

func (s *Server) getApprove(w http.ResponseWriter, r *http.Request, sess *session) {
	lr, ok := s.loadReviewOr(w, r)
	if !ok {
		return
	}
	rv := lr.rv
	v := approveView{
		NotShown:   rv.NotShown != "",
		AllowLarge: rv.AllowLarge,
		Commits:    rv.Compare.CommitsListed,
		Files:      rv.Compare.FilesListed,
		Additions:  rv.Compare.Additions,
		Deletions:  rv.Compare.Deletions,
		Refused:    lr.meta.LastError != "",
		TestGitHub: s.cfg.TestGitHubBaseURL != "",
	}
	var errs []error
	pe := func(e error) { errs = append(errs, e) }
	var err error
	v.CSRF, err = safe.ParseToken(sess.CSRF)
	pe(err)
	v.ID, err = safe.ParseID(lr.meta.ID)
	pe(err)
	v.App, err = safe.ParseApp(rv.App)
	pe(err)
	v.Target, err = safe.ParseTarget(rv.Target)
	pe(err)
	v.Tag, err = safe.ParseTag(rv.Tag)
	pe(err)
	v.Commit, err = safe.ParseCommit(rv.Commit)
	pe(err)
	v.Base, err = safe.ParseCommit(rv.Base)
	pe(err)
	v.BaseTag, err = safe.ParseTag(rv.BaseTag)
	pe(err)
	vd := s.verdictOf(lr.meta)
	v.Flags, v.Missing, v.Running = len(vd.Flags), len(vd.Missing), vd.Running
	v.Back = lr.meta.Kind == reviewBack
	v.Tagged = rv.Branch == ""
	v.Shipped = s.reviewDeployed(lr.meta)
	v.Over = !v.Shipped && (!lr.meta.Superseded.IsZero() || s.cellsMoved(lr.meta) || s.approvable(lr.meta) != nil)
	if n := len(lr.meta.Jobs); n > 0 {
		v.HasJob = true
		v.Job, err = safe.ParseID(lr.meta.Jobs[n-1])
		pe(err)
	}
	if p := s.loadPending(lr, false); p != nil && p.NotAfter > s.now().Unix() && !v.Over {
		v.HasPending = true
		pv := pendingView{Size: p.Size, NotAfter: safe.At(time.Unix(p.NotAfter, 0)), NotAfterUnix: p.NotAfter, RequireUV: s.cfg.RequireUserVerification}
		pv.SHA256, err = safe.ParseHash(p.SHA256)
		pe(err)
		pv.Nonce, err = safe.ParseNonce(p.Nonce)
		pe(err)
		pv.Challenge, err = safe.ParseB64(approve.EncodeB64(p.statement().Challenge()))
		pe(err)
		pv.RPID, err = safe.ParseHost(s.cfg.RPID)
		pe(err)
		for _, c := range s.credentialIDs() {
			b, err := safe.ParseB64(c)
			pe(err)
			pv.CredentialIDs = append(pv.CredentialIDs, b)
		}
		v.Pending = pv
	}
	if err := errors.Join(errs...); err != nil {
		s.problem("review %s: a value for the approve page does not check: %v", lr.meta.ID, err)
		s.textError(w, r, 500, "This review cannot be approved from the hub; see /problems.")
		return
	}
	s.renderScript(w, http.StatusOK, pageApprove, v)
}

// prepareError is a refusal of prepare: its message goes on the review page
// (a text page), the script gets only a code.
func (s *Server) prepareRefused(w http.ResponseWriter, id, code, msg string) {
	s.setLastError(id, msg)
	s.logf("keisi-hub: review %s: prepare refused (%s)", id, code)
	jsonError(w, http.StatusConflict, code)
}

// postPrepare readies an approval. In this order: the review must still be
// one that may be approved (approvable); the build must still be what was
// reviewed (RecheckBuild); the server must still say the reviewed base is
// live; the build must still be the one on offer (stillOffered: what runs on
// the automatic target now); the artifact is found, downloaded, hashed, and
// compared with the binary that runs there; and LAST the server is asked
// for a nonce (so a refusal before it uses none up). Then the statement is
// built with notafter = now + 600 and that nonce. The answer is what
// navigator.credentials.get needs.
//
// Flags and missing reviews never refuse: they are shown, here and on the
// approve page, and the operator decides.
func (s *Server) postPrepare(w http.ResponseWriter, r *http.Request, sess *session) {
	id, ok := pathID(r)
	if !ok {
		jsonError(w, http.StatusNotFound, "review")
		return
	}
	mu := s.reviewLock(id)
	mu.Lock()
	defer mu.Unlock()
	lr, err := s.loadReview(id)
	if err != nil {
		jsonError(w, http.StatusNotFound, "review")
		return
	}
	rv := lr.rv
	if p := s.approvable(lr.meta); p != nil {
		s.prepareRefused(w, id, p.code, p.msg)
		return
	}
	if j, busy := s.appTargetBusy(rv.App, rv.Target); busy {
		s.prepareRefused(w, id, "busy", "A deploy of "+rv.App+" to "+rv.Target+" is running (job "+j+"). Wait for it to finish.")
		return
	}
	if s.reviewDeployed(lr.meta) {
		s.prepareRefused(w, id, "done", "This review was already deployed.")
		return
	}
	if !lr.meta.Superseded.IsZero() {
		s.prepareRefused(w, id, "superseded", "Something newer was deployed since this review. Look at the dashboard for the current one.")
		return
	}
	// A release that could not be shown in full was reviewed under
	// allowLarge; if the configuration no longer allows that, it is not
	// approved.
	if (rv.NotShown != "" || rv.AllowLarge) && !s.cfg.AllowLarge {
		s.prepareRefused(w, id, "large", "This review was made while allowLarge was on, and the hub's configuration now has it off. Nothing was prepared. Start a new review.")
		return
	}
	// A new prepare replaces an earlier one.
	if old := s.loadPending(lr, true); old != nil {
		s.dropPending(id, old.Dir)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	refusal := func(code string, err error) {
		var rf *review.Refusal
		msg := "Refused: " + string(review.Scrub([]byte(err.Error()), "", false))
		if errors.As(err, &rf) {
			msg = "Refused: " + rf.Msg
		}
		s.prepareRefused(w, id, code, msg)
	}
	if err := s.rev.RecheckBuild(ctx, rv.App, rv.Build()); err != nil {
		code := "tag"
		if rv.Branch != "" {
			code = "branch"
		}
		refusal(code, err)
		return
	}
	live, err := askLive(ctx, s.remote, rv.Target, rv.App)
	if err != nil {
		if errors.Is(err, ErrRemote) {
			s.prepareRefused(w, id, "unreachable", rv.Target+" could not be asked what is live (ssh failed). Nothing was prepared.")
			return
		}
		refusal("live", err)
		return
	}
	s.dash.setLive(rv.App, rv.Target, live, nil)
	if live.Kind != review.LiveCommit || live.Commit != rv.Base {
		now := "none or unknown"
		if live.Kind == review.LiveCommit {
			now = live.Commit + " (" + live.Tag + ")"
		}
		if lr.meta.Kind != reviewTag {
			s.endReview(lr.meta)
		}
		s.prepareRefused(w, id, "stale", rv.Target+"'s record of what is live for "+rv.App+" changed since this review: it was "+
			rv.Base+", it is now "+now+". Nothing was prepared. Start a new review against what is live now.")
		return
	}
	want, prob := s.stillOffered(ctx, lr.meta)
	if prob != nil {
		if prob.superseded {
			s.endReview(lr.meta)
		}
		s.prepareRefused(w, id, prob.code, prob.msg+" Nothing was shipped.")
		return
	}
	ref, err := s.rev.FindBuild(ctx, rv.App, rv.Build())
	if err != nil {
		refusal("artifact", err)
		return
	}
	dlName := "dl-" + newID()
	dl := filepath.Join(s.reviewDir(id), dlName)
	if err := os.Mkdir(dl, 0o700); err != nil {
		jsonError(w, 500, "internal")
		return
	}
	art, err := s.rev.DownloadArtifact(ctx, rv.App, ref, dl)
	if err != nil {
		os.RemoveAll(dl)
		refusal("download", err)
		return
	}
	os.Remove(art.ZipPath)
	if art.SHA256 != want && lr.meta.Kind != reviewTag {
		os.RemoveAll(dl)
		where := "runs on " + lr.meta.Home
		if lr.meta.Kind == reviewBack {
			where = "was live on " + rv.Target + " before"
		}
		s.logf("keisi-hub: review %s: GitHub's build of %s has SHA-256 %s, not %s", id, rv.Commit, art.SHA256, want)
		s.prepareRefused(w, id, "mismatch", "GitHub's build of this version is not the one that "+where+": it was probably built again. "+
			"Nothing was shipped. The next merge makes a build that can be.")
		return
	}
	nonce, err := askNonce(ctx, s.remote, rv.Target, rv.App)
	if err != nil {
		os.RemoveAll(dl)
		var ne *nonceError
		switch {
		case errors.As(err, &ne):
			s.prepareRefused(w, id, ne.Code, ne.Msg)
		case errors.Is(err, ErrRemote):
			s.prepareRefused(w, id, "unreachable", rv.Target+" could not be asked for a nonce (ssh failed). Nothing was prepared.")
		default:
			refusal("nonce-unexpected", err)
		}
		return
	}
	p := &pendingApproval{
		Version: pendingVersion, Review: id, Target: rv.Target, App: rv.App, SHA256: art.SHA256, Commit: rv.Commit, Tag: rv.Tag,
		Expect: rv.Base, NotAfter: s.now().Add(ApprovalValidity).Unix(), Nonce: nonce, Created: s.now().UTC(), Dir: dlName,
		Size: art.Size, ArtifactID: ref.ID, RunID: ref.RunID,
	}
	st := p.statement()
	rep, err := s.prepareReply(p)
	if err == nil {
		err = st.Validate()
	}
	if err == nil && rep.Statement.String() != st.String() {
		err = errors.New("the statement for the key is not package approve's")
	}
	if err != nil {
		os.RemoveAll(dl)
		s.prepareRefused(w, id, "statement", "The statement does not check: "+err.Error())
		return
	}
	if err := writeJSONFile(s.pendingPath(id), p); err != nil {
		os.RemoveAll(dl)
		jsonError(w, 500, "internal")
		return
	}
	lr.meta.LastError = ""
	s.saveMeta(lr.meta)
	s.logf("keisi-hub: review %s: prepared %s %s for %s, sha256 %s, notafter %d, nonce %s", id, rv.App, rv.Tag, rv.Target, art.SHA256, p.NotAfter, p.Nonce)
	writeJSONResponse(w, http.StatusOK, rep)
}

// prepareReply is what the approve page's script needs, from checked
// values only.
func (s *Server) prepareReply(p *pendingApproval) (prepareReply, error) {
	var errs []error
	pe := func(e error) { errs = append(errs, e) }
	target, err := safe.ParseTarget(p.Target)
	pe(err)
	app, err := safe.ParseApp(p.App)
	pe(err)
	sha, err := safe.ParseHash(p.SHA256)
	pe(err)
	commit, err := safe.ParseCommit(p.Commit)
	pe(err)
	tag, err := safe.ParseTag(p.Tag)
	pe(err)
	expect, err := safe.ParseCommit(p.Expect)
	pe(err)
	nonce, err := safe.ParseNonce(p.Nonce)
	pe(err)
	ch, err := safe.ParseB64(approve.EncodeB64(p.statement().Challenge()))
	pe(err)
	rp := prepareReply{OK: true, Statement: safe.ApprovalStatement(target, app, sha, commit, tag, expect, p.NotAfter, nonce),
		Challenge: ch, SHA256: sha, NotAfter: p.NotAfter, Nonce: nonce}
	rp.CredentialIDs, rp.RPID, rp.UserVerification, err = s.webauthnParams()
	pe(err)
	return rp, errors.Join(errs...)
}

// postApprove takes the assertion for the review's prepared approval. The
// approval is used up first (a failed verification burns it), then the
// assertion is verified exactly as the server will (approve.VerifyRequest
// with the same statement), the automatic target is asked once more if it
// still runs that very binary, and the deploy job starts.
func (s *Server) postApprove(w http.ResponseWriter, r *http.Request, sess *session) {
	id, ok := pathID(r)
	if !ok {
		jsonError(w, http.StatusNotFound, "review")
		return
	}
	var aj assertionJSON
	if err := readJSON(r, &aj); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed")
		return
	}
	mu := s.reviewLock(id)
	mu.Lock()
	defer mu.Unlock()
	lr, err := s.loadReview(id)
	if err != nil {
		jsonError(w, http.StatusNotFound, "review")
		return
	}
	p := s.loadPending(lr, true)
	if p == nil {
		s.setLastError(id, "There is no prepared approval (it was used, refused or never made). Prepare again.")
		jsonError(w, http.StatusConflict, "no-pending")
		return
	}
	// Single use: gone from disk before anything else is looked at. The
	// download stays only if the job takes it.
	if err := os.Remove(s.pendingPath(id)); err != nil {
		jsonError(w, 500, "internal")
		return
	}
	burn := func(code, msg string) {
		os.RemoveAll(filepath.Join(s.reviewDir(id), p.Dir))
		s.setLastError(id, msg)
		s.logf("keisi-hub: review %s: approval refused (%s)", id, code)
		jsonError(w, http.StatusForbidden, code)
	}
	// As at prepare: a review made under allowLarge is not approved once
	// the configuration has it off.
	if (lr.rv.NotShown != "" || lr.rv.AllowLarge) && !s.cfg.AllowLarge {
		burn("large", "This review was made while allowLarge was on, and the hub's configuration now has it off; the approval is used up. Start a new review.")
		return
	}
	if p := s.approvable(lr.meta); p != nil {
		burn(p.code, p.msg+" The approval is used up.")
		return
	}
	// The build on offer or what is live changed since prepare, as far as the
	// hub knows without asking (the automatic target is asked below). The
	// target itself checks what it has live.
	if !lr.meta.Superseded.IsZero() || s.cellsMoved(lr.meta) {
		burn("superseded", "Something newer was deployed while you were approving; the approval is used up. Look at the dashboard for the current review.")
		return
	}
	a, err := aj.decode()
	if err != nil {
		burn("malformed", "The approval was malformed ("+err.Error()+"); it is used up. Prepare again.")
		return
	}
	req := approve.Request{App: p.App, SHA256: p.SHA256, Commit: p.Commit, Tag: p.Tag, Expect: p.Expect, NotAfter: p.NotAfter, Nonce: p.Nonce, Assertion: a}
	key, err := approve.VerifyRequest(s.acfg, s.keys, p.Target, req, s.now())
	if err != nil {
		burn("refused", "The approval was refused by the hub ("+err.Error()+"); it is used up. Prepare again.")
		return
	}
	line := req.Line()
	if back, err := approve.ParseRequest(line); err != nil || back.Line() != line {
		burn("malformed", "The deploy request does not check ("+fmt.Sprint(err)+"); nothing was sent.")
		return
	}
	// Between prepare and the touch somebody may have shipped something else
	// to the automatic target. (The touch counts even if the phone has gone.)
	if lr.meta.Kind == reviewCandidate {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*LiveTimeout)
		sha, prob := s.stillOffered(ctx, lr.meta)
		cancel()
		if prob == nil && sha != p.SHA256 {
			prob = &offerProblem{code: "mismatch", msg: lr.meta.Home + " runs another build of this version now."}
		}
		if prob != nil {
			if prob.superseded {
				s.endReview(lr.meta)
			}
			burn(prob.code, prob.msg+" Nothing was shipped, and the approval is used up.")
			return
		}
	}
	jobID, err := s.startJob(lr, p, key.Name, line)
	if err != nil {
		burn("busy", "The deploy could not start: "+err.Error())
		return
	}
	jid, err := safe.ParseID(jobID)
	if err != nil {
		jsonError(w, 500, "internal")
		return
	}
	writeJSONResponse(w, http.StatusOK, approveReply{OK: true, Job: jid})
}
