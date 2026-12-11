package hub

import (
	"keisi.dev/keisi-nix/go/hub/safe"
	"keisi.dev/keisi-nix/go/review"
)

// ---- script page views ----------------------------------------------------------
//
// Every field of these types, all the way down, is one of package safe's
// types, a number, a boolean, or a struct or slice of those: never a string,
// never a review.Text (TestScriptViewsHoldNoText walks them). Messages are
// chosen in the template by numbers and booleans, so no free text can reach
// a page that runs a script.

// scriptView is implemented only by the types below.
type scriptView interface{ scriptView() }

type loginView struct {
	SignedIn  bool
	RequireUV bool
	NoKeys    bool // enrol-only: nobody can sign in yet
	// TestGitHub: the configuration names a test GitHub (the page says so
	// in fixed words).
	TestGitHub bool
}

type enrollView struct {
	RPID      safe.Host
	RequireUV bool
}

// liveKind mirrors review.LiveKind for a dashboard cell.
type liveKind int

const (
	liveNotAsked liveKind = iota
	liveCommit
	liveNone
	liveUnknown
)

// cellErr says why a cell has no current answer; the template words it.
type cellErr int

const (
	cellOK          cellErr = iota
	cellUnreachable         // ssh failed: the server could not be asked
	cellBadReply            // it answered something keisi-ship would refuse
)

// ghErr says why an app's tags could not be read.
type ghErr int

const (
	ghOK        ghErr = iota
	ghForbidden       // 401/403/429: token or rate limit (backing off)
	ghFailed          // anything else
)

type dashboardView struct {
	CSRF     safe.Token
	Apps     []dashAppView
	Polled   safe.Time
	History  []historyRowView
	VAPIDKey safe.B64
	Problems int
	// AllowLarge: the hub reviews releases GitHub truncates (config).
	AllowLarge bool
	// TestGitHub: as loginView's.
	TestGitHub bool
	// Links: other tailnet tools (configuration).
	Links []linkView
}

// linkView is https://<Host>[:<Port>]/ named Name; Port 0 is 443.
type linkView struct {
	Name safe.Label
	Host safe.Host
	Port int
}

type dashAppView struct {
	App safe.App
	// Newest is the newest tag; NewestBuilt whether its build finished.
	Newest      safe.Tag
	NewestBuilt bool
	// Built is the newest tag with a build (what a review ships).
	Built       safe.Tag
	BuiltCommit safe.Commit
	TagsChecked safe.Time
	TagsErr     ghErr
	TagsStale   bool
	Cells       []dashCellView
}

type dashCellView struct {
	Target  safe.Target
	State   liveKind
	Commit  safe.Commit
	Tag     safe.Tag
	When    safe.Time
	Checked safe.Time
	Err     cellErr
	Stale   bool
	// CanReview: the built tag's commit is not what is live (a commit).
	CanReview bool
	UpToDate  bool
	// LiveNewer: what is live is not older than the newest build.
	LiveNewer bool
	// Running is the deploy job under way for this app and target, if any.
	HasJob bool
	Job    safe.ID
}

type historyRowView struct {
	Time   safe.Time
	App    safe.App
	Target safe.Target
	Tag    safe.Tag
	Commit safe.Commit
	Signer safe.KeyName
	Job    safe.ID
	// Unconfirmed: exit 0, live not confirmed afterwards.
	Unconfirmed bool
}

type approveView struct {
	CSRF    safe.Token
	ID      safe.ID
	App     safe.App
	Target  safe.Target
	Tag     safe.Tag
	Commit  safe.Commit
	Base    safe.Commit
	BaseTag safe.Tag
	// Counts.
	Commits, Files, Additions, Deletions int
	Items, Marked                        int
	AllMarked                            bool
	AllowLarge, NotShown                 bool
	// A deploy of this review is running or finished.
	HasJob bool
	Job    safe.ID
	// A prepared approval waiting for the key.
	HasPending bool
	Pending    pendingView
	// The last attempt was refused (the reason is on the review page).
	Refused bool
	// TestGitHub: as loginView's.
	TestGitHub bool
}

type pendingView struct {
	SHA256        safe.Hash
	Size          int64
	NotAfter      safe.Time
	NotAfterUnix  int64
	Nonce         safe.Nonce
	Challenge     safe.B64
	CredentialIDs []safe.B64
	RPID          safe.Host
	RequireUV     bool
}

func (loginView) scriptView()     {}
func (enrollView) scriptView()    {}
func (dashboardView) scriptView() {}
func (approveView) scriptView()   {}

// ---- text page views ------------------------------------------------------------
//
// These may hold repo text (review.Text) and server output, always shown
// escaped on pages that carry no script.

type textCommon struct {
	CSRF string
	// TestGitHub: as loginView's (shown on the review page).
	TestGitHub bool
}

type errorView struct {
	Status  int
	Message string
}

type refusedView struct {
	textCommon
	App, Target, Tag string
	Code             string
	Message          string // a review.Refusal's message: scrubbed, may quote repo text
}

type itemRow struct {
	N        int
	Name     review.Text
	Sub      string // "+A -D", "no text hunks", or the sensitive status
	Marked   bool
	Stale    bool // marked, but for other content (cannot happen: snapshots are immutable)
	Href     string
	Previous review.Text
}

type reviewPageView struct {
	textCommon
	ID        string
	Meta      *reviewMeta
	Review    *review.Review
	Sensitive []itemRow
	Files     []itemRow
	Items     int
	Marked    int
	AllMarked bool
	NextHref  string
	LastError string
	JobID     string
	JobState  string
	JobSpent  bool
}

type itemPageView struct {
	textCommon
	ID        string
	Kind      string // "file" or "sensitive"
	N, Count  int
	Name      review.Text
	Sub       string
	Lines     []review.DiffLine
	Entry     *review.SensitiveEntry
	Marked    bool
	Digest    string
	NextHref  string
	PrevHref  string
	ReviewRef string
	Review    *review.Review
}

type jobPageView struct {
	textCommon
	Job     *jobRecord
	Running bool
	// Confirmed: live, as the server's record said afterwards.
	Confirmed bool
	// StateWord: the state as the page says it (jobStateWord).
	StateWord string
	Output    []review.Text
	Lost      bool
	Outcome   string
	Steps     []jobStep
	ReviewID  string
	Again     bool // the approval is spent: prepare again for another try
}

type jobStep struct {
	Done   bool
	Fail   bool
	Unsure bool // ended, outcome not confirmed
	Label  string
}

type historyPageView struct {
	textCommon
	Rows    []historyEntry
	Damaged []int
}

type problemsView struct {
	textCommon
	Problems []string
}
