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

// autoWord says where an automatic app's newest commit is.
type autoWord int

const (
	wordNone autoWord = iota
	wordBuilding
	wordBuildFailed
	wordBuildExpired
	wordBuildUnusable
	wordDeploying
	wordChecking
	wordSoon
	wordUnreachable
	wordBadReply
	wordBusy
	wordCopy
	wordLost
	wordDownload
	wordFirst
	wordFailedHealth
	wordFailedRefused
	wordFailedDamaged
	wordFailedBackup
	wordFailedDiffers
	wordFailedUnknown
	wordFailedTries
	wordState
)

// autoWords are fixed texts: the only way words get on the dashboard.
var autoWords = [...]string{
	wordNone:          "",
	wordBuilding:      "Building a new version",
	wordBuildFailed:   "The newest build failed",
	wordBuildExpired:  "The newest build is gone from GitHub",
	wordBuildUnusable: "The newest build can't be used",
	wordDeploying:     "Deploying a new version",
	wordChecking:      "Checking how the last deploy ended",
	wordSoon:          "A new version is about to be deployed",
	wordUnreachable:   "Can't reach this server; trying again",
	wordBadReply:      "This server gives an unexpected answer; trying again",
	wordBusy:          "This server is busy; trying again",
	wordCopy:          "Paused: a production copy is here",
	wordLost:          "The connection broke; trying again",
	wordDownload:      "The build can't be downloaded; trying again",
	wordFirst:         "First release: use keisi-ship",
	wordFailedHealth:  "The new version failed and was undone",
	wordFailedRefused: "This server refused the new version",
	wordFailedDamaged: "The upload arrived damaged",
	wordFailedBackup:  "Not deployed: there is no good backup",
	wordFailedDiffers: "Deployed, but something else is live",
	wordFailedUnknown: "The last deploy did not go live",
	wordFailedTries:   "Gave up after several tries",
	wordState:         "The hub lost its notes: not deploying by itself",
}

func (w autoWord) String() string {
	if w < 0 || int(w) >= len(autoWords) {
		return ""
	}
	return autoWords[w]
}

// autoView is an automatic app's newest commit on the dashboard.
type autoView struct {
	Word autoWord
	// Bad: it failed; Wait: something is in the way.
	Bad, Wait bool
	Label     safe.Tag
	Commit    safe.Commit
	Since     safe.Time
	HasJob    bool
	Job       safe.ID
	CanRetry  bool
	GitHub    ghErr
}

// offerState is what there is to ship to an automatic app's other target.
type offerState int

const (
	offerUnknown   offerState = iota
	offerUpToDate             // it runs what the automatic target runs
	offerMaking               // the review is being made
	offerReviewing            // reviewers are still at it
	offerReady
	offerNone // there is a reason: /offer/<app>/<target>
)

type dashAppView struct {
	App safe.App
	// Automatic: the app ships its default branch; Auto says how that goes,
	// and the tag fields are unset.
	Automatic bool
	Auto      autoView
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

	// The app's backups there: when they were last proven, and how long ago
	// that is; when the server last answered about them.
	Backup      backupState
	BackupWhen  safe.Time
	BackupAgo   safe.Built
	BackupAsked safe.Time

	// For an automatic app: Home is its automatic target. Any other cell has
	// an Offer, and Only if it is the only one ("Production").
	Home, Only bool
	Offer      offerState
	HasReview  bool
	Review     safe.ID
	Flags      int
	Missing    int
}

type historyRowView struct {
	Time   safe.Time
	App    safe.App
	Target safe.Target
	Tag    safe.Tag
	Commit safe.Commit
	Signer safe.KeyName
	// Automatic: nobody signed it.
	Automatic bool
	Rollback  bool
	Job       safe.ID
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
	AllowLarge, NotShown                 bool
	// What was said about it: how many flags, how many opinions missing, and
	// whether some are still being written.
	Flags, Missing int
	Running        bool
	// Back: this goes back to an earlier release. Tagged: Tag is a git tag.
	Back, Tagged bool
	// Over: superseded, or not shipped this way any more. Shipped: done.
	Over, Shipped bool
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
	Name review.Text
	Sub  string // "+A -D", "no text hunks", or the sensitive status
	Href string
}

type reviewPageView struct {
	textCommon
	ID      string
	Meta    *reviewMeta
	Review  *review.Review
	Verdict *verdict
	Place   string // "production", or the target
	Back    bool
	Commits int
	// BaseSince is the day the live release went live.
	BaseSince string
	// Home is the automatic target the build runs on ("": a tag, or going
	// back), HomeSince since when.
	Home, HomeSince string
	// Open: it can be approved; Ship is then the button. Otherwise one of
	// Shipped, Superseded and Closed (why) says why not.
	Open                bool
	Ship                string
	Shipped, Superseded bool
	Closed              string
	Reload              bool
	CanAsk              bool // the reviewers again
	LastError           string
	JobID               string
	JobState            string
	JobSpent            bool
}

type diffPageView struct {
	textCommon
	ID        string
	Review    *review.Review
	Back      bool
	Sensitive []itemRow
	Files     []itemRow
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
	Automatic bool // nobody approved it
}

type jobStep struct {
	Done   bool
	Fail   bool
	Unsure bool // ended, outcome not confirmed
	Label  string
}

type historyRow struct {
	*historyEntry
	Back bool // "Go back to this" is offered
}

type historyPageView struct {
	textCommon
	Rows    []historyRow
	Damaged []int
}

type problemsView struct {
	textCommon
	Problems []string
}
