package review

import (
	"fmt"
)

// Code names one of keisi-ship's refusals (or one the hub adds). Every error
// Plan and the other entry points return is a *Refusal carrying a Code;
// test with errors.Is(err, review.CodeTagMoved) and so on.
type Code string

func (c Code) Error() string { return string(c) }

// The refusals. The comment gives the keisi-ship line(s) each mirrors.
const (
	CodeUnknownApp       Code = "unknown-app"        // 970
	CodeTargetNotAllowed Code = "target-not-allowed" // 972-975
	CodeBadTag           Code = "bad-tag"            // 978
	CodeBadSHA           Code = "bad-sha"            // 979 (and every valid_sha on a request word)
	CodeLiveBad          Code = "live-bad"           // 1074-1083, 1120
	CodeLiveNone         Code = "live-none"          // hub only: 1128-1143 are terminal-only
	CodeLiveUnknown      Code = "live-unknown"       // hub only: 1144-1158 are terminal-only

	CodeTagUnresolvable Code = "tag-unresolvable" // 377-378, 383, 387-390, 396
	CodeTagNotCommit    Code = "tag-not-commit"   // 395
	CodeTagMoved        Code = "tag-moved"        // 1238-1239

	CodeCommitUnreadable Code = "commit-unreadable" // 1186-1187, 402-404
	CodeTreeTruncated    Code = "tree-truncated"    // 405-407
	CodeGoModUnreadable  Code = "gomod-unreadable"  // 1193-1194
	CodeGoModGuard       Code = "gomod-guard"       // 1195-1196

	CodeCompareFailed    Code = "compare-failed"     // 530-536
	CodeNotAhead         Code = "not-ahead"          // hub only: 538-558 (identical, diverged, behind); 1223-1226
	CodeTooLarge         Code = "too-large"          // 560-565, 505-520, 1217-1221
	CodeSensitiveFailed  Code = "sensitive-failed"   // 412-418 (cannot read blob), 490-491, 484
	CodeDiffUnavailable  Code = "diff-unavailable"   // hub only: 633-647 (keisi-ship goes on)
	CodeDiffTooLong      Code = "diff-too-long"      // hub only: PlanOptions.MaxDiffLines (keisi-ship makes no page past PAGE_MAX_LINES)
	CodeNoWorkflow       Code = "no-workflow"        // 1243-1250
	CodeNoRun            Code = "no-run"             // 1253-1261, 1266
	CodeNoArtifact       Code = "no-artifact"        // 1267-1274
	CodeArtifactExpired  Code = "artifact-expired"   // 1288
	CodeArtifactForeign  Code = "artifact-foreign"   // 1289, 1295
	CodeDownloadFailed   Code = "download-failed"    // 1300-1301
	CodeArtifactBadZip   Code = "artifact-bad-zip"   // 1302
	CodeArtifactContents Code = "artifact-contents"  // 1303-1304, 1306
	CodeArtifactEmpty    Code = "artifact-empty"     // 1307
	CodeArtifactNotELF   Code = "artifact-not-elf"   // 1308-1309
	CodeArtifactTooLarge Code = "artifact-too-large" // hub only: keisi-ship has no size cap
	CodeReviewBad        Code = "review-bad"         // hub only: a stored Review that does not check

	// Default-branch builds (branch.go): hub only, all of them.
	CodeNoBranch           Code = "no-branch"           // none configured for the app, or a bad name
	CodeBranchUnresolvable Code = "branch-unresolvable" // the ref cannot be read, is another ref, or is no commit
	CodeBranchMoved        Code = "branch-moved"        // the commit is not the head, or not on the branch
	CodeBuildNotStarted    Code = "build-not-started"   // no run of release.yml for it (yet)
	CodeBuildRunning       Code = "build-running"       // a run, not finished
	CodeBuildFailed        Code = "build-failed"        // finished, and not a success
	CodeFilesFailed        Code = "files-failed"        // a changed file's content cannot be read
)

// Refusal is a refusal: Msg says what keisi-ship would say (and, for what
// the hub does not handle, to use keisi-ship in a terminal). Msg is written
// by this package from fixed text, validated words and Scrubbed text only:
// printable ASCII, plus newlines in CodeLiveBad's (which quotes the reply's
// lines, scrubbed, as keisi-ship does).
type Refusal struct {
	Code Code
	Msg  string
	Err  error // the underlying error, if any (a *github.Error, say)
}

func (r *Refusal) Error() string { return "keisi-hub: " + r.Msg }

func (r *Refusal) Unwrap() error { return r.Err }

// Is matches the Code, so errors.Is(err, CodeTagMoved) works.
func (r *Refusal) Is(target error) bool {
	c, ok := target.(Code)
	return ok && c == r.Code
}

func refuse(c Code, format string, a ...any) *Refusal {
	return &Refusal{Code: c, Msg: fmt.Sprintf(format, a...)}
}

func refuseErr(c Code, err error, format string, a ...any) *Refusal {
	return &Refusal{Code: c, Msg: fmt.Sprintf(format, a...), Err: err}
}

// terminalOnly is the hint for what only keisi-ship in a terminal handles.
const terminalOnly = "the hub does not ship this; use keisi-ship in the terminal"
