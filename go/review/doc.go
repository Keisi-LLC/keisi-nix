// Package review is keisi-ship's review, ported: the rules tools/keisi-ship
// (keisi-infra) applies between asking a server what is live and its
// confirmation prompt, and its artifact lookup and download, as a library
// keisi-hub calls. keisi-ship is the specification: where it refuses, this
// package returns a *Refusal (with a Code, see errors.go) saying the same
// thing; what it prints becomes structured data (Review). Line numbers in
// comments are tools/keisi-ship's.
//
// It is a pure library: no HTTP server, no global mutable state, no files
// except DownloadArtifact's two in the directory the caller gives. Every call
// takes a context. GitHub is reached through the GitHub interface
// (keisi.dev/keisi-nix/go/github implements it).
//
// # What the hub does not do
//
// keisi-ship's --first, --base and --allow-diverged stay in the terminal:
// Plan refuses a server that says none (CodeLiveNone) or unknown
// (CodeLiveUnknown), and a comparison that is not "ahead" (CodeNotAhead:
// identical, diverged or behind). --allow-large is PlanOptions.AllowLarge,
// which the caller must set and show; the Review records it.
//
// # What the hub adds: default-branch builds
//
// An app may also ship builds of its default branch (App.Branch), which have
// no tag: BranchHead, FindBranchBuild (the current head only), RecheckBranch
// and FindChosenBranchBuild (a commit chosen earlier), BuildLabel (the label
// such a build carries where a tag would be). PlanCommit reviews one, or
// goes back to an earlier commit (Review.Rollback: the change is then shown
// from the commit to what is live, which is what going back removes).
// Review.Build with RecheckBuild and FindBuild check a stored review's build
// again whichever it came from. ChangedFiles gives the changed files' full
// content, for package checks and for an AI reviewer. Plan and
// FindArtifact, for tags, are as they were.
//
// # Repo-controlled text
//
// App repos (their commits, messages, file names, file contents, tags) are
// written partly by untrusted agents, and so is what GitHub says about them.
// Every such value this package keeps as text is passed through Scrub (and
// the jq transforms keisi-ship applies first) and has type Text: printable
// ASCII only, so it cannot carry an escape sequence, a bidi control, a
// newline or anything else that could hide or imitate output. It is still
// attacker-written: a page must HTML-escape it, show it only as the text of
// an element, and never show it on a page that carries a script.
//
// The repo-controlled (or GitHub-reported) fields, all of type Text:
//
//   - Review.HeadlineDate, Review.HeadlineSubject (the release commit);
//   - Comparison.Status; Commit.SHA, .Date, .Author, .Subject; File.Status,
//     .Name, .PreviousName;
//   - SensitiveEntry.OldMode, .OldType, .OldSHA, .NewMode, .NewType, .NewSHA,
//     .Path, and every line of .Patch (file contents);
//   - DiffLine.Text (every line of the diff) and DiffFile.Name;
//   - FileChange.Name, FileContent.Name, LeftOut.Name. Their Path, and
//     FileContent.Content, are NOT Text: they are raw, for code that reads
//     them, and never shown;
//   - the text a Refusal quotes (a scrubbed live reply, artifact entry
//     names, a workflow path).
//
// Everything else in a Review is written by this package: the app, repo,
// target, tag, commit and base (validated words), counts, line numbers,
// classes, digests, and fixed messages (Comparison.Truncated,
// SensitiveReport.Cut, Review.NotShown, SensitiveEntry.Status).
//
// # Deliberate differences from keisi-ship
//
// See the comments at each one; in short: the hub refuses none, unknown and
// non-ahead comparisons (above) and a full diff GitHub will not give (where
// keisi-ship only says so and lets the operator confirm without reading
// it); JSON fields keisi-ship would print whatever their type must have the
// type GitHub sends (a count that is not a whole number is an unexpected
// reply); every reply has a size cap; the artifact entry must be a regular
// file (keisi-ship finds a symlink entry only by its content not being ELF);
// a release run counts only if its repository and head repository ids are
// both numbers and equal (keisi-ship's jq comparison also holds when both
// are missing, which GitHub never sends);
// sensitive patches are prefixed "| " (keisi-ship indents them "    | ")
// and their diff is this package's (UnifiedDiff), not /usr/bin/diff's.
package review
