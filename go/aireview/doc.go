// Package aireview is keisi-hub-review: the isolated service that asks AI
// models for a security review, or a summary, of a release
// (modules/hub-review.nix). It holds the providers' credentials and nothing
// else; keisi-hub, which holds the deploy key and the GitHub tokens, talks
// to it over a unix socket (package client) and never sees a credential.
//
// Two things matter more than everything else here.
//
// First, anything other than a complete, valid and explicit answer must
// never look like "no concerns". An answer counts only when the provider
// says the message is finished, the reply is the exact JSON document asked
// for, and that document ends with the words that say the review was
// completed. Everything else (cut short, refused, empty, malformed, of
// another shape) is one of client's failure codes.
//
// Second, the diff is hostile. It must not be able to make the service
// reach anything, run anything or give a credential away:
//
//   - the models get no tools, no memory and no browsing: a request carries
//     none, and a reply that tries to use one is refused;
//   - the diff and the files are sent as data between random tags;
//   - the service has no network of its own but one proxy that connects to
//     the configured providers' hosts and nowhere else (the unit's network
//     namespace and cgroup filters, and keisi-egress), so the code here is
//     not what that rests on;
//   - Claude Code (the claude-code kind) is the one program that is run,
//     with fixed arguments, the prompt on stdin, an empty home per run, and
//     under Landlock, which lets it read the Nix store and its own
//     directory only (sandbox.go);
//   - a reply that holds a piece of the credential is thrown away.
//
// What comes back is made inert (hygiene.go): printable ASCII, one line per
// text, lengths and counts capped, web addresses broken up.
package aireview
