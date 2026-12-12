// keisi-hub-review is the isolated service that asks AI models for a
// security review, or a summary, of a release (package aireview,
// modules/hub-review.nix).
//
//	keisi-hub-review <config.json>
//	keisi-hub-review run-sandboxed <directory> <program> [argument...]
//
// It reads the configuration (strictly) and the credentials, takes its
// socket from systemd (keisi-hub-review.socket) and serves until SIGTERM or
// SIGINT. The second form is what it starts Claude Code with. One line per
// run goes to stdout (the journal): who was asked, about which commit, and
// how it ended, in fixed words; never a credential, a diff, or anything a
// model or provider wrote.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"keisi.dev/keisi-nix/go/aireview"
	"keisi.dev/keisi-nix/go/egress"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "keisi-hub-review: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == aireview.SandboxArg {
		// Only returns if it failed.
		err := aireview.RunSandboxed(os.Args[2:])
		fmt.Fprintf(os.Stderr, "%s%v\n", aireview.SandboxFailed, err)
		os.Exit(1)
	}
	if len(os.Args) != 2 {
		die("usage: keisi-hub-review <config.json>")
	}
	cfg, err := aireview.LoadConfig(os.Args[1])
	if err != nil {
		die("%v", err)
	}
	self, err := os.Executable()
	if err != nil {
		die("%v", err)
	}
	// The journal stamps each line itself.
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	s, err := aireview.New(cfg, aireview.Options{Log: log, Self: self})
	if err != nil {
		die("%v", err)
	}
	lns, err := egress.SystemdListeners()
	if err != nil {
		die("%v", err)
	}
	if len(lns) != 1 || lns[0].Addr().Network() != "unix" {
		die("systemd must pass exactly one unix socket (keisi-hub-review.socket)")
	}
	if cfg.TestBaseURL != "" {
		log.Warn("TEST ONLY: every provider is replaced", "by", cfg.TestBaseURL)
	}
	for _, r := range cfg.Reviewers {
		model := r.Model
		if model == "" {
			model = aireview.DefaultModel(r.Kind)
		}
		log.Info("reviewer", "id", r.ID, "kind", r.Kind, "model", model)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := s.Serve(ctx, lns[0]); err != nil && err != http.ErrServerClosed && ctx.Err() == nil {
		die("%v", err)
	}
}
