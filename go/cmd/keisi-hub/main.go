// keisi-hub is the operator's web service for reviewing and approving
// releases from a phone, and for the automatic deploys to a staging server
// (package hub).
//
//	keisi-hub <config.json>
//	keisi-hub check-config <config.json>
//
// check-config only says whether the configuration is valid; it reads nothing
// else (modules/hub.nix runs it when the system is built).
//
// It reads the configuration (strictly: an unknown or missing field stops
// it), the GitHub tokens and checks the ssh key file, then listens on the
// configured loopback address or unix socket (Caddy in front terminates
// TLS). SIGTERM or SIGINT stops it gracefully: running deploy jobs get a
// minute, then are cancelled and recorded as "outcome unknown".
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"keisi.dev/keisi-nix/go/aireview/client"
	"keisi.dev/keisi-nix/go/github"
	"keisi.dev/keisi-nix/go/hub"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "keisi-hub: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "check-config" {
		if _, err := hub.LoadConfig(os.Args[2]); err != nil {
			die("%v", err)
		}
		return
	}
	if len(os.Args) != 2 {
		die("usage: keisi-hub [check-config] <config.json>")
	}
	cfg, err := hub.LoadConfig(os.Args[1])
	if err != nil {
		die("%v", err)
	}
	tokens := map[string]string{}
	for owner, path := range cfg.GitHubTokenFiles {
		t, err := hub.ReadSecretFile(path)
		if err != nil {
			die("GitHub token for %s: %v", owner, err)
		}
		tokens[owner] = t
	}
	if err := hub.CheckReadable(cfg.SSHKeyFile); err != nil {
		die("ssh key file: %v", err)
	}
	gh, err := github.New(github.Options{Tokens: tokens, UserAgent: "keisi-hub", BaseURL: cfg.TestGitHubBaseURL})
	if err != nil {
		die("%v", err)
	}
	if cfg.TestGitHubBaseURL != "" {
		fmt.Fprintf(os.Stderr, "keisi-hub: WARNING: testGitHubBaseURL is set (%s): this is a test configuration\n", cfg.TestGitHubBaseURL)
	}
	deps := hub.Deps{
		GitHub: gh,
		Remote: &hub.SSHRemote{SSH: cfg.SSH, KeyFile: cfg.SSHKeyFile, Targets: cfg.Targets, Automatic: cfg.AutomaticTargets()},
	}
	if cfg.ReviewSocket != "" {
		deps.Reviewers = client.New(cfg.ReviewSocket)
	}
	s, err := hub.New(cfg, deps)
	if err != nil {
		die("%v", err)
	}

	var ln net.Listener
	if path, ok := strings.CutPrefix(cfg.Listen, "unix:"); ok {
		os.Remove(path)
		ln, err = net.Listen("unix", path)
		if err == nil {
			// Caddy reaches it through the socket's group.
			err = os.Chmod(path, 0o660)
		}
	} else {
		ln, err = net.Listen("tcp", cfg.Listen)
	}
	if err != nil {
		die("listen: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	srv := s.NewHTTPServer()
	fmt.Fprintf(os.Stderr, "keisi-hub: listening on %s for %s\n", cfg.Listen, cfg.Origin)
	if err := s.Run(ctx, srv, func() error { return srv.Serve(ln) }); err != nil {
		die("%v", err)
	}
	fmt.Fprintln(os.Stderr, "keisi-hub: stopped")
}
