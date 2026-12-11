// keisi-egress is the outbound proxy of the keisi apps that opt in to an
// egress allowlist (package egress, modules/egress.nix).
//
//	keisi-egress <config.json>
//	keisi-egress probe <enforce|log> <app> <address> <proxy port>   (probe.go)
//
// It reads the configuration (strictly: an unknown field or a bad value
// stops it), takes every app's proxy port and forwards from systemd
// (keisi-egress.socket; or binds them itself when started by hand), all or
// nothing, tells systemd it is ready, and serves until SIGTERM or SIGINT.
// One line per connection goes to stdout (the journal):
//
//	level=INFO msg=egress app=citadel mode=enforce kind=connect target=api.resend.com:443 decision=allowed remote=… bytes_up=… bytes_down=… duration_ms=…
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"keisi.dev/keisi-nix/go/egress"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "keisi-egress: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		runProbe()
		return
	}
	if len(os.Args) != 2 {
		die("usage: keisi-egress <config.json>")
	}
	cfg, apps, err := egress.LoadConfig(os.Args[1])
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
	s := egress.New(cfg, apps, egress.Options{Log: log})
	lns, err := egress.SystemdListeners()
	switch {
	case err != nil:
		die("%v", err)
	case lns != nil:
		// The usual case: systemd holds the addresses for good, also
		// while this process restarts.
		if err := s.Adopt(lns); err != nil {
			die("socket activation: %v", err)
		}
	default:
		if err := s.Listen(); err != nil {
			die("listen: %v", err)
		}
	}
	for _, a := range apps {
		log.Info("serving", "app", a.Name, "mode", a.Mode(), "address", a.Addr.String())
	}
	notifyReady()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	s.Serve(ctx)
}

// notifyReady tells systemd (Type=notify) that every listener is bound,
// so app instances ordered after keisi-egress find their proxy there.
func notifyReady() {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if strings.HasPrefix(path, "@") {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "keisi-egress: sd_notify: %v\n", err)
		return
	}
	defer c.Close()
	if _, err := c.Write([]byte("READY=1")); err != nil {
		fmt.Fprintf(os.Stderr, "keisi-egress: sd_notify: %v\n", err)
	}
}
