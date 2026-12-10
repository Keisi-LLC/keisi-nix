// keisi-hub-fakegithub is a fake GitHub API FOR TESTS ONLY (the NixOS VM
// test tests/keisi-hub.nix): package internal/fakegithub over https. No
// module references it; it must never run anywhere else.
//
//	keisi-hub-fakegithub -listen :443 -cert c.pem -key k.pem -repo Owner/Name -app demo \
//	    -token-file t -storage-url https://storage.github.test
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"keisi.dev/keisi-nix/go/internal/fakegithub"
)

func main() {
	listen := flag.String("listen", ":443", "address")
	cert := flag.String("cert", "", "TLS certificate (PEM)")
	key := flag.String("key", "", "TLS key (PEM)")
	repo := flag.String("repo", "", "Owner/Name")
	app := flag.String("app", "", "app name")
	tokenFile := flag.String("token-file", "", "file holding the token every API call must carry")
	storage := flag.String("storage-url", "", "https://host artifact downloads redirect to")
	flag.Parse()
	tok, err := os.ReadFile(*tokenFile)
	if err != nil || *repo == "" || *app == "" || *cert == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "keisi-hub-fakegithub: -cert, -key, -repo, -app and a readable -token-file are required")
		os.Exit(2)
	}
	s := fakegithub.New(fakegithub.Options{Repo: *repo, App: *app, Token: strings.TrimSpace(string(tok)), StorageURL: *storage})
	srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(os.Stderr, "keisi-hub-fakegithub: serving %s on %s\n", *repo, *listen)
	if err := srv.ListenAndServeTLS(*cert, *key); err != nil {
		fmt.Fprintln(os.Stderr, "keisi-hub-fakegithub:", err)
		os.Exit(1)
	}
}
