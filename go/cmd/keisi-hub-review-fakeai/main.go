// keisi-hub-review-fakeai serves package fakeai over TLS, for
// tests/keisi-hub-review.nix only:
//
//	keisi-hub-review-fakeai <address:port> <certificate> <key>
//
// GET /fake/log answers with what was asked and what was refused.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"keisi.dev/keisi-nix/go/aireview/fakeai"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: keisi-hub-review-fakeai <address:port> <certificate> <key>")
	}
	s := &fakeai.Server{}
	mux := http.NewServeMux()
	mux.Handle("/", s)
	mux.HandleFunc("GET /fake/log", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"requests": s.Requests(), "refused": s.Refused()})
	})
	log.Fatal(http.ListenAndServeTLS(os.Args[1], os.Args[2], os.Args[3], mux))
}
