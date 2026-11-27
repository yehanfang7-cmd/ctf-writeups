// Command sentinel-server is the layer-5 backend: license authority plus the
// full-precision signal algorithm. It is the ONLY binary that links
// internal/backend; sentinel.exe (the client) carries none of that logic.
//
//	go run ./cmd/sentinel-server -addr 127.0.0.1:8099
//	$env:SENTINEL_API_BASE = "http://127.0.0.1:8099"
//	.\bin\sentinel_garbled.exe --online --token (go run ./tools/mocklicense mint)
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"sentinel/internal/backend"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "listen address")
	flag.Parse()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           backend.NewDemo().Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	log.Printf("sentinel-server listening on %s (demo keys; plain HTTP — put TLS in front in production)", *addr)
	log.Fatal(srv.ListenAndServe())
}
