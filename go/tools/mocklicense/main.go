// Command mocklicense is a local test double for the layer-5 license server and
// a token minter. It signs with the backend's Ed25519 key (backend.SigningKey),
// which the client cannot do. It is a TEST TOOL, never shipped.
//
// Usage:
//
//	go run ./tools/mocklicense mint   > token.txt          # offline token
//	go run ./tools/mocklicense serve  :8099                # backend (license + compute)
package main

import (
	"crypto/ed25519"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"sentinel/internal/appsecrets"
	"sentinel/internal/backend"
	"sentinel/internal/lictoken"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mocklicense mint [sub] | mint-foreign | serve [addr]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "mint":
		sub := "demo-user"
		if len(os.Args) > 2 {
			sub = os.Args[2] // research: distinct licenses for Sybil experiments
		}
		fmt.Println(mintToken(sub))
	case "mint-foreign":
		// A well-formed token signed by a key that is NOT the server's:
		// what an attacker could produce after fully reversing the client.
		_, k, _ := ed25519.GenerateKey(nil)
		fmt.Println(lictoken.Mint(k, lictoken.Claims{Sub: "attacker", Features: []string{feature()}}))
	case "serve":
		addr := ":8099"
		if len(os.Args) > 2 {
			addr = os.Args[2]
		}
		serve(addr)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}

func feature() string { return appsecrets.FeatureAlgoFull.String() }

// mintToken returns an Ed25519-signed token accepted by client and server.
func mintToken(sub string) string {
	return lictoken.Mint(backend.SigningKey(), lictoken.Claims{
		Sub:      sub,
		Features: []string{feature(), "feature.pro.enabled"},
		Exp:      time.Now().Add(365 * 24 * time.Hour).Unix(),
	})
}

// serve runs the real backend (license + compute) for local testing.
// Equivalent to `go run ./cmd/sentinel-server -addr <addr>`.
func serve(addr string) {
	log.Printf("mock backend on %s", addr)
	log.Fatal(http.ListenAndServe(addr, backend.NewDemo().Handler()))
}
