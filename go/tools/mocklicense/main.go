// Command mocklicense is a local test double for the layer-5 license server and
// a token minter. It shares LICENSE_SALT with the client via internal/appsecrets,
// so tokens/grants it produces validate in the demo. It is a TEST TOOL, never
// shipped: a real deployment uses a server holding an asymmetric private key.
//
// Usage:
//
//	go run ./tools/mocklicense mint   > token.txt          # offline token
//	go run ./tools/mocklicense serve  :8099                # backend (license + compute)
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"sentinel/internal/appsecrets"
	"sentinel/internal/backend"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mocklicense mint | serve [addr]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "mint":
		fmt.Println(mintToken())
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

func salt() []byte {
	var k []byte
	_ = appsecrets.LicenseSalt.Reveal(func(b []byte) { k = append([]byte(nil), b...) })
	return k
}

func feature() string { return appsecrets.FeatureAlgoFull.String() }

// mintToken builds "<base64url(payload)>.<hex hmac>" accepted by license.parseToken.
func mintToken() string {
	payload, _ := json.Marshal(map[string]any{
		"sub":      "demo-user",
		"features": []string{feature(), "feature.pro.enabled"},
		"exp":      time.Now().Add(365 * 24 * time.Hour).Unix(),
	})
	m := hmac.New(sha256.New, salt())
	m.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(m.Sum(nil))
}

// serve runs the real backend (license + compute) for local testing.
// Equivalent to `go run ./cmd/sentinel-server -addr <addr>`.
func serve(addr string) {
	log.Printf("mock backend on %s", addr)
	log.Fatal(http.ListenAndServe(addr, backend.NewDemo().Handler()))
}
