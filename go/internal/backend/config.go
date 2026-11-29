package backend

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"

	"sentinel/internal/appsecrets"
)

// devSeed is the DEMO server signing key (Ed25519 seed). It lives only in this
// server-side package, which sentinel.exe never links (verify.ps1 scans the
// client exe for these bytes). Production loads the seed from a secret store;
// here SENTINEL_SIGNING_SEED (hex) overrides it.
//
// Its public half is LICENSE_SIGNING_PUBKEY in build/secrets.src.json;
// TestDevKeyMatchesClientPubkey keeps the two in sync.
const devSeed = "84d161c3061b009015f5e7467ba31393c22380da972a67f59ca7519b80bbc29a"

// SigningKey returns the server's Ed25519 private key.
func SigningKey() ed25519.PrivateKey {
	h := os.Getenv("SENTINEL_SIGNING_SEED")
	if h == "" {
		h = devSeed
	}
	seed, err := hex.DecodeString(h)
	if err != nil || len(seed) != ed25519.SeedSize {
		panic("backend: bad signing seed")
	}
	return ed25519.NewKeyFromSeed(seed)
}

// NewDemo builds a Server with the demo signing key and the shared paths.
func NewDemo() *Server {
	return &Server{
		Priv:        SigningKey(),
		FeatureFull: appsecrets.FeatureAlgoFull.String(),
		LicensePath: appsecrets.LicenseVerifyPath.String(),
		ComputePath: appsecrets.SignalComputePath.String(),
	}
}
