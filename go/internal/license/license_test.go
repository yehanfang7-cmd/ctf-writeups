package license

import (
	"crypto/ed25519"
	"testing"
	"time"

	"sentinel/internal/appsecrets"
	"sentinel/internal/backend" // test-only: the signing key never links into sentinel.exe
	"sentinel/internal/lictoken"
)

func mintForTest(features []string) string {
	return lictoken.Mint(backend.SigningKey(), lictoken.Claims{Sub: "t", Features: features, Exp: time.Now().Add(time.Hour).Unix()})
}

func TestFullPrecisionWithValidToken(t *testing.T) {
	st := Verify(mintForTest([]string{appsecrets.FeatureAlgoFull.String()}))
	if !st.FullPrecision() {
		t.Fatal("expected full precision with a valid token")
	}
}

func TestLockedWithoutToken(t *testing.T) {
	if Verify("").FullPrecision() {
		t.Fatal("expected locked state without a token")
	}
}

func TestTamperedTokenRejected(t *testing.T) {
	if Verify("garbage.deadbeef").FullPrecision() {
		t.Fatal("expected tampered token to be rejected")
	}
}

func TestMissingFeatureRejected(t *testing.T) {
	// Valid signature but wrong feature -> no full precision.
	if Verify(mintForTest([]string{"feature.other"})).FullPrecision() {
		t.Fatal("expected missing feature to be rejected")
	}
}

func TestTokenFromOtherKeyRejected(t *testing.T) {
	// An attacker who fully reverses the client still has only the public key;
	// a token signed by any other key must not validate.
	_, foreign, _ := ed25519.GenerateKey(nil)
	tok := lictoken.Mint(foreign, lictoken.Claims{Sub: "x", Features: []string{appsecrets.FeatureAlgoFull.String()}})
	if Verify(tok).FullPrecision() {
		t.Fatal("token signed by a foreign key must be rejected")
	}
}

func TestOldHMACTokenFormatRejected(t *testing.T) {
	if Verify("eyJzdWIiOiJ4In0.00112233445566778899aabbccddeeff").FullPrecision() {
		t.Fatal("legacy HMAC-format token must be rejected")
	}
}
