package backend

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sentinel/internal/appsecrets"
	"sentinel/internal/lictoken"
)

var testSeries = []float64{1.0, 2.5, -0.5, 3.0, 0.25, -1.5, 2.0, 0.75}

// The value the old client-side full-precision path produced for the default
// series; moving the algorithm must not change it.
func TestSignalMatchesPreviousClientValue(t *testing.T) {
	if got := Signal(testSeries); math.Abs(got-(-0.0062862333)) > 5e-11 {
		t.Fatalf("Signal = %.10f, want -0.0062862333", got)
	}
}

func newTestServer() *Server {
	_, priv, _ := ed25519.GenerateKey(nil)
	return &Server{Priv: priv, FeatureFull: "full", LicensePath: "/license/verify", ComputePath: "/signal/compute"}
}

func mint(key ed25519.PrivateKey, features []string, exp time.Time) string {
	return lictoken.Mint(key, lictoken.Claims{Sub: "t", Features: features, Exp: exp.Unix()})
}

func pub(s *Server) ed25519.PublicKey { return s.Priv.Public().(ed25519.PublicKey) }

func post(t *testing.T, h http.Handler, path string, body any) (int, ComputeResponse) {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	var cr ComputeResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)
	return rec.Code, cr
}

func req(token, nonce string, ts time.Time) ComputeRequest {
	return ComputeRequest{Token: token, Nonce: nonce, TS: ts.Unix(), Series: testSeries}
}

func TestComputeHappyPathSigned(t *testing.T) {
	s := newTestServer()
	tok := mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour))
	code, cr := post(t, s.Handler(), s.ComputePath, req(tok, "0123456789abcdef", time.Now()))
	if code != 200 || !cr.OK {
		t.Fatalf("code=%d ok=%v", code, cr.OK)
	}
	if !lictoken.Verify(pub(s), lictoken.ComputeCanonical(cr.Nonce, "", cr.Value), cr.Sig) {
		t.Fatal("bad signature")
	}
}

func TestComputeRejections(t *testing.T) {
	s := newTestServer()
	h := s.Handler()
	good := mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour))
	cases := map[string]ComputeRequest{
		"no token":        req("", "aaaaaaaaaaaaaaaa", time.Now()),
		"forged token":    req(mint(foreignKey(), []string{"full"}, time.Now().Add(time.Hour)), "bbbbbbbbbbbbbbbb", time.Now()),
		"missing feature": req(mint(s.Priv, []string{"basic"}, time.Now().Add(time.Hour)), "cccccccccccccccc", time.Now()),
		"expired":         req(mint(s.Priv, []string{"full"}, time.Now().Add(-time.Hour)), "dddddddddddddddd", time.Now()),
		"stale ts":        req(good, "eeeeeeeeeeeeeeee", time.Now().Add(-time.Hour)),
		"short nonce":     req(good, "x", time.Now()),
	}
	for name, r := range cases {
		if code, _ := post(t, h, s.ComputePath, r); code != http.StatusForbidden {
			t.Errorf("%s: code=%d, want 403", name, code)
		}
	}
	empty := req(good, "ffffffffffffffff", time.Now())
	empty.Series = nil
	if code, _ := post(t, h, s.ComputePath, empty); code != http.StatusForbidden {
		t.Errorf("empty series: code=%d", code)
	}
}

func TestComputeReplayRejected(t *testing.T) {
	s := newTestServer()
	h := s.Handler()
	r := req(mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour)), "1111111111111111", time.Now())
	if code, _ := post(t, h, s.ComputePath, r); code != 200 {
		t.Fatalf("first call code=%d", code)
	}
	if code, _ := post(t, h, s.ComputePath, r); code != http.StatusForbidden {
		t.Fatalf("replay code=%d, want 403", code)
	}
}

func foreignKey() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(nil); return k }

// The committed client public key must be the public half of the server seed,
// or every online license would silently fail.
func TestDevKeyMatchesClientPubkey(t *testing.T) {
	want := hex.EncodeToString(SigningKey().Public().(ed25519.PublicKey))
	if got := appsecrets.LicenseSigningPubkey.String(); got != want {
		t.Fatalf("LICENSE_SIGNING_PUBKEY = %s, server key public half = %s", got, want)
	}
}

func TestLicenseResponseSignedAndBound(t *testing.T) {
	s := newTestServer()
	tok := mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour))
	b, _ := json.Marshal(map[string]any{"token": tok, "nonce": "2222222222222222", "fingerprint": "fpA", "ts": time.Now().Unix()})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, s.LicensePath, bytes.NewReader(b)))
	var r struct {
		Features []string
		Exp      int64
		Until    int64
		Sig      string
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &r)
	if rec.Code != 200 || !lictoken.Verify(pub(s), lictoken.LicenseCanonical("2222222222222222", "fpA", r.Features, r.Exp, r.Until), r.Sig) {
		t.Fatalf("license response not verifiable: code=%d", rec.Code)
	}
	if r.Until > r.Exp {
		t.Fatal("grace must not outlive the license")
	}
	if lictoken.Verify(pub(s), lictoken.LicenseCanonical("2222222222222222", "fpB", r.Features, r.Exp, r.Until), r.Sig) {
		t.Fatal("signature must bind the device fingerprint")
	}
}

func TestComputeRateLimitedOverHTTP(t *testing.T) {
	s := newTestServer()
	s.Abuse = &Abuse{Burst: 1, RatePerSec: 0.001}
	h := s.Handler()
	tok := mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour))
	if code, _ := post(t, h, s.ComputePath, req(tok, "3333333333333333", time.Now())); code != 200 {
		t.Fatalf("first: %d", code)
	}
	if code, _ := post(t, h, s.ComputePath, req(tok, "4444444444444444", time.Now())); code != http.StatusTooManyRequests {
		t.Fatalf("second: %d, want 429", code)
	}
}

func TestComputeRoundSig(t *testing.T) {
	s := newTestServer()
	s.RoundSig = 6
	tok := mint(s.Priv, []string{"full"}, time.Now().Add(time.Hour))
	code, cr := post(t, s.Handler(), s.ComputePath, req(tok, "5555555555555555", time.Now()))
	if code != 200 || cr.Value != "-0.00628623" {
		t.Fatalf("code=%d value=%q, want -0.00628623", code, cr.Value)
	}
}

func TestQuantizeDitherDeterministicAndBounded(t *testing.T) {
	s := newTestServer()
	s.Quantum = 1e-6
	r := []float64{1, 2, 3}
	a, b := s.quantize(0.123456789, r), s.quantize(0.123456789, r)
	if a != b {
		t.Fatal("same input must give the same output")
	}
	if math.Abs(a-0.123456789) > 1e-6 {
		t.Fatalf("error %g exceeds one quantum", a-0.123456789)
	}
	// Across inputs the rounding direction varies (boundaries not fixed).
	up := 0
	for i := 0; i < 200; i++ {
		if s.quantize(0.1234565, []float64{float64(i)}) > 0.1234565 {
			up++
		}
	}
	if up < 60 || up > 140 {
		t.Fatalf("dither looks biased: %d/200 rounded up", up)
	}
}

func TestComputeRequiresSubject(t *testing.T) {
	s := newTestServer()
	tok := lictoken.Mint(s.Priv, lictoken.Claims{Features: []string{"full"}, Exp: time.Now().Add(time.Hour).Unix()})
	if code, _ := post(t, s.Handler(), s.ComputePath, req(tok, "6666666666666666", time.Now())); code != http.StatusForbidden {
		t.Fatalf("token without sub: code=%d, want 403", code)
	}
}
