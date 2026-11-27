package backend

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
	return &Server{Key: []byte("k"), FeatureFull: "full", LicensePath: "/license/verify", ComputePath: "/signal/compute"}
}

func mint(key []byte, features []string, exp time.Time) string {
	payload, _ := json.Marshal(map[string]any{"sub": "t", "features": features, "exp": exp.Unix()})
	m := hmac.New(sha256.New, key)
	m.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(m.Sum(nil))
}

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
	tok := mint(s.Key, []string{"full"}, time.Now().Add(time.Hour))
	code, cr := post(t, s.Handler(), s.ComputePath, req(tok, "0123456789abcdef", time.Now()))
	if code != 200 || !cr.OK {
		t.Fatalf("code=%d ok=%v", code, cr.OK)
	}
	if cr.Sig != s.sign(ComputeCanonical(cr.Nonce, cr.Value)) {
		t.Fatal("bad signature")
	}
}

func TestComputeRejections(t *testing.T) {
	s := newTestServer()
	h := s.Handler()
	good := mint(s.Key, []string{"full"}, time.Now().Add(time.Hour))
	cases := map[string]ComputeRequest{
		"no token":        req("", "aaaaaaaaaaaaaaaa", time.Now()),
		"forged token":    req(mint([]byte("other"), []string{"full"}, time.Now().Add(time.Hour)), "bbbbbbbbbbbbbbbb", time.Now()),
		"missing feature": req(mint(s.Key, []string{"basic"}, time.Now().Add(time.Hour)), "cccccccccccccccc", time.Now()),
		"expired":         req(mint(s.Key, []string{"full"}, time.Now().Add(-time.Hour)), "dddddddddddddddd", time.Now()),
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
	r := req(mint(s.Key, []string{"full"}, time.Now().Add(time.Hour)), "1111111111111111", time.Now())
	if code, _ := post(t, h, s.ComputePath, r); code != 200 {
		t.Fatalf("first call code=%d", code)
	}
	if code, _ := post(t, h, s.ComputePath, r); code != http.StatusForbidden {
		t.Fatalf("replay code=%d, want 403", code)
	}
}
