package backend

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Wire format shared with internal/license (client). Kept as plain structs on
// both sides so the client never has to import this package.

// ComputeRequest is POSTed by the client to the compute endpoint.
type ComputeRequest struct {
	Token       string    `json:"token"`
	Nonce       string    `json:"nonce"`
	Fingerprint string    `json:"fingerprint"`
	TS          int64     `json:"ts"`
	Series      []float64 `json:"series"`
}

// ComputeResponse carries the server-computed value, signed over the nonce.
type ComputeResponse struct {
	OK    bool   `json:"ok"`
	Nonce string `json:"nonce"`
	Value string `json:"value"` // strconv 'g' -1 formatting, exact round-trip
	Sig   string `json:"sig"`
}

// Limits on what a client may ask for. Bounded input keeps the endpoint from
// being used as a free oracle at scale and caps per-request cost.
const (
	MaxSeries   = 4096
	ClockSkew   = 5 * time.Minute
	nonceMemory = 10 * time.Minute
)

// Server is the license authority + compute backend.
//
// DEMO NOTE: Key is the shared HMAC secret (LICENSE_SALT) used both to verify
// tokens and to sign responses, because the demo client must validate offline
// with the same secret. Production replaces this with an asymmetric key pair:
// the private key stays here, the client only pins the public key.
type Server struct {
	Key         []byte
	FeatureFull string // feature name that unlocks full precision
	LicensePath string // e.g. /license/verify
	ComputePath string // e.g. /signal/compute
	Now         func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // nonce -> first seen (anti-replay)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler serves both endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(s.LicensePath, s.handleLicense)
	mux.HandleFunc(s.ComputePath, s.handleCompute)
	return mux
}

// ---- /license/verify --------------------------------------------------------

func (s *Server) handleLicense(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		Nonce       string `json:"nonce"`
		Fingerprint string `json:"fingerprint"`
		TS          int64  `json:"ts"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.freshRequest(req.Nonce, req.TS) {
		deny(w)
		return
	}
	c, ok := s.verifyToken(req.Token)
	if !ok {
		deny(w)
		return
	}
	// Sign exactly as the client verifies: nonce|features|exp.
	canonical := req.Nonce + "|" + strings.Join(c.Features, ",") + "|" + strconv.FormatInt(c.Exp, 10)
	writeJSON(w, map[string]any{
		"ok":       true,
		"nonce":    req.Nonce,
		"features": c.Features,
		"exp":      c.Exp,
		"sig":      s.sign(canonical),
	})
}

// ---- /signal/compute --------------------------------------------------------

func (s *Server) handleCompute(w http.ResponseWriter, r *http.Request) {
	var req ComputeRequest
	if !decode(w, r, &req) {
		return
	}
	if !s.freshRequest(req.Nonce, req.TS) || !validSeries(req.Series) {
		deny(w)
		return
	}
	c, ok := s.verifyToken(req.Token)
	if !ok || !c.has(s.FeatureFull) {
		deny(w)
		return
	}
	value := strconv.FormatFloat(Signal(req.Series), 'g', -1, 64)
	writeJSON(w, ComputeResponse{
		OK:    true,
		Nonce: req.Nonce,
		Value: value,
		Sig:   s.sign(ComputeCanonical(req.Nonce, value)),
	})
}

// ComputeCanonical is the exact byte string the compute signature covers.
// The client re-derives it the same way (internal/license/compute.go).
func ComputeCanonical(nonce, value string) string { return "compute|" + nonce + "|" + value }

func validSeries(xs []float64) bool {
	if len(xs) == 0 || len(xs) > MaxSeries {
		return false
	}
	for _, x := range xs {
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return false
		}
	}
	return true
}

// ---- shared checks ----------------------------------------------------------

// freshRequest enforces the timestamp window and one-time nonces.
func (s *Server) freshRequest(nonce string, ts int64) bool {
	if len(nonce) < 16 || len(nonce) > 128 {
		return false
	}
	now := s.now()
	if d := now.Sub(time.Unix(ts, 0)); d > ClockSkew || d < -ClockSkew {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = make(map[string]time.Time)
	}
	for n, t := range s.seen {
		if now.Sub(t) > nonceMemory {
			delete(s.seen, n)
		}
	}
	if _, dup := s.seen[nonce]; dup {
		return false
	}
	s.seen[nonce] = now
	return true
}

type claims struct {
	Sub      string   `json:"sub"`
	Features []string `json:"features"`
	Exp      int64    `json:"exp"`
}

func (c *claims) has(feature string) bool {
	for _, f := range c.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// verifyToken checks "<base64url(payload)>.<hex hmac>" and expiry.
func (s *Server) verifyToken(token string) (*claims, bool) {
	dot := strings.LastIndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		return nil, false
	}
	sig, err := hex.DecodeString(token[dot+1:])
	if err != nil {
		return nil, false
	}
	m := hmac.New(sha256.New, s.Key)
	m.Write(payload)
	if !hmac.Equal(m.Sum(nil), sig) {
		return nil, false
	}
	var c claims
	if json.Unmarshal(payload, &c) != nil {
		return nil, false
	}
	if c.Exp != 0 && s.now().Unix() > c.Exp {
		return nil, false
	}
	return &c, true
}

func (s *Server) sign(canonical string) string {
	m := hmac.New(sha256.New, s.Key)
	m.Write([]byte(canonical))
	return hex.EncodeToString(m.Sum(nil))
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		deny(w)
		return false
	}
	return true
}

// deny gives no reason: the client learns nothing about which check failed.
func deny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"ok":false}`))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
