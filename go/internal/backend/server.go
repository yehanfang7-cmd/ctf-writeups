package backend

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"sentinel/internal/lictoken"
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

// ComputeResponse carries the server-computed value, signed (Ed25519) over
// lictoken.ComputeCanonical(nonce, fingerprint, value).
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
	// DefaultGrace is how long a client may run on a cached grant while offline.
	DefaultGrace = 72 * time.Hour
)

// Server is the license authority + compute backend. Priv is the Ed25519
// signing key: it mints tokens and signs every response. The client only ever
// holds the matching public key (appsecrets.LicenseSigningPubkey).
type Server struct {
	Priv     ed25519.PrivateKey
	Grace    time.Duration // offline grace granted per /license/verify; 0 = DefaultGrace
	Abuse    *Abuse        // per-license rate limit / quota / probe detection; nil = off
	RoundSig int           // round returned values to this many significant digits; 0 = full precision
	// Quantum > 0 returns values on an ABSOLUTE grid of this step, after a
	// keyed per-input dither (see quantize). Experiment I6 showed relative
	// rounding leaks near f≈0; a plain absolute grid leaks at the rounding
	// boundaries (bisect the input until the output flips).
	Quantum float64
	// Algo overrides the signal function (research only; nil = Signal).
	Algo        func([]float64) float64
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
	grace := s.Grace
	if grace <= 0 {
		grace = DefaultGrace
	}
	until := s.now().Add(grace).Unix()
	if c.Exp != 0 && until > c.Exp {
		until = c.Exp
	}
	writeJSON(w, map[string]any{
		"ok":       true,
		"nonce":    req.Nonce,
		"features": c.Features,
		"exp":      c.Exp,
		"until":    until,
		"sig":      lictoken.Sign(s.Priv, lictoken.LicenseCanonical(req.Nonce, req.Fingerprint, c.Features, c.Exp, until)),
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
	// Abuse state is keyed by the license subject; a token without one would
	// share (and evade) per-license limits, so it cannot compute.
	if !ok || !c.Has(s.FeatureFull) || c.Sub == "" {
		deny(w)
		return
	}
	switch s.Abuse.Check(c.Sub, req.Fingerprint, req.Series) {
	case RateLimited:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"ok":false}`))
		return
	case Denied:
		deny(w)
		return
	}
	prec := -1
	if s.RoundSig > 0 {
		// Precision is part of the product contract. Fewer digits is the one
		// oracle defence a Sybil attacker cannot split across licenses
		// (docs/research-12h.md, stage 7).
		prec = s.RoundSig
	}
	algo := s.Algo
	if algo == nil {
		algo = Signal
	}
	v := algo(req.Series)
	if s.Quantum > 0 {
		v = s.quantize(v, req.Series)
	}
	value := strconv.FormatFloat(v, 'g', prec, 64)
	writeJSON(w, ComputeResponse{
		OK:    true,
		Nonce: req.Nonce,
		Value: value,
		Sig:   lictoken.Sign(s.Priv, lictoken.ComputeCanonical(req.Nonce, req.Fingerprint, value)),
	})
}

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

// verifyToken checks the Ed25519 signature and expiry.
func (s *Server) verifyToken(token string) (*lictoken.Claims, bool) {
	return lictoken.Parse(s.Priv.Public().(ed25519.PublicKey), token, s.now())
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

// quantize maps v onto the grid Quantum·k using randomized rounding whose
// random offset u ∈ [0,1) is HMAC(server key, series): fixed for a given input
// (resending reveals nothing), but unpredictable across inputs, so the grid
// boundaries cannot be located by bisection. An attacker is left with noise
// of about Quantum/√12 per distinct input, i.e. constants to ~Quantum/√N.
func (s *Server) quantize(v float64, series []float64) float64 {
	m := hmac.New(sha256.New, s.Priv.Seed())
	m.Write([]byte("dither|"))
	var b [8]byte
	for _, x := range series {
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(x))
		m.Write(b[:])
	}
	u := float64(binary.LittleEndian.Uint64(m.Sum(nil))>>11) / (1 << 53)
	return math.Floor(v/s.Quantum+u) * s.Quantum
}
