package license

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"sentinel/internal/appsecrets"
	"sentinel/internal/device"
	"sentinel/internal/lictoken"
)

// Layer 5: the full-precision algorithm runs on the backend. The client only
// sends the input and receives a signed number. It deliberately mirrors the
// wire structs of internal/backend instead of importing that package, so the
// server's algorithm can never be linked into sentinel.exe.

type computeRequest struct {
	Token       string    `json:"token"`
	Nonce       string    `json:"nonce"`
	Fingerprint string    `json:"fingerprint"`
	TS          int64     `json:"ts"`
	Series      []float64 `json:"series"`
}

type computeResponse struct {
	OK    bool   `json:"ok"`
	Nonce string `json:"nonce"`
	Value string `json:"value"`
	Sig   string `json:"sig"`
}

// RemoteSignal asks the backend for the full-precision signal. It returns
// ok=false (with no reason) when this run is not online-licensed, when the
// environment looks tampered/debugged, or on any network or signature error.
// Callers then fall back to the local preview, silently.
func (s *State) RemoteSignal(ctx context.Context, series []float64) (float64, bool) {
	if s.token == "" || !s.allowed() {
		return 0, false
	}
	nonce := randNonce()
	fp := device.Fingerprint()
	body, _ := json.Marshal(computeRequest{
		Token:       s.token,
		Nonce:       nonce,
		Fingerprint: fp,
		TS:          time.Now().Unix(),
		Series:      series,
	})
	url := apiBase() + appsecrets.SignalComputePath.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient().Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	var cr computeResponse
	if json.NewDecoder(resp.Body).Decode(&cr) != nil || !cr.OK || cr.Nonce != nonce {
		return 0, false
	}
	if !lictoken.Verify(pubKey(), lictoken.ComputeCanonical(nonce, fp, cr.Value), cr.Sig) {
		return 0, false
	}
	v, err := strconv.ParseFloat(cr.Value, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
