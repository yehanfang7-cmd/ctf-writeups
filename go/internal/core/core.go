// Package core is the client-side THIN SHELL of the signal feature (layer 5).
//
// The valuable algorithm and its tuned coefficients now live only on the
// server (internal/backend, linked into cmd/sentinel-server, never into
// sentinel.exe). Reverse-engineering this binary recovers only:
//   - a call to the backend, and
//   - Preview, a coarse placeholder that shares NO constants or structure with
//     the real algorithm.
package core

import (
	"context"
	"math"
)

// Remote is what the shell needs from the license layer: a way to ask the
// backend for the full-precision value. *license.State implements it.
type Remote interface {
	RemoteSignal(ctx context.Context, series []float64) (float64, bool)
}

// Signal returns the backend's full-precision value when this run is
// online-licensed and the environment is clean, and otherwise the local
// Preview. The fallback is silent (spec §5.4): same output format, no error.
func Signal(ctx context.Context, r Remote, series []float64) float64 {
	if r != nil {
		if v, ok := r.RemoteSignal(ctx, series); ok {
			return v
		}
	}
	return Preview(series)
}

// Preview is a deliberately generic placeholder: a smoothed mean, quantised to
// 1/8. It looks like a plausible "low precision" score but carries none of the
// proprietary logic, so there is nothing here worth reconstructing.
func Preview(series []float64) float64 {
	if len(series) == 0 {
		return 0
	}
	var acc float64
	for _, x := range series {
		acc += math.Tanh(x / 2)
	}
	acc /= float64(len(series))
	return math.Round(acc*8) / 8
}
