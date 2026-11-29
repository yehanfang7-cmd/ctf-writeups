package backend

import (
	"math"
	"math/rand"
)

// SignalMLP is a RESEARCH variant of the server algorithm (docs/research-12h.md,
// stage 8): the same series -> float64 contract, but ~300 pseudo-random
// parameters instead of 4 tidy constants, to measure whether algorithmic
// complexity by itself resists oracle cloning. Selected with
// `sentinel-server -algo mlp`; never the product default.
//
//	h_j  = Σ_i tanh( W[i%8][j]·x_i + U[i%8][j]·x_{i-1} + B[j] )      j = 0..15
//	out  = Σ_j V[j]·tanh(h_j / n) + C
func SignalMLP(series []float64) float64 {
	n := len(series)
	if n == 0 {
		return 0
	}
	var h [mlpHidden]float64
	prev := 0.0
	for i, x := range series {
		w, u := &mlpW[i%mlpPhases], &mlpU[i%mlpPhases]
		for j := 0; j < mlpHidden; j++ {
			h[j] += math.Tanh(w[j]*x + u[j]*prev + mlpB[j])
		}
		prev = x
	}
	out := mlpC
	for j := 0; j < mlpHidden; j++ {
		out += mlpV[j] * math.Tanh(h[j]/float64(n))
	}
	return out
}

const (
	mlpHidden = 16
	mlpPhases = 8
)

var (
	mlpW, mlpU [mlpPhases][mlpHidden]float64
	mlpB, mlpV [mlpHidden]float64
	mlpC       float64
)

func init() {
	r := rand.New(rand.NewSource(0x5e17_1e1d))
	for p := 0; p < mlpPhases; p++ {
		for j := 0; j < mlpHidden; j++ {
			mlpW[p][j] = r.NormFloat64()
			mlpU[p][j] = 0.5 * r.NormFloat64()
		}
	}
	for j := 0; j < mlpHidden; j++ {
		mlpB[j] = 0.3 * r.NormFloat64()
		mlpV[j] = r.NormFloat64() / 4
	}
	mlpC = 0.1 * r.NormFloat64()
}
