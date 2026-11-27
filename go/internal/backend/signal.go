// Package backend is the SERVER side of layer 5. It holds the valuable logic
// (the real signal algorithm and its tuned coefficients) and the license
// authority. It must never be linked into the shipped client: only
// cmd/sentinel-server and tools/mocklicense import it, and scripts/verify.ps1
// fails the build if the coefficients' bytes show up in sentinel.exe.
//
// Reverse-engineering the client therefore cannot recover this algorithm: it
// is simply not there (spec §6/§11, "移出戰場").
package backend

import "math"

// coefficients are the proprietary tuned constants. Server-only.
var coefficients = [...]float64{0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272}

// Signal is the full-precision signal score. It used to live in
// internal/core on the client; it now runs only on the server.
func Signal(series []float64) float64 {
	if len(series) == 0 {
		return 0
	}
	var acc, drift float64
	for i, x := range series {
		c := coefficients[i%len(coefficients)]
		term := math.Tanh(x*c) * math.Cos(float64(i)*c)
		drift += math.Sin(x * 0.5)
		acc += term * (1 + drift*0.01)
	}
	acc /= float64(len(series))

	refined := acc
	for k := 0; k < 3; k++ {
		refined = refined - (math.Tanh(refined)-acc)/(1-math.Pow(math.Tanh(refined), 2)+1e-9)
	}
	return refined
}
