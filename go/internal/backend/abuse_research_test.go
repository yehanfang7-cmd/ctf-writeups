package backend

import (
	"math/rand"
	"testing"
	"time"
)

// Research-only tests (docs/research-12h.md, "Sybil floor"): they LOG
// measurements and assert nothing.

// TestResearchMinSamplesFalsePositives logs honest-user suspensions for a
// range of ProbeMinSamples (docs/research-12h.md, "Sybil floor").
func TestResearchMinSamplesFalsePositives(t *testing.T) {
	editRate := func(p float64) func(r *rand.Rand, prev []float64) []float64 {
		return func(r *rand.Rand, prev []float64) []float64 {
			if prev != nil && r.Float64() < p {
				s := append([]float64(nil), prev...)
				s[r.Intn(len(s))] += r.NormFloat64()
				return s
			}
			return randSeries(r, 8+r.Intn(56))
		}
	}
	for _, ms := range []int{25, 15, 10, 5} {
		for _, p := range []float64{0, 0.05, 0.10, 0.20} {
			susp := 0
			for u := 0; u < 50; u++ {
				a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
				a.RatePerSec, a.ProbeMinSamples = 0, ms
				r := rand.New(rand.NewSource(int64(u)))
				g := editRate(p)
				var prev []float64
				for i := 0; i < 1000; i++ {
					s := g(r, prev)
					if a.Check("u", "fp", s) == Denied {
						susp++
						break
					}
					prev = s
				}
			}
			t.Logf("minSamples=%2d edits=%3.0f%%  suspended %2d/50", ms, p*100, susp)
		}
	}
}

// TestResearchCrossPopularFalsePositives: shared public data with light edits
// under cross-copy detection, with and without CrossIgnorePopular.
func TestResearchCrossPopularFalsePositives(t *testing.T) {
	for _, pop := range []int{-1, 0, 2, 3} { // -1 = no cross-license detection
		for _, editP := range []float64{0.05, 0.10, 0.30} {
			a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
			a.RatePerSec, a.DailyQuota = 0, 0
			a.GlobalWindow, a.MaxCrossCopies, a.CrossIgnorePopular = 5000, 5, pop
			if pop < 0 {
				a.GlobalWindow, a.MaxCrossCopies, a.CrossIgnorePopular = 0, 0, 0
			}
			why := map[string]int{}
			r := rand.New(rand.NewSource(7))
			pool := make([][]float64, 50)
			for i := range pool {
				pool[i] = randSeries(r, 8+r.Intn(56))
			}
			suspended := map[string]bool{}
			for i := 0; i < 20000; i++ {
				u := "user" + string(rune('A'+r.Intn(40)))
				var s []float64
				if r.Float64() < 0.5 {
					s = randSeries(r, 8+r.Intn(56))
				} else {
					s = append([]float64(nil), pool[r.Intn(len(pool))]...)
					if r.Float64() < editP {
						s[r.Intn(len(s))] += r.NormFloat64()
					}
				}
				if d, w := a.CheckWhy(u, u, s); d == Denied && !suspended[u] {
					suspended[u] = true
					why[w]++
				}
			}
			t.Logf("popular=%d edits=%2.0f%%: %d/40 suspended %v", pop, editP*100, len(suspended), why)
		}
	}
}
