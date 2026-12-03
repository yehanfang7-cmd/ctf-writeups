package backend

import (
	"math"
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func randSeries(r *rand.Rand, n int) []float64 {
	s := make([]float64, n)
	for i := range s {
		s[i] = r.NormFloat64()
	}
	return s
}

func newAbuse(c *fakeClock) *Abuse {
	a := DefaultAbuse()
	a.clock = c.now
	return a
}

func TestAbuseMinSeries(t *testing.T) {
	a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
	if a.Check("u", "fp", []float64{0.5}) != Denied {
		t.Fatal("single-element probe must be denied")
	}
}

func TestAbuseRateLimitAndRefill(t *testing.T) {
	c := &fakeClock{time.Unix(1e9, 0)}
	a := newAbuse(c)
	r := rand.New(rand.NewSource(1))
	for i := 0; i < int(a.Burst); i++ {
		if d := a.Check("u", "fp", randSeries(r, 8)); d != Allow {
			t.Fatalf("request %d within burst: %v", i, d)
		}
	}
	if a.Check("u", "fp", randSeries(r, 8)) != RateLimited {
		t.Fatal("burst exhausted must rate-limit")
	}
	c.add(4 * time.Second) // 0.5/s -> 2 tokens
	if a.Check("u", "fp", randSeries(r, 8)) != Allow {
		t.Fatal("bucket should refill")
	}
	// Another license is unaffected.
	if a.Check("v", "fp", randSeries(r, 8)) != Allow {
		t.Fatal("limits are per subject")
	}
}

func TestAbuseDailyQuota(t *testing.T) {
	c := &fakeClock{time.Date(2026, 11, 29, 1, 0, 0, 0, time.UTC)}
	a := newAbuse(c)
	a.RatePerSec, a.DailyQuota = 0, 5
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 5; i++ {
		a.Check("u", "fp", randSeries(r, 8))
	}
	if a.Check("u", "fp", randSeries(r, 8)) != RateLimited {
		t.Fatal("quota exhausted must rate-limit")
	}
	c.add(24 * time.Hour)
	if a.Check("u", "fp", randSeries(r, 8)) != Allow {
		t.Fatal("quota resets daily")
	}
}

func TestAbuseMaxDevices(t *testing.T) {
	a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
	r := rand.New(rand.NewSource(3))
	for _, fp := range []string{"a", "b", "c"} {
		if a.Check("u", fp, randSeries(r, 8)) != Allow {
			t.Fatal("first devices allowed")
		}
	}
	if a.Check("u", "d", randSeries(r, 8)) != Denied {
		t.Fatal("4th device must be denied")
	}
	if a.Check("u", "a", randSeries(r, 8)) != Allow {
		t.Fatal("known device still allowed")
	}
}

func TestAbuseProbeFlag(t *testing.T) {
	c := &fakeClock{time.Unix(1e9, 0)}
	a := newAbuse(c)
	a.RatePerSec = 0
	var audit bytes.Buffer
	a.Audit = &audit
	r := rand.New(rand.NewSource(4))

	// Honest traffic: independent random series never trips the detector.
	for i := 0; i < 200; i++ {
		if d := a.Check("honest", "fp", randSeries(r, 8)); d != Allow {
			t.Fatalf("honest request %d: %v", i, d)
		}
	}

	// Finite-difference probing: vary one element of a base series.
	base := randSeries(r, 8)
	flagged := -1
	for i := 0; i < 100; i++ {
		s := append([]float64(nil), base...)
		s[i%8] += float64(i) * 1e-3
		if a.Check("attacker", "fp", s) == Denied {
			flagged = i
			break
		}
	}
	if flagged < 0 {
		t.Fatal("one-at-a-time probing must get flagged")
	}
	t.Logf("flagged after %d probing requests", flagged+1)
	if a.Check("attacker", "fp", randSeries(r, 8)) != Denied {
		t.Fatal("flag must stick")
	}
	if !strings.Contains(audit.String(), `"why":"probe-flag"`) {
		t.Fatal("flag must be audited")
	}
	a.Clear("attacker")
	if a.Check("attacker", "fp", randSeries(r, 8)) != Allow {
		t.Fatal("operator clear lifts the flag")
	}
}

// Honest workloads that must not get a license suspended. Edits of a previous
// input ("what if this one point were different?") are the realistic false
// positive, so we measure how much of that the detector tolerates.
func TestAbuseHonestWorkloadsFalsePositives(t *testing.T) {
	type gen func(r *rand.Rand, prev []float64, i int) []float64
	walk := func(n int, r *rand.Rand) []float64 {
		s := make([]float64, n)
		for i := 1; i < n; i++ {
			s[i] = s[i-1] + r.NormFloat64()
		}
		return s
	}
	var long []float64
	editRate := func(p float64) gen {
		return func(r *rand.Rand, prev []float64, i int) []float64 {
			if prev != nil && r.Float64() < p {
				s := append([]float64(nil), prev...)
				s[r.Intn(len(s))] += r.NormFloat64()
				return s
			}
			return randSeries(r, 8+r.Intn(56))
		}
	}
	cases := []struct {
		name     string
		g        gen
		mustPass bool
	}{
		{"independent random", editRate(0), true},
		{"sliding window over a walk", func(r *rand.Rand, _ []float64, i int) []float64 {
			if long == nil {
				long = walk(5000, r)
			}
			return long[i : i+32]
		}, true},
		{"10% one-point edits", editRate(0.10), true},
		// Known limitation: low-diversity data (small integer counts) looks
		// like a designed input. Products with such data set DiscreteData
		// (TestAbuseDiscreteDataFalsePositives).
		{"small integer counts 0..5", func(r *rand.Rand, _ []float64, i int) []float64 {
			s := make([]float64, 8+r.Intn(56))
			for j := range s {
				s[j] = float64(r.Intn(6))
			}
			return s
		}, false},
		{"20% one-point edits", editRate(0.20), false},
		{"40% one-point edits", editRate(0.40), false},
	}
	for _, c := range cases {
		suspended := 0
		const users = 50
		for u := 0; u < users; u++ {
			a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
			a.RatePerSec = 0
			r := rand.New(rand.NewSource(int64(u)))
			var prev []float64
			long = nil
			for i := 0; i < 1000; i++ {
				s := c.g(r, prev, i)
				if a.Check("u", "fp", s) == Denied {
					suspended++
					break
				}
				prev = s
			}
		}
		t.Logf("%-28s suspended %d/%d users within 1000 requests", c.name, suspended, users)
		if c.mustPass && suspended > 0 {
			t.Errorf("%s: honest users suspended", c.name)
		}
	}
}

func TestAbuseDomain(t *testing.T) {
	a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
	a.RatePerSec = 0
	a.DomainMinRMS, a.DomainMaxRMS = 0.1, 100
	r := rand.New(rand.NewSource(5))
	if a.Check("u", "fp", randSeries(r, 8)) != Allow {
		t.Fatal("in-domain allowed")
	}
	small := randSeries(r, 8)
	for i := range small {
		small[i] *= 0.01
	}
	if d, why := a.CheckWhy("u", "fp", small); d != Denied || why != "domain" {
		t.Fatalf("small-amplitude input: %v %s", d, why)
	}
}

// Cross-license detection must tolerate many honest users working on the
// same public datasets (identical inputs are repeats, light edits are rare).
func TestAbuseCrossLicenseSharedDataFalsePositives(t *testing.T) {
	for _, editP := range []float64{0, 0.05, 0.10} {
		a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
		a.RatePerSec, a.DailyQuota = 0, 0
		a.GlobalWindow, a.MaxCrossCopies = 5000, 5
		r := rand.New(rand.NewSource(7))
		pool := make([][]float64, 50) // public datasets everyone uses
		for i := range pool {
			pool[i] = randSeries(r, 8+r.Intn(56))
		}
		suspended := map[string]bool{}
		for i := 0; i < 20000; i++ {
			u := fmt.Sprintf("user%d", r.Intn(40))
			var s []float64
			switch {
			case r.Float64() < 0.5:
				s = randSeries(r, 8+r.Intn(56)) // private data
			default:
				s = append([]float64(nil), pool[r.Intn(len(pool))]...)
				if r.Float64() < editP {
					s[r.Intn(len(s))] += r.NormFloat64()
				}
			}
			if a.Check(u, u, s) == Denied {
				suspended[u] = true
			}
		}
		t.Logf("shared data, %.0f%% light edits: %d/40 users suspended", editP*100, len(suspended))
		if editP == 0 && len(suspended) > 0 {
			t.Errorf("exact sharing must never suspend")
		}
	}
}

// MinRelSpread catches "constant + tiny noise" designs (experiment R), but
// level-heavy real data (prices around 100 moving ~1%) also has a small
// std/rms. Measure both so the default can be chosen per product.
func TestAbuseRelSpreadTradeoff(t *testing.T) {
	gens := map[string]func(r *rand.Rand) []float64{
		"constant+1e-4 noise (attack R)": func(r *rand.Rand) []float64 {
			c, s := r.NormFloat64()*3, make([]float64, 8+r.Intn(250))
			for i := range s {
				s[i] = c + 1e-4*r.NormFloat64()
			}
			return s
		},
		"price-like: 100 + 1% random walk": func(r *rand.Rand) []float64 {
			s, p := make([]float64, 8+r.Intn(56)), 100.0
			for i := range s {
				p *= 1 + 0.01*r.NormFloat64()
				s[i] = p
			}
			return s
		},
		"zero-mean N(0,1)": func(r *rand.Rand) []float64 { return randSeries(r, 8+r.Intn(56)) },
	}
	for _, th := range []float64{0.001, 0.01, 0.05} {
		for name, g := range gens {
			r := rand.New(rand.NewSource(9))
			hit := 0
			for i := 0; i < 2000; i++ {
				if relSpread(g(r)) < th {
					hit++
				}
			}
			t.Logf("MinRelSpread=%-5g %-34s flagged as designed: %4d/2000", th, name, hit)
		}
	}
}

// DiscreteData trades coverage of multi-level designs for not suspending
// honest users whose data is small integers / counts (docs/research-12h.md,
// "DiscreteData").
func TestAbuseDiscreteDataFalsePositives(t *testing.T) {
	poisson := func(r *rand.Rand, lam float64) float64 {
		l, k, p := math.Exp(-lam), 0, 1.0
		for {
			p *= r.Float64()
			if p <= l {
				return float64(k)
			}
			k++
		}
	}
	counts := func(f func(r *rand.Rand) float64) func(r *rand.Rand) []float64 {
		return func(r *rand.Rand) []float64 {
			s := make([]float64, 8+r.Intn(56))
			for j := range s {
				s[j] = f(r)
			}
			return s
		}
	}
	cases := []struct {
		name     string
		g        func(r *rand.Rand) []float64
		discrete bool
		maxSusp  int
	}{
		{"uniform counts 0..5, default", counts(func(r *rand.Rand) float64 { return float64(r.Intn(6)) }), false, 50},
		{"uniform counts 0..5, discrete", counts(func(r *rand.Rand) float64 { return float64(r.Intn(6)) }), true, 0},
		{"poisson(3) counts, discrete", counts(func(r *rand.Rand) float64 { return poisson(r, 3) }), true, 0},
		{"poisson(1) counts, discrete", counts(func(r *rand.Rand) float64 { return poisson(r, 1) }), true, 50},
		{"poisson(0.3) sparse, discrete", counts(func(r *rand.Rand) float64 { return poisson(r, 0.3) }), true, 50},
		{"real-valued random, discrete", func(r *rand.Rand) []float64 { return randSeries(r, 8+r.Intn(56)) }, true, 0},
	}
	for _, c := range cases {
		suspended, designed := 0, 0
		const users = 50
		for u := 0; u < users; u++ {
			a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
			a.RatePerSec = 0
			a.DiscreteData = c.discrete
			r := rand.New(rand.NewSource(int64(u)))
			for i := 0; i < 1000; i++ {
				s := c.g(r)
				if c.discrete && designedDiscrete(s) || !c.discrete && lowDiversity(s, a.LowDiversityDiv) {
					designed++
				}
				if a.Check("u", "fp", s) == Denied {
					suspended++
					break
				}
			}
		}
		t.Logf("%-32s suspended %2d/%d  (designed-input rate %.2f%%)", c.name, suspended, users, 100*float64(designed)/float64(users*1000))
		if suspended > c.maxSusp {
			t.Errorf("%s: %d users suspended, want <= %d", c.name, suspended, c.maxSusp)
		}
	}
}

func TestDesignedDiscrete(t *testing.T) {
	for _, c := range []struct {
		s    []float64
		want bool
	}{
		{[]float64{0, 0, 0, 1, 0, 0, 0, 0}, true},     // impulse
		{[]float64{1, -1, 1, 1, -1, -1, 1, -1}, true}, // Rademacher
		{[]float64{0, 2, 2, 0, 2, 0, 0, 2}, true},     // binary design
		{[]float64{3, 3, 3, 3, 3, 3, 7, 1}, true},     // near constant
		{[]float64{0, 1, 2, 3, 4, 5, 2, 1}, false},    // ordinary counts
	} {
		if got := designedDiscrete(c.s); got != c.want {
			t.Errorf("designedDiscrete(%v) = %v, want %v", c.s, got, c.want)
		}
	}
}

// CrossIgnorePopular: shared public data (with edits) must not trip
// cross-copy detection, while a two-license paired finite-difference attack
// (fresh random base on one license, one-point edit on the other) still does.
func TestAbuseCrossIgnorePopular(t *testing.T) {
	newA := func() *Abuse {
		a := newAbuse(&fakeClock{time.Unix(1e9, 0)})
		a.RatePerSec, a.DailyQuota = 0, 0
		a.GlobalWindow, a.MaxCrossCopies, a.CrossIgnorePopular = 5000, 5, 2
		return a
	}
	a := newA()
	r := rand.New(rand.NewSource(7))
	pool := make([][]float64, 50)
	for i := range pool {
		pool[i] = randSeries(r, 8+r.Intn(56))
	}
	for i := 0; i < 20000; i++ {
		u := fmt.Sprintf("user%d", r.Intn(40))
		s := randSeries(r, 8+r.Intn(56))
		if r.Float64() < 0.5 {
			s = append([]float64(nil), pool[r.Intn(len(pool))]...)
			if r.Float64() < 0.3 {
				s[r.Intn(len(s))] += r.NormFloat64()
			}
		}
		if d, why := a.CheckWhy(u, u, s); d == Denied {
			t.Fatalf("shared data user suspended at request %d: %s", i, why)
		}
	}

	a = newA()
	for i := 0; i < 100; i++ {
		b := randSeries(r, 8+r.Intn(56))
		e := append([]float64(nil), b...)
		e[r.Intn(len(e))] += 0.5
		a.Check("lic-a", "a", b)
		if a.Check("lic-b", "b", e) == Denied {
			return
		}
	}
	t.Fatal("paired two-license attack not detected")
}
