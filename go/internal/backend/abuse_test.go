package backend

import (
	"bytes"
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
