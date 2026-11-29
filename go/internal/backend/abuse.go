package backend

import (
	"encoding/json"
	"io"
	"math"
	"sync"
	"time"
)

// Abuse controls for /signal/compute: the backend is an oracle for anyone who
// holds a real token, so it must limit how much of the function one licensee
// can sample. See docs/research-12h.md for the experiments behind the defaults.
//
// All decisions are keyed by the token subject (one license), not by IP or
// fingerprint, which the client controls.
type Abuse struct {
	// Rate limit: token bucket per subject. Burst requests at most, refilled
	// at RatePerSec. Zero RatePerSec disables the bucket.
	Burst      float64
	RatePerSec float64
	// DailyQuota caps requests per subject per UTC day. 0 = unlimited.
	DailyQuota int
	// MaxDevices caps distinct fingerprints per subject per day (token sharing).
	// 0 = unlimited.
	MaxDevices int
	// MinSeries rejects series shorter than this. Real workloads send long
	// series; single-element probes isolate one term of the formula.
	MinSeries int
	// Probe detection: a request is a "probe" when its series differs from one
	// of the subject's recent same-length series in at most ProbeMaxDiff
	// positions (finite-difference / one-at-a-time probing). Once ProbeRatio
	// of the last ProbeWindow requests are probes, the subject is flagged and
	// every later compute is denied until an operator clears it.
	ProbeMaxDiff int
	ProbeWindow  int
	ProbeRatio   float64
	// Audit receives one JSON line per decision (nil = no audit).
	Audit io.Writer

	mu    sync.Mutex
	subs  map[string]*subState
	clock func() time.Time
}

type subState struct {
	tokens   float64
	last     time.Time
	day      string
	count    int
	devices  map[string]bool
	recent   [][]float64 // last ProbeWindow series (ring)
	probes   []bool      // parallel to recent
	next     int
	flagged  bool
	flagTime time.Time
}

// Decision is what Abuse.Check returns.
type Decision int

const (
	Allow Decision = iota
	RateLimited
	Denied
)

// DefaultAbuse is a production-shaped policy (tuned in docs/research-12h.md).
func DefaultAbuse() *Abuse {
	return &Abuse{
		Burst: 20, RatePerSec: 0.5,
		DailyQuota:   1000,
		MaxDevices:   3,
		MinSeries:    8,
		ProbeMaxDiff: 2, ProbeWindow: 50, ProbeRatio: 0.3,
	}
}

func (a *Abuse) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

// SetClock overrides the time source (tests and log replay).
func (a *Abuse) SetClock(f func() time.Time) { a.clock = f }

// Check decides one compute request and records it.
func (a *Abuse) Check(sub, fp string, series []float64) Decision {
	d, _ := a.CheckWhy(sub, fp, series)
	return d
}

// CheckWhy is Check plus the internal reason (for audit and research replay;
// never sent to the client).
func (a *Abuse) CheckWhy(sub, fp string, series []float64) (Decision, string) {
	if a == nil {
		return Allow, ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.subs == nil {
		a.subs = make(map[string]*subState)
	}
	now := a.now()
	st := a.subs[sub]
	if st == nil {
		st = &subState{tokens: a.Burst, last: now}
		a.subs[sub] = st
	}
	d, why := a.decide(st, now, fp, series)
	a.audit(now, sub, fp, len(series), d, why, st)
	return d, why
}

func (a *Abuse) decide(st *subState, now time.Time, fp string, series []float64) (Decision, string) {
	if st.flagged {
		return Denied, "flagged"
	}
	if a.MinSeries > 0 && len(series) < a.MinSeries {
		return Denied, "short"
	}

	day := now.UTC().Format("2006-01-02")
	if st.day != day {
		st.day, st.count, st.devices = day, 0, map[string]bool{}
	}
	if a.MaxDevices > 0 && !st.devices[fp] && len(st.devices) >= a.MaxDevices {
		return Denied, "devices"
	}
	if a.DailyQuota > 0 && st.count >= a.DailyQuota {
		return RateLimited, "quota"
	}
	if a.RatePerSec > 0 {
		st.tokens = math.Min(a.Burst, st.tokens+now.Sub(st.last).Seconds()*a.RatePerSec)
		st.last = now
		if st.tokens < 1 {
			return RateLimited, "rate"
		}
		st.tokens--
	}
	st.count++
	st.devices[fp] = true

	if a.ProbeWindow > 0 {
		probe := a.isProbe(st, series)
		if len(st.recent) < a.ProbeWindow {
			st.recent = append(st.recent, append([]float64(nil), series...))
			st.probes = append(st.probes, probe)
		} else {
			st.recent[st.next] = append([]float64(nil), series...)
			st.probes[st.next] = probe
			st.next = (st.next + 1) % a.ProbeWindow
		}
		if len(st.probes) >= a.ProbeWindow/2 {
			n := 0
			for _, p := range st.probes {
				if p {
					n++
				}
			}
			if float64(n) >= a.ProbeRatio*float64(len(st.probes)) {
				st.flagged, st.flagTime = true, now
				return Denied, "probe-flag"
			}
		}
		if probe {
			return Allow, "probe"
		}
	}
	return Allow, ""
}

// isProbe reports whether series is a near-copy (1..ProbeMaxDiff positions
// changed) of a recent same-length series.
func (a *Abuse) isProbe(st *subState, series []float64) bool {
	for _, r := range st.recent {
		if len(r) != len(series) {
			continue
		}
		diff := 0
		for i := range r {
			if r[i] != series[i] {
				diff++
				if diff > a.ProbeMaxDiff {
					break
				}
			}
		}
		// An exact repeat reveals nothing new (honest clients re-run the same
		// input); only small perturbations are probes.
		if diff >= 1 && diff <= a.ProbeMaxDiff {
			return true
		}
	}
	return false
}

func (a *Abuse) audit(now time.Time, sub, fp string, n int, d Decision, why string, st *subState) {
	if a.Audit == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{
		"t": now.UnixMilli(), "sub": sub, "fp": fp, "len": n,
		"decision": [...]string{"allow", "ratelimited", "denied"}[d], "why": why,
		"count": st.count, "flagged": st.flagged,
	})
	_, _ = a.Audit.Write(append(b, '\n'))
}

// Clear lifts a probe flag (operator action after review).
func (a *Abuse) Clear(sub string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st := a.subs[sub]; st != nil {
		st.flagged = false
		st.recent, st.probes, st.next = nil, nil, 0
	}
}
