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
	// Domain bounds the series' RMS to what the product's real data looks
	// like (0 = off). Out-of-domain inputs are denied and count as designed
	// inputs. Small-amplitude random inputs are the one probe no generic
	// detector can tell from data (experiment F), so this is product-specific
	// knowledge doing the work.
	DomainMinRMS, DomainMaxRMS float64
	// Probe detection (see isProbe): designed inputs, and affine near copies
	// of a recent same-length series where only 1..ProbeMaxDiff positions
	// deviate after the best fit s ≈ k·r + c. Once ProbeRatio of the last
	// ProbeWindow requests are probes, the subject is flagged and every later
	// compute is denied until an operator clears it.
	//
	// Memory: up to ProbeWindow series are kept per subject (and GlobalWindow
	// overall), each up to MaxSeries values.
	ProbeMaxDiff int
	ProbeRelTol  float64 // residual threshold, relative to the series' spread
	TinyScale    float64 // all |x| below this counts as a probe; 0 = off
	// LowDiversity: a series whose distinct |x| values number at most
	// max(3, n/LowDiversityDiv) is a designed input (impulses, constants,
	// ±a Rademacher / binary designs), whatever its length. 0 = off.
	LowDiversityDiv int
	// DiscreteData is for products whose real inputs are small integers or
	// counts, which LowDiversity would flag wholesale (0..5 counts: 50/50
	// honest users suspended). It replaces LowDiversity with the narrower
	// designedDiscrete test: at most 2 distinct magnitudes (impulses,
	// constants, ±a and binary designs) or one value filling all but two
	// positions. Designs built from 3+ levels then go unflagged, so turn it
	// on only when the data needs it.
	DiscreteData bool
	// MinRelSpread: a series whose std is below this fraction of its RMS is
	// "a constant plus noise" — the designed input experiment R used to dodge
	// LowDiversity (prefix-difference probing). 0 = off.
	MinRelSpread float64
	// MaxProbes flags a license once its lifetime count of DESIGNED inputs
	// (tiny-scale or low-diversity, which real data does not produce) reaches
	// this, so a slow attacker cannot stay under ProbeRatio forever. Affine
	// near-copies are left to the ratio window: honest users do edit inputs.
	// 0 = off.
	MaxProbes   int
	ProbeWindow int
	ProbeRatio  float64
	// ProbeMinSamples is how many requests a license must have in its window
	// before ProbeRatio is checked (0 = ProbeWindow/2). Every license gets
	// this many requests "for free", which is what a Sybil attacker spends
	// (docs/research-12h.md, "Sybil floor").
	ProbeMinSamples int
	// GlobalWindow > 0 also compares each request against the last
	// GlobalWindow requests of ALL licenses, so a Sybil attacker cannot hide
	// related probes by spreading them over many licenses. 0 = off.
	GlobalWindow int
	// MaxCrossCopies flags a license after this many near copies of other
	// licenses' inputs. Kept low because a Sybil attacker splits every
	// per-license budget k ways. 0 = off.
	MaxCrossCopies int
	// CrossIgnorePopular > 0 skips cross copies whose base series was sent,
	// exactly, by at least this many OTHER licenses in the global window:
	// that is shared public data, not an attacker's fresh probe base. Aimed
	// at the shared-dataset false positives of plain cross-copy detection.
	CrossIgnorePopular int
	// Audit receives one JSON line per decision (nil = no audit).
	Audit io.Writer

	mu     sync.Mutex
	subs   map[string]*subState
	global []globalEntry
	gnext  int
	clock  func() time.Time
}

type globalEntry struct {
	sub    string
	series []float64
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
	probeSum int // lifetime designed inputs
	crossSum int // lifetime near copies of other licenses' inputs
	sub      string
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
		ProbeMaxDiff: 2, ProbeRelTol: 0.05, TinyScale: 1e-3,
		LowDiversityDiv: 4, MaxProbes: 60,
		// 0.001 caught 97% of "constant + 1e-4 noise" designs with no hits
		// on price-like data (100 ± 1% walk). Products whose real data sits
		// on a large level with tiny variation (e.g. Kelvin temperatures)
		// must lower or disable it.
		MinRelSpread: 0.001,
		ProbeWindow:  50, ProbeRatio: 0.3,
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
		st = &subState{tokens: a.Burst, last: now, sub: sub}
		a.subs[sub] = st
	}
	d, why := a.decide(st, now, fp, series)
	if d == Allow {
		a.remember(sub, series)
	}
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
	if a.DomainMinRMS > 0 || a.DomainMaxRMS > 0 {
		var ss float64
		for _, x := range series {
			ss += x * x
		}
		rms := math.Sqrt(ss / float64(len(series)))
		if rms < a.DomainMinRMS || (a.DomainMaxRMS > 0 && rms > a.DomainMaxRMS) {
			st.probeSum++
			if a.MaxProbes > 0 && st.probeSum >= a.MaxProbes {
				st.flagged, st.flagTime = true, now
				return Denied, "probe-total"
			}
			return Denied, "domain"
		}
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
		probe, designed, cross := a.isProbe(st, series)
		if cross {
			st.crossSum++
			if a.MaxCrossCopies > 0 && st.crossSum >= a.MaxCrossCopies {
				st.flagged, st.flagTime = true, now
				return Denied, "cross-copy"
			}
		}
		if len(st.recent) < a.ProbeWindow {
			st.recent = append(st.recent, append([]float64(nil), series...))
			st.probes = append(st.probes, probe)
		} else {
			st.recent[st.next] = append([]float64(nil), series...)
			st.probes[st.next] = probe
			st.next = (st.next + 1) % a.ProbeWindow
		}
		minSamples := a.ProbeMinSamples
		if minSamples <= 0 {
			minSamples = a.ProbeWindow / 2
		}
		if len(st.probes) >= minSamples {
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
		if designed {
			st.probeSum++
			if a.MaxProbes > 0 && st.probeSum >= a.MaxProbes {
				st.flagged, st.flagTime = true, now
				return Denied, "probe-total"
			}
		}
		if probe {
			return Allow, "probe"
		}
	}
	return Allow, ""
}

// isProbe reports whether series looks like a synthetic measurement rather
// than real data. Signatures (docs/research-12h.md, experiments A–H):
//
//  1. Tiny-scale input: every |x| < TinyScale. Linearising f around 0 is the
//     cheapest way to read off per-position weights.
//  2. Affine near-copy of a recent same-length series r: after the best
//     least-squares fit s ≈ a·r + b, only 1..ProbeMaxDiff positions deviate
//     by more than ProbeRelTol of s's spread. This covers one-at-a-time
//     changes, "one point + tiny noise elsewhere", and scaled/shifted copies.
//     An exact repeat reveals nothing new and is not a probe.
//  3. Low diversity: few distinct magnitudes (impulses, constants, ±a
//     designs), checked without reference to history so changing the length
//     between experiments does not help.
func (a *Abuse) isProbe(st *subState, series []float64) (probe, designed, cross bool) {
	if a.TinyScale > 0 {
		tiny := true
		for _, x := range series {
			if math.Abs(x) >= a.TinyScale {
				tiny = false
				break
			}
		}
		if tiny {
			return true, true, false
		}
	}
	if a.DiscreteData {
		if designedDiscrete(series) {
			return true, true, false
		}
	} else if a.LowDiversityDiv > 0 && lowDiversity(series, a.LowDiversityDiv) {
		return true, true, false
	}
	if a.MinRelSpread > 0 && relSpread(series) < a.MinRelSpread {
		return true, true, false
	}
	for _, r := range st.recent {
		if len(r) == len(series) && affineNearCopy(r, series, a.ProbeMaxDiff, a.ProbeRelTol) {
			return true, false, false
		}
	}
	for _, g := range a.global {
		// A near copy of ANOTHER license's recent input is what a Sybil
		// attacker produces and honest users almost never do.
		if g.sub != st.sub && len(g.series) == len(series) && affineNearCopy(g.series, series, a.ProbeMaxDiff, a.ProbeRelTol) {
			if a.CrossIgnorePopular > 0 && a.nearPopular(series, st.sub) {
				break // shared public data (or an edit of it), not a fresh base
			}
			return true, false, true
		}
	}
	return false, false, false
}

// nearPopular reports whether s equals, differs in at most ProbeMaxDiff
// positions from, or is an affine near copy of, a
// series that at least CrossIgnorePopular other licenses sent exactly.
func (a *Abuse) nearPopular(s []float64, self string) bool {
	for _, g := range a.global {
		if g.sub == self || len(g.series) != len(s) {
			continue
		}
		if rawDiff(g.series, s) > a.ProbeMaxDiff && !affineNearCopy(g.series, s, a.ProbeMaxDiff, a.ProbeRelTol) {
			continue
		}
		if a.popularity(g.series, self) >= a.CrossIgnorePopular {
			return true
		}
	}
	return false
}

// rawDiff counts positions where x and y differ (same length).
func rawDiff(x, y []float64) int {
	d := 0
	for i := range x {
		if x[i] != y[i] {
			d++
		}
	}
	return d
}

func equalSeries(x, y []float64) bool {
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// popularity counts the distinct licenses other than self that sent exactly s
// within the global window.
func (a *Abuse) popularity(s []float64, self string) int {
	subs := map[string]bool{}
	for _, g := range a.global {
		if g.sub == self || subs[g.sub] || len(g.series) != len(s) {
			continue
		}
		if equalSeries(g.series, s) {
			subs[g.sub] = true
		}
	}
	return len(subs)
}

func (a *Abuse) remember(sub string, series []float64) {
	if a.GlobalWindow <= 0 {
		return
	}
	e := globalEntry{sub, append([]float64(nil), series...)}
	if len(a.global) < a.GlobalWindow {
		a.global = append(a.global, e)
		return
	}
	a.global[a.gnext] = e
	a.gnext = (a.gnext + 1) % a.GlobalWindow
}

// relSpread is std(s)/rms(s) (0 for an all-zero series).
func relSpread(s []float64) float64 {
	n := float64(len(s))
	var m, ss float64
	for _, x := range s {
		m += x
		ss += x * x
	}
	m /= n
	rms := math.Sqrt(ss / n)
	if rms == 0 {
		return 0
	}
	v := ss/n - m*m
	if v < 0 {
		v = 0
	}
	return math.Sqrt(v) / rms
}

// lowDiversity reports whether s uses very few distinct magnitudes.
func lowDiversity(s []float64, div int) bool {
	limit := len(s) / div
	if limit < 3 {
		limit = 3
	}
	seen := make(map[float64]struct{}, limit+1)
	for _, x := range s {
		seen[math.Abs(x)] = struct{}{}
		if len(seen) > limit {
			return false
		}
	}
	return true
}

// designedDiscrete is the DiscreteData replacement for lowDiversity: s uses
// at most two distinct magnitudes, or a single value fills at least
// len(s)-2 positions (an impulse or a near constant).
func designedDiscrete(s []float64) bool {
	mags := map[float64]struct{}{}
	vals := map[float64]int{}
	top := 0
	for _, x := range s {
		mags[math.Abs(x)] = struct{}{}
		vals[x]++
		if vals[x] > top {
			top = vals[x]
		}
	}
	return len(mags) <= 2 || top >= len(s)-2
}

// affineNearCopy fits s ≈ k·r + c and counts positions whose residual exceeds
// tol·spread(s). It is a near copy when 1..maxDiff positions deviate, or when
// none deviate but s is not an exact repeat (a rescaled/shifted/noised copy).
func affineNearCopy(r, s []float64, maxDiff int, tol float64) bool {
	n := float64(len(r))
	var mr, ms float64
	for i := range r {
		mr += r[i]
		ms += s[i]
	}
	mr /= n
	ms /= n
	var srr, srs, sss float64
	for i := range r {
		dr, ds := r[i]-mr, s[i]-ms
		srr += dr * dr
		srs += dr * ds
		sss += ds * ds
	}
	k := 0.0
	if srr > 0 {
		k = srs / srr
	}
	c := ms - k*mr
	spread := math.Sqrt(sss / n)
	if spread == 0 {
		spread = math.Abs(ms)
	}
	if spread == 0 {
		return false
	}
	// Robust: refit excluding the largest residuals is overkill here; a single
	// big deviation inflates k only mildly for n >= 8.
	exact, dev := true, 0
	for i := range r {
		if r[i] != s[i] {
			exact = false
		}
		if math.Abs(s[i]-(k*r[i]+c)) > tol*spread {
			dev++
			if dev > maxDiff {
				return false
			}
		}
	}
	return !exact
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
		st.recent, st.probes, st.next, st.probeSum, st.crossSum = nil, nil, 0, 0, 0
	}
}
