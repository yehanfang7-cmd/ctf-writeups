// Command abusereplay is a RESEARCH tool for docs/research-12h.md: it replays a
// tools/oracle query log through backend.Abuse (with the logged timestamps) and
// reports when and why the policy would have stopped that attacker.
//
//	abusereplay [-norate] [-noprobe] [-minseries N] [-subs K] [-discrete] queries.log
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"sentinel/internal/backend"
)

func main() {
	norate := flag.Bool("norate", false, "disable rate limit and quota")
	noprobe := flag.Bool("noprobe", false, "disable probe detection")
	minSeries := flag.Int("minseries", -1, "override MinSeries")
	subs := flag.Int("subs", 1, "spread the log over this many licenses (Sybil attacker)")
	smart := flag.Bool("smart", false, "Sybil assigns each query to a license with no same-length query in its last 50 (defeats per-license near-copy checks)")
	global := flag.Bool("global", false, "enable cross-license near-copy detection")
	relSpread := flag.Float64("relspread", 0, "enable MinRelSpread (constant-plus-noise) with this threshold")
	discrete := flag.Bool("discrete", false, "DiscreteData mode (integer/count products)")
	minSamples := flag.Int("minsamples", 0, "ProbeMinSamples (0 = policy default, ProbeWindow/2)")
	tagged := flag.Bool("tagged", false, "the 4th tab-separated field of each line names the license (multi-license logs)")
	maxCross := flag.Int("maxcross", 5, "with -global: MaxCrossCopies")
	popular := flag.Int("popular", 0, "with -global: ignore cross copies of bases sent by >= N other licenses")
	flag.Parse()

	a := backend.DefaultAbuse()
	if *norate {
		a.RatePerSec, a.DailyQuota = 0, 0
	}
	if *noprobe {
		a.ProbeWindow = 0
	}
	if *minSeries >= 0 {
		a.MinSeries = *minSeries
	}
	a.MinRelSpread = *relSpread
	a.DiscreteData = *discrete
	a.ProbeMinSamples = *minSamples
	if *global {
		a.GlobalWindow, a.MaxCrossCopies = 5000, *maxCross
		a.CrossIgnorePopular = *popular
	}
	var now time.Time
	lastLens := make([][]int, *subs)
	a.SetClock(func() time.Time { return now })

	f, err := os.Open(flag.Arg(0))
	if err != nil {
		panic(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	counts := map[string]int{}
	first := map[string]int{}
	allowed, n := 0, 0
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "\t", 3)
		if len(parts) < 2 {
			continue
		}
		ms, _ := strconv.ParseInt(parts[0], 10, 64)
		now = time.UnixMilli(ms)
		var s []float64
		if json.Unmarshal([]byte(parts[1]), &s) != nil {
			continue
		}
		n++
		idx := (n - 1) % *subs
		if *smart {
			idx = pickLicense(lastLens, len(s), n)
		}
		lastLens[idx] = append(lastLens[idx], len(s))
		if len(lastLens[idx]) > 50 {
			lastLens[idx] = lastLens[idx][1:]
		}
		sub := fmt.Sprintf("attacker-%d", idx)
		if p := strings.Split(sc.Text(), "	"); *tagged && len(p) >= 4 {
			sub = p[3]
		}
		d, why := a.CheckWhy(sub, sub, s)
		if d == backend.Allow {
			allowed++
		}
		if why != "" {
			counts[why]++
			if _, ok := first[why]; !ok {
				first[why] = n
			}
		}
	}
	fmt.Printf("queries=%d allowed=%d\n", n, allowed)
	for k, v := range counts {
		fmt.Printf("  %-11s count=%d first_at=%d\n", k, v, first[k])
	}
}

// pickLicense prefers a license whose last 50 queries have no series of this
// length; among those (or failing that) it takes the least-used one.
func pickLicense(lastLens [][]int, n, i int) int {
	best, bestScore := 0, 1<<30
	for k, ls := range lastLens {
		score := len(ls)
		for _, l := range ls {
			if l == n {
				score += 1000
			}
		}
		if score < bestScore {
			best, bestScore = k, score
		}
	}
	return best
}
