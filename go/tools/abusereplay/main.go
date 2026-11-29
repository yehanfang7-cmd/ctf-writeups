// Command abusereplay is a RESEARCH tool for docs/research-12h.md: it replays a
// tools/oracle query log through backend.Abuse (with the logged timestamps) and
// reports when and why the policy would have stopped that attacker.
//
//	abusereplay [-norate] [-noprobe] [-minseries N] queries.log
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
	var now time.Time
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
		d, why := a.CheckWhy("attacker", "fp", s)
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
