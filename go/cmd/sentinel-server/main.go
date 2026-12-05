// Command sentinel-server is the layer-5 backend: license authority plus the
// full-precision signal algorithm. It is the ONLY binary that links
// internal/backend; sentinel.exe (the client) carries none of that logic.
//
//	go run ./cmd/sentinel-server -addr 127.0.0.1:8099
//	$env:SENTINEL_API_BASE = "http://127.0.0.1:8099"
//	.\bin\sentinel_garbled.exe --online --token (go run ./tools/mocklicense mint)
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"sentinel/internal/backend"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "listen address")
	abuse := flag.String("abuse", "default", "oracle defences: default | off | quota-only | stateless")
	quota := flag.Int("quota", 0, "override daily per-license quota (0 = policy default)")
	rate := flag.Float64("rate", 0, "override refill rate, requests/second (0 = policy default)")
	domain := flag.String("domain", "", "accepted series RMS range \"min,max\" (empty = off)")
	roundSig := flag.Int("round", 0, "round returned values to N significant digits (0 = full precision)")
	quantum := flag.Float64("quantum", 0, "return values on an absolute grid of this step with keyed dither (0 = off)")
	algo := flag.String("algo", "signal", "research: signal | mlp")
	discrete := flag.Bool("discrete", false, "probe detection for integer/count data (Abuse.DiscreteData)")
	cross := flag.Int("cross", 0, "cross-license near-copy detection: flag after N copies (0 = off; GlobalWindow 5000)")
	crossPopular := flag.Int("cross-popular", 0, "with -cross: ignore bases sent by >= N other licenses (shared public data)")
	auditPath := flag.String("audit", "", "append one JSON line per compute decision to this file")
	flag.Parse()

	b := backend.NewDemo()
	b.RoundSig = *roundSig
	b.Quantum = *quantum
	if *algo == "mlp" {
		b.Algo = backend.SignalMLP
	}
	switch *abuse {
	case "off":
		b.Abuse = nil
	case "quota-only":
		b.Abuse = &backend.Abuse{DailyQuota: 1000}
	case "stateless":
		// Only rules a Sybil attacker cannot split over many licenses.
		b.Abuse = &backend.Abuse{MinSeries: 8, DomainMinRMS: 0.1, DomainMaxRMS: 100}
	default:
		b.Abuse = backend.DefaultAbuse()
	}
	if b.Abuse != nil {
		if *quota > 0 {
			b.Abuse.DailyQuota = *quota
		}
		if *rate > 0 {
			b.Abuse.RatePerSec = *rate
		}
		if *domain != "" {
			if _, err := fmt.Sscanf(*domain, "%g,%g", &b.Abuse.DomainMinRMS, &b.Abuse.DomainMaxRMS); err != nil {
				log.Fatalf("bad -domain: %v", err)
			}
		}
		b.Abuse.DiscreteData = *discrete
		if *cross > 0 {
			b.Abuse.GlobalWindow, b.Abuse.MaxCrossCopies = 5000, *cross
			b.Abuse.CrossIgnorePopular = *crossPopular
		}
		if *auditPath != "" {
			f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				log.Fatal(err)
			}
			b.Abuse.Audit = io.Writer(f)
		}
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           b.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	log.Printf("sentinel-server listening on %s (demo keys; plain HTTP — put TLS in front in production)", *addr)
	log.Fatal(srv.ListenAndServe())
}
