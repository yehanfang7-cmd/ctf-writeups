// Command oracle is a RESEARCH tool for docs/research-12h.md: it plays a
// legitimately licensed user who queries /signal/compute directly, so we can
// measure how many queries an analyst needs to fit the server-side algorithm.
//
// Each stdin line is a JSON array of numbers; each stdout line is the value
// (or "DENIED" when the server refuses). Every query is appended to -log.
//
//	oracle -base http://127.0.0.1:8099 -token <tok> -log q.log < in.jsonl
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	base := flag.String("base", "http://127.0.0.1:8099", "backend base URL")
	token := flag.String("token", os.Getenv("ORACLE_TOKEN"), "license token")
	logPath := flag.String("log", os.Getenv("ORACLE_LOG"), "append each query here")
	flag.Parse()

	var logf *os.File
	if *logPath != "" {
		logf, _ = os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var series []float64
		if err := json.Unmarshal(line, &series); err != nil {
			fmt.Fprintln(out, "BADINPUT")
			continue
		}
		var nb [16]byte
		_, _ = rand.Read(nb[:])
		body, _ := json.Marshal(map[string]any{
			"token": *token, "nonce": hex.EncodeToString(nb[:]), "fingerprint": "oracle",
			"ts": time.Now().Unix(), "series": series,
		})
		resp, err := client.Post(*base+"/signal/compute", "application/json", bytes.NewReader(body))
		res := "DENIED"
		if err == nil {
			var r struct {
				OK    bool   `json:"ok"`
				Value string `json:"value"`
			}
			if resp.StatusCode == 200 && json.NewDecoder(resp.Body).Decode(&r) == nil && r.OK {
				res = r.Value
			} else if resp.StatusCode == 429 {
				res = "RATELIMITED"
			}
			resp.Body.Close()
		}
		if logf != nil {
			fmt.Fprintf(logf, "%d\t%s\t%s\n", time.Now().UnixMilli(), line, res)
		}
		fmt.Fprintln(out, res)
	}
}
