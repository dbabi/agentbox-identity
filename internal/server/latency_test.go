package server

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"testing"
	"time"
)

// TestLatencyReport measures what the broker adds per request and how long revoke takes to bite. It only runs with
// AID_BENCH=1, because timings on a shared machine aren't a pass/fail signal. Output goes to results/ via the script.
func TestLatencyReport(t *testing.T) {
	if os.Getenv("AID_BENCH") != "1" {
		t.Skip("set AID_BENCH=1")
	}
	const n = 5000
	e := newEnv(t)
	e.s.Broker.Burst = n + 200 // the run sends its requests back to back, far over the default rate limit
	cr := e.create(t, "task_000000000000000000000BENCH", "notes:read")
	agent := UnixClient(cr.Socket)
	up, _ := e.s.Broker.Policy.URL("notes")
	claims, err := e.s.Broker.Auth.Authenticate(cr.Token)
	if err != nil {
		t.Fatal(err)
	}
	direct := &http.Client{}

	run := func(name string, c *http.Client, url, tok string) []time.Duration {
		ds := make([]time.Duration, 0, n)
		for i := 0; i < n+200; i++ {
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			start := time.Now()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("%s: %d", name, resp.StatusCode)
			}
			if i >= 200 { // warm-up
				ds = append(ds, time.Since(start))
			}
		}
		return ds
	}
	// One access token serves the whole direct run: it lives 30 s and the run takes about 2 s.
	at, _ := e.s.Broker.Auth.MintAccess(claims, "notes", "notes:read")
	dd := run("direct", direct, up.String()+"/notes", at)
	bd := run("broker", agent, "http://unix/svc/notes/notes", cr.Token)

	// Revoke to deny: revoke over the control socket, then time until the next agent request fails.
	var rev []time.Duration
	for i := 0; i < 200; i++ {
		r := e.create(t, fmt.Sprintf("task_0RV%023d", i), "notes:read")
		c := UnixClient(r.Socket)
		if code, _ := call(t, c, "GET", "/svc/notes/notes", r.Token, nil); code != 200 {
			t.Fatal("pre-revoke request failed")
		}
		start := time.Now()
		if code, _ := call(t, e.ctl, "POST", "/tasks/"+fmt.Sprintf("task_0RV%023d", i)+"/revoke", "", DecideReq{Actor: "task_000000000000000000000BENCH"}); code != 200 {
			t.Fatal("revoke failed")
		}
		if code, _ := call(t, c, "GET", "/svc/notes/notes", r.Token, nil); code == 200 {
			t.Fatal("request after revoke succeeded")
		}
		rev = append(rev, time.Since(start))
	}

	pct := func(ds []time.Duration, p float64) time.Duration {
		s := append([]time.Duration(nil), ds...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		return s[int(p*float64(len(s)-1))]
	}
	row := func(name string, ds []time.Duration) {
		fmt.Printf("%-34s n=%-5d p50=%-9v p90=%-9v p99=%-9v max=%v\n", name, len(ds), pct(ds, .5), pct(ds, .9), pct(ds, .99), pct(ds, 1))
	}
	row("direct to service (loopback TCP)", dd)
	row("agent -> broker socket -> service", bd)
	row("revoke, then next request denied", rev)
	fmt.Printf("broker overhead at p50: %v\n", pct(bd, .5)-pct(dd, .5))
}
