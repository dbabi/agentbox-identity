package broker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
	"github.com/dbabi/agentbox-identity/internal/upstream"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fixture struct {
	b        *Broker
	clk      *clock
	up       *httptest.Server
	logPath  string
	upCalled int
	upLast   string // the request target of the service's last call
	mu       sync.Mutex
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{clk: &clock{t: time.Unix(1_800_000_000, 0)}}
	a, err := authority.New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	a.Now = f.clk.now
	svc := &upstream.Service{Name: "notes", Issuer: a.Issuer, Keys: func(bool) (jwt.KeySet, error) { return a.KeySet(), nil }, Now: f.clk.now}
	f.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.upCalled++
		f.upLast = r.RequestURI
		f.mu.Unlock()
		svc.ServeHTTP(w, r)
	}))
	t.Cleanup(f.up.Close)
	pol, err := policy.Load(strings.NewReader(`{"services":{"notes":"` + f.up.URL + `"},"rules":[
		{"service":"notes","method":"GET","path":"/notes","scope":"notes:read"},
		{"service":"notes","method":"POST","path":"/notes","scope":"notes:write"},
		{"service":"notes","method":"DELETE","path":"/notes","scope":"notes:admin","approve":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f.logPath = filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := audit.Open(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	f.b = &Broker{Auth: a, Policy: pol, Approvals: approval.NewQueue(), Log: lg, ApprovalTimeout: 2 * time.Second}
	return f
}

func (f *fixture) task(t *testing.T, id string, ttl time.Duration, scopes ...string) string {
	t.Helper()
	tok, _, err := f.b.Auth.CreateTask(id, scopes, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type result struct {
	code int
	body map[string]any
}

func (f *fixture) do(t *testing.T, bound, method, path, tok string) result {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader("hello"))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	f.b.Handler(bound).ServeHTTP(w, req)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return result{w.Code, body}
}

func (f *fixture) calls() int { f.mu.Lock(); defer f.mu.Unlock(); return f.upCalled }

func (f *fixture) last() string { f.mu.Lock(); defer f.mu.Unlock(); return f.upLast }

func records(t *testing.T, path string) []audit.Record {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var r audit.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestAllowWithTaskIdentity(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:read", "notes:write")
	if r := f.do(t, "task_000000000000000000000000T1", "POST", "/svc/notes/notes", tok); r.code != http.StatusCreated || r.body["task"] != "task_000000000000000000000000T1" {
		t.Fatalf("post: %+v", r)
	}
	r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok)
	if r.code != http.StatusOK || r.body["task"] != "task_000000000000000000000000T1" {
		t.Fatalf("get: %+v", r)
	}
	recs := records(t, f.logPath)
	if len(recs) != 4 || recs[0].Decision != "allow" || recs[1].Type != "access_done" || recs[1].Status != 201 {
		t.Fatalf("records %+v", recs)
	}
	for _, rec := range recs {
		if rec.Task != "task_000000000000000000000000T1" || rec.Jti == "" {
			t.Fatalf("record does not name its task: %+v", rec)
		}
	}
}

func TestTaskTokenUselessAtService(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:read")
	req, _ := http.NewRequest("GET", f.up.URL+"/notes", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := f.up.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(b), "wrong_audience") {
		t.Fatalf("direct: %d %s", resp.StatusCode, b)
	}
	req.Header.Del("Authorization")
	resp, _ = f.up.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
}

func TestDenials(t *testing.T) {
	f := newFixture(t)
	read := f.task(t, "task_00000000000000000000READER", time.Minute, "notes:read")
	short := f.task(t, "task_0000000000000000000000SHRT", 5*time.Second, "notes:read")
	other, _ := authority.New("http://127.0.0.1:18180")
	_, _, _ = other.CreateTask("task_00000000000000000000READER", []string{"notes:read", "notes:write"}, time.Minute)
	foreign, _, _ := other.CreateTask("task_00000000000000000000000BAD", []string{"notes:write"}, time.Minute)
	f.clk.add(5*time.Second + authority.Leeway)

	cases := []struct {
		name, bound, method, path, tok string
		code                           int
		reason                         string
	}{
		{"no token", "task_00000000000000000000READER", "GET", "/svc/notes/notes", "", 401, "no_token"},
		{"garbage", "task_00000000000000000000READER", "GET", "/svc/notes/notes", "x.y.z", 401, "malformed"},
		{"expired", "task_0000000000000000000000SHRT", "GET", "/svc/notes/notes", short, 401, "expired"},
		{"other issuer", "task_00000000000000000000000BAD", "GET", "/svc/notes/notes", foreign, 401, "unknown_kid"},
		{"out of scope", "task_00000000000000000000READER", "POST", "/svc/notes/notes", read, 403, "out_of_scope"},
		{"no rule", "task_00000000000000000000READER", "PUT", "/svc/notes/notes", read, 403, "no_rule"},
		{"wrong socket", "task_0000000000000000000000SHRT", "GET", "/svc/notes/notes", read, 403, "wrong_socket"},
		{"unknown service", "task_00000000000000000000READER", "GET", "/svc/billing/x", read, 404, "unknown_service"},
		{"no service", "task_00000000000000000000READER", "GET", "/notes", read, 404, "unknown_service"},
		{"traversal", "task_00000000000000000000READER", "GET", "/svc/notes/notes/../admin", read, 400, "bad_path"},
		{"encoded slash", "task_00000000000000000000READER", "GET", "/svc/notes/notes%2F..%2Fadmin", read, 400, "bad_path"},
		{"parameter traversal", "task_00000000000000000000READER", "GET", "/svc/notes/notes/..;/admin", read, 400, "bad_path"},
		{"path parameter", "task_00000000000000000000READER", "GET", "/svc/notes/notes;x", read, 400, "bad_path"},
		{"homoglyph in query", "task_00000000000000000000READER", "GET", "/svc/notes/notes?dr\u0443_run=true", read, 400, "bad_path"},
		{"invalid UTF-8 in query", "task_00000000000000000000READER", "GET", "/svc/notes/notes?all=\xff", read, 400, "bad_path"},
	}
	for _, c := range cases {
		// Each case checks only its own record, so it also passes when run alone: the docs cite cases by name.
		t.Run(c.name, func(t *testing.T) {
			n := len(records(t, f.logPath))
			r := f.do(t, c.bound, c.method, c.path, c.tok)
			if r.code != c.code || r.body["error"] != c.reason {
				t.Fatalf("got %d %v, want %d %s", r.code, r.body, c.code, c.reason)
			}
			recs := records(t, f.logPath)
			if len(recs) != n+1 {
				t.Fatalf("%d records for one request", len(recs)-n)
			}
			want := c.bound
			switch c.reason {
			case "wrong_socket":
				want = "task_00000000000000000000READER" // the task the token names
			case "no_token", "malformed", "unknown_kid":
				want = "" // no valid signature, so no task: the record names the socket only
			}
			if rec := recs[n]; rec.Decision != "deny" || rec.Reason != c.reason || rec.Task != want || rec.Socket != c.bound {
				t.Errorf("record: %+v", rec)
			}
		})
	}
	if n := f.calls(); n != 0 {
		t.Fatalf("upstream called %d times on denied requests", n)
	}
}

// The auth scheme is case-insensitive, and one or more spaces follow it (RFC 9110 11.1, RFC 6750 2.1).
func TestBearerScheme(t *testing.T) {
	f := newFixture(t)
	const task = "task_000000000000000000000000T1"
	tok := f.task(t, task, time.Minute, "notes:read")
	for _, c := range []struct {
		prefix string
		code   int
		want   string // the reply's task, or its error
	}{
		{"Bearer ", 200, task},
		{"bearer ", 200, task},
		{"BEARER ", 200, task},
		{"Bearer  ", 200, task},
		{"Bearer", 401, "no_token"},
		{"Basic ", 401, "no_token"},
	} {
		req := httptest.NewRequest("GET", "/svc/notes/notes", nil)
		req.Header.Set("Authorization", c.prefix+tok)
		w := httptest.NewRecorder()
		f.b.Handler(task).ServeHTTP(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != c.code || (body["task"] != c.want && body["error"] != c.want) {
			t.Errorf("%q: got %d %v, want %d %s", c.prefix, w.Code, body, c.code, c.want)
		}
	}
}

func TestLastSecondDenied(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", 10*time.Second, "notes:read")
	f.clk.add(9500 * time.Millisecond) // the second before exp: the access token gets 1 s
	if r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok); r.code != 200 {
		t.Fatalf("second before exp: %+v", r)
	}
	// From exp on, the pass is still in its leeway, but an access token would expire the moment it is made.
	f.clk.add(time.Second)
	r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok)
	if r.code != 401 || r.body["error"] != "expired" || f.calls() != 1 {
		t.Fatalf("last second: %+v calls=%d", r, f.calls())
	}
	recs := records(t, f.logPath)
	if rec := recs[len(recs)-1]; rec.Decision != "deny" || rec.Reason != "expired" {
		t.Fatalf("record: %+v", rec)
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:read")
	if r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok); r.code != 200 {
		t.Fatalf("before: %+v", r)
	}
	if err := f.b.Auth.Revoke("task_000000000000000000000000T1"); err != nil {
		t.Fatal(err)
	}
	if r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok); r.code != 401 || r.body["error"] != "revoked" {
		t.Fatalf("after: %+v", r)
	}
}

// approve runs a DELETE of path that needs approval, checks that the human sees target, decides it with decide once it
// is parked, and returns the result.
func (f *fixture) approve(t *testing.T, tok, path, target string, decide func(approval.Request)) result {
	t.Helper()
	before := f.calls()
	done := make(chan result, 1)
	go func() { done <- f.do(t, "task_000000000000000000000000T1", "DELETE", path, tok) }()
	deadline := time.Now().Add(time.Second)
	for {
		if l := f.b.Approvals.List(); len(l) == 1 {
			if l[0].Task != "task_000000000000000000000000T1" || l[0].Method != "DELETE" || l[0].Path != target || l[0].Scope != "notes:admin" {
				t.Fatalf("pending %+v", l[0])
			}
			if f.calls() != before {
				t.Fatal("upstream called before approval")
			}
			decide(l[0])
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return <-done
}

func TestApproval(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:write", "notes:admin")
	if r := f.do(t, "task_000000000000000000000000T1", "POST", "/svc/notes/notes", tok); r.code != 201 {
		t.Fatal(r)
	}
	r := f.approve(t, tok, "/svc/notes/notes/1", "/notes/1", func(a approval.Request) { _, _ = f.b.Approvals.Decide(a.ID, false, nil) })
	if r.code != 403 || r.body["error"] != "approval_denied" {
		t.Fatalf("denied: %+v", r)
	}
	r = f.approve(t, tok, "/svc/notes/notes/1", "/notes/1", func(a approval.Request) { _, _ = f.b.Approvals.Decide(a.ID, true, nil) })
	if r.code != 200 || r.body["task"] != "task_000000000000000000000000T1" {
		t.Fatalf("approved: %+v", r)
	}
	// Revoked while parked: the request fails and never reaches the service.
	r = f.approve(t, tok, "/svc/notes/notes/1", "/notes/1", func(a approval.Request) {
		_ = f.b.Auth.Revoke("task_000000000000000000000000T1")
		f.b.Approvals.DenyTask("task_000000000000000000000000T1")
	})
	if r.code != 403 || f.calls() != 2 {
		t.Fatalf("revoked while waiting: %+v calls=%d", r, f.calls())
	}
	var waits int
	for _, rec := range records(t, f.logPath) {
		if rec.Type == "approval_wait" {
			waits++
			if rec.Approval == "" || rec.Task != "task_000000000000000000000000T1" {
				t.Fatalf("wait record %+v", rec)
			}
		}
	}
	if waits != 3 {
		t.Fatalf("waits=%d", waits)
	}
}

func TestApprovedButRevokedMeanwhile(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:admin")
	r := f.approve(t, tok, "/svc/notes/notes/1", "/notes/1", func(a approval.Request) {
		_ = f.b.Auth.Revoke("task_000000000000000000000000T1")
		_, _ = f.b.Approvals.Decide(a.ID, true, nil)
	})
	if r.code != 401 || r.body["error"] != "revoked" || f.calls() != 0 {
		t.Fatalf("got %+v calls=%d", r, f.calls())
	}
}

func TestApprovalTimeout(t *testing.T) {
	f := newFixture(t)
	f.b.ApprovalTimeout = 20 * time.Millisecond
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:admin")
	if r := f.do(t, "task_000000000000000000000000T1", "DELETE", "/svc/notes/notes/1", tok); r.code != 403 || r.body["error"] != "approval_timeout" {
		t.Fatalf("got %+v", r)
	}
}

// A task can have approval.MaxPerTask requests waiting at once. One more is refused at once with 429 approval_limit,
// and its record says so. Another task's request still parks.
func TestApprovalLimit(t *testing.T) {
	f := newFixture(t)
	f.b.ApprovalTimeout = time.Minute // far longer than the test: none of its requests times out on a busy machine
	const t1, t2 = "task_000000000000000000000000T1", "task_000000000000000000000000T2"
	tok1, tok2 := f.task(t, t1, time.Minute, "notes:admin"), f.task(t, t2, time.Minute, "notes:admin")
	done := make(chan result, approval.MaxPerTask+1)
	park := func(bound, tok string) {
		go func() { done <- f.do(t, bound, "DELETE", "/svc/notes/notes/1", tok) }()
	}
	parked := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); len(f.b.Approvals.List()) != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d requests parked, want %d", len(f.b.Approvals.List()), n)
			}
		}
	}
	for range approval.MaxPerTask {
		park(t1, tok1)
	}
	parked(approval.MaxPerTask)
	if r := f.do(t, t1, "DELETE", "/svc/notes/notes/1", tok1); r.code != http.StatusTooManyRequests || r.body["error"] != "approval_limit" {
		t.Fatalf("one over the limit: %+v", r)
	}
	park(t2, tok2)
	parked(approval.MaxPerTask + 1)
	for _, a := range f.b.Approvals.List() {
		if _, err := f.b.Approvals.Decide(a.ID, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range approval.MaxPerTask + 1 {
		if r := <-done; r.code != http.StatusForbidden || r.body["error"] != "approval_denied" {
			t.Errorf("a parked request: %+v", r)
		}
	}
	var limited []audit.Record
	for _, rec := range records(t, f.logPath) {
		if rec.Reason == "approval_limit" {
			limited = append(limited, rec)
		}
	}
	if len(limited) != 1 || limited[0].Task != t1 || limited[0].Decision != "deny" || limited[0].Status != http.StatusTooManyRequests {
		t.Fatalf("approval_limit records: %+v", limited)
	}
}

// A request that needs approval is read in full before it parks. Once approved, the service gets its body. A body over
// MaxBody is refused with 400 bad_body, and never parks.
func TestApprovalReadsBodyFirst(t *testing.T) {
	f := newFixture(t)
	pol, err := policy.Load(strings.NewReader(`{"services":{"notes":"` + f.up.URL + `"},"rules":[
		{"service":"notes","method":"POST","path":"/notes","scope":"notes:write","approve":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f.b.Policy = pol
	f.b.ApprovalTimeout = time.Minute
	const task = "task_000000000000000000000000T1"
	tok := f.task(t, task, time.Minute, "notes:write")
	done := make(chan result, 1)
	go func() { done <- f.do(t, task, "POST", "/svc/notes/notes", tok) }()
	for deadline := time.Now().Add(5 * time.Second); len(f.b.Approvals.List()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the request never parked")
		}
	}
	if _, err := f.b.Approvals.Decide(f.b.Approvals.List()[0].ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.code != http.StatusCreated || r.body["text"] != "hello" {
		t.Fatalf("approved: %+v", r)
	}
	req := httptest.NewRequest("POST", "/svc/notes/notes", strings.NewReader(strings.Repeat("x", MaxBody+1)))
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	f.b.Handler(task).ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"bad_body"`) || len(f.b.Approvals.List()) != 0 {
		t.Fatalf("a body over MaxBody: %d %s, %d parked", w.Code, w.Body, len(f.b.Approvals.List()))
	}
}

// gatedBody yields its first n bytes, then waits for gate to close before it yields the rest.
type gatedBody struct {
	r    io.Reader
	n    int
	gate chan struct{}
}

func (g *gatedBody) Read(p []byte) (int, error) {
	if g.n <= 0 {
		<-g.gate
	} else if len(p) > g.n {
		p = p[:g.n]
	}
	n, err := g.r.Read(p)
	g.n -= n
	return n, err
}

// onHeader calls f when the broker sends the agent its status.
type onHeader struct {
	http.ResponseWriter
	f func()
}

func (o *onHeader) WriteHeader(code int) { o.f(); o.ResponseWriter.WriteHeader(code) }

// A body over MaxBody reaches the service cut at MaxBody bytes, so the service may act on part of it. A service that
// answers first, as the stand-in does after 4 KiB, gets its answer to the agent. Once the broker reads past the cap,
// the service's read fails, and the agent gets 502. Before, the docs said such a request always ends in 502.
func TestBodyOverCap(t *testing.T) {
	for _, c := range []struct {
		name    string
		readAll bool // the service reads the whole body
		want    int
	}{{"service answers first", false, http.StatusCreated}, {"service reads past the cap", true, http.StatusBadGateway}} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			got := make(chan int64, 1) // how much of the body the service read
			svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n, err := io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
				if c.readAll {
					var m int64
					m, err = io.Copy(io.Discard, r.Body)
					n += m
				}
				got <- n
				if err == nil {
					w.WriteHeader(http.StatusCreated)
				}
			}))
			t.Cleanup(svc.Close)
			pol, err := policy.Load(strings.NewReader(`{"services":{"notes":"` + svc.URL + `"},"rules":[
				{"service":"notes","method":"POST","path":"/notes","scope":"notes:write"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			f.b.Policy = pol
			const task = "task_000000000000000000000000T1"
			tok := f.task(t, task, time.Minute, "notes:write")
			body := strings.NewReader(strings.Repeat("x", 2*MaxBody))
			req := httptest.NewRequest("POST", "/svc/notes/notes", body)
			rec := httptest.NewRecorder()
			var w http.ResponseWriter = rec
			if !c.readAll {
				// The broker reads on only once the agent has the service's answer. Without the gate, the kernel's
				// socket buffers could take more than MaxBody before the service answers, and the agent get 502.
				gate := make(chan struct{})
				req = httptest.NewRequest("POST", "/svc/notes/notes", &gatedBody{r: body, n: 64 << 10, gate: gate})
				req.ContentLength = 2 * MaxBody
				w = &onHeader{rec, sync.OnceFunc(func() { close(gate) })}
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			f.b.Handler(task).ServeHTTP(w, req)
			if rec.Code != c.want {
				t.Errorf("the agent got %d, want %d", rec.Code, c.want)
			}
			select {
			case n := <-got:
				if n > MaxBody {
					t.Errorf("the service read %d bytes, over MaxBody", n)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the service never got the request")
			}
			recs := records(t, f.logPath)
			if len(recs) != 2 || recs[0].Decision != "allow" || recs[1].Type != "access_done" || recs[1].Status != c.want {
				t.Errorf("records %+v", recs)
			}
		})
	}
}

// The human approves, and each record of the request shows, the target the service gets: the escaped path and the
// query. A decoded path would show an escaped '?' as the start of a query, and leave the real query out.
func TestApprovalShowsForwardedTarget(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:admin")
	approve := func(a approval.Request) { _, _ = f.b.Approvals.Decide(a.ID, true, nil) }
	for _, c := range []struct{ path, target string }{
		{"/svc/notes/notes/1?all=true", "/notes/1?all=true"},
		{"/svc/notes/notes/1%3Fdry_run=true", "/notes/1%3Fdry_run=true"},
		{"/svc/notes/notes/1?dry_run=true;&all=true", "/notes/1?all=true"}, // a parameter that doesn't parse is dropped
	} {
		n := len(records(t, f.logPath))
		if r := f.approve(t, tok, c.path, c.target, approve); r.code != 404 { // approved; the stand-in has no note 1
			t.Fatalf("%s: %+v", c.path, r)
		}
		if got := f.last(); got != c.target {
			t.Errorf("%s: the service got %s", c.path, got)
		}
		recs := records(t, f.logPath)[n:]
		if len(recs) != 3 { // approval_wait, access, access_done
			t.Fatalf("%s: %d records", c.path, len(recs))
		}
		for _, rec := range recs {
			if rec.Path != c.target {
				t.Errorf("%s: the %s record says %s", c.path, rec.Type, rec.Path)
			}
		}
	}
}

// Another task's pass that has expired, and an access token, are refused before the socket check. Their signature is
// valid, so the record names the token's own task and jti, and the socket's task only as the socket.
func TestRefusedTokenNamesItsTask(t *testing.T) {
	f := newFixture(t)
	a, b := "task_00000000000000000000000AAA", "task_00000000000000000000000BBB"
	f.task(t, a, time.Hour, "notes:read")
	pass := f.task(t, b, 5*time.Second, "notes:read")
	claims, err := f.b.Auth.Authenticate(pass)
	if err != nil {
		t.Fatal(err)
	}
	access, err := f.b.Auth.MintAccess(claims, "notes", "notes:read")
	if err != nil {
		t.Fatal(err)
	}
	ac, err := jwt.Verify(access, f.b.Auth.KeySet(), jwt.Expect{Iss: f.b.Auth.Issuer, Aud: "svc:notes", Now: f.clk.now()})
	if err != nil {
		t.Fatal(err)
	}
	f.clk.add(5*time.Second + authority.Leeway)
	for _, c := range []struct{ tok, reason, jti string }{
		{pass, "expired", claims.Jti},
		{access, "wrong_audience", ac.Jti},
	} {
		n := len(records(t, f.logPath))
		if r := f.do(t, a, "GET", "/svc/notes/notes", c.tok); r.code != 401 || r.body["error"] != c.reason {
			t.Fatalf("got %+v, want 401 %s", r, c.reason)
		}
		if rec := records(t, f.logPath)[n]; rec.Task != b || rec.Jti != c.jti || rec.Socket != a {
			t.Errorf("%s: record %+v", c.reason, rec)
		}
	}
}

// A request refused before the broker strips /svc/<service> records the whole target as the agent sent it. The decoded
// path would show the escaped '?' as the start of a query, and leave the real query out.
func TestRefusedRecordsTargetAsSent(t *testing.T) {
	f := newFixture(t)
	const target = "/svc/notes/notes%3Fx?y=1"
	if r := f.do(t, "task_000000000000000000000000T1", "GET", target, ""); r.code != 401 || r.body["error"] != "no_token" {
		t.Fatalf("got %+v", r)
	}
	if rec := records(t, f.logPath)[0]; rec.Path != target {
		t.Fatalf("the record says %s", rec.Path)
	}
}

// A request with no token and a 600 KB path is refused. Its record is cut, so the log still verifies and opens.
func TestLongPathRecordBounded(t *testing.T) {
	f := newFixture(t)
	// '"' takes 2 bytes in JSON, and the record keeps the path as sent: uncut, it would be 1.2 MB, more than verify reads.
	r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes/"+strings.Repeat(`"`, 600_000), "")
	if r.code != 401 || r.body["error"] != "no_token" {
		t.Fatalf("got %+v", r)
	}
	recs := records(t, f.logPath) // verifies the chain first
	want := "/svc/notes/notes/" + strings.Repeat(`"`, audit.MaxField-17) + "...[cut from 600017 bytes]"
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	if recs[0].Path != want {
		t.Fatalf("path of %d bytes", len(recs[0].Path))
	}
	l, err := audit.Open(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestAuditFailureFailsClosed(t *testing.T) {
	f := newFixture(t)
	tok := f.task(t, "task_000000000000000000000000T1", time.Minute, "notes:read")
	f.b.Log.Close()
	if r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes", tok); r.code != 503 || f.calls() != 0 {
		t.Fatalf("got %+v calls=%d", r, f.calls())
	}
}

func TestSplitService(t *testing.T) {
	for in, want := range map[string][2]string{"/svc/notes/a/b": {"notes", "/a/b"}, "/svc/notes": {"notes", "/"}, "/svc/notes/": {"notes", "/"}} {
		s, r, ok := splitService(in)
		if !ok || s != want[0] || r != want[1] {
			t.Errorf("%s: %s %s %v", in, s, r, ok)
		}
	}
	for _, in := range []string{"/svc/", "/svc", "/x/notes"} {
		if _, _, ok := splitService(in); ok {
			t.Errorf("%s accepted", in)
		}
	}
}
