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
	svc := &upstream.Service{Name: "notes", Issuer: a.Issuer, Keys: func() (jwt.KeySet, error) { return a.KeySet(), nil }, Now: f.clk.now}
	f.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.upCalled++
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
			if c.reason == "wrong_socket" {
				want = "task_00000000000000000000READER" // the task the token names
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

// approve runs a DELETE that needs approval, decides it with decide once it is parked, and returns the result.
func (f *fixture) approve(t *testing.T, tok string, decide func(approval.Request)) result {
	t.Helper()
	before := f.calls()
	done := make(chan result, 1)
	go func() { done <- f.do(t, "task_000000000000000000000000T1", "DELETE", "/svc/notes/notes/1", tok) }()
	deadline := time.Now().Add(time.Second)
	for {
		if l := f.b.Approvals.List(); len(l) == 1 {
			if l[0].Task != "task_000000000000000000000000T1" || l[0].Method != "DELETE" || l[0].Path != "/notes/1" || l[0].Scope != "notes:admin" {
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
	r := f.approve(t, tok, func(a approval.Request) { _, _ = f.b.Approvals.Decide(a.ID, false, nil) })
	if r.code != 403 || r.body["error"] != "approval_denied" {
		t.Fatalf("denied: %+v", r)
	}
	r = f.approve(t, tok, func(a approval.Request) { _, _ = f.b.Approvals.Decide(a.ID, true, nil) })
	if r.code != 200 || r.body["task"] != "task_000000000000000000000000T1" {
		t.Fatalf("approved: %+v", r)
	}
	// Revoked while parked: the request fails and never reaches the service.
	r = f.approve(t, tok, func(a approval.Request) {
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
	r := f.approve(t, tok, func(a approval.Request) {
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

// A request with no token and a 600 KB path is refused. Its record is cut, so the log still verifies and opens.
func TestLongPathRecordBounded(t *testing.T) {
	f := newFixture(t)
	// '<' takes 6 bytes in JSON: uncut, the record would be 1.2 MB, more than verify reads.
	r := f.do(t, "task_000000000000000000000000T1", "GET", "/svc/notes/notes/"+strings.Repeat("%3C", 200_000), "")
	if r.code != 401 || r.body["error"] != "no_token" {
		t.Fatalf("got %+v", r)
	}
	recs := records(t, f.logPath) // verifies the chain first
	want := "/svc/notes/notes/" + strings.Repeat("<", audit.MaxField-17) + "...[cut from 200017 bytes]"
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
