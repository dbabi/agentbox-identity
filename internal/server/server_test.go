package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/broker"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
	"github.com/dbabi/agentbox-identity/internal/upstream"
)

type env struct {
	s       *Server
	ctl     *http.Client
	logPath string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvIn(t, tempDir(t))
}

// tempDir makes a dir for one test, removed after it. t.TempDir is too long for sun_path on macOS.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// newEnvIn is newEnv on dir, which the test may fill first, as a daemon that died would leave it.
func newEnvIn(t *testing.T, dir string) *env {
	t.Helper()
	a, err := authority.New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	svc := &upstream.Service{Name: "notes", Issuer: a.Issuer, Keys: func(bool) (jwt.KeySet, error) { return a.KeySet(), nil }, Now: time.Now}
	up := httptest.NewServer(svc)
	t.Cleanup(up.Close)
	pol, err := policy.Load(strings.NewReader(`{"services":{"notes":"` + up.URL + `"},"rules":[
		{"service":"notes","method":"GET","path":"/notes","scope":"notes:read"},
		{"service":"notes","method":"DELETE","path":"/notes","scope":"notes:admin","approve":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	logPath := dir + "/audit.jsonl"
	lg, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Broker = &broker.Broker{Auth: a, Policy: pol, Approvals: approval.NewQueue(), Log: lg, ApprovalTimeout: 5 * time.Second}
	l, err := Listen(s.ControlPath())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.ServeControl(l) }()
	t.Cleanup(func() { l.Close(); s.Close(); lg.Close(); s.Release() })
	return &env{s: s, ctl: UnixClient(s.ControlPath()), logPath: logPath}
}

func call(t *testing.T, c *http.Client, method, path, tok string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://unix"+path, r)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) create(t *testing.T, id string, scopes ...string) CreateResp {
	t.Helper()
	code, b := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: id, Scopes: scopes, TTL: "1m", Actor: "test"})
	if code != 201 {
		t.Fatalf("create: %d %s", code, b)
	}
	var cr CreateResp
	_ = json.Unmarshal(b, &cr)
	return cr
}

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	t1 := e.create(t, "task_000000000000000000000000T1", "notes:read")
	t2 := e.create(t, "task_000000000000000000000000T2", "notes:read")
	if fi, err := os.Stat(t1.Socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}
	a1 := UnixClient(t1.Socket)
	if code, b := call(t, a1, "GET", "/svc/notes/notes", t1.Token, nil); code != 200 || !strings.Contains(string(b), `"task":"task_000000000000000000000000T1"`) {
		t.Fatalf("t1: %d %s", code, b)
	}
	// t1's token on t2's socket.
	if code, b := call(t, UnixClient(t2.Socket), "GET", "/svc/notes/notes", t1.Token, nil); code != 403 || !strings.Contains(string(b), "wrong_socket") {
		t.Fatalf("cross socket: %d %s", code, b)
	}
	if code, b := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: "task_000000000000000000000000T1", TTL: "1m"}); code != 400 {
		t.Fatalf("duplicate: %d %s", code, b)
	}

	// A connection opened before revoke must not survive it.
	conn, err := net.Dial("unix", t1.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if code, b := call(t, e.ctl, "POST", "/tasks/task_000000000000000000000000T1/revoke", "", DecideReq{Actor: "test"}); code != 200 {
		t.Fatalf("revoke: %d %s", code, b)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte("GET /svc/notes/notes HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + t1.Token + "\r\n\r\n"))
	if n, _ := conn.Read(make([]byte, 64)); n != 0 {
		t.Fatal("pre-revoke connection still served")
	}
	if _, err := os.Stat(t1.Socket); !os.IsNotExist(err) {
		t.Fatal("socket left after revoke")
	}
	if code, _ := call(t, a1, "GET", "/svc/notes/notes", t1.Token, nil); code != 0 {
		t.Fatalf("revoked task still reachable: %d", code)
	}
	if code, _ := call(t, e.ctl, "POST", "/tasks/nope/revoke", "", DecideReq{}); code != 404 {
		t.Fatalf("revoke unknown: %d", code)
	}

	code, b := call(t, e.ctl, "GET", "/tasks", "", nil)
	var tasks []authority.Task
	_ = json.Unmarshal(b, &tasks)
	if code != 200 || len(tasks) != 2 || !tasks[0].Revoked || tasks[1].Revoked {
		t.Fatalf("tasks: %d %s", code, b)
	}
}

func TestApprovalOverControl(t *testing.T) {
	e := newEnv(t)
	cr := e.create(t, "task_000000000000000000000000T1", "notes:admin")
	done := make(chan int, 1)
	go func() {
		code, _ := call(t, UnixClient(cr.Socket), "DELETE", "/svc/notes/notes/9?all=true&cascade=1", cr.Token, nil)
		done <- code
	}()
	var pend []approval.Request
	var raw []byte
	for i := 0; i < 500 && len(pend) == 0; i++ {
		_, raw = call(t, e.ctl, "GET", "/approvals", "", nil)
		_ = json.Unmarshal(raw, &pend)
		time.Sleep(2 * time.Millisecond)
	}
	// The human reads the raw reply, so the & must be in it as itself.
	if len(pend) != 1 || pend[0].Task != "task_000000000000000000000000T1" || !bytes.Contains(raw, []byte(`"path":"/notes/9?all=true&cascade=1"`)) {
		t.Fatalf("pending %s", raw)
	}
	if code, b := call(t, e.ctl, "POST", "/approvals/"+pend[0].ID+"/approve", "", DecideReq{Actor: "owner"}); code != 200 {
		t.Fatalf("approve: %d %s", code, b)
	}
	if code := <-done; code != 404 { // approved; the stand-in has no note 9
		t.Fatalf("after approve: %d", code)
	}
	if code, _ := call(t, e.ctl, "POST", "/approvals/"+pend[0].ID+"/deny", "", DecideReq{}); code != 404 {
		t.Fatalf("second decision: %d", code)
	}
	b, _ := os.ReadFile(e.logPath)
	if !strings.Contains(string(b), `"type":"approval_decide","task":"task_000000000000000000000000T1"`) || !strings.Contains(string(b), `"path":"/notes/9?all=true&cascade=1","scope":"notes:admin","actor":"owner"`) {
		t.Fatalf("audit lacks the decision:\n%s", b)
	}
}

// With the audit log closed, a create is refused and leaves no task, an approval is refused and its request stays
// parked, and a revoke still revokes, with a reply that says its record is missing.
func TestControlWithLogClosed(t *testing.T) {
	e := newEnv(t)
	t0 := e.create(t, "task_000000000000000000000000T0", "notes:admin")
	done := make(chan int, 1)
	go func() {
		code, _ := call(t, UnixClient(t0.Socket), "DELETE", "/svc/notes/notes/9", t0.Token, nil)
		done <- code
	}()
	var pend []approval.Request
	for i := 0; i < 500 && len(pend) == 0; i++ {
		_, b := call(t, e.ctl, "GET", "/approvals", "", nil)
		_ = json.Unmarshal(b, &pend)
		time.Sleep(2 * time.Millisecond)
	}
	if len(pend) != 1 {
		t.Fatalf("pending %+v", pend)
	}
	e.s.Broker.Log.Close()

	t1 := "task_000000000000000000000000T1"
	code, b := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: t1, Scopes: []string{"notes:read"}, TTL: "1h", Actor: "owner"})
	var cr CreateResp
	_ = json.Unmarshal(b, &cr)
	if code != 503 || cr.Token != "" {
		t.Errorf("create: %d %s", code, b)
	}
	if _, err := os.Stat(e.s.TaskPath(t1)); !os.IsNotExist(err) {
		t.Errorf("the refused task has a socket: %v", err)
	}
	if code, b := call(t, e.ctl, "POST", "/approvals/"+pend[0].ID+"/approve", "", DecideReq{Actor: "owner"}); code != 503 {
		t.Errorf("approve: %d %s", code, b)
	}
	var still []approval.Request
	_, b = call(t, e.ctl, "GET", "/approvals", "", nil)
	_ = json.Unmarshal(b, &still)
	if len(still) != 1 || still[0].ID != pend[0].ID {
		t.Errorf("after the refused approval: %s", b)
	}
	code, b = call(t, e.ctl, "POST", "/tasks/"+t0.Task+"/revoke", "", DecideReq{Actor: "owner"})
	var rev map[string]string
	_ = json.Unmarshal(b, &rev)
	if code != 200 || rev["revoked"] != t0.Task || rev["audit_error"] == "" {
		t.Errorf("revoke: %d %s", code, b)
	}
	if code := <-done; code != 403 && code != 0 { // denied by the revoke, or cut off with its socket
		t.Errorf("the parked request: %d", code)
	}
	if _, err := os.Stat(t0.Socket); !os.IsNotExist(err) {
		t.Errorf("socket left after revoke: %v", err)
	}
	var tasks []authority.Task
	_, b = call(t, e.ctl, "GET", "/tasks", "", nil)
	_ = json.Unmarshal(b, &tasks)
	if len(tasks) != 1 || tasks[0].ID != t0.Task || !tasks[0].Revoked {
		t.Errorf("tasks: %s", b)
	}
}

// A forwarded response that breaks off still gets its access_done record, marked response_cut: when the service resets
// the connection mid-body, and when a revoke closes the agent's connection mid-stream.
func TestCutResponseLogged(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("first part"))
		w.(http.Flusher).Flush() // the body has no length, so the broker passes each part on at once
		if r.URL.Path != "/reset" {
			<-r.Context().Done() // held until the broker drops the request
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = c.(*net.TCPConn).SetLinger(0) // close with a reset, not a FIN
			c.Close()
		}
	}))
	t.Cleanup(up.Close)
	pol, err := policy.Load(strings.NewReader(`{"services":{"stream":"` + up.URL + `"},"rules":[
		{"service":"stream","method":"GET","path":"/","scope":"notes:read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.s.Broker.Policy = pol
	logged := func(task string) (audit.Record, bool) {
		b, _ := os.ReadFile(e.logPath)
		for _, line := range bytes.SplitAfter(b, []byte("\n")) {
			var r audit.Record // only whole lines: the broker may be writing one
			if bytes.HasSuffix(line, []byte("\n")) && json.Unmarshal(line, &r) == nil && r.Type == "access_done" && r.Task == task {
				return r, true
			}
		}
		return audit.Record{}, false
	}
	for _, c := range []struct {
		name, task, path string
		cut              func(t *testing.T, task string)
	}{
		{"service resets", "task_000000000000000000000000T1", "/svc/stream/reset", func(*testing.T, string) { close(release) }},
		{"revoked", "task_000000000000000000000000T2", "/svc/stream/hold", func(t *testing.T, task string) {
			if code, b := call(t, e.ctl, "POST", "/tasks/"+task+"/revoke", "", DecideReq{Actor: "test"}); code != 200 {
				t.Errorf("revoke: %d %s", code, b)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cr := e.create(t, c.task, "notes:read")
			agent := UnixClient(cr.Socket)
			agent.Timeout = 5 * time.Second
			req, _ := http.NewRequest("GET", "http://unix"+c.path, nil)
			req.Header.Set("Authorization", "Bearer "+cr.Token)
			resp, err := agent.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.ReadFull(resp.Body, make([]byte, len("first part"))); err != nil {
				t.Fatal(err)
			}
			c.cut(t, c.task)
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Fatal("the response ended cleanly")
			}
			// A revoke closes the connection before the broker sees the break, so the record may come a little later.
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if rec, ok := logged(c.task); ok {
					if rec.Status != 200 || rec.Reason != "response_cut" {
						t.Fatalf("record %+v", rec)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no access_done record")
				}
			}
		})
	}
}

// The issue's request: no token and a 600 KB path. The task socket refuses it before the broker, and the log still
// verifies and opens.
func TestLongRequestLineRefused(t *testing.T) {
	e := newEnv(t)
	cr := e.create(t, "task_000000000000000000000000T1", "notes:read")
	conn, err := net.Dial("unix", cr.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// The server stops reading at its limit, so the write blocks until the connection closes; read the reply meanwhile.
	go func() {
		_, _ = conn.Write([]byte("GET /svc/notes/notes/" + strings.Repeat("%3C", 200_000) + " HTTP/1.1\r\nHost: x\r\n\r\n"))
	}()
	if line, err := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 431 ") {
		t.Fatalf("reply %q, err %v", line, err)
	}
	b, _ := os.ReadFile(e.logPath)
	if n, err := audit.Verify(bytes.NewReader(b)); err != nil || n != 1 {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
	l, err := audit.Open(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// One task sends requests with no token in a loop, the cheapest record to cause. After its burst it gets 429, and a run
// of refused requests leaves one record, so the log grows by little. Another task still gets through meanwhile, and
// after a pause the first one does too.
func TestFloodThrottled(t *testing.T) {
	e := newEnv(t)
	t1 := e.create(t, "task_000000000000000000000000T1", "notes:read")
	t2 := e.create(t, "task_000000000000000000000000T2", "notes:read")
	c1, c2 := UnixClient(t1.Socket), UnixClient(t2.Socket)
	const n = 300
	start := time.Now()
	done := make(chan map[int]int)
	go func() {
		codes := map[int]int{}
		for i := 0; i < n; i++ {
			code, _ := call(t, c1, "GET", "/svc/notes/notes", "", nil)
			codes[code]++
		}
		done <- codes
	}()
	for i := 0; i < 5; i++ {
		if code, b := call(t, c2, "GET", "/svc/notes/notes", t2.Token, nil); code != 200 {
			t.Errorf("other task during the flood: %d %s", code, b)
		}
	}
	codes := <-done
	elapsed := time.Since(start)
	if codes[429] == 0 || codes[401]+codes[429] != n {
		t.Fatalf("flood replies: %v", codes)
	}
	b, _ := os.ReadFile(e.logPath)
	if _, err := audit.Verify(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	var recs, limited int
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
		var r audit.Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		if r.Socket != t1.Task {
			continue
		}
		recs++
		if r.Reason == "rate_limited" {
			limited++
			if r.Task != "" || r.Status != 429 { // refused before its token is read: the record names only the socket
				t.Errorf("record %+v", r)
			}
		}
	}
	// A request the limit lets through leaves one record (no_token), and so does each run of refused ones.
	served := broker.DefaultBurst + int(broker.DefaultRate*elapsed.Seconds()) + 1
	if limited == 0 || recs > 2*served+1 {
		t.Fatalf("%d records from %d requests in %v, %d of them rate_limited; want at most %d", recs, n, elapsed, limited, 2*served+1)
	}
	time.Sleep(200 * time.Millisecond) // the bucket refills at DefaultRate a second
	if code, b := call(t, c1, "GET", "/svc/notes/notes", t1.Token, nil); code != 200 {
		t.Fatalf("after a pause: %d %s", code, b)
	}
}

func TestSweepAndBadInput(t *testing.T) {
	e := newEnv(t)
	cr := e.create(t, "task_000000000000000000000000T1")
	e.s.Sweep(time.Now())
	if _, err := os.Stat(cr.Socket); err != nil {
		t.Fatal("live task swept")
	}
	e.s.Sweep(time.Now().Add(2 * time.Minute))
	if _, err := os.Stat(cr.Socket); !os.IsNotExist(err) {
		t.Fatal("expired task not swept")
	}
	for _, body := range []string{`{"id":"x","ttl":"forever"}`, `{"id":"x","ttl":"1m","admin":true}`, `not json`, `{"id":"X","ttl":"1m"}`} {
		resp, err := e.ctl.Post("http://unix/tasks", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
	if _, err := Listen("/tmp/" + strings.Repeat("x", 120)); err == nil {
		t.Fatal("long socket path accepted")
	}
}

// The owner decides on a request that has timed out. approve and deny fail with 409 approval_timeout, and log nothing.
func TestApproveAfterTimeout(t *testing.T) {
	e := newEnv(t)
	e.s.Broker.ApprovalTimeout = 50 * time.Millisecond
	cr := e.create(t, "task_000000000000000000000000T1", "notes:admin")
	if code, b := call(t, UnixClient(cr.Socket), "DELETE", "/svc/notes/notes/1", cr.Token, nil); code != http.StatusForbidden || !bytes.Contains(b, []byte(`"approval_timeout"`)) {
		t.Fatalf("the request: %d %s", code, b)
	}
	var id string
	for _, r := range e.records(t) {
		if r.Type == "approval_wait" {
			id = r.Approval
		}
	}
	for _, verb := range []string{"approve", "deny"} {
		if code, b := call(t, e.ctl, "POST", "/approvals/"+id+"/"+verb, "", DecideReq{Actor: "owner"}); code != http.StatusConflict || !bytes.Contains(b, []byte(`{"error":"approval_timeout"}`)) {
			t.Errorf("%s: %d %s", verb, code, b)
		}
	}
	for _, r := range e.records(t) {
		if r.Type == "approval_decide" {
			t.Errorf("record %+v", r)
		}
	}
}

// A parked request stops waiting when its agent hangs up, with a body or without one. It leaves the list, its record
// says approval_cancelled, and a late approve gets 409. When its task expires, the sweep denies it, as a revoke does,
// though the agent has sent the first byte of a next request: Go's server then no longer watches the connection.
func TestParkedRequestLeavesWithItsAgent(t *testing.T) {
	hangUp := func(_ *env, conn net.Conn) { conn.Close() }
	for _, c := range []struct {
		name, body, next string // next is sent once the request is parked
		end              func(e *env, conn net.Conn)
		reason, late     string // the request's record, and the reply to a late approve
	}{
		{"hang up", "please", "", hangUp, "approval_cancelled", `409 {"error":"approval_cancelled"}`},
		{"hang up, no body", "", "", hangUp, "approval_cancelled", `409 {"error":"approval_cancelled"}`},
		{"swept", "please", "G", func(e *env, _ net.Conn) { e.s.Sweep(time.Now().Add(2 * time.Minute)) }, "approval_denied", `404 {"error":"no such approval"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.s.Broker.ApprovalTimeout = time.Minute // far longer than the test, so the request can't just time out
			cr := e.create(t, "task_000000000000000000000000T1", "notes:admin")
			conn, err := net.Dial("unix", cr.Socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := fmt.Fprintf(conn, "DELETE /svc/notes/notes/1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", cr.Token, len(c.body), c.body); err != nil {
				t.Fatal(err)
			}
			within := func(what string, done func() bool) {
				t.Helper()
				for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal(what)
					}
				}
			}
			pending := func() []approval.Request {
				var l []approval.Request
				_, b := call(t, e.ctl, "GET", "/approvals", "", nil)
				_ = json.Unmarshal(b, &l)
				return l
			}
			var id string
			within("the request never parked", func() bool {
				if l := pending(); len(l) == 1 {
					id = l[0].ID
				}
				return id != ""
			})
			if _, err := io.WriteString(conn, c.next); err != nil {
				t.Fatal(err)
			}
			c.end(e, conn)
			within("the request still waits", func() bool { return len(pending()) == 0 })
			var rec audit.Record
			within("no record of the request's end", func() bool {
				b, _ := os.ReadFile(e.logPath)
				for _, line := range bytes.SplitAfter(b, []byte("\n")) {
					var r audit.Record // only whole lines: the broker may be writing one
					if bytes.HasSuffix(line, []byte("\n")) && json.Unmarshal(line, &r) == nil && r.Type == "access" {
						rec = r
						return true
					}
				}
				return false
			})
			if rec.Decision != "deny" || rec.Reason != c.reason {
				t.Fatalf("record %+v", rec)
			}
			code, b := call(t, e.ctl, "POST", "/approvals/"+id+"/approve", "", DecideReq{Actor: "owner"})
			if got := fmt.Sprintf("%d %s", code, bytes.TrimSpace(b)); got != c.late {
				t.Fatalf("approve: %s", got)
			}
		})
	}
}

// A task sends requests that need approval, each with a body that never ends. Each holds one of the task's places
// while the broker reads its body, so the ones over approval.MaxPerTask get 429 approval_limit. None parks, and none
// outlives the approval timeout: there the read ends, with 400 bad_body, and the task's places are free again.
func TestStalledBodiesHoldPlaces(t *testing.T) {
	e := newEnv(t)
	const timeout, over = time.Second, 3
	e.s.Broker.ApprovalTimeout = timeout
	cr := e.create(t, "task_000000000000000000000000T1", "notes:admin")
	start := time.Now()
	replies := make(chan string, approval.MaxPerTask+over)
	for range approval.MaxPerTask + over {
		conn, err := net.Dial("unix", cr.Socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// The body is one byte short. Go's server reads what is left of a body before it answers, so even the refused
		// requests get their answer only at the approval timeout.
		if _, err := fmt.Fprintf(conn, "DELETE /svc/notes/notes/1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\nx", cr.Token); err != nil {
			t.Fatal(err)
		}
		go func() {
			_ = conn.SetReadDeadline(start.Add(timeout + time.Second)) // none may outlive the approval timeout
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				replies <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			replies <- fmt.Sprintf("%d %s", resp.StatusCode, bytes.TrimSpace(b))
		}()
	}
	got := map[string]int{}
	for range approval.MaxPerTask + over {
		got[<-replies]++
	}
	if len(got) != 2 || got[`429 {"error":"approval_limit"}`] != over || got[`400 {"error":"bad_body"}`] != approval.MaxPerTask {
		t.Fatalf("replies %v", got)
	}
	for _, r := range e.records(t) {
		if r.Type == "approval_wait" {
			t.Errorf("a request parked before its body was read: %+v", r)
		}
	}
	for range approval.MaxPerTask {
		if _, err := e.s.Broker.Approvals.Reserve(cr.Task); err != nil {
			t.Fatal(err)
		}
	}
}
