package server

import (
	"bufio"
	"bytes"
	"encoding/json"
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
	// t.TempDir is too long for sun_path on macOS.
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a, err := authority.New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	svc := &upstream.Service{Name: "notes", Issuer: a.Issuer, Keys: func() (jwt.KeySet, error) { return a.KeySet(), nil }, Now: time.Now}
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
	b := &broker.Broker{Auth: a, Policy: pol, Approvals: approval.NewQueue(), Log: lg, ApprovalTimeout: 5 * time.Second}
	s, err := New(dir, b)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen(s.ControlPath())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.ServeControl(l) }()
	t.Cleanup(func() { l.Close(); s.Close(); lg.Close() })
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
		code, _ := call(t, UnixClient(cr.Socket), "DELETE", "/svc/notes/notes/9", cr.Token, nil)
		done <- code
	}()
	var pend []approval.Request
	for i := 0; i < 500 && len(pend) == 0; i++ {
		_, b := call(t, e.ctl, "GET", "/approvals", "", nil)
		_ = json.Unmarshal(b, &pend)
		time.Sleep(2 * time.Millisecond)
	}
	if len(pend) != 1 || pend[0].Task != "task_000000000000000000000000T1" {
		t.Fatalf("pending %+v", pend)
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
	if !strings.Contains(string(b), `"type":"approval_decide","task":"task_000000000000000000000000T1"`) || !strings.Contains(string(b), `"actor":"owner"`) {
		t.Fatalf("audit lacks the decision:\n%s", b)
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
			if r.Task != t1.Task || r.Status != 429 {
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
