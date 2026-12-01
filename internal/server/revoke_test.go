package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/policy"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// standIn counts the requests the stand-in service got, and those it is still running.
type standIn struct{ got, running atomic.Int32 }

// writes points the notes service at a stand-in that answers each request with 201 after hold. The one rule is POST
// /notes with notes:write. Call it before any request.
func (e *env) writes(t *testing.T, hold time.Duration) *standIn {
	t.Helper()
	var s standIn
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.got.Add(1)
		s.running.Add(1)
		defer s.running.Add(-1)
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(hold)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(up.Close)
	pol, err := policy.Load(strings.NewReader(`{"services":{"notes":"` + up.URL + `"},"rules":[
		{"service":"notes","method":"POST","path":"/notes","scope":"notes:write"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.s.Broker.Policy = pol
	return &s
}

// records reads the audit log, which must verify.
func (e *env) records(t *testing.T) []audit.Record {
	t.Helper()
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
		var r audit.Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// A request is past its token check when the revoke starts. Revoke waits for it, and the request is refused when it
// asks for its access token, so it never reaches the service.
func TestRevokeWaitsForRequestPastItsCheck(t *testing.T) {
	e := newEnv(t)
	svc := e.writes(t, 0)
	cr := e.create(t, "task_000000000000000000000000T1", "notes:write")
	paused, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	var reads atomic.Int32
	e.s.Broker.Auth.Now = func() time.Time {
		if reads.Add(1) == 2 { // the request's second clock read, in MintAccess: its token check has passed
			close(paused)
			<-resume
		}
		return time.Now()
	}
	code := make(chan int, 1)
	go func() {
		c, _ := call(t, UnixClient(cr.Socket), "POST", "/svc/notes/notes", cr.Token, "written after revoke")
		code <- c
	}()
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never asked for its access token")
	}
	revoked := make(chan error, 1)
	go func() { revoked <- e.s.Revoke(cr.Task, "test") }()
	select {
	case err := <-revoked:
		t.Fatalf("revoke returned (error %v) while the request was still on its way", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if c := <-code; c != 0 && c != http.StatusUnauthorized { // cut off with its socket, or refused
		t.Errorf("the request got %d", c)
	}
	if n := svc.got.Load(); n != 0 {
		t.Errorf("the service got %d requests", n)
	}
	var refused, revokedAt int
	for i, r := range e.records(t) {
		switch {
		case r.Task != cr.Task:
		case r.Decision == "allow":
			t.Errorf("record %+v", r)
		case r.Type == "access" && r.Reason == "revoked":
			refused = i
		case r.Type == "task_revoke":
			revokedAt = i
		}
	}
	if refused == 0 || revokedAt < refused {
		t.Errorf("the refusal is record %d, task_revoke record %d", refused, revokedAt)
	}
}

// A request is stuck on its way to the service, which has not taken its body. Revoke gives it the grace to finish, then
// cuts it off. Closing the socket does not end the request's context, because the body has not been read to its end.
// Revoke ends it, and returns once the request is done.
func TestRevokeCutsStuckRequest(t *testing.T) {
	e := newEnv(t)
	e.s.grace = 200 * time.Millisecond
	e.writes(t, 0)
	sending := make(chan struct{})
	var stuck atomic.Bool
	e.s.Broker.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		stuck.Store(true)
		defer stuck.Store(false)
		close(sending)
		<-r.Context().Done() // the service never takes the body
		return nil, r.Context().Err()
	})
	cr := e.create(t, "task_000000000000000000000000T1", "notes:write")
	go func() { _, _ = call(t, UnixClient(cr.Socket), "POST", "/svc/notes/notes", cr.Token, "note") }()
	select {
	case <-sending:
	case <-time.After(5 * time.Second):
		t.Fatal("the request was never sent")
	}
	start := time.Now()
	revoked := make(chan error, 1)
	go func() { revoked <- e.s.Revoke(cr.Task, "test") }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoke still waits for the stuck request")
	}
	if took := time.Since(start); took < e.s.grace {
		t.Errorf("revoke cut the request off after %v, before its grace of %v", took, e.s.grace)
	}
	if stuck.Load() {
		t.Fatal("revoke returned while the request was still on its way to the service")
	}
}

// The gate for revoke: 100 agents send requests on their own connections, and the task is revoked. The requests
// already sent finish. When revoke returns, the service runs none of the task's requests, none starts there later, and
// the broker sends nothing more. Every allow record and every access_done record of the task comes before
// task_revoke, and each access_done record shows the service's 201. Each round revokes another task.
func TestRevokeWithRequestsInFlight(t *testing.T) {
	e := newEnv(t)
	e.s.grace = 10 * time.Second         // far longer than a request takes, even on a busy machine
	svc := e.writes(t, time.Millisecond) // each request takes a while, so many are in flight
	e.s.Broker.Burst = 1 << 20           // 100 agents in a loop are far over the default rate limit
	e.s.conns = 100                      // and over the default connection cap
	tr := &http.Transport{MaxIdleConnsPerHost: 100}
	t.Cleanup(tr.CloseIdleConnections)
	var returned atomic.Bool
	var sending, late atomic.Int32
	e.s.Broker.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		sending.Add(1)
		defer sending.Add(-1)
		if returned.Load() {
			late.Add(1)
		}
		return tr.RoundTrip(r)
	})
	revoked := map[string]bool{}
	for round := range 5 {
		returned.Store(false)
		late.Store(0)
		cr := e.create(t, fmt.Sprintf("task_0RF%023d", round), "notes:write")
		revoked[cr.Task] = false
		var agents sync.WaitGroup
		for range 100 {
			agents.Go(func() {
				c := UnixClient(cr.Socket)
				for {
					after := returned.Load()
					// Refused, cut off, or sent once revoke had returned: the agent stops, so a broken revoke can't
					// keep it going.
					if code, _ := call(t, c, "POST", "/svc/notes/notes", cr.Token, "note"); code != http.StatusCreated || after {
						return
					}
				}
			})
		}
		for want, deadline := svc.got.Load()+200, time.Now().Add(10*time.Second); svc.got.Load() < want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("round %d: the service got %d requests", round, svc.got.Load())
			}
		}
		if err := e.s.Revoke(cr.Task, "test"); err != nil {
			t.Fatal(err)
		}
		returned.Store(true)
		got, running, inFlight := svc.got.Load(), svc.running.Load(), sending.Load()
		agents.Wait()
		if inFlight != 0 || late.Load() != 0 {
			t.Errorf("round %d: when revoke returned, %d requests were still going to the service; %d more went after", round, inFlight, late.Load())
		}
		if running != 0 || svc.got.Load() != got {
			t.Errorf("round %d: when revoke returned, the service still ran %d requests; %d more started after", round, running, svc.got.Load()-got)
		}
	}
	var after, cut []audit.Record
	for _, r := range e.records(t) {
		done, ours := revoked[r.Task]
		switch {
		case !ours:
		case r.Type == "task_revoke":
			revoked[r.Task] = true
		case done && (r.Decision == "allow" || r.Type == "access_done"):
			after = append(after, r)
		case r.Type == "access_done" && r.Status != http.StatusCreated:
			cut = append(cut, r)
		}
	}
	for task, done := range revoked {
		if !done {
			t.Errorf("%s: no task_revoke record", task)
		}
	}
	if len(after) != 0 {
		t.Errorf("%d records of forwarded requests come after their task_revoke, the first: %+v", len(after), after[0])
	}
	if len(cut) != 0 {
		t.Errorf("%d forwarded requests were cut off, the first: %+v", len(cut), cut[0])
	}
}

// A revoke that races the create of the same task either finds no task, or runs once the create is done and closes
// its socket. So a revoked task never keeps its socket, and its task_create record comes before task_revoke.
func TestRevokeRacingCreate(t *testing.T) {
	e := newEnv(t)
	for i := range 50 {
		id := fmt.Sprintf("task_0RC%023d", i)
		created := make(chan int, 1)
		go func() {
			code, _ := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: id, Scopes: []string{"notes:read"}, TTL: "1m", Actor: "test"})
			created <- code
		}()
		for deadline := time.Now().Add(5 * time.Second); ; {
			code, b := call(t, e.ctl, "POST", "/tasks/"+id+"/revoke", "", DecideReq{Actor: "test"})
			if code == http.StatusOK {
				break
			}
			if code != http.StatusNotFound || time.Now().After(deadline) {
				t.Fatalf("revoke: %d %s", code, b)
			}
		}
		if code := <-created; code != http.StatusCreated {
			t.Fatalf("create: %d", code)
		}
		if _, err := os.Stat(e.s.TaskPath(id)); !os.IsNotExist(err) {
			t.Fatalf("round %d: the revoked task still has its socket (%v)", i, err)
		}
	}
	first := map[string]string{}
	for _, r := range e.records(t) {
		if (r.Type == "task_create" || r.Type == "task_revoke") && first[r.Task] == "" {
			first[r.Task] = r.Type
		}
	}
	for id, typ := range first {
		if typ != "task_create" {
			t.Errorf("%s: %s is its first record", id, typ)
		}
	}
}

// The agent of task A sends 10 bytes of a 100-byte body, then stalls, so the revoke of A waits for that request.
// Meanwhile a revoke of task B takes effect and returns at once, and a create does not wait: a task can't delay the
// revoke of another.
func TestRevokeHoldsUpNoOtherTask(t *testing.T) {
	e := newEnv(t)
	e.s.grace = 10 * time.Second // the revoke of A waits until the test lets its request finish
	svc := e.writes(t, 0)
	a := e.create(t, "task_000000000000000000000000TA", "notes:write")
	b := e.create(t, "task_000000000000000000000000TB", "notes:write")
	conn, err := net.Dial("unix", a.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("POST /svc/notes/notes HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\nAuthorization: Bearer " + a.Token + "\r\n\r\n" + strings.Repeat("x", 10))); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); svc.got.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("A's request never reached the service")
		}
	}
	var errA error
	doneA := make(chan struct{})
	go func() { errA = e.s.Revoke(a.Task, "test"); close(doneA) }()
	finish := sync.OnceFunc(func() { _, _ = conn.Write([]byte(strings.Repeat("x", 90))) })
	t.Cleanup(func() { finish(); <-doneA })
	// Tasks sorts by id, so A comes first.
	for deadline := time.Now().Add(5 * time.Second); !e.s.Broker.Auth.Tasks()[0].Revoked; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("A is not revoked")
		}
	}
	revokedB := make(chan error, 1)
	go func() { revokedB <- e.s.Revoke(b.Task, "test") }()
	select {
	case err := <-revokedB:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the revoke of B waits for the revoke of A")
	}
	if code, _ := call(t, UnixClient(b.Socket), "POST", "/svc/notes/notes", b.Token, "note"); code != 0 || svc.got.Load() != 1 {
		t.Fatalf("B's socket still answers (%d), or the service got B's request", code)
	}
	created := make(chan int, 1)
	go func() {
		code, _ := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: "task_000000000000000000000000TC", Scopes: []string{"notes:write"}, TTL: "1m", Actor: "test"})
		created <- code
	}()
	select {
	case code := <-created:
		if code != http.StatusCreated {
			t.Fatalf("create: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a create waits for the revoke of A")
	}
	select {
	case <-doneA:
		t.Fatalf("the revoke of A returned (error %v) while its request was still on its way", errA)
	default:
	}
	finish()
	<-doneA
	if errA != nil {
		t.Fatal(errA)
	}
}

// A revoke over the control socket, as task revoke sends it, denies the task's requests that wait for approval: each
// one's record says approval_denied, and task_revoke counts them. The agent's reply can lose the race with the closing
// socket, so only the records are checked. TestRevokeRacingPark calls Revoke while requests race to park; here both
// requests are parked before the revoke starts.
func TestRevokeDeniesParkedRequests(t *testing.T) {
	e := newEnv(t)
	e.s.Broker.ApprovalTimeout = time.Minute // far longer than the test, so no request times out
	cr := e.create(t, "task_000000000000000000000000T1", "notes:admin")
	done := make(chan struct{}, 2)
	for i := range 2 {
		go func() {
			_, _ = call(t, UnixClient(cr.Socket), "DELETE", fmt.Sprintf("/svc/notes/notes/%d", i+1), cr.Token, nil)
			done <- struct{}{}
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); len(e.s.Broker.Approvals.List()) != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d requests parked, want 2", len(e.s.Broker.Approvals.List()))
		}
	}
	if code, b := call(t, e.ctl, "POST", "/tasks/"+cr.Task+"/revoke", "", DecideReq{Actor: "owner"}); code != http.StatusOK {
		t.Fatalf("revoke: %d %s", code, b)
	}
	<-done
	<-done
	var denied int
	var revoke string
	for _, r := range e.records(t) {
		switch r.Type {
		case "access":
			if r.Reason != approval.ErrDenied.Error() {
				t.Errorf("record %+v", r)
			}
			denied++
		case "task_revoke":
			revoke = r.Reason
		}
	}
	if denied != 2 || revoke != "denied 2 pending" {
		t.Fatalf("%d requests denied; task_revoke says %q", denied, revoke)
	}
}

// A request passes its token check, the revoke denies the task's parked requests, and only then does the request
// park. It is denied at once, and task_revoke counts it: when revoke returns, no request of the task waits for
// approval.
func TestRevokeRacingPark(t *testing.T) {
	e := newEnv(t)
	e.s.Broker.Burst = 1 << 20
	// Each segment makes the path check, between the token check and the park, take longer: the race is easier to hit.
	target := "/svc/notes/notes/" + strings.Repeat("x/", 20_000) + "1"
	for round := range 5 {
		id := fmt.Sprintf("task_0RP%023d", round)
		cr := e.create(t, id, "notes:admin")
		h := e.s.Broker.Handler(id)
		var bad atomic.Int32
		stop := make(chan struct{})
		var reqs sync.WaitGroup
		for range 8 {
			reqs.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					reqs.Go(func() {
						r := httptest.NewRequest("DELETE", target, nil)
						r.Header.Set("Authorization", "Bearer "+cr.Token)
						w := httptest.NewRecorder()
						h.ServeHTTP(w, r)
						// Denied, revoked, or over the approval limit.
						limited := w.Code == http.StatusTooManyRequests && strings.Contains(w.Body.String(), `"approval_limit"`)
						if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized && !limited {
							bad.Add(1)
						}
					})
					time.Sleep(20 * time.Microsecond)
				}
			})
		}
		time.Sleep(5 * time.Millisecond)
		close(stop) // the requests already started keep going
		if err := e.s.Revoke(id, "test"); err != nil {
			t.Fatal(err)
		}
		for _, a := range e.s.Broker.Approvals.List() {
			if a.Task == id {
				t.Errorf("round %d: %s of the revoked task is still parked", round, a.ID)
				break
			}
		}
		reqs.Wait()
		if n := bad.Load(); n != 0 {
			t.Errorf("round %d: %d requests were neither denied nor refused", round, n)
		}
	}
	waits, revokes := map[string]int{}, map[string]string{}
	for _, r := range e.records(t) {
		switch {
		case r.Type == "approval_wait":
			waits[r.Task]++
		case r.Type == "task_revoke":
			revokes[r.Task] = r.Reason
		case r.Reason == approval.ErrCancelled.Error(), r.Reason == approval.ErrTimeout.Error():
			// Left parked after the revoke, a request would wait until the revoke cut it off, and say
			// approval_cancelled, or approval_timeout if its wait ran out first.
			t.Errorf("record %d: a request of %s says %s", r.Seq, r.Task, r.Reason)
		}
	}
	for task, reason := range revokes {
		if want := fmt.Sprintf("denied %d pending", waits[task]); reason != want {
			t.Errorf("%s: task_revoke says %q, but %d of its requests waited for approval", task, reason, waits[task])
		}
	}
}

// The agent stops reading a long response, so the broker's write to it blocks. Revoke gives the request its grace,
// then closes the agent's connection, which ends the write: an agent can't hold the revoke.
func TestRevokeAgentNotReading(t *testing.T) {
	e := newEnv(t)
	e.s.grace = 100 * time.Millisecond
	started := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		for b := make([]byte, 64<<10); ; {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	}))
	t.Cleanup(up.Close)
	pol, err := policy.Load(strings.NewReader(`{"services":{"big":"` + up.URL + `"},"rules":[
		{"service":"big","method":"GET","path":"/","scope":"notes:read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.s.Broker.Policy = pol
	cr := e.create(t, "task_000000000000000000000000T1", "notes:read")
	conn, err := net.Dial("unix", cr.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /svc/big/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + cr.Token + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the service")
	}
	revoked := make(chan error, 1)
	go func() { revoked <- e.s.Revoke(cr.Task, "test") }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an agent that does not read holds the revoke")
	}
}
