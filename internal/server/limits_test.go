package server

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/policy"
)

// exchange sends req on conn and returns the reply's status line, or the error that came instead.
func exchange(conn net.Conn, req string) string {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err.Error()
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.Status
}

// An agent sends the headers of a request and 10 bytes of its 100-byte body, then stalls: a slow loris. The task socket
// gives the request s.timeout to arrive, then answers and closes the connection. That holds for a request the broker
// forwards, whose body it streams to the service, and for one it refuses, whose body Go's server reads before it
// answers.
func TestSlowLorisClosed(t *testing.T) {
	e := newEnv(t)
	e.s.timeout = 200 * time.Millisecond
	e.writes(t, 0)
	cr := e.create(t, "task_000000000000000000000000T1", "notes:write")
	for _, c := range []struct{ name, auth, reply string }{
		{"forwarded", "Authorization: Bearer " + cr.Token + "\r\n", "HTTP/1.1 502 "},
		{"refused", "", "HTTP/1.1 401 "},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := net.Dial("unix", cr.Socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprintf(conn, "POST /svc/notes/notes HTTP/1.1\r\nHost: x\r\n%sContent-Length: 100\r\n\r\n%s", c.auth, strings.Repeat("x", 10)); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(conn) // ends only when the socket closes the connection
			if err != nil || !strings.HasPrefix(string(b), c.reply) {
				t.Fatalf("reply %q, err %v", b, err)
			}
		})
	}
}

// The agent asks for a reply that never ends, and reads none of it, so the broker's write blocks. The task socket gives
// a reply the approval timeout plus s.timeout, then closes the connection, and the access_done record says
// response_cut.
func TestSlowReaderCut(t *testing.T) {
	e := newEnv(t)
	e.s.timeout, e.s.Broker.ApprovalTimeout = 100*time.Millisecond, 100*time.Millisecond
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	if _, err := io.WriteString(conn, "GET /svc/big/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "+cr.Token+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // far past the write deadline, 200 ms after the request
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("the reply did not end: %v", err)
	}
	// The broker logs the cut before Go's server closes the connection.
	var done []string
	for _, r := range e.records(t) {
		if r.Type == "access_done" {
			done = append(done, r.Reason)
		}
	}
	if len(done) != 1 || done[0] != "response_cut" {
		t.Fatalf("access_done reasons %q", done)
	}
}

// A request with a 64 KiB header gets 431 before it reaches the broker, so it leaves no record. net/http would take
// 1 MiB, and the daemon holds parsed headers at about ten times their size.
func TestLongHeaderRefused(t *testing.T) {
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
		_, _ = io.WriteString(conn, "GET /svc/notes/notes HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "+cr.Token+"\r\nX-Pad: "+strings.Repeat("x", 64<<10)+"\r\n\r\n")
	}()
	if line, err := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 431 ") {
		t.Fatalf("reply %q, err %v", line, err)
	}
	if recs := e.records(t); len(recs) != 1 || recs[0].Type != "task_create" {
		t.Fatalf("records %+v", recs)
	}
}

// A task holds as many connections as its socket serves at once. One more is closed before it is read. Another task's
// socket still serves meanwhile. Once one of its connections closes, the task gets another, and a revoke of the task at
// its cap returns and closes them all.
func TestConnCap(t *testing.T) {
	e := newEnv(t)
	a := e.create(t, "task_000000000000000000000000TA", "notes:read")
	b := e.create(t, "task_000000000000000000000000TB", "notes:read")
	const get = "GET /svc/notes/notes HTTP/1.1\r\nHost: x\r\n\r\n" // no pass: any reply shows the socket took it
	served := func(status string) bool {
		return strings.HasPrefix(status, "401 ") || strings.HasPrefix(status, "429 ")
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("unix", a.Socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	var held []net.Conn
	for i := range e.s.conns {
		conn := dial()
		if got := exchange(conn, get); !served(got) {
			t.Fatalf("connection %d: %s", i, got)
		}
		held = append(held, conn) // kept alive: the socket keeps it open, idle
	}
	if got := exchange(dial(), get); served(got) {
		t.Fatalf("a connection over the cap got %s", got)
	}
	if code, body := call(t, UnixClient(b.Socket), "GET", "/svc/notes/notes", b.Token, nil); code != http.StatusOK {
		t.Fatalf("the other task: %d %s", code, body)
	}
	held[0].Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn := dial()
		got := exchange(conn, get)
		if served(got) {
			held[0] = conn
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after one closed, a new connection got %s", got)
		}
	}
	revoked := make(chan error, 1)
	go func() { revoked <- e.s.Revoke(a.Task, "test") }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the revoke of a task at its cap does not return")
	}
	for i, conn := range held {
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("connection %d after the revoke: %v", i, err)
		}
	}
}

// 10,000 tasks of one second expire. A sweep right after keeps them in the registry. A sweep half an hour later leaves
// only the live task, and none of the ended ids can be created again.
func TestRegistryShrinks(t *testing.T) {
	e := newEnv(t)
	a := e.s.Broker.Auth
	const live, n = "task_000000000000000000000000T1", 10_000
	if _, _, err := a.CreateTask(live, []string{"notes:read"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	var made sync.WaitGroup
	ids := make(chan int)
	for range runtime.GOMAXPROCS(0) { // signing a pass takes about 1 ms under -race
		made.Go(func() {
			for i := range ids {
				if _, _, err := a.CreateTask(fmt.Sprintf("task_0SH%023d", i), nil, time.Second); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for i := range n {
		ids <- i
	}
	close(ids)
	made.Wait()
	ended := time.Now().Add(time.Second) // every short task has expired by then
	e.s.Sweep(ended.Add(time.Second))
	if got := len(a.Tasks()); got != n+1 {
		t.Fatalf("right after they expired: %d tasks, want %d", got, n+1)
	}
	e.s.Sweep(ended.Add(30 * time.Minute))
	if got := a.Tasks(); len(got) != 1 || got[0].ID != live {
		t.Fatalf("half an hour later: %d tasks, want only %s", len(got), live)
	}
	if _, _, err := a.CreateTask(fmt.Sprintf("task_0SH%023d", 0), nil, time.Minute); !errors.Is(err, authority.ErrTaskExists) {
		t.Fatalf("an ended id created again: %v", err)
	}
}

// Any local process can reach the discovery server. A connection that idles, or that stalls in a request, is closed
// after the timeout. A 64 KiB header gets 431. A connection over the cap is closed at once; once another closes, a new
// one is served.
func TestDiscoveryLimits(t *testing.T) {
	a, err := authority.New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	listen := func(timeout time.Duration, conns int) func() net.Conn {
		srv := Discovery(a.DiscoveryHandler(), timeout, conns)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { srv.Close() })
		return func() net.Conn {
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			return conn
		}
	}
	const get = "GET /jwks.json HTTP/1.1\r\nHost: x\r\n\r\n"
	closed := func(t *testing.T, r io.Reader) {
		t.Helper()
		if _, err := io.Copy(io.Discard, r); err != nil { // the connection's 5 s deadline ends it otherwise
			t.Fatalf("still open: %v", err)
		}
	}
	dial := listen(200*time.Millisecond, 64)
	t.Run("idle", func(t *testing.T) {
		conn := dial()
		if got := exchange(conn, get); got != "200 OK" {
			t.Fatal(got)
		}
		closed(t, conn)
	})
	t.Run("stalled body", func(t *testing.T) {
		conn := dial()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// Go's server reads the body before it replies, and this one never comes.
		if _, err := io.WriteString(conn, "GET /jwks.json HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		closed(t, conn)
	})
	t.Run("64 KiB header", func(t *testing.T) {
		conn := dial()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { // the server stops reading at its limit, so the write can block until the connection closes
			_, _ = io.WriteString(conn, "GET /jwks.json HTTP/1.1\r\nHost: x\r\nX-Pad: "+strings.Repeat("x", 64<<10)+"\r\n\r\n")
		}()
		if line, err := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 431 ") {
			t.Fatalf("reply %q, err %v", line, err)
		}
	})
	t.Run("cap", func(t *testing.T) {
		dial := listen(5*time.Second, 2)
		first := dial()
		for _, conn := range []net.Conn{first, dial()} {
			if got := exchange(conn, get); got != "200 OK" {
				t.Fatal(got)
			}
		}
		if got := exchange(dial(), get); got == "200 OK" {
			t.Fatal("a connection over the cap was served")
		}
		first.Close()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			got := exchange(dial(), get)
			if got == "200 OK" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after one closed, a new connection got %s", got)
			}
		}
	})
}
