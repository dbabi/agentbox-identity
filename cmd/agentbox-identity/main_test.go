package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/broker"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
	"github.com/dbabi/agentbox-identity/internal/server"
)

// With AID_TEST_MAIN set, the test binary runs main. So aid can run the CLI in a process of its own, and a test sees
// what a script sees: the exit code and the output.
func TestMain(m *testing.M) {
	if os.Getenv("AID_TEST_MAIN") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:18180", "[::1]:18180"} {
		if err := loopbackOnly(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:18180", ":18180", "localhost:18180", "10.0.0.1:18180", "127.0.0.1"} {
		if err := loopbackOnly(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// With -listen 127.0.0.1:0 the kernel picks the port; the issuer in passes and discovery must name that port.
func TestServeIssuerIsBoundPort(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-") // t.TempDir is too long for sun_path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	done := make(chan error, 1)
	go func() {
		done <- serve([]string{"-dir", dir, "-policy", "../../config/policy.json", "-listen", "127.0.0.1:0", "-audit", dir + "/audit.jsonl"})
	}()
	body, _ := json.Marshal(server.CreateReq{ID: "task_000000000000000000000000T1", TTL: "1m"})
	var resp *http.Response
	for i := 0; ; i++ {
		if resp, err = server.UnixClient(dir+"/svc.sock").Post("http://unix/tasks", "application/json", bytes.NewReader(body)); err == nil || i == 250 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("serve: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	// serve answered on its control socket, so it is in ServeControl and its signal handler is set.
	t.Cleanup(func() {
		p, _ := os.FindProcess(os.Getpid())
		_ = p.Signal(os.Interrupt)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	var cr server.CreateResp
	_ = json.NewDecoder(resp.Body).Decode(&cr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	var c jwt.Claims
	if p := strings.Split(cr.Token, "."); len(p) == 3 {
		b, _ := base64.RawURLEncoding.DecodeString(p[1])
		_ = json.Unmarshal(b, &c)
	}
	if u, err := url.Parse(c.Iss); err != nil || u.Port() == "" || u.Port() == "0" {
		t.Fatalf("pass issuer %q does not name the bound port", c.Iss)
	}
	resp, err = (&http.Client{Timeout: 5 * time.Second}).Get(c.Iss + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&d)
	resp.Body.Close()
	if d["issuer"] != c.Iss || d["jwks_uri"] != c.Iss+"/jwks.json" {
		t.Fatalf("discovery %v, pass issuer %s", d, c.Iss)
	}
}

// A second serve on the dir of one that runs exits at once, before it touches a socket or the log. The first keeps its
// control socket and its task's socket, which still takes the task's pass, and its log holds only its own records.
func TestSecondServeRefused(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-") // t.TempDir is too long for sun_path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	args := []string{"-dir", dir, "-policy", "../../config/policy.json", "-listen", "127.0.0.1:0", "-audit", dir + "/audit.jsonl"}
	done := make(chan error, 1)
	go func() { done <- serve(args) }()
	ctl := server.UnixClient(dir + "/svc.sock")
	for i := 0; ; i++ {
		resp, err := ctl.Get("http://unix/tasks")
		if err == nil {
			resp.Body.Close()
			break
		}
		if i == 250 {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Cleanup(func() { // the first serve is in ServeControl, so its signal handler is set
		p, _ := os.FindProcess(os.Getpid())
		_ = p.Signal(os.Interrupt)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	body, _ := json.Marshal(server.CreateReq{ID: "task_000000000000000000000000T1", TTL: "1m"})
	resp, err := ctl.Post("http://unix/tasks", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var cr server.CreateResp
	_ = json.NewDecoder(resp.Body).Decode(&cr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	socks := []string{dir + "/svc.sock", cr.Socket}
	var before []os.FileInfo
	for _, p := range socks {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, fi)
	}
	second := make(chan error, 1)
	go func() { second <- serve(args) }()
	select {
	case err := <-second:
		if err == nil || !strings.Contains(err.Error(), "in use") {
			t.Fatalf("the second serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second serve runs")
	}
	for i, p := range socks {
		if fi, err := os.Stat(p); err != nil || !os.SameFile(fi, before[i]) {
			t.Fatalf("%s was replaced: %v", p, err)
		}
	}
	// The task's socket still takes its pass: a path that no rule allows gets 403 no_rule, not 401.
	req, _ := http.NewRequest("GET", "http://unix/svc/notes/elsewhere", nil)
	req.Header.Set("Authorization", "Bearer "+cr.Token)
	if resp, err = server.UnixClient(cr.Socket).Do(req); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "no_rule") {
		t.Fatalf("the task's socket: %d %s", resp.StatusCode, b)
	}
	if resp, err = ctl.Post("http://unix/tasks/"+cr.Task+"/revoke", "application/json", strings.NewReader("{}")); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if first, last, err := audit.VerifyFile(dir + "/audit.jsonl"); err != nil || first != 1 || last != 3 {
		t.Fatalf("log: records %d to %d, %v", first, last, err)
	}
}

// The audit log's default path is outside the runtime dir, and serve refuses one under /run unless asked: every boot
// clears /run, and a new log there would verify as intact.
func TestAuditOutsideRun(t *testing.T) {
	for path, refused := range map[string]bool{
		defaultAudit: false, "/run/agentbox-identity/audit.jsonl": true, "/var/run/agentbox-identity/audit.jsonl": true,
		"/run/../var/lib/audit.jsonl": false, "/runx/audit.jsonl": false, "audit.jsonl": false,
	} {
		if err := outsideRun(path, false); (err != nil) != refused {
			t.Errorf("%s: %v", path, err)
		}
		if err := outsideRun(path, true); err != nil {
			t.Errorf("%s with -volatile-audit: %v", path, err)
		}
	}
	dir := filepath.Join(t.TempDir(), "d")
	err := serve([]string{"-dir", dir, "-policy", "../../config/policy.json", "-listen", "127.0.0.1:0", "-audit", "/run/agent-identity-test/audit.jsonl"})
	if err == nil || !strings.Contains(err.Error(), "-volatile-audit") {
		t.Fatalf("serve with the audit log under /run: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("serve made its runtime dir before it refused: %v", err)
	}
}

// aid returns a command that runs the CLI with args. It is killed after 30 s.
func aid(t *testing.T, args ...string) *exec.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = append(os.Environ(), "AID_TEST_MAIN=1")
	return cmd
}

// runCLI runs cmd and returns its exit code, its output (unless the test set cmd.Stdout) and its errors.
func runCLI(t *testing.T, cmd *exec.Cmd) (int, string, string) {
	t.Helper()
	var out, errs strings.Builder
	if cmd.Stdout == nil {
		cmd.Stdout = &out
	}
	cmd.Stderr = &errs
	if err := cmd.Run(); cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errs.String()
}

// service answers the requests the broker forwards, in place of a service.
type service func(*http.Request) (*http.Response, error)

func (f service) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// noService is for tests that forward nothing.
var noService = service(func(*http.Request) (*http.Response, error) { return nil, errors.New("no service in this test") })

// daemon serves a control socket in a new dir until the test ends. Its broker sends the requests it forwards to up.
func daemon(t *testing.T, up service) (string, *server.Server) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-") // t.TempDir is too long for sun_path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f, err := os.Open("../../config/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	a, err := authority.New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	lg, err := audit.Open(dir + "/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Broker = &broker.Broker{Auth: a, Policy: pol, Approvals: approval.NewQueue(), Log: lg, ApprovalTimeout: 10 * time.Second, Transport: up}
	l, err := server.Listen(s.ControlPath())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.ServeControl(l) }()
	t.Cleanup(func() { l.Close(); s.Close(); lg.Close(); s.Release() })
	return dir, s
}

// create makes a task with scopes through the CLI.
func create(t *testing.T, dir string, scopes ...string) server.CreateResp {
	t.Helper()
	args := []string{"task", "create", "-dir", dir}
	for _, s := range scopes {
		args = append(args, "-scope", s)
	}
	code, out, errs := runCLI(t, aid(t, args...))
	var cr server.CreateResp
	if err := json.Unmarshal([]byte(out), &cr); code != 0 || err != nil {
		t.Fatalf("task create: exit %d, %s%s", code, out, errs)
	}
	return cr
}

// approve, deny and task revoke check the form of an id before it goes into the control URL. A bad escape in one made
// the CLI panic, and a '/' or a '?' sent it to another route: deny 'ID/approve?' approved ID.
func TestBadIDRefused(t *testing.T) {
	dir, s := daemon(t, noService)
	cr := create(t, dir, "notes:admin")
	parked := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest("DELETE", "http://unix/svc/notes/notes/1", nil)
		req.Header.Set("Authorization", "Bearer "+cr.Token)
		resp, err := server.UnixClient(cr.Socket).Do(req)
		if err != nil {
			parked <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		parked <- fmt.Sprintf("%d %s", resp.StatusCode, b)
	}()
	var id string
	for deadline := time.Now().Add(5 * time.Second); id == ""; time.Sleep(10 * time.Millisecond) {
		if l := s.Broker.Approvals.List(); len(l) == 1 {
			id = l[0].ID
		} else if time.Now().After(deadline) {
			t.Fatal("the DELETE never parked")
		}
	}
	for _, args := range [][]string{
		{"deny", "-dir", dir, id + "/approve?"},
		{"deny", "-dir", dir, id + "#"},
		{"approve", "-dir", dir, id + "%"},
		{"approve", "-dir", dir, strings.ToLower(id)},
		{"approve", "-dir", dir, "a1"},
		{"task", "revoke", "-dir", dir, "%zz"},
		{"task", "revoke", "-dir", dir, "x/../../approvals/" + id + "/approve?"},
		{"task", "revoke", "-dir", dir, cr.Task + "/"},
	} {
		if code, out, errs := runCLI(t, aid(t, args...)); code != 1 || out != "" || !strings.Contains(errs, "bad id") {
			t.Errorf("%q: exit %d, %s%s", args, code, out, errs)
		}
	}
	if l := s.Broker.Approvals.List(); len(l) != 1 || l[0].ID != id {
		t.Fatalf("parked: %+v, want %s", l, id)
	}
	if tasks := s.Broker.Auth.Tasks(); len(tasks) != 1 || tasks[0].Revoked {
		t.Fatalf("tasks: %+v", tasks)
	}
	// The ids the daemon makes still pass.
	if code, out, errs := runCLI(t, aid(t, "deny", "-dir", dir, id)); code != 0 || !strings.Contains(out, id) {
		t.Fatalf("deny: exit %d, %s%s", code, out, errs)
	}
	if got := <-parked; !strings.HasPrefix(got, "403 ") || !strings.Contains(got, "approval_denied") {
		t.Fatalf("the parked DELETE got %s", got)
	}
	if code, out, errs := runCLI(t, aid(t, "task", "revoke", "-dir", dir, cr.Task)); code != 0 || !strings.Contains(out, cr.Task) {
		t.Fatalf("revoke: exit %d, %s%s", code, out, errs)
	}
}

// Each command refuses the arguments it doesn't use. They were dropped, and Go's flag parsing stops at the first
// argument, so a flag after it was dropped too: the command did part of the job and exited 0.
func TestExtraArgsRefused(t *testing.T) {
	dir, s := daemon(t, noService)
	a, b := create(t, dir), create(t, dir)
	free := strings.Repeat("A", 26) // the form of an approval id
	for _, args := range [][]string{
		{"task", "revoke", "-dir", dir, a.Task, b.Task},
		{"task", "revoke", "-dir", dir, a.Task, "-dir", dir},
		{"task", "create", "-dir", dir, "task_000000000000000000000000T1", "-scope", "notes:read"},
		{"task", "create", "-dir", dir, "-scope", "notes:read", "notes:write"},
		{"task", "list", "-dir", dir, a.Task},
		{"approvals", "-dir", dir, "x"},
		{"approve", "-dir", dir, free, "x"},
		{"deny", "-dir", dir, free, free},
		{"serve", "-dir", dir + "/s", "-policy", "../../config/policy.json", "-listen", "127.0.0.1:0", "-audit", dir + "/s.jsonl", "x"},
		{"upstream", "-listen", "127.0.0.1:0", "x"},
	} {
		if code, out, errs := runCLI(t, aid(t, args...)); code != 1 || out != "" || !strings.Contains(errs, "unexpected arguments") {
			t.Errorf("%q: exit %d, %s%s", args, code, out, errs)
		}
	}
	cmd := aid(t, "agent", "-socket", a.Socket, "POST", "/svc/notes/notes", "first", "note")
	cmd.Env = append(cmd.Env, "AGENTBOX_TASK_TOKEN="+a.Token)
	if code, out, errs := runCLI(t, cmd); code != 1 || out != "" || !strings.Contains(errs, "METHOD PATH [BODY]") {
		t.Errorf("agent: exit %d, %s%s", code, out, errs)
	}
	if tasks := s.Broker.Auth.Tasks(); len(tasks) != 2 || tasks[0].Revoked || tasks[1].Revoked {
		t.Fatalf("tasks: %+v", tasks)
	}
	if _, err := os.Stat(dir + "/s"); !os.IsNotExist(err) {
		t.Fatalf("serve made its runtime dir: %v", err)
	}
}

// A reply that breaks off makes the CLI fail, whatever its status, and it prints none of it. Printed, the start of the
// reply would pass a script's check, such as demo.sh's for "200 ".
func TestCutReplyFails(t *testing.T) {
	// The service sends a 200 of unknown length, so the broker passes on its first part at once. Then it hangs up.
	dir, _ := daemon(t, service(func(*http.Request) (*http.Response, error) {
		body := io.MultiReader(strings.NewReader(`{"notes":[{`), iotest.ErrReader(io.ErrUnexpectedEOF))
		return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(body)}, nil
	}))
	cr := create(t, dir, "notes:read")
	cmd := aid(t, "agent", "-socket", cr.Socket, "GET", "/svc/notes/notes")
	cmd.Env = append(cmd.Env, "AGENTBOX_TASK_TOKEN="+cr.Token)
	if code, out, errs := runCLI(t, cmd); code != 1 || out != "" || !strings.Contains(errs, "HTTP 200, reply cut off") {
		t.Errorf("agent: exit %d, %q %s", code, out, errs)
	}
	// A daemon that stops halfway through a control reply.
	cut, err := os.MkdirTemp("/tmp", "agent-identity-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(cut) })
	l, err := net.Listen("unix", cut+"/svc.sock")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(`[{"id":`))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // closes the connection 93 bytes short
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })
	if code, out, errs := runCLI(t, aid(t, "task", "list", "-dir", cut)); code != 1 || out != "" || !strings.Contains(errs, "HTTP 200, reply cut off") {
		t.Errorf("task list: exit %d, %q %s", code, out, errs)
	}
}

// A reply that can't be written makes the CLI fail. task create's reply holds the only copy of the task's pass.
func TestUnwritableReplyFails(t *testing.T) {
	dir, _ := daemon(t, service(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(strings.NewReader(`{"notes":[]}`))}, nil
	}))
	ro, err := os.Open(os.DevNull) // read-only, so every write to it fails
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	cmd := aid(t, "task", "create", "-dir", dir, "-scope", "notes:read")
	cmd.Stdout = ro
	if code, _, errs := runCLI(t, cmd); code != 1 || !strings.Contains(errs, "write") {
		t.Errorf("task create: exit %d, %s", code, errs)
	}
	cr := create(t, dir, "notes:read")
	cmd = aid(t, "agent", "-socket", cr.Socket, "GET", "/svc/notes/notes")
	cmd.Env = append(cmd.Env, "AGENTBOX_TASK_TOKEN="+cr.Token)
	cmd.Stdout = ro
	if code, _, errs := runCLI(t, cmd); code != 1 || !strings.Contains(errs, "write") {
		t.Errorf("agent: exit %d, %s", code, errs)
	}
}
