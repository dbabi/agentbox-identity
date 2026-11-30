// Command agentbox-identity runs and drives agentbox-identity: the daemon, the stand-in service, the sample agent and the control CLI.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/broker"
	"github.com/dbabi/agentbox-identity/internal/ids"
	"github.com/dbabi/agentbox-identity/internal/policy"
	"github.com/dbabi/agentbox-identity/internal/server"
	"github.com/dbabi/agentbox-identity/internal/upstream"
)

const usage = `usage:
  agentbox-identity serve    -dir D -policy P [-listen 127.0.0.1:18180] [-audit F] [-volatile-audit] [-approval-timeout 60s]
  agentbox-identity upstream [-listen 127.0.0.1:18182] [-issuer http://127.0.0.1:18180] [-name notes]
  agentbox-identity task create -dir D [-id task_<ULID>] [-scope S]... [-ttl 5m]
  agentbox-identity task list -dir D
  agentbox-identity task revoke -dir D ID
  agentbox-identity approvals -dir D
  agentbox-identity approve|deny -dir D ID
  agentbox-identity agent -socket S METHOD PATH [BODY]     (token from $AGENTBOX_TASK_TOKEN)
  agentbox-identity audit verify FILE
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "serve":
		err = serve(args)
	case "upstream":
		err = runUpstream(args)
	case "task":
		err = task(args)
	case "approvals":
		err = control(args, "GET", func(string) string { return "/approvals" }, nil)
	case "approve", "deny":
		verb := os.Args[1]
		err = control(args, "POST", func(id string) string { return "/approvals/" + id + "/" + verb }, approval.ValidID)
	case "agent":
		err = agent(args)
	case "audit":
		err = auditCmd(args)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentbox-identity:", err)
		os.Exit(1)
	}
}

// defaultAudit is outside the runtime dir, which on a box is under /run, as agentbox keeps its own audit log in
// /var/lib/agentbox/audit.
const defaultAudit = "/var/lib/agentbox-identity/audit.jsonl"

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", "", "runtime directory for sockets")
	polPath := fs.String("policy", "", "policy file")
	listen := fs.String("listen", "127.0.0.1:18180", "discovery listener (loopback only)")
	auditPath := fs.String("audit", defaultAudit, "audit log `F`; when full it moves to F.1, the next one to F.2, and so on")
	volatile := fs.Bool("volatile-audit", false, "allow an audit log under /run, which every boot clears")
	timeout := fs.Duration("approval-timeout", time.Minute, "how long a request waits for a human")
	_ = fs.Parse(args)
	if err := extraArgs(fs, 0); err != nil {
		return err
	}
	if *dir == "" || *polPath == "" {
		return errors.New("-dir and -policy are required")
	}
	if err := loopbackOnly(*listen); err != nil {
		return err
	}
	if err := outsideRun(*auditPath, *volatile); err != nil {
		return err
	}
	f, err := os.Open(*polPath)
	if err != nil {
		return err
	}
	pol, err := policy.Load(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	// Before the log and the listeners, so a second daemon on dir stops before it touches them.
	s, err := server.New(*dir)
	if err != nil {
		return err
	}
	// Last, after the log is closed: the next daemon on dir can't start while this one may still write to the log.
	defer s.Release()
	if err := os.MkdirAll(filepath.Dir(*auditPath), 0o700); err != nil {
		return fmt.Errorf("audit log %s: %w", *auditPath, err)
	}
	lg, err := audit.Open(*auditPath)
	if err != nil {
		return err
	}
	defer lg.Close()
	dl, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	// The bound address, not the flag: with port 0 only the listener knows the port services must fetch keys from.
	a, err := authority.New("http://" + dl.Addr().String())
	if err != nil {
		return err
	}
	s.Broker = &broker.Broker{Auth: a, Policy: pol, Approvals: approval.NewQueue(), Log: lg, ApprovalTimeout: *timeout}
	defer s.Close() // runs before lg.Close: the task sockets stop taking requests before the log closes
	cl, err := server.Listen(s.ControlPath())
	if err != nil {
		return err
	}
	ds := server.Discovery(a.DiscoveryHandler(), 5*time.Second, 64)
	go func() { _ = ds.Serve(dl) }()
	go func() {
		for range time.Tick(time.Second) {
			s.Sweep(time.Now())
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); cl.Close(); ds.Close() }()
	fmt.Fprintf(os.Stderr, "agentbox-identity: issuer %s, control %s, audit %s\n", a.Issuer, s.ControlPath(), *auditPath)
	return s.ServeControl(cl)
}

func runUpstream(args []string) error {
	fs := flag.NewFlagSet("upstream", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18182", "listener (loopback only)")
	issuer := fs.String("issuer", "http://127.0.0.1:18180", "issuer URL")
	name := fs.String("name", "notes", "service name; its audience is svc:NAME")
	_ = fs.Parse(args)
	if err := extraArgs(fs, 0); err != nil {
		return err
	}
	if err := loopbackOnly(*listen); err != nil {
		return err
	}
	svc := &upstream.Service{Name: *name, Issuer: *issuer, Keys: upstream.FetchKeys(&http.Client{Timeout: 5 * time.Second}, *issuer, time.Second), Now: time.Now}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "agentbox-identity: upstream %q on %s\n", *name, *listen)
	return (&http.Server{Handler: svc, ReadHeaderTimeout: 5 * time.Second}).Serve(l)
}

// outsideRun refuses an audit log under /run unless volatile is set. Every boot clears /run (on systemd hosts it is a
// tmpfs), and the new log that starts there verifies as intact, with nothing to show an older one existed.
func outsideRun(path string, volatile bool) error {
	if volatile {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for _, run := range []string{"/run", "/var/run"} {
		if strings.HasPrefix(abs+"/", run+"/") {
			return fmt.Errorf("audit log %s is under %s, which every boot clears: choose another -audit, or pass -volatile-audit", abs, run)
		}
	}
	return nil
}

func loopbackOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s: listeners must bind a loopback IP", addr)
	}
	return nil
}

// extraArgs refuses the arguments left in fs after the first n. Parsing stops at the first argument, so a flag after
// one is left unread among them.
func extraArgs(fs *flag.FlagSet, n int) error {
	if fs.NArg() > n {
		return fmt.Errorf("unexpected arguments %q", fs.Args()[n:])
	}
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func actor() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

func task(args []string) error {
	if len(args) == 0 {
		return errors.New("task create|list|revoke")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("task create", flag.ExitOnError)
		dir := fs.String("dir", "", "runtime directory")
		id := fs.String("id", "", "agentbox task id (task_<ULID>); default: a new one")
		ttl := fs.String("ttl", "5m", "token lifetime")
		var scopes multi
		fs.Var(&scopes, "scope", "scope to grant (repeat)")
		_ = fs.Parse(args[1:])
		if err := extraArgs(fs, 0); err != nil {
			return err
		}
		if *id == "" {
			*id = ids.NewTask()
		}
		return post(*dir, "/tasks", server.CreateReq{ID: *id, Scopes: scopes, TTL: *ttl, Actor: actor()})
	case "list":
		return control(args[1:], "GET", func(string) string { return "/tasks" }, nil)
	case "revoke":
		return control(args[1:], "POST", func(id string) string { return "/tasks/" + id + "/revoke" }, ids.ValidTask)
	}
	return fmt.Errorf("unknown task command %q", args[0])
}

// control runs a control command. A command that takes an id checks its form with valid; one that takes none passes
// nil. An id of another form could reach another route: deny 'ID/approve?' would approve ID. So it is refused, and
// escaped all the same.
func control(args []string, method string, path func(string) string, valid func(string) bool) error {
	fs := flag.NewFlagSet("control", flag.ExitOnError)
	dir := fs.String("dir", "", "runtime directory")
	_ = fs.Parse(args)
	n := 0
	if valid != nil {
		n = 1
	}
	if err := extraArgs(fs, n); err != nil {
		return err
	}
	id := fs.Arg(0)
	if valid != nil && id == "" {
		return errors.New("missing id")
	}
	if valid != nil && !valid(id) {
		return fmt.Errorf("bad id %q", id)
	}
	p := path(url.PathEscape(id))
	if method == "GET" {
		return do(*dir, method, p, nil)
	}
	return post(*dir, p, server.DecideReq{Actor: actor()})
}

func post(dir, path string, body any) error {
	b, _ := json.Marshal(body)
	return do(dir, "POST", path, b)
}

func do(dir, method, path string, body []byte) error {
	if dir == "" {
		return errors.New("-dir is required")
	}
	req, err := http.NewRequest(method, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := server.UnixClient(dir + "/svc.sock").Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Nothing of a reply that breaks off is printed, as in agent.
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("HTTP %d, reply cut off: %w", resp.StatusCode, err)
	}
	if _, err := os.Stdout.Write(out); err != nil { // task create's reply holds the only copy of the pass
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func agent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	sock := fs.String("socket", "", "the task's broker socket")
	_ = fs.Parse(args)
	if *sock == "" || fs.NArg() < 2 || fs.NArg() > 3 {
		return errors.New("agent -socket S METHOD PATH [BODY]")
	}
	var body io.Reader
	if fs.NArg() > 2 {
		body = strings.NewReader(fs.Arg(2))
	}
	req, err := http.NewRequest(fs.Arg(0), "http://broker"+fs.Arg(1), body)
	if err != nil {
		return err
	}
	if tok := os.Getenv("AGENTBOX_TASK_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := server.UnixClient(*sock).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Nothing of a reply that breaks off is printed: its start, such as "200 ", would pass a script's check.
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("HTTP %d, reply cut off: %w", resp.StatusCode, err)
	}
	if _, err := fmt.Printf("%d %s", resp.StatusCode, out); err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func auditCmd(args []string) error {
	if len(args) != 2 || args[0] != "verify" {
		return errors.New("audit verify FILE")
	}
	first, last, err := audit.VerifyFile(args[1])
	if err != nil {
		return err
	}
	if first > 1 {
		fmt.Printf("ok: records %d to %d, chain intact; the segments before %d are not here\n", first, last, first)
		return nil
	}
	fmt.Printf("ok: %d records, chain intact\n", last)
	return nil
}
