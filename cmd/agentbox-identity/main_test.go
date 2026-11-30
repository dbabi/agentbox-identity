package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/server"
)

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
