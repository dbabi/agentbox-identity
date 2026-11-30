package authority

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/jwt"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newAuth(t *testing.T) (*Authority, *clock) {
	t.Helper()
	a, err := New("http://127.0.0.1:18180")
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Unix(1_800_000_000, 0)}
	a.Now = c.now
	return a, c
}

func TestCreateAuthenticate(t *testing.T) {
	a, _ := newAuth(t)
	tok, task, err := a.CreateTask("task_000000000000000000000000T1", []string{"notes:write", "notes:read", "notes:read"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(task.Scopes) != 2 || task.Scopes[0] != "notes:read" {
		t.Fatalf("scopes %v", task.Scopes)
	}
	c, err := a.Authenticate(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Task != "task_000000000000000000000000T1" || c.Sub != "task:task_000000000000000000000000T1" || c.Aud != BrokerAudience || c.Scope != "notes:read notes:write" {
		t.Fatalf("claims %+v", c)
	}
}

func TestCreateRejects(t *testing.T) {
	a, _ := newAuth(t)
	for _, tc := range []struct {
		id     string
		scopes []string
		ttl    time.Duration
	}{
		{"T1", nil, time.Minute},
		{"", nil, time.Minute},
		{"t/1", nil, time.Minute},
		{"task_000000000000000000000000T1", []string{"bad scope"}, time.Minute},
		{"task_000000000000000000000000T1", nil, 0},
		{"task_000000000000000000000000T1", nil, 2 * time.Hour},
	} {
		if _, _, err := a.CreateTask(tc.id, tc.scopes, tc.ttl); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	if _, _, err := a.CreateTask("task_000000000000000000000000T1", nil, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.CreateTask("task_000000000000000000000000T1", nil, time.Minute); !errors.Is(err, ErrTaskExists) {
		t.Fatalf("reuse: %v", err)
	}
	_ = a.Revoke("task_000000000000000000000000T1")
	if _, _, err := a.CreateTask("task_000000000000000000000000T1", nil, time.Minute); !errors.Is(err, ErrTaskExists) {
		t.Fatalf("reuse after revoke: %v", err)
	}
}

// The issuer must never hand out a pass that its own Authenticate refuses as too long.
func TestCreateRefusesOverlongPass(t *testing.T) {
	a, _ := newAuth(t)
	var scopes []string
	for i := range 100 {
		scopes = append(scopes, fmt.Sprintf("s%02d:%s", i, strings.Repeat("x", 60))) // 64 bytes, the longest scope
		tok, _, err := a.CreateTask(fmt.Sprintf("task_%026d", i), scopes, time.Minute)
		if err != nil {
			if i == 0 {
				t.Fatal(err)
			}
			continue
		}
		if i == 99 {
			t.Fatalf("100 scopes: issued a %d-byte pass", len(tok))
		}
		if _, err := a.Authenticate(tok); err != nil {
			t.Fatalf("%d scopes: issued a %d-byte pass that Authenticate refuses: %v", i+1, len(tok), err)
		}
	}
}

func TestExpiryAndRevoke(t *testing.T) {
	a, c := newAuth(t)
	tok, _, _ := a.CreateTask("task_000000000000000000000000T1", []string{"s"}, 10*time.Second)
	c.t = c.t.Add(10*time.Second + Leeway)
	if _, err := a.Authenticate(tok); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	tok2, _, _ := a.CreateTask("task_000000000000000000000000T2", []string{"s"}, time.Minute)
	if err := a.Revoke("task_000000000000000000000000T2"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(tok2); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if err := a.Revoke("nope"); !errors.Is(err, ErrNoTask) {
		t.Fatal(err)
	}
	if got := a.Tasks(); len(got) != 2 || !got[1].Revoked {
		t.Fatalf("tasks %+v", got)
	}
}

func TestOtherIssuerRejected(t *testing.T) {
	a, _ := newAuth(t)
	b, _ := newAuth(t)
	tok, _, _ := b.CreateTask("task_000000000000000000000000T1", []string{"s"}, time.Minute)
	_, _, _ = a.CreateTask("task_000000000000000000000000T1", []string{"s"}, time.Minute)
	if _, err := a.Authenticate(tok); !errors.Is(err, jwt.ErrKid) {
		t.Fatalf("got %v", err)
	}
}

func TestMintAccess(t *testing.T) {
	a, c := newAuth(t)
	tok, _, _ := a.CreateTask("task_000000000000000000000000T1", []string{"notes:read"}, 10*time.Second)
	claims, _ := a.Authenticate(tok)
	if _, err := a.MintAccess(claims, "notes", "notes:write"); err == nil {
		t.Fatal("minted a scope the task lacks")
	}
	at, err := a.MintAccess(claims, "notes", "notes:read")
	if err != nil {
		t.Fatal(err)
	}
	ac, err := jwt.Verify(at, a.KeySet(), jwt.Expect{Iss: a.Issuer, Aud: "svc:notes", Now: c.t})
	if err != nil {
		t.Fatal(err)
	}
	// Capped at the task's own expiry (10 s), not AccessTTL (30 s).
	if ac.Exp != claims.Exp || ac.Task != "task_000000000000000000000000T1" || ac.Act == nil || ac.Act.Sub != BrokerAudience || ac.Jti == claims.Jti {
		t.Fatalf("access claims %+v", ac)
	}
	// An access token is not a task token: the broker refuses it.
	if _, err := a.Authenticate(at); !errors.Is(err, jwt.ErrAud) {
		t.Fatalf("access token at broker: %v", err)
	}
	// And a task token is not an access token: a service refuses it.
	if _, err := jwt.Verify(tok, a.KeySet(), jwt.Expect{Iss: a.Issuer, Aud: "svc:notes", Now: c.t}); !errors.Is(err, jwt.ErrAud) {
		t.Fatalf("task token at service: %v", err)
	}
	// In the second from the pass's exp on, Authenticate still accepts it (leeway), but an access token would get
	// exp == iat: expired the moment it is made.
	c.t = time.Unix(claims.Exp, 500_000_000)
	if _, err := a.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	if at, err := a.MintAccess(claims, "notes", "notes:read"); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("minted %q in the pass's last second: %v", at, err)
	}
}

func TestDiscovery(t *testing.T) {
	a, c := newAuth(t)
	srv := httptest.NewServer(a.DiscoveryHandler())
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&d)
	resp.Body.Close()
	if d["issuer"] != a.Issuer || d["jwks_uri"] != a.Issuer+"/jwks.json" {
		t.Fatalf("discovery %v", d)
	}
	resp, err = srv.Client().Get(srv.URL + "/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ks, err := jwt.ParseJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, _ := a.CreateTask("task_000000000000000000000000T1", nil, time.Minute)
	if _, err := jwt.Verify(tok, ks, jwt.Expect{Iss: a.Issuer, Aud: BrokerAudience, Now: c.t}); err != nil {
		t.Fatal(err)
	}
}
