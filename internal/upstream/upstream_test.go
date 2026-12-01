package upstream

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dbabi/agentbox-identity/internal/jwt"
)

func TestScopeAndAudience(t *testing.T) {
	s, _ := jwt.NewSigner()
	now := time.Unix(1_800_000_000, 0)
	tok := func(aud, scope string) string {
		x, _ := s.Sign(jwt.Claims{Iss: "iss", Sub: "task:t1", Aud: aud, Exp: now.Unix() + 30, Jti: "j", Task: "t1", Scope: scope})
		return x
	}
	svc := &Service{Name: "notes", Issuer: "iss", Keys: func(bool) (jwt.KeySet, error) { return s.KeySet(), nil }, Now: func() time.Time { return now }}
	do := func(method, path, tk string) int {
		req := httptest.NewRequest(method, path, strings.NewReader("hi"))
		req.Header.Set("Authorization", "Bearer "+tk)
		w := httptest.NewRecorder()
		svc.ServeHTTP(w, req)
		return w.Code
	}
	cases := []struct {
		method, path, tok string
		want              int
	}{
		{"POST", "/notes", tok("svc:notes", "notes:write"), 201},
		{"GET", "/notes", tok("svc:notes", "notes:read"), 200},
		{"GET", "/notes", tok("svc:other", "notes:read"), 401},
		{"GET", "/notes", tok("agentbox-identity-broker", "notes:read"), 401},
		{"POST", "/notes", tok("svc:notes", "notes:read"), 403},
		{"PUT", "/notes", tok("svc:notes", "notes:write"), 403},
		{"GET", "/admin", tok("svc:notes", "notes:read"), 404},
		{"DELETE", "/notes/1", tok("svc:notes", "notes:admin"), 200},
		{"DELETE", "/notes/1", tok("svc:notes", "notes:admin"), 404},
		{"DELETE", "/notes/x", tok("svc:notes", "notes:admin"), 400},
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.tok); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.want)
		}
	}
}

// The service allows 1 s of clock skew: it takes an access token until 1 s past its exp, and no later.
func TestLeeway(t *testing.T) {
	s, _ := jwt.NewSigner()
	exp := time.Unix(1_800_000_030, 0)
	tok, _ := s.Sign(jwt.Claims{Iss: "iss", Sub: "task:t1", Aud: "svc:notes", Exp: exp.Unix(), Jti: "j", Task: "t1", Scope: "notes:read"})
	for at, want := range map[time.Duration]int{999 * time.Millisecond: 200, time.Second: 401} {
		svc := &Service{Name: "notes", Issuer: "iss", Keys: func(bool) (jwt.KeySet, error) { return s.KeySet(), nil }, Now: func() time.Time { return exp.Add(at) }}
		req := httptest.NewRequest("GET", "/notes", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		svc.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("at exp+%v: %d, want %d", at, w.Code, want)
		}
	}
}

// stubIssuer stands in for the daemon's discovery listener. It serves the JWKS of the signer in key and counts the
// fetches. With no signer, as before the daemon is up, it answers 503.
type stubIssuer struct {
	*httptest.Server
	key     atomic.Pointer[jwt.Signer]
	fetches atomic.Int32
}

func newIssuer(t *testing.T) *stubIssuer {
	i := &stubIssuer{}
	i.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.fetches.Add(1)
		if s := i.key.Load(); s != nil {
			_ = json.NewEncoder(w).Encode(s.KeySet().JWKS())
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(i.Close)
	return i
}

// start starts the daemon, or restarts it: each start makes a new key.
func (i *stubIssuer) start(t *testing.T) *jwt.Signer {
	s, err := jwt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	i.key.Store(s)
	return s
}

// A reply that isn't 200 is an error that names its status. A failed fetch keeps nothing, so a call once the issuer is
// up gets its keys. Within the interval, a refresh fetches nothing, and neither does a call after a failed fetch.
func TestFetchKeys(t *testing.T) {
	iss := newIssuer(t)
	keys := FetchKeys(iss.Client(), iss.URL, 0)
	if _, err := keys(false); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("before the daemon is up: %v", err)
	}
	first := iss.start(t)
	if ks, err := keys(false); err != nil || ks[first.Kid()] == nil {
		t.Fatalf("once it is up: %v %v", ks, err)
	}
	n := iss.fetches.Load()
	limited := FetchKeys(iss.Client(), iss.URL, time.Hour)
	if ks, err := limited(false); err != nil || ks[first.Kid()] == nil {
		t.Fatalf("the first fetch: %v %v", ks, err)
	}
	iss.start(t)
	if ks, err := limited(true); err != nil || ks[first.Kid()] == nil {
		t.Fatalf("a refresh within the interval: %v %v", ks, err)
	}
	iss.key.Store(nil)
	failed := FetchKeys(iss.Client(), iss.URL, time.Hour)
	for range 2 {
		if ks, err := failed(false); err == nil {
			t.Fatalf("with the issuer down: %v", ks)
		}
	}
	if got := iss.fetches.Load() - n; got != 2 {
		t.Fatalf("%d fetches, want 2: one by each Keys func", got)
	}
}

// The daemon makes a new key at each start. The service fetches the keys again for a token that names a key it lacks.
// So it takes the restarted daemon's tokens without a restart of its own, and no longer takes the old daemon's.
func TestKeysAfterIssuerRestart(t *testing.T) {
	iss := newIssuer(t)
	now := time.Unix(1_800_000_000, 0)
	svc := &Service{Name: "notes", Issuer: iss.URL, Keys: FetchKeys(iss.Client(), iss.URL, 0), Now: func() time.Time { return now }}
	get := func(s *jwt.Signer) string {
		tok, _ := s.Sign(jwt.Claims{Iss: iss.URL, Sub: "task:t1", Aud: "svc:notes", Exp: now.Unix() + 30, Jti: "j", Task: "t1", Scope: "notes:read"})
		r := httptest.NewRequest("GET", "/notes", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		svc.ServeHTTP(w, r)
		return fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String()))
	}
	first := iss.start(t)
	if got := get(first); !strings.HasPrefix(got, "200 ") {
		t.Fatalf("the first daemon's token: %s", got)
	}
	second := iss.start(t)
	if got := get(second); !strings.HasPrefix(got, "200 ") {
		t.Fatalf("the restarted daemon's token: %s", got)
	}
	if got := get(first); got != `401 {"error":"unknown_kid"}` {
		t.Fatalf("the first daemon's token after the restart: %s", got)
	}
}

// A task that stalls its request, in its body or in reading its reply, holds up no other task's request.
func TestStalledTaskHoldsUpNoOther(t *testing.T) {
	s, _ := jwt.NewSigner()
	now := time.Unix(1_800_000_000, 0)
	svc := &Service{Name: "notes", Issuer: "iss", Keys: func(bool) (jwt.KeySet, error) { return s.KeySet(), nil }, Now: func() time.Time { return now }}
	serve := func(w http.ResponseWriter, method, task, scope string, body io.Reader) {
		tok, _ := s.Sign(jwt.Claims{Iss: "iss", Sub: "task:" + task, Aud: "svc:notes", Exp: now.Unix() + 30, Jti: "j", Task: task, Scope: scope})
		r := httptest.NewRequest(method, "/notes", body)
		r.Header.Set("Authorization", "Bearer "+tok)
		svc.ServeHTTP(w, r)
	}
	for _, c := range []struct {
		name  string
		stall func(t *testing.T)
	}{
		{"body", func(t *testing.T) { // task W sends one byte of its body, then no more
			pr, pw := io.Pipe()
			t.Cleanup(func() { pw.Close() })
			go serve(httptest.NewRecorder(), "POST", "task_W", "notes:write", pr)
			_, _ = pw.Write([]byte("x")) // returns once W's request has read it
		}},
		{"reply", func(t *testing.T) { // task U reads one byte of its reply, then no more
			pr, pw := io.Pipe()
			t.Cleanup(func() { pr.Close() })
			go serve(pipeWriter{httptest.NewRecorder(), pw}, "GET", "task_U", "notes:read", nil)
			_, _ = pr.Read(make([]byte, 1)) // returns once U's request writes its reply
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.stall(t)
			got := make(chan int, 1)
			go func() {
				w := httptest.NewRecorder()
				serve(w, "GET", "task_R", "notes:read", nil)
				got <- w.Code
			}()
			select {
			case code := <-got:
				if code != http.StatusOK {
					t.Fatalf("task R's GET: %d", code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("task R's GET waits for the stalled task")
			}
		})
	}
}

// pipeWriter is a ResponseWriter whose client reads the reply from a pipe: a Write returns once the client has read it.
type pipeWriter struct {
	*httptest.ResponseRecorder
	pw *io.PipeWriter
}

func (p pipeWriter) Write(b []byte) (int, error) { return p.pw.Write(b) }
