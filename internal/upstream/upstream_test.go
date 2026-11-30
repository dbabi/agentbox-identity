package upstream

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	svc := &Service{Name: "notes", Issuer: "iss", Keys: func() (jwt.KeySet, error) { return s.KeySet(), nil }, Now: func() time.Time { return now }}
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

func TestFetchKeys(t *testing.T) {
	s, _ := jwt.NewSigner()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(s.KeySet().JWKS())
	}))
	defer srv.Close()
	ks, err := FetchKeys(srv.Client(), srv.URL)()
	if err != nil || ks[s.Kid()] == nil {
		t.Fatalf("%v %v", ks, err)
	}
}
