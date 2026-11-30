// Package upstream is a stand-in private service ("notes"). It trusts nothing but access tokens from the issuer with
// its own audience, and checks the scope itself too, so a broker bug alone can't widen access.
package upstream

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dbabi/agentbox-identity/internal/jwt"
)

// Service is the notes service.
type Service struct {
	Name   string // audience is "svc:"+Name
	Issuer string
	Keys   func() (jwt.KeySet, error)
	Now    func() time.Time

	mu    sync.Mutex
	notes []Note
}

// Note is one stored note, tagged with the task that wrote it.
type Note struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
	Task string `json:"task"`
}

// FetchKeys returns a Keys func that reads the issuer's JWKS once and caches it. Fine for a stand-in.
func FetchKeys(c *http.Client, issuer string) func() (jwt.KeySet, error) {
	var once sync.Once
	var ks jwt.KeySet
	var err error
	return func() (jwt.KeySet, error) {
		once.Do(func() {
			var resp *http.Response
			resp, err = c.Get(issuer + "/jwks.json")
			if err != nil {
				return
			}
			defer resp.Body.Close()
			b, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			if rerr != nil {
				err = rerr
				return
			}
			ks, err = jwt.ParseJWKS(b)
		})
		return ks, err
	}
}

func scopeFor(method string) string {
	switch method {
	case http.MethodGet:
		return "notes:read"
	case http.MethodPost:
		return "notes:write"
	case http.MethodDelete:
		return "notes:admin"
	}
	return ""
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	ks, err := s.Keys()
	if err != nil {
		reply(http.StatusServiceUnavailable, map[string]string{"error": "no_keys"})
		return
	}
	c, err := jwt.Verify(tok, ks, jwt.Expect{Iss: s.Issuer, Aud: "svc:" + s.Name, Now: s.Now(), Leeway: time.Second})
	if err != nil {
		reply(http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	need := scopeFor(r.Method)
	if need == "" || !c.HasScope(need) {
		reply(http.StatusForbidden, map[string]string{"error": "out_of_scope"})
		return
	}
	if r.URL.Path != "/notes" && !strings.HasPrefix(r.URL.Path, "/notes/") {
		reply(http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		reply(http.StatusOK, map[string]any{"task": c.Task, "notes": append([]Note{}, s.notes...)})
	case http.MethodPost:
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		n := Note{ID: len(s.notes) + 1, Text: string(b), Task: c.Task}
		s.notes = append(s.notes, n)
		reply(http.StatusCreated, n)
	case http.MethodDelete:
		var id int
		if _, err := fmt.Sscanf(r.URL.Path, "/notes/%d", &id); err != nil {
			reply(http.StatusBadRequest, map[string]string{"error": "bad_id"})
			return
		}
		for i, n := range s.notes {
			if n.ID == id {
				s.notes = append(s.notes[:i], s.notes[i+1:]...)
				reply(http.StatusOK, map[string]any{"deleted": id, "task": c.Task})
				return
			}
		}
		reply(http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}
