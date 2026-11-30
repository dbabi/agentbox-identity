// Package upstream is a stand-in private service ("notes"). It trusts nothing but access tokens from the issuer with
// its own audience, and checks the scope itself too, so a broker bug alone can't widen access.
package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dbabi/agentbox-identity/internal/jwt"
)

// Service is the notes service.
type Service struct {
	Name   string // audience is "svc:"+Name
	Issuer string
	Keys   func(refresh bool) (jwt.KeySet, error) // refresh: a token names a key the set lacks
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

// FetchKeys returns a Keys func that fetches the issuer's JWKS and keeps the set. A refresh fetches it again, since the
// issuer makes a new key at each start, and so does any call while no fetch has worked: a failed fetch is not kept. It
// fetches at most once per interval, failed fetches included, so neither tokens with made-up kids nor requests while
// the issuer is down can flood the issuer. A call that needs no fetch never waits for one.
func FetchKeys(c *http.Client, issuer string, interval time.Duration) func(refresh bool) (jwt.KeySet, error) {
	var ks atomic.Pointer[jwt.KeySet]
	var mu sync.Mutex // held through a fetch; guards last
	var last time.Time
	return func(refresh bool) (jwt.KeySet, error) {
		if p := ks.Load(); p != nil && !refresh {
			return *p, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) >= interval {
			fresh, err := fetchJWKS(c, issuer)
			last = time.Now() // from the end, so calls that waited for a slow fetch don't each start another
			if err != nil {
				return nil, err
			}
			ks.Store(&fresh)
		}
		if p := ks.Load(); p != nil {
			return *p, nil
		}
		return nil, errors.New("no keys: the last fetch failed")
	}
}

func fetchJWKS(c *http.Client, issuer string) (jwt.KeySet, error) {
	resp, err := c.Get(issuer + "/jwks.json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	return jwt.ParseJWKS(b)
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
	ks, err := s.Keys(false)
	if err != nil {
		reply(http.StatusServiceUnavailable, map[string]string{"error": "no_keys"})
		return
	}
	want := jwt.Expect{Iss: s.Issuer, Aud: "svc:" + s.Name, Now: s.Now(), Leeway: time.Second}
	c, err := jwt.Verify(tok, ks, want)
	if errors.Is(err, jwt.ErrKid) { // the issuer may have restarted since the set was fetched
		if fresh, kerr := s.Keys(true); kerr == nil {
			c, err = jwt.Verify(tok, fresh, want)
		}
	}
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
	// The broker passes on the agent's pace, in the body and in the reply. So the body is read before the lock and the
	// reply written after it: a slow agent holds up no other task.
	var body []byte
	if r.Method == http.MethodPost {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 4096))
	}
	reply(s.apply(r.Method, r.URL.Path, c.Task, body))
}

// apply runs one request on the notes, under s.mu, and returns its reply.
func (s *Service) apply(method, path, task string, body []byte) (int, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch method {
	case http.MethodGet:
		return http.StatusOK, map[string]any{"task": task, "notes": append([]Note{}, s.notes...)}
	case http.MethodPost:
		n := Note{ID: len(s.notes) + 1, Text: string(body), Task: task}
		s.notes = append(s.notes, n)
		return http.StatusCreated, n
	case http.MethodDelete:
		var id int
		if _, err := fmt.Sscanf(path, "/notes/%d", &id); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_id"}
		}
		for i, n := range s.notes {
			if n.ID == id {
				s.notes = append(s.notes[:i], s.notes[i+1:]...)
				return http.StatusOK, map[string]any{"deleted": id, "task": task}
			}
		}
	}
	return http.StatusNotFound, map[string]string{"error": "not_found"}
}
