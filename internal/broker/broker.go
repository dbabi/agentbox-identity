// Package broker is the only path from an agent to a private service. For every request it verifies the task token,
// checks the token belongs to the socket it came in on, matches a policy rule, checks the scope, waits for a human if
// the rule says so, logs the decision, and only then forwards the request with a fresh access token for that one
// service and scope. The agent never holds a token any service accepts.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
)

// MaxBody caps request bodies the broker forwards.
const MaxBody = 1 << 20

// Broker holds what every request needs.
type Broker struct {
	Auth            *authority.Authority
	Policy          *policy.Policy
	Approvals       *approval.Queue
	Log             *audit.Log
	ApprovalTimeout time.Duration
	Transport       http.RoundTripper // nil means http.DefaultTransport
}

type denial struct {
	status int
	reason string
}

func deny(status int, reason string) *denial { return &denial{status, reason} }

// Handler serves agents on the socket of task bound. Tokens of any other task are refused there, so a token copied
// out of one sandbox is useless from another.
func (b *Broker) Handler(bound string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.serve(w, r, bound) })
}

func (b *Broker) serve(w http.ResponseWriter, r *http.Request, bound string) {
	start := time.Now()
	ev := audit.Event{Type: "access", Method: r.Method, Path: r.URL.Path, Task: bound, Socket: bound}
	fail := func(d *denial) {
		ev.Decision, ev.Reason, ev.Status, ev.DurUS = "deny", d.reason, d.status, time.Since(start).Microseconds()
		_ = b.Log.Write(ev) // the request is already refused; a log failure can't make it less safe
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(d.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": d.reason})
	}

	tok, ok := bearer(r)
	if !ok {
		fail(deny(http.StatusUnauthorized, "no_token"))
		return
	}
	claims, err := b.Auth.Authenticate(tok)
	if claims.Task != "" {
		ev.Task, ev.Jti = claims.Task, claims.Jti
	}
	if err != nil {
		fail(deny(http.StatusUnauthorized, err.Error()))
		return
	}
	if bound != "" && claims.Task != bound {
		fail(deny(http.StatusForbidden, "wrong_socket"))
		return
	}
	p, err := policy.CleanPath(r.URL)
	if err != nil {
		fail(deny(http.StatusBadRequest, err.Error()))
		return
	}
	svc, rest, ok := splitService(p)
	ev.Service, ev.Path = svc, rest
	base, known := b.Policy.URL(svc)
	if !ok || !known {
		fail(deny(http.StatusNotFound, "unknown_service"))
		return
	}
	rule, ok := b.Policy.Match(svc, r.Method, rest)
	if !ok {
		fail(deny(http.StatusForbidden, "no_rule"))
		return
	}
	ev.Scope = rule.Scope
	if !claims.HasScope(rule.Scope) {
		fail(deny(http.StatusForbidden, "out_of_scope"))
		return
	}
	if rule.Approve {
		if d := b.waitApproval(r.Context(), ev); d != nil {
			fail(d)
			return
		}
		// The wait can be long: the task may have been revoked or expired meanwhile.
		if _, err := b.Auth.Authenticate(tok); err != nil {
			fail(deny(http.StatusUnauthorized, err.Error()))
			return
		}
	}
	at, err := b.Auth.MintAccess(claims, svc, rule.Scope)
	if errors.Is(err, jwt.ErrExpired) {
		fail(deny(http.StatusUnauthorized, err.Error()))
		return
	}
	if err != nil {
		fail(deny(http.StatusInternalServerError, "mint_failed"))
		return
	}
	ev.Decision = "allow"
	if err := b.Log.Write(ev); err != nil {
		// Fail closed: an access we can't log doesn't happen.
		fail(deny(http.StatusServiceUnavailable, "audit_unavailable"))
		return
	}

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path, pr.Out.URL.RawPath = rest, ""
			pr.SetURL(base)
			pr.Out.Header.Set("Authorization", "Bearer "+at)
			pr.Out.Header.Del("Cookie")
		},
		Transport: b.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	r.Body = http.MaxBytesReader(sw, r.Body, MaxBody)
	rp.ServeHTTP(sw, r)
	_ = b.Log.Write(audit.Event{Type: "access_done", Task: ev.Task, Socket: bound, Jti: ev.Jti, Service: svc, Method: r.Method, Path: rest, Status: sw.status, DurUS: time.Since(start).Microseconds()})
}

func (b *Broker) waitApproval(ctx context.Context, ev audit.Event) *denial {
	id, wait := b.Approvals.Park(approval.Request{Task: ev.Task, Service: ev.Service, Method: ev.Method, Path: ev.Path, Scope: ev.Scope})
	wev := ev
	wev.Type, wev.Approval = "approval_wait", id
	if err := b.Log.Write(wev); err != nil {
		_, _ = b.Approvals.Decide(id, false) // drop our own entry
		return deny(http.StatusServiceUnavailable, "audit_unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, b.ApprovalTimeout)
	defer cancel()
	if err := wait(ctx); err != nil {
		reason := approval.ErrDenied.Error()
		if errors.Is(err, approval.ErrTimeout) {
			reason = approval.ErrTimeout.Error()
		}
		return deny(http.StatusForbidden, reason)
	}
	return nil
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	return tok, ok && tok != ""
}

// splitService turns "/svc/notes/notes/1" into ("notes", "/notes/1").
func splitService(p string) (string, string, bool) {
	rest, ok := strings.CutPrefix(p, "/svc/")
	if !ok {
		return "", p, false
	}
	svc, tail, _ := strings.Cut(rest, "/")
	if svc == "" {
		return "", p, false
	}
	return svc, "/" + tail, true
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
