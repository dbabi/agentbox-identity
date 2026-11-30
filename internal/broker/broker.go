// Package broker is the only path from an agent to a private service. For every request it checks its socket's rate
// limit, verifies the task token, checks the token belongs to the socket it came in on, matches a policy rule, checks
// the scope, waits for a human if the rule says so, logs the decision, and only then forwards the request with a fresh
// access token for that one service and scope. The agent never holds a token any service accepts.
package broker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
)

// MaxBody caps request bodies the broker forwards.
const MaxBody = 1 << 20

// The default rate limit of a task socket: a burst of DefaultBurst requests, then DefaultRate a second.
const (
	DefaultBurst = 20
	DefaultRate  = 10
)

// Broker holds what every request needs.
type Broker struct {
	Auth            *authority.Authority
	Policy          *policy.Policy
	Approvals       *approval.Queue
	Log             *audit.Log
	ApprovalTimeout time.Duration
	Transport       http.RoundTripper // nil means http.DefaultTransport
	Burst           int               // 0 means DefaultBurst
	Rate            float64           // requests a second; 0 means DefaultRate
}

type denial struct {
	status int
	reason string
}

func deny(status int, reason string) *denial { return &denial{status, reason} }

func (d *denial) send(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(d.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": d.reason})
}

// Handler serves agents on the socket of task bound. Tokens of any other task are refused there, so a token copied
// out of one sandbox is useless from another. Each handler has its own rate limit, so each task socket does.
func (b *Broker) Handler(bound string) http.Handler {
	burst := float64(cmp.Or(b.Burst, DefaultBurst))
	lim := &bucket{tokens: burst, burst: burst, rate: cmp.Or(b.Rate, DefaultRate), last: time.Now()}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.serve(w, r, bound, lim) })
}

func (b *Broker) serve(w http.ResponseWriter, r *http.Request, bound string, lim *bucket) {
	start := time.Now()
	ev := audit.Event{Type: "access", Method: r.Method, Path: r.RequestURI, Socket: bound}
	fail := func(d *denial) {
		ev.Decision, ev.Reason, ev.Status, ev.DurUS = "deny", d.reason, d.status, time.Since(start).Microseconds()
		_ = b.Log.Write(ev) // the request is already refused; a log failure can't make it less safe
		d.send(w)
	}

	// Every request leaves a record, even one with no token, so the limit comes first. Only the first refusal in a
	// row is logged: a record for each would let a flood grow the log at the rate the socket answers.
	if ok, first := lim.take(); !ok {
		if d := deny(http.StatusTooManyRequests, "rate_limited"); first {
			fail(d)
		} else {
			d.send(w)
		}
		return
	}
	tok, ok := bearer(r)
	if !ok {
		fail(deny(http.StatusUnauthorized, "no_token"))
		return
	}
	claims, err := b.Auth.Authenticate(tok)
	// A valid signature names the token's task, even on an expired pass or an access token. Without one, the record
	// names no task: a forged token must not put a task's name in the log.
	ev.Task, ev.Jti = claims.Task, claims.Jti
	if err != nil {
		fail(deny(http.StatusUnauthorized, err.Error()))
		return
	}
	if bound != "" && claims.Task != bound {
		fail(deny(http.StatusForbidden, "wrong_socket"))
		return
	}
	// A revoke of the task waits until the request is done, and ends this context if it takes too long. So the broker
	// sends nothing of the request after the revoke returns, and none of its records comes after task_revoke.
	ctx, leave, err := b.Auth.Enter(r.Context(), claims)
	if err != nil {
		fail(deny(http.StatusUnauthorized, err.Error()))
		return
	}
	defer leave()
	r = r.WithContext(ctx)
	p, err := policy.CleanPath(r.URL)
	// The approval and the records show the query as sent. A byte outside ASCII could be invisible in them, or pass for
	// another letter, so it is refused, as it is in a path.
	if strings.ContainsFunc(r.URL.RawQuery, func(c rune) bool { return c > unicode.MaxASCII }) {
		err = policy.ErrPath
	}
	if err != nil {
		fail(deny(http.StatusBadRequest, err.Error()))
		return
	}
	svc, rest, ok := splitService(p)
	// out is the target the service gets after its base URL. The records and the approval show it, and the proxy sends
	// it. Rewrite sets it after ReverseProxy has dropped query parameters that don't parse, so out drops them itself.
	out := &url.URL{Path: rest, RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery}
	if q, err := url.ParseQuery(out.RawQuery); err != nil {
		out.RawQuery = q.Encode()
	}
	ev.Service, ev.Path = svc, out.RequestURI()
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
		if d := b.waitApproval(w, r, ev); d != nil {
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
	if errors.Is(err, jwt.ErrExpired) || errors.Is(err, authority.ErrRevoked) {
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
			*pr.Out.URL = *out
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
	// When a response breaks off (the service cuts it short, or the agent's connection closes, as on revoke), the proxy
	// panics with http.ErrAbortHandler. So the outcome is logged on the way out, marked cut.
	cut := true
	defer func() {
		done := audit.Event{Type: "access_done", Task: ev.Task, Socket: bound, Jti: ev.Jti, Service: svc, Method: r.Method, Path: ev.Path, Status: sw.status, DurUS: time.Since(start).Microseconds()}
		if cut {
			done.Reason = "response_cut"
		}
		_ = b.Log.Write(done)
	}()
	rp.ServeHTTP(sw, r)
	cut = false
}

// waitApproval reads the request's body, then parks the request until a human decides. One deadline, ApprovalTimeout
// away, ends both. The request holds one of its task's places from before the read until the wait ends.
func (b *Broker) waitApproval(w http.ResponseWriter, r *http.Request, ev audit.Event) *denial {
	deadline := time.Now().Add(b.ApprovalTimeout)
	// Go's HTTP server notices that the agent has hung up only once the body is read to its end. So the body is read
	// before the request parks, and a parked request whose agent leaves stops waiting. Every read of the body ends at
	// the deadline, the server's too: before it answers a refused request, it reads what is left of the body. Without a
	// body, the server watches for a hang-up from the start, and a deadline would end the request.
	rc, hasBody := http.NewResponseController(w), r.Body != http.NoBody
	if hasBody {
		_ = rc.SetReadDeadline(deadline) // a test's ResponseRecorder has no connection
	}
	release, err := b.Approvals.Reserve(ev.Task)
	if err != nil {
		return deny(http.StatusTooManyRequests, err.Error()) // approval_limit
	}
	defer release()
	if hasBody {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if err != nil {
			return deny(http.StatusBadRequest, "bad_body")
		}
		_ = rc.SetReadDeadline(time.Time{}) // the server reads on, to see a hang-up
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	id, wait := b.Approvals.Park(approval.Request{Task: ev.Task, Service: ev.Service, Method: ev.Method, Path: ev.Path, Scope: ev.Scope})
	wev := ev
	wev.Type, wev.Approval = "approval_wait", id
	if err := b.Log.Write(wev); err != nil {
		_, _ = b.Approvals.Decide(id, false, nil) // drop our own entry
		return deny(http.StatusServiceUnavailable, "audit_unavailable")
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if err := wait(ctx); err != nil {
		return deny(http.StatusForbidden, err.Error()) // approval_denied, approval_timeout or approval_cancelled
	}
	return nil
}

// bearer takes the pass from the Authorization header. The scheme is case-insensitive, and one or more spaces follow
// it (RFC 9110 11.1, RFC 6750 2.1).
func bearer(r *http.Request) (string, bool) {
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	tok = strings.TrimLeft(tok, " ")
	return tok, strings.EqualFold(scheme, "Bearer") && tok != ""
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

// bucket is a token bucket: it holds up to burst requests and refills at rate a second.
type bucket struct {
	mu                  sync.Mutex
	tokens, burst, rate float64
	last                time.Time
	refused             bool // the last request was refused
}

// take spends a token. It reports whether the request may go on and, if not, whether the one before went on.
func (k *bucket) take() (ok, first bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	k.tokens = min(k.burst, k.tokens+now.Sub(k.last).Seconds()*k.rate)
	k.last = now
	if k.tokens >= 1 {
		k.tokens, k.refused = k.tokens-1, false
		return true, false
	}
	first, k.refused = !k.refused, true
	return false, first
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
