// Package authority is the local OIDC issuer and the task registry. It mints one token per task (audience: the
// broker) and, per request, a short access token for one service (audience: that service). Its signing key is made at
// start and never written to disk, so a restart invalidates every token: there is no long-lived secret to steal.
package authority

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dbabi/agentbox-identity/internal/ids"
	"github.com/dbabi/agentbox-identity/internal/jwt"
	"github.com/dbabi/agentbox-identity/internal/policy"
)

// BrokerAudience is the aud of task tokens. Only the broker accepts them; no service does.
const BrokerAudience = "agentbox-identity-broker"

// ServiceAudience is the aud of access tokens for a service.
func ServiceAudience(service string) string { return "svc:" + service }

// Limits on lifetimes.
const (
	MinTaskTTL = time.Second
	MaxTaskTTL = time.Hour
	AccessTTL  = 30 * time.Second
	Leeway     = time.Second
	Retain     = time.Minute // how long an ended task stays in the registry; Prune then keeps only its id
)

// Task is one registered task.
type Task struct {
	ID      string    `json:"id"`
	Scopes  []string  `json:"scopes"`
	Jti     string    `json:"jti"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Revoked bool      `json:"revoked"`
}

// Authority holds the key and the tasks.
type Authority struct {
	Issuer string
	Now    func() time.Time

	signer  *jwt.Signer
	mu      sync.Mutex
	tasks   map[string]*entry // live, or ended less than Retain ago
	retired map[[26]byte]bool // the ULIDs of the tasks Prune dropped: 26 bytes each, not a whole entry
}

// entry is a registered task and its requests in progress.
type entry struct {
	Task
	end  time.Time      // when it expired, or was revoked if that came first
	busy sync.WaitGroup // the requests Enter let in
	in   atomic.Int32   // how many of them have not left; Prune keeps the entry until none is left
	ctx  context.Context
	cut  context.CancelFunc // ends ctx, and with it the context of every request Enter let in
}

// ulid is the form in which retired keeps a task id: its 26 ULID digits. Other strings can have the same form, so look
// up only a valid id, such as one CreateTask checked or one in a pass the issuer signed.
func ulid(id string) (k [26]byte) {
	copy(k[:], strings.TrimPrefix(id, "task_"))
	return k
}

// New makes an authority with a fresh key. issuer is the URL published in tokens and discovery.
func New(issuer string) (*Authority, error) {
	s, err := jwt.NewSigner()
	if err != nil {
		return nil, err
	}
	return &Authority{Issuer: issuer, Now: time.Now, signer: s, tasks: map[string]*entry{}, retired: map[[26]byte]bool{}}, nil
}

// KeySet is the public verification key set.
func (a *Authority) KeySet() jwt.KeySet { return a.signer.KeySet() }

// ValidTaskID reports whether id is an agentbox task id ("task_" and a ULID).
func ValidTaskID(id string) bool { return ids.ValidTask(id) }

// Errors from task operations.
var (
	ErrTaskID     = errors.New("bad task id")
	ErrTaskExists = errors.New("task exists")
	ErrNoTask     = errors.New("no_such_task")
	ErrRevoked    = errors.New("revoked")
	ErrSuperseded = errors.New("superseded_token")
)

func newJti() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CreateTask registers a task and mints its token. While the daemon runs, a task id is never reused, even after
// revoke, so an old token can never come back to life under a new grant. Discard frees the id of a failed create.
func (a *Authority) CreateTask(id string, scopes []string, ttl time.Duration) (string, Task, error) {
	if !ValidTaskID(id) {
		return "", Task{}, ErrTaskID
	}
	if ttl < MinTaskTTL || ttl > MaxTaskTTL {
		return "", Task{}, fmt.Errorf("ttl must be in [%v, %v]", MinTaskTTL, MaxTaskTTL)
	}
	seen := map[string]bool{}
	var clean []string
	for _, s := range scopes {
		if !policy.ValidScope(s) {
			return "", Task{}, fmt.Errorf("bad scope %q", s)
		}
		if !seen[s] {
			seen[s] = true
			clean = append(clean, s)
		}
	}
	sort.Strings(clean)
	now := a.Now()
	t := &entry{Task: Task{ID: id, Scopes: clean, Jti: newJti(), Created: now, Expires: now.Add(ttl)}, end: now.Add(ttl)}
	// The pass doesn't depend on the registry, so it is signed before the lock every request takes.
	tok, err := a.signer.Sign(jwt.Claims{
		Iss: a.Issuer, Sub: "task:" + id, Aud: BrokerAudience, Iat: now.Unix(), Nbf: now.Unix(),
		Exp: t.Expires.Unix(), Jti: t.Jti, Task: id, Scope: strings.Join(clean, " "),
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.tasks[id]; ok || a.retired[ulid(id)] {
		return "", Task{}, ErrTaskExists
	}
	if err != nil {
		return "", Task{}, err
	}
	if len(tok) > jwt.MaxLen {
		return "", Task{}, fmt.Errorf("too many scopes: the pass would be %d bytes, over the %d-byte limit", len(tok), jwt.MaxLen)
	}
	t.ctx, t.cut = context.WithCancel(context.Background())
	a.tasks[id] = t
	return tok, t.Task, nil
}

// Revoke marks a task revoked. Its token fails at the broker from the next check on, and Enter lets in no more of its
// requests. A task Prune dropped has ended already, so Revoke does nothing and returns nil.
func (a *Authority) Revoke(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.tasks[id]
	if !ok {
		if ValidTaskID(id) && a.retired[ulid(id)] {
			return nil
		}
		return ErrNoTask
	}
	t.Revoked = true
	if now := a.Now(); now.Before(t.end) {
		t.end = now
	}
	return nil
}

// Discard drops task id, whose create failed before its pass reached anyone, so the id can be created again. That pass
// can't come back to life: a new create of the id gets a new jti.
func (a *Authority) Discard(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tasks, id)
}

// Prune drops the tasks that ended over Retain before now from the registry, and keeps only their ids, so CreateTask
// still refuses them. A task keeps its entry while a request of it is in, since Wait and Drain need it.
func (a *Authority) Prune(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, t := range a.tasks {
		if now.Sub(t.end) > Retain && t.in.Load() == 0 {
			delete(a.tasks, id)
			a.retired[ulid(id)] = true
		}
	}
}

// Tasks lists the tasks in the registry, by id: the live ones, and those that ended less than Retain ago.
func (a *Authority) Tasks() []Task {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Task, 0, len(a.tasks))
	for _, t := range a.tasks {
		out = append(out, t.Task)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Authenticate verifies a task token and checks the task is live. The claims are safe to act on only when the error is
// nil. With an error they are still set if the signature holds, as for an expired pass, so the caller can log them.
func (a *Authority) Authenticate(tok string) (jwt.Claims, error) {
	c, err := jwt.Verify(tok, a.signer.KeySet(), jwt.Expect{Iss: a.Issuer, Aud: BrokerAudience, Now: a.Now(), Leeway: Leeway})
	if err != nil {
		return c, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return c, a.live(c)
}

// live checks that the token c names a registered task, not revoked, and is that task's token. The caller holds a.mu.
func (a *Authority) live(c jwt.Claims) error {
	t, ok := a.tasks[c.Task]
	switch {
	case !ok && a.retired[ulid(c.Task)]:
		return ErrRevoked // dropped after its revoke: an expired pass fails before this check
	case !ok:
		return ErrNoTask
	case t.Revoked:
		return ErrRevoked
	case t.Jti != c.Jti:
		return ErrSuperseded
	}
	return nil
}

// Enter lets in a request with the task token c if its task is still live, and fails as Authenticate does if not.
// The request goes on with the returned context, derived from ctx, which Drain ends. Until the request calls leave,
// Wait and Drain wait for it.
func (a *Authority) Enter(ctx context.Context, c jwt.Claims) (context.Context, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.live(c); err != nil {
		return nil, nil, err
	}
	t := a.tasks[c.Task]
	t.busy.Add(1)
	t.in.Add(1)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.ctx, cancel)
	return ctx, func() { stop(); cancel(); t.in.Add(-1); t.busy.Done() }, nil
}

// Wait waits up to d for the requests Enter let in for task id to leave. Call it after Revoke, so that Enter lets in
// no more.
func (a *Authority) Wait(id string, d time.Duration) {
	a.mu.Lock()
	t := a.tasks[id]
	a.mu.Unlock()
	if t == nil {
		return
	}
	left := make(chan struct{})
	go func() { t.busy.Wait(); close(left) }() // ends when they have left, at the latest on Drain
	select {
	case <-left:
	case <-time.After(d):
	}
}

// Drain ends the context of every request Enter let in for task id, and waits until they have all left. Call it after
// Revoke, so that Enter lets in no more.
func (a *Authority) Drain(id string) {
	a.mu.Lock()
	t := a.tasks[id]
	a.mu.Unlock()
	if t != nil {
		t.cut()
		t.busy.Wait()
	}
}

// MintAccess exchanges a verified task token for an access token to one service with one scope (RFC 8693 style: the
// broker is the actor). It never outlives the task token, and it refuses with jwt.ErrExpired from the task token's
// exp on. It refuses with ErrRevoked once the task is revoked, even for a token that was verified before.
func (a *Authority) MintAccess(task jwt.Claims, service, scope string) (string, error) {
	if !task.HasScope(scope) {
		return "", errors.New("scope not held")
	}
	now := a.Now()
	exp := now.Add(AccessTTL).Unix()
	if exp > task.Exp {
		exp = task.Exp
	}
	// Authenticate's leeway still accepts the task token in the second from its exp on. A token made then would have
	// exp == iat, and a service that allows no leeway would refuse it.
	if exp <= now.Unix() {
		return "", jwt.ErrExpired
	}
	a.mu.Lock()
	err := a.live(task)
	a.mu.Unlock()
	if err != nil {
		return "", err
	}
	return a.signer.Sign(jwt.Claims{
		Iss: a.Issuer, Sub: task.Sub, Aud: ServiceAudience(service), Iat: now.Unix(), Nbf: now.Unix(), Exp: exp,
		Jti: newJti(), Task: task.Task, Scope: scope, Act: &jwt.Actor{Sub: BrokerAudience},
	})
}

// DiscoveryHandler serves /.well-known/openid-configuration and /jwks.json, so services verify tokens with standard
// OIDC tooling.
func (a *Authority) DiscoveryHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                a.Issuer,
			"jwks_uri":                              a.Issuer + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"EdDSA"},
			"subject_types_supported":               []string{"public"},
			"response_types_supported":              []string{"id_token"},
			"grant_types_supported":                 []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
		})
	})
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.signer.KeySet().JWKS())
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
