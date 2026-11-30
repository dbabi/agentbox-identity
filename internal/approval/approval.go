// Package approval parks requests that need a human. A parked request waits until someone approves or denies it, its
// task is revoked, or its context ends.
package approval

import (
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"sort"
	"sync"
	"time"
)

// MaxPerTask is how many places a task has for requests that wait for approval.
const MaxPerTask = 10

// maxGone is how many requests the queue remembers once they stopped waiting with no decision, so that a late decision
// gets the reason.
const maxGone = 1 << 10

// idForm is the form of the ids Park makes: rand.Text's base32 letters and digits, 26 of them, or more in a later Go.
var idForm = regexp.MustCompile(`^[A-Z2-7]{26,}$`)

// ValidID reports whether id has the form of the ids Park makes.
func ValidID(id string) bool { return idForm.MatchString(id) }

// Request describes what is waiting, for the human who decides.
type Request struct {
	ID      string    `json:"id"`
	Task    string    `json:"task"`
	Service string    `json:"service"`
	Method  string    `json:"method"`
	Path    string    `json:"path"` // as sent to the service: escaped, with the query
	Scope   string    `json:"scope"`
	Created time.Time `json:"created"`
}

type pending struct {
	Request
	seq uint64
	ch  chan bool // gets exactly one decision
}

// Queue holds the parked requests.
type Queue struct {
	mu      sync.Mutex
	next    uint64
	m       map[string]*pending
	held    map[string]int   // per task, the places Reserve gave out that are not given back yet
	gone    map[string]error // the last maxGone requests that stopped waiting with no decision, and why
	goneIDs []string         // gone's keys, oldest first
	denied  map[string]int   // per task DenyTask ran for, until Forget: how many of its requests Park denied since
	now     func() time.Time
}

// NewQueue makes an empty queue.
func NewQueue() *Queue {
	return &Queue{m: map[string]*pending{}, held: map[string]int{}, gone: map[string]error{}, denied: map[string]int{}, now: time.Now}
}

// Outcomes of Reserve and of the wait, logged as the reason.
var (
	ErrDenied    = errors.New("approval_denied")
	ErrTimeout   = errors.New("approval_timeout")   // the wait's deadline passed
	ErrCancelled = errors.New("approval_cancelled") // the wait's context was cancelled, as when the agent hangs up
	ErrLimit     = errors.New("approval_limit")     // the task holds all its places already
	ErrUnknown   = errors.New("no such approval")
)

// Reserve takes one of task's MaxPerTask places and returns the function that gives it back. It refuses with ErrLimit
// when task holds them all, so one task can't bury the requests of others in the list. A request holds its place from
// before its body is read until its wait ends: a request whose body is still on its way holds a connection too.
func (q *Queue) Reserve(task string) (func(), error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.held[task] >= MaxPerTask {
		return nil, ErrLimit
	}
	q.held[task]++
	return func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if q.held[task]--; q.held[task] == 0 {
			delete(q.held, task)
		}
	}, nil
}

// Park registers r, which holds a place from Reserve, and returns its id plus a wait function. Splitting the two lets
// the caller log the id before blocking. Ids are random: the daemon makes a new queue at each start, and a counter
// would name a request after a restart with an id the owner saw before it.
func (q *Queue) Park(r Request) (string, func(ctx context.Context) error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.next++
	r.ID = rand.Text()
	r.Created = q.now()
	p := &pending{Request: r, seq: q.next, ch: make(chan bool, 1)}
	if n, ok := q.denied[r.Task]; ok {
		q.denied[r.Task] = n + 1
		p.ch <- false // the request passed its token check before its task was revoked
	} else {
		q.m[r.ID] = p
	}
	return r.ID, func(ctx context.Context) error {
		var ok bool
		select {
		case ok = <-p.ch:
		case <-ctx.Done():
			if why := q.leave(p, ctx.Err()); why != nil {
				return why
			}
			ok = <-p.ch // decided as the context ended, as when a revoke denies the request, then cuts it off
		}
		if !ok {
			return ErrDenied
		}
		return nil
	}
}

// leave takes p out of the queue once its wait's context has ended with err, and returns why: ErrTimeout or
// ErrCancelled. A decision from then on gets the same reason. leave returns nil if p was decided first: Decide and
// DenyTask take p out under q.mu too, and send the decision before they unlock it.
func (q *Queue) leave(p *pending, err error) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.m[p.ID] != p {
		return nil
	}
	why := ErrCancelled
	if errors.Is(err, context.DeadlineExceeded) {
		why = ErrTimeout
	}
	delete(q.m, p.ID)
	q.gone[p.ID] = why
	q.goneIDs = append(q.goneIDs, p.ID)
	if len(q.goneIDs) > maxGone {
		delete(q.gone, q.goneIDs[0])
		q.goneIDs = q.goneIDs[1:]
	}
	return why
}

// Decide approves or denies one parked request. The request leaves the queue at once, so a second decision fails. If
// log is not nil, it records the decision before the request hears of it; if log fails, the request stays parked. A
// request that stopped waiting first gets no decision: Decide returns why, ErrTimeout or ErrCancelled, and does not
// call log.
func (q *Queue) Decide(id string, ok bool, log func(Request) error) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	p, found := q.m[id]
	if !found {
		if why := q.gone[id]; why != nil {
			return Request{}, why
		}
		return Request{}, ErrUnknown
	}
	if log != nil {
		if err := log(p.Request); err != nil {
			return Request{}, err
		}
	}
	delete(q.m, id)
	p.ch <- ok
	return p.Request, nil
}

// DenyTask denies every parked request of task, and returns how many there were. Until Forget, a request of task that
// parks later is denied at once, and never listed.
func (q *Queue) DenyTask(task string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.denied[task]; !ok { // two revokes of task can overlap: the second keeps the first's count
		q.denied[task] = 0
	}
	n := 0
	for id, p := range q.m {
		if p.Task == task {
			delete(q.m, id)
			p.ch <- false
			n++
		}
	}
	return n
}

// Forget ends what DenyTask started for task, and returns how many of its requests were denied as they parked. Call it
// once no request of task can park any more.
func (q *Queue) Forget(task string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := q.denied[task]
	delete(q.denied, task)
	return n
}

// List returns the parked requests, oldest first.
func (q *Queue) List() []Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	ps := make([]*pending, 0, len(q.m))
	for _, p := range q.m {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].seq < ps[j].seq })
	out := make([]Request, len(ps))
	for i, p := range ps {
		out[i] = p.Request
	}
	return out
}
