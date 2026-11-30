// Package approval parks requests that need a human. A parked request waits until someone approves or denies it, its
// task is revoked, or its context ends.
package approval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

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
	mu   sync.Mutex
	next uint64
	m    map[string]*pending
	now  func() time.Time
}

// NewQueue makes an empty queue.
func NewQueue() *Queue { return &Queue{m: map[string]*pending{}, now: time.Now} }

// Outcomes of Wait, logged as the reason.
var (
	ErrDenied  = errors.New("approval_denied")
	ErrTimeout = errors.New("approval_timeout")
	ErrUnknown = errors.New("no such approval")
)

// Park registers r and returns its id plus a wait function. Splitting the two lets the caller log the id before blocking.
func (q *Queue) Park(r Request) (string, func(ctx context.Context) error) {
	q.mu.Lock()
	q.next++
	r.ID = fmt.Sprintf("a%d", q.next)
	r.Created = q.now()
	p := &pending{Request: r, seq: q.next, ch: make(chan bool, 1)}
	q.m[r.ID] = p
	q.mu.Unlock()
	return r.ID, func(ctx context.Context) error {
		defer q.remove(r.ID)
		select {
		case ok := <-p.ch:
			if ok {
				return nil
			}
			return ErrDenied
		case <-ctx.Done():
			return ErrTimeout
		}
	}
}

func (q *Queue) remove(id string) {
	q.mu.Lock()
	delete(q.m, id)
	q.mu.Unlock()
}

// Decide approves or denies one parked request. The request leaves the queue at once, so a second decision fails. If
// log is not nil, it records the decision before the request hears of it; if log fails, the request stays parked.
func (q *Queue) Decide(id string, ok bool, log func(Request) error) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	p, found := q.m[id]
	if !found {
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

// DenyTask denies every parked request of task, and returns how many there were.
func (q *Queue) DenyTask(task string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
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
