package approval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestApproveDenyTimeout(t *testing.T) {
	q := NewQueue()
	id1, w1 := q.Park(Request{Task: "t1"})
	id2, w2 := q.Park(Request{Task: "t1"})
	_, w3 := q.Park(Request{Task: "t2"})
	if l := q.List(); len(l) != 3 || l[0].ID != id1 {
		t.Fatalf("list %+v", l)
	}
	if _, err := q.Decide(id1, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Decide(id1, false, nil); !errors.Is(err, ErrUnknown) {
		t.Fatalf("second decision: %v", err)
	}
	if err := w1(context.Background()); err != nil {
		t.Fatalf("approved: %v", err)
	}
	if _, err := q.Decide(id2, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := w2(context.Background()); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := w3(ctx); !errors.Is(err, ErrTimeout) {
		t.Fatalf("timeout: %v", err)
	}
	if l := q.List(); len(l) != 0 {
		t.Fatalf("left over: %+v", l)
	}
}

func TestDenyTask(t *testing.T) {
	q := NewQueue()
	_, wa := q.Park(Request{Task: "a"})
	_, wb := q.Park(Request{Task: "b"})
	if n := q.DenyTask("a"); n != 1 {
		t.Fatalf("n=%d", n)
	}
	if err := wa(context.Background()); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if l := q.List(); len(l) != 1 || l[0].Task != "b" {
		t.Fatalf("list %+v", l)
	}
	q.DenyTask("b")
	_ = wb(context.Background())
}

// A request that passed its token check before a revoke may park only after DenyTask has run for its task. It is denied
// at once, and never listed. Forget counts it, also when a second revoke of the task runs meanwhile, and ends the
// denial.
func TestParkAfterDenyTask(t *testing.T) {
	q := NewQueue()
	q.DenyTask("a")
	_, wait := q.Park(Request{Task: "a"})
	if l := q.List(); len(l) != 0 {
		t.Fatalf("listed %+v", l)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := wait(ctx); !errors.Is(err, ErrDenied) {
		t.Fatalf("wait: %v", err)
	}
	if id, _ := q.Park(Request{Task: "b"}); len(q.List()) != 1 || q.List()[0].ID != id { // other tasks still park
		t.Fatalf("list %+v", q.List())
	}
	q.DenyTask("a")
	if n := q.Forget("a"); n != 1 {
		t.Fatalf("Forget counted %d", n)
	}
	q.Park(Request{Task: "a"})
	if l := q.List(); len(l) != 2 {
		t.Fatalf("after Forget: %+v", l)
	}
}

// A decision that is there when the wait's context ends still counts. A revoke denies its task's parked requests, then
// cuts off their contexts: a request that wakes up only then must say denied, not timed out.
func TestDecisionBeatsEndedContext(t *testing.T) {
	q := NewQueue()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := range 100 { // with both ready, a select picks at random
		id, wait := q.Park(Request{Task: "a"})
		ok := i%2 == 0
		if _, err := q.Decide(id, ok, nil); err != nil {
			t.Fatal(err)
		}
		if err := wait(ctx); ok && err != nil || !ok && !errors.Is(err, ErrDenied) {
			t.Fatalf("decided %v, wait: %v", ok, err)
		}
	}
}

// A decision is logged before the request hears of it. One that can't be logged doesn't reach it: it stays parked.
func TestDecisionLoggedFirst(t *testing.T) {
	q := NewQueue()
	id, wait := q.Park(Request{Task: "t1"})
	down := errors.New("log down")
	if _, err := q.Decide(id, true, func(Request) error { return down }); !errors.Is(err, down) {
		t.Fatalf("unlogged decision: %v", err)
	}
	if l := q.List(); len(l) != 1 || l[0].ID != id {
		t.Fatalf("list %+v", l)
	}
	var logged Request
	if _, err := q.Decide(id, false, func(r Request) error { logged = r; return nil }); err != nil || logged.ID != id {
		t.Fatalf("logged %+v, err %v", logged, err)
	}
	if err := wait(context.Background()); !errors.Is(err, ErrDenied) { // the deny, not the unlogged approval
		t.Fatalf("wait: %v", err)
	}
}

// One task can hold MaxPerTask places at once. Reserve refuses one more with ErrLimit. Another task still gets one, and
// once the first task gives one back, it can take one again.
func TestReserveLimit(t *testing.T) {
	q := NewQueue()
	var release func()
	for i := range MaxPerTask {
		r, err := q.Reserve("a")
		if err != nil {
			t.Fatalf("place %d: %v", i, err)
		}
		release = r
	}
	if _, err := q.Reserve("a"); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := q.Reserve("b"); err != nil {
		t.Fatalf("another task: %v", err)
	}
	release()
	if _, err := q.Reserve("a"); err != nil {
		t.Fatalf("after one is given back: %v", err)
	}
}

// The daemon makes a new queue at each start. An id the owner saw before a restart names nothing after it: approving
// it fails, and the request that parked after the restart still waits.
func TestIDsNotReusedAfterRestart(t *testing.T) {
	before, _ := NewQueue().Park(Request{Task: "x"})
	q := NewQueue()
	id, _ := q.Park(Request{Task: "y"})
	if _, err := q.Decide(before, true, nil); !errors.Is(err, ErrUnknown) {
		t.Fatalf("approving %s from before the restart, with %s parked after it: %v", before, id, err)
	}
	if l := q.List(); len(l) != 1 || l[0].ID != id {
		t.Fatalf("list %+v", l)
	}
}

// The CLI checks an id with ValidID before it puts it in a URL, so every id Park makes must pass, and nothing that
// could change the URL may.
func TestValidID(t *testing.T) {
	q := NewQueue()
	for i := 0; i < 100; i++ {
		if id, _ := q.Park(Request{Task: "t"}); !ValidID(id) {
			t.Fatalf("ValidID refuses %q, which Park made", id)
		}
	}
	id := strings.Repeat("A", 26)
	for _, s := range []string{"", "a1", id[1:], strings.ToLower(id), id[1:] + "1", id[1:] + "=", id + "/approve?", id + "#", id + "%",
		"%zz", "../" + id, id + "\n"} {
		if ValidID(s) {
			t.Errorf("ValidID(%q)", s)
		}
	}
}

// A request that stops waiting before a decision leaves the queue. A decision then gets the reason, and nothing is
// logged: approval_timeout when the wait's deadline passed, approval_cancelled when its context was cancelled, as when
// the agent hangs up.
func TestDecideAfterWaitEnded(t *testing.T) {
	q := NewQueue()
	timedOut, stop := context.WithTimeout(context.Background(), 0)
	defer stop()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for ctx, want := range map[context.Context]error{timedOut: ErrTimeout, cancelled: ErrCancelled} {
		id, wait := q.Park(Request{Task: "a"})
		if err := wait(ctx); !errors.Is(err, want) {
			t.Fatalf("wait: %v, want %v", err, want)
		}
		logged := false
		if _, err := q.Decide(id, true, func(Request) error { logged = true; return nil }); !errors.Is(err, want) || logged {
			t.Fatalf("approve after the wait ended: %v, logged %v", err, logged)
		}
	}
	if l := q.List(); len(l) != 0 {
		t.Fatalf("left over: %+v", l)
	}
}

// An approval and the end of a wait meet: the test holds the queue's lock while the wait sees that its deadline has
// passed, then lets the two go at once. Either the approval wins and the request gets it, or the wait wins and Decide
// says the request timed out. An approval that succeeds always releases the request.
func TestDecisionRacesEndOfWait(t *testing.T) {
	q := NewQueue()
	ended, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	for range 50 {
		id, wait := q.Park(Request{Task: "a"})
		waited := make(chan error, 1)
		q.mu.Lock()
		go func() { waited <- wait(ended) }()
		time.Sleep(time.Millisecond) // the wait has seen its deadline, and needs the lock
		q.mu.Unlock()
		_, err := q.Decide(id, true, nil)
		if werr := <-waited; !(err == nil && werr == nil || errors.Is(err, ErrTimeout) && errors.Is(werr, ErrTimeout)) {
			t.Fatalf("approve: %v; the request: %v", err, werr)
		}
	}
}
