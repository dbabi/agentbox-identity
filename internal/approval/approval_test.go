package approval

import (
	"context"
	"errors"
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
