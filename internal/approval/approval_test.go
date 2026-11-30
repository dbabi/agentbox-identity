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
