package ids

import "testing"

func TestNewTask(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewTask()
		if !ValidTask(id) || seen[id] {
			t.Fatalf("NewTask() = %q: malformed or repeated", id)
		}
		seen[id] = true
	}
	a, b := NewTask(), NewTask()
	if a[:15] > b[:15] { // the first 10 ULID digits are the millisecond time
		t.Fatalf("%s sorts after %s", a, b)
	}
	// Cases from agentbox's ids_test.go: a hand-made id is never a task id.
	for _, s := range []string{"T42", "task_T42", "task_", "task_8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "task_0000000000000000000000000I",
		"TASK_00000000000000000000000000", "task_00000000000000000000000000\n", "msg_00000000000000000000000000", "../task"} {
		if ValidTask(s) {
			t.Errorf("ValidTask(%q)", s)
		}
	}
}
