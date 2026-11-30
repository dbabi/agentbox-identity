package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func write(t *testing.T, path string, n int) {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := l.Write(Event{Type: "access", Task: "t1", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
}

func TestChainResumesAcrossOpens(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	write(t, p, 2)
	b, _ := os.ReadFile(p)
	n, err := Verify(bytes.NewReader(b))
	if err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if !strings.Contains(string(b), `"task":"t1"`) {
		t.Fatal("task missing from records")
	}
}

func TestTamperDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 4)
	b, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(b), "\n")
	cases := map[string]string{
		"edit":     strings.Replace(string(b), `"decision":"allow"`, `"decision":"deny"`, 1),
		"delete":   lines[0] + lines[2] + lines[3],
		"reorder":  lines[1] + lines[0] + lines[2] + lines[3],
		"truncate": lines[0] + lines[1] + lines[2][:10],
		"inject":   lines[0] + `{"seq":2,"prev":"x","ts":"t","type":"access"}` + "\n" + lines[1],
		"unknown":  strings.Replace(lines[0], `"type"`, `"x":1,"type"`, 1),
	}
	for name, s := range cases {
		if _, err := Verify(strings.NewReader(s)); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// A dropped tail is not detectable from the file alone; the count says how many survived.
	if n, err := Verify(strings.NewReader(lines[0] + lines[1])); err != nil || n != 2 {
		t.Errorf("prefix: n=%d err=%v", n, err)
	}
	if err := os.WriteFile(p, []byte(cases["edit"]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("Open accepted a broken chain")
	}
}

func TestConcurrentWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = l.Write(Event{Type: "access", Task: "t"})
			}
		}()
	}
	wg.Wait()
	l.Close()
	b, _ := os.ReadFile(p)
	if n, err := Verify(bytes.NewReader(b)); err != nil || n != 400 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

// The longest record Write takes still verifies. One byte more is refused, and the log goes on.
func TestRecordLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// Reason is not cut. With n bytes of it, the first record is MaxRecord-1 bytes long.
	b, _ := json.Marshal(Record{Seq: 1, Prev: ZeroHash, Ts: "2006-01-02T15:04:05.000Z", Event: Event{Type: "access", Reason: "x"}})
	n := MaxRecord - len(b)
	if err := l.Write(Event{Type: "access", Reason: strings.Repeat("x", n)}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Event{Type: "access", Reason: strings.Repeat("x", n+1)}); err == nil {
		t.Fatal("a record of MaxRecord bytes was written")
	}
	if err := l.Write(Event{Type: "access"}); err != nil {
		t.Fatalf("a short record after the refused one: %v", err)
	}
	b, _ = os.ReadFile(p)
	if n, err := Verify(bytes.NewReader(b)); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestRequestFieldsCut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	in := Event{Type: "access", Method: strings.Repeat("M", MaxField), Path: strings.Repeat("<", MaxField+1), Service: strings.Repeat("s", 5000)}
	if err := l.Write(in); err != nil {
		t.Fatal(err)
	}
	l.Close()
	b, _ := os.ReadFile(p)
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	want := Event{Type: "access", Method: in.Method, Path: strings.Repeat("<", MaxField) + "...[cut from 1025 bytes]",
		Service: strings.Repeat("s", MaxField) + "...[cut from 5000 bytes]"}
	if r.Event != want {
		t.Fatalf("got method %d bytes, path %d, service %d", len(r.Method), len(r.Path), len(r.Service))
	}
}

// A write that fails part way leaves the file as it was. The log then refuses records until it is opened again.
func TestFailedWriteTakenBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	before, _ := os.ReadFile(p)
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Fatal(err)
	}
	short := lim
	short.Cur = uint64(len(before)) + 60 // 60 bytes of the next record get written, then EFBIG (Go ignores SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &short); err != nil {
		t.Fatal(err)
	}
	err = l.Write(Event{Type: "access", Task: "t1", Decision: "allow"})
	// Restore before any t call: the test's output may go to a file.
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); rerr != nil {
		t.Fatal(rerr)
	}
	if err == nil {
		t.Fatal("a write past RLIMIT_FSIZE succeeded")
	}
	after, _ := os.ReadFile(p)
	if n, err := Verify(bytes.NewReader(after)); err != nil || n != 3 || !bytes.Equal(after, before) {
		t.Fatalf("after the failed write: n=%d err=%v, %d bytes, was %d", n, err, len(after), len(before))
	}
	if err := l.Write(Event{Type: "access"}); err == nil {
		t.Fatal("a record was written after the failed one")
	}
	write(t, p, 1) // a restart: Open checks the file and resumes the chain
	b, _ := os.ReadFile(p)
	if n, err := Verify(bytes.NewReader(b)); err != nil || n != 4 {
		t.Fatalf("after reopening: n=%d err=%v", n, err)
	}
}
