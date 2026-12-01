package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	// Verify has only the file, and the chain has no key. So an edit of the last line verifies, and so does a line added
	// at the end with the next seq and prev. A deletion, an edit or an insertion of another line verifies once seq and
	// prev are written again for every line after it.
	if n, err := Verify(strings.NewReader(lines[0] + lines[1] + lines[2] + strings.Replace(lines[3], `"allow"`, `"deny"`, 1))); err != nil || n != 4 {
		t.Errorf("last line edited: n=%d err=%v", n, err)
	}
	added := fmt.Sprintf(`{"seq":5,"prev":"%s","ts":"t","type":"task_revoke","task":"t1","actor":"owner"}`+"\n", hash([]byte(strings.TrimSuffix(lines[3], "\n"))))
	if n, err := Verify(strings.NewReader(string(b) + added)); err != nil || n != 5 {
		t.Errorf("line added at the end: n=%d err=%v", n, err)
	}
	rechain := func(in ...string) string {
		out, prev := "", ZeroHash
		for i, line := range in {
			var r Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			r.Seq, r.Prev = uint64(i+1), prev
			b, _ := json.Marshal(r)
			out, prev = out+string(b)+"\n", hash(b)
		}
		return out
	}
	if n, err := Verify(strings.NewReader(rechain(lines[0], lines[2], lines[3]))); err != nil || n != 3 {
		t.Errorf("line 2 deleted, the rest rewritten: n=%d err=%v", n, err)
	}
	edited := strings.Replace(lines[1], `"allow"`, `"deny"`, 1)
	if n, err := Verify(strings.NewReader(rechain(lines[0], edited, lines[2], lines[3]))); err != nil || n != 4 {
		t.Errorf("line 2 edited, the rest rewritten: n=%d err=%v", n, err)
	}
	if n, err := Verify(strings.NewReader(rechain(lines[0], added, lines[1], lines[2], lines[3]))); err != nil || n != 5 {
		t.Errorf("line inserted after line 1, the rest rewritten: n=%d err=%v", n, err)
	}
	if err := os.WriteFile(p, []byte(cases["edit"]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("Open accepted a broken chain")
	}
}

// A Log keeps the hash of the last line in memory and appends to the file it opened, so its next record breaks the
// chain after an edit of that file. A Log opened after the edit takes the file as it finds it. An edited copy moved
// over the file is a new file, and the Log goes on appending to the old one. In both cases the edit verifies.
func TestEditWhileOpen(t *testing.T) {
	for _, c := range []struct {
		name           string
		restart, moved bool
		last           uint64 // the last seq that verifies; 0 if the chain must break
	}{
		{"edited", false, false, 0},
		{"edited, then a restart", true, false, 4},
		{"an edited copy moved over it", false, true, 3},
	} {
		p := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if err := l.Write(Event{Type: "access", Task: "t1", Decision: "allow"}); err != nil {
				t.Fatal(err)
			}
		}
		b, _ := os.ReadFile(p)
		lines := strings.SplitAfter(string(b), "\n")
		lines[2] = strings.Replace(lines[2], `"allow"`, `"deny"`, 1)
		to := p
		if c.moved {
			to = p + ".new"
		}
		if err := os.WriteFile(to, []byte(strings.Join(lines, "")), 0o600); err != nil {
			t.Fatal(err)
		}
		if c.moved {
			if err := os.Rename(to, p); err != nil {
				t.Fatal(err)
			}
		}
		if c.restart {
			l.Close()
			if l, err = Open(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Write(Event{Type: "access", Task: "t1", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
		l.Close()
		if _, last, err := VerifyFile(p); c.last == 0 && !errors.Is(err, ErrBroken) || c.last != 0 && (err != nil || last != c.last) {
			t.Errorf("%s: last=%d err=%v", c.name, last, err)
		}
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

// Rotation keeps one chain across segments. No file passes the cap, each new one starts with a rotate record, and the
// chain still verifies and opens once the oldest segment is moved away. A missing or cut segment breaks it.
func TestRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	l.max = 600 // room for three records of about 165 bytes
	for i := 0; i < 20; i++ {
		if err := l.Write(Event{Type: "access", Task: "t1", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	segs, _ := filepath.Glob(p + ".*")
	if len(segs) < 3 {
		t.Fatalf("%d segments", len(segs))
	}
	for i := 0; i <= len(segs); i++ {
		name := fmt.Sprintf("%s.%d", p, i)
		if i == 0 {
			name = p
		}
		b, err := os.ReadFile(name)
		head, _, _ := bytes.Cut(b, []byte("\n"))
		if err != nil || len(b) > 600 || (i != 1) != bytes.HasSuffix(head, []byte(`"type":"rotate"}`)) {
			t.Fatalf("%s: %d bytes, err %v:\n%s", name, len(b), err, b)
		}
	}
	// Each rotation adds one record, the rotate record at the start of the next file.
	if first, last, err := VerifyFile(p); err != nil || first != 1 || last != 20+uint64(len(segs)) {
		t.Fatalf("first=%d last=%d err=%v", first, last, err)
	}

	// The oldest segment is moved off the box: the rest still verifies from the rotate record it starts with.
	b, _ := os.ReadFile(p + ".1")
	if err := os.Remove(p + ".1"); err != nil {
		t.Fatal(err)
	}
	write(t, p, 1) // Open still resumes the chain
	first, last, err := VerifyFile(p)
	if err != nil || first != uint64(bytes.Count(b, []byte("\n")))+1 || last != 21+uint64(len(segs)) {
		t.Fatalf("without the oldest: first=%d last=%d err=%v", first, last, err)
	}
	// A rotation cut off after the move: no file at p yet. The next record starts the new file with a rotate record.
	if err := os.Rename(p, fmt.Sprintf("%s.%d", p, len(segs)+1)); err != nil {
		t.Fatal(err)
	}
	if lo, hi, err := VerifyFile(p); err != nil || lo != first || hi != last {
		t.Fatalf("before the new file: first=%d last=%d err=%v", lo, hi, err)
	}
	write(t, p, 1)
	if lo, hi, err := VerifyFile(p); err != nil || lo != first || hi != last+2 {
		t.Fatalf("after the new file: first=%d last=%d err=%v", lo, hi, err)
	}

	// Cutting the rotate record off the oldest segment, or removing a segment in the middle, breaks the chain.
	b, _ = os.ReadFile(p + ".2")
	if err := os.WriteFile(p+".2", b[bytes.IndexByte(b, '\n')+1:], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyFile(p); !errors.Is(err, ErrBroken) {
		t.Fatalf("head cut: %v", err)
	}
	if err := os.WriteFile(p+".2", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p + ".3"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyFile(p); !errors.Is(err, ErrBroken) {
		t.Fatalf("middle segment removed: %v", err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("Open accepted a chain with a segment missing")
	}
}

// A check can run while the daemon writes: a rotation in the middle of one doesn't break the chain it reads.
func TestVerifyDuringRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.max = 600
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 300; i++ {
			_ = l.Write(Event{Type: "access", Task: "t1"})
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		if _, _, err := VerifyFile(p); err != nil {
			<-done
			t.Fatal(err)
		}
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
