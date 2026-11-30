package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
