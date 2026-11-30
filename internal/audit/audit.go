// Package audit writes the access log: one JSON record per line, each holding the SHA-256 of the line before it, so a
// deleted or edited line breaks the chain. The chain idea comes from agentbox's internal/audit/chain.go (Apache-2.0,
// same owner); this is a much smaller copy with one file and no segments.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Event is what callers log. Task is always set when a token named one, so every record names its task.
type Event struct {
	Type     string `json:"type"` // task_create, task_revoke, access, approval_wait, approval_decide
	Task     string `json:"task,omitempty"`
	Jti      string `json:"jti,omitempty"`
	Decision string `json:"decision,omitempty"` // allow or deny
	Reason   string `json:"reason,omitempty"`
	Service  string `json:"service,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Status   int    `json:"status,omitempty"`
	Socket   string `json:"socket,omitempty"` // the task whose socket the request came in on
	Actor    string `json:"actor,omitempty"`  // who did a control action
	Approval string `json:"approval,omitempty"`
	DurUS    int64  `json:"dur_us,omitempty"`
}

// Record is one line.
type Record struct {
	Seq  uint64 `json:"seq"`
	Prev string `json:"prev"`
	Ts   string `json:"ts"` // RFC 3339, UTC, ms
	Event
}

// ZeroHash is the prev of the first record.
var ZeroHash = hex.EncodeToString(make([]byte, sha256.Size))

func hash(line []byte) string { s := sha256.Sum256(line); return hex.EncodeToString(s[:]) }

// Log appends records. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
	now  func() time.Time
}

// Open opens or creates path and resumes the chain after its last record. It refuses a file whose chain is broken.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	n, last, err := verify(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &Log{f: f, seq: n, prev: last, now: time.Now}, nil
}

// Write appends e. A write error is returned so callers can fail closed.
func (l *Log) Write(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := Record{Seq: l.seq + 1, Prev: l.prev, Ts: l.now().UTC().Format("2006-01-02T15:04:05.000Z"), Event: e}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	l.seq, l.prev = r.Seq, hash(b)
	return nil
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// Verify checks the chain in r and returns the number of records.
func Verify(r io.Reader) (uint64, error) {
	n, _, err := verify(r)
	return n, err
}

// ErrBroken marks a chain that doesn't verify.
var ErrBroken = errors.New("audit chain broken")

func verify(r io.Reader) (uint64, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var n uint64
	prev := ZeroHash
	for sc.Scan() {
		line := sc.Bytes()
		var rec Record
		d := json.NewDecoder(bytes.NewReader(line))
		d.DisallowUnknownFields()
		if err := d.Decode(&rec); err != nil {
			return n, prev, fmt.Errorf("%w: line %d: %v", ErrBroken, n+1, err)
		}
		if rec.Seq != n+1 || rec.Prev != prev {
			return n, prev, fmt.Errorf("%w: line %d: seq %d prev %.12s, want seq %d prev %.12s", ErrBroken, n+1, rec.Seq, rec.Prev, n+1, prev)
		}
		n, prev = rec.Seq, hash(line)
	}
	return n, prev, sc.Err()
}
