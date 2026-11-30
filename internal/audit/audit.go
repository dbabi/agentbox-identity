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

// Size limits. Write cuts each field a request sets (method, path, service) to MaxField bytes, marking the cut, and
// refuses a record of MaxRecord bytes or more: with its newline, every record it writes fits a line verify reads.
const (
	MaxField  = 1 << 10
	MaxRecord = 1 << 20
)

func hash(line []byte) string { s := sha256.Sum256(line); return hex.EncodeToString(s[:]) }

// cut shortens a field the request sets, and marks the cut with the field's full length.
func cut(s string) string {
	if len(s) <= MaxField {
		return s
	}
	return fmt.Sprintf("%s...[cut from %d bytes]", s[:MaxField], len(s))
}

// Log appends records. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	prev string
	size int64 // the file's length after the last record
	err  error // set by a failed write; every later Write returns it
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
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Log{f: f, seq: n, prev: last, size: fi.Size(), now: time.Now}, nil
}

// Write appends e. A write error is returned so callers can fail closed. After a failed write, Write takes back what
// reached the file and refuses every later record.
func (l *Log) Write(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	e.Method, e.Path, e.Service = cut(e.Method), cut(e.Path), cut(e.Service)
	r := Record{Seq: l.seq + 1, Prev: l.prev, Ts: l.now().UTC().Format("2006-01-02T15:04:05.000Z"), Event: e}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) >= MaxRecord {
		return fmt.Errorf("audit record of %d bytes, at or over the %d-byte limit", len(b), MaxRecord)
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		// A part of the line may be on disk, and the next record would land on the same line. Remove it, and append
		// nothing more until Open has checked the file again.
		l.err = fmt.Errorf("audit log stopped by a failed write: %w", err)
		if terr := l.f.Truncate(l.size); terr != nil {
			l.err = fmt.Errorf("%w; removing its partial line failed too: %v", l.err, terr)
		}
		return l.err
	}
	l.seq, l.prev, l.size = r.Seq, hash(b), l.size+int64(len(b)+1)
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
	sc.Buffer(make([]byte, 64*1024), MaxRecord)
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
