// Package audit writes the access log: one JSON record per line, each holding the SHA-256 of the line before it, so a
// deleted or edited line breaks the chain. The chain has no key, and no line holds the hash of the last one: whoever
// can write the file can edit its last line, add lines at the end, or rewrite every line after a change, and the file
// still verifies. A Log keeps the last hash in memory, so its next record breaks the chain after such a change to the
// file it has open. A Log opened after the change, or a copy moved over the file, doesn't show it. The chain idea comes
// from agentbox's internal/audit/chain.go (Apache-2.0, same owner); this is a much smaller copy: one file, moved to a
// numbered segment when it is full, and no seals.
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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is what callers log. In a record of a request, Socket is the task whose socket it came in on, and Task is the
// task its token names if the token's signature is valid, even when the token is refused. Path is the target the
// service gets, or, if the request is refused before the broker strips /svc/<service>, the whole target the agent sent.
type Event struct {
	Type     string `json:"type"` // task_create, task_revoke, task_expire, access, access_done, approval_wait, approval_decide, rotate
	Task     string `json:"task,omitempty"`
	Jti      string `json:"jti,omitempty"`
	Decision string `json:"decision,omitempty"` // allow or deny
	Reason   string `json:"reason,omitempty"`
	Service  string `json:"service,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"` // escaped, with the query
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
// Before a record would take the file past MaxFile bytes, Write moves the file to the next numbered segment.
const (
	MaxField  = 1 << 10
	MaxRecord = 1 << 20
	MaxFile   = 64 << 20
)

func hash(line []byte) string { s := sha256.Sum256(line); return hex.EncodeToString(s[:]) }

// cut shortens a field the request sets, and marks the cut with the field's full length.
func cut(s string) string {
	if len(s) <= MaxField {
		return s
	}
	return fmt.Sprintf("%s...[cut from %d bytes]", s[:MaxField], len(s))
}

// Log appends records to the file at path. Its full files are path.1, path.2 and so on, oldest first. It is safe for
// concurrent use.
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	seg  int   // the number of the newest segment, 0 if there is none
	max  int64 // MaxFile; tests lower it
	seq  uint64
	prev string
	size int64 // the file's length after the last record
	err  error // set by a failed write or rotation; every later Write returns it
	now  func() time.Time
}

// Open opens or creates path and resumes the chain after its last record. It checks path's segments and path as one
// chain, and refuses a broken one.
func Open(path string) (*Log, error) {
	c, seg, err := readSegments(path, nil)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := c.read(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Log{path: path, f: f, seg: seg, max: MaxFile, seq: c.last, prev: c.prev, size: fi.Size(), now: time.Now}, nil
}

// Write appends e. A write error is returned so callers can fail closed. After a failed write, Write takes back what
// reached the file and refuses every later record. A record that would take the file past MaxFile goes to a new file:
// the full one becomes the next segment.
func (l *Log) Write(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	e.Method, e.Path, e.Service = cut(e.Method), cut(e.Path), cut(e.Service)
	b, err := l.line(e)
	if err != nil {
		return err
	}
	if l.size > 0 && l.size+int64(len(b))+1 > l.max {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	// A file that follows a segment starts with a rotate record, so its chain still verifies once the segments before
	// it are moved away.
	if l.size == 0 && l.seg > 0 {
		r, err := l.line(Event{Type: "rotate"})
		if err != nil {
			return err
		}
		if err := l.put(r); err != nil {
			return err
		}
		if b, err = l.line(e); err != nil {
			return err
		}
	}
	return l.put(b)
}

// line is the record of e that comes next in the chain.
func (l *Log) line(e Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // a path's & reads as itself, not as a JSON escape, as in the approval request
	err := enc.Encode(Record{Seq: l.seq + 1, Prev: l.prev, Ts: l.now().UTC().Format("2006-01-02T15:04:05.000Z"), Event: e})
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if err == nil && len(b) >= MaxRecord {
		err = fmt.Errorf("audit record of %d bytes, at or over the %d-byte limit", len(b), MaxRecord)
	}
	return b, err
}

// put appends the line b.
func (l *Log) put(b []byte) error {
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		// A part of the line may be on disk, and the next record would land on the same line. Remove it, and append
		// nothing more until Open has checked the file again.
		l.err = fmt.Errorf("audit log stopped by a failed write: %w", err)
		if terr := l.f.Truncate(l.size); terr != nil {
			l.err = fmt.Errorf("%w; removing its partial line failed too: %v", l.err, terr)
		}
		return l.err
	}
	l.seq, l.prev, l.size = l.seq+1, hash(b), l.size+int64(len(b)+1)
	return nil
}

// rotate moves the file to the next segment and opens a new, empty one at path. If either step fails, the log stops,
// as after a failed write; Open picks up from wherever the rotation got to.
func (l *Log) rotate() error {
	err := os.Rename(l.path, fmt.Sprintf("%s.%d", l.path, l.seg+1))
	var f *os.File
	if err == nil {
		f, err = os.OpenFile(l.path, os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	}
	if err != nil {
		l.err = fmt.Errorf("audit log stopped by a failed rotation: %w", err)
		return l.err
	}
	l.f.Close()
	l.f, l.seg, l.size = f, l.seg+1, 0
	return nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify checks the chain in r and returns the number of records.
func Verify(r io.Reader) (uint64, error) {
	c := chain{prev: ZeroHash}
	err := c.read(r)
	if c.first == 0 {
		return 0, err
	}
	return c.last - c.first + 1, err
}

// VerifyFile checks path's segments and path as one chain, and returns its first and last seq. A missing path is
// taken as empty if segments exist: a rotation stopped before it made the new file.
func VerifyFile(path string) (first, last uint64, err error) {
	// Open path before the segments are read: a rotation meanwhile moves this file to a segment, and the read stops there.
	f, ferr := os.Open(path)
	if ferr != nil && !errors.Is(ferr, fs.ErrNotExist) {
		return 0, 0, ferr
	}
	if ferr == nil {
		defer f.Close()
	}
	c, seg, err := readSegments(path, f)
	if err != nil {
		return 0, 0, err
	}
	if ferr != nil {
		if seg == 0 {
			return 0, 0, ferr
		}
		return c.first, c.last, nil
	}
	if err := c.read(f); err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	return c.first, c.last, nil
}

// ErrBroken marks a chain that doesn't verify.
var ErrBroken = errors.New("audit chain broken")

// chain is how far a check has got: the first and the last seq, and the hash of the last line.
type chain struct {
	first, last uint64
	prev        string
}

// read checks the records in r against the chain so far, and adds them to it. A chain starts at seq 1 with the zero
// hash, or, once older segments are moved away, at the rotate record that starts the oldest one left.
func (c *chain) read(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxRecord)
	for n := 1; sc.Scan(); n++ {
		line := sc.Bytes()
		var rec Record
		d := json.NewDecoder(bytes.NewReader(line))
		d.DisallowUnknownFields()
		if err := d.Decode(&rec); err != nil {
			return fmt.Errorf("%w: line %d: %v", ErrBroken, n, err)
		}
		if c.first == 0 && rec.Type == "rotate" && rec.Seq > 1 {
			c.last, c.prev = rec.Seq-1, rec.Prev
		}
		if rec.Seq != c.last+1 || rec.Prev != c.prev {
			return fmt.Errorf("%w: line %d: seq %d prev %.12s, want seq %d prev %.12s", ErrBroken, n, rec.Seq, rec.Prev, c.last+1, c.prev)
		}
		if c.first == 0 {
			c.first = rec.Seq
		}
		c.last, c.prev = rec.Seq, hash(line)
	}
	return sc.Err()
}

// readSegments checks path's segments, oldest first, and returns their chain and the newest segment's number. With
// live, the file open at path, it stops at the segment that live has become.
func readSegments(path string, live *os.File) (*chain, int, error) {
	var lfi os.FileInfo
	if live != nil {
		var err error
		if lfi, err = live.Stat(); err != nil {
			return nil, 0, err
		}
	}
	es, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, 0, err
	}
	var segs []int
	for _, e := range es {
		s, ok := strings.CutPrefix(e.Name(), filepath.Base(path)+".")
		if n, err := strconv.Atoi(s); ok && err == nil && n > 0 && strconv.Itoa(n) == s {
			segs = append(segs, n)
		}
	}
	slices.Sort(segs)
	c := &chain{prev: ZeroHash}
	for _, n := range segs {
		p := fmt.Sprintf("%s.%d", path, n)
		if fi, err := os.Stat(p); err == nil && lfi != nil && os.SameFile(fi, lfi) {
			break
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, 0, err
		}
		err = c.read(f)
		f.Close()
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", p, err)
		}
	}
	if len(segs) == 0 {
		return c, 0, nil
	}
	return c, segs[len(segs)-1], nil
}
