package server

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// New refuses a dir that others could open or change, and leaves it as it was: one that anyone can write, as /tmp is,
// one its group can write, one that others can read, a symlink to a good dir, and a dir of another user, root's /. A
// dir that only its user can open is taken as it is.
func TestDirRefused(t *testing.T) {
	base := tempDir(t)
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"good": 0o700, "tmp": os.ModeSticky | 0o777, "group": 0o770, "read": 0o755} {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, refused := range map[string]bool{"good": false, "tmp": true, "group": true, "read": true, "link": true} {
		dir := filepath.Join(base, name)
		before, _ := os.Lstat(dir)
		s, err := New(dir)
		if err == nil {
			s.Close()
			s.Release()
		}
		if (err != nil) != refused {
			t.Errorf("%s: %v", name, err)
		}
		if after, _ := os.Lstat(dir); after.Mode() != before.Mode() {
			t.Errorf("%s: mode %v, was %v", name, after.Mode(), before.Mode())
		}
		if in, _ := os.ReadDir(dir); refused && len(in) != 0 {
			t.Errorf("%s: New made %v in it", name, in)
		}
	}
	if os.Geteuid() != 0 { // the mode of / alone would refuse it too, so the error must name its owner
		if _, err := New("/"); err == nil || !strings.Contains(err.Error(), "uid 0") {
			t.Errorf("/: %v", err)
		}
	}
}

// New refuses a dir that another user could swap: one in a dir that others can write to with no sticky bit, also
// through a symlink, and through a second symlink in that dir, which points out of it. New makes none of them. One in
// a dir with the sticky bit, as /tmp has, is taken, also through the user's own symlink.
func TestDirAboveRefused(t *testing.T) {
	base := tempDir(t)
	for name, mode := range map[string]os.FileMode{"shared": 0o777, "sticky": os.ModeSticky | 0o777} {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, name), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(base, name), filepath.Join(base, "to-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(base, "own"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "own"), filepath.Join(base, "shared", "hop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "shared", "hop"), filepath.Join(base, "via")); err != nil {
		t.Fatal(err)
	}
	for name, refused := range map[string]bool{"shared": true, "to-shared": true, "via": true, "sticky": false, "to-sticky": false} {
		dir := filepath.Join(base, name, name) // a dir of its own for each
		s, err := New(dir)
		if err == nil {
			s.Close()
			s.Release()
		}
		if (err != nil) != refused || refused && !strings.Contains(err.Error(), "another user could swap it") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(dir); refused && !os.IsNotExist(err) {
			t.Errorf("%s: New made the dir: %v", name, err)
		}
	}
}

// New locks dir itself until Release. A second New on it fails, even once everything in it is removed. One after
// Release takes it.
func TestDirLocked(t *testing.T) {
	dir := tempDir(t)
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	in, _ := os.ReadDir(dir)
	for _, e := range in {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if s2, err := New(dir); err == nil || !strings.Contains(err.Error(), "in use") {
		if err == nil {
			s2.Close()
			s2.Release()
		}
		t.Fatalf("a second New: %v", err)
	}
	s.Close()
	s.Release()
	if s, err = New(dir); err != nil {
		t.Fatalf("New after Release: %v", err)
	}
	s.Close()
	s.Release()
}

// A dir whose task sockets would be over the sun_path limit fails New, which doesn't make it. Its control socket alone
// would fit.
func TestLongDirRefused(t *testing.T) {
	base := tempDir(t)
	dir := base + "/" + strings.Repeat("d", 60-len(base)-1)
	if s, err := New(dir); err == nil || !strings.Contains(err.Error(), "too long") {
		if err == nil {
			s.Close()
			s.Release()
		}
		t.Fatalf("New(%d-byte dir): %v", len(dir), err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("New made the dir: %v", err)
	}
}

// A relative dir is made absolute, so the socket that a create names works from any working dir.
func TestRelativeDir(t *testing.T) {
	t.Chdir(tempDir(t))
	if err := os.Mkdir("rt", 0o700); err != nil { // for newEnvIn's audit log
		t.Fatal(err)
	}
	e := newEnvIn(t, "rt")
	cr := e.create(t, "task_000000000000000000000000T1", "notes:read")
	t.Chdir("/")
	if code, b := call(t, UnixClient(cr.Socket), "GET", "/svc/notes/notes", cr.Token, nil); code != http.StatusOK {
		t.Fatalf("socket %s, from /: %d %s", cr.Socket, code, b)
	}
}

// A daemon killed with a task open leaves the task's dir in t/, with its socket file. The next daemon removes such
// dirs at start. It follows no symlink an agent planted in one, and leaves what isn't a task's. A dir with more in it
// than a removal takes stays.
func TestStaleTaskDirsRemoved(t *testing.T) {
	dir := tempDir(t)
	stale := filepath.Join(dir, "t", "task_000000000000000000000000T1")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(dir, "t", "task_000000000000000000000000T2")
	if err := os.Mkdir(full, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range maxDirEntries + 1 {
		if err := os.WriteFile(filepath.Join(full, fmt.Sprint(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", filepath.Join(stale, "identity.sock"))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false) // as a killed daemon leaves it
	l.Close()
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(stale, "out")); err != nil {
		t.Fatal(err)
	}
	keep := []string{filepath.Join(outside, "keep"), filepath.Join(dir, "t", "notes")}
	for _, p := range keep {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e := newEnvIn(t, dir)
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale task dir is left: %v", err)
	}
	cr := e.create(t, "task_000000000000000000000000T1", "notes:read")
	if code, b := call(t, UnixClient(cr.Socket), "GET", "/svc/notes/notes", cr.Token, nil); code != http.StatusOK {
		t.Fatalf("created again: %d %s", code, b)
	}
	if left, err := os.ReadDir(full); len(left) != 1 {
		t.Errorf("the full task dir: %d entries left, %v", len(left), err)
	}
	for _, p := range keep {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
}

// A create that fails leaves no task behind, so its id can be created again. Here the task's dir is in the way, one
// that a start could not empty. The task's agent may still hold it through its mount, and keeps swapping in a symlink
// to a file outside for the socket. A socket gets its mode by path, so the create must bind nothing there. The file
// keeps its mode.
func TestFailedCreateFreesID(t *testing.T) {
	e := newEnv(t)
	id := "task_000000000000000000000000T1"
	in := filepath.Dir(e.s.TaskPath(id))
	if err := os.MkdirAll(filepath.Join(in, "tree"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in, "tree", "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(tempDir(t), "f")
	if err := os.WriteFile(outside, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o644); err != nil { // whatever the umask
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Symlink(outside, filepath.Join(in, "new"))
			_ = os.Rename(filepath.Join(in, "new"), filepath.Join(in, "identity.sock"))
		}
	}()
	for range 20 {
		if code, b := call(t, e.ctl, "POST", "/tasks", "", CreateReq{ID: id, Scopes: []string{"notes:read"}, TTL: "1m"}); code != http.StatusInternalServerError {
			t.Errorf("create: %d %s", code, b)
			break
		}
	}
	close(stop)
	<-done
	fi, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o644 {
		t.Errorf("the file outside is %v now", fi.Mode())
	}
	if code, b := call(t, e.ctl, "GET", "/tasks", "", nil); code != http.StatusOK || string(bytes.TrimSpace(b)) != "[]" {
		t.Fatalf("tasks: %d %s", code, b)
	}
	if err := os.RemoveAll(in); err != nil {
		t.Fatal(err)
	}
	cr := e.create(t, id, "notes:read")
	if code, b := call(t, UnixClient(cr.Socket), "GET", "/svc/notes/notes", cr.Token, nil); code != http.StatusOK {
		t.Fatalf("the task created again: %d %s", code, b)
	}
}

// An agent fills its task dir through its mount: a symlink out of the dir, one to another task's dir, a tree, and more
// files than a removal takes. Revoke removes at most maxDirEntries of them and doesn't descend into the tree, so the
// agent can't hold it up, however much it writes. Nothing the symlinks point to is removed.
func TestRevokeWithPlantedDir(t *testing.T) {
	e := newEnv(t)
	a := e.create(t, "task_000000000000000000000000TA", "notes:read")
	b := e.create(t, "task_000000000000000000000000TB", "notes:read")
	dir := filepath.Dir(a.Socket)
	outside := filepath.Join(e.s.Dir, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"out": outside, "other": filepath.Dir(b.Socket)} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	const over, inTree = 50, 200
	tree := filepath.Join(dir, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range inTree {
		if err := os.WriteFile(filepath.Join(tree, fmt.Sprint(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range maxDirEntries + over {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.s.Revoke(a.Task, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.Socket); !os.IsNotExist(err) {
		t.Errorf("socket left after revoke: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) < over {
		t.Errorf("%d entries left: the removal went past its bound", len(left))
	}
	if left, _ := os.ReadDir(tree); len(left) != inTree {
		t.Errorf("%d entries left in the tree, of %d: the removal went into it", len(left), inTree)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Error(err)
	}
	if code, body := call(t, UnixClient(b.Socket), "GET", "/svc/notes/notes", b.Token, nil); code != http.StatusOK {
		t.Errorf("the other task: %d %s", code, body)
	}
}
