// Package server runs the daemon: the control socket (for the human or orchestrator), one broker socket per task (for
// the agent), and the issuer's discovery endpoints on loopback (for services).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dbabi/agentbox-identity/internal/approval"
	"github.com/dbabi/agentbox-identity/internal/audit"
	"github.com/dbabi/agentbox-identity/internal/authority"
	"github.com/dbabi/agentbox-identity/internal/broker"
	"github.com/dbabi/agentbox-identity/internal/ids"
)

// maxSockPath is sun_path's limit on macOS (104) less the NUL; Linux allows 107.
const maxSockPath = 103

// maxHeader caps a request's line and headers; net/http allows 1 MiB. A broker request needs only a pass (at most
// jwt.MaxLen bytes) and a short path.
const maxHeader = 16 << 10

// maxDirEntries bounds what removing a task dir deletes. The task's agent can make entries in the dir through its
// mount, and a revoke, the sweep or a start must not wait on them.
const maxDirEntries = 100

// Server owns the sockets.
type Server struct {
	Dir    string // absolute
	Broker *broker.Broker

	grace   time.Duration // how long a revoke lets the task's requests already forwarded finish; tests change it
	timeout time.Duration // how long a task socket waits for a request's body, and for the service; tests change it
	conns   int           // how many connections a task socket serves at once; tests change it
	lock    *os.File      // Dir itself: its flock keeps a second daemon out of Dir
	ctl     sync.Mutex    // a create holds it throughout, so a revoke that takes it never runs inside one
	mu      sync.Mutex
	socks   map[string]sock
}

// sock is the open socket of a task.
type sock struct {
	srv     *http.Server
	expires time.Time // the task's, so the sweep needs no lock of the authority's
}

// New takes dir for one daemon. It makes dir (mode 0700) and its t/ subdirectory if they are missing. It refuses a dir
// that another user could open or swap, as checkDir says. New locks dir until Release, so a second daemon on it fails
// here. It then removes the task dirs that a killed daemon left in t/. Set Broker before serving. The layout follows
// agentbox's brokers: on a box, dir is /run/agentbox-identity, the control socket is the svc socket rootd uses to
// register and revoke tasks, and each task gets t/<task>/identity.sock, the only path its container sees.
func New(dir string) (*Server, error) {
	dir, err := filepath.Abs(dir) // a create's reply names the socket for clients in other dirs too
	if err != nil {
		return nil, err
	}
	s := &Server{Dir: dir, grace: 2 * time.Second, timeout: time.Minute, conns: 32, socks: map[string]sock{}}
	if p := s.TaskPath(ids.NewTask()); len(p) > maxSockPath { // every task id has the same length
		return nil, fmt.Errorf("dir %s is too long: its task sockets would be %d bytes, over the %d-byte limit", dir, len(p), maxSockPath)
	}
	// Never chmod dir to make it fit: given /tmp or /run by mistake, a daemon run as root would shut out every other
	// user.
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	t := filepath.Join(dir, "t")
	if err := os.MkdirAll(t, 0o711); err != nil {
		return nil, err
	}
	// The lock is on dir itself, not on a file in it that could be removed. The kernel drops a flock when its holder
	// dies, so a daemon that was killed leaves no lock behind.
	if s.lock, err = os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		s.lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("dir %s is in use by another agentbox-identity serve", dir)
		}
		return nil, err
	}
	// The lock is ours, so each task dir in t/ is one a killed daemon left: no one serves its socket.
	left, _ := os.ReadDir(t)
	for _, e := range left {
		if authority.ValidTaskID(e.Name()) { // anything else in t/ is not the daemon's
			removeTaskDir(filepath.Join(t, e.Name()))
		}
	}
	return s, nil
}

// checkDir makes dir, and each dir above it that is missing, with mode 0700. It refuses dir unless only the daemon's
// user can open it, and only that user and root can swap it. dir must be the user's own directory, not a symlink, with
// no access for group and others: Listen sets a socket's mode only after it makes the socket. Each dir and symlink on
// the way must belong to root or the user. A dir that others can write to needs the sticky bit, as /tmp has, so that
// they can't rename what is in it. checkDir walks the path one name at a time, as the kernel does, and follows each
// symlink itself, so the dirs a symlink leads through are checked too. It checks a dir before it makes anything in it.
func checkDir(dir string) error {
	euid := os.Geteuid()
	p, rest := "/", strings.Split(dir, "/")[1:] // dir is absolute and clean
	for hops := 0; ; {
		fi, err := os.Lstat(p)
		// The dir above passed. If another user makes p first, in a dir with the sticky bit, the checks below refuse it.
		if errors.Is(err, os.ErrNotExist) {
			if err = os.Mkdir(p, 0o700); err == nil || errors.Is(err, os.ErrExist) {
				fi, err = os.Lstat(p)
			}
		}
		if err != nil {
			return err
		}
		uid := int(fi.Sys().(*syscall.Stat_t).Uid)
		if len(rest) == 0 {
			switch {
			case !fi.IsDir():
				return fmt.Errorf("dir %s is %v, not a directory", dir, fi.Mode())
			case uid != euid:
				return fmt.Errorf("dir %s belongs to uid %d: use a directory of uid %d", dir, uid, euid)
			case fi.Mode().Perm()&0o077 != 0:
				return fmt.Errorf("dir %s is %v: group and others must have no access to it", dir, fi.Mode())
			}
			return nil
		}
		if (uid != 0 && uid != euid) || (fi.IsDir() && fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0) {
			return fmt.Errorf("dir %s is under %s, which is %v, of uid %d: another user could swap it", dir, p, fi.Mode(), uid)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0: // go on with the names in the link, from the dir it is in, or from /
			if hops++; hops > 40 {
				return fmt.Errorf("dir %s: %w", dir, syscall.ELOOP)
			}
			to, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if p = filepath.Dir(p); filepath.IsAbs(to) {
				p = "/"
			}
			rest = append(strings.Split(to, "/"), rest...)
		case !fi.IsDir():
			return fmt.Errorf("dir %s is under %s, which is %v, not a directory", dir, p, fi.Mode())
		default: // p holds no symlink, so a .. from it is its parent
			p, rest = filepath.Join(p, rest[0]), rest[1:]
		}
	}
}

// ControlPath is the control (svc) socket.
func (s *Server) ControlPath() string { return filepath.Join(s.Dir, "svc.sock") }

// TaskPath is the broker socket of one task.
func (s *Server) TaskPath(id string) string { return filepath.Join(s.Dir, "t", id, "identity.sock") }

// Listen opens a Unix socket at path with mode 0600, replacing a stale one. The mode comes just after the socket, so
// path's dir must keep others out.
func Listen(path string) (net.Listener, error) {
	if len(path) > maxSockPath {
		return nil, fmt.Errorf("socket path too long (%d > %d): %s", len(path), maxSockPath, path)
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: maxHeader}
}

// connCap returns a ConnState hook that closes a new connection, before reading it, while n others are open. The
// daemon's file descriptors are the control socket's too, so no one client may hold them all.
func connCap(n int) func(net.Conn, http.ConnState) {
	var open atomic.Int64
	return func(c net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			if open.Add(1) > int64(n) {
				c.Close()
			}
		case http.StateHijacked, http.StateClosed:
			open.Add(-1)
		}
	}
}

// Discovery returns the server for the issuer's discovery endpoints, h. Any local process can reach it. So it gives a
// connection timeout to send each request and to take its reply, closes it after timeout idle, and serves at most
// conns at once.
func Discovery(h http.Handler, timeout time.Duration, conns int) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
		IdleTimeout: timeout, MaxHeaderBytes: maxHeader, ConnState: connCap(conns)}
}

// ServeControl serves the control API until l closes.
func (s *Server) ServeControl(l net.Listener) error {
	err := newHTTPServer(s.ControlHandler()).Serve(l)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// CreateReq is the body of POST /tasks.
type CreateReq struct {
	ID     string   `json:"id"`
	Scopes []string `json:"scopes"`
	TTL    string   `json:"ttl"` // a Go duration, such as "5m"
	Actor  string   `json:"actor"`
}

// CreateResp is its reply. The token is shown once and never stored.
type CreateResp struct {
	Task    string    `json:"task"`
	Token   string    `json:"token"`
	Socket  string    `json:"socket"`
	Expires time.Time `json:"expires"`
}

// DecideReq is the body of approve, deny and revoke.
type DecideReq struct {
	Actor string `json:"actor"`
}

// ControlHandler is the control API. Only the socket's owner can reach it (mode 0600), so the actor field is the
// owner's own label, not an authenticated name.
func (s *Server) ControlHandler() http.Handler {
	b := s.Broker
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tasks", func(w http.ResponseWriter, r *http.Request) {
		var req CreateReq
		if !decode(w, r, &req) {
			return
		}
		ttl, err := time.ParseDuration(req.TTL)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad ttl")
			return
		}
		s.ctl.Lock()
		defer s.ctl.Unlock()
		tok, t, err := b.Auth.CreateTask(req.ID, req.Scopes, ttl)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		// Nobody holds the pass yet, so on a failure below, discarding the task undoes the create, and frees the id.
		path, err := s.openTask(t.ID, t.Expires)
		if err != nil {
			b.Auth.Discard(t.ID)
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		// A grant that can't be logged doesn't happen.
		if err := b.Log.Write(audit.Event{Type: "task_create", Task: t.ID, Jti: t.Jti, Scope: strings.Join(t.Scopes, " "), Actor: req.Actor}); err != nil {
			b.Auth.Discard(t.ID)
			s.closeTask(t.ID)
			fail(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		reply(w, http.StatusCreated, CreateResp{Task: t.ID, Token: tok, Socket: path, Expires: t.Expires})
	})
	mux.HandleFunc("GET /tasks", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, b.Auth.Tasks()) })
	mux.HandleFunc("POST /tasks/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		var req DecideReq
		if !decode(w, r, &req) {
			return
		}
		id := r.PathValue("id")
		err := s.Revoke(id, req.Actor)
		if errors.Is(err, authority.ErrNoTask) {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		out := map[string]string{"revoked": id}
		if err != nil {
			out["audit_error"] = err.Error() // revoked all the same; only its record is missing
		}
		reply(w, 200, out)
	})
	mux.HandleFunc("GET /approvals", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, b.Approvals.List()) })
	for verb, ok := range map[string]bool{"approve": true, "deny": false} {
		mux.HandleFunc("POST /approvals/{id}/"+verb, func(w http.ResponseWriter, r *http.Request) {
			var req DecideReq
			if !decode(w, r, &req) {
				return
			}
			a, err := b.Approvals.Decide(r.PathValue("id"), ok, func(a approval.Request) error {
				return b.Log.Write(audit.Event{Type: "approval_decide", Task: a.Task, Approval: a.ID, Decision: map[bool]string{true: "allow", false: "deny"}[ok], Service: a.Service, Method: a.Method, Path: a.Path, Scope: a.Scope, Actor: req.Actor})
			})
			if errors.Is(err, approval.ErrUnknown) {
				fail(w, http.StatusNotFound, err.Error())
				return
			}
			if errors.Is(err, approval.ErrTimeout) || errors.Is(err, approval.ErrCancelled) { // it stopped waiting first
				fail(w, http.StatusConflict, err.Error())
				return
			}
			if err != nil {
				fail(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			reply(w, 200, a)
		})
	}
	return mux
}

// Revoke revokes a task and denies its parked approvals. It lets the task's requests already forwarded finish, for up
// to s.grace, then closes its socket, which also drops open connections, and cuts off what is left. When it returns,
// the broker sends nothing more of the task. Only authority.ErrNoTask means nothing happened: any other error is its
// record's, and the task is revoked all the same.
func (s *Server) Revoke(id, actor string) error {
	// A create holds ctl through all its steps, so here the task is either unknown or done with its create: closeTask
	// below finds its socket. The wait runs without ctl, so it holds up no create, and no revoke of another task.
	s.ctl.Lock()
	err := s.Broker.Auth.Revoke(id)
	s.ctl.Unlock()
	if err != nil {
		return err
	}
	n := s.Broker.Approvals.DenyTask(id) // before the wait, which a parked request would hold up
	// A request already forwarded gets its answer, so the service is done with it when revoke returns. Closing the
	// socket first would cut it off.
	s.Broker.Auth.Wait(id, s.grace)
	s.closeTask(id) // before Drain: it also frees a request stuck writing to an agent that does not read
	s.Broker.Auth.Drain(id)
	n += s.Broker.Approvals.Forget(id) // none of the task's requests is left to park
	return s.Broker.Log.Write(audit.Event{Type: "task_revoke", Task: id, Actor: actor, Reason: fmt.Sprintf("denied %d pending", n)})
}

func (s *Server) openTask(id string, expires time.Time) (string, error) {
	path := s.TaskPath(id)
	// Never in a dir that is still there, one New could not empty: the task's agent may hold it through its mount, and
	// swap a symlink in for the socket before Listen sets the socket's mode by path.
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	l, err := Listen(path)
	if err != nil {
		_ = os.Remove(filepath.Dir(path)) // so a failed create leaves no dir
		return "", err
	}
	srv := newHTTPServer(s.Broker.Handler(id))
	// A stalled body or an agent that stops reading frees its connection. The reply may follow an approval wait.
	srv.ReadTimeout, srv.WriteTimeout = s.timeout, s.Broker.ApprovalTimeout+s.timeout
	srv.ConnState = connCap(s.conns)
	s.mu.Lock()
	s.socks[id] = sock{srv, expires}
	s.mu.Unlock()
	go func() { _ = srv.Serve(l) }()
	return path, nil
}

func (s *Server) closeTask(id string) {
	s.mu.Lock()
	ts, open := s.socks[id]
	delete(s.socks, id)
	s.mu.Unlock()
	if open {
		_ = ts.srv.Close()
		removeTaskDir(filepath.Dir(s.TaskPath(id)))
	}
}

// removeTaskDir removes the task dir at path and up to maxDirEntries entries in it. It leaves the dir if more are
// left, such as a dir with entries of its own. It follows no symlink: unlink and rmdir act on a link itself, and it
// lists only the task dir, which the agent can't replace.
func removeTaskDir(path string) {
	if f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
		names, _ := f.Readdirnames(maxDirEntries)
		f.Close()
		for _, n := range names {
			_ = os.Remove(filepath.Join(path, n))
		}
	}
	_ = os.Remove(path)
}

// Sweep closes the sockets of expired tasks, and denies their parked requests, as a revoke does. Their tokens already
// fail; this only tidies up. Then it drops from the registry the tasks that ended over authority.Retain ago. It reads
// the open sockets, not the registry, so the lock every request takes is held only for the drop.
func (s *Server) Sweep(now time.Time) {
	var expired []string
	s.mu.Lock()
	for id, ts := range s.socks {
		if now.After(ts.expires) {
			expired = append(expired, id)
		}
	}
	s.mu.Unlock()
	slices.Sort(expired) // the task_expire records come in id order, as task list shows tasks
	for _, id := range expired {
		// Closing a socket need not end a parked request: Go's server stops watching a connection once the agent sends
		// the first byte of another request. An expired task never comes back, so the denial stays, with no Forget: a
		// request of the task that parks later is denied too.
		s.Broker.Approvals.DenyTask(id)
		s.closeTask(id)
		_ = s.Broker.Log.Write(audit.Event{Type: "task_expire", Task: id})
	}
	s.Broker.Auth.Prune(now)
}

// Close closes every task socket.
func (s *Server) Close() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.socks))
	for id := range s.socks {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.closeTask(id)
	}
}

// Release lets another daemon take Dir. serve calls it last, after Close and after its log is closed.
func (s *Server) Release() { _ = s.lock.Close() }

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad json: "+err.Error())
		return false
	}
	return true
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // the human reads the raw reply: an approval's & must show as itself
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}

// UnixClient is an HTTP client that dials the Unix socket at path for every request; the URL host is ignored.
func UnixClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}}
}
