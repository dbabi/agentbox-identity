# Decisions

Each entry: what was decided and why. Newest last.

## 1. Option A first; option B later, with Headscale

| | A: per-task OIDC token, broker | B: per-task tsnet node, ACL tags |
|---|---|---|
| Account needed | None | None with Headscale; Tailscale's own control plane needs one |
| Unit of identity | A signed token | A WireGuard node key |
| What policy sees | Method, path, scope, per request | IP, port and tag, per connection |
| Revoke | Next request fails (p50 1.14 ms, [results/latency.txt](results/latency.txt)) | Remove the node; open WireGuard sessions may linger until the control plane pushes the change |
| Human approval of one request | Natural: the broker parks it | Hard: the network layer has no request to park |
| Cost per task | One signature (26.5 µs, [results/latency.txt](results/latency.txt)) | A node registration, a key pair and a userspace WireGuard stack |
| Fits agentbox | Yes: agentbox containers are Network=none and already reach brokers on Unix sockets | Needs a network inside the sandbox, which agentbox removes on purpose |
| Strong when | The service speaks HTTP and you want per-request policy | The service speaks raw TCP (databases, SSH) |

A needs no account, fits agentbox's Network=none model, and gives the per-request policy and approval this project needs.
B is worth building later for raw-TCP services, as a second backend behind the same task registry.

## 2. The agent never holds a credential a service accepts

The task token's audience is the broker. The broker exchanges it, per request, for an access token with the service's
audience, one scope and at most 30 s of life (RFC 8693 style, with `act` naming the broker). So a leaked task token
can't be replayed at the service, and a leaked access token is good for one service, one scope and under 30 s.

Rejected: handing the agent the exchanged token (the GitHub Actions pattern). Then policy only runs at exchange time,
and the broker can't log or stop each request.

## 3. One socket per task, and the token is bound to it

The broker refuses a token on any socket but its task's own (`wrong_socket`). In agentbox each container gets only its
own socket, so a token copied out of one sandbox is useless in another. Revoke also closes the socket, which drops
connections that were already open (tested in `TestEndToEnd`). It first waits for the requests already under way
(see 15).

Order of checks: the socket's rate limit (see 14), then signature, issuer, audience and expiry, then revoked, then the
socket. So a revoked token says `revoked` on every socket.

## 4. Hand-rolled EdDSA JWT, no JWT library

About 250 lines on `crypto/ed25519`. It accepts one algorithm, one header shape, one audience and known claims only:
the header and claims must be the exact JSON the issuer writes, so unknown or repeated names, names in another case and
trailing data are rejected. Base64 is strict and may not hold CR or LF, which Go's decoder skips, so one token has
exactly one spelling. A general JWT library would bring algorithm agility, the source of the classic `alg: none` and
key-confusion bugs. `FuzzVerify` replaces a span of a token it signed and checks that `Verify` refuses the result.

## 5. The signing key lives only in memory

A new Ed25519 key at every start; never on disk. A restart therefore kills every task: fail closed, and there is no
key file to steal. Tasks are in memory too, for the same reason. The audit log is the only state on disk.

A service that keeps the issuer's keys must fetch them again after a restart. So the stand-in service fetches them
again when a token names a key it lacks, as OIDC verifiers do. It fetches at most once a second, so tokens with
made-up key ids can't flood the issuer. A fetch that fails, as before the daemon listens, is not kept: a request a
second later tries again.

## 6. Policy: deny unless a rule matches; one scope per rule

A rule is service + method + path prefix (on segment boundaries) giving one scope, and optionally `approve`. The broker
refuses paths with `..`, `.`, `//`, `;`, backslashes or NUL rather than resolving them, because the service might
resolve them differently; the path policy checks is the path the broker forwards. Servlet containers such as Tomcat
cut each segment at a `;`, then resolve dot segments. So policy would check `/notes/x/..;/locked` against the `/notes`
rule, while Tomcat serves `/notes/locked`, and a stricter rule for `/notes/locked` would never apply. A path must also
have one spelling, the one Go writes: letters, digits and `-._~$&+,/:=@` as they are, and every other byte as `%XX` in
uppercase hex. Any other escape, such as `%2F`, `%40` or `%c3%a9`, is refused, so the service gets the path byte for
byte as the agent sent it. The stand-in service checks audience and scope again itself, so a broker bug alone can't
widen access.

## 7. Approval is per request

A matching request waits (default 60 s) until a human runs `agentbox-identity approve` or `agentbox-identity deny`. After approval the broker
checks the token again, because the task may have been revoked or expired while it waited. Revoke denies every parked
request of the task. It also denies one that parks later: a request can pass its token check just before the revoke,
and park just after it. The `task_revoke` record counts both. Rejected for v0: approving a rule for the rest of a
task's life; easy to add later, and planned for milestone 5 (#14).

A task can have at most 10 requests waiting. One more gets 429 `approval_limit` without waiting. A request takes its
place before the broker reads its body, so one whose body is still on its way counts too. Without the cap, one task
could bury the requests of other tasks in the list. It could also hold a connection and a body for each of its own.

Each waiting request gets a random id. With a counter, ids would start again at each daemon start. An owner who
approves an id seen before a restart would then release a request no one saw, perhaps another task's.

A request stops waiting when its agent hangs up. Its record says `approval_cancelled`. Go's HTTP server notices a
hang-up only once it has read the request body to its end. So the broker reads the body before the request waits. The
approval timeout ends the read and the wait together. A body over 1 MiB, or one the broker can't read by then, gets 400
`bad_body`. So a task's waiting requests hold at most 10 MiB of bodies, and none holds its place past the timeout.

Go's server also stops watching once the agent sends the first byte of another request on the same connection. If that
agent then hangs up, its request still waits, and an approval still forwards it. When a task expires, the sweep denies
its waiting requests, as a revoke does. That does not depend on their connections.

`approve` returns 200 only if the waiting request gets the approval. If the request stopped waiting first, because it
timed out or was cancelled, `approve` returns 409 with that reason. So does `deny`. Neither writes a record. The daemon
keeps the ids of the last 1,024 requests that stopped waiting. An older id gets 404, as an unknown one does.

## 8. Audit: hash-chained JSONL, fail closed

Each line holds the SHA-256 of the previous line, so an edit, deletion, reordering or insertion breaks the chain at
or just after the change (`agentbox-identity audit verify`). The chain idea is agentbox's (`internal/audit/chain.go`),
much reduced. The allow record is written before the request is forwarded; if it can't be written, the request
fails with 503. An `access_done` record with the status follows once the response ends. When the response breaks
off, as when the service cuts it short or a revoke closes the connection, that record says `response_cut`. A
request's records name the task whose socket it came in on (`socket`). They also name the token's task (`task`)
when its signature is valid. That holds even for an expired pass or an access token. A token without a valid
signature names no task, so a forged one can't put a task's name in the log. Limit: dropping the tail of the file
can't be detected from the file alone; agentbox seals segments for that, and milestone 3 anchors the tail in the
systemd journal instead (#13). Other changes can't be detected from the file either: an edit of the last line, lines
added at the end with the next seq and prev, and an edit, deletion or insertion of any line with seq and prev written
again for every line after it. The chain has no key, and no line holds the hash of the last one. So anyone who can write the file, such as the daemon's user or
root, can make these changes. The running daemon keeps the last hash in memory and appends to the file it opened, so
its next record breaks the chain after such a change to that file. A restart before that record takes the changed file
as it is. An edited copy moved over the file, as `sed -i` does, is a new file: the daemon goes on appending to the old
one, and the copy verifies.

Control actions follow the same rule. When its record can't be written, `task create` fails and drops the new task.
`approve` and `deny` fail too, and the request stays parked. The decision is logged before the waiting request hears of
it. `task revoke` always takes effect: the task is revoked first. If its record then can't be written, the reply still
reports the revoke and gives the error in `audit_error`.

A record's `path` is what the broker sends after the service's base URL: the escaped path and the query. An approval
request shows the human the same. A decoded path would show an escaped `?` as the start of a query, and leave the real
query out. Go's reverse proxy drops query parameters that don't parse, such as one with a `;`. The broker re-encodes the query
the same way before it logs the request: it drops those parameters and sorts the rest by key. So the records and the
approval match what is sent. A byte outside ASCII must be
percent-encoded, in the query as in the path, or the request gets 400 `bad_path`. Unencoded, such bytes could be
invisible in the approval, or spell a Cyrillic letter that looks like a Latin one. The log and the control socket's
replies write `&`, `<` and `>` as they are, not as JSON escapes. A request refused before the broker strips
`/svc/<service>` records the whole target the agent sent. In that record, bytes that aren't valid UTF-8 show as
U+FFFD, because JSON can't hold them.

A record is at most 1 MiB, the longest line `audit verify` reads, and the log refuses a longer one. The agent sets the
method, the path and the service. Each is cut to 1 KiB in the record, with a marker such as
`...[cut from 200017 bytes]`. The path holds the query too, so a target over 1 KiB is only partly recorded. The
approval request shows all of it. The task sockets refuse a request whose line and headers pass 16 KiB. It gets a 431
before it reaches the broker, so it leaves no record. If a write fails, the log removes any part of the line that
reached the file and refuses every later record. Requests then fail until the daemon restarts; the file still verifies,
so the restart resumes the chain.

When a record would take the file past 64 MiB, the file moves to a numbered segment: `audit.jsonl.1`, then
`audit.jsonl.2`, oldest first. The new file starts with a `rotate` record, which carries the chain over: it holds the
next seq and the hash of the last line before it. `audit verify` and the daemon's start check the segments and the file
as one chain, so a missing or edited segment breaks it, unless every later line is rewritten too, as the limit above
says. Old segments can be moved off the box. The chain then starts at the rotate record of the oldest segment left,
and `audit verify` says where it starts. Removing the oldest segments can't be detected from the files alone, like
removing the last lines.

The log's default path is `/var/lib/agentbox-identity/audit.jsonl`, outside the runtime dir. On a box the runtime dir is
under `/run`, which every boot clears. A log there would be lost at each reboot, and the new one would verify as intact.
So `serve` refuses an audit log under `/run` unless it is given `-volatile-audit`.

## 9. Control socket is mode 0600, and the actor is self-asserted

Only the socket's owner can create, approve or revoke. The `actor` in the audit log is the caller's `$USER`, not an
authenticated name. In agentbox the control side would sit behind rootd, which knows the peer uid. Milestone 3 records
the caller's uid from the kernel (#12), and milestone 4 gives operators a group for the socket (#91).

## 10. Listeners: loopback TCP and Unix sockets only

`agentbox-identity serve` and `agentbox-identity upstream` refuse any listen address that isn't a loopback IP. Agents use Unix sockets only.

## 11. Task ids are never reused

A revoked or expired task id can't be created again while the daemon runs, so an old token can never match a new
grant. The token's `jti` is also checked against the task's. A create that fails, because its socket or its record
can't be made, drops its task instead. No one got that pass, so the id can be created again.

A task stays in the registry for a minute after it expires or is revoked, so `task list` still shows it. Then the
sweep drops it and keeps only its id, in 26 bytes. So the registry holds the live tasks and those that ended in the
last minute, not every task since the daemon started. The pass of a dropped task still fails as `revoked` or
`expired`, and `task revoke` of it still succeeds. A task keeps its entry while one of its requests is under way, so a
revoke can still wait for that request. Each second the sweep closes the sockets of expired tasks. It finds them among
the open sockets, so the lock every request takes is held only to drop ended tasks.

Those ids still add 26 bytes per task for the daemon's life. Milestone 3 bounds them (#86): the daemon keeps an ended
id only until its pass can no longer verify. The id can then be created again. The old pass has expired by then, and
its `jti` matches no new grant, so it still can't come back to life.

## 12. Part of the agentbox family

The project is named agentbox-identity and follows agentbox's conventions wherever they exist, so it can drop into a
box later without renames:

- **Task ids** are agentbox's `task_<ULID>` (code copied from agentbox's `internal/ids`). The issuer refuses any other
  form, so the id rootd mints is the id in the pass and in the audit records of the task. `task create` mints one when none is given.
- **Socket layout** is agentbox's broker layout: `<dir>/t/<task>/identity.sock` for the agent, `<dir>/svc.sock` for
  task registration and revoke. On a box, `<dir>` is `/run/agentbox-identity`. The audit log is in
  `/var/lib/agentbox-identity`, as agentbox keeps its own in `/var/lib/agentbox/audit`.
- **Names:** the binary is `agentbox-identity`, the broker audience `agentbox-identity-broker`, the token variable
  `AGENTBOX_TASK_TOKEN`.
- **Docs** follow agentbox's `docs/STYLE.md`, copied with its lint. The raw output of each run lives in `results/`,
  and `docs/wiki/Testing-and-Gates.md` sums it up.
- **Art** is Snib, agentbox's mascot, in a new badge pose, built with agentbox's palette and tools (copied into `art/`).

VMs, containers and temp files keep the `agent-identity` prefix, so they are easy to tell apart from agentbox's own.

## 13. Sandbox run: podman with a bare rootfs, four runtimes

The sandbox run uses podman with `--rootfs` pointing at a directory that holds only the static binary and a static
busybox: no image, no registry, nothing else to trust. The container gets `--network=none`, no capabilities,
`no-new-privileges`, and one bind mount: its task's socket directory. podman lets one script drive crun, runc and
gVisor (systrap and KVM platforms) by changing only `--runtime`. gVisor needs `--host-uds=open` to connect to the
host's socket; that flag lets the sandbox open host Unix sockets that are mounted into it, and nothing else is mounted.

The VM comes from `sandbox/lima.yaml` alone. Its first boot installs podman, crun, runc and a static busybox from
Ubuntu. It installs gVisor from gVisor's own apt repository, which apt checks against gVisor's key. `sandbox/gate.sh`
stops if a tool is missing.

Every negative check has a control that must fail it, with that check's exit code. A control runs the same check under
crun with one thing changed:

- With the host's network, the TCP probe reaches the service.
- On podman's bridge network, the TCP probe reaches only the container's own loopback, so it passes. That is why the
  check also requires that no link but loopback exists. The bridge's link fails that. Under gVisor there is no link
  at all.
- With no revoke, the request after the wait still gets 200, so the revoke check can fail. This control runs last, so
  a service that died during the run fails it too.

The first network probe was vacuous (busybox `nc` has no `-z`), and the control run caught that.

Limit: the agent runs as root inside the container, because the socket is mode 0600 and owned by the daemon's user.
agentbox gives each agent a group (`ag-<agent>`) and the socket mode 0660; milestone 3 does the same (#11, see 22).

## 14. A rate limit on each task socket

Every request the broker sees leaves an audit record, even one with no token, which costs the broker no crypto.
net/http refuses a request over the header cap, and a connection over the cap, before the broker sees them. Without a limit, one
task could grow the log as fast as its socket answers, until the disk is full. Fail closed would then refuse every
other task's requests too. So each task socket has a token bucket: a burst of 20 requests, then 10 a second. It is the
first check, so it counts every request: with or without a pass, allowed or denied. A request over the limit gets 429
`rate_limited`. Only the first refusal in a row is logged, so the log grows with the requests the limit lets through,
not with the flood.

## 15. Revoke waits for the requests already under way

A request checks the task's pass first. Then it goes through policy, may wait for approval, and gets its access token.
A revoke can land at any point in between. Closing the socket alone does not stop such a request. A small request body
is already in the server's buffer, so the broker would still forward it in full. So each request that passes its pass
check registers with its task, and `task revoke` waits for those requests. A request that has not got its access token
yet is refused, because that step checks the task again. A request that parks for approval after the revoke is denied
at once.

A request the broker has already sent gets up to 2 s to finish. Cutting it off would not stop the service, which could
still run it after `task revoke` returns. Its record would say 502. Once those requests are done, the socket closes
and drops its connections. A request still running after 2 s is cut off, and the service may still finish it. The
bound keeps a stuck service or a slow agent from holding the revoke. When `task revoke` returns, the broker sends
nothing more of the task, and none of its requests waits for approval. Every allow record and every `access_done`
record of the task comes before `task_revoke`. A request refused before it registers with its task can log its
refusal after `task_revoke`.

`task create` holds a lock through its steps: registering the task, opening its socket and writing `task_create`.
`task revoke` takes the same lock only to mark the task revoked. So a revoke that races the create of the same task
either finds no task, or runs after the create and closes the new socket. The wait for the task's requests runs
outside the lock, so it holds up no create, and no revoke of another task.

## 16. Limits on every listener

The daemon's file descriptors and memory serve every task and the control socket, so no one client may hold them all.
The control socket has header and idle timeouts only, so far; #85 adds the rest.
Without limits, an agent could keep its connections open for good. A local process could hold so many that
`task revoke` failed.

Each task socket gives a request 1 minute to arrive, body and all. A request that needs approval gets the approval
timeout instead (see 7). The reply must be done within the approval timeout plus 1 minute of the request, so a slow
service still has a minute after an approval wait. An agent that stalls a body, or stops reading a reply, loses its
connection then. A task socket serves at most 32 connections at once: room for a burst of 20 requests and 10 waiting
approvals. One more is closed before it is read, and the other tasks' sockets are not affected. Request lines and
headers stop at 16 KiB (see 8).

The discovery listener is open to every local process, not only to the sockets' owner. A connection there gets 5 s to
send a request and 5 s to take its reply, and is closed after 5 s idle. The listener serves at most 64 connections at
once, and also stops headers at 16 KiB.

Limit: a reply is cut off once it has run for the approval timeout plus 1 minute. A long stream from a service does
not fit.

## 17. One daemon owns its runtime dir

The runtime dir holds the control socket and every task's socket. So `serve` locks it, with `flock` on the dir itself,
before it opens the log or a socket. A second `serve` on the same dir fails there and exits. Without the lock, it
would unlink the first one's `svc.sock`, and `task revoke` could no longer reach the first one. The lock is not on a
file in the dir, so removing files there can't free it. The kernel drops the lock when its holder dies, so a killed
daemon leaves no lock to clear. At shutdown the daemon closes its task sockets, then its log, and frees the dir last.
So a daemon that follows on the same dir and log can't write to the log while the old one still does. Limit: nothing
locks the audit log itself. Two daemons on different dirs but one `-audit` both write to it, and break its chain.

The dir must belong to the daemon's user, and group and others must have no access to it. It must not be a symlink.
Each dir above it must belong to root or that user. One that others can write to must have the sticky bit, as `/tmp`
has, so they can't rename what is in it. A symlink on the way must belong to root or that user too. `serve` walks the
path one name at a time and follows each symlink itself, so it also checks the dirs a symlink leads through. It checks
each dir before it makes anything in it. So it refuses any other dir, makes nothing under one it refuses, and changes
nothing in it. Setting the mode itself would turn a slip such as `-dir /tmp`, run as root, into a host where other
users lose `/tmp`. A dir that another user made, or could rename, would let that user swap the sockets in it. A new
socket gets mode 0600 only just after it is made, so others must not reach the dir at all. A dir that `serve` makes
itself is mode 0700, as is each missing dir above it. Milestone 3 moves to mode 0711, with sockets made in their
final mode (see 22).

`serve` makes `-dir` absolute, so the socket a create names works from any working dir. At start it checks that a
task socket fits in the 103 bytes that macOS allows for a socket path. That limits `-dir` to 55 bytes, and a longer one
fails at start, not at each create. Then `serve` removes the task dirs that a killed daemon left in `t/`, so their ids
can be created again.

A task's agent can write in its dir through its mount. So removing the dir, at revoke, expiry, shutdown or start,
deletes at most 100 entries and doesn't descend into dirs. Unlink and rmdir act on a symlink itself, so nothing outside
the dir is touched. A dir with more in it stays, and the agent can't make a revoke wait on it. A create never uses a
task dir that is still there, since its agent may still hold that dir through its mount. The agent could swap the new
socket for a symlink before the socket gets its mode. The mode would then go to the file the link names. So a create
of that id fails until someone removes the dir. Limit: the daemon never removes a subdir that has entries, so a task
dir that holds one stays until someone removes it. On a box it uses memory until then, since `/run` is a tmpfs there.

## 18. The CLI checks its arguments and its replies

The CLI checks the form of a task id or an approval id before it puts the id in a control URL. It escapes the id too.
Without the check, `deny 'ID/approve?'` would send `/approvals/ID/approve?/deny`, which approves ID. Each command also
refuses any argument it doesn't use. Go's flag parsing stops at the first argument, so a flag after one is refused
too. Otherwise `task revoke A B` would revoke only A and exit 0.

When a reply breaks off, the CLI prints none of it and exits 1. It also exits 1 when it can't write a reply. So a
script that checks only for `200 ` at the start of the output still sees a broken reply. The exit code matters most
for `task create`, whose reply holds the only copy of the pass.

## 19. v1 is option A, installable by strangers

v1 is the HTTP broker, finished to the point where someone who didn't build it can install it, put a real service
behind it, and trust its audit log: signed releases, a hardened service unit, `doctor`, TLS to services, a `verify`
package, benchmarks, an attack suite and an outside review. The design is `docs/design/ARCHITECTURE.md`, the plan and
its gates `docs/design/PLAN.md`, and the GitHub milestones carry the same gates, as agentbox's do.

Out of v1: option B (#15) and the agentbox integration (#16, #17). Option B would add a large dependency tree and a
network inside the sandbox for raw-TCP services, which few agent tasks need first. The integration needs changes in
agentbox, and the control socket is already shaped for rootd to call. Both stay open, labeled `post-v1`.

## 20. Services on other hosts: a published issuer URL behind a TLS front

Discovery listens on loopback only, and `iss` is `http://127.0.0.1:18180`, so only a service on the daemon's host can
fetch the keys. Real services often run elsewhere. The daemon still listens on loopback only (see 10). Instead,
`serve -issuer-url https://...` sets `iss` and `jwks_uri` to a published URL. A TLS reverse proxy that the operator
runs serves that URL, with only the two discovery paths. So the daemon holds no certificate and opens no port beyond
loopback. A copied JWKS would not do, because the key changes at every start (see 5). A service fetches the keys
again when a token names a key it lacks, so it follows the daemon's restarts. Milestone 5 (#92).

## 21. On Linux, systemd holds the discovery port and the control socket across restarts

Nothing authenticates discovery, on loopback either. While the daemon is down (a crash, a restart, an upgrade, the
check of the log at start), any local user can bind 127.0.0.1:18180 and serve its own keys. A service that fetches
keys again on an unknown kid, as it must to follow restarts (see 5 and 20), would then accept that user's tokens, for
any service and scope. So on Linux, systemd socket units hold the discovery port and `svc.sock`, and `serve` takes
them from systemd: no other process can bind the port while the daemon is down. Milestone 4 (#90). macOS is a
development platform and stays open to this; the docs say so.

The service sets `RuntimeDirectoryPreserve=yes`. By default systemd removes the runtime dir when the service stops,
and `svc.sock` with it, so the socket unit would hold a socket that no path reaches. A `tmpfiles.d` entry makes the
dir at boot, owned by the daemon's user. If the socket unit made it, root would own it, and the service's start would
hand `svc.sock` to the daemon's group.

## 22. The runtime dir takes agentbox's broker layout: 0711, with a group per task

As built, the runtime dir and each task dir are 0700, and each socket is 0600. So only root and the daemon's user can
reach a task's socket. A rootless runtime run as another user can't reach it, and agentbox itself starts each task
with rootless podman as the agent's user. So milestone 3 moves to agentbox's broker layout (#11). The dir becomes
0711, as `t/` already is: others may pass through them, but not list or change them. `t/<task>/` is 2750 in the
agent's group, and the socket is 0660. Sockets are made with their final mode (umask), so passing through the dir
opens no window. `serve` accepts 0711 and refuses any read or write bit for others. The systemd unit sets
`RuntimeDirectoryMode=0711` (#63), since `serve` refuses systemd's default, 0755. In milestone 4, `svc.sock` becomes
0660 in the group `agentbox-identity-admin`, so each operator runs the CLI as themselves and #12 records their uid
(#91).

Linux lets a process give its file only a group it is in, unless it has `CAP_CHOWN`. Under the systemd unit, the
daemon's user is in no agent's group. So the unit keeps that one capability (#63), and `task create` uses it to give
`t/<task>/` the agent's group. Adding the daemon's user to each agent's group would not do. A process gets its groups
when it starts, so each new group would need a restart, and a restart revokes every task.

On macOS, containers run in a Linux VM, so the daemon runs inside that VM, as the sandbox gate does.
