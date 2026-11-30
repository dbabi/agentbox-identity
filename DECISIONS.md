# Decisions

Each entry: what was decided and why. Newest last.

## 1. Option A first; option B later, with Headscale

| | A: per-task OIDC token, broker | B: per-task tsnet node, ACL tags |
|---|---|---|
| Account needed | None | None with Headscale; Tailscale's own control plane needs one |
| Unit of identity | A signed token | A WireGuard node key |
| What policy sees | Method, path, scope, per request | IP, port and tag, per connection |
| Revoke | Next request fails (measured p50 0.8 ms) | Remove the node; open WireGuard sessions may linger until the control plane pushes the change |
| Human approval of one request | Natural: the broker parks it | Hard: the network layer has no request to park |
| Cost per task | One signature, about 30 µs | A node registration, a key pair and a userspace WireGuard stack |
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
connections that were already open (tested in `TestEndToEnd`).

Order of checks: signature, issuer, audience and expiry first, then revoked, then the socket. So a revoked token says
`revoked` on every socket.

## 4. Hand-rolled EdDSA JWT, no JWT library

About 200 lines on `crypto/ed25519`. It accepts one algorithm, one header shape, one audience and known claims only:
the header and claims must be the exact JSON the issuer writes, so unknown or repeated names, names in another case and
trailing data are rejected. Base64 is strict and may not hold CR or LF, which Go's decoder skips, so one token has
exactly one spelling. A general JWT library would bring algorithm agility, the source of the classic `alg: none` and
key-confusion bugs. `FuzzVerify` replaces a span of a token it signed and checks that `Verify` refuses the result.

## 5. The signing key lives only in memory

A new Ed25519 key at every start; never on disk. A restart therefore kills every task: fail closed, and there is no
key file to steal. Tasks are in memory too, for the same reason. The audit log is the only state on disk.

## 6. Policy: deny unless a rule matches; one scope per rule

A rule is service + method + path prefix (on segment boundaries) giving one scope, and optionally `approve`. The broker
refuses paths with `..`, `.`, `//`, backslashes, NUL or escaped slashes rather than resolving them, because the
service might resolve them differently; the path policy checks is the path the broker forwards. The stand-in service
checks audience and scope again itself, so a broker bug alone can't widen access.

## 7. Approval is per request

A matching request waits (default 60 s) until a human runs `agentbox-identity approve` or `agentbox-identity deny`. After approval the broker
checks the token again, because the task may have been revoked or expired while it waited. Revoke denies every parked
request of the task. Rejected for v0: approving a rule for the rest of a task's life; easy to add later.

## 8. Audit: hash-chained JSONL, fail closed

Each line holds the SHA-256 of the previous line, so an edit, deletion, reordering or insertion breaks the chain
(`agentbox-identity audit verify`). The chain idea is agentbox's (`internal/audit/chain.go`), much reduced. The allow record is
written before the request is forwarded; if it can't be written, the request fails with 503. Every record names the
task; a request whose token names a different task than its socket records both (`task` and `socket`). Limit: dropping
the tail of the file can't be detected from the file alone; agentbox seals segments for that, which is out of scope here.

A record is at most 1 MiB, the longest line `audit verify` reads, and the log refuses a longer one. The agent sets the
method, the path and the service. Each is cut to 1 KiB in the record, with a marker such as
`...[cut from 200017 bytes]`. The task sockets refuse a request whose line and headers pass 16 KiB. It gets a 431
before it reaches the broker, so it leaves no record. If a write fails, the log removes any part of the line that
reached the file and refuses every later record. Requests then fail until the daemon restarts; the file still verifies,
so the restart resumes the chain.

## 9. Control socket is mode 0600, and the actor is self-asserted

Only the socket's owner can create, approve or revoke. The `actor` in the audit log is the caller's `$USER`, not an
authenticated name. In agentbox the control side would sit behind rootd, which knows the peer uid.

## 10. Listeners: loopback TCP and Unix sockets only

`agentbox-identity serve` and `agentbox-identity upstream` refuse any listen address that isn't a loopback IP. Agents use Unix sockets only.

## 11. Task ids are never reused

A revoked or expired task id can't be created again while the daemon runs, so an old token can never match a new
grant. The token's `jti` is also checked against the task's.

## 12. Part of the agentbox family

The project is named agentbox-identity and follows agentbox's conventions wherever they exist, so it can drop into a
box later without renames:

- **Task ids** are agentbox's `task_<ULID>` (code copied from agentbox's `internal/ids`). The issuer refuses any other
  form, so the id rootd mints is the id in the pass and in every audit record. `task create` mints one when none is given.
- **Socket layout** is agentbox's broker layout: `<dir>/t/<task>/identity.sock` for the agent, `<dir>/svc.sock` for
  task registration and revoke. On a box, `<dir>` is `/run/agentbox-identity`.
- **Names:** the binary is `agentbox-identity`, the broker audience `agentbox-identity-broker`, the token variable
  `AGENTBOX_TASK_TOKEN`.
- **Docs** follow agentbox's `docs/STYLE.md`, copied with its lint. Evidence lives only in
  `docs/wiki/Testing-and-Gates.md`.
- **Art** is Snib, agentbox's mascot, in a new badge pose, built with agentbox's palette and tools (copied into `art/`).

VMs, containers and temp files keep the `agent-identity` prefix, so they are easy to tell apart from agentbox's own.

## 13. Sandbox run: podman with a bare rootfs, four runtimes

The sandbox run uses podman with `--rootfs` pointing at a directory that holds only the static binary and a static
busybox: no image, no registry, nothing else to trust. The container gets `--network=none`, no capabilities,
`no-new-privileges`, and one bind mount: its task's socket directory. podman lets one script drive crun, runc and
gVisor (systrap and KVM platforms) by changing only `--runtime`. gVisor needs `--host-uds=open` to connect to the
host's socket; that flag lets the sandbox open host Unix sockets that are mounted into it, and nothing else is mounted.

Every negative check has a control that must fail it. The first network probe was vacuous (busybox `nc` has no `-z`),
and the control run caught that.

Limit: the agent runs as root inside the container, because the socket is mode 0600 and owned by the daemon's user.
agentbox gives each agent a group (`ag-<agent>`) and the socket mode 0660; that comes with the integration.
