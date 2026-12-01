<p align="center"><img src="art/banner.png" alt="agentbox-identity banner: Snib, the agentbox mascot, holding a task pass" width="640"></p>

<p align="center">
  <a href="https://github.com/dbabi/agentbox-identity/actions/workflows/ci.yml"><img src="https://github.com/dbabi/agentbox-identity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/dbabi/agentbox-identity" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/dbabi/agentbox-identity" alt="Go version"></a>
  <a href="STATUS.md"><img src="https://img.shields.io/badge/status-early%20alpha-orange" alt="Status: early alpha"></a>
</p>

# agentbox-identity

> [!WARNING]
> **Early alpha. Not for production use.** It runs on one machine, against a stand-in service. It is not part of an
> agentbox release yet.

Short-lived, narrow identities for agent tasks, so an agent reaches a private service without holding a long-lived
secret. A companion to [agentbox](https://github.com/dbabi/agentbox), the headless OS for AI coding agents.

## What is agentbox-identity

agentbox keeps credentials out of tasks: brokers hold the keys and act for the task. agentbox-identity applies that
rule to private services, such as an internal API, a ticket tracker or a database front end. Each task gets:

- **A task pass.** A token from a local OIDC issuer, made for one agentbox task (`task_<ULID>`). It names the task,
  lists its scopes, such as `notes:read`, and lives from 1 second to 1 hour. Its expiry is rounded down to a whole
  second.
- **Its own socket.** The pass works only on that socket, the only path out of the task's container.

The broker behind that socket limits how fast each task sends, then checks every request against policy and logs it.
It then forwards the request with a fresh access token, good for one service, one scope and at most 30 seconds. The
service accepts only that token, so the pass is useless anywhere but the broker. A human can approve one request, or
revoke the whole task at once.

## Status

Early alpha. Milestones 1 and 2 of 7 are done; milestone 3 is in progress ([Roadmap](#roadmap)).

**Works today**, on one Mac or Linux machine, and in containers with no network under crun, runc and gVisor
([results/sandbox.txt](results/sandbox.txt)):

- A sample agent reaches a stand-in private service with its task pass, and only through its own socket
  ([results/demo.txt](results/demo.txt)).
- An expired pass, a pass out of scope, or a pass on another task's socket is refused
  ([results/demo.txt](results/demo.txt)).
- Revoke takes effect on the next request. It lets requests already forwarded to the service finish, for up to 2 s,
  then closes the task's socket and its connections
  ([revoke tests](docs/wiki/Testing-and-Gates.md#unit-and-integration-tests)).
- A rule can make each matching request wait until a human approves or denies it
  ([results/demo.txt](results/demo.txt)).
- Every request the broker sees within a task's rate limit is logged in a hash-chained audit log. A record names the
  socket's task, and also the pass's task when the pass's signature is valid, even on an expired pass. `audit verify`
  checks the chain ([results/demo.txt](results/demo.txt)).

**Not yet:**

- A release to install. Today you build from source; signed releases, `install.sh` and a systemd unit come in
  milestone 4.
- Unprivileged agents: the agent runs as root inside its container, and only root or the daemon's own user can mount
  its socket (#11).
- A pinned CA for HTTPS upstreams (HTTPS itself works), services on other hosts, and a package for services to check access tokens
  (milestone 5).
- Tasks in Firecracker or Kata VMs. A VM can't mount the task socket, so it must cross over vsock, a host-to-VM socket
  (milestone 6).

## Why

- **A task should hold nothing worth stealing.** A hijacked agent that leaks its pass gives away a token no service
  accepts, bound to a socket it can't leave.
- **Narrow and short beats long and wide.** One task, its listed scopes, its lifetime. Each forwarded request carries a
  token for one service and one scope.
- **Every access is a decision.** Policy runs per request, not once at login, so it can stop a task mid-way.
- **A person stays in charge.** Risky requests wait for approval, and revoke takes effect on the next request.
- **It costs little.** The broker adds about 276 µs per request at p50 over a direct call, measured on a Mac busy
  with other work ([results/latency.txt](results/latency.txt)).

## Quickstart

You need Go 1.26.11 or later on macOS or Linux, plus `curl`, which the demo uses. On Linux, `go test -race` also needs a
C compiler, such as gcc.
Everything listens on 127.0.0.1 or on Unix sockets. From `git clone` to the demo's `ALL PASS` took 24 s on an Apple M5
Pro Mac. Go was already installed, and the Go build and module caches were empty
([results/quickstart.txt](results/quickstart.txt)).

1. Get the code and run the demo. It builds `bin/agentbox-identity` and starts the daemon (127.0.0.1:18180) and a
   stand-in "notes" service (127.0.0.1:18182). Then it runs an agent through allowed and refused requests, an approval
   and a revoke, without containers. Its revoke step shows only that the next request fails and the socket is gone. It
   prints `ALL PASS` at the end.
   ```sh
   git clone https://github.com/dbabi/agentbox-identity.git
   cd agentbox-identity
   scripts/demo.sh
   ```
2. Or drive it by hand, in one shell. `-audit` puts the audit log in the temp directory. Its default,
   `/var/lib/agentbox-identity`, needs root. `task create` needs the daemon's control socket, so the loop waits up to
   5 s for it.
   ```sh
   go build -o bin/agentbox-identity ./cmd/agentbox-identity
   D=$(mktemp -d /tmp/agent-identity-XXXX)
   bin/agentbox-identity serve -dir "$D" -policy config/policy.json -audit "$D/audit.jsonl" &
   bin/agentbox-identity upstream &
   for _ in $(seq 50); do [ -S "$D/svc.sock" ] && break; sleep 0.1; done
   bin/agentbox-identity task create -dir "$D" -scope notes:read -ttl 5m
   ```
   `task create` prints the task id, the pass (`token`) and the socket. Then, with those values:
   ```sh
   AGENTBOX_TASK_TOKEN=<token> bin/agentbox-identity agent -socket <socket> GET /svc/notes/notes
   bin/agentbox-identity task revoke -dir "$D" <task>
   bin/agentbox-identity audit verify "$D/audit.jsonl"
   ```
3. Run the tests.
   ```sh
   go test -race ./...
   ```

## Features

### Built

- **Issuer.** Ed25519 (EdDSA) tokens with OIDC-style discovery (`/.well-known/openid-configuration`,
  `/jwks.json`). The key is made at start and never written to disk.
- **Strict tokens.** One algorithm, one audience, known claims only, one valid spelling per token. No JWT library.
- **Broker.** Checks issuer, audience, expiry, revocation, socket, policy rule and scope, then exchanges the pass for an
  access token (RFC 8693 style, with the broker as the actor). Each task's socket takes a burst of 20 requests, then
  10 a second. Requests over that get 429 `rate_limited`.
- **Policy.** Deny unless a rule matches. A rule maps a service, method and path prefix to one scope, and can require
  approval. The broker refuses some paths with 400 `bad_path`, rather than resolve them. It refuses `.` and `..`
  segments, `//`, `;`, backslashes and NUL, escaped or not. A path must also have one spelling. Letters, digits and
  `-._~$&+,/:=@` stay as they are; every other byte is `%XX`, in uppercase hex. So `%40`, `%2F`, `%c3%a9` and a bare
  `(` are refused, while `@`, `%C3%A9` and `%28` pass.
- **Audit.** One JSON record per line, each holding the hash of the line before it. If a record can't be written, the
  request is refused. So are `task create`, `approve` and `deny`. `task revoke` still takes effect, and its reply says
  the record is missing. After a failed write the log takes no more records, so requests fail until the daemon
  restarts. At 64 MiB the file moves to a numbered segment, and the chain goes on in a new file.
- **Control socket.** Create, list and revoke tasks; list, approve and deny parked requests. Mode 0600. A task leaves
  the task list a minute after it expires or is revoked. Approval ids are random, so an id from before a restart
  matches no new request. Deciding on a request that timed out, or whose agent hung up, returns 409.

### Designed, not built

Each is an issue in its milestone; [docs/design/ARCHITECTURE.md](docs/design/ARCHITECTURE.md) has the design.

- **Releases and install** (milestone 4): signed tarballs with SHA-256 sums, `version` (#82), `install.sh`, a
  hardened systemd unit, a launchd agent for macOS, `doctor` (checks an install and names what is wrong),
  `policy check`, `audit archive` (#89), upgrade and uninstall.
- **Non-root agents** (#11): each task's socket gets its agent's group, mode 0660, so rootless runtimes can mount it.
- **Peer credentials** (#12): control records name the caller's uid from the kernel, not from the request.
- **A detectable audit tail** (#13): on Linux the daemon notes its newest record in the systemd journal each second,
  and `audit verify -journal` fails when the log ends before it.
- **Durable audit records** (#81, #88): the records that allow an action are on disk before it goes on, and a crash
  mid-write leaves a `torn` record, not a log that won't open.
- **Header checks** (#87): a method override or an upgrade gets 400, and identity headers that a proxy sets never
  reach the service.
- **Services** (milestone 5): a pinned CA for HTTPS upstreams, a `verify` package, checks with common JWT libraries,
  a published issuer URL for services on other hosts (#92), access tokens bound to their request (#93), a response
  timeout per service (#94), approval of a rule for a task's life, policy reload, `approvals watch`.
- **KVM sandboxes** (milestone 6): Firecracker and Kata, with the task socket over vsock, a host-to-VM socket.

## Architecture

```
 task container (no network)          host                                  private service
 ┌──────────────┐   identity.sock   ┌──────────────────────────────┐  HTTP   ┌───────────────┐
 │ agent + pass ├──────────────────►│ broker: verify, bind, policy,├────────►│ accepts only  │
 └──────────────┘  (only way out)   │ approve?, exchange, audit    │ access  │ svc:<name>    │
                                    ├──────────────────────────────┤ token   │ tokens        │
 human / rootd ───── svc.sock ─────►│ issuer + task registry       │◄────────┤ fetches JWKS  │
                                    └──────────────────────────────┘ jwks    └───────────────┘
```

The layout follows agentbox's brokers. On a box, the runtime directory would be `/run/agentbox-identity`, each task's
socket `t/<task>/identity.sock`, and the control socket the one rootd uses to register and revoke tasks. The audit log
goes to `/var/lib/agentbox-identity` instead, because every boot clears `/run`. The daemon refuses an audit log under
`/run` unless it is given `-volatile-audit`. The runtime directory must belong to the daemon's user, and no one else
may open it. Each directory above it must belong to root or that user. If others can write to one, it needs the sticky
bit, as `/tmp` has, so they can't rename what is in it. The daemon refuses any other directory rather than change it.
A second daemon on the same directory exits before it touches a socket or the log.

The full design, with every decision and its evidence, is in
[docs/design/ARCHITECTURE.md](docs/design/ARCHITECTURE.md); the plan is in [docs/design/PLAN.md](docs/design/PLAN.md).

## Security model

| Threat | What stops it |
|---|---|
| A pass leaks out of a task | Services refuse it (wrong audience). The broker refuses it on any other task's socket. |
| An access token leaks | Good for one service, one scope and 30 seconds, plus the clock skew that service allows (1 second at the stand-in service). Within that time it works for any request of its scope at that service (#93). |
| A forged or altered token | Ed25519 signature; strict parsing rejects other algorithms, unknown claims and other spellings. |
| A task goes rogue | Revoke: the next request fails, and the socket closes once requests already forwarded finish, or after 2 s. |
| A risky request | A rule can require a human's approval for each such request. The human sees the method, target and scope, not the body. |
| Hiding an access | Every request is logged before it is forwarded. An edited, deleted or inserted line breaks the hash chain, unless it is at the end or every line after it is rewritten too (see the limits below). |
| A task floods its socket to fill the disk | Each task socket has a rate limit. A run of refused requests leaves one record. |
| A task floods the approval list | At most 10 of its requests wait at once. One more gets 429 `approval_limit`. |
| A task or a local process holds connections open | Task sockets and the discovery listener close stalled and idle connections and cap how many are open; a task socket serves at most 32 at once. The control socket has header and idle timeouts only (#85). |
| A task fills its socket's directory to stall its revoke | The daemon removes at most 100 entries there, and follows no link out of it. |
| Another user prepares or swaps the runtime directory | The daemon refuses a directory it doesn't own, one that others can open, and one that others could rename. |

Each row has tests that run in CI; [docs/wiki/Testing-and-Gates.md](docs/wiki/Testing-and-Gates.md) names them, and
[results/checks.txt](results/checks.txt) holds a local run of them. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

Limits: the audit chain has no key, and only the running daemon holds its last hash, in memory. So whoever can write
the log, such as the daemon's user or root, can edit its last line or add lines at the end. They can also edit, delete
or insert any line and rewrite every line after it. If they change the file while the daemon has it open, the daemon's
next record breaks the chain. But `audit verify` passes if they edit the log while the daemon is stopped, or if the
daemon restarts before its next record. It also passes if they move an edited copy over the log. The daemon then goes
on writing to the old file, which no longer has a name, and those records are lost when it stops. Removing the last
lines of the audit log, or its oldest segments, can't be detected from the files alone either. The actor named in
control records is the caller's own label, not an authenticated name. Revoke waits at most 2 s for requests already
forwarded to the service. A request still running after that is cut off, and the service may still finish it. A reply
is cut off once it has run for the approval timeout plus 1 minute, so long streams don't fit. A restart revokes every
task, by design: the signing key exists only in memory. While the daemon is down, any local user can serve its own
keys on the discovery port. A service that then fetches keys again would accept that user's tokens. On Linux,
milestone 4 closes this (#90). The broker passes the agent's other headers on as sent, such as a method override that
a service may act on (#87). The threats, what holds and what doesn't are in
[the security model in ARCHITECTURE.md](docs/design/ARCHITECTURE.md#11-security-model).

## Roadmap

Each milestone ends in a gate: a list of checks that must pass before the next milestone starts. The gates are on the
[milestones page](https://github.com/dbabi/agentbox-identity/milestones) and in [PLAN.md](docs/design/PLAN.md).

1. **Option A on one machine: done.** Option A is the HTTP broker this page describes: issuer, broker, policy,
   approvals, revoke, audit, control socket, demo.
2. **Sandboxed tasks: done.** The agent in containers with no network under crun, runc and gVisor.
3. **Hardening: in progress.** Fixes for every confirmed finding of a full code review (done), non-root agents,
   peer credentials, a detectable audit tail, durable audit records, header checks, 24 h of fuzzing.
4. **Install and operate: next.** Signed releases, `install.sh`, a systemd unit, `doctor` (checks an install and names
   what is wrong), upgrade and uninstall.
5. **Services and operators: planned.** A pinned CA for HTTPS upstreams, the `verify` package, checks with common JWT libraries,
   services on other hosts, policy reload.
6. **KVM sandboxes: planned.** Firecracker, Kata and gVisor's KVM platform on bare-metal KVM.
7. **Benchmark and first release: planned.** Benchmarks, an attack suite, clean-machine Quickstarts, an outside
   review, and a signed v1.0.0.

## Contributing

Every change starts with an issue; [AGENTS.md](AGENTS.md) has the flow. Run `go vet ./...`, `go test -race ./...`,
`gofmt -l .` and `scripts/demo.sh` before a change. CI also runs staticcheck, govulncheck and the art rebuild. Run
`shellcheck scripts/*.sh hack/*.sh sandbox/*.sh` for scripts and `hack/docs-lint.sh` for docs;
[docs/STYLE.md](docs/STYLE.md) is the docs standard.
Test results and measurements are in [docs/wiki/Testing-and-Gates.md](docs/wiki/Testing-and-Gates.md).

## License

Apache-2.0. See [LICENSE](LICENSE). Snib, the art tools, the task id format and the audit chain come from
[agentbox](https://github.com/dbabi/agentbox). The badge pose is new; see [art/README.md](art/README.md).

<p align="center"><img src="art/snib-badge.png" alt="Snib, the agentbox mascot, holding up its task pass" width="128"></p>
