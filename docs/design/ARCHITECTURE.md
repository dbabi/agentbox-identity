# agentbox-identity: Architecture Design (v1)

**Status:** milestones 1 and 2 are built and gated; milestone 3 is in progress. Sections 9 and 10 are designed, not
built. So is each part of §2 to §8 that names a later milestone or sits under "Designed, not built". The
implementation proof is the gates in §13, and every measured claim names its file under `results/`.
**Date:** 2026-12-01.
**Base:** Go 1.26.11, standard library only in the main module. Tested on macOS 26 (Apple Silicon) and in CI on
Ubuntu 26.04 (amd64 and arm64). Sandbox runs: a Lima vz VM made from `sandbox/lima.yaml` (Ubuntu 26.04), with kernel
7.0.0-38-generic, podman 5.7.0, crun 1.21, runc 1.4.0 and gVisor release-20261123.2
([results/sandbox.txt](../../results/sandbox.txt)).

**Reviews.** A full review of the code ran 8 dimensions in 3 rounds. Each finding went to 3 verifiers; 56 of 57 were
confirmed by at least 2 of them (30 by all 3). All 56 are fixed in 15 issues (#23 to #37); each fix was checked by 2
more reviewers, one trying to break it, and both passed every fix ([results/review.txt](../../results/review.txt)).
The code fixes came with tests that fail on the old code, and those reviewers checked them; #37's citation fixes
needed no new code. The review stopped at its cap of 3 rounds, and round 3 still found 14 new confirmed findings, so
more rounds might find more. §15 has the summary. `DECISIONS.md` is the decision log; this file cites its entries as
"DECISIONS n".

## 0. Principles

1. **A task holds nothing a service accepts.** The task's pass is good only at the broker, and only on the task's own
   socket. Services accept only access tokens that the broker mints per request (DECISIONS 2, 3).
2. **Every request is a decision.** Policy runs on each request, not once at login. Anything no rule names is refused
   (DECISIONS 6).
3. **Identity is bound to the sandbox's socket, not to the network.** A task reaches the broker only through the Unix
   socket mounted into its sandbox. Its sandbox has no network (DECISIONS 3, 13).
4. **Fail closed.** No audit record, no request. An unknown token, path, service or method is refused. A restart revokes
   every task, because the signing key exists only in memory (DECISIONS 5, 8).
5. **Small and checkable.** One binary, the standard library only, one key per process, and parsers that accept only
   what the issuer writes (DECISIONS 4).
6. **Honest guarantees.** Each limit is stated where the guarantee is: what the audit chain can't catch (§7), what
   revoke can't stop (§6), what the sandbox runtimes differ on (§8).
7. **Measured, not claimed.** Each number of speed, safety or ease names its file under `results/`.

## 1. System context

**Who uses it, for what.**

- **Operators who run AI agents in sandboxes:** a coding agent per task in a container, an evaluation or
  reinforcement-learning harness with many short tasks, or agentbox, the headless OS for agents. They want each task
  to call private services (an internal API, a ticket tracker, a database front end) without giving it a key.
- **Service owners** whose HTTP services agents call. They want a token that names the task, carries one scope, and
  dies in seconds, and that standard JWT code can check.
- **The person in charge** of the agents, who approves risky requests and revokes a task that misbehaves.

**What they use today instead.**

| Today | Why it falls short for agent tasks |
|---|---|
| A long-lived API key or token in the task's environment | A hijacked agent can copy it, and it outlives the task. Nothing logs or stops each use. |
| Cloud workload identity: a CI job's OIDC token traded for short-lived cloud credentials, as GitHub Actions does | The closest pattern. The job ends up holding the credentials, so policy runs once, at exchange time. |
| A secret broker (Vault, OpenBao) | The client receives the secret. It is broad and needs its own operation. |
| Workload identity (SPIFFE/SPIRE) | Built for long-running services, not tasks that live minutes. No per-request policy, approval or task revoke. |
| An identity-aware proxy (Pomerium, oauth2-proxy) | Built around human logins and browsers. |

```
 sandbox (no network)                 host: agentbox-identity serve                        private service
 ┌──────────────────┐  identity.sock  ┌─────────────────────────────────────────┐  HTTP  ┌─────────────────┐
 │ agent            ├────────────────►│ broker: rate limit · pass · socket ·    ├───────►│ checks aud      │
 │ AGENTBOX_TASK_   │  (only way out) │ path · rule · scope · approval? ·       │ access │ svc:<name>, the │
 │ TOKEN = the pass │                 │ mint · audit (fail closed) · forward    │ token  │ scope, the exp  │
 └──────────────────┘                 ├─────────────────────────────────────────┤        └────────┬────────┘
 operator CLI, or rootd ── svc.sock ─►│ issuer + task registry · approvals queue│◄── jwks ────────┘
                                      │ audit log: hash-chained JSONL segments  │  (127.0.0.1:18180)
                                      └─────────────────────────────────────────┘
```

## 2. Components and interfaces

### 2.1 One binary

`agentbox-identity` is one Go binary (`cmd/agentbox-identity`). Each control command is an HTTP/JSON client of the
control socket and prints the daemon's reply as is.

| Command | Does |
|---|---|
| `serve -dir D -policy P [-listen 127.0.0.1:18180] [-audit F] [-volatile-audit] [-approval-timeout 1m]` | The daemon: issuer, broker, control socket, discovery listener |
| `task create -dir D [-id task_<ULID>] [-scope S]... [-ttl 5m]` | Registers a task and prints its id, pass and socket. Mints an id when none is given. |
| `task list -dir D`, `task revoke -dir D ID` | Lists tasks; revokes one |
| `approvals -dir D`, `approve -dir D ID`, `deny -dir D ID` | Lists parked requests; decides one |
| `agent -socket S METHOD PATH [BODY]` | The sample agent. Reads its pass from `AGENTBOX_TASK_TOKEN`. |
| `upstream [-listen 127.0.0.1:18182] [-issuer URL] [-name notes]` | The stand-in "notes" service |
| `audit verify FILE` | Checks the hash chain across every segment |

The CLI checks the form of task and approval ids before it builds a URL, refuses unused arguments, and exits 1 when a
reply is cut off or can't be written (DECISIONS 18). Planned commands: `task create -group G` (#11), `version` (#82),
`doctor` (#65), `policy check` (#66), `audit archive` (#89), `audit verify -journal` (#13), `approvals watch` (#73),
`status` (#84), and `serve -issuer-url` (#92).

### 2.2 Sockets and listeners

| Listener | Path or address | Mode | Who connects | Limits |
|---|---|---|---|---|
| Control | `<dir>/svc.sock` | 0600 in a 0700 dir; milestone 4: 0660, group `agentbox-identity-admin`, in a 0711 dir (#91) | The operator's CLI, or agentbox's rootd | 5 s to send headers, 30 s idle, 16 KiB headers, 64 KiB bodies; milestone 3 adds read and write timeouts and a connection cap (#85) |
| Task socket | `<dir>/t/<task>/identity.sock` | 0600 in a 0700 dir; milestone 3: 0660 in a 2750 dir of the agent's group (#11) | The task's sandbox, which mounts the dir | 5 s headers, 1 min to read a request, approval timeout plus 1 min to write, 30 s idle, 16 KiB headers, 32 connections |
| Discovery | `127.0.0.1:18180` (TCP, loopback only) | | Services, to fetch keys | 5 s for each of headers, read, write and idle; 16 KiB headers; 64 connections |

`<dir>` is `/run/agentbox-identity` on a box, the same layout agentbox's brokers use (DECISIONS 12). A task socket path
is the absolute dir plus 48 bytes. The daemon allows 103 bytes, macOS's `sun_path` limit, on every OS, so the absolute
`-dir` is at most 55 bytes; `serve` checks this at start (`TestLongDirRefused`). Discovery stays on loopback. From milestone 5,
services on other hosts reach it through a TLS front that the operator runs (#92, §10). From milestone 4, on Linux, a
systemd socket unit holds its port across restarts (#90, §9).

### 2.3 The control API (on `svc.sock`)

| Request | Body | Reply |
|---|---|---|
| `POST /tasks` | `{"id", "scopes", "ttl", "actor"}`; milestone 3 adds `"group"`, the group that may connect (#11) | 201 `{"task", "token", "socket", "expires"}`. The pass is shown once and never stored. |
| `GET /tasks` | | 200, live tasks and those that ended less than a minute ago |
| `POST /tasks/{id}/revoke` | `{"actor"}` | 200 `{"revoked"}` after the grace and drain (§6), with `audit_error` if its record failed; 404 for an unknown id |
| `GET /approvals` | | 200, parked requests, oldest first |
| `POST /approvals/{id}/approve`, `.../deny` | `{"actor"}` | 200 with the request; 404 for an unknown id; 409 for a request that timed out or whose agent hung up, if it is among the last 1,024 that stopped waiting (an older one gets 404); 503 if its record can't be written |

Bodies are JSON with unknown fields refused. `actor` is the caller's own label, not an authenticated name (DECISIONS 9;
#12 replaces it with the peer's uid, §6). Milestone 5 adds `GET /status`: uptime, live tasks, parked approvals, open
connections, and counts of allows and denies by reason since start (#84).

### 2.4 Formats

| Format | Shape |
|---|---|
| Task pass | Compact JWS, EdDSA. Header exactly `{"alg":"EdDSA","typ":"JWT","kid":<16 hex>}`. Claims `iss, sub ("task:<id>"), aud ("agentbox-identity-broker"), exp, nbf, iat, jti, task, scope`. At most 4096 bytes. |
| Access token | The same header. Claims as the pass, with `aud: "svc:<service>"`, one `scope`, a new `jti`, `iat` and `nbf` set to the mint time, `act: {"sub": "agentbox-identity-broker"}`, and `exp` at most 30 s after that `iat` and never past the pass's. Milestone 5 adds `htm` and `htu`, the request's method and target (#93). |
| Discovery | `GET /.well-known/openid-configuration` (issuer, `jwks_uri`, `EdDSA`) and `GET /jwks.json` (one OKP Ed25519 key) |
| Policy | JSON: `services` (name to http or https base URL) and `rules` (service, method or `*`, path prefix, one scope, optional `approve`). Milestone 5 adds a CA file (#69) and a response timeout (#94) per service. |
| Audit record | One JSON object per line: `seq`, `prev` (SHA-256 of the previous line), `ts`, `type`, then the fields of the type |
| Task id | agentbox's `task_<ULID>`: 26 Crockford base32 digits, the first 0 to 7 |

### 2.5 Files

| File | Path | Mode | Notes |
|---|---|---|---|
| Runtime dir | `-dir`; `/run/agentbox-identity` on a box | 0700; milestone 3: 0711 (#11) | The daemon's user owns it. `serve` holds a `flock` on the dir itself (§6). |
| Task dirs | `<dir>/t/`, and `<dir>/t/<task>/` in it | `t/` 0711. `t/<task>/` 0700; milestone 3: 2750 in the agent's group (#11) | `t/<task>/` holds only `identity.sock`, and the task's sandbox mounts it. |
| Policy | `-policy P` | | Read once at start; milestone 5 reads it again on SIGHUP (#72). |
| Audit log | `-audit F`; default `/var/lib/agentbox-identity/audit.jsonl` | 0600 | A full file moves to `F.1`, the next to `F.2`, oldest first (§7). |

## 3. Issuer and tokens

`internal/jwt` signs and verifies; `internal/authority` is the issuer and the task registry.

- **One key per process, in memory only.** A restart makes a new key, so every pass dies with the old process. A
  service that still holds the old key accepts access tokens minted before the restart for at most 30 s plus its
  leeway (1 s at the stand-in service). There is no key file to steal and no rotation to get wrong (DECISIONS 5).
- **Strict tokens, no JWT library.** Verify accepts one header shape, one algorithm, one string audience and the exact
  claim JSON the issuer writes. Unknown, repeated or case-folded names, trailing data, non-canonical base64 and CR or LF
  are refused, so each token has one accepted spelling. A general library would bring algorithm agility, the source of
  the `alg: none` and key-confusion bugs (DECISIONS 4).
- **Lifetimes.** A pass's TTL is 1 s to 1 h. Its `exp` is rounded down to a whole second, and from the pass's `exp` on
  the broker mints no access token. So the broker stops forwarding for a pass up to 1 s before its TTL is up, and a
  1 s pass can expire at once. An access token lives 30 s, capped at the pass's `exp`. The stand-in service allows
  1 s of clock skew, so it accepts a token up to 1 s past its `exp`. Nothing renews a pass (§14).
- **Ids.** Task ids are agentbox's, so the id rootd mints is the id in the pass and in the task's audit records. As
  built, an id is never reused while the daemon runs (DECISIONS 11). To bound memory, milestone 3 keeps an ended id
  only until its pass can no longer verify (#86). A later create of that id gets a new `jti`, so the old pass, expired
  by then, still matches no new grant.
- **Discovery is OIDC-shaped, not a full OIDC provider.** It serves the issuer and its JWKS. It has no authorization or
  token endpoint, and the issuer is plain http on loopback. Milestone 5 checks two off-the-shelf libraries against it
  (#71), and lets an operator publish it on another URL behind a TLS front (#92, §10).

**Evidence.** `TestRejects` (28 cases: `alg: none`, HS256, unknown claims, forged signatures, other spellings),
`FuzzVerify` (60 s in CI on every pull request and push to `main`; a local run is in
[results/checks.txt](../../results/checks.txt)), `TestMintAccess` (one service, one scope, 30 s from the mint time,
never past the pass, none in its last second), upstream `TestLeeway` (1 s of skew, no more),
`TestCreateRefusesOverlongPass`. `FuzzVerify` alters signed tokens, so it shows that altered tokens are refused, not
that the claim parser is strict. Signing takes 26.5 µs and verifying 109 µs on the dev machine
([results/latency.txt](../../results/latency.txt)).

## 4. Broker and policy

`internal/broker` serves every task socket. Each request runs one fixed chain. Every refusal the broker makes is
`{"error": "<reason>"}` with one audit record, except a `rate_limited` refusal after the first of a run. net/http
refuses a request whose line and headers pass the 16 KiB cap plus its 4 KiB read buffer, so about 20 KiB (431), and a
connection over the cap, before the broker sees them, so those leave no record.

| Step | Refusal | Status |
|---|---|---|
| 1. Rate limit: a token bucket per task socket, a burst of 20, then 10 a second | `rate_limited` (only the first of a run is logged) | 429 |
| 2. `Authorization: Bearer <pass>` (scheme in any case) | `no_token` | 401 |
| 3. Verify the pass, then the registry | `malformed`, `bad_alg`, `unknown_kid`, `bad_signature`, `missing_claims`, `wrong_issuer`, `wrong_audience`, `expired`, `not_yet_valid`, `no_such_task`, `revoked`, `superseded_token` | 401 |
| 4. The pass's task is the socket's task | `wrong_socket` | 403 |
| 5. The path has one spelling: no `.` or `..` segment, no `//`, `;`, backslash or NUL, escaped or not, and only canonical uppercase escapes. The query must be ASCII; nothing else in it is checked, and parameters that don't parse are dropped | `bad_path` | 400 |
| 6. `/svc/<service>/...` names a known service | `unknown_service` | 404 |
| 7. The first rule in file order that matches service, method and path prefix | `no_rule` | 403 |
| 8. The pass holds the rule's scope | `out_of_scope` | 403 |
| 9. If the rule says `approve`: park, wait for a person, check the pass again | `approval_limit` 429, `bad_body` 400, `audit_unavailable` 503, `approval_denied`, `approval_timeout`, `approval_cancelled` 403; after an approval, any step 3 reason, 401 | |
| 10. Mint the access token | `expired` 401, `revoked` 401, `mint_failed` 500 | |
| 11. Write the allow record | `audit_unavailable` | 503 |
| 12. Forward, with the pass replaced by the access token and `Cookie` removed; write `access_done` after | | The service's own, or 502 if the service can't be reached. A body over 1 MiB reaches the service cut at 1 MiB: the agent gets the service's answer if it comes first, or 502 once the broker reads past the cap (`TestBodyOverCap`) |

**Decisions.**

- The agent never sends a token a service accepts; the broker exchanges the pass per request, so policy and the audit
  log see every request (DECISIONS 2).
- The path that policy checks is the path forwarded. The broker refuses tricky spellings rather than resolve them,
  because a service might resolve them another way (DECISIONS 6).
- Rules match first in file order. One rule gives one scope; a stricter rule must come before a broader one. As built,
  nothing checks that: a broad rule above an `approve` rule drops the approval, and a misspelled scope or method
  loads. Milestone 4's `policy check` refuses shadowed rules, and an `approve` rule that an earlier rule without
  `approve` can match. It warns on a method RFC 9110 doesn't define, and `serve` runs the same checks (#66, §9). A
  misspelled scope still loads.
- Bodies are capped at 1 MiB. A request that needs approval has its body read before it parks. So a parked request
  whose agent hangs up stops waiting, and the body forwarded is the one read then: it can't change after the person
  decides. The person sees the method, target and scope, not the body or headers (DECISIONS 7).
- A rate limit per socket keeps one task from filling the disk with deny records (DECISIONS 14).

**Designed, not built (milestone 3).**

- **Headers the service acts on** (#87). The method that policy checks must be the method the service acts on, as the
  path is. So a request with `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` gets 400 `bad_header`.
  A request with `Upgrade` or `Connection: upgrade` gets 400 `bad_upgrade` before policy runs: a WebSocket's messages
  would pass no policy and no audit. The broker removes the identity headers that a fronting proxy sets
  (`X-Forwarded-User`, `X-Forwarded-Email`, `X-Remote-User`, `X-Auth-Request-*`, `X-Real-IP`) before it forwards. A
  `_method` field in a form body is not checked, so a service behind the broker should turn method override off.

**Evidence.** `TestDenials` (`no_token`, `malformed`, `expired`, `unknown_kid`, `out_of_scope`, `no_rule`,
`wrong_socket`, `unknown_service` and `bad_path`, one record each), `TestTaskTokenUselessAtService`, `TestCleanPath`,
`TestFloodThrottled`, `TestAuditFailureFailsClosed`, `TestApprovalReadsBodyFirst`, `TestBodyOverCap`; the demo's 9
steps (13 checks) ([results/demo.txt](../../results/demo.txt)). Through the broker, a request takes 547 µs at p50
and 4.78 ms at p99, against 272 µs and 2.32 ms direct, on a loaded dev machine
([results/latency.txt](../../results/latency.txt)). So the broker adds about 276 µs at p50; no p99 overhead is
measured yet (#76).

## 5. Approvals

`internal/approval` holds requests that wait for a person.

- Approval is per request: the person sees the service, method, exact target (path and query) and scope, not the body
  or headers (DECISIONS 7). Milestone 5's `approvals watch` also shows the body's SHA-256 and its first 512 bytes
  (#73).
- Each task has 10 places; the 11th request gets 429 `approval_limit`. A task's waiting bodies hold at most 10 MiB.
- Ids are random (26 characters of `[A-Z2-7]`), so an id from before a restart matches no new request.
- `approve` returns 200 only when the waiting request got the decision. A request that timed out, or whose agent hung
  up, gets 409 if it is among the last 1,024 that stopped waiting; an older one gets 404. After an approval, the
  broker checks the pass again: a task revoked or expired during the wait is refused.
- Revoke denies every parked request of the task, including one that parks while the revoke runs.

**Evidence.** `TestApproval`, `TestApprovalLimit`, `TestApprovalOverControl`, `TestApprovedButRevokedMeanwhile`,
`TestRevokeRacingPark`, `TestRevokeDeniesParkedRequests`, `TestIDsNotReusedAfterRestart`, `TestApproveAfterTimeout`,
`TestDecideAfterWaitEnded`; demo step 7.

## 6. Daemon, sockets and revoke

`internal/server` owns the runtime dir and the listeners.

- **One daemon per dir.** `serve` takes a lock on the dir before it opens the log or a listener. A second `serve` exits
  before it touches either (DECISIONS 17).
- **A dir no one else can change.** The dir must belong to the daemon's user, with no group or other access. Each dir
  above it must belong to root or that user, and one that others can write needs the sticky bit. The daemon refuses
  any other dir rather than change it.
- **One socket per task.** `t/<task>/` is made 0700 with `identity.sock` 0600, and the task's sandbox mounts that dir.
  A pass is refused on any other task's socket (DECISIONS 3).
- **Revoke is a barrier.** It marks the task revoked, so later checks refuse it. It denies the task's parked requests,
  waits up to 2 s for requests already admitted, closes the socket and its connections, cancels what is left, and only
  then writes `task_revoke`. So every allow and `access_done` record of the task comes before it (DECISIONS 15).
- **Expiry.** A sweep every second closes the sockets of expired tasks and writes `task_expire`. It gives no grace, so
  it cuts requests in flight. The registry drops a task a minute after it ends.
- **Listener limits** (§2.2) on the task sockets and the discovery listener, so a task or a local process can't hold
  the daemon's connections (DECISIONS 16).

**Limits.** Revoke can't recall a request already at the service. Such a request has up to 2 s to finish; one still
running is cut off, and the service may still complete it. The control socket has header and idle timeouts, but no
read or write timeout and no connection cap (#85). Two per-task sets, the retired ids and the tasks the sweep denied,
grow for the daemon's life (#86). Only root and the daemon's user can reach a task's socket. So the sandbox gate runs
the agent as root in its container. A rootless runtime run as another user can't reach the socket, and agentbox runs
rootless podman as the agent's user (#11).

**Designed, not built (milestone 3).**

- **agentbox's broker layout** (#11, DECISIONS 22). The runtime dir becomes 0711, as `t/` already is: others may pass
  through them, but not list or change them. `task create -group G` names the group that may connect. `t/<task>/` is
  2750 in that group, and `identity.sock` is 0660. Sockets are made with their final mode (umask), with no chmod after
  `listen`, so passing through the dir opens no window. `serve` accepts 0711 and refuses any read or write bit for
  others. Rootless runtimes need this: agentbox starts each task with rootless podman as the agent's user.
  `sandbox/run.sh` runs the agent as a non-root uid in the task's group.
- **Setting the group** (#11, #63). Linux lets a process give its file only a group it is in, unless it has `CAP_CHOWN`. Under the
  systemd unit, the daemon's user is in no agent's group, so the unit keeps that one capability (§9). The daemon sets
  the dir's mode before its group: a chmod by a process outside the file's group, without `CAP_FSETID`, drops the
  setgid bit.
- **Peer credentials** (#12). The control socket reads the caller's uid from the kernel: `SO_PEERCRED` on Linux, and
  on macOS a raw `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)` in one file with its own test, so the main module stays
  standard library only. Each control record names that uid and its user name; `actor` stays only as a free-text note.
- **Control-socket limits** (#85). `svc.sock` gets a read timeout, a write timeout longer than the longest revoke, and
  a connection cap.
- **Bounded memory** (#86). The retired-id set keeps an ended id only until its pass can no longer verify (§3), and
  the sweep's denied map drops a task when the registry does. Both stay bounded after 10,000 short tasks.

**Evidence.** `TestEndToEnd`, `TestRevokeWithRequestsInFlight`, `TestSecondServeRefused`, `TestDirRefused`,
`TestDirAboveRefused`, `TestConnCap`, `TestDiscoveryLimits`, `TestRegistryShrinks`, `TestExpiryAndRevoke`. Revoke
takes effect on the next request, 1.14 ms at p50 from the revoke call ([results/latency.txt](../../results/latency.txt)).

## 7. Audit log

`internal/audit` appends one JSON record per line. Each holds `seq` and the SHA-256 of the line before it.

- **Fail closed.** The allow record is written before a request is forwarded, and a request whose record fails gets
  503. So do `task create`, `approve` and `deny`. `task revoke` takes effect anyway and says the record is missing
  (DECISIONS 8).
- **Bounded records.** Agent-set fields (method, path, service) are cut to 1 KiB with a marker, and a record must stay
  under 1 MiB, so one request can't make the log unreadable.
- **A failed write is taken back.** The partial line is truncated, and the log then refuses records until a restart.
- **Segments.** Before a record would take the file past 64 MiB, the file moves to a numbered segment, and the new file
  starts with a `rotate` record that carries the chain on. `audit verify` checks every segment.
- **Record types:** `task_create`, `task_revoke`, `task_expire`, `access`, `access_done`, `approval_wait`,
  `approval_decide`, `rotate`. A request's records name the socket's task in `socket`, and name `task` when the pass's
  signature verifies.
- **Location.** The log defaults to `/var/lib/agentbox-identity/audit.jsonl`. The daemon refuses a log under `/run`
  unless told `-volatile-audit`, because every boot clears `/run`.

**Limits.** The chain has no key, and only the running daemon holds its last hash. So whoever can write the log can
edit its last line, add lines at the end, or edit any line and rewrite every line after it. `audit verify` then still
passes. Removing the last lines, or the oldest segments, can't be detected from the files alone (#13). Records are not
fsynced, so a power loss can drop the newest records (#81). A crash in the middle of a write leaves a partial last
line, and `serve` then refuses the log (#88). Nothing removes old segments, and `serve` reads every one at start
(#89).

**Designed, not built.**

- **A detectable tail** (#13, milestone 3). Every second and at stop, the daemon writes its newest `seq` and hash to
  stderr, which systemd keeps in the journal. The daemon's user can't edit or remove journal entries. `audit verify
  -journal FILE` fails when the log ends before the newest seq there. Records from the last second before a kill can
  still be removed, and root can change both. macOS has no anchor.
- **Durable records** (#81, milestone 3). The allow record, `approval_wait`, `task_create` and `approval_decide` are on
  disk (fdatasync) before what they record goes on. A failed sync refuses the request, as a failed write does. Syncs
  are grouped: records that arrive during a sync share the next one, so one sync serves many requests. The cost per
  request goes in `results/latency.txt`.
- **A torn tail** (#88, milestone 3). At start, if the file doesn't end in a newline, the daemon appends one. Then it
  appends a `torn` record with the cut bytes' offset, length and SHA-256, chained from the last whole record, as
  agentbox does. `audit verify` skips exactly that range and names it. With #81, the request of a torn allow record
  was never forwarded, since an allow record is on disk before its request goes on. A torn `access_done` follows a
  request that was.
- **Retention** (#89, milestone 4). `audit archive -keep N` moves all but the N newest segments to an archive dir.
  Then it appends an `archive` record with the moved range's first and last seq and last hash. `audit verify` starts
  at the oldest kept segment and names the archived range. An allowed request writes 2 records of about 350 bytes
  each ([results/demo.txt](../../results/demo.txt)), so a task at its rate limit adds about 25 MB an hour.

**Evidence.** `TestTamperDetected`, `TestEditWhileOpen`, `TestChainResumesAcrossOpens`, `TestFailedWriteTakenBack`,
`TestLongPathRecordBounded`, `TestRecordLimit`, `TestRequestFieldsCut`, `TestRotation`, `TestAuditOutsideRun`,
`TestControlWithLogClosed`; demo step 9 ([results/demo.txt](../../results/demo.txt)).

## 8. Sandboxes

The broker works with any sandbox that can mount the task's socket dir. `sandbox/gate.sh` runs the agent in a podman
container whose root holds only the static binary and a static busybox, with `--network=none`, no capabilities,
`no-new-privileges`, and one bind mount: the task's socket dir (DECISIONS 13). It runs the daemon and podman as root
in the VM. A rootless runtime run as another user needs #11 (§6).

| Runtime | Gate | Interfaces inside | Start, p50 (earlier VM) |
|---|---|---|---|
| crun 1.21 | pass | `lo` only | 103 ms |
| runc 1.4.0 | pass | `lo` only | 229 ms |
| gVisor, systrap | pass | none at all | 125 ms |
| gVisor, KVM (nested) | pass | none at all | not measured: the VM died |

- On macOS, containers run in a Linux VM, so the daemon runs inside that VM, next to them, as the sandbox gate does.
- gVisor reaches a host Unix socket only with `--host-uds=open`.
- Each negative check has a control that must fail it: the host's network fails the TCP check, podman's bridge fails
  the loopback check, and a run with no revoke fails the revoke check.
- **Found:** about 10 gVisor KVM-platform starts in a row kill the Lima vz VM, twice out of two tries. The one recorded
  gate run under gVisor KVM passed. Milestone 6 repeats the loop on bare-metal KVM (#18).
- The start times come from the earlier VM, which was set up by hand before `sandbox/lima.yaml` installed the tools.

**Designed, not built (milestone 6).**

- **A vsock bridge** (#19). Firecracker and Kata can't bind-mount a host socket. So the guest's
  `/run/identity/identity.sock` forwards over vsock to the host's task socket, and only to it.
- **A Linux host without Lima** (#75). `sandbox/run.sh` runs straight on a Linux host with podman, with the binary
  built for the host's arch.

**Evidence.** [results/sandbox.txt](../../results/sandbox.txt) holds the last gate run and its tool versions, not how
the VM was made. The VM was made from `sandbox/lima.yaml` alone, with the command at the top of that file, in the run
that commit 6dc8152 added. Start times: [results/startup.txt](../../results/startup.txt), from the earlier VM. The
crash: [results/kvm-nested-crash.txt](../../results/kvm-nested-crash.txt).

## 9. Install and operations (designed, not built)

v1 must install on a machine its user doesn't build on. Milestone 4.

- **Releases** (#61, #82): `make release VERSION=<v>` builds a tarball per OS and arch (linux/amd64, linux/arm64,
  darwin/arm64), `SHA256SUMS`, and a minisign signature, as agentbox does. Two builds of one commit are byte for byte
  the same. `agentbox-identity version` prints the release version, the commit and the Go version; a dev build says
  `dev`.
- **A first run** (#61, #62): the tarball also holds the demo and its policy, and `install.sh` installs them. Run from
  an install, the demo uses the installed binary instead of building one. So it needs no Go toolchain, and it prints
  `ALL PASS`. The kill test in `PLAN.md` times this.
- **Install** (#62): `install.sh <version>` checks the sum and the signature against the pinned public key before it
  writes anything. It needs `minisign` on the target (`sudo apt install minisign`, or `brew install minisign`), and
  stops with that hint if it is missing.
- **Service** (#63, #64): on Linux a systemd unit with its own user, `RuntimeDirectory=agentbox-identity` with
  `RuntimeDirectoryMode=0711` (#11 makes `serve` accept 0711; systemd's default, 0755, it refuses),
  `StateDirectory=agentbox-identity`, and the usual hardening (`ProtectSystem=strict`, `NoNewPrivileges`,
  `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute`). `RuntimeDirectoryPreserve=yes` keeps the dir when
  the service stops; by default systemd removes it, and the socket unit's `svc.sock` with it. The unit keeps one
  capability, `CAP_CHOWN` (`AmbientCapabilities=` and `CapabilityBoundingSet=`), so `task create` can give a task dir
  its agent's group (#11, §6). On macOS, a launchd agent for development.
- **Socket units** (#90, DECISIONS 21): `agentbox-identity.socket` binds the discovery port and `svc.sock`, with
  `SocketMode=0660` and `SocketGroup=agentbox-identity-admin` (#91), and `serve` takes them from systemd. So while the
  daemon is down, no other process can bind the discovery port (§11). macOS, a development platform, stays open to
  this. On Linux, a `tmpfiles.d` entry makes the runtime dir at boot, 0711 and owned by the daemon's user. A dir that
  the socket unit made would belong to root, and the service's start would then hand everything in it, `svc.sock` too,
  to the daemon's user and group.
- **Operators** (#91): `svc.sock` is 0660, group `agentbox-identity-admin`, in the 0711 dir. Operators join the group
  and run the CLI as themselves, so the control records name each person's uid (#12). A command run with sudo records
  uid 0.
- **Checks** (#65, #66): `doctor` checks the dir's owner and modes, the lock, the socket path lengths, the policy, the
  audit chain, free space and the discovery listener, and names the fault. `policy check FILE` runs the daemon's own
  loader. It then refuses a rule that an earlier rule always matches first, and an `approve` rule whose requests an
  earlier rule without `approve` can match. It warns on a method that RFC 9110 doesn't define. `serve` runs the same
  checks at start.
- **Retention** (#89): `audit archive` (§7). `doctor` warns when the log's disk has under 1 GiB free.
- **Upgrade and uninstall** (#67): an upgrade keeps the audit chain verifying across versions. Uninstall leaves the
  audit log. A restart revokes every task, so an upgrade is done between task runs.
- **Docs** (#68): `docs/wiki/Install.md`, `Operate.md` and `Write-a-policy.md`, with each command run by a docs test.
- **Platforms:** Linux is the service target; macOS is for development; CI gains a macOS job (#83). On macOS,
  containers run in a Linux VM, so the daemon runs in that VM (§8). Windows is out of scope (§14).

## 10. Services (designed, not built)

v1 must be easy to put in front of a real service. Milestone 5.

- **TLS to the service** (#69): a service in the policy can name a CA file, and the broker trusts only it for that
  service. A certificate from any other CA is refused with `upstream_tls`.
- **Services on other hosts** (#92, DECISIONS 20): the daemon keeps listening on loopback only.
  `serve -issuer-url https://...` sets `iss` and `jwks_uri` to a published URL. A TLS reverse proxy that the operator
  runs serves that URL, with only the two discovery paths. A service refetches keys on an unknown kid, so it follows
  the daemon's restarts.
- **The `verify` package** (#70): middleware for Go services that fetches the JWKS from discovery, refetches on an
  unknown kid at most once a second, and checks audience, expiry and scope.
- **Tokens bound to their request** (#93): access tokens carry the request's method and target (`htm` and `htu`, as in
  DPoP), and `verify` refuses one used for another method or target.
- **A response timeout per service** (#94): set in the policy, 30 s by default. Past it the agent gets 504
  `upstream_timeout`, and `access_done` records it.
- **Interop** (#71): two off-the-shelf JWT libraries in two languages, named in `results/services.txt`, accept access
  tokens using only the discovery document and refuse a task pass. The check lives in its own module, so the main
  module stays standard library only.
- **The service author's page** (#74): `docs/wiki/Write-a-service.md` gives the access token's claims, discovery, the
  `verify` package, the interop libraries and a TLS front for discovery, with a runnable example.
- **Operators** (#14, #72, #73, #84): approve a rule for a task's life; reload the policy on SIGHUP without dropping
  tasks; `approvals watch`, which shows each parked request with its body's SHA-256 and first 512 bytes; a status
  endpoint on the control socket (§2.3).

## 11. Security model

**Assets:** the services' data, the audit record of what each task did, and the operator's control of tasks.
**Adversary:** a hijacked agent inside a sandbox (prompt injection), with full control of what its task sends through
its socket. Also local processes on the host that are not the daemon's user, and a stolen token in transit.

| Threat | What holds | Evidence |
|---|---|---|
| A pass leaks out of a task | Services refuse it (`wrong_audience`). The broker refuses it on any other task's socket (`wrong_socket`). | `TestTaskTokenUselessAtService`, `TestDenials`; demo steps 3, 6 |
| An access token leaks | Good for one service, one scope and 30 s, plus the service's leeway (1 s at the stand-in service). Within that time it works for any request of its scope at that service (#93). | `TestMintAccess`, upstream `TestLeeway` |
| A forged or altered token | Ed25519 signature; strict parsing refuses other algorithms, unknown claims and other spellings. | `TestRejects`, `FuzzVerify` |
| A path the service reads another way | One spelling only: `.` and `..` segments, `//`, `;`, backslash, NUL and non-canonical escapes in the path are refused, not resolved. The query is checked only for bytes outside ASCII. | `TestCleanPath`, `TestDenials` |
| Headers the service acts on: a method override, an upgrade, or an identity header that a fronting proxy sets | Not as built: the broker forwards the agent's headers except `Authorization`, which it replaces, `Cookie`, which it removes, and the `Forwarded`, `X-Forwarded-*` and hop-by-hop headers that Go's proxy removes. Milestone 3 refuses a method override and an upgrade with 400, and removes the identity headers (#87, §4). | milestone 3 gate |
| A task goes rogue | Revoke: the next request is refused, and the socket closes after a 2 s grace for forwarded requests. | `TestRevokeWithRequestsInFlight`; demo step 8 |
| A risky request | A rule can make each such request wait for a person, who sees the exact target, but not the body or headers (#73). | `TestApproval`; demo step 7 |
| Hiding an access | Every request is logged before it is forwarded; an edited, deleted or inserted line breaks the chain, with the limits in §7. | `TestTamperDetected` |
| A task floods its socket, its approvals or its connections | A rate limit per socket, 10 waiting approvals, 32 connections, and timeouts on its socket. | `TestFloodThrottled`, `TestApprovalLimit`, `TestConnCap` |
| A task fills its socket's dir to stall its revoke | The daemon removes at most 100 entries there, enters no tree, and follows no link out of it. | `TestRevokeWithPlantedDir` |
| A local user swaps or prepares the runtime dir | The daemon refuses a dir it doesn't own, one others can open, or one under a dir others could rename in. | `TestDirRefused`, `TestDirAboveRefused` |
| A local user serves its own keys on the discovery port while the daemon is down | Not in v1 as built. Milestone 4: on Linux, systemd socket units hold the port and `svc.sock` across restarts (#90). macOS stays open to it. | milestone 4 gate |
| An agent escapes through the network | Its sandbox has no network; its only path out is its socket. | [results/sandbox.txt](../../results/sandbox.txt) |

**What doesn't hold, in v1 as built.**

- The sandbox gate runs the agent as root inside its container, because the socket is 0600 and owned by the daemon's
  user. A rootless runtime run as another user, as agentbox runs podman as the agent's user, can't reach it (#11).
- The `actor` in control records is self-asserted (#12). Under a service unit with its own user, operators would reach
  `svc.sock` only through sudo, so the uid would be 0 for everyone until #91.
- The audit chain doesn't catch changes at the end of the log, or a rewrite of everything after an edit, by whoever
  can write the file (§7, #13). Records are not fsynced (#81).
- Revoke can't recall a request already at the service (§6).
- Nothing authenticates discovery, on loopback either. While the daemon is down (a crash, a restart, an upgrade, the
  check of the log at start), any local user can bind 127.0.0.1:18180 and serve its own keys. A service that refetches
  keys on an unknown kid then accepts that user's tokens, for any service and scope. On Linux, systemd socket units
  close this in milestone 4 (#90); macOS, a development platform, stays open to it.
- The broker forwards the agent's headers as sent, except `Authorization`, `Cookie`, and the `Forwarded`,
  `X-Forwarded-*` and hop-by-hop headers that Go's proxy removes. A `POST` with
  `X-HTTP-Method-Override: DELETE` matches a `POST` rule, and frameworks such as Rails and Symfony then act on it as a
  `DELETE`, without the `DELETE` rule's approval. Identity headers that a fronting proxy sets reach the service as the
  agent wrote them. An `Upgrade` request is forwarded with its access token; if the service switches protocols, the
  broker can't follow, so the agent gets 502, and the service's side of the connection stays open (#87).
- An approval shows no body or headers: a person approves a `POST` without seeing what it sends (#73).
- An access token isn't bound to its request. For its 30 s, whoever holds it can make any request of its scope at that
  service, including one a rule would park. An http upstream sends it in clear (#93).
- A process running as the daemon's user, or root, can do anything the daemon can.

To report a vulnerability, see `SECURITY.md`.

## 12. Failure modes

| Failure | What users see | Recovery | Evidence |
|---|---|---|---|
| The daemon stops or crashes | Every task socket stops answering; agents get a connection error. After a crash the socket files stay until the next `serve` removes them. Services refuse its access tokens after at most 30 s plus their leeway (1 s at the stand-in service). | Start `serve` again. Then create each task again and start a new sandbox for it: a running container still mounts the old, deleted dir. Passes from before the restart stay invalid. | `TestKeysAfterIssuerRestart` (a service takes the new key); the rest is not tested |
| The policy file doesn't load | `serve` exits before it opens the log or a socket: with the open error for a missing or unreadable file, or with `policy:` and the reason. | Fix the file and start `serve` again. | `TestLoadRejects` (the loader); `serve`'s exit is not tested |
| A policy typo that loads | A misspelled scope or method loads, and its requests get `out_of_scope` or `no_rule`. A broad rule above an `approve` rule drops the approval. | Check the rules before a restart. From milestone 4, `policy check` and `serve` refuse shadowed rules and warn on unknown methods (#66). | Not tested; #66 adds the checks |
| The discovery port is taken | `serve` exits with the listen error before any socket serves. | Stop the other process, or start `serve` with another `-listen` and point services at it. | Not tested |
| The audit log fills its disk, or a write fails | Requests get 503 `audit_unavailable`; `task create`, `approve` and `deny` fail; revoke still works. | Free the disk, then restart `serve`; the partial line was taken back, so the chain verifies. From milestone 4, `audit archive` moves old segments out (#89), and `doctor` warns below 1 GiB free (#65). | `TestFailedWriteTakenBack`, `TestAuditFailureFailsClosed`, `TestControlWithLogClosed` |
| A crash or power loss in the middle of a write | The log ends in a partial line, and `serve` refuses to start. | Move the log aside and start `serve` with a new `-audit` path; the new chain has no link to the old one. From milestone 3, `serve` appends a `torn` record and starts (#88). | `TestTamperDetected` (a cut line fails the chain); #88 adds the `torn` record |
| The audit chain is broken at start | `serve` refuses to start and names the line. | Keep the file as evidence, start with a new `-audit` path, and investigate. | `TestTamperDetected` |
| A second `serve` on the same dir | It exits before it touches a socket or the log. | Use another dir, or stop the first. | `TestSecondServeRefused` |
| The runtime dir has the wrong owner or modes | `serve` refuses it and names the dir. | Fix the owner and modes, or use another dir. | `TestDirRefused`, `TestDirAboveRefused` |
| The sandbox can't reach the task socket | The container fails to start, because the runtime can't open the mount source, or the agent's connect fails with `ENOENT` or `EACCES`. The broker logs nothing. As built, only root and the daemon's user can reach a task dir. | Start the container as root, as the sandbox gate does, or with rootless podman as the daemon's user. From milestone 3, a member of the task's group can mount it (#11). On macOS, run the daemon inside the Linux VM that runs the containers. | Not tested: every sandbox run so far ran as root ([results/sandbox.txt](../../results/sandbox.txt)); #11 adds the group |
| A task exceeds its rate limit | 429 `rate_limited`, one record per run. | Slow down; the bucket refills at 10 a second. | `TestFloodThrottled` |
| Nobody answers an approval | 403 `approval_timeout` after the approval timeout (1 min by default). | The agent tries again; the operator watches `approvals`. | `TestApprovalTimeout` |
| A service is down | 502 when the dial fails: at once for a refused connection, or after 30 s for a host that drops packets. An `access_done` record has the status. | The agent tries again. | Not tested |
| A service takes a request and never answers | No timeout ends it: the request waits until the agent hangs up or the task ends, and holds 1 of the task's 32 connections. | The agent sets its own timeout; revoke the task to free its connections. From milestone 5, a response timeout per service gives 504 `upstream_timeout` (#94). | Not tested; #94 adds the timeout |
| A request body over 1 MiB | The allow record is written, and the service gets at most the first 1 MiB. If the service answers before the broker reads past the cap, the agent gets that answer. If not, the broker drops its connection to the service, and the agent gets 502 (`TestBodyOverCap`). Under an `approve` rule the agent gets 400 `bad_body` before it parks. | Keep bodies under 1 MiB. Check the service for a partial effect. | `TestBodyOverCap` |
| A revoke while a request is at the service | The request gets up to 2 s; then the broker closes its connection, and its `access_done` record says 502 or `response_cut`. | Nothing: the task is gone. Check the service for a partial effect. | `TestRevokeWithRequestsInFlight` |
| A task outlives its pass | At its `exp`, every request gets 401 `expired`, and within 2 s of its `exp` the sweep closes its socket, cutting requests in flight. | Create a new task and a new sandbox. Set `-ttl` to the task's length, at most 1 h (§14). | `TestExpiryAndRevoke`, `TestSweepAndBadInput` |
| The host clock steps | Forward by S: passes expire S early. Back by S: a pass verifies S longer, but the sweep runs on the monotonic clock and still closes the task's socket at the end of its TTL. Passes made in the last S seconds get `not_yet_valid` until the clock catches up (1 s of leeway). Records keep their order by `seq`. | After a backward step, wait, or create those tasks again. | Not tested |
| A service's clock differs from the issuer's | Access tokens start at `iat` and live 30 s. With the stand-in's 1 s of leeway, a service more than 1 s behind refuses a new one as `not_yet_valid`. One that is d seconds ahead takes it for d seconds less, and refuses it at once from 31 s ahead. | Run NTP on both hosts. Give a library 1 s of leeway, as the stand-in service has. | `TestLeeway` (the stand-in's 1 s of leeway) |
| A restart of the host | `/run` is cleared, so every task is gone; the audit log under `/var/lib` remains. | Start `serve`; create the tasks and their sandboxes again. | Not tested |

## 13. Build order and gates (about 7 to 9 weeks to v1, the owner plus AI agents)

Each gate must pass before the next milestone starts. The Gate column is the GitHub milestone's gate, word for word,
and each piece of work is an issue in its milestone.

| # | Build | Gate | Evidence | Effort (working days) |
|---|---|---|---|---|
| 1 | Option A on one machine: issuer, broker, policy, approvals, revoke, audit, control socket, demo | an agent reaches the stand-in service only with its task pass; an expired pass, a pass out of scope and a pass on another task's socket are refused; revoke refuses the next request and removes the socket; every audit record names its task and audit verify passes. | [results/demo.txt](../../results/demo.txt) (ALL PASS) | done |
| 2 | Sandboxed tasks (§8): the Lima VM, the in-container check, controls | under crun, runc, gVisor systrap and gVisor KVM, an agent in a --network=none container reaches the service only through its socket; a TCP connect to the service fails; revoke cuts off the running container; the host-network, bridge-network and no-revoke controls each fail the one check they guard; the VM is built from sandbox/lima.yaml alone. | [results/sandbox.txt](../../results/sandbox.txt) | done |
| 3 | Hardening (§4, §6, §7): the review fixes (#23 to #35 and #37; #36 closed in milestone 2, whose gate needed it), non-root agents (#11), peer credentials (#12), a detectable audit tail (#13), fsync (#81), control-socket limits (#85), bounded per-task memory (#86), header and upgrade checks (#87), a torn tail (#88), fuzzers (#59, #60) | every confirmed review finding is fixed, and each code fix has a test that fails on the old code (#23-#37, done); sandbox/gate.sh passes with the agent as a non-root uid in its task's group under crun, runc and gVisor, and a uid outside the group gets EACCES; control records carry the caller's uid from the kernel; with the daemon under systemd, removing the last audit record as the daemon's user and restarting makes audit verify -journal fail; a log cut mid-line starts with a torn record, and audit verify names the range; a failed sync refuses the request; a method-override header or an upgrade gets 400, and identity headers never reach the service; a slow-body client on svc.sock is cut off; after 10,000 short tasks expire, the per-task sets are bounded; each of the 4 fuzz targets runs 24 h at the milestone's last commit with 0 failures. | CI, `results/fuzz-24h.txt`, [results/latency.txt](../../results/latency.txt) | 6 to 8 days |
| 4 | Install and operate (§9): signed releases with the demo (#61), `version` (#82), `install.sh` (#62), the systemd unit (#63), socket units (#90), an operators group (#91), a launchd agent (#64), `doctor` (#65), `policy check` (#66), `audit archive` (#89), upgrade and uninstall (#67), wiki pages (#68), a macOS CI job (#83) | on a clean Ubuntu 26.04 VM (arm64 and amd64) and a clean macOS account, with minisign installed, a release installs with install.sh after it checks the SHA-256 and the signature, and a tampered tarball, sum or signature is refused; the installed release's demo prints ALL PASS with no Go toolchain; the systemd unit starts at boot as its own user, systemd-analyze security rates it 3.0 or lower, and with the service stopped a non-root user's bind of the discovery port fails; a member of agentbox-identity-admin runs task create and approve without sudo, and both records name that member's uid; doctor passes on a good install and names each of 7 planted faults (a runtime dir others can write, a second daemon holding the lock, a -dir over 55 bytes, a policy that fails to load, a broken audit chain, the discovery port held by another process, under 1 GiB free for the log); policy check refuses a policy whose approve rule an earlier rule shadows; after audit archive -keep 2, audit verify passes and names the archived range; an upgrade keeps the audit chain verifying; uninstall leaves only the audit log. | `results/install-ubuntu-arm64.txt`, `results/install-ubuntu-amd64.txt`, `results/install-macos.txt` | 9 to 11 days |
| 5 | Services and operators (§10): https upstreams with a pinned CA (#69), the `verify` package (#70), interop (#71), a published issuer URL (#92), tokens bound to their request (#93), a response timeout per service (#94), rule approval for a task's life (#14), policy reload (#72), `approvals watch` (#73), a status endpoint (#84), the service author's page (#74) | an https upstream with a pinned CA works, and one with any other certificate is refused; a service that never answers gets 504 upstream_timeout after its timeout; verify refuses an access token used for another method or target; verify and two off-the-shelf JWT libraries in two languages (named in results/services.txt) accept access tokens using only the discovery document, and refuse a task pass; a service on a second VM that knows only the published discovery URL accepts access tokens and keeps working across a daemon restart; a rule approved for a task's life lets the next 10 matching requests through without parking, and none under another rule; a SIGHUP policy reload changes decisions for new requests with 0 dropped connections; approvals watch shows a parked request within 1 s, with its body's SHA-256 and first 512 bytes; the status endpoint's counts match a known run. | CI, `results/services.txt` | 8 to 10 days |
| 6 | KVM sandboxes (§8): the gVisor KVM start loop on bare metal (#18), Firecracker and Kata over vsock (#19), the gate on a Linux host without Lima (#75) | on a bare-metal x86 KVM host, sandbox/gate.sh passes under Firecracker and Kata (the task socket over vsock) and gVisor's KVM platform, with every control failing its check; 1000 gVisor KVM-platform container starts in a row complete; the nested-KVM VM crash on macOS is reported upstream with a repro. | `results/sandbox-kvm.txt`, `results/startup-kvm.txt` | 5 to 7 days, plus setting up the PC |
| 7 | Benchmark and first release: benchmark suite (#76), attack suite (#77), clean-machine Quickstarts (#78), outside review (#79), signed v1.0.0 (#80), the social preview (#20) | with Go installed (not timed), the Quickstart reaches ALL PASS within 5 minutes on a clean Ubuntu VM and a clean macOS account; on a 4-vCPU Linux VM at load under 1, with each task sending 10 requests a second and audit syncs on, broker overhead, revoke-to-deny time and mint rate are measured at 1, 10 and 100 concurrent tasks, p99 overhead at 100 tasks is under 10 ms, and 10,000 live tasks run with their memory reported; one attack per row of the security model's threat table fails, plus pass replay at the service, alg-none and resigned tokens, path tricks, method-override and identity headers, WebSocket upgrades, header and body floods, slow clients, discovery squatting while the daemon is down, a shadowed approval rule, approval id reuse and revoke races; an outside review of the threat model and the code is done, and each finding is fixed or accepted in writing; v1.0.0 is signed with minisign, ships SHA-256 sums, and builds byte for byte the same twice. | `results/quickstart-ubuntu.txt`, `results/quickstart-macos.txt`, `results/bench-*.txt`, `results/attacks.txt`, `results/outside-review.md` | 6 to 8 days, plus the review's own time |

## 14. Out of scope for v1 (decided)

- **Option B, per-task network identities** (tsnet nodes on a local Headscale, #15). It serves raw-TCP services, but
  it pulls in a large dependency tree, needs a network inside the sandbox, and can't park a single request for
  approval (DECISIONS 1). v1 covers HTTP.
- **agentbox integration** (#16, #17). rootd creating the pass at task start and agentbox's signed approvals need
  changes in agentbox. The control socket is shaped for rootd to call. But agentbox starts each task with rootless
  podman as the agent's user, which needs the 0711 dir and the task's group (#11, milestone 3).
- **Persistence across restarts.** The key and the tasks live in memory, by design (DECISIONS 5).
- **Tasks longer than 1 hour.** A pass lives at most 1 h and can't be renewed, so a longer task needs a new task and a
  new sandbox. Renewal would need a way to hand a running sandbox a new pass.
- **Remote brokers.** The broker runs on the host that runs the sandboxes, and listens on loopback and Unix sockets
  only. Services on other hosts are in v1: they get the keys through a published issuer URL (#92, §10).
- **Non-HTTP protocols** through the broker, and streams longer than the approval timeout plus 1 minute. From
  milestone 3, an upgrade request is refused (#87).
- **Windows.** The daemon uses `flock` and `O_DIRECTORY`.
- **A full OIDC provider**: authorization and token endpoints, human logins, refresh tokens.
- **Hardware-held signing keys** (TPM, HSM).

## 15. Reviews

| Review | Result |
|---|---|
| Full review of the code: 8 dimensions, 3 rounds, 3 verifiers per finding | 57 findings: 56 confirmed by at least 2 of the 3 verifiers (30 by all 3), 1 rejected. By the verifiers' vote, 10 medium and 46 low, none high. All 56 fixed in 15 grouped issues (#23 to #37). Each fix was checked by 2 more reviewers, one of them trying to break it, and both passed every fix ([results/review.txt](../../results/review.txt)). The review stopped at its cap of 3 rounds, and round 3 still found 14 new confirmed findings, so more rounds might find more. |
| Outside review of the threat model and code | Not done yet: milestone 7 (#79). |
