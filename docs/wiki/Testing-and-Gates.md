# Testing and gates

This page holds the evidence: what was run, where, and what it showed. The raw output of each run is in `results/`.

## Where it ran

An Apple M5 Pro Mac, macOS 26, Go 1.26.11. The machine was shared with other virtual machine workloads during the runs,
so latency tails vary between runs. Each results file with timings records the load average of its run, from 24 in
[results/quickstart.txt](../../results/quickstart.txt) to 52 in [results/latency.txt](../../results/latency.txt).

## Unit and integration tests

`go test -race ./...` covers each package. The end-to-end tests in `internal/server` use real Unix sockets, the
control API and the stand-in service. The CLI's tests run it as a process of its own against a real control socket,
and check its exit code and output. The tests in `sandbox` need no VM. They run the in-container check, the version
banner and the scripts' choice of runtime, with stand-ins for the tools. They read `lima.yaml` and the scripts for
the rest. The tests in `docs` read the docs, and check what they say against `go.mod`, `scripts/demo.sh` and
`results/`. They also run the Quickstart's wait for the daemon, and check that the docs name each kind of change the
audit chain doesn't catch. Output: [results/checks.txt](../../results/checks.txt).

| Case | Tests |
|---|---|
| The agent reaches the service with its pass | `TestAllowWithTaskIdentity`, `TestEndToEnd` |
| The pass is refused by the service itself | `TestTaskTokenUselessAtService`, upstream `TestScopeAndAudience` |
| The service takes a restarted daemon's tokens and refuses the old one's; it keeps no failed key fetch, and fetches keys at most once per interval | upstream `TestKeysAfterIssuerRestart`, `TestFetchKeys` |
| A task that stalls its body, or doesn't read its reply, holds up no other task's request at the service | upstream `TestStalledTaskHoldsUpNoOther` |
| Expired pass | `TestDenials/expired`, `TestExpiryAndRevoke`, `TestLastSecondDenied` |
| Out of scope | `TestDenials/out_of_scope`, `TestMintAccess` |
| An access token lives 30 s from its mint time, capped at the pass; the stand-in service takes it until 1 s past its `exp`, and no later | `TestMintAccess`, upstream `TestLeeway` |
| Pass on another task's socket | `TestDenials/wrong_socket`, `TestEndToEnd` |
| Revoke, including open connections and parked approvals | `TestRevoke`, `TestEndToEnd`, `TestRevokeRacingPark`, `TestRevokeDeniesParkedRequests`, `TestApproval`, `TestApprovedButRevokedMeanwhile` |
| Revoke with 100 requests in flight lets those already forwarded finish, and refuses the rest | `TestRevokeWithRequestsInFlight`, `TestRevokeWaitsForRequestPastItsCheck`, `TestDrainAfterRevoke` |
| Every allow and `access_done` record of a revoked task comes before `task_revoke` | `TestRevokeWithRequestsInFlight` |
| A request still running after the wait, or an agent that stops reading, is cut off | `TestRevokeCutsStuckRequest`, `TestRevokeAgentNotReading` |
| A revoke that races the create of the same task leaves no socket, and `task_create` comes first | `TestRevokeRacingCreate` |
| A request that parks just after a revoke is denied at once and never listed, and `task_revoke` counts it | `TestRevokeRacingPark`, `TestParkAfterDenyTask`, `TestDecisionBeatsEndedContext` |
| A revoke that waits for its task's requests holds up no create, and no revoke of another task | `TestRevokeHoldsUpNoOtherTask` |
| Approval: approve, deny, timeout | `TestApproval`, `TestApprovalTimeout`, `TestApprovalOverControl` |
| At most 10 requests of a task wait at once; one more gets 429 `approval_limit` | `TestApprovalLimit`, `TestReserveLimit` |
| A request whose body is still on its way counts toward the 10, and gets 400 `bad_body` at the approval timeout | `TestStalledBodiesHoldPlaces` |
| An approval id from before a restart matches no request after it | `TestIDsNotReusedAfterRestart` |
| `approve` or `deny` after a timeout gets 409; an approval as the wait ends releases the request, or gets 409 | `TestApproveAfterTimeout`, `TestDecideAfterWaitEnded`, `TestDecisionRacesEndOfWait` |
| A waiting request stops when its agent hangs up, and its record says `approval_cancelled`; when its task expires, the sweep denies it | `TestParkedRequestLeavesWithItsAgent` |
| A request that needs approval is read before it waits: the service still gets its body, and one over 1 MiB gets 400 `bad_body` | `TestApprovalReadsBodyFirst` |
| A body over 1 MiB reaches the service cut at 1 MiB. The agent gets the service's answer if it comes first, or 502 once the broker reads past the cap | `TestBodyOverCap` |
| Path tricks refused: dot segments, `;` parameters such as `..;`, escaped slashes, escapes Go would not write | `TestDenials/traversal`, `TestDenials/encoded_slash`, `TestDenials/parameter_traversal`, `TestDenials/path_parameter`, `TestCleanPath` |
| The `Authorization` scheme in any case, with one or more spaces after it | `TestBearerScheme` |
| Audit names the task, and the chain goes on across a restart | `TestDenials`, `TestChainResumesAcrossOpens` |
| An edited, deleted, moved or inserted line breaks the chain, and so do a cut line and an unknown field | `TestTamperDetected` |
| Read on its own, the log does not show an edit of the last line, lines added at the end, a dropped tail, or an edited, deleted or inserted line with every line after it rewritten to match | `TestTamperDetected` |
| The running daemon's next record breaks the chain after such a change to the file it has open, but not after a restart, or in an edited copy moved over the file | `TestEditWhileOpen` |
| A refused token with a valid signature, such as another task's expired pass, is logged under its own task | `TestRefusedTokenNamesItsTask`, `TestDenials` |
| Records and approval requests show the target the service gets: the escaped path and the query, with `&` as itself | `TestApprovalShowsForwardedTarget`, `TestApprovalOverControl` |
| A request refused before `/svc/<service>` is stripped records the whole target as sent | `TestRefusedRecordsTargetAsSent` |
| A byte outside ASCII in the query that isn't percent-encoded is refused | `TestDenials/homoglyph_in_query`, `TestDenials/invalid_UTF-8_in_query` |
| Fail closed when the audit log can't be written | `TestAuditFailureFailsClosed` |
| `task create`, `approve` and `deny` fail when their record can't be written; `task revoke` still revokes | `TestControlWithLogClosed`, `TestDecisionLoggedFirst` |
| The CLI refuses an id of the wrong form, such as `ID/approve?`, and any argument it doesn't use; it exits 1 when a reply breaks off or can't be written, and prints none of a reply that breaks off | `TestBadIDRefused`, `TestValidID`, `TestExtraArgsRefused`, `TestCutReplyFails`, `TestUnwritableReplyFails` |
| A response that breaks off, from the service or by a revoke, still gets its `access_done` record | `TestCutResponseLogged` |
| A 600 KB request or a failed write leaves a log that verifies | `TestLongPathRecordBounded`, `TestLongRequestLineRefused`, `TestRecordLimit`, `TestRequestFieldsCut`, `TestFailedWriteTakenBack` |
| A task that floods its socket is throttled, and other tasks still get through | `TestFloodThrottled` |
| A connection that stalls its body or stops reading its reply is closed; a 64 KiB header gets 431 | `TestSlowLorisClosed`, `TestSlowReaderCut`, `TestLongHeaderRefused` |
| A task socket serves at most 32 connections; another task still gets through, and a revoke at the cap returns | `TestConnCap` |
| The discovery listener closes idle and stalled connections, refuses a 64 KiB header and caps its connections | `TestDiscoveryLimits` |
| After 10,000 tasks of one second expire, the registry holds only the live task, and no ended id can be created again | `TestRegistryShrinks`, `TestPrune` |
| A dropped task's pass still says `revoked`; a task with a request under way keeps its entry | `TestPrune` |
| Rotation keeps one chain across segments, also once the oldest are moved away or while a check runs | `TestRotation`, `TestVerifyDuringRotation` |
| The audit log's default is outside `/run`, and `serve` refuses one under it | `TestAuditOutsideRun` |
| A second `serve` on a dir in use exits before it touches a socket or the log; the first keeps its sockets, and its task's pass still works | `TestSecondServeRefused` |
| The lock is on the dir itself: removing the files in it doesn't free it, and a release does | `TestDirLocked` |
| A runtime dir of another user, one that others can open, or a symlink, is refused; none is chmodded | `TestDirRefused` |
| A runtime dir inside a dir that others can write to with no sticky bit is refused and not made, also through a symlink, or through a link in that dir that points out of it | `TestDirAboveRefused` |
| A runtime dir too long for its task sockets fails at start; a relative one is made absolute | `TestLongDirRefused`, `TestRelativeDir` |
| Task dirs that a killed daemon left are removed at start, with no symlink in them followed; one too full to remove stays | `TestStaleTaskDirsRemoved` |
| A create that fails leaves no task, so its id can be created again | `TestFailedCreateFreesID`, `TestControlWithLogClosed` |
| A create fails on a task dir that is still there, so a symlink its agent swaps in for the socket changes no file's mode | `TestFailedCreateFreesID` |
| A revoke removes at most 100 entries that an agent planted in its dir, enters no tree, and follows no symlink | `TestRevokeWithPlantedDir` |
| Token parsing: `alg: none`, HS256, unknown or repeated claims, names in another case, forged signature, other spellings | `TestRejects`, `FuzzVerify` |
| `sandbox/lima.yaml` installs every tool the gate calls, with gVisor from its signed apt repository; the gate stops when any tool is missing | `TestLimaInstallsTools`, `TestBannerStopsOnMissingTool` |
| The check in each sandbox container fails on a service port it can reach, a link besides loopback, an `ip` that fails, and a task still served with no revoke | `TestCheck` |
| Each negative check of the sandbox run has a control that must fail it with that check's exit code | `TestEveryCheckHasAControl` |
| `sandbox/run.sh` and `sandbox/startup.sh` refuse a runtime they don't know | `TestUnknownRuntimeRefused` |
| Containers and temp dirs have the `agent-identity` prefix | `TestAgentIdentityPrefix` |
| The Quickstart asks for the Go version in `go.mod` and, for `-race` on Linux, a C compiler; it waits for the control socket before `task create` | `TestQuickstartPrerequisites`, `TestQuickstartWaitsForDaemon` |
| Each time in µs or ms that the docs give matches a value in a results file. The test doesn't check that it is the right one | `TestTimesInResults` |
| The README, PLAN and this page give the Quickstart time that `results/quickstart.txt` holds | `TestQuickstartTime` |
| This page gives the number of steps that `scripts/demo.sh` runs | `TestDemoSteps` |
| This page counts the gate runs under gVisor KVM that `results/sandbox.txt` holds, and each of them passed | `TestKVMGateRuns` |
| Where the README, DECISIONS, STATUS and this page say what the audit chain doesn't catch, they name changes at the end of the log, and edits, deletions and insertions with every line after them rewritten | `TestAuditLimits` |

`FuzzVerify` replaces one span of a token it signed with up to 16 bytes the fuzzer picks. It fails if `Verify` accepts
the result. No change outside the signature segment passes the signature check, so the payload parsing and the claim
checks are not fuzzed. The 60 s run in [results/checks.txt](../../results/checks.txt) tried about 15.0 million
inputs. `Verify` refused every one that differs from the token it signed.

## Code review

A full review of the code ran 8 dimensions in 3 rounds. Each finding went to 3 verifiers: one reproduced it, one tried
to refute it, one judged its impact. A finding was confirmed when at least 2 of the 3 said it was real: 56 of 57 were,
30 of them by all 3. By the verifiers' vote, 10 are medium and 46 low, none high. All 56 are fixed in 15 issues (#23
to #37), one commit each. Two more reviewers checked each fix, one for correctness and tests that fail on the old code,
one trying to break it, and both passed all 15. Output: [results/review.txt](../../results/review.txt).

## Demo

`scripts/demo.sh` runs nine steps against the real binary: the daemon, the stand-in service and the sample agent.
Its steps cover these cases, and no others:

- The agent reaches the service with its pass. The broker refuses a request with no pass, and the service refuses the
  pass itself.
- An expired pass, a pass out of scope and a pass on another task's socket are refused.
- A human approves one request and denies the next.
- Revoke, in part: the task's socket is gone, and its pass fails on another socket. No connection is open at the
  revoke, and no request is parked.
- Every record in the audit log names a task, an expired pass's record names its own task, and the chain verifies.

So path tricks, fail closed, token parsing, approval timeouts and tamper detection, among others, have only the tests
above. The demo's last run printed `ALL PASS`. Its audit log verified, every record named a task, and B's expired pass
was logged under B. Output: [results/demo.txt](../../results/demo.txt).

## Quickstart

A fresh `git clone` and `scripts/demo.sh` took 24 s to `ALL PASS` on the Mac above, at a load average of 24. The Go
build and module caches were empty. Go was already installed, and installing it is not timed. The clean Ubuntu VM and the
clean macOS account come in milestone 7 (#78). Output: [results/quickstart.txt](../../results/quickstart.txt).

## Latency

`AID_BENCH=1 go test -run TestLatencyReport -v ./internal/server/` sends 5,000 requests each way after 200 warm-up
requests, and revokes 200 tasks. Its task's rate limit is lifted, because the run sends far more than 10 requests a
second. Output: [results/latency.txt](../../results/latency.txt).

| What | p50 | p99 |
|---|---|---|
| Request straight to the service (loopback TCP) | 272 µs | 2.32 ms |
| Agent to broker socket to service | 547 µs | 4.78 ms |
| Revoke, then the next request is denied | 1.14 ms | 13.0 ms |
| Sign one token | 26.5 µs | |
| Verify one token | 109 µs | |

The broker adds about 276 µs at p50: one verify, one sign, two audit writes and a second hop. No p99 overhead is
measured yet. The run was on the dev machine at a load average of 48 to 52, so the tails are wide. The planned benchmark (#76, milestone 7) will measure at 1, 10 and 100 concurrent tasks. It will run on a
4-vCPU Linux VM at load under 1, with each task sending 10 requests a second and audit syncs on. The revoke time is the
revoke call plus the next request; revoke itself is synchronous.

## Sandbox

`sandbox/gate.sh` runs the agent in a task container with no network, in a Lima VM (Ubuntu 26.04, 4 vCPUs, 4 GiB,
nested virtualization on). `sandbox/lima.yaml` makes the VM, and its first boot installs the container tools. The
container's root holds only the static binary and a static busybox. Its only mount is the task's socket directory.
From inside, it checks three things: the agent reaches the service through the socket; a TCP connect to the service
port fails, and no link but loopback exists; and after the host revokes the task, the same running container is cut
off. Three control runs under crun must each fail one check. The host's network fails the TCP check, podman's bridge
network fails the loopback check, and a run with no revoke fails the revoke check.

The last run was on a VM made from `sandbox/lima.yaml` alone, with the command at the top of that file. Commit
6dc8152 added that run. It had the loopback check and all three controls. Output:
[results/sandbox.txt](../../results/sandbox.txt). That file records the tool versions and the run, not how the VM was
made.

| Runtime | Result | Interfaces inside |
|---|---|---|
| crun 1.21 | pass | `lo` only |
| runc 1.4.0 | pass | `lo` only |
| gVisor, systrap platform | pass | none at all |
| gVisor, KVM platform (nested KVM) | pass | none at all |
| Control: crun with the host's network | fails the TCP check (exit 12), as it must | |
| Control: crun on podman's bridge network | fails the loopback check (exit 14), as it must | |
| Control: crun with no revoke | fails the revoke check (exit 13), as it must | |

gVisor reaches a host Unix socket only with `--host-uds=open`. The host-network control exists because a first version
of the check was vacuous: busybox `nc` has no `-z`, so the probe "failed" even with a network. The control caught it.

## Container start

`sandbox/startup.sh` times `podman run --rm --network=none --rootfs R /bin/true`, 30 runs per runtime after one
warm-up. These times come from the earlier VM, set up by hand before `sandbox/lima.yaml` installed the tools.
The host's load average was 44 to 65. Output: [results/startup.txt](../../results/startup.txt).

| Runtime | p50 | p90 |
|---|---|---|
| crun | 103 ms | 135 ms |
| runc | 229 ms | 378 ms |
| gVisor systrap | 125 ms | 166 ms |
| gVisor KVM | no result: the VM died | |

## Found: nested KVM kills the VM

On this Mac, repeated gVisor KVM-platform container starts kill the whole Lima VM. Virtualization.framework moves it
to an error state ("The virtual machine is no longer live"). It happened twice: once in the start loop above, and
again on a fresh boot after about 10 starts. Output: [results/kvm-nested-crash.txt](../../results/kvm-nested-crash.txt).
One gate run under gVisor KVM, a single start, has its output kept, and it passed
([results/sandbox.txt](../../results/sandbox.txt)). The crash notes count three such passes, but only that one has
its output. The next step is the same loop on an x86 machine with real KVM, to tell a macOS nested-virtualization bug
from a gVisor one.

## Not yet run

- Firecracker and Kata, and the KVM start loop on bare-metal KVM (#18, #19).
- The 24 h fuzz run (#60).
- The benchmark at 1, 10 and 100 concurrent tasks (#76), and the attack suite (#77).
- The Quickstart on a clean Ubuntu VM and a clean macOS account (#78).
- A sandbox run with the agent as a non-root uid (#11).
