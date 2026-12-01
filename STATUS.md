# Status

Updated 2026-11-30. v0 (option A) is done, and the project is now agentbox-identity: agentbox's task ids, socket
layout, docs standard and mascot (DECISIONS.md, 12). The repo is public at https://github.com/dbabi/agentbox-identity.

## Works

Every item below has a test. The demo runs each item in the table against the real binary
([results/demo.txt](results/demo.txt), 13 of 13 checks pass), but its revoke step covers less: it shows that the next
request fails and the socket is gone, not open connections or parked approvals.

| Done-when item | Test | Demo step |
|---|---|---|
| A sample agent reaches a private service only with its task identity | `TestAllowWithTaskIdentity`, `TestTaskTokenUselessAtService`, `TestEndToEnd` | 2, 3 |
| A token past its lifetime fails | `TestDenials/expired`, `TestExpiryAndRevoke` | 5 |
| A token out of scope fails | `TestDenials/out_of_scope`, `TestMintAccess`, upstream `TestScopeAndAudience` | 4 |
| Revoke works, including open connections and parked approvals | `TestRevoke`, `TestEndToEnd`, `TestApproval`, `TestRevokeRacingPark`, `TestRevokeDeniesParkedRequests` | 8 |
| The audit log names the task | `TestAllowWithTaskIdentity`, `TestDenials`, `TestRefusedTokenNamesItsTask`, `TestApprovalOverControl` | 9 |
| A human approves or denies a request | `TestApproval`, `TestApprovalOverControl`, `TestApprovedButRevokedMeanwhile` | 7 |

Also: socket binding (`wrong_socket`), path traversal refusal, fail closed when the audit log can't be written, tamper
detection in the audit chain, audit log rotation, a rate limit on each task socket, a cap of 10 waiting approvals per
task (`TestApprovalLimit`), a JWT fuzz target, revoke waiting for the requests already forwarded
(`TestRevokeWithRequestsInFlight`), timeouts and connection caps on every listener (`TestConnCap`,
`TestDiscoveryLimits`), a registry that keeps only live tasks (`TestRegistryShrinks`), one daemon per runtime
dir, which must be its user's own, under dirs no other user can change (`TestSecondServeRefused`, `TestDirRefused`,
`TestDirAboveRefused`), a stand-in service that takes a restarted daemon's tokens (`TestKeysAfterIssuerRestart`)
and that no stalled task holds up (`TestStalledTaskHoldsUpNoOther`), and a CLI that refuses a malformed id or an
unused argument, and fails when a reply breaks off (`TestBadIDRefused`, `TestExtraArgsRefused`, `TestCutReplyFails`).
Read on its own, the audit log does not show an edit of its last line, lines added at the end, or an edited, deleted
or inserted line with every line after it rewritten to match (`TestTamperDetected`). The running daemon's next record
breaks the chain after such a change to the file it has open, but not after a restart, or in an edited copy moved over
the file (`TestEditWhileOpen`).

Checks at the last commit: gofmt, `go vet`, `go test -race`, shellcheck, 60 s fuzz ([results/checks.txt](results/checks.txt)).
Latency: [results/latency.txt](results/latency.txt). Summary: [docs/wiki/Testing-and-Gates.md](docs/wiki/Testing-and-Gates.md).
Art: `python3 -I art/build.py` (banner, social preview, badge pose).

## Sandbox run (done)

`sandbox/gate.sh` passed under crun, runc, gVisor systrap and gVisor KVM, plus a host-network control
([results/sandbox.txt](results/sandbox.txt)). Since that run, the gate also checks that no link but loopback exists,
and each negative check has a control (`TestCheck`, `TestEveryCheckHasAControl`). `sandbox/lima.yaml` now installs
the VM's tools. These changes have not run in the VM yet. Container start p50: crun 103 ms, runc 229 ms, gVisor
systrap 125 ms ([results/startup.txt](results/startup.txt)).

**Found:** nested KVM works in a Lima vz VM (`/dev/kvm` is there, and the one recorded gate run under gVisor KVM
passed), but about 10 gVisor KVM-platform starts in a row kill the whole VM (VZ error state). It happened twice, the
second time on a fresh boot ([results/kvm-nested-crash.txt](results/kvm-nested-crash.txt)). I stopped after two crashes.

The VM `agent-identity-sandbox` is stopped, and its 12 GiB disk is kept for option B. Delete it with
`limactl delete agent-identity-sandbox` when it is no longer needed.

## Next

1. Option B: per-task tsnet nodes against a local Headscale, ACL tags per task, same task registry and audit log.
   About a day.
2. Socket ownership per agent (agentbox's `ag-<agent>` group, mode 0660), so the agent can run as non-root in its
   container. About 1 hour.
3. Tie into agentbox approvals (milestone 6): rootd creates the task when it starts a container and mounts the socket.
4. Approve a rule for a task's whole life, not just one request.

## KVM runs for the x86 PC

- The gVisor KVM start loop (`sandbox/startup.sh 30 runsc-kvm`) on bare-metal KVM: is the crash macOS's or gVisor's?
- Firecracker and Kata with the task socket passed in over vsock.

## Blocked / needs a person

- The GitHub social preview can't be set through the API: upload `art/social-preview.png` in the repo's Settings.
- The KVM runs listed above need an x86 machine with real KVM.
