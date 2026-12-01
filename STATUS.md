# Status

Updated 2026-12-01. Milestones 1 and 2 of 7 are done, and milestone 3 (Hardening) is in progress. The repo is public
at https://github.com/dbabi/agentbox-identity. The plan, the gates and what needs the owner are in
[docs/design/PLAN.md](docs/design/PLAN.md); the design is in [docs/design/ARCHITECTURE.md](docs/design/ARCHITECTURE.md).

## Works

Every item below has a test. The demo runs each item in the table against the real binary; its last run passed all 13
checks ([results/demo.txt](results/demo.txt)). Its revoke step covers less than the tests: it shows that the next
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
(`TestRevokeWithRequestsInFlight`), timeouts and connection caps on the task sockets and the discovery listener
(`TestConnCap`, `TestDiscoveryLimits`; the control socket has header and idle timeouts only, #85), a registry that
drops a task a minute after it ends (`TestRegistryShrinks`), though it keeps each ended id for the daemon's life
(#86), one daemon per runtime dir, which must be its user's own, under dirs no other user can change
(`TestSecondServeRefused`, `TestDirRefused`, `TestDirAboveRefused`), a stand-in service that takes a restarted
daemon's tokens (`TestKeysAfterIssuerRestart`) and that no stalled task holds up (`TestStalledTaskHoldsUpNoOther`),
and a CLI that refuses a malformed id or an unused argument, and fails when a reply breaks off (`TestBadIDRefused`,
`TestExtraArgsRefused`, `TestCutReplyFails`).
Read on its own, the audit log does not show an edit of its last line, lines added at the end, or an edited, deleted
or inserted line with every line after it rewritten to match (`TestTamperDetected`). The running daemon's next record
breaks the chain after such a change to the file it has open, but not after a restart, or in an edited copy moved over
the file (`TestEditWhileOpen`).

Checks at the last local run: gofmt, `go vet`, `go test -race`, shellcheck, the art build and a 60 s fuzz run
([results/checks.txt](results/checks.txt)); CI also runs staticcheck, govulncheck, the docs lint and the demo.
Latency: [results/latency.txt](results/latency.txt). Summary: [docs/wiki/Testing-and-Gates.md](docs/wiki/Testing-and-Gates.md).
Art: `python3 -I art/build.py` (banner, social preview, badge pose).

## Sandbox run (done)

`sandbox/gate.sh` passes on a VM built from `sandbox/lima.yaml` alone, under crun, runc, gVisor systrap and gVisor
KVM. Its three controls (the host's network, podman's bridge network, no revoke) each fail the one check they guard
([results/sandbox.txt](results/sandbox.txt)). That file holds the run and the tool versions, not how the VM was made;
[Testing-and-Gates](docs/wiki/Testing-and-Gates.md#sandbox) says how. Container start p50, measured on the earlier
hand-provisioned VM: crun 103 ms, runc 229 ms, gVisor systrap 125 ms ([results/startup.txt](results/startup.txt)).

**Found:** nested KVM works in a Lima vz VM, and the one recorded gate run under gVisor KVM passed. But about 10 gVisor
KVM-platform starts in a row kill the whole VM (VZ error state). It happened twice, the second time on a fresh boot
([results/kvm-nested-crash.txt](results/kvm-nested-crash.txt)). Milestone 6 repeats the loop on bare-metal KVM (#18).

The VM `agent-identity-sandbox` is stopped. Its disk is kept for the next sandbox run. When it is no longer needed,
run `limactl delete agent-identity-sandbox` on the Mac. Warning: this deletes the VM and its disk for good.

## Next

1. Finish milestone 3: the non-root agent (#11), the peer's uid in control records (#12), a detectable audit tail
   (#13), fsync (#81), control-socket limits (#85), bounded per-task memory (#86), header and upgrade checks (#87), a
   torn tail (#88), and the fuzzers (#59, #60).
2. Then milestone 4: signed releases, `install.sh`, the systemd unit and its socket units, an operators group,
   `doctor` and `audit archive` (#61 to #68, #82, #83, #89 to #91).

## Blocked / needs the owner

The full list, with a recommendation for each, is under "Needs you" in [docs/design/PLAN.md](docs/design/PLAN.md):

- the release signing key, needed from milestone 4 (#61, #62), and a yes to publish v1.0.0 (#80)
- the outside reviewer (#79)
- the x86 PC for milestone 6 (#18, #19, #75)
- the social preview (#20)
- three people for the kill test, once milestone 5 ships
- a clean macOS account (#78), the nested-KVM crash report (#18), and no Tailscale account for option B
