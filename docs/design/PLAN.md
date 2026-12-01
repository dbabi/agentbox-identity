# agentbox-identity: Build Plan (v1, matches ARCHITECTURE.md)

**What we're building:** agentbox-identity gives each AI agent task its own short-lived identity, so the agent can call a
private HTTP service without holding a long-lived secret. A local issuer mints a pass for the task. The pass works only
through that task's Unix socket. There a broker checks every request against policy, logs it, and forwards it with a
token that one service accepts for at most 30 seconds, plus the clock skew that service allows (1 second at the
stand-in service). A person can approve single requests or revoke a task at once. It is one small daemon on the
machine that runs the agents' sandboxes, and it works with any sandbox that can mount a Unix socket.

**Where the details live:** every technical decision and its evidence is in `ARCHITECTURE.md`. `DECISIONS.md` is the
decision log, in the order the decisions were made. `docs/wiki/Testing-and-Gates.md` sums up the evidence, and the raw
output of every run is in `results/`. This file covers the order of work, the gates, and what needs the owner.

## Defaults (already decided; change any time)

| Item | Default |
|---|---|
| Name | `agentbox-identity`, a companion to agentbox |
| License | Apache-2.0 |
| Language | Go 1.26.11 or later. The main module uses the standard library only. |
| Platforms | Linux on amd64 and arm64 as the service target. macOS on Apple Silicon for development; there the containers, and so the daemon, run in a Linux VM. |
| Sandboxes | Any runtime that can mount a Unix socket into the task. crun, runc and gVisor are tested; Firecracker and Kata, which need the socket over vsock, are planned. |
| Team and time | The owner plus AI agents. About 7 to 9 weeks to v1 (34 to 44 working days): the sum of the estimates in ARCHITECTURE §13. |
| Dev machine | An Apple Silicon Mac. Sandbox runs use one Lima VM (vz, nested virtualization) built from `sandbox/lima.yaml`. |
| amd64 before milestone 6 | Milestone 4's amd64 Ubuntu VM runs emulated (QEMU) on the Mac, or on the x86 PC if it is set up first. |
| Bare-metal KVM | The owner's old x86 PC, for milestone 6. |
| Releases | GitHub releases: one tarball per OS and arch, `SHA256SUMS`, and a minisign signature, as agentbox does. |
| Install | `install.sh`, which checks the sum and the signature before it writes anything. It needs `minisign` on the target. |
| Changes | Every change starts with an issue and lands as a pull request, squash-merged on GitHub when `test` and `lint` are green (`AGENTS.md`). |
| Commit identity | As in `AGENTS.md`: branch commits use the repo's git config; squash commits use the owner's GitHub account, with GitHub as committer, as in agentbox. |
| Listeners | 127.0.0.1 and Unix sockets only. No real credentials anywhere: fake keys and stand-in services. |

## Where we are (2026-12-01)

**Milestones 1 and 2 are done. Milestone 3 is in progress.** `main` passes CI: unit tests with `-race` on amd64 and
arm64, a 60 s fuzz run, the demo, and lint.

- **Option A on one machine (milestone 1, done).** All 13 checks in the demo's 9 steps pass against the real binary:
  an agent reaches the stand-in service only with its pass; expired, out-of-scope and wrong-socket passes are refused;
  revoke refuses the next request and removes the socket; every request record names the task of its socket, and the
  pass's task when its signature verifies ([results/demo.txt](../../results/demo.txt)).
- **First success.** From `git clone` to the demo's `ALL PASS` took 24 s on the dev machine, with Go already installed
  and empty Go build and module caches ([results/quickstart.txt](../../results/quickstart.txt)). A clean machine is
  milestone 7 (#78).
- **Sandboxed tasks (milestone 2, done).** On a VM built from `sandbox/lima.yaml` alone, the agent in a
  `--network=none` container reaches the service only through its socket under crun, runc, gVisor systrap and gVisor
  KVM, and revoke cuts off the running container. Three controls each fail the check they guard
  ([results/sandbox.txt](../../results/sandbox.txt); that file holds the run, and commit 6dc8152 records that the VM
  came from `sandbox/lima.yaml`). Container start at p50, on the earlier hand-provisioned VM: crun 103 ms, runc
  229 ms, gVisor systrap 125 ms ([results/startup.txt](../../results/startup.txt)).
- **Speed.** Through the broker, a request takes 547 µs at p50 and 4.78 ms at p99, against 272 µs and 2.32 ms direct.
  So the broker adds about 276 µs at p50; no p99 overhead is measured yet (#76). Revoke takes effect on the next
  request, 1.14 ms at p50 from the revoke call. Verifying a token takes 109 µs. The host was heavily loaded (load
  average 48 to 52) during the run ([results/latency.txt](../../results/latency.txt)).
- **Hardening (milestone 3, in progress).** A full review of the code ran 8 dimensions in 3 rounds. Each finding went
  to 3 verifiers; 56 of 57 were confirmed by at least 2 of them (30 by all 3). All 56 are fixed in 15 issues (#23 to
  #37); each fix was checked by 2 more reviewers, one trying to break it, and both passed every fix
  ([results/review.txt](../../results/review.txt)). The code fixes came with tests that fail on the old code, and
  those reviewers checked them; #37's citation fixes needed no new code. The review stopped at its cap of 3 rounds,
  and round 3 still found 14 new confirmed findings, so more rounds might find more. Left: the non-root agent (#11), the peer's
  uid in control records (#12), detecting a dropped audit tail (#13), fsync (#81), control-socket limits (#85),
  bounded per-task memory (#86), header and upgrade checks (#87), a torn tail (#88) and the fuzzers (#59, #60). The
  checks at the last local run are in [results/checks.txt](../../results/checks.txt).
- **Found: nested KVM kills the VM.** About 10 gVisor KVM-platform starts in a row kill the Lima VM on this Mac, twice
  out of two tries ([results/kvm-nested-crash.txt](../../results/kvm-nested-crash.txt)). The one recorded gate run
  under gVisor KVM passed. Milestone 6 repeats the loop on bare-metal KVM (#18).

## Milestones (each gate must pass before the next milestone starts)

The Gate column is the GitHub milestone's gate, word for word, and each piece of work is an issue in its milestone.

| # | Build | Gate | Evidence | Effort | Status |
|---|---|---|---|---|---|
| 1 | Option A on one machine: issuer, broker, policy, approvals, revoke, audit, control socket, demo | an agent reaches the stand-in service only with its task pass; an expired pass, a pass out of scope and a pass on another task's socket are refused; revoke refuses the next request and removes the socket; every audit record names its task and audit verify passes. | [results/demo.txt](../../results/demo.txt) (ALL PASS) | done | done |
| 2 | Sandboxed tasks: the Lima VM, the in-container check, controls | under crun, runc, gVisor systrap and gVisor KVM, an agent in a --network=none container reaches the service only through its socket; a TCP connect to the service fails; revoke cuts off the running container; the host-network, bridge-network and no-revoke controls each fail the one check they guard; the VM is built from sandbox/lima.yaml alone. | [results/sandbox.txt](../../results/sandbox.txt) | done | done |
| 3 | Hardening: the review fixes (#23 to #35 and #37; #36 closed in milestone 2, whose gate needed it), the non-root agent, peer credentials, a detectable audit tail, fsync, control-socket limits, bounded per-task memory, header and upgrade checks, a torn tail, fuzzers | every confirmed review finding is fixed, and each code fix has a test that fails on the old code (#23-#37, done); sandbox/gate.sh passes with the agent as a non-root uid in its task's group under crun, runc and gVisor, and a uid outside the group gets EACCES; control records carry the caller's uid from the kernel; with the daemon under systemd, removing the last audit record as the daemon's user and restarting makes audit verify -journal fail; a log cut mid-line starts with a torn record, and audit verify names the range; a failed sync refuses the request; a method-override header or an upgrade gets 400, and identity headers never reach the service; a slow-body client on svc.sock is cut off; after 10,000 short tasks expire, the per-task sets are bounded; each of the 4 fuzz targets runs 24 h at the milestone's last commit with 0 failures. | CI, `results/fuzz-24h.txt`, [results/latency.txt](../../results/latency.txt) | 6 to 8 days | in progress |
| 4 | Install and operate: signed release tarballs with the demo, `version`, `install.sh`, the systemd unit and its socket units, an operators group, a launchd agent, `doctor`, `policy check`, `audit archive`, upgrade and uninstall, a macOS CI job, wiki pages | on a clean Ubuntu 26.04 VM (arm64 and amd64) and a clean macOS account, with minisign installed, a release installs with install.sh after it checks the SHA-256 and the signature, and a tampered tarball, sum or signature is refused; the installed release's demo prints ALL PASS with no Go toolchain; the systemd unit starts at boot as its own user, systemd-analyze security rates it 3.0 or lower, and with the service stopped a non-root user's bind of the discovery port fails; a member of agentbox-identity-admin runs task create and approve without sudo, and both records name that member's uid; doctor passes on a good install and names each of 7 planted faults (a runtime dir others can write, a second daemon holding the lock, a -dir over 55 bytes, a policy that fails to load, a broken audit chain, the discovery port held by another process, under 1 GiB free for the log); policy check refuses a policy whose approve rule an earlier rule shadows; after audit archive -keep 2, audit verify passes and names the archived range; an upgrade keeps the audit chain verifying; uninstall leaves only the audit log. | `results/install-ubuntu-arm64.txt`, `results/install-ubuntu-amd64.txt`, `results/install-macos.txt` | 9 to 11 days | next |
| 5 | Services and operators: https upstreams with a pinned CA, the `verify` package, interop with off-the-shelf JWT libraries, a published issuer URL, tokens bound to their request, a response timeout per service, rule approval for a task's life, policy reload, `approvals watch`, a status endpoint, the service author's page | an https upstream with a pinned CA works, and one with any other certificate is refused; a service that never answers gets 504 upstream_timeout after its timeout; verify refuses an access token used for another method or target; verify and two off-the-shelf JWT libraries in two languages (named in results/services.txt) accept access tokens using only the discovery document, and refuse a task pass; a service on a second VM that knows only the published discovery URL accepts access tokens and keeps working across a daemon restart; a rule approved for a task's life lets the next 10 matching requests through without parking, and none under another rule; a SIGHUP policy reload changes decisions for new requests with 0 dropped connections; approvals watch shows a parked request within 1 s, with its body's SHA-256 and first 512 bytes; the status endpoint's counts match a known run. | CI, `results/services.txt` | 8 to 10 days | planned |
| 6 | KVM sandboxes: the gate on a Linux host without Lima, Firecracker and Kata over vsock, the gVisor KVM start loop on bare metal | on a bare-metal x86 KVM host, sandbox/gate.sh passes under Firecracker and Kata (the task socket over vsock) and gVisor's KVM platform, with every control failing its check; 1000 gVisor KVM-platform container starts in a row complete; the nested-KVM VM crash on macOS is reported upstream with a repro. | `results/sandbox-kvm.txt`, `results/startup-kvm.txt` | 5 to 7 days, plus setting up the PC | planned |
| 7 | Benchmark and first release: benchmark suite, attack suite, clean-machine Quickstarts, outside review, signed v1.0.0, the social preview (#20) | with Go installed (not timed), the Quickstart reaches ALL PASS within 5 minutes on a clean Ubuntu VM and a clean macOS account; on a 4-vCPU Linux VM at load under 1, with each task sending 10 requests a second and audit syncs on, broker overhead, revoke-to-deny time and mint rate are measured at 1, 10 and 100 concurrent tasks, p99 overhead at 100 tasks is under 10 ms, and 10,000 live tasks run with their memory reported; one attack per row of the security model's threat table fails, plus pass replay at the service, alg-none and resigned tokens, path tricks, method-override and identity headers, WebSocket upgrades, header and body floods, slow clients, discovery squatting while the daemon is down, a shadowed approval rule, approval id reuse and revoke races; an outside review of the threat model and the code is done, and each finding is fixed or accepted in writing; v1.0.0 is signed with minisign, ships SHA-256 sums, and builds byte for byte the same twice. | `results/quickstart-ubuntu.txt`, `results/quickstart-macos.txt`, `results/bench-*.txt`, `results/attacks.txt`, `results/outside-review.md` | 6 to 8 days, plus the review's own time | planned |

## Needs you

1. **The release signing key** (needed from milestone 4: #61 signs with it and #62 pins its public key; #80 signs
   v1.0.0). On your own machine, not CI, with minisign installed (`brew install minisign`, or
   `sudo apt install minisign` on Ubuntu), make a key for this project only:
   `minisign -G -p ~/agentbox-identity-keys/minisign.pub -s ~/agentbox-identity-keys/minisign.key`. Keep the secret
   key off this repo and off CI. **Recommendation:** a key separate from agentbox's, so a leak of one can't sign the
   other.
2. **Publishing v1.0.0** (#80). A yes or no once every other milestone 7 gate item has passed. **Recommendation:** yes, as
   a GitHub release only. No package registries (Homebrew, apt) for v1: each is one more channel to sign and keep
   current.
3. **The outside reviewer** (#79). Who reads the security model and the code. **Recommendation:** one security engineer
   you trust, unpaid, with ARCHITECTURE §11 and the code as the scope, `internal/broker`, `internal/jwt` and
   `internal/audit` first. A paid audit only if someone will run v1 in production. That one costs money.
4. **The x86 PC for milestone 6** (#18, #19, #75). About 1 to 2 hours to install Ubuntu 26.04 and check `/dev/kvm`.
   Renting a bare-metal cloud host instead costs money per hour. **Recommendation:** the PC.
5. **The social preview** (#20). GitHub has no API for it: upload `art/social-preview.png` under Settings, General,
   Social preview. About 1 minute. **Recommendation:** do it now. It sits in milestone 7 (#20) but blocks no gate, and
   every link to the repo shows it.
6. **Three people for the kill test** (below). Ask them once milestone 5 ships. **Recommendation:** people who already
   run coding agents in containers.
7. **Option B and a Tailscale account.** Option B is out of scope for v1 (ARCHITECTURE §14). It would use a local
   Headscale, which needs no account. **Recommendation:** no Tailscale account.
8. **A clean macOS user account** (milestones 4 and 7, #78). Making one needs your admin password: System Settings,
   Users & Groups, Add User. About 2 minutes. **Recommendation:** a new standard account for each gate run, deleted
   after that run. Milestone 4's install leaves a launchd agent behind, so its account is no longer clean for
   milestone 7.
9. **The nested-KVM crash report** (milestone 6, #18). A report to Apple goes through Feedback Assistant under your
   Apple ID; a report to gVisor is a public GitHub issue under your account. **Recommendation:** file it yourself once
   #18's bare-metal loop shows which side it is on; an agent drafts the text and the repro.
10. **A pre-release for milestone 4 and the kill test** (#61, #62). Milestone 4's install test and the kill test
    install a published release, before v1.0.0. **Recommendation:** publish `v0.1.0` as a GitHub pre-release once
    milestone 4's gate passes, signed with the same key, and say in its notes that it is early alpha.
11. **One listener off loopback for milestone 5's two-VM test** (#92). A service on a second VM must reach the TLS
    front, which breaks the "loopback and Unix sockets only" default for that one test. **Recommendation:** yes, on a
    host-only network between two local VMs, with nothing listening on the Mac's own interfaces.

## Kill test

Within 2 weeks after milestone 5 ships, 3 people outside the project install a release on their own machines. Each
reaches `ALL PASS` in under 5 minutes. At least 1 of them has an agent in a container make one allowed and one refused
request, through the broker, to a service they already run, and `audit verify` passes. The release's demo prints
`ALL PASS` with no Go toolchain (ARCHITECTURE §9, #61, #62). Change course if any of these happens instead:

- Fewer than 3 reach `ALL PASS` in 5 minutes. Then fix the install before milestone 6's gate. Milestone 6 may start
  while the kill test runs, so the window adds no time to the plan.
- Nobody connects a real service. Then stop the standalone v1 and keep agentbox-identity as an agentbox component.
- The benchmark (#76) finds p99 broker overhead over 10 ms at 100 concurrent tasks, and profiling can't bring it under.
  Then redesign the hot path before the release.
- The vsock bridge for Firecracker or Kata fails (#19). Then v1 names the runtimes it supports and drops the rest.
- The outside review (#79) finds a hole in the broker model itself, not a bug. Then stop and redesign before any
  release.
