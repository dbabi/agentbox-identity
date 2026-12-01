#!/usr/bin/env bash
# Runs inside the sandbox VM, as root (sandbox/gate.sh calls it). For each runtime it starts a task container with no
# network whose only mount is the task's socket directory, and checks from inside:
#   1. the agent reaches the private service through its socket with its pass
#   2. the container has no network: the service's TCP port can't be reached, and only loopback exists (under gVisor,
#      no link at all)
#   3. after the host revokes the task, the same running container is cut off
# Then a control for each negative check runs the same check with one thing changed, and must fail it.
# Usage: run.sh BINARY RUNTIME...   (runtimes: crun runc runsc-systrap runsc-kvm)
set -euo pipefail
BIN=$1; shift
DIR=/run/agentbox-identity
WORK=$(mktemp -d /tmp/agent-identity-sandbox-XXXX)
pids=()
# shellcheck disable=SC2329 # the EXIT trap calls it
cleanup() {
  rc=$?
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK" "$DIR"
  exit "$rc"
}
trap cleanup EXIT

rm -rf "$DIR"
cp /repo/config/policy.json "$WORK/policy.json"
"$BIN" serve -dir "$DIR" -policy "$WORK/policy.json" -audit "$WORK/audit.jsonl" 2>"$WORK/serve.log" & pids+=($!)
"$BIN" upstream 2>"$WORK/upstream.log" & pids+=($!)
for _ in $(seq 50); do
  if [ -S "$DIR/svc.sock" ] && "$BIN" task list -dir "$DIR" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

# The container's whole root: the static binary and a static busybox for the checks. No image, no package manager.
ROOTFS=$WORK/rootfs
mkdir -p "$ROOTFS/bin" "$ROOTFS/run/identity" "$ROOTFS/tmp" "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/sys"
cp "$BIN" "$ROOTFS/bin/agentbox-identity"
cp /bin/busybox "$ROOTFS/bin/busybox"
for c in sh sleep nc ip cat ls; do ln -sf busybox "$ROOTFS/bin/$c"; done

# What runs inside the container. Exit codes say which check failed.
cat >"$ROOTFS/bin/check" <<'EOF'
#!/bin/sh
A="agentbox-identity agent -socket /run/identity/identity.sock"
echo "[in] mounts under /run/identity: $(ls /run/identity)"
out=$($A GET /svc/notes/notes 2>&1); echo "[in] via socket: $out"
case "$out" in "200 "*) ;; *) exit 11;; esac
# busybox nc has no -z: send nothing and check the exit code (0 = connected). The host-network control proves it works.
if echo | nc -w 2 127.0.0.1 18182 >/dev/null 2>&1; then echo "[in] service port reachable: FAIL"; exit 12; fi
echo "[in] direct TCP to 127.0.0.1:18182: refused (no network)"
# In a network namespace of its own, that probe reaches only the container's loopback. So no other link may exist.
ip -o link >/tmp/links || exit 14
ifs=$(sed 's/: <.*//' /tmp/links | tr '\n' ' '); echo "[in] interfaces: $ifs"
case "$ifs" in ""|"1: lo ") ;; *) echo "[in] a link besides loopback: FAIL"; exit 14;; esac
echo ready >/tmp/ready
sleep 3   # the host revokes the task now
out=$($A GET /svc/notes/notes 2>&1 || true); echo "[in] after revoke: $out"
case "$out" in "200 "*) exit 13;; esac
exit 0
EOF
chmod +x "$ROOTFS/bin/check"

field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
# run REVOKE PODMAN-ARG...: run the check in a new task's container, and set rc to its exit code. With REVOKE=yes the
# host revokes the task 1.5 s in, while the check sleeps.
run() {
  local revoke=$1 created task tok start cpid; shift
  created=$("$BIN" task create -dir "$DIR" -scope notes:read -ttl 2m)
  task=$(field task <<<"$created"); tok=$(field token <<<"$created")
  echo "task $task"
  start=$(date +%s%N)
  podman run --rm --name "agent-identity-$task" --cap-drop=all --security-opt no-new-privileges "$@" \
    -v "$DIR/t/$task:/run/identity" -e AGENTBOX_TASK_TOKEN="$tok" \
    --rootfs "$ROOTFS" /bin/check >"$WORK/out.txt" 2>&1 &
  cpid=$!
  if [ "$revoke" = yes ]; then
    sleep 1.5
    "$BIN" task revoke -dir "$DIR" "$task" >/dev/null
    echo "[host] revoked $task"
  fi
  rc=0; wait "$cpid" || rc=$?
  cat "$WORK/out.txt"
  echo "container run: $(( ($(date +%s%N) - start) / 1000000 )) ms, exit $rc"
  [ "$revoke" = yes ] || "$BIN" task revoke -dir "$DIR" "$task" >/dev/null
}
fail=0
for rt in "$@"; do
  echo
  echo "## runtime: $rt"
  case $rt in
    crun|runc) args=(--runtime "$rt") ;;
    # gVisor reaches a host Unix socket only with --host-uds=open (the socket is opened from inside the sandbox).
    runsc-systrap) args=(--runtime /usr/bin/runsc --runtime-flag host-uds=open --runtime-flag platform=systrap) ;;
    runsc-kvm) args=(--runtime /usr/bin/runsc --runtime-flag host-uds=open --runtime-flag platform=kvm) ;;
    *) echo "unknown runtime $rt"; exit 2 ;;
  esac
  run yes --network=none "${args[@]}"
  if [ "$rc" = 0 ]; then echo "PASS $rt"; else echo "FAIL $rt"; fail=1; fi
done
# Controls: each runs the check under crun with one thing changed, and must fail the check it guards, with that check's
# exit code. If it doesn't, the check proves nothing. None revokes: the network controls stop before the revoke check,
# and the revoke check's control is the run with no revoke.
control() {
  local want=$1 what=$2; shift 2
  echo
  echo "## control: $what (must exit $want)"
  run no "$@"
  if [ "$rc" = "$want" ]; then echo "PASS control"; else echo "FAIL control (exit $rc)"; fail=1; fi
}
control 12 "crun with the host's network: the TCP probe reaches the service" --network=host --runtime crun
control 14 "crun on podman's bridge network: a link besides loopback" --network=bridge --runtime crun
control 13 "crun with no revoke: still served after the wait" --network=none --runtime crun

echo
"$BIN" audit verify "$WORK/audit.jsonl"
grep -c '"type":"access","task":"task_' "$WORK/audit.jsonl" | sed 's/^/access records naming a task: /'
exit "$fail"
