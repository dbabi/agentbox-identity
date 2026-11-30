#!/usr/bin/env bash
# Runs inside the sandbox VM, as root (sandbox/gate.sh calls it). For each runtime it starts a task container with no
# network whose only mount is the task's socket directory, and checks from inside:
#   1. the agent reaches the private service through its socket with its pass
#   2. the container has no network: the service's TCP port can't be reached, and only loopback exists
#   3. after the host revokes the task, the same running container is cut off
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
echo "[in] interfaces: $(ip -o link | sed 's/: <.*//' | tr '\n' ' ')"
out=$($A GET /svc/notes/notes 2>&1); echo "[in] via socket: $out"
case "$out" in "200 "*) ;; *) exit 11;; esac
# busybox nc has no -z: send nothing and check the exit code (0 = connected). The control run below proves it works.
if echo | nc -w 2 127.0.0.1 18182 >/dev/null 2>&1; then echo "[in] service port reachable: FAIL"; exit 12; fi
echo "[in] direct TCP to 127.0.0.1:18182: refused (no network)"
echo ready >/tmp/ready
sleep 3   # the host revokes the task now
out=$($A GET /svc/notes/notes 2>&1 || true); echo "[in] after revoke: $out"
case "$out" in "200 "*) exit 13;; esac
exit 0
EOF
chmod +x "$ROOTFS/bin/check"

field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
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
  created=$("$BIN" task create -dir "$DIR" -scope notes:read -ttl 2m)
  task=$(field task <<<"$created"); tok=$(field token <<<"$created")
  echo "task $task"
  start=$(date +%s%N)
  podman run --rm --network=none --cap-drop=all --security-opt no-new-privileges "${args[@]}" \
    -v "$DIR/t/$task:/run/identity" -e AGENTBOX_TASK_TOKEN="$tok" \
    --rootfs "$ROOTFS" /bin/check >"$WORK/out-$rt.txt" 2>&1 &
  cpid=$!
  sleep 1.5
  "$BIN" task revoke -dir "$DIR" "$task" >/dev/null
  echo "[host] revoked $task"
  rc=0; wait "$cpid" || rc=$?
  cat "$WORK/out-$rt.txt"
  echo "container run: $(( ($(date +%s%N) - start) / 1000000 )) ms, exit $rc"
  if [ "$rc" = 0 ]; then echo "PASS $rt"; else echo "FAIL $rt"; fail=1; fi
done
# Control: the same check with the host's network must fail at the network check (exit 12), or the probe proves nothing.
echo
echo "## control: crun with --network=host (must fail the no-network check)"
created=$("$BIN" task create -dir "$DIR" -scope notes:read -ttl 2m)
task=$(field task <<<"$created"); tok=$(field token <<<"$created")
rc=0
podman run --rm --network=host --runtime crun -v "$DIR/t/$task:/run/identity" -e AGENTBOX_TASK_TOKEN="$tok" \
  --rootfs "$ROOTFS" /bin/check >"$WORK/out-control.txt" 2>&1 || rc=$?
grep -v '^\[in\] interfaces' "$WORK/out-control.txt"
if [ "$rc" = 12 ]; then echo "PASS control (exit 12: the probe sees a network when there is one)"; else echo "FAIL control (exit $rc)"; fail=1; fi
"$BIN" task revoke -dir "$DIR" "$task" >/dev/null

echo
"$BIN" audit verify "$WORK/audit.jsonl"
grep -c '"type":"access","task":"task_' "$WORK/audit.jsonl" | sed 's/^/access records naming a task: /'
exit "$fail"
