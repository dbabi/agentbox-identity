#!/usr/bin/env bash
# Runs inside the sandbox VM as root: time `podman run --network=none ... /bin/true` per runtime, N runs each.
# This is the cost of one task container, which bounds how fast a task gets its identity in practice.
# Usage: startup.sh N RUNTIME...
set -euo pipefail
N=$1; shift
R=$(mktemp -d /tmp/agent-identity-startup-XXXX)
trap 'rm -rf "$R"' EXIT
mkdir -p "$R/bin" "$R/proc" "$R/dev" "$R/sys" "$R/tmp"
cp /bin/busybox "$R/bin/busybox"; ln -s busybox "$R/bin/true"
for rt in "$@"; do
  case $rt in
    crun|runc) args=(--runtime "$rt") ;;
    runsc-systrap) args=(--runtime /usr/bin/runsc --runtime-flag platform=systrap) ;;
    runsc-kvm) args=(--runtime /usr/bin/runsc --runtime-flag platform=kvm) ;;
    *) echo "unknown runtime $rt"; exit 2 ;;
  esac
  # $$ keeps the name apart from any container that a crashed run left behind
  podman run --rm --name "agent-identity-startup-$$-$rt" --network=none "${args[@]}" --rootfs "$R" /bin/true  # warm-up
  ts=()
  for _ in $(seq "$N"); do
    s=$(date +%s%N)
    podman run --rm --name "agent-identity-startup-$$-$rt" --network=none "${args[@]}" --rootfs "$R" /bin/true
    ts+=($(( ($(date +%s%N) - s) / 1000000 )))
  done
  sorted=$(printf '%s\n' "${ts[@]}" | sort -n)
  p() { sed -n "$(( ($1 * (N - 1)) / 100 + 1 ))p" <<<"$sorted"; }
  printf '%-14s n=%d  p50=%s ms  p90=%s ms  max=%s ms\n' "$rt" "$N" "$(p 50)" "$(p 90)" "$(p 100)"
done
