#!/usr/bin/env bash
# Host side of the sandbox run: builds the Linux binary and runs sandbox/run.sh in the agent-identity-sandbox Lima VM.
# Start the VM first; the command is at the top of sandbox/lima.yaml.
# Usage: sandbox/gate.sh [runtime...]   (default: crun runc runsc-systrap runsc-kvm)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go1.26.11/bin:$PATH"
VM=agent-identity-sandbox
[ $# -gt 0 ] || set -- crun runc runsc-systrap runsc-kvm
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/linux-arm64/agentbox-identity ./cmd/agentbox-identity
echo "# $(date -u +%FT%TZ), VM $VM"
# shellcheck disable=SC2016 # expanded in the guest
limactl shell "$VM" -- bash -c 'uname -sr; echo "kvm: $(ls /dev/kvm 2>&1)"; podman --version; crun --version | head -1; runc --version | head -1; runsc --version | head -1'
limactl shell "$VM" -- sudo bash /repo/sandbox/run.sh /repo/bin/linux-arm64/agentbox-identity "$@"
