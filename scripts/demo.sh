#!/usr/bin/env bash
# Runs the steps below against the real binaries on this machine: the daemon, the stand-in service and the sample agent.
# They cover some of the cases, not all: docs/wiki/Testing-and-Gates.md (Demo) lists which.
# Usage: scripts/demo.sh. Listeners: 127.0.0.1:18180 (issuer) and 127.0.0.1:18182 (service).
set -euo pipefail
[ $# -eq 0 ] || { echo 'usage: scripts/demo.sh (no arguments; it prints to the terminal and writes no file)' >&2; exit 2; }
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go1.26.11/bin:$PATH"
export USER=demo-owner # the actor named in control records
go build -o bin/agentbox-identity ./cmd/agentbox-identity
AID=bin/agentbox-identity
DIR=$(mktemp -d /tmp/agent-identity-demo-XXXX)
pids=()
cleanup() { rc=$?; for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$DIR"; exit "$rc"; }
trap cleanup EXIT

$AID serve -dir "$DIR" -policy config/policy.json -audit "$DIR/audit.jsonl" -approval-timeout 10s 2>"$DIR/serve.log" & pids+=($!)
$AID upstream 2>"$DIR/upstream.log" & pids+=($!)
for _ in $(seq 50); do
  if [ -S "$DIR/svc.sock" ] && curl -s -o /dev/null http://127.0.0.1:18182/; then break; fi
  sleep 0.1
done

step() { printf '\n## %s\n' "$*"; }
# expect CODE [REASON] CMD...: run CMD, print its output, and fail the demo unless the reply has that HTTP code and, for
# an error (4xx or 5xx), that reason. The code alone is not enough: a timed-out approval is a 403 too.
expect() {
  local code=$1 want=$1 body=; shift
  if [ "$code" -ge 400 ]; then want+=" $1"; body="{\"error\":\"$1\"}"; shift; fi
  local out; out=$("$@" 2>&1 || true)
  printf '$ %s\n%s\n' "$(sed -E "s/eyJ[A-Za-z0-9._-]+/\$TOKEN/g" <<<"$*")" "$out"
  case "$out" in "$code $body"*) echo "PASS (want $want)";; *) echo "FAIL (want $want)"; exit 1;; esac
}
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

step "1. Create task A with notes:read and notes:write, 5 min lifetime"
created=$($AID task create -dir "$DIR" -scope notes:read -scope notes:write -ttl 5m)
TOK=$(field token <<<"$created"); SOCK=$(field socket <<<"$created"); T1=$(field task <<<"$created")
echo "task A: $T1"
echo "socket: $SOCK"
echo "token claims: $(cut -d. -f2 <<<"$TOK" | tr '_-' '/+' | { base64 -d 2>/dev/null || base64 -D 2>/dev/null; } || true)"

step "2. The agent reaches the private service with its task identity"
expect 201 env AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK" POST /svc/notes/notes "first note"
expect 200 env AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK" GET /svc/notes/notes

step "3. Without a token, or straight to the service with the task token, it fails"
expect 401 no_token env -u AGENTBOX_TASK_TOKEN $AID agent -socket "$SOCK" GET /svc/notes/notes
printf "$ %s\n" "curl -H 'Authorization: Bearer \$TOKEN' http://127.0.0.1:18182/notes"
direct=$(curl -s -o /dev/stderr -w '%{http_code}' -H "Authorization: Bearer $TOK" http://127.0.0.1:18182/notes 2>&1)
echo "$direct"; case "$direct" in *wrong_audience*401) echo "PASS (want 401 wrong_audience)";; *) echo FAIL; exit 1;; esac

step "4. Out of scope fails: A has no notes:admin"
expect 403 out_of_scope env AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK" DELETE /svc/notes/notes/1

step "5. A token past its lifetime fails (task B lives 2 s; by then its own socket is swept, so it is tried on A's socket, where expiry is checked before the socket binding)"
# 2 s, not 1 s: exp is rounded down to a whole second, so a 1 s pass can reach it at once, and from exp on the broker
# refuses it. The sleep outlasts exp and the 1 s of leeway after it, so the pass fails before the socket check.
created=$($AID task create -dir "$DIR" -scope notes:read -ttl 2s)
TOK2=$(field token <<<"$created"); SOCK2=$(field socket <<<"$created"); T2=$(field task <<<"$created")
expect 200 env AGENTBOX_TASK_TOKEN="$TOK2" $AID agent -socket "$SOCK2" GET /svc/notes/notes
sleep 3.2
expect 401 expired env AGENTBOX_TASK_TOKEN="$TOK2" $AID agent -socket "$SOCK" GET /svc/notes/notes

step "6. A token on another task's socket fails"
created=$($AID task create -dir "$DIR" -scope notes:read -scope notes:admin -ttl 5m)
TOK3=$(field token <<<"$created"); SOCK3=$(field socket <<<"$created")
expect 403 wrong_socket env AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK3" GET /svc/notes/notes

step "7. A human approves one DELETE and denies the next"
( sleep 0.5; id=$($AID approvals -dir "$DIR" | field id); echo "pending: $id"; $AID approve -dir "$DIR" "$id" >/dev/null ) &
apid=$!
expect 200 env AGENTBOX_TASK_TOKEN="$TOK3" $AID agent -socket "$SOCK3" DELETE /svc/notes/notes/1
wait "$apid" # only the approver; a bare wait would also wait on the daemon
( sleep 0.5; id=$($AID approvals -dir "$DIR" | field id); echo "pending: $id"; $AID deny -dir "$DIR" "$id" >/dev/null ) &
apid=$!
expect 403 approval_denied env AGENTBOX_TASK_TOKEN="$TOK3" $AID agent -socket "$SOCK3" DELETE /svc/notes/notes/2
wait "$apid"

step "8. Revoke works, at once"
$AID task revoke -dir "$DIR" "$T1"; echo
out=$(AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK" GET /svc/notes/notes 2>&1 || true)
printf "$ agentbox-identity agent -socket %s GET /svc/notes/notes\n%s\n" "$SOCK" "$out"
case "$out" in *"no such file"*) echo "PASS (socket gone)";; *) echo FAIL; exit 1;; esac
expect 401 revoked env AGENTBOX_TASK_TOKEN="$TOK" $AID agent -socket "$SOCK3" GET /svc/notes/notes # elsewhere too: revoked beats wrong_socket

step "9. Every record in the audit log names a task, B's expired pass names B, and the chain verifies"
# A request's record names its socket's task as socket, and as task only the task of a token with a valid signature.
$AID audit verify "$DIR/audit.jsonl"
total=$(wc -l <"$DIR/audit.jsonl" | tr -d ' ')
id='task_[0-7][0-9A-Z]\{25\}'
named=$(grep -c -e "\"task\":\"$id\"" -e "\"socket\":\"$id\"" "$DIR/audit.jsonl")
expired=$(grep -c "\"task\":\"$T2\".*\"reason\":\"expired\".*\"socket\":\"$T1\"" "$DIR/audit.jsonl" || true)
echo "records: $total, naming a task: $named, B's expired pass on A's socket under B: $expired"
if [ "$total" = "$named" ] && [ "$expired" = 1 ]; then echo PASS; else echo FAIL; exit 1; fi
echo; echo "audit log:"; cat "$DIR/audit.jsonl"
step "ALL PASS"
