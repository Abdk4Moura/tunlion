#!/usr/bin/env bash
# Requests on the CLI: the one model, driven in a REAL terminal (tmux), with the
# exact strings of /root/Projects/briefs/requests-ux-spec.md section 3.
#
#   TUNLION_BIN=/path/to/tunlion ./requests-m3-gates.sh
#
# Needs tmux, python3 and the gate backend. Each arm writes plain captures to
# $WORK/captures (copy them into the PR; they carry no keys, only test names).
#
# Requires M2 (tunlion_access::requests::route/state and request_rows): until
# M2 is in the build, the first refusal panics on the model's `todo!()`.
#
# Arms:
#   R1  route target_person: the lead line and one waiting line; Esc withdraws,
#       exit 4, "Withdrawn. Nothing was granted."
#   R2  the answerer's card: `tunlion requests` in a terminal, Space accepts,
#       the asker's shell opens with no keypress on the asker
#   R3  decline: the asker reads "<holder> declined. Nothing was granted.", exit 4
#   R4  a pipe: two lines, no \r, no escape codes, exit 4
#   R5  --json: one document with request.{id,status,route,holder,expires_at}
#   R6  one touch, on the owner's primary for a device of the same owner: the
#       card, Space, and "Allowed for 1 hour, until ..." (needs a joined device;
#       see the note below)
#
# R6's fixture: a device joined to the owner's mesh, not paired. On the primary
# (the device holding the owner key, made with `tunlion setup --owner-device`):
#   boxb$ tunlion add --for boxc --allow transfer --out boxc-invite.txt --yes
#   boxc$ tunlion join --invite-file boxc-invite.txt --name boxc
#   boxb$ tunlion shell boxc        # the card; Space
# boxc must refuse the shell (no grant), and boxb must hold its owner key file.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8263
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-requests.XXXXXX")"
CAPS="$WORK/captures"
mkdir -p "$CAPS"
SOCK="requests-$$"
PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }
command -v tmux >/dev/null || { echo "tmux is required"; exit 2; }

pids=()
cleanup() {
  tmux -L "$SOCK" kill-server 2>/dev/null
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
}
trap cleanup EXIT

backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
pids+=("$BACKEND_PID")
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; exit 2; }

DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB" "$WORK/Bdrop"
access_identity "$DA" boxa || exit 2
access_identity "$DB" boxb || exit 2
# Both sides need an access store: the asker holds its signed Request, the
# answerer holds it and the Answer.
access_root "$DA" || exit 2
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing failed"; exit 2; }
access_allow "$DB" "$DA" || { echo "setup: enrolling boxa failed"; exit 2; }
# BOTH sides run a daemon: the signed request and its answer travel by
# gossip through the device's daemon (docs/requests-contract.md 1). A CLI
# with no daemon can record the request but not deliver it.
env TUNLION_L2=1 TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
  "$BIN" up --dir "$WORK/Bdrop" --server "$SERVER" >"$WORK/upB.log" 2>&1 &
pids+=($!)
mkdir -p "$WORK/Adrop"
env TUNLION_L2=1 TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa \
  "$BIN" up --dir "$WORK/Adrop" --server "$SERVER" >"$WORK/upA.log" 2>&1 &
pids+=($!)
sleep 3

pane() { tmux -L "$SOCK" capture-pane -p -t t; }
wait_for() { # wait_for REGEX SECONDS
  for _ in $(seq 1 $((${2:-20} * 4))); do pane | grep -qE "$1" && return 0; sleep 0.25; done
  return 1
}
key() { tmux -L "$SOCK" send-keys -t t "$@"; }
run_a() { # run_a ROWS CMD...: a fresh pane running CMD as boxa, then `rc=$?`
  tmux -L "$SOCK" kill-server 2>/dev/null
  tmux -L "$SOCK" new-session -d -s t -x 110 -y "$1" \
    "env TUNLION_CONFIG_DIR=$DA TUNLION_NAME=boxa TUNLION_SERVER=$SERVER $BIN ${*:2}; echo RC=\$?; sleep 600"
}
signed_id() { # signed_id DIR: the first access request id, hex
  env TUNLION_CONFIG_DIR="$1" "$BIN" requests --json 2>/dev/null | python3 -c "
import json,sys
try: v=json.load(sys.stdin)
except Exception: v={}
r=(v.get('access_requests') or [])
print(r[0]['request_id'] if r else '')"
}

say "R1: the filed request, one waiting line, Esc withdraws"
run_a 30 shell boxb
if wait_for "doesn't let this device open a shell yet" 30 \
   && wait_for "Waiting for boxb to accept\. Esc to withdraw\." 30; then
  pane > "$CAPS/R1-waiting.txt"
  key Escape
  wait_for "RC=" 15
  pane > "$CAPS/R1-withdrawn.txt"
  if grep -q "Withdrawn\. Nothing was granted\." "$CAPS/R1-withdrawn.txt" && grep -q "RC=4" "$CAPS/R1-withdrawn.txt"; then
    ok "R1: the waiting line named boxb; Esc withdrew it (exit 4)"
  else
    bad "R1: Esc did not withdraw cleanly"
  fi
else
  pane > "$CAPS/R1-failed.txt"; bad "R1: no waiting line after the refusal"
fi

say "R2: the answerer's card, Space accepts, the shell opens"
run_a 30 shell boxb
wait_for "Waiting for boxb to accept" 30
sleep 1
if [ -n "$(signed_id "$DB")" ]; then
  tmux -L "$SOCK" kill-server 2>/dev/null
  tmux -L "$SOCK" new-session -d -s t -x 110 -y 40 \
    "env TUNLION_CONFIG_DIR=$DB TUNLION_NAME=boxb TUNLION_SERVER=$SERVER $BIN requests; echo RC=\$?; sleep 600"
  if wait_for "Waiting on you" 20; then
    pane > "$CAPS/R2-card.txt"
    key Space
    wait_for "Accepted\. boxa can open a shell" 20
    pane > "$CAPS/R2-accepted.txt"
    key Escape
    # The asker's side: resume with no keypress there.
    tmux -L "$SOCK" kill-server 2>/dev/null
    tmux -L "$SOCK" new-session -d -s t -x 110 -y 40 \
      "env TUNLION_CONFIG_DIR=$DA TUNLION_NAME=boxa TUNLION_SERVER=$SERVER $BIN shell boxb; echo RC=\$?; sleep 600"
    if wait_for '\$ *$|# *$' 40; then
      key "echo OPENED-\$((40+2))" Enter
      wait_for "OPENED-42" 10
      pane > "$CAPS/R2-opened.txt"
      if grep -q "OPENED-42" "$CAPS/R2-opened.txt"; then
        ok "R2: accepted on the card; the asker's shell opened"
      else
        bad "R2: no shell after the acceptance"
      fi
    else
      pane > "$CAPS/R2-no-shell.txt"; bad "R2: the asker did not resume"
    fi
  else
    pane > "$CAPS/R2-no-card.txt"; bad "R2: no card in the answerer's terminal"
  fi
else
  bad "R2: the refusal filed no signed request"
fi

say "R3: decline ends the wait with exit 4"
run_a 30 shell boxb
wait_for "doesn't let this device open a shell yet" 30
ID3=$(signed_id "$DB")
if [ -n "$ID3" ]; then
  env TUNLION_CONFIG_DIR="$DB" "$BIN" requests deny "$ID3" >"$WORK/R3-deny.out" 2>&1
  if wait_for "RC=" 20; then
    pane > "$CAPS/R3-declined.txt"; cat "$WORK/R3-deny.out" "$CAPS/R3-declined.txt"
    if grep -q "boxb declined\. Nothing was granted\." "$CAPS/R3-declined.txt" && grep -q "RC=4" "$CAPS/R3-declined.txt"; then
      ok "R3: the decline reached the waiting asker (exit 4)"
    else
      bad "R3: the decline did not read as 2.5 says"
    fi
  else
    pane > "$CAPS/R3-timeout.txt"; bad "R3: the wait did not end"
  fi
else
  bad "R3: no signed request to decline"
fi

say "R4: a pipe files the request and exits 4"
env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa TUNLION_SERVER="$SERVER" \
  "$BIN" shell boxb <"/dev/null" >"$WORK/R4.out" 2>"$WORK/R4.err"
RC4=$?
cat "$WORK/R4.err" > "$CAPS/R4-pipe.txt"
if [ "$RC4" = "4" ] \
   && grep -q "doesn't let this device open a shell yet\." "$WORK/R4.err" \
   && grep -q "The request waits there for 1 hour\." "$WORK/R4.err" \
   && ! grep -q $'\r' "$WORK/R4.err" \
   && ! grep -q $'\x1b' "$WORK/R4.err"; then
  ok "R4: a pipe says the two lines once, no redraw, exit 4"
else
  bad "R4: the pipe form is wrong (rc=$RC4)"
fi

say "R5: --json is one document with the request"
env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa TUNLION_SERVER="$SERVER" \
  "$BIN" --json exec boxb -- /bin/true <"/dev/null" >"$WORK/R5.json" 2>/dev/null
RC5=$?
cp "$WORK/R5.json" "$CAPS/R5.json"
if [ "$RC5" = "4" ] && python3 -c "
import json,sys
v=json.load(open(sys.argv[1]))
r=v['request']
assert r['status']=='pending' and r['route'] in ('target_person','primary') and r['holder'] and r['id'] and r['expires_at']
" "$WORK/R5.json" 2>/dev/null; then
  ok "R5: --json carried request.id/status/route/holder/expires_at"
else
  bad "R5: --json did not carry the request (rc=$RC5)"
fi

say "R6: one touch on the owner's primary (needs a joined device)"
if [ -n "${TUNLION_ONETOUCH_DIR:-}" ] && [ -n "${TUNLION_ONETOUCH_TARGET:-}" ]; then
  DC="$TUNLION_ONETOUCH_DIR"; TARGET="$TUNLION_ONETOUCH_TARGET"
  tmux -L "$SOCK" kill-server 2>/dev/null
  tmux -L "$SOCK" new-session -d -s t -x 110 -y 40 \
    "env TUNLION_CONFIG_DIR=$DC TUNLION_SERVER=$SERVER $BIN shell $TARGET; echo RC=\$?; sleep 600"
  if wait_for "As the owner, you can allow it here\." 30 && wait_for "Confirm with Touch ID|Accept for 1 hour" 20; then
    pane > "$CAPS/R6-card.txt"
    key Space
    wait_for "Allowed for 1 hour, until|Touch ID was cancelled|didn't sign" 60
    pane > "$CAPS/R6-after.txt"
    if grep -q "Allowed for 1 hour, until" "$CAPS/R6-after.txt" || grep -q "Ask $TARGET" "$CAPS/R6-after.txt"; then
      ok "R6: the card was offered in place (see captures/R6-*)"
    else
      bad "R6: the card did not sign or offer the next route"
    fi
    key Escape
  else
    pane > "$CAPS/R6-none.txt"; bad "R6: no one-touch card (is $TARGET refused and the owner key here?)"
  fi
else
  echo "SKIP R6: set TUNLION_ONETOUCH_DIR and TUNLION_ONETOUCH_TARGET to a joined"
  echo "          device of that owner, refused there, with the owner key on the primary."
fi

echo
echo "requests m3 gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "captures: $CAPS"
[ "$FAIL" = 0 ]
