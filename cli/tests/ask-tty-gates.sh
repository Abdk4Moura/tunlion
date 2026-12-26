#!/usr/bin/env bash
# Asking for shell access ON A TERMINAL, driven in a real tmux pane.
# Standalone, hermetic, fixture port 8262 ONLY. Needs tmux.
#
#   TUNLION_BIN=/path/to/tunlion ./ask-tty-gates.sh
#
# boxb serves shells; boxa (and boxd) are devices of boxb's mesh made by the
# code ceremony, with no grant, each running its own daemon (a member is
# reached over the link its daemon holds, never dialed cold). In a tmux pane
# on boxa:
#   T1  `tunlion shell boxb` offers the three-choice menu (1 hour h, No end n,
#       Custom… c, esc cancel); esc cancels: exit 4, nothing asked on boxb
#   T2  h asks for 1h: one waiting line names the request; a bare
#       `requests approve <id>` on boxb grants 1h and the shell OPENS
#   T3  deny: the waiting line ends with "denied request N", exit 4
#   T4  timeout: no answer in TUNLION_ASK_WAIT_SECS, exit 4, the request stays
#   T5  c opens the custom line: "3d" echoes "→ until <the end>", enter asks
#       for 3d (the request carries wants_secs 259200)
#   T6  the approver's terminal confirm for an asked "no end": y grants it
#       with no end, and the row showed NO END first
#   T7  the home list scrolls: on a 10-row pane, End reaches "Show this
#       device's identity" (once under More…) and enter runs `id`
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8262
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-ask-tty.XXXXXX")"
SOCK="ask-tty-$$-0"
ARM=0
# fresh_server: end this arm's tmux server and use a new socket for the next.
# A `new-session` on the socket of a server that `kill-server` is still taking
# down can reach the dying server ("server exited unexpectedly") and leave the
# arm with no pane at all.
fresh_server() {
  tmux -L "$SOCK" kill-server 2>/dev/null
  ARM=$((ARM + 1)); SOCK="ask-tty-$$-$ARM"
}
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

DA="$WORK/A"; DB="$WORK/B"; DD="$WORK/D"; mkdir -p "$DA" "$DB" "$DD" "$WORK/Bdrop"
# boxb holds the access store, so an approved ask is a grant boxb signs on
# itself. boxd asks for no end in T6, apart from boxa's 1h grant in T2 (a grant
# cannot be withdrawn between arms yet).
access_identity "$DB" boxb || { echo "setup: boxb's identity failed"; exit 2; }
access_root "$DB" || { echo "setup: access store on boxb failed"; exit 2; }
# Enrolled in boxb's mesh by the ceremony alone, with no grant: a refusal is
# then a missing grant (not an unknown device), and an approved ask counts.
# (Pairing them first only for the ceremony to reset them left boxb a second,
# dead record under each name.)
for d in "$DA:boxa" "$DD:boxd"; do
  env TUNLION_CONFIG_DIR="${d%%:*}" "$BIN" set name "${d##*:}" >/dev/null 2>&1 \
    || { echo "setup: naming ${d##*:} failed"; exit 2; }
done
access_allow "$DB" "$DA" >"$WORK/enrol.log" 2>&1 && access_allow "$DB" "$DD" >>"$WORK/enrol.log" 2>&1 \
  || { echo "setup: enrolling boxa and boxd on boxb failed"; cat "$WORK/enrol.log"; exit 2; }
env TUNLION_L2=1 TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
  "$BIN" up --dir "$WORK/Bdrop" --server "$SERVER" >"$WORK/upB.log" 2>&1 &
pids+=($!)
# Each member's own daemon, and its link to boxb, before any arm asks.
for d in "$DA:boxa" "$DD:boxd"; do
  access_daemon_up "${d%%:*}" "${d##*:}" "$WORK/up-${d##*:}.log" || { echo "setup: ${d##*:}'s daemon did not start"; exit 2; }
  pids+=("$ACCESS_DAEMON_PID")
  access_link_up "${d%%:*}" "$DB" || { echo "setup: ${d##*:} holds no link to boxb"; tail -5 "$WORK/up-${d##*:}.log"; exit 2; }
done
B() { env TUNLION_CONFIG_DIR="$DB" "$BIN" "$@" </dev/null; }

newest_id() {
  python3 -c "
import json,sys
try: r=json.load(open(sys.argv[1]))
except Exception: r=[]
r=[x for x in r if x.get('peer')==sys.argv[2] and x.get('status')=='pending']
print(max(r,key=lambda x:x['id'])['id'] if r else '')" "$DB/requests.json" "${AS_NAME:-boxa}"
}
field() { # field ID KEY
  python3 -c "
import json,sys
r=[x for x in json.load(open(sys.argv[1])) if x.get('id')==int(sys.argv[2] or 0)]
print(r[0].get(sys.argv[3]) if r else '')" "$DB/requests.json" "$1" "$2" 2>/dev/null
}
pane() { tmux -L "$SOCK" capture-pane -p -t t; }
# wait_for REGEX SECONDS: until the pane shows REGEX, or the command in it has
# ended (its RC= line) without showing it: nothing more can appear then, so
# that is the answer, not the full bound. (Every arm used to sit out each of
# its bounds after a command that had already exited, and the arms together
# outlasted the suite's 300 s per-gate limit.)
# The screen is read again only when the pane writes something: run_a pipes
# the pane's output to $RAW, and the read below blocks on it until a byte
# arrives or the bound ends. Output from before the pipe is already on the
# screen the first check reads.
wait_for() {
  local p c fd tpid left rc=1 end=$((SECONDS + ${2:-20}))
  exec {fd}< <(exec tail -c +1 -F "$RAW" 2>/dev/null)
  tpid=$!
  while :; do
    # No pane (its server is gone): nothing more can appear either.
    p=$(pane 2>/dev/null) || break
    grep -qE "$1" <<<"$p" && { rc=0; break; }
    grep -q "RC=" <<<"$p" && break
    left=$((end - SECONDS)); [ "$left" -gt 0 ] || break
    IFS= read -r -N1 -t "$left" -u "$fd" c || break
    # The rest of that burst, whatever is already there, without waiting.
    while read -r -t 0 -u "$fd"; do IFS= read -r -N1 -u "$fd" c || break; done
  done
  kill "$tpid" 2>/dev/null
  exec {fd}<&-
  return $rc
}
run_a() { # run_a ROWS CMD...: a fresh pane running CMD as boxa (AS_DIR/AS_NAME), then `rc=$?` printed
  fresh_server
  tmux -L "$SOCK" new-session -d -s t -x 110 -y "$1" \
    "env TUNLION_CONFIG_DIR=${AS_DIR:-$DA} TUNLION_NAME=${AS_NAME:-boxa} TUNLION_ASK_WAIT_SECS=${WAITS:-60} $BIN --server $SERVER ${*:2}; echo RC=\$?; sleep 600"
  pipe_pane
}
# pipe_pane: stream pane t's output to $RAW, which wait_for blocks on.
pipe_pane() {
  RAW="$WORK/pane-$SOCK.raw"; : >"$RAW"
  tmux -L "$SOCK" pipe-pane -O -t t "cat >> $RAW"
}
key() { tmux -L "$SOCK" send-keys -t t "$@"; }

say "T1: the menu, and esc cancels without asking"
run_a 30 shell boxb
if wait_for "Ask for:" 30 && grep -q "1 hour" <<<"$(pane)" && grep -q "No end" <<<"$(pane)" && grep -q "esc cancel" <<<"$(pane)"; then
  pane > "$WORK/T1.pane"
  key Escape
  wait_for "RC=" 10
  pane >> "$WORK/T1.pane"; cat "$WORK/T1.pane"
  if grep -q "RC=4" <<<"$(pane)" && grep -q "nothing was asked" <<<"$(pane)" && [ -z "$(newest_id)" ]; then
    ok "gateT1: three choices with h/n/c, esc cancels (exit 4), nothing asked"
  else
    bad "gateT1: esc did not cancel cleanly"
  fi
else
  pane; bad "gateT1: no ask menu after a refused shell"
fi

say "T3: deny ends the wait"
run_a 30 shell boxb
wait_for "Ask for:" 30; key h
wait_for "Request [0-9]+ is waiting" 30; ID=$(newest_id)
B requests deny "$ID" >/dev/null 2>&1
if wait_for "RC=" 20 && grep -q "denied request $ID" <<<"$(pane)" && grep -q "RC=4" <<<"$(pane)"; then
  pane; ok "gateT3: deny reached the waiting terminal (exit 4)"
else
  pane; bad "gateT3: deny did not end the wait"
fi

say "T4: no answer times out"
WAITS=5 run_a 30 shell boxb
wait_for "Ask for:" 30; key h
wait_for "Request [0-9]+ is waiting" 30; ID=$(newest_id)
if wait_for "RC=" 30 && grep -q "has not answered request $ID" <<<"$(pane)" && grep -q "RC=4" <<<"$(pane)" && [ "$(field "$ID" status)" = pending ]; then
  pane; ok "gateT4: timed out (exit 4); request $ID still waits on boxb"
else
  pane; bad "gateT4: the wait did not time out cleanly"
fi
B requests deny "$ID" >/dev/null 2>&1

say "T5: custom echoes the end, then asks for it"
WAITS=3 run_a 30 shell boxb
wait_for "Ask for:" 30; key c
wait_for "> " 10; key 3 d
if wait_for "until [A-Z][a-z]{2} [0-9]+ [A-Z][a-z]{2} [0-9]{2}:[0-9]{2} UTC" 10; then
  pane > "$WORK/T5.pane"
  key 1hx
  wait_for "use 30m" 5 && echo "## a bad window shows the forms"
  key BSpace BSpace BSpace
  key Enter
  wait_for "RC=" 30; ID=$(newest_id); cat "$WORK/T5.pane"; pane
  if [ "$(field "$ID" wants_secs)" = 259200 ]; then
    ok "gateT5: custom 3d echoed its end and asked for 3d (request $ID)"
  else
    bad "gateT5: custom did not ask for 3d (wants=$(field "$ID" wants_secs))"
  fi
  B requests deny "$ID" >/dev/null 2>&1
else
  pane; bad "gateT5: custom did not echo the end"
fi

say "T2: h asks for 1h; a bare approve opens the shell"
run_a 30 shell boxb
wait_for "Ask for:" 30; key h
if wait_for "Request [0-9]+ is waiting" 30 && wait_for "Asked boxb for shell" 10; then
  ID=$(newest_id); pane > "$WORK/T2a.pane"
  B requests approve "$ID" >"$WORK/T2-approve.out" 2>&1
  if wait_for '\$ *$|# *$' 30; then
    key "echo OPENED-\$((40+2))" Enter
    wait_for "OPENED-42" 10
    pane > "$WORK/T2b.pane"; cat "$WORK/T2a.pane" "$WORK/T2-approve.out" "$WORK/T2b.pane"
    if grep -q "Asked boxb for shell (1h)" "$WORK/T2a.pane" && grep -q "tunlion requests approve $ID" "$WORK/T2a.pane" \
       && grep -q "OPENED-42" "$WORK/T2b.pane" && grep -q "1h, the window it asked for" "$WORK/T2-approve.out"; then
      ok "gateT2: asked for 1h (request $ID), approved bare, the shell opened"
    else
      bad "gateT2: the approved ask did not open the shell"
    fi
  else
    pane; bad "gateT2: no shell after approval"
  fi
  key "exit" Enter; sleep 1
else
  pane; bad "gateT2: h did not send an ask"
fi

say "T6: the approver confirms an asked no end on a terminal"
export AS_DIR="$DD" AS_NAME=boxd
WAITS=3 run_a 30 shell boxb
wait_for "Ask for:" 30; key n
wait_for "RC=" 30; ID=$(newest_id)
B requests >"$WORK/T6-list.out" 2>&1
fresh_server
tmux -L "$SOCK" new-session -d -s t -x 110 -y 30 "env TUNLION_CONFIG_DIR=$DB $BIN requests approve $ID; echo RC=\$?; sleep 600"
pipe_pane
if wait_for "Grant with no end" 15; then
  key y
  wait_for "RC=" 15; pane; cat "$WORK/T6-list.out"
  NOEND=$(B devices --json 2>/dev/null | python3 -c "
import json,sys
rows=json.load(sys.stdin)['data']['devices']
r=[d for d in rows if d.get('key')==sys.argv[1]]
print('yes' if len(r)==1 and 'shell' in (r[0].get('caps') or []) and 'shell' not in (r[0].get('capEnds') or {}) else 'no')" "$(access_key "$DD")")
  if grep -q "RC=0" <<<"$(pane)" && [ "$NOEND" = yes ] && grep -q "NO END" "$WORK/T6-list.out"; then
    ok "gateT6: the row said NO END; y on the confirm granted shell with no end"
  else
    bad "gateT6: the no-end confirm did not grant as asked (noend=$NOEND)"
  fi
else
  pane; bad "gateT6: no confirm for an asked no end"
fi
unset AS_DIR AS_NAME

say "T7: the home list scrolls on a short pane"
tmux -L "$SOCK" kill-server 2>/dev/null
# An owner's home list: everyday actions, then the ones once under More….
DC="$WORK/C"; mkdir -p "$DC"
env TUNLION_CONFIG_DIR="$DC" "$BIN" setup --posture files --primary-device --name boxc --phrase-out "$DC.rec.txt" --yes >/dev/null 2>&1 </dev/null \
  || echo "## init failed"
for rows in 10 30; do
  fresh_server
  # A bare `tunlion` (no arguments) is what shows the home list.
  tmux -L "$SOCK" new-session -d -s t -x 100 -y "$rows" "env TUNLION_CONFIG_DIR=$DC TUNLION_SERVER=$SERVER $BIN; echo RC=\$?; sleep 600"
  pipe_pane
  if wait_for "choose" 20; then
    pane > "$WORK/T7-$rows-top.pane"
    key End
    sleep 0.5
    pane > "$WORK/T7-$rows-end.pane"
    key Enter
    wait_for "RC=" 20
    pane > "$WORK/T7-$rows-run.pane"
    cat "$WORK/T7-$rows-top.pane" "$WORK/T7-$rows-end.pane" "$WORK/T7-$rows-run.pane"
    if grep -q "more" "$WORK/T7-$rows-top.pane" && ! grep -q "More" "$WORK/T7-$rows-top.pane" \
       && grep -q "Show this device's identity" "$WORK/T7-$rows-end.pane" && grep -q "above" "$WORK/T7-$rows-end.pane" \
       && grep -qi "identity\|owner key\|fingerprint" "$WORK/T7-$rows-run.pane"; then
      ok "gateT7: $rows rows: no More…, End scrolled to the identity entry (once under More…) and ran it"
    else
      bad "gateT7: $rows rows: the home list did not scroll to the end and run it"
    fi
  else
    pane; bad "gateT7: no home list on $rows rows"
  fi
done

echo
echo "ask tty gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
