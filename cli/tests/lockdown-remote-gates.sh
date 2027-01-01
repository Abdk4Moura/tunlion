#!/usr/bin/env bash
# Lockdown across the owner's own devices: one device of theirs turns lockdown
# off on another, approving with a credential that needs a person, and each
# sees the other's lockdown as information. Standalone, hermetic, fixture port
# 8293 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./lockdown-remote-gates.sh
#
# Topology: alpha the owner; bravo and charlie two devices it enrolled, which
# meet as proven same-owner siblings. bravo locks down; charlie is where the
# owner stands. bravo checks approvals against its own owner credentials.
#
# Gates:
#   S1 charlie's `devices --json` shows bravo locked down (information only)
#   R1 an approval with a phrase that is not one of bravo's owner credentials
#      is refused, and bravo stays locked down
#   R2 without a terminal, `set lockdown off --device bravo` is refused (exit 4);
#      with --json too (no Touch ID here), and from a served session first
#   R3 from charlie, `set lockdown off --device bravo` with the owner's phrase
#      at charlie's terminal turns lockdown off on bravo
#   S2 charlie's `devices --json` then shows bravo not locked down
set -uo pipefail
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8293
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-ldremote.XXXXXX")"
DA="$WORK/owner"

source "$HERE/lib/fixture.sh"
trap 'tmux -L ldremote-$$ kill-server 2>/dev/null; fixture_cleanup' EXIT
for n in bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$BIN" --server "$SERVER" "$@"
}
up_node() {
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >>"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
bravo_lockdown_seen_by_charlie() { # prints true, false or null
  as_node charlie devices --json 2>/dev/null </dev/null | "$PYV" -c '
import json,sys
doc=json.load(sys.stdin)
rows=doc.get("data",{}).get("devices",[]) if isinstance(doc,dict) else doc
print(next((json.dumps(r.get("lockdown")) for r in rows if r.get("name")=="bravo"), "missing"))'
}
words() { tr -s ' \n' ' ' <"$1" | sed 's/^ *//; s/ *$//'; }
# Run `set lockdown off --device bravo` at charlie's terminal, typing the
# phrase in FILE; rc into $WORK/$TAG.rc, screen into $WORK/$TAG.out.
remote_off() { # remote_off TAG PHRASE_FILE
  local T="tmux -L ldremote-$$"
  $T new-session -d -s "$1" -x 160 -y 20 \
    "env HOME=$WORK/home-charlie TUNLION_CONFIG_DIR=$WORK/charlie $BIN --server $SERVER set lockdown off --device bravo; echo rc=\$? > $WORK/$1.rc; sleep 5"
  local i
  for i in $(seq 1 40); do grep -qi "recovery phrase" <<<"$($T capture-pane -p -t "$1" 2>/dev/null)" && break; sleep 0.5; done
  $T send-keys -t "$1" "$(words "$2")" Enter
  for i in $(seq 1 60); do [ -s "$WORK/$1.rc" ] && break; sleep 0.5; done
  $T capture-pane -p -t "$1" >"$WORK/$1.out" 2>/dev/null
  $T kill-session -t "$1" 2>/dev/null
}

start_backend
init_owner "$DA"
start_acceptor "$DA"
# bravo and charlie become the owner's devices the way a person makes one:
# `add --for device` on the owner, `join <code>` on the device (lib/ceremony.sh
# through access_make_device). One mesh per owner: an invitation-file join
# leaves a paired device outside the owner's mesh (the owner's `pending` says
# so and names this ceremony), and the owner's store is the one both hold.
for n in bravo charlie; do
  as_node "$n" set name "$n" >/dev/null 2>&1 || fixture_die "setup: naming $n failed"
  access_make_device "$DA" "$WORK/$n" >"$WORK/$n-member.log" 2>&1 \
    || fixture_die "setup: $n did not become the owner's device: $(tail -3 "$WORK/$n-member.log" | tr '\n' ' ')"
done
# bravo's owner credentials are its owner's; another phrase that is not one
# of them: a stranger's own store.
mkdir -p "$WORK/home-stranger" "$WORK/stranger"
HOME="$WORK/home-stranger" access_root "$WORK/stranger" >"$WORK/stranger-access.log" 2>&1 \
  || fixture_die "setup: the stranger's store failed: $(tail -3 "$WORK/stranger-access.log" | tr '\n' ' ')"
up_node bravo; up_node charlie
wait_log "$WORK/up-charlie.log" "fleet device 'bravo' joined the mesh" 60 || fixture_die "setup: bravo and charlie never met"
as_node bravo set lockdown on >"$WORK/on.out" 2>&1 </dev/null || fixture_die "setup: lockdown on at bravo: $(cat "$WORK/on.out")"
sleep 3

say S1
seen=$(bravo_lockdown_seen_by_charlie)
if [ "$seen" = true ]; then ok "gateS1: charlie's devices list shows bravo locked down"
else bad "gateS1: charlie sees bravo lockdown=$seen"; fi

say R1
remote_off R1 "$(access_phrase "$WORK/stranger")"
echo "## $(cat "$WORK/R1.rc" 2>/dev/null) $(grep -v '^$' "$WORK/R1.out" | tail -3 | tr '\n' ' ')"
if grep -qE "rc=[1-9]" "$WORK/R1.rc" 2>/dev/null && grep -q "lockdown stays on on bravo" "$WORK/R1.out" \
   && grep -q "^lockdown on$" "$WORK/bravo/config"; then
  ok "gateR1: a phrase that is not one of bravo's owner credentials is refused; lockdown holds"
else bad "gateR1: rc=$(cat "$WORK/R1.rc" 2>/dev/null)"; fi

say R2
as_node charlie set lockdown off --device bravo >"$WORK/R2.out" 2>&1 </dev/null; rcR2=$?
if [ "$rcR2" = 4 ] && grep -q "needs your approval from a person at this device" "$WORK/R2.out"; then
  ok "gateR2: without a terminal the remote off is refused (exit 4)"
else bad "gateR2: rc=$rcR2: $(tail -2 "$WORK/R2.out" | tr '\n' ' ')"; fi
# The same with --json (the desktop app's form): no Touch ID here, so it is
# refused, and the recovery phrase is never asked for without a terminal.
as_node charlie set lockdown off --device bravo --json >"$WORK/R2j.out" 2>&1 </dev/null; rcR2j=$?
if [ "$rcR2j" = 4 ] && grep -q "needs your approval from a person at this device" "$WORK/R2j.out" \
   && ! grep -qi "recovery phrase to" "$WORK/R2j.out"; then
  ok "gateR2j: with --json and no Touch ID the remote off is refused (exit 4), no phrase prompt"
else bad "gateR2j: rc=$rcR2j: $(tail -2 "$WORK/R2j.out" | tr '\n' ' ')"; fi
# Record this script as a served session's root for config dir $1, as a
# serving daemon records a shell it serves (served_procs::ROOTS_DIR): every
# command the script runs from here is inside that session. Linux (/proc).
served_here() {
  local rest; rest=$(cat /proc/$$/stat); rest=${rest##*) }
  # shellcheck disable=SC2086
  set -- $rest
  mkdir -p "$SERVED_CFG/served" && printf 'daemon 1 -1 -1\nroot %s %s %s %s\n' "$$" "$3" "$4" "${20}" >"$SERVED_CFG/served/1"
}
# A served session is refused before anything is asked.
SERVED_CFG="$WORK/charlie" served_here
TUNLION_REMOTE_SESSION=1 as_node charlie set lockdown off --device bravo --json >"$WORK/R2s.out" 2>&1 </dev/null; rcR2s=$?
rm -f "$WORK/charlie/served/1"
if [ "$rcR2s" = 4 ] && grep -q "never from a remote session" "$WORK/R2s.out"; then
  ok "gateR2s: from a served session the remote off is refused before any prompt"
else bad "gateR2s: rc=$rcR2s: $(tail -2 "$WORK/R2s.out" | tr '\n' ' ')"; fi

say R3
remote_off R3 "$(access_phrase "$DA")"
echo "## $(cat "$WORK/R3.rc" 2>/dev/null) $(grep -v '^$' "$WORK/R3.out" | tail -3 | tr '\n' ' ')"
sleep 2
status_off=$(as_node bravo status --json 2>/dev/null </dev/null | "$PYV" -c 'import json,sys; print(json.load(sys.stdin).get("lockdown"))')
if grep -q "rc=0" "$WORK/R3.rc" 2>/dev/null && [ "$status_off" = False ] && grep -q "^lockdown off$" "$WORK/bravo/config" \
   && grep -q "^off " <<<"$(tail -1 "$WORK/bravo/lockdown.journal")"; then
  ok "gateR3: from charlie, with the owner's phrase at its terminal, lockdown went off on bravo"
else bad "gateR3: rc=$(cat "$WORK/R3.rc" 2>/dev/null) status lockdown=$status_off"; fi

say S2
sleep 2
seen=$(bravo_lockdown_seen_by_charlie)
if [ "$seen" = false ]; then ok "gateS2: charlie's devices list shows bravo no longer locked down"
else bad "gateS2: charlie sees bravo lockdown=$seen"; fi

echo
echo "lockdown-remote gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
