#!/usr/bin/env bash
# Approved runs end to end. Standalone, hermetic, fixture port 8197 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./approved-run-gates.sh
#
# alpha is the owner's device and the target; agent is one of the owner's
# devices and asks. No shell grant is made at any point.
#
#   G1  the ask waits: nothing runs before an approval, and it names the target
#   G2  `requests` on alpha shows the account and the whole script
#   G3  `requests approve --for` is refused: a run is approved as asked
#   G4  approved by a person: the script runs as the account; stdout, stderr
#       and the exit status come back
#   G5  once: the same approval opens nothing a second time
#   G6  the same command then asks anew; an approval queued without a person
#       shows the whole script to whoever confirms it, and then runs once
#   G7  a decline ends the ask (exit 4)
#   G8  root: the owner key held in a file does not approve it
#   G9  an account the machine does not lend is refused even when approved
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=${PORT:-8197}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-approved-run.XXXXXX")"
DA="$WORK/alpha"
DG="$WORK/agent"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()
mkdir -p "$WORK/home-alpha" "$WORK/home-agent" "$WORK/agent-drop"
export HOME="$WORK/home-alpha"
ME="$(id -un)"
MARK="$WORK/ran"

agent() { env HOME="$WORK/home-agent" TUNLION_CONFIG_DIR="$DG" "$BIN" --server "$SERVER" "$@"; }
owner() { env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" "$@" </dev/null; }
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
ask() { # ask NAME ACCOUNT: the agent's command in the background; sets APID
  timeout 120 env HOME="$WORK/home-agent" TUNLION_CONFIG_DIR="$DG" "$BIN" --server "$SERVER" \
    exec "$2@alpha" --request <"$WORK/script.sh" >"$WORK/$1.out" 2>"$WORK/$1.err" &
  APID=$!
  FIX_PIDS+=("$APID")
}
asked_id() { grep -oE 'requests approve [0-9a-f]+' "$WORK/$1.err" | head -1 | awk '{print $3}'; }
shown_here() { local i; for i in $(seq 1 60); do owner requests 2>&1 | grep -q "$1" && return 0; sleep 0.5; done; return 1; }
show() { echo "## $1 out='$(tr '\n' ' ' <"$WORK/$1.out")' err='$(tr '\n' ' ' <"$WORK/$1.err" | cut -c1-600)'"; }
approve_at_terminal() { # approve_at_terminal ID LOG: a person at alpha answers y
  local fd cmd p
  mkfifo "$WORK/$1.in"
  exec {fd}<>"$WORK/$1.in"
  cmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$DA" NO_COLOR=1 "$BIN" --server "$SERVER" requests approve "$1")
  script -qec "$cmd" /dev/null <&"$fd" >"$2" 2>&1 &
  p=$!
  wait_log "$2" 'Approve it' 40 && printf 'y\r' >&"$fd"
  timeout 40 tail --pid="$p" -f /dev/null 2>/dev/null || kill "$p" 2>/dev/null
  exec {fd}>&-
  wait "$p"
}
runs() { [ -f "$MARK" ] && wc -l <"$MARK" || echo 0; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate agent
env HOME="$WORK/home-agent" TUNLION_CONFIG_DIR="$DG" TUNLION_L2=1 "$BIN" --server "$SERVER" up --dir "$WORK/agent-drop" >"$WORK/up-agent.log" 2>&1 &
FIX_PIDS+=($!)
sleep 3

cat >"$WORK/script.sh" <<SCRIPT
echo x >>$MARK
id -un
echo to-stderr >&2
exit 3
SCRIPT

say "G1: the ask waits"
ask G1 "$ME"
if wait_log "$WORK/G1.err" 'requests approve' 30 && grep -q "as $ME on alpha" "$WORK/G1.err" && [ "$(runs)" = "0" ]; then ok "G1: the ask waits and nothing ran"; else bad "G1: no ask, or it ran"; show G1; fi
ID=$(asked_id G1)

say "G2: the script is shown"
if shown_here "$ID" && owner requests >"$WORK/G2.out" 2>&1 && grep -qF "| echo x >>$MARK" "$WORK/G2.out" && grep -q "| exit 3" "$WORK/G2.out" && grep -q "as $ME" "$WORK/G2.out"; then
  ok "G2: requests shows the account and every line"; else bad "G2: requests does not show the run"; cat "$WORK/G2.out" 2>/dev/null; fi

say "G3: no other end"
if ! owner requests approve "$ID" --for 1h --yes >"$WORK/G3.out" 2>&1 && grep -q "drop --for" "$WORK/G3.out" && [ "$(runs)" = "0" ]; then
  ok "G3: approve --for is refused"; else bad "G3: approve --for was not refused"; cat "$WORK/G3.out"; fi

say "G4: approved, it runs"
approve_at_terminal "$ID" "$WORK/G4-approve.out" || cat "$WORK/G4-approve.out"
wait "$APID"; RC=$?
if [ "$RC" = "3" ] && [ "$(cat "$WORK/G1.out")" = "$ME" ] && grep -q "to-stderr" "$WORK/G1.err" && [ "$(runs)" = "1" ]; then
  ok "G4: the script ran once as $ME with its output and status"; else bad "G4: rc=$RC runs=$(runs)"; show G1; fi

say "G5: once"
USED=$(ls "$DG/access/runs-asked" 2>/dev/null | head -1)
rm -f "$DG/access/runs-asked/$USED"
ask G5 "$ME"; wait "$APID"; RC=$?
if [ "$RC" = "4" ] && grep -q "already ran" "$WORK/G5.err" && [ "$(runs)" = "1" ]; then
  ok "G5: the same approval does not run again"; else bad "G5: rc=$RC runs=$(runs)"; show G5; fi

say "G6: a queued approval"
ask G6 "$ME"
wait_log "$WORK/G6.err" 'requests approve' 30
ID2=$(asked_id G6)
shown_here "$ID2"
owner requests approve "$ID2" --yes >"$WORK/G6-queue.out" 2>&1; QRC=$?
owner pending --json >"$WORK/G6-pending.json" 2>&1
if [ "$QRC" = "17" ] && grep -qF "| echo x >>$MARK" "$WORK/G6-pending.json" && [ "$(runs)" = "1" ]; then
  ok "G6: the queued approval shows the script to the person confirming"; else bad "G6: rc=$QRC runs=$(runs)"; cat "$WORK/G6-queue.out" "$WORK/G6-pending.json"; fi
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" pending confirm --phrase-file - --yes --json <"$DA.rec.txt" >"$WORK/G6-confirm.json" 2>&1 || cat "$WORK/G6-confirm.json"
wait "$APID"; RC=$?
if [ "$RC" = "3" ] && [ "$(runs)" = "2" ]; then ok "G6: confirmed, it ran once"; else bad "G6: rc=$RC runs=$(runs)"; show G6; fi

say "G7: declined"
ask G7 "$ME"
wait_log "$WORK/G7.err" 'requests approve' 30
ID3=$(asked_id G7)
shown_here "$ID3"
owner requests deny "$ID3" --yes >"$WORK/G7-deny.out" 2>&1 || cat "$WORK/G7-deny.out"
wait "$APID"; RC=$?
if [ -n "$ID3" ] && [ "$ID3" != "$ID2" ] && [ "$RC" = "4" ] && [ "$(runs)" = "2" ]; then
  ok "G7: the decline ended it"; else bad "G7: rc=$RC id=$ID3 runs=$(runs)"; show G7; fi

say "G8: root needs rank 2"
if [ "$ME" = "root" ]; then echo "SKIP G8: the runner is root"; else
  ask G8 root
  wait_log "$WORK/G8.err" 'requests approve' 30
  ID4=$(asked_id G8)
  shown_here "$ID4"
  # Answering yes gets a question the key in a file cannot satisfy: it asks
  # for the recovery phrase, and nothing is signed without it.
  approve_at_terminal "$ID4" "$WORK/G8-approve.out"
  if grep -q "recovery phrase:" "$WORK/G8-approve.out" && [ "$(runs)" = "2" ] && owner requests 2>&1 | grep -c "$ID4" >/dev/null; then
    ok "G8: the owner key in a file does not approve root"; else bad "G8: runs=$(runs)"; cat "$WORK/G8-approve.out"; fi
  owner requests deny "$ID4" --yes >/dev/null 2>&1
  wait "$APID"
fi

say "G9: an account the machine does not lend"
if [ "$ME" = "nobody" ]; then echo "SKIP G9"; else
  ask G9 nobody
  wait_log "$WORK/G9.err" 'requests approve' 30
  ID5=$(asked_id G9)
  shown_here "$ID5"
  approve_at_terminal "$ID5" "$WORK/G9-approve.out" || cat "$WORK/G9-approve.out"
  wait "$APID"; RC=$?
  if [ "$RC" = "4" ] && grep -q "does not lend" "$WORK/G9.err" && [ "$(runs)" = "2" ]; then
    ok "G9: an unlent account is refused"; else bad "G9: rc=$RC runs=$(runs)"; show G9; fi
fi

echo; echo "approved run gates: $PASS passed, $FAIL failed"
[ "$FAIL" = "0" ]
