#!/usr/bin/env bash
# The home list on a terminal, driven in a real tmux pane.
#
# The "asking a device's owner for access" arms this file used to hold (the
# three-choice menu, the custom window, the 120 s give-up) tested a surface
# the owner removed with the one request model: a refusal now draws the card
# or files one signed request and waits on one line. Those arms, and the
# captures they produce, live in cli/tests/requests-m3-gates.sh. What stays
# here is the main menu's own contract: one scrolling list, everyday actions
# first, End reaches the last entry and Enter runs it.
#
#   TUNLION_BIN=/path/to/tunlion ./ask-tty-gates.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8262
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-ask-tty.XXXXXX")"
SOCK="ask-tty-$$"
PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }
command -v tmux >/dev/null || { echo "tmux is required"; exit 2; }

cleanup() { tmux -L "$SOCK" kill-server 2>/dev/null; backend_stop "${BACKEND_PID:-}"; }
trap cleanup EXIT

backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; exit 2; }

pane() { tmux -L "$SOCK" capture-pane -p -t t; }
wait_for() { for _ in $(seq 1 $((${2:-20} * 4))); do pane | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }
key() { tmux -L "$SOCK" send-keys -t t "$@"; }

say "T7: the home list scrolls on a short pane"
DC="$WORK/C"; mkdir -p "$DC"
env TUNLION_CONFIG_DIR="$DC" "$BIN" init --name boxc --recovery-file "$DC/rec.txt" --yes >/dev/null 2>&1 </dev/null \
  || echo "## init failed"
for rows in 10 30; do
  tmux -L "$SOCK" kill-server 2>/dev/null
  tmux -L "$SOCK" new-session -d -s t -x 100 -y "$rows" \
    "env TUNLION_CONFIG_DIR=$DC TUNLION_SERVER=$SERVER $BIN; echo RC=\$?; sleep 600"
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
      ok "gateT7: $rows rows: no More…, End scrolled to the identity entry and ran it"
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
