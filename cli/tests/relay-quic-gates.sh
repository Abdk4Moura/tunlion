#!/usr/bin/env bash
# Tunlion: relayed QUIC gates (docs/design/quic-over-turn.md, step 2).
#
# Two known-device CLIs whose direct paths are blocked reach each other through
# a TURN server and must come out on the SAME QUIC link a direct race makes,
# relay to relay, labeled "relay via tunlion":
#   R1 relay     : rung-1 blocked (TUNLION_DIRECT_TEST_BLOCK=1), hole-punch off
#                  -> route "relay via tunlion", byte-exact.
#   R2 direct    : nothing blocked -> route "direct-quic"; the relay candidate
#                  is offered but never wins.
#   R3 no-relay  : rung-1 blocked and --no-relay -> no relayed QUIC link (the
#                  transfer falls back as before, never through TURN).
#
# The TURN server is `turn::server` in process (examples/turn_fixture.rs) with
# coturn's REST credential rule; the fixture backend hands it out through
# FIL_TURN_HOST/FIL_TURN_SECRET as production does.
#
# Run from cli/ after building the CLI and the fixture (release):
#   cargo build --release -p tunlion && cargo build --release -p tunlion-transport --example turn_fixture
#   ./tests/relay-quic-gates.sh
# TUNLION_BIN and TURN_FIXTURE override the binaries' paths (a shared target dir).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
TURN_BIN="${TURN_FIXTURE:-$CLI_DIR/../target/release/examples/turn_fixture}"
PORT="${TUNLION_TEST_PORT:-8097}"
SERVER="http://127.0.0.1:$PORT"
TURN_PORT="${TUNLION_TEST_TURN_PORT:-3479}"
TURN_SECRET="relay-quic-gate-$$"
WORK="$(mktemp -d /tmp/wt-relay-quic-gates.XXXXXX)"
PYV="${TUNLION_TEST_VENV:-python3}"

[ -x "$TURN_BIN" ] || { echo "build the fixture first: cargo build --release -p tunlion-transport --example turn_fixture"; exit 2; }
TURN_FIXTURE_SECRET="$TURN_SECRET" "$TURN_BIN" "$TURN_PORT" >"$WORK/turn.log" 2>&1 &
TURN_PID=$!
sleep 1
kill -0 "$TURN_PID" 2>/dev/null || { echo "turn fixture did not start"; cat "$WORK/turn.log"; exit 2; }

PASS=0; FAIL=0; FAILED=""
say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }
hashof() { sha256sum "$1" | cut -d' ' -f1; }
pids=()
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  [ -n "${TURN_PID:-}" ] && kill "$TURN_PID" 2>/dev/null
  [ -n "${OWN_BACKEND:-}" ] && kill "$OWN_BACKEND" 2>/dev/null
}
trap cleanup EXIT

# ---- own fixture backend on $PORT -------------------------------------------
for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  FIL_TURN_HOST="turn:127.0.0.1:$TURN_PORT" FIL_TURN_SECRET="$TURN_SECRET" \
  PORT="$PORT" FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
OWN_BACKEND=$BACKEND_PID
for _ in $(seq 1 40); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; tail "$WORK/backend.log"; exit 2; }
# whoami must exist (we added it for candidate gathering)
curl -fsS "$SERVER/api/whoami" | grep -q '"ip"' || { echo "no /api/whoami"; exit 2; }

[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 2; }

# ---- payloads --------------------------------------------------------------
SMALL="$WORK/small.bin"; head -c 200000 /dev/urandom >"$SMALL"; H_SMALL=$(hashof "$SMALL")
BIG="$WORK/big.bin";     head -c 5000000 /dev/urandom >"$BIG";  H_BIG=$(hashof "$BIG")

# ---- pair two devices (A<->B), each stores the other's secret --------------
# Reuse the shipped --remember handshake over a code; this is the prerequisite
# for the known-device direct path. WebRTC (flag OFF) for the pairing itself.
DA="$WORK/devA"; DB="$WORK/devB"; DDROP="$WORK/drop"; mkdir -p "$DA" "$DB" "$DDROP"
pair() {
  # `tunlion add` without --for is INTERACTIVE and refuses automation outright:
  #   "add is interactive (it needs consent on both ends). For automation,
  #    create a bounded invitation instead: tunlion add --for device"
  # and `send/receive --remember` silently stores nothing (#256), which is why
  # this gate's original setup produced two unpaired stores while reporting a
  # successful transfer. The invitation flow is the supported non-interactive
  # ceremony; the owner's daemon must be UP or `join` only times out.
  # `add --for` needs an owner identity ("no identity. Run `tunlion init` first").
  env TUNLION_CONFIG_DIR="$DA" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DA.rec.txt" --yes \
      >"$WORK/pair-a-init.log" 2>&1 || { echo "init failed"; cat "$WORK/pair-a-init.log"; return 1; }
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --dir "$DDROP" \
      >"$WORK/pair-a-daemon.log" 2>&1 &
  PAIR_DAEMON=$!
  sleep 3
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for boxb \
      --out "$WORK/inv.txt" --yes >"$WORK/pair-a.log" 2>&1
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" join --invite-file "$WORK/inv.txt" \
      --name boxb --no-interactive >"$WORK/pair-b.log" 2>&1
  kill "$PAIR_DAEMON" 2>/dev/null; sleep 2
  # boxa sends to boxb's daemon on an owner grant of files in boxb's store.
  access_allow "$DB" "$DA" files >"$WORK/pair-grant.log" 2>&1 \
    || { echo "files grant on boxb failed"; cat "$WORK/pair-grant.log"; return 1; }
}
say "setup: pairing A<->B (bounded invitation + join)"
pair
if TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null | grep -q 'boxb' \
   && [ -s "$DB/devices.json" ]; then
  ok "paired (A knows boxb by name)"
else
  bad "pairing setup"; tail -n 5 "$WORK/pair-a.log" "$WORK/pair-b.log"
  echo "RESULT: $PASS passed, $FAIL failed"; exit 1
fi


# One transfer from A to B's daemon. $1 cell name, $2 extra env (space separated
# KEY=VAL), $3 extra CLI flags. Leaves $WORK/$1-{up,send}.log and $WORK/$1drop.
transfer() {
  local cell="$1" envs="$2" flags="$3" drop="$WORK/$1drop"
  mkdir -p "$drop"
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DB" $envs timeout 90 "$BIN" -v $flags up --dir "$drop" --server "$SERVER" >"$WORK/$cell-up.log" 2>&1 &
  local up=$!; pids+=($up); sleep 3
  local rc=0
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" $envs timeout 75 "$BIN" -v $flags send "$BIG" --to boxb --server "$SERVER" >"$WORK/$cell-send.log" 2>&1 || rc=1
  sleep 1; kill $up 2>/dev/null; wait $up 2>/dev/null
  CELL_RC=$rc
  CELL_GOT="$drop/big.bin"
}
logs() { cat "$WORK/$1-send.log" "$WORK/$1-up.log"; }
exact() { [ -f "$CELL_GOT" ] && [ "$(hashof "$CELL_GOT")" = "$H_BIG" ]; }

say "R1: direct paths blocked -> one QUIC link relay to relay"
transfer r1 "TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0" ""
if [ $CELL_RC -eq 0 ] && exact && logs r1 | grep -q "DIRECT-CONNECT ok (route: relay via tunlion)"; then
  echo "  marker: $(logs r1 | grep -h 'DIRECT-CONNECT ok' | head -1)"
  ok "R1 relayed QUIC, byte-exact"
else
  bad "R1 relayed QUIC"
  echo "  rc=$CELL_RC exact=$(exact && echo yes || echo no)"
  logs r1 | grep -h "DIRECT-\|route\|relay" | head -20
fi

say "R2: nothing blocked -> direct wins over the offered relay"
transfer r2 "TUNLION_HOLEPUNCH=0" ""
if [ $CELL_RC -eq 0 ] && exact && logs r2 | grep -q "DIRECT-CONNECT ok (route: direct-quic)" \
   && ! logs r2 | grep -q "route: relay via"; then
  ok "R2 direct-quic, relay unused"
else
  bad "R2 direct over relay"
  logs r2 | grep -h "DIRECT-\|route\|relay" | head -20
fi

say "R3: --no-relay with direct blocked -> never a relayed QUIC link"
transfer r3 "TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0" "--no-relay"
if ! logs r3 | grep -q "route: relay via"; then
  ok "R3 no relayed QUIC under --no-relay (rc=$CELL_RC)"
else
  bad "R3 --no-relay rode TURN"
  logs r3 | grep -h "DIRECT-\|route\|relay" | head -20
fi

echo
echo "================ RESULT: $PASS passed, $FAIL failed ================"
[ -n "$FAILED" ] && echo "failed:${FAILED//|/ }"
echo "logs + work dir: $WORK"
[ $FAIL -eq 0 ]
