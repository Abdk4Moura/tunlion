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
#   T1 no delay  : a cold send to an open (direct) peer is not slower with a
#                  TURN server configured than without one (--no-relay): the
#                  offer never waits for an allocation (median of 3 each, within
#                  250 ms).
#   T2 measured  : a cold send's wall time over the relay (direct blocked)
#                  against the direct one, printed for the record.
#   P1 punched   : rung-1 blocked, hole-punching on by default (no
#                  TUNLION_HOLEPUNCH set) -> route "holepunched": the punched
#                  path races beside the relay and outranks it (design 8.10).
#   T4 punch cost: a cold send to an open (direct) peer is not slower with
#                  hole-punching on (the default) than off: the offer's STUN
#                  never holds it up (median of 3 each, within 250 ms).
#   T3 beside    : the relay races beside rung 1 instead of after it, so a
#                  relayed cold send (direct blocked) costs the direct one plus
#                  the relay's own setup and the race's relay grace (1 s), not
#                  rung 1's whole 5 s budget more: within 1500 ms of direct.
#
# The TURN server is `turn::server` in process (examples/turn_fixture.rs) with
# coturn's REST credential rule; the fixture backend hands it out through
# FIL_TURN_HOST/FIL_TURN_SECRET as production does. It answers STUN too, and
# is listed as a STUN server, so a punch socket's server-reflexive address is
# its loopback address and punching needs no network beyond this host.
#
# From the repository root, after building the CLI and the fixture (release):
#   cargo build --release -p tunlion --bin tunlion
#   cargo build --release -p tunlion-transport --example turn_fixture
#   TUNLION_BIN=target/release/tunlion TURN_FIXTURE=target/release/examples/turn_fixture \
#     bash cli/tests/relay-quic-gates.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
TURN_BIN="${TURN_FIXTURE:-$CLI_DIR/../target/release/examples/turn_fixture}"
PORT="${TUNLION_TEST_PORT:-8097}"
SERVER="http://127.0.0.1:$PORT"
TURN_PORT="${TUNLION_TEST_TURN_PORT:-3479}"
TURN_SECRET="relay-quic-gate-$$"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-relay-quic-gates.XXXXXX")"
PYV="${TUNLION_TEST_VENV:-python3}"
DA="$WORK/devA"; DB="$WORK/devB"
FIX_PIDS=()
# shellcheck source=cli/tests/lib/fixture.sh
source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
hashof() { sha256sum "$1" | cut -d' ' -f1; }

[ -x "$BIN" ] || { echo "build first: cargo build --release -p tunlion"; exit 2; }
[ -x "$TURN_BIN" ] || { echo "build the fixture first: cargo build --release -p tunlion-transport --example turn_fixture"; exit 2; }
TURN_FIXTURE_SECRET="$TURN_SECRET" "$TURN_BIN" "$TURN_PORT" >"$WORK/turn.log" 2>&1 &
FIX_PIDS+=($!)
_ceremony_wait "$WORK/turn.log" "turn fixture on" 15 || { echo "turn fixture did not start"; cat "$WORK/turn.log"; exit 2; }

# The fixture backend hands the TURN fixture out in /api/config.
export FIL_TURN_HOST="turn:127.0.0.1:$TURN_PORT,stun:127.0.0.1:$TURN_PORT" FIL_TURN_SECRET="$TURN_SECRET"
start_backend

BIG="$WORK/big.bin"; head -c 5000000 /dev/urandom >"$BIG"; H_BIG=$(hashof "$BIG")

say "setup: pair boxa and boxb"
# The bounded invitation (the supported non-interactive pairing, as in
# transport-gates.sh): boxa's daemon must be up for boxb's join.
pair() {
  mkdir -p "$DA" "$DB" "$WORK/pairdrop"
  env TUNLION_CONFIG_DIR="$DA" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DA.rec.txt" --yes || return 1
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --detach --dir "$WORK/pairdrop" || return 1
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for boxb --out "$WORK/inv.txt" --yes || return 1
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" join --invite-file "$WORK/inv.txt" --name boxb --no-interactive || return 1
  # The invitation's files posture lets boxa send to boxb's daemon.
  env TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes
}
if pair >"$WORK/pair.log" 2>&1; then
  ok "paired"
else
  bad "pairing setup"; tail -8 "$WORK/pair.log"
  exit 1
fi

# One transfer from boxa to boxb's daemon. $1 cell, $2 extra env (KEY=VAL ...),
# $3 extra CLI flags. `up --detach` returns once the daemon runs; `down`
# returns once it has stopped. Leaves $WORK/$1-send.log and $WORK/$1drop.
transfer() {
  local cell="$1" envs="$2" flags="$3" drop="$WORK/$1drop"
  mkdir -p "$drop"
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug $envs "$BIN" $flags up --detach --dir "$drop" --server "$SERVER" >"$WORK/$cell-up.log" 2>&1
  CELL_RC=0
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" $envs timeout 75 "$BIN" -v $flags send "$BIG" --to boxb --server "$SERVER" >"$WORK/$cell-send.log" 2>&1 || CELL_RC=1
  env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/$cell-up.log" 2>&1
  CELL_GOT="$drop/big.bin"
}
exact() { [ -f "$CELL_GOT" ] && [ "$(hashof "$CELL_GOT")" = "$H_BIG" ]; }

say "R1: direct paths blocked -> one QUIC link relay to relay"
transfer r1 "TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0" ""
# The person reads the shared route words (RouteKind::reach_words), the same
# as reach and doctor print.
if [ "$CELL_RC" -eq 0 ] && exact && grep -q "DIRECT-CONNECT ok (route: relay via tunlion)" "$WORK/r1-send.log" \
   && grep -q "route: relay (tunlion)" "$WORK/r1-send.log"; then
  echo "  marker: $(grep -h 'DIRECT-CONNECT ok' "$WORK/r1-send.log" | head -1)"
  ok "R1 relayed QUIC, byte-exact"
else
  bad "R1 relayed QUIC"
  echo "  rc=$CELL_RC exact=$(exact && echo yes || echo no)"
  grep -h "DIRECT-\|route" "$WORK/r1-send.log" | head -20
fi

say "R2: nothing blocked -> direct wins over the offered relay"
transfer r2 "TUNLION_HOLEPUNCH=0" ""
if [ "$CELL_RC" -eq 0 ] && exact && grep -q "DIRECT-CONNECT ok (route: direct-quic)" "$WORK/r2-send.log" \
   && ! grep -q "route: relay" "$WORK/r2-send.log"; then
  ok "R2 direct-quic, relay unused"
else
  bad "R2 direct over relay"
  grep -h "DIRECT-\|route" "$WORK/r2-send.log" | head -20
fi

say "R3: --no-relay with direct blocked -> never a relayed QUIC link"
transfer r3 "TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0" "--no-relay"
if ! grep -q "route: relay\|DIRECT-CONNECT ok (route: relay" "$WORK/r3-send.log"; then
  ok "R3 no relayed QUIC under --no-relay (rc=$CELL_RC)"
else
  bad "R3 --no-relay rode TURN"
  grep -h "DIRECT-\|route" "$WORK/r3-send.log" | head -20
fi

say "P1: direct paths blocked, hole-punching on by default -> the punched path wins over the relay"
transfer p1 "TUNLION_DIRECT_TEST_BLOCK=1" ""
if [ "$CELL_RC" -eq 0 ] && exact && grep -q "DIRECT-CONNECT ok (route: holepunched)" "$WORK/p1-send.log" \
   && ! grep -q "route: relay" "$WORK/p1-send.log"; then
  echo "  marker: $(grep -h 'DIRECT-CONNECT ok' "$WORK/p1-send.log" | head -1)"
  ok "P1 hole-punched by default, byte-exact, relay unused"
else
  bad "P1 hole-punching by default"
  echo "  rc=$CELL_RC exact=$(exact && echo yes || echo no)"
  grep -h "DIRECT-\|route\|HOLEPUNCH\|punch" "$WORK/p1-send.log" | head -20
fi

# Cold sends of a small file to boxb's daemon, one wall time (ms) per line.
# $1 env (KEY=VAL ...), $2 flags, $3 count.
SMALL="$WORK/small.bin"; head -c 65536 /dev/urandom >"$SMALL"
cold_sends() {
  local i t0 t1
  for ((i = 0; i < $3; i++)); do
    t0=$(date +%s%N)
    # shellcheck disable=SC2086
    env TUNLION_CONFIG_DIR="$DA" $1 timeout 75 "$BIN" -v $2 send "$SMALL" --to boxb --server "$SERVER" >>"$WORK/timing.log" 2>&1 || echo "send failed" >>"$WORK/timing.log"
    t1=$(date +%s%N)
    echo $(( (t1 - t0) / 1000000 ))
  done
}
median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

say "T1: a TURN server configured does not slow a direct cold send"
mkdir -p "$WORK/tdrop"
env TUNLION_CONFIG_DIR="$DB" TUNLION_HOLEPUNCH=0 "$BIN" up --detach --dir "$WORK/tdrop" --server "$SERVER" >"$WORK/t-up.log" 2>&1
WITH=$(cold_sends "TUNLION_HOLEPUNCH=0" "" 3 | median)
WITHOUT=$(cold_sends "TUNLION_HOLEPUNCH=0" "--no-relay" 3 | median)
echo "  cold send, direct: ${WITH} ms with TURN configured, ${WITHOUT} ms without (median of 3)"
if [ -n "$WITH" ] && [ -n "$WITHOUT" ] && [ "$WITH" -le $((WITHOUT + 250)) ] && ! grep -q "send failed" "$WORK/timing.log"; then
  ok "T1 no delay from the relay (${WITH} ms vs ${WITHOUT} ms)"
else
  bad "T1 the relay delayed a direct send (${WITH} ms vs ${WITHOUT} ms)"
fi
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/t-up.log" 2>&1

say "T4: hole-punching on (the default) does not slow a direct cold send"
env TUNLION_CONFIG_DIR="$DB" "$BIN" up --detach --dir "$WORK/tdrop" --server "$SERVER" >>"$WORK/t-up.log" 2>&1
PUNCH_ON=$(cold_sends "" "" 3 | median)
PUNCH_OFF=$(cold_sends "TUNLION_HOLEPUNCH=0" "" 3 | median)
echo "  cold send, direct: ${PUNCH_ON} ms with hole-punching on, ${PUNCH_OFF} ms off (median of 3)"
if [ -n "$PUNCH_ON" ] && [ -n "$PUNCH_OFF" ] && [ "$PUNCH_ON" -le $((PUNCH_OFF + 250)) ] && ! grep -q "send failed" "$WORK/timing.log"; then
  ok "T4 no delay from hole-punching (${PUNCH_ON} ms vs ${PUNCH_OFF} ms)"
else
  bad "T4 hole-punching delayed a direct send (${PUNCH_ON} ms vs ${PUNCH_OFF} ms)"
fi
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/t-up.log" 2>&1

say "T2: a cold send over the relay against the direct one (measured)"
env TUNLION_CONFIG_DIR="$DB" TUNLION_HOLEPUNCH=0 TUNLION_DIRECT_TEST_BLOCK=1 "$BIN" up --detach --dir "$WORK/tdrop" --server "$SERVER" >>"$WORK/t-up.log" 2>&1
RELAYED=$(cold_sends "TUNLION_HOLEPUNCH=0 TUNLION_DIRECT_TEST_BLOCK=1" "" 3 | median)
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/t-up.log" 2>&1
echo "  cold send of 64 KiB: ${RELAYED} ms relayed (direct blocked), ${WITH} ms direct (median of 3)"
if [ -n "$RELAYED" ] && ! grep -q "send failed" "$WORK/timing.log"; then
  ok "T2 measured (${RELAYED} ms relayed, ${WITH} ms direct)"
else
  bad "T2 a relayed cold send failed"
fi

say "T3: the relay races beside rung 1, not after its budget"
if [ -n "$RELAYED" ] && [ -n "$WITH" ] && [ "$RELAYED" -le $((WITH + 1500)) ]; then
  ok "T3 relayed cold send within 1500 ms of direct (${RELAYED} ms vs ${WITH} ms)"
else
  bad "T3 relayed cold send waited for rung 1 (${RELAYED} ms vs ${WITH} ms direct)"
fi

echo
echo "================ RESULT: $PASS passed, $FAIL failed ================"
[ -n "$FAILED" ] && echo "failed:$FAILED"
echo "logs + work dir: $WORK"
[ "$FAIL" -eq 0 ]
