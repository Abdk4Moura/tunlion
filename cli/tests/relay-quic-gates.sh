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
#   U1 direct    : two daemons' session born over the relay while direct is
#                  blocked (TUNLION_DIRECT_TEST_BLOCK=file:..., which blocks the
#                  race's direct candidates and the session's own direct path,
#                  punching off); a large send runs over it; direct is
#                  unblocked: the session gains a direct path within 5 s while
#                  the send is still running (owner decision 7: never a new
#                  link for a path), the same session throughout (no link built
#                  or proven after the unblock, one link from first to last),
#                  and the send completes byte-exact with no cut and no resume.
#   R5 loss      : two daemons on the relay (direct blocked), a send riding
#                  their link; the TURN server goes away mid-send and comes
#                  back: the end whose allocation the link rides notices within
#                  7 s (at once when the server's port refuses it, else at the
#                  verdict's Suspect, design 4.7), a new allocation is made within 3 s of the relay
#                  being back, and the send completes byte-exact, never
#                  restarted from zero (what was in flight on the lost
#                  allocation resumes at the acked offset). The link's
#                  replacement time is printed, not asserted: it is bounded by
#                  how a link one end dropped is re-established.
#   R4 rotation  : the same, with 8 s TURN credentials: each allocation is
#                  replaced at 80 % of its credential's life, make before
#                  break: the session's relay path moves to the fresh
#                  allocation mid-send (its end hears the peer there and only
#                  then lets go of the old one), the old allocation is
#                  released, the send stays on the relay on one session (no
#                  direct path, no link built), with no cut and no resume.
#   L1 one-sided : two daemons linked; one end hears nothing on any path
#                  while the other cannot say so (boxb's daemon is stopped until
#                  boxa reads the session Unreachable: paused, never ended, owner
#                  decision 1), then boxb resumes: the session is usable again
#                  within 5 s (both ends read it Up and keep it Up 3 s), with no
#                  new link on either end and boxa's one link the one it had.
#   T3 beside    : the relay races beside rung 1 instead of after it, so a
#                  relayed cold send (direct blocked) costs the direct one plus
#                  the relay's own setup and the race's relay grace (250 ms,
#                  RELAY_GRACE), not rung 1's whole 5 s budget more: within
#                  750 ms of direct.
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
TURN_PID=$!; FIX_PIDS+=($!)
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

say "U1: a relayed session gains a direct path when direct appears, mid-transfer"
BLOCK="$WORK/direct-blocked"; touch "$BLOCK"
# 2 GB: long enough on loopback (about 80 MB/s through the fixture) to be in
# flight across the first probe, the verify window and the switch.
HUGE="$WORK/huge.bin"; head -c 2000000000 /dev/urandom >"$HUGE"; H_HUGE=$(hashof "$HUGE")
UENV="TUNLION_DIRECT_TEST_BLOCK=file:$BLOCK TUNLION_HOLEPUNCH=0"
mkdir -p "$WORK/u1drop" "$WORK/u1Adrop"
LA=$(wc -l <"$DA/daemon.log" 2>/dev/null || echo 0); LB=$(wc -l <"$DB/daemon.log" 2>/dev/null || echo 0)
# shellcheck disable=SC2086
env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug $UENV "$BIN" up --detach --dir "$WORK/u1drop" --server "$SERVER" >"$WORK/u1-upB.log" 2>&1
# shellcheck disable=SC2086
env TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug $UENV "$BIN" up --detach --dir "$WORK/u1Adrop" --server "$SERVER" >"$WORK/u1-upA.log" 2>&1
dlogs() { tail -n +"$((LA + 1))" "$DA/daemon.log" 2>/dev/null; tail -n +"$((LB + 1))" "$DB/daemon.log" 2>/dev/null; }
# Wait for a line matching $3 in file $1 from line $2 on, up to $4 s: lines are
# read as `tail -F` hands them over, so nothing polls.
wait_line() {
  local end=$((SECONDS + $4)) line left rc=1 tfd tpid
  exec {tfd}< <(exec tail -n +"$2" -F "$1" 2>/dev/null)
  tpid=$!
  while left=$((end - SECONDS)); [ "$left" -gt 0 ]; do
    IFS= read -r -t "$left" -u "$tfd" line || break
    if [[ $line =~ $3 ]]; then rc=0; break; fi
  done
  kill "$tpid" 2>/dev/null
  exec {tfd}<&-
  return $rc
}
# wait_line over both daemons' logs: $1 $2 first file and line, $3 $4 second,
# $5 regex, $6 seconds. A link rides either end's allocation, and the end
# whose allocation it rides is the one that sees what happens to it.
wait_line2() {
  local end=$((SECONDS + $6)) line left rc=1 tfd tpid
  exec {tfd}< <(tail -n +"$2" -F "$1" 2>/dev/null & tail -n +"$4" -F "$3" 2>/dev/null & wait)
  tpid=$!
  while left=$((end - SECONDS)); [ "$left" -gt 0 ]; do
    IFS= read -r -t "$left" -u "$tfd" line || break
    if [[ $line =~ $5 ]]; then rc=0; break; fi
  done
  pkill -P "$tpid" 2>/dev/null; kill "$tpid" 2>/dev/null
  exec {tfd}<&-
  return $rc
}
# The bound: a relayed session challenges the direct addresses its peer
# announced at every probe round (path_socket PROBE_EVERY, 2 s) while it has
# no trusted direct path, so the first round after the unblock validates one;
# 5 s is two rounds and the round trips. The old 30 s bound measured the
# upgrade prober's cadence and verify window, both deleted.
U1_BOUND_MS=5000
# The daemons link to each other over the relay; the send then rides boxa's
# daemon link (the warm path), the session that gains the direct path.
U1_RELAYED=no; U1_PID=""
if wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb".*route=relay via' 30; then
  U1_RELAYED=yes
  U1_PID=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep -m1 'verdict Proving -> Up.*name="boxb".*route=relay via' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p')
fi
# shellcheck disable=SC2086
env TUNLION_CONFIG_DIR="$DA" $UENV timeout 240 "$BIN" -v send "$HUGE" --to boxb --server "$SERVER" >"$WORK/u1-send.log" 2>&1 &
U1_SEND=$!; FIX_PIDS+=("$U1_SEND")
touch "$WORK/u1-send.log"
wait_line "$WORK/u1-send.log" 1 'warm' 10 || true
# Until now the block held the session's direct path too (a relayed
# session's own socket, path_socket::UdpSocket::learned_only): it rode the
# relay alone. From here on, everything the daemons log is after the unblock.
LA_U=$(wc -l <"$DA/daemon.log"); LB_U=$(wc -l <"$DB/daemon.log")
U1_DIRECT_BEFORE=$(dlogs | grep -c 'path: peer .* now on Direct' || true)
rm -f "$BLOCK"; U0=$(date +%s%N)
U1_UP=""; U1_RUNNING=no
# The session gains the direct path: boxa's path socket validates a direct
# address boxb announced and sends on it (design 6.3, step 4).
if wait_line "$DA/daemon.log" "$((LA_U + 1))" 'path: peer .* now on Direct' 30; then
  U1_UP=$(( ($(date +%s%N) - U0) / 1000000 ))
  kill -0 "$U1_SEND" 2>/dev/null && U1_RUNNING=yes
fi
wait "$U1_SEND"; U1_RC=$?
U1_WARM=$(grep -q "no warm link" "$WORK/u1-send.log" && echo no || echo yes)
# What the path change did to the transfer: nothing the send can see, no cut
# (the warm link dying, the send interrupted) and no resume.
U1_CUT=no
if grep "interrupted\|resuming at\|warm link ended\|warm link died" "$WORK/u1-send.log" >/dev/null \
   || dlogs | grep "warm-send to 'boxb' ended (the warm link died" >/dev/null; then U1_CUT=yes; fi
# The same session throughout: no link built or proven after the unblock (a
# DIRECT-CONNECT, a new link's verdict) on either end, and boxa's verdicts
# for boxb name one link from first to last.
U1_NEW=$( { tail -n +"$((LA_U + 1))" "$DA/daemon.log"; tail -n +"$((LB_U + 1))" "$DB/daemon.log"; } | grep -c 'DIRECT-CONNECT ok\|verdict new -> Proving' || true)
U1_PIDS=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep 'link verdict .*name="boxb"' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' ')
U1_SAME=no
[ -n "$U1_PID" ] && [ "$U1_PIDS" = "$U1_PID " ] && [ "$U1_NEW" -eq 0 ] && U1_SAME=yes
echo "  the transfer across the path change: cut or resumed: $U1_CUT; links built after it: $U1_NEW; boxa's links to boxb: ${U1_PIDS:-none}"
grep -h "interrupted\|resuming at" "$WORK/u1-send.log" | head -2 | sed 's/^/    send: /'
echo "  relayed first: $U1_RELAYED (direct before the unblock: ${U1_DIRECT_BEFORE}x); send on the daemon link: $U1_WARM; direct path ${U1_UP:-never} ms after direct opened; send still running then: $U1_RUNNING; send rc=$U1_RC"
if [ "$U1_RELAYED" = yes ] && [ "$U1_DIRECT_BEFORE" -eq 0 ] && [ "$U1_WARM" = yes ] && [ -n "$U1_UP" ] && [ "$U1_UP" -le "$U1_BOUND_MS" ] \
   && [ "$U1_RUNNING" = yes ] && [ "$U1_SAME" = yes ] \
   && [ "$U1_CUT" = no ] && [ "$U1_RC" -eq 0 ] && [ -f "$WORK/u1drop/huge.bin" ] && [ "$(hashof "$WORK/u1drop/huge.bin")" = "$H_HUGE" ]; then
  ok "U1 the session gained a direct path in ${U1_UP} ms mid-transfer, the same session throughout, byte-exact"
else
  bad "U1 the session did not gain a direct path mid-transfer"
  dlogs | grep -h "path: peer\|DIRECT-CONNECT\|DIRECT-BLOCKED\|link verdict" | tail -16
fi
env TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes >>"$WORK/u1-upA.log" 2>&1
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/u1-upB.log" 2>&1
rm -f "$HUGE" "$WORK/u1drop/huge.bin"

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
if [ -n "$RELAYED" ] && [ -n "$WITH" ] && [ "$RELAYED" -le $((WITH + 750)) ]; then
  ok "T3 relayed cold send within 750 ms of direct (${RELAYED} ms vs ${WITH} ms)"
else
  bad "T3 relayed cold send waited for rung 1 (${RELAYED} ms vs ${WITH} ms direct)"
fi


say "L1: a one-sided path loss leaves the session usable within 5 s, with no new link"
mkdir -p "$WORK/l1drop" "$WORK/l1Adrop"
LA=$(wc -l <"$DA/daemon.log" 2>/dev/null || echo 0); LB=$(wc -l <"$DB/daemon.log" 2>/dev/null || echo 0)
env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug TUNLION_TRANSPORTS=direct,relay "$BIN" up --detach --dir "$WORK/l1drop" --server "$SERVER" >"$WORK/l1-upB.log" 2>&1
env TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug TUNLION_TRANSPORTS=direct,relay "$BIN" up --detach --dir "$WORK/l1Adrop" --server "$SERVER" >"$WORK/l1-upA.log" 2>&1
L1_UP=no; L1_PAUSED=no; L1_MS=""; L1_PID=""
if wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb"' 30; then
  L1_UP=yes
  L1_PID=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep -m1 'verdict Proving -> Up.*name="boxb"' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p')
fi
BPID=$(cat "$DB/up.pid" 2>/dev/null)
if [ "$L1_UP" = yes ] && [ -n "$BPID" ]; then
  LA1=$(wc -l <"$DA/daemon.log"); LB1=$(wc -l <"$DB/daemon.log")
  kill -STOP "$BPID"
  # boxa alone hears nothing on any path: it reads the session Unreachable,
  # which pauses it and never ends it (owner decision 1: a frozen daemon is
  # a running one). boxb cannot say anything meanwhile.
  wait_line "$DA/daemon.log" "$((LA1 + 1))" 'verdict .*-> Unreachable.*name="boxb"' 30 && L1_PAUSED=yes
  LA2=$(wc -l <"$DA/daemon.log"); LB2=$(wc -l <"$DB/daemon.log")
  kill -CONT "$BPID"; L0=$(date +%s%N)
  # Usable again = each end's latest verdict for the other is Up, and no
  # verdict leaves Up for 3 s after: a session that answers and goes silent
  # at once is not usable. Both logs are read as they are written, under one
  # 60 s bound.
  L1_MS=$(
    exec {tfd}< <(exec timeout 60 bash -c 'tail -n "+$1" -F "$2" 2>/dev/null & tail -n "+$3" -F "$4" 2>/dev/null & wait' _ \
      "$((LA2 + 1))" "$DA/daemon.log" "$((LB2 + 1))" "$DB/daemon.log")
    tpid=$!
    upA=no; upB=no; since=""
    while :; do
      if [ -n "$since" ]; then
        left=$(( 3000 - ($(date +%s%N) - since) / 1000000 ))
        if [ "$left" -le 0 ]; then echo $(( (since - L0) / 1000000 )); break; fi
        IFS= read -r -t "$(printf '%d.%03d' $((left / 1000)) $((left % 1000)))" -u "$tfd" line
        rc=$?
        if [ "$rc" -gt 128 ]; then continue; fi
        [ "$rc" -eq 0 ] || break
      else
        IFS= read -r -u "$tfd" line || break
      fi
      case $line in
        *'link verdict '*'name="boxb"'*) [[ $line == *'-> Up '* ]] && upA=yes || upA=no ;;
        *'link verdict '*'name="boxa"'*) [[ $line == *'-> Up '* ]] && upB=yes || upB=no ;;
        *) continue ;;
      esac
      if [ "$upA" = yes ] && [ "$upB" = yes ]; then
        [ -n "$since" ] || since=$(date +%s%N)
      else
        since=""
      fi
    done
    kill "$tpid" 2>/dev/null
    exec {tfd}<&-
  )
fi
# The same session: no link built or proven by either end from the stop on (a
# DIRECT-CONNECT, a new link's verdict), and boxa's verdicts for boxb name
# the one link it had before.
L1_NEW=""; L1_PIDS=""; L1_SAME=no
if [ -n "${LA1:-}" ]; then
  L1_NEW=$( { tail -n +"$((LA1 + 1))" "$DA/daemon.log"; tail -n +"$((LB1 + 1))" "$DB/daemon.log"; } | grep -c 'DIRECT-CONNECT ok\|verdict new -> Proving' || true)
  L1_PIDS=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep 'link verdict .*name="boxb"' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' ')
  [ -n "$L1_PID" ] && [ "$L1_PIDS" = "$L1_PID " ] && [ "$L1_NEW" -eq 0 ] && L1_SAME=yes
fi
echo "  linked: $L1_UP; boxa alone read the session unreachable (paused): $L1_PAUSED; usable again ${L1_MS:-never} ms after boxb resumed; links built from the stop on: ${L1_NEW:-?}; boxa's links to boxb: ${L1_PIDS:-none}"
if [ "$L1_UP" = yes ] && [ "$L1_PAUSED" = yes ] && [ -n "$L1_MS" ] && [ "$L1_MS" -le 5000 ] && [ "$L1_SAME" = yes ]; then
  ok "L1 a one-sided path loss left the session usable in ${L1_MS} ms, no new link"
else
  bad "L1 a one-sided path loss did not leave the session usable within 5 s with no new link"
  tail -n +"$((LA + 1))" "$DA/daemon.log" | grep "verdict\|buffering\|warm-hold\|DIRECT-CONNECT\|redial" | tail -10
  tail -n +"$((LB + 1))" "$DB/daemon.log" | grep "verdict\|buffering\|warm-hold\|DIRECT-CONNECT\|redial" | tail -10
fi
env TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes >>"$WORK/l1-upA.log" 2>&1
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/l1-upB.log" 2>&1

# ---- step 4: allocation loss and rotation (design 4.6, 4.7) ---------------
# Two daemons on the relay with direct blocked, and a 2 GB send riding their
# link: $1 cell. Sets LA LB (daemon log offsets) and CELL_SEND (the send pid).
relay_session() {
  local cell="$1" UENV="$UENV TUNLION_TRANSPORTS=direct,relay"
  # No LAN: the direct-block hook covers the race's direct candidates, and a
  # LAN link would carry the send past the relay under test.
  touch "$BLOCK"
  mkdir -p "$WORK/${cell}drop" "$WORK/${cell}Adrop"
  LA=$(wc -l <"$DA/daemon.log" 2>/dev/null || echo 0); LB=$(wc -l <"$DB/daemon.log" 2>/dev/null || echo 0)
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug $UENV "$BIN" up --detach --dir "$WORK/${cell}drop" --server "$SERVER" >"$WORK/$cell-upB.log" 2>&1
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug $UENV "$BIN" up --detach --dir "$WORK/${cell}Adrop" --server "$SERVER" >"$WORK/$cell-upA.log" 2>&1
  wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb".*route=relay via' 30 || true
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" $UENV timeout 240 "$BIN" -v send "$HUGE" --to boxb --server "$SERVER" >"$WORK/$cell-send.log" 2>&1 &
  CELL_SEND=$!; FIX_PIDS+=("$CELL_SEND")
  touch "$WORK/$cell-send.log"
  wait_line "$WORK/$cell-send.log" 1 'warm' 10 || true
}
relay_session_end() {
  local cell="$1"
  env TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes >>"$WORK/$cell-upA.log" 2>&1
  env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/$cell-upB.log" 2>&1
  rm -f "$WORK/${cell}drop/huge.bin"
}
cut_or_resumed() { grep "interrupted\|resuming at\|warm link ended\|warm link died" "$WORK/$1-send.log" >/dev/null && echo yes || echo no; }
head -c 2000000000 /dev/urandom >"$HUGE"; H_HUGE=$(hashof "$HUGE")

say "R5: a lost relay allocation is noticed at once and replaced, the send completes"
relay_session r5
kill "$TURN_PID" 2>/dev/null; wait "$TURN_PID" 2>/dev/null
L0=$(date +%s%N)
R5_NOTICED=""
# The end whose allocation the link rides notices (design 4.7): at once when
# the server's port refuses its next packet, or, when it only meets silence,
# at the verdict's Suspect (6 s) when it asks the server about the allocation.
# Never at the 21 s idle timeout.
if wait_line2 "$DA/daemon.log" "$((LA + 1))" "$DB/daemon.log" "$((LB + 1))" 'relay allocation (lost|.* gone)|TURN server .* refused' 10; then
  R5_NOTICED=$(( ($(date +%s%N) - L0) / 1000000 ))
fi
LRA=$(wc -l <"$DA/daemon.log"); LRB=$(wc -l <"$DB/daemon.log")
TURN_FIXTURE_SECRET="$TURN_SECRET" "$TURN_BIN" "$TURN_PORT" >"$WORK/turn2.log" 2>&1 &
TURN_PID=$!; FIX_PIDS+=($!)
_ceremony_wait "$WORK/turn2.log" "turn fixture on" 15 || true
B0=$(date +%s%N)
R5_REALLOC=""
# A new allocation once the relay is back: about a second (retry backoff),
# not a whole retry interval.
if wait_line2 "$DA/daemon.log" "$((LRA + 1))" "$DB/daemon.log" "$((LRB + 1))" 'relay allocated ' 10; then
  R5_REALLOC=$(( ($(date +%s%N) - B0) / 1000000 ))
fi
# The link's replacement, measured (any route): bounded today by how a link
# dropped at one end is re-established, not by the relay.
R5_MS=""
if wait_line2 "$DA/daemon.log" "$((LRA + 1))" "$DB/daemon.log" "$((LRB + 1))" 'verdict Proving -> Up' 40; then
  R5_MS=$(( ($(date +%s%N) - L0) / 1000000 ))
fi
wait "$CELL_SEND"; R5_RC=$?
R5_ZERO=$(grep -q "resuming at 0 B" "$WORK/r5-send.log" && echo yes || echo no)
echo "  loss noticed ${R5_NOTICED:-never} ms after it; reallocated ${R5_REALLOC:-never} ms after the relay was back; link replaced ${R5_MS:-never} ms after the loss (measured); send rc=$R5_RC; cut or resumed: $(cut_or_resumed r5); restarted from zero: $R5_ZERO"
if [ -n "$R5_NOTICED" ] && [ "$R5_NOTICED" -le 7000 ] && [ -n "$R5_REALLOC" ] && [ "$R5_REALLOC" -le 3000 ] \
   && [ "$R5_RC" -eq 0 ] && [ "$R5_ZERO" = no ] \
   && [ -f "$WORK/r5drop/huge.bin" ] && [ "$(hashof "$WORK/r5drop/huge.bin")" = "$H_HUGE" ]; then
  ok "R5 loss noticed in ${R5_NOTICED} ms, reallocated in ${R5_REALLOC} ms, send byte-exact"
else
  bad "R5 relay allocation loss"
  tail -n +"$((LA + 1))" "$DA/daemon.log" | grep "relay\|DIRECT-\|verdict" | tail -8
  tail -n +"$((LB + 1))" "$DB/daemon.log" | grep "relay\|DIRECT-\|verdict" | tail -8
fi
relay_session_end r5

say "R4: an allocation rotates mid-send; the session's relay path moves to the new one"
backend_stop "${BACKEND_PID:-}"
# 8 s credentials: each allocation rotates about 6.4 s after it is made, so
# the move (a relay-only race plus the 2.5 s verify window) lands well inside
# the 2 GB send however fast this host moves it, and the link moves again at
# each later rotation.
FIL_TURN_TTL=8 start_backend
relay_session r4
R4_ROT=no; R4_MOVED=no; R4_REL=no; R4_RUNNING=no; R4_NEW=""
LS_A=$(wc -l <"$DA/daemon.log"); LS_B=$(wc -l <"$DB/daemon.log")
# Either end's allocation rotates (the first made is the first due): the
# rotated line names the fresh allocation's relayed address.
if wait_line2 "$DA/daemon.log" "$((LA + 1))" "$DB/daemon.log" "$((LB + 1))" 'relay allocation rotated' 40; then
  R4_ROT=yes
  R4_NEW=$( { tail -n +"$((LA + 1))" "$DA/daemon.log"; tail -n +"$((LB + 1))" "$DB/daemon.log"; } | grep -m1 'relay allocation rotated' | sed -n 's/.* -> \([^ ]*\)$/\1/p')
fi
# The session's relay path moved: the rotating end hears the peer on the
# fresh allocation (the peer learned its new relayed address and sends
# there), under the same connection, and only then lets go of the old one.
if [ -n "$R4_NEW" ] && wait_line2 "$DA/daemon.log" "$((LA + 1))" "$DB/daemon.log" "$((LB + 1))" "path: peer [^ ]+ heard on our relay allocation ${R4_NEW};" 30; then
  R4_MOVED=yes
  kill -0 "$CELL_SEND" 2>/dev/null && R4_RUNNING=yes
fi
wait_line2 "$DA/daemon.log" "$((LA + 1))" "$DB/daemon.log" "$((LB + 1))" 'relay allocation .* released' 60 && R4_REL=yes
wait "$CELL_SEND"; R4_RC=$?
R4_CUT=$(cut_or_resumed r4)
# The send rode the relay (the block held the direct path), on one session:
# no direct path, and no link built or proven after the send started.
R4_DIRECT=$( { tail -n +"$((LA + 1))" "$DA/daemon.log"; tail -n +"$((LB + 1))" "$DB/daemon.log"; } | grep -c 'path: peer .* now on Direct' || true)
R4_LINKS=$( { tail -n +"$((LS_A + 1))" "$DA/daemon.log"; tail -n +"$((LS_B + 1))" "$DB/daemon.log"; } | grep -c 'DIRECT-CONNECT ok\|verdict new -> Proving' || true)
echo "  rotated: $R4_ROT (to ${R4_NEW:-none}); the session's relay path moved to it: $R4_MOVED (send still running: $R4_RUNNING); old allocation released: $R4_REL; send rc=$R4_RC; cut or resumed: $R4_CUT; direct paths: $R4_DIRECT; links built during the send: $R4_LINKS"
if [ "$R4_ROT" = yes ] && [ "$R4_MOVED" = yes ] && [ "$R4_RUNNING" = yes ] && [ "$R4_REL" = yes ] \
   && [ "$R4_DIRECT" -eq 0 ] && [ "$R4_LINKS" -eq 0 ] \
   && [ "$R4_CUT" = no ] && [ "$R4_RC" -eq 0 ] \
   && [ -f "$WORK/r4drop/huge.bin" ] && [ "$(hashof "$WORK/r4drop/huge.bin")" = "$H_HUGE" ]; then
  ok "R4 allocation rotated mid-send, the session's relay path moved to it, no cut, byte-exact"
else
  bad "R4 the session's relay path did not move to the rotated allocation"
  { tail -n +"$((LA + 1))" "$DA/daemon.log"; tail -n +"$((LB + 1))" "$DB/daemon.log"; } | grep "relay allocation\|path: peer\|DIRECT-CONNECT" | tail -16
fi
relay_session_end r4
rm -f "$HUGE"
echo
echo "================ RESULT: $PASS passed, $FAIL failed ================"
[ -n "$FAILED" ] && echo "failed:$FAILED"
echo "logs + work dir: $WORK"
[ "$FAIL" -eq 0 ]
