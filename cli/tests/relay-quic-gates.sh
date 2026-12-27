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
#   U1 upgrade   : two daemons linked over the relay while direct is blocked
#                  (TUNLION_DIRECT_TEST_BLOCK=file:..., punching off); a large
#                  send runs over that link; direct is unblocked; the link must
#                  be upgraded to direct within 30 s, make before break, while
#                  the send is still running, and the send completes byte-exact
#                  with no cut and no resume: it moves to the direct link at a
#                  frame boundary (crate::handoff), and neither end releases the
#                  relay while a send still rides it.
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
#                  break: the link moves onto the fresh allocation mid-send with
#                  no cut and no resume, and the old allocation is released.
#   L1 relink    : two daemons linked; one end loses the link while the
#                  other cannot say so (boxb's daemon is stopped until boxa's
#                  verdict is Down and boxa drops it), then boxb resumes: the
#                  pair is linked again within 5 s (a few round trips plus the
#                  dial), not at the next warm-hold tick. Whoever dials, the
#                  other end answers at once.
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
# The gate moves 2 GB files (huge.bin, its partial receives in the drop
# dirs). fixture_cleanup keeps a failed run's work dir for the post-mortem;
# here that keeps only the logs: every other file goes, on any exit, once the
# daemons are stopped. A failed run used to leave about 2 GB per cell.
relay_cleanup() {
  local rc=$?
  (exit "$rc"); fixture_cleanup
  if [ -n "${WORK:-}" ] && [ -d "$WORK" ] && [[ "$WORK" == "${TMPDIR:-/tmp}"/wt-relay-quic-gates.?????? ]]; then
    find "$WORK" -type f ! -name '*.log' ! -name '*.err' ! -name '*.out' -delete 2>/dev/null
  fi
  return "$rc"
}
trap relay_cleanup EXIT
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

say "U1: a relayed link upgrades to direct when direct appears, mid-transfer"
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
  # The subshell waits for its own two tails only: a bare `wait` there also
  # names the jobs it inherited from this shell (the TURN fixture, the send),
  # which are not its children ("wait: pid N is not a child of this shell").
  exec {tfd}< <(tail -n +"$2" -F "$1" 2>/dev/null & t1=$!; tail -n +"$4" -F "$3" 2>/dev/null & t2=$!; wait "$t1" "$t2")
  tpid=$!
  while left=$((end - SECONDS)); [ "$left" -gt 0 ]; do
    IFS= read -r -t "$left" -u "$tfd" line || break
    if [[ $line =~ $5 ]]; then rc=0; break; fi
  done
  pkill -P "$tpid" 2>/dev/null; kill "$tpid" 2>/dev/null
  exec {tfd}<&-
  return $rc
}
# The daemons link to each other over the relay; the send then rides boxa's
# daemon link (the warm path), the link the daemons' prober upgrades.
U1_RELAYED=no
wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb".*route=relay via' 30 && U1_RELAYED=yes
# shellcheck disable=SC2086
env TUNLION_CONFIG_DIR="$DA" $UENV timeout 240 "$BIN" -v send "$HUGE" --to boxb --server "$SERVER" >"$WORK/u1-send.log" 2>&1 &
U1_SEND=$!; FIX_PIDS+=("$U1_SEND")
touch "$WORK/u1-send.log"
wait_line "$WORK/u1-send.log" 1 'warm' 10 || true
rm -f "$BLOCK"; U0=$(date +%s%N)
U1_UP=""; U1_RUNNING=no
if wait_line "$DA/daemon.log" "$((LA + 1))" 'upgraded back to a direct path' 30; then
  U1_UP=$(( ($(date +%s%N) - U0) / 1000000 ))
  kill -0 "$U1_SEND" 2>/dev/null && U1_RUNNING=yes
fi
wait "$U1_SEND"; U1_RC=$?
U1_WARM=$(grep -q "no warm link" "$WORK/u1-send.log" && echo no || echo yes)
# What the switch did to the transfer: it must move at a frame boundary, with
# no cut (the warm link dying, the send interrupted) and no resume.
U1_CUT=no
if grep "interrupted\|resuming at\|warm link ended\|warm link died" "$WORK/u1-send.log" >/dev/null \
   || dlogs | grep "warm-send to 'boxb' ended (the warm link died" >/dev/null; then U1_CUT=yes; fi
U1_MOVED=$(dlogs | grep -c "WARM-HANDOFF.*outcome=Moved" || true)
echo "  the transfer across the switch: cut or resumed: $U1_CUT; moved at a frame boundary: ${U1_MOVED}x"
grep -h "interrupted\|resuming at" "$WORK/u1-send.log" | head -2 | sed 's/^/    send: /'
echo "  relayed first: $U1_RELAYED; send on the daemon link: $U1_WARM; upgraded ${U1_UP:-never} ms after direct opened; send still running then: $U1_RUNNING; send rc=$U1_RC"
if [ "$U1_RELAYED" = yes ] && [ "$U1_WARM" = yes ] && [ -n "$U1_UP" ] && [ "$U1_UP" -le 30000 ] && [ "$U1_RUNNING" = yes ] \
   && [ "$U1_CUT" = no ] && [ "$U1_RC" -eq 0 ] && [ -f "$WORK/u1drop/huge.bin" ] && [ "$(hashof "$WORK/u1drop/huge.bin")" = "$H_HUGE" ]; then
  ok "U1 relayed link upgraded to direct in ${U1_UP} ms mid-transfer, no cut, byte-exact"
else
  bad "U1 relayed link did not upgrade to direct mid-transfer"
  dlogs | grep -h "UPGRADE\|upgraded\|DIRECT-CONNECT\|DIRECT-BLOCKED" | tail -12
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


say "L1: a link one end lost is linked again within 5 s"
mkdir -p "$WORK/l1drop" "$WORK/l1Adrop"
LA=$(wc -l <"$DA/daemon.log" 2>/dev/null || echo 0); LB=$(wc -l <"$DB/daemon.log" 2>/dev/null || echo 0)
env TUNLION_CONFIG_DIR="$DB" TUNLION_LOG=debug TUNLION_TRANSPORTS=direct,relay "$BIN" up --detach --dir "$WORK/l1drop" --server "$SERVER" >"$WORK/l1-upB.log" 2>&1
env TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug TUNLION_TRANSPORTS=direct,relay "$BIN" up --detach --dir "$WORK/l1Adrop" --server "$SERVER" >"$WORK/l1-upA.log" 2>&1
L1_UP=no; L1_DOWN=no; L1_MS=""
wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb"' 30 && L1_UP=yes
BPID=$(cat "$DB/up.pid" 2>/dev/null)
if [ "$L1_UP" = yes ] && [ -n "$BPID" ]; then
  LA1=$(wc -l <"$DA/daemon.log")
  kill -STOP "$BPID"
  # boxa alone decides the link is gone and drops it.
  wait_line "$DA/daemon.log" "$((LA1 + 1))" 'verdict .*-> Down.*name="boxb"' 30 && L1_DOWN=yes
  LA2=$(wc -l <"$DA/daemon.log"); LB2=$(wc -l <"$DB/daemon.log")
  kill -CONT "$BPID"; L0=$(date +%s%N)
  # Linked again = each end's latest verdict for the other is Up, and no
  # verdict leaves Up for 3 s after: a link that comes up and dies at once (a
  # glare loser, a stale connection) is not a re-link. Both logs are read as
  # they are written, under one 60 s bound.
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
echo "  linked: $L1_UP; boxa dropped the link alone: $L1_DOWN; linked again ${L1_MS:-never} ms after boxb resumed"
if [ "$L1_UP" = yes ] && [ "$L1_DOWN" = yes ] && [ -n "$L1_MS" ] && [ "$L1_MS" -le 5000 ]; then
  ok "L1 a one-sided link loss relinked in ${L1_MS} ms"
else
  bad "L1 a one-sided link loss was not relinked within 5 s"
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

say "R4: allocations rotate before their credentials expire, mid-send, with no cut"
backend_stop "${BACKEND_PID:-}"
# 8 s credentials: each allocation rotates about 6.4 s after it is made, so
# the move (a relay-only race plus the 2.5 s verify window) lands well inside
# the 2 GB send however fast this host moves it, and the link moves again at
# each later rotation.
FIL_TURN_TTL=8 start_backend
relay_session r4
R4_ROT=no; R4_MOVED=no; R4_REL=no
wait_line "$DA/daemon.log" "$((LA + 1))" 'relay allocation rotated' 40 && R4_ROT=yes
wait_line "$DA/daemon.log" "$((LA + 1))" 'moved onto a fresh relay allocation' 30 && R4_MOVED=yes
R4_RUNNING=no; kill -0 "$CELL_SEND" 2>/dev/null && R4_RUNNING=yes
wait_line "$DA/daemon.log" "$((LA + 1))" 'relay allocation .* released' 60 && R4_REL=yes
wait "$CELL_SEND"; R4_RC=$?
R4_CUT=$(cut_or_resumed r4)
echo "  rotated: $R4_ROT; link moved: $R4_MOVED (send still running: $R4_RUNNING); old allocation released: $R4_REL; send rc=$R4_RC; cut or resumed: $R4_CUT"
if [ "$R4_ROT" = yes ] && [ "$R4_MOVED" = yes ] && [ "$R4_RUNNING" = yes ] && [ "$R4_REL" = yes ] \
   && [ "$R4_CUT" = no ] && [ "$R4_RC" -eq 0 ] \
   && [ -f "$WORK/r4drop/huge.bin" ] && [ "$(hashof "$WORK/r4drop/huge.bin")" = "$H_HUGE" ]; then
  ok "R4 allocation rotated mid-send, link moved, no cut, byte-exact"
else
  bad "R4 allocation rotation"
  tail -n +"$((LA + 1))" "$DA/daemon.log" | grep "relay allocation\|RELAY-\|moved\|DIRECT-CONNECT" | tail -12
fi
relay_session_end r4
rm -f "$HUGE"
echo
echo "================ RESULT: $PASS passed, $FAIL failed ================"
[ -n "$FAILED" ] && echo "failed:$FAILED"
echo "logs + work dir: $WORK"
[ "$FAIL" -eq 0 ]
