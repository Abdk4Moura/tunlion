#!/usr/bin/env bash
# `tunlion send --to <device>` rides the local daemon's warm direct link.
# Hermetic, fixture port 8124 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./send-warm-gates.sh
#
# A send to a paired device asks its own `up` daemon for the live direct QUIC
# link that daemon already holds to the device, and carries the transfer over
# it instead of building a link of its own (cli/src/send_warm.rs,
# crates/filament-peerloop/src/l2/warm_send.rs). Found by the chaos fuzzer: on
# a slow lossy path the send's own direct dial missed its budget and fell to a
# data channel moving a few hundred bytes a second, while the daemons' link
# carried traffic fine.
#
#   S1  WARM: with A's daemon holding the link, `send --to boxb` rides it: rc 0,
#       the file lands byte-exact, --json says ok with the receiver's verified
#       sha256, and the send never went looking on the server for boxb.
#   S2  COLD, explicit: boxb is a member of boxa's mesh (made by the owner's
#       ceremony), not a pairing, so it has no cold dial: TUNLION_NO_WARM_REUSE=1
#       is refused with the member reason (rc 6, nothing landed).
#   S3  TWO AT ONCE: two warm sends of different files to the same device over
#       the one daemon link both land byte-exact (each gets its own stream ids).
#   S4  THE WARM LINK DIES MID-TRANSFER: A's daemon is killed while a slowed
#       transfer rides its link. A member has no link of its own to fall back
#       to: the send ends with the member reason, rc != 0, and never lands a
#       whole file it did not finish (never a false success, never a corrupt file).
#   S6  THE RECEIVER RESTARTS MID-TRANSFER: boxb's daemon is killed while a
#       slowed transfer rides A's link and comes back a second later. A's daemon
#       repairs its link and the send rides that repaired link (it does not race
#       the repair with a build of its own), resumes, and ends on the whole-file
#       delivery-ack: rc 0, byte-exact.
#   S5  NO DAEMON: with A's daemon gone, a send to a member is refused with the
#       member reason naming the cause (no daemon here): rc 6, nothing landed.
#   S7  A PAIRING FOUND THROUGH THE SERVER: boxp, a device only paired with
#       boxb (a person pairing, files both ways), sends to boxb cold through
#       the server. The line that says it found boxb there names it the way a
#       person knows it ("found 'boxb' on the tunlion server") and never by
#       its key: rc 0, the file lands byte-exact.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8124
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-send-warm.XXXXXX")"
export TUNLION_SHUTDOWN_GRACE_MS=1500

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== send-warm gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

pids=()
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }
if grep -qiE "mingw|msys|cygwin|windows" <<<"$(uname -s)"; then
  # The warm path needs the Unix control socket; Windows always builds its own
  # link, which every other send gate covers.
  echo "SKIP: the warm send path is unix only"; exit 0
fi

for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
pids+=("$BACKEND_PID")
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB" "$WORK/Adrop" "$WORK/Bdrop"
# Paired with a code; boxa sends to boxb's daemon on an owner grant of files
# in boxb's access store.
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_allow "$DB" "$DA" files >"$WORK/grant.log" 2>&1 || { echo "setup: files grant failed"; cat "$WORK/grant.log"; exit 2; }
A_ENV=(env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa)
# boxb is a member of boxa's mesh: every device names it by its key name.
BKEY=$(access_key "$DB" | cut -c1-20)

# $1 a daemon's log, $2 the line count before it was started, $3 seconds:
# return once that daemon logs that it is up ("tunlion up, "), read as the
# lines arrive (its control socket is bound before it says so), so nothing
# asks it before it can answer. A cold first start of a debug build took more
# than the 2 s the gate used to give it: `reach --until-direct` then found no
# daemon and gave up at once, and S1 and S3 failed with "no daemon is running
# here" while the daemon came up a moment later.
daemon_up() {
  local log=$1 from=$2 secs=$3 line tfd tpid rc=1
  exec {tfd}< <(exec timeout "$secs" tail -n "+$((from + 1))" -F "$log" 2>/dev/null)
  tpid=$!
  while IFS= read -r line <&"$tfd"; do
    if [[ $line == *"tunlion up, "* ]]; then rc=0; break; fi
  done
  kill "$tpid" 2>/dev/null; exec {tfd}<&-
  return $rc
}
lines_of() { wc -l <"$1" 2>/dev/null || echo 0; }

start_b() {
  local from; from=$(lines_of "$WORK/upB.log")
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
    "$BIN" up --dir "$WORK/Bdrop" --server "$SERVER" >>"$WORK/upB.log" 2>&1 &
  BPID=$!; pids+=($BPID)
  daemon_up "$WORK/upB.log" "$from" 60 || echo "## boxb's daemon never said it was up"
}
start_b
start_a() {
  local from; from=$(lines_of "$WORK/upA.log")
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa \
    "$BIN" up --dir "$WORK/Adrop" --server "$SERVER" >>"$WORK/upA.log" 2>&1 &
  APID=$!; pids+=($APID)
  daemon_up "$WORK/upA.log" "$from" 60 || { echo "-- upA.log --"; tail -20 "$WORK/upA.log"; return 1; }
  # The daemon holds the link to boxb: its `devices` row says online.
  access_link_up "$DA" "$DB" && return 0
  echo "-- upA.log --"; tail -20 "$WORK/upA.log"
  return 1
}
start_a || echo "## A's daemon never reported a held link to boxb; S1 will say what happened"

# $1 file name in Bdrop, $2 local source: landed byte-exact?
landed() {
  local i
  for i in $(seq 1 20); do
    [ -f "$WORK/Bdrop/$1" ] && cmp -s "$WORK/Bdrop/$1" "$2" && return 0
    sleep 0.25
  done
  return 1
}
sha() { sha256sum "$1" | cut -d' ' -f1; }
# Sentences name a device by its given name (device_names::address_shown).
WARM="riding the local daemon's warm link to 'boxb'"
# The line a send prints when it looks the device up on the server names it
# as shown (DeviceAddr::shown): "found 'boxb' on the tunlion server". S1
# proves the send never looked boxb up (it rode the daemon's link): neither
# that line nor any server-lookup line carrying boxb's key may appear.
SERVER_LOOK="found 'boxb' on the tunlion server"
MEMBER_REASON="is a member of this mesh without a pairing here"

# ===================================================================== S1 ======
say "S1: warm"
head -c 3000000 /dev/urandom >"$WORK/s1.bin"
timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s1.bin" --to boxb --json \
  >"$WORK/s1.json" 2>"$WORK/s1.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 0 ] && landed s1.bin "$WORK/s1.bin" \
   && grep -q "$WARM" "$WORK/s1.err" && ! grep -q "$SERVER_LOOK" "$WORK/s1.err" \
   && ! grep -q "$BKEY" <<<"$(grep "on the tunlion server" "$WORK/s1.err")" \
   && "$PYV" - "$WORK/s1.json" "$(sha "$WORK/s1.bin")" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
# Progress event lines come first; the result object is the last line.
assert lines and all(l.get("event") == "progress" for l in lines[:-1]), lines[:-1]
d = lines[-1]
assert d["ok"] is True and d["verb"] == "send", d
assert sys.argv[2] in json.dumps(d), ("the verified sha256 is not in the result", d)
PY
then
  ok "S1: the send rode A's daemon link (rc 0, byte-exact, --json ok with the verified sha256)"
else
  echo "-- s1.json --"; cat "$WORK/s1.json"; echo "-- s1.err --"; tail -40 "$WORK/s1.err"
  echo "-- upA.log --"; grep -i "warm" "$WORK/upA.log" | tail -20
  bad "S1: warm send (rc=$rc)"
fi

# ===================================================================== S2 ======
say "S2: explicit cold"
head -c 1000000 /dev/urandom >"$WORK/s2.bin"
TUNLION_NO_WARM_REUSE=1 timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s2.bin" --to boxb \
  >"$WORK/s2.out" 2>"$WORK/s2.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 6 ] && grep -q "$MEMBER_REASON" "$WORK/s2.err" && [ ! -e "$WORK/Bdrop/s2.bin" ]; then
  ok "S2: a member has no cold dial: refused with the member reason (rc 6, nothing landed)"
else
  echo "-- s2.err --"; tail -30 "$WORK/s2.err"
  bad "S2: explicit cold send to a member (rc=$rc)"
fi

# ===================================================================== S3 ======
say "S3: two warm sends at once"
head -c 2000000 /dev/urandom >"$WORK/s3a.bin"
head -c 2000000 /dev/urandom >"$WORK/s3b.bin"
( TUNLION_TEST_TRANSFER_STALL_MS=20 timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s3a.bin" --to boxb \
    >/dev/null 2>"$WORK/s3a.err" </dev/null; echo $? >"$WORK/s3a.rc" ) &
P3A=$!
( TUNLION_TEST_TRANSFER_STALL_MS=20 timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s3b.bin" --to boxb \
    >/dev/null 2>"$WORK/s3b.err" </dev/null; echo $? >"$WORK/s3b.rc" ) &
P3B=$!
wait "$P3A" "$P3B"
ra=$(cat "$WORK/s3a.rc"); rb=$(cat "$WORK/s3b.rc")
echo "## rc=$ra,$rb"
if [ "$ra" = 0 ] && [ "$rb" = 0 ] && landed s3a.bin "$WORK/s3a.bin" && landed s3b.bin "$WORK/s3b.bin" \
   && grep -q "$WARM" "$WORK/s3a.err" && grep -q "$WARM" "$WORK/s3b.err"; then
  ok "S3: two concurrent sends over the one daemon link both landed byte-exact"
else
  echo "-- s3a.err --"; tail -20 "$WORK/s3a.err"; echo "-- s3b.err --"; tail -20 "$WORK/s3b.err"
  bad "S3: concurrent warm sends (rc=$ra,$rb)"
fi

# ===================================================================== S7 ======
say "S7: a pairing found through the server is named, not keyed"
DP="$WORK/P"; mkdir -p "$DP"
if access_pair "$DB" boxb "$DP" boxp >"$WORK/pair-p.log" 2>&1; then
  head -c 200000 /dev/urandom >"$WORK/s7.bin"
  timeout 90 env TUNLION_CONFIG_DIR="$DP" TUNLION_NAME=boxp "$BIN" --server "$SERVER" -v send "$WORK/s7.bin" --to boxb \
    >"$WORK/s7.out" 2>"$WORK/s7.err" </dev/null
  rc=$?
  echo "## rc=$rc"
  FOUND_NAMED="found 'boxb' on the tunlion server"
  if [ "$rc" = 0 ] && landed s7.bin "$WORK/s7.bin" \
     && grep -q "$FOUND_NAMED" "$WORK/s7.err" \
     && ! grep -q "$BKEY" <<<"$(grep "on the tunlion server" "$WORK/s7.err")"; then
    ok "S7: a pairing found through the server is named by its name, never its key (rc 0, byte-exact)"
  else
    echo "-- s7.err (server lines) --"; grep "on the tunlion server" "$WORK/s7.err"; echo "-- s7.err --"; tail -20 "$WORK/s7.err"
    bad "S7: pairing found through the server (rc=$rc)"
  fi
else
  echo "-- pair-p.log --"; tail -10 "$WORK/pair-p.log"
  bad "S7: setup: pairing boxp with boxb failed"
fi

# $1 the send's --json stdout, $2 the file's size, $3 seconds: return once the
# send reports a progress event part way (0 < bytes < size), read as the
# lines arrive under one deadline (no poll). Exit 1 if it never does.
mid_transfer() {
  local out=$1 total=$2 secs=$3 line tfd tpid rc=1
  exec {tfd}< <(exec timeout "$secs" tail -n +1 -F "$out" 2>/dev/null)
  tpid=$!
  while IFS= read -r line <&"$tfd"; do
    if [[ $line == *'"event":"progress"'* && $line =~ \"bytes\":([0-9]+) ]] \
       && [ "${BASH_REMATCH[1]}" -gt 0 ] && [ "${BASH_REMATCH[1]}" -lt "$total" ]; then
      rc=0; break
    fi
  done
  kill "$tpid" 2>/dev/null; exec {tfd}<&-
  return $rc
}
# The first progress event is not time based: the stream ticks the bar every
# 8 chunks (crates/filament-peerloop/src/send/stream.rs, `chunk_idx % 8`), so
# on the warm link (1 MiB chunks) the first event says 8 MiB, about 8 s in at
# TUNLION_TEST_TRANSFER_STALL_MS=60 (60 ms per 64 KiB, about 1.07 MB/s).
# S4 ends the send at the kill, so its file only has to outlast that event.
MID_SIZE=200000000
# S6 must also FINISH the file inside the send's own `timeout 120`, after the
# kill, the dead-link verdict (about 11-14 s) and the repair. At 1.07 MB/s
# 200 MB is about 190 s of streaming, so S6 on MID_SIZE could only end in
# rc 124 (fresh-mesh 1a5aff55/62cb6b59: 115 MiB landed when timeout fired).
# 24 MiB: the event at 8 MiB is a third of the way, and the whole send is
# about 45 s.
S6_SIZE=25165824

# ===================================================================== S6 ======
say "S6: the receiver restarts mid-transfer"
head -c "$S6_SIZE" /dev/urandom >"$WORK/s6.bin"
( TUNLION_TEST_TRANSFER_STALL_MS=60 timeout 120 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s6.bin" --to boxb --json \
    >"$WORK/s6.json" 2>"$WORK/s6.err" </dev/null; echo $? >"$WORK/s6.rc" ) &
P6=$!
mid_transfer "$WORK/s6.json" "$S6_SIZE" 60 || echo "## the send reported no progress part way"
echo "## killing boxb's daemon with $(stat -c %s "$WORK/Bdrop/s6.bin.part" 2>/dev/null || echo '?') bytes in its partial"
kill -9 "$BPID" 2>/dev/null
sleep 1
start_b
wait "$P6"
rc=$(cat "$WORK/s6.rc")
echo "## rc=$rc"
if [ "$rc" = 0 ] && landed s6.bin "$WORK/s6.bin" \
   && grep -q "warm link ended" "$WORK/s6.err" \
   && grep -q "riding the local daemon's repaired link to 'boxb'" "$WORK/s6.err"; then
  ok "S6: the receiver restarted mid-transfer; the send rode A's repaired link and the receiver verified the whole file"
else
  echo "-- s6.err --"; grep -v "^\[STALL\]" "$WORK/s6.err" | tail -40
  echo "-- upA.log --"; grep -i "warm-send\|warm-hold" "$WORK/upA.log" | tail -15
  ls -la "$WORK/Bdrop"
  bad "S6: receiver restart mid-transfer (rc=$rc)"
fi

# ===================================================================== S4 ======
# A's daemon dies while the send reports it part way (mid_transfer).
say "S4: the warm link dies mid-transfer"
head -c "$MID_SIZE" /dev/urandom >"$WORK/s4.bin"
( TUNLION_TEST_TRANSFER_STALL_MS=60 timeout 120 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s4.bin" --to boxb --json \
    >"$WORK/s4.json" 2>"$WORK/s4.err" </dev/null; echo $? >"$WORK/s4.rc" ) &
P4=$!
mid_transfer "$WORK/s4.json" "$MID_SIZE" 60 || echo "## the send reported no progress part way"
echo "## killing A's daemon with $(stat -c %s "$WORK/Bdrop/s4.bin.part" 2>/dev/null || echo '?') bytes in boxb's partial"
kill -9 "$APID" 2>/dev/null
wait "$P4"
rc=$(cat "$WORK/s4.rc")
echo "## rc=$rc"
if [ "$rc" != 0 ] && ! cmp -s "$WORK/Bdrop/s4.bin" "$WORK/s4.bin" \
   && grep -q "$WARM" "$WORK/s4.err" \
   && grep -q "$MEMBER_REASON" "$WORK/s4.err"
then
  ok "S4: the warm link died mid-transfer; a member has no link of its own, so the send ended with the member reason and landed no whole file"
else
  echo "-- s4.json --"; tail -3 "$WORK/s4.json"; echo "-- s4.err --"; tail -40 "$WORK/s4.err"
  echo "-- upB.log --"; tail -30 "$WORK/upB.log"
  ls -la "$WORK/Bdrop"
  bad "S4: warm link death mid-transfer (rc=$rc)"
fi

# ===================================================================== S5 ======
say "S5: no daemon"
head -c 1000000 /dev/urandom >"$WORK/s5.bin"
timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v send "$WORK/s5.bin" --to boxb \
  >"$WORK/s5.out" 2>"$WORK/s5.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 6 ] && grep -q "$MEMBER_REASON" "$WORK/s5.err" && grep -q "no daemon is running here" "$WORK/s5.err" \
   && [ ! -e "$WORK/Bdrop/s5.bin" ]; then
  ok "S5: with no daemon a send to a member is refused naming the cause (rc 6, nothing landed)"
else
  echo "-- s5.err --"; tail -30 "$WORK/s5.err"
  bad "S5: send with no daemon (rc=$rc)"
fi

echo
echo "send-warm gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
[ "$FAIL" = 0 ]
