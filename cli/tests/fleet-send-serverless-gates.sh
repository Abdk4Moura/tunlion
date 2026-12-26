#!/usr/bin/env bash
# `tunlion send` between fleet siblings rides the daemon's live link, so it
# keeps working while the signaling server is unreachable (#930). Standalone,
# hermetic, fixture port 8155.
#
#   TUNLION_BIN=/path/to/tunlion ./fleet-send-serverless-gates.sh
#
# Topology, every node with its own HOME and config dir:
#
#   alpha    owner (`tunlion init`), its own daemon
#   bravo    enrolled device (`add --for bravo --allow transfer`), the sender
#   charlie  enrolled device (`add --for charlie --allow transfer`), receiver
#
# bravo and charlie are fleet siblings: neither holds a pair secret for the
# other. Before #930 a fleet send always met its peer on a channel on the
# server, brokered over the daemon link, so with the server down it failed
# ("Can't reach the tunlion server", exit 7) while `exec` over the same link
# worked.
#
#   D1  DIRECT LINK, SERVER DOWN: the daemons hold a direct link; the backend
#       is then killed. `send --to charlie --json` from bravo rides bravo's
#       daemon link: rc 0, the file lands byte-exact, and --json reports ok
#       with the receiver's verified sha256. charlie admitted it through the
#       same transfer gate a brokered sibling send meets, on its files grant:
#       `transfer-gate: from=bravo allowed=true reason=GRANT`.
#   D2  CONTROL: the same send with daemon reuse switched off
#       (TUNLION_NO_WARM_REUSE=1, which also turns off the brokered meeting
#       place) delivers nothing. The success in D1 came from riding the
#       daemon's link, not from some other path that survived the server.
#   D3  NO LINK, SERVER DOWN: alpha's daemon is stopped, so bravo's daemon
#       holds no link to it; `send --to alpha` still fails with exit 7. Only
#       a live link is used; nothing else changed.
#   R1  RELAYED LINK, SERVER DOWN: the daemons restart with direct QUIC off
#       (TUNLION_DIRECT=0), so their link is a WebRTC data channel, which a
#       send does not take while the server works. With the server killed the
#       send asks for that link anyway and delivers: rc 0, byte-exact.
#   R2  SERVER UP: with the backend back, a send over the same daemons still
#       delivers (the ordinary path is unchanged).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=${PORT:-8155}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-fleetsend.XXXXXX")"
DA="$WORK/alpha"
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()

if grep -qiE "mingw|msys|cygwin|windows" <<<"$(uname -s)"; then
  echo "SKIP: the daemon link path is unix only"; exit 0
fi

for n in alpha bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"

wait_log() {
  local i
  for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done
  return 1
}
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$@"
}
DPIDS=()
start_sibling() { # $1 name, rest extra env
  local n="$1"; shift
  # Not through `as_node` (a function): a background function is a subshell, so `$!`
  # would be the subshell and a kill of it would leave the daemon running.
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" TUNLION_LOG=debug "$@" "$BIN" --server "$SERVER" up --dir "$WORK/$n-drop" >>"$WORK/up-$n.log" 2>&1 &
  DPIDS+=($!); FIX_PIDS+=($!)
}
stop_siblings() {
  local p
  for p in "${DPIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  for p in "${DPIDS[@]:-}"; do
    for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.25; done
    kill -9 "$p" 2>/dev/null; wait "$p" 2>/dev/null
  done
  DPIDS=()
}
server_down() {
  backend_stop "${BACKEND_PID:-}"
  for _ in $(seq 1 20); do curl -fsS -m 1 "$SERVER/api/health" >/dev/null 2>&1 || break; sleep 0.25; done
  if curl -fsS -m 1 "$SERVER/api/health" >/dev/null 2>&1; then fixture_die "setup: the backend is still answering"; fi
}
landed() { # $1 node, $2 file name, $3 source
  local i
  for i in $(seq 1 20); do
    [ -f "$WORK/$1-drop/$2" ] && cmp -s "$WORK/$1-drop/$2" "$3" && return 0
    sleep 0.25
  done
  return 1
}
sha() { sha256sum "$1" | cut -d' ' -f1; }
json_ok() { # $1 json file, $2 sha
  "$PYV" -I - "$1" "$2" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert lines and all(l.get("event") == "progress" for l in lines[:-1]), lines[:-1]
d = lines[-1]
assert d["ok"] is True and d["verb"] == "send", d
assert sys.argv[2] in json.dumps(d), ("the verified sha256 is not in the result", d)
PY
}
# A link between bravo and charlie, seen from both daemons.
linked() {
  wait_log "$WORK/up-bravo.log" "fleet device 'charlie' joined the mesh" 60 \
    && wait_log "$WORK/up-charlie.log" "fleet device 'bravo' joined the mesh" 30
}

start_backend
init_owner "$DA"
start_acceptor "$DA"
ALPHA_PID=${FIX_PIDS[-1]}
enroll_delegate bravo --allow transfer
enroll_delegate charlie --allow transfer
# bravo sends to charlie's daemon on a files grant: the OWNER grants it (both are
# its members; a joined device holds no access store of its own to grant from).
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" grant "$(access_key "$WORK/bravo")" files --on "$(access_key "$WORK/charlie")" --json >"$WORK/grant-charlie.log" 2>&1
# exit 17 is the owner-confirmation queue answering: confirmed next, by the owner's phrase.
case $? in 0|17) ;; *) false ;; esac \
  || fixture_die "setup: files grant on charlie failed: $(tail -3 "$WORK/grant-charlie.log" | tr '\n' ' ')"
access_confirm "$DA" >>"$WORK/grant-charlie.log" 2>&1 \
  || fixture_die "setup: confirming the grant on charlie failed: $(tail -3 "$WORK/grant-charlie.log" | tr '\n' ' ')"

say "setup: bravo and charlie daemons, direct link"
start_sibling bravo
start_sibling charlie
linked || fixture_die "setup: bravo and charlie never linked: $(grep -iE 'fleet|roster' "$WORK/up-bravo.log" | tail -5)"
# The daemon link is up and is direct QUIC (warm-hold on both sides).
sleep 3

say "D1: fleet send over a direct daemon link, server down"
server_down
head -c 2000000 /dev/urandom >"$WORK/d1.bin"
as_node bravo timeout 90 "$BIN" --server "$SERVER" -v send "$WORK/d1.bin" --to charlie --json \
  >"$WORK/d1.json" 2>"$WORK/d1.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 0 ] && landed charlie d1.bin "$WORK/d1.bin" \
   && grep -q "riding the local daemon's warm link to 'charlie'" "$WORK/d1.err" \
   && json_ok "$WORK/d1.json" "$(sha "$WORK/d1.bin")" \
   && grep -qE "transfer-gate: from=bravo allowed=true reason=GRANT" "$WORK/up-charlie.log"; then
  ok "D1: server down, the fleet send rode the daemon's direct link (rc 0, byte-exact, --json ok with the verified sha256, admitted as sibling bravo)"
else
  echo "-- d1.json --"; cat "$WORK/d1.json"; echo "-- d1.err --"; tail -30 "$WORK/d1.err"
  echo "-- up-bravo.log --"; grep -iE "warm-send|fleet-rendezvous" "$WORK/up-bravo.log" | tail -10
  echo "-- up-charlie.log --"; grep -E "transfer-gate" "$WORK/up-charlie.log" | tail -4
  bad "D1: fleet send with the server down (rc=$rc)"
fi

say "D2: control, warm reuse off, server down"
head -c 100000 /dev/urandom >"$WORK/d2.bin"
as_node bravo env TUNLION_NO_WARM_REUSE=1 timeout 90 "$BIN" --server "$SERVER" send "$WORK/d2.bin" --to charlie \
  >"$WORK/d2.out" 2>"$WORK/d2.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" != 0 ] && [ "$rc" != 124 ] && [ ! -f "$WORK/charlie-drop/d2.bin" ]; then
  ok "D2: without the daemon's link the same send delivers nothing (rc $rc: $(tail -1 "$WORK/d2.err" | cut -c1-80))"
else
  echo "-- d2.err --"; tail -10 "$WORK/d2.err"
  bad "D2: control send with reuse off (rc=$rc)"
fi

say "D3: no link to the target, server down"
kill "$ALPHA_PID" 2>/dev/null
for _ in $(seq 1 20); do kill -0 "$ALPHA_PID" 2>/dev/null || break; sleep 0.25; done
sleep 2
head -c 100000 /dev/urandom >"$WORK/d3.bin"
as_node bravo timeout 90 "$BIN" --server "$SERVER" send "$WORK/d3.bin" --to alpha \
  >"$WORK/d3.out" 2>"$WORK/d3.err" </dev/null
rc=$?
echo "## rc=$rc"
# Exit 6 is Unreachable (cli/src/exit_codes.rs): "member, the daemon holds no link".
# The 7 this asserted before predates that table; the assertion keeps its strength
# (refused, and nothing landed).
if [ "$rc" = 6 ] && [ ! -f "$WORK/Adrop/d3.bin" ]; then
  ok "D3: with no link to the target the send still fails with exit 6 (unreachable)"
else
  echo "-- d3.err --"; tail -10 "$WORK/d3.err"
  bad "D3: send to an unlinked sibling with the server down (rc=$rc)"
fi

say "setup: restart with direct QUIC off (relayed link)"
stop_siblings
start_backend
: >"$WORK/up-bravo.log"; : >"$WORK/up-charlie.log"
start_sibling bravo TUNLION_DIRECT=0
start_sibling charlie TUNLION_DIRECT=0
linked || fixture_die "setup: bravo and charlie never linked without direct QUIC"
sleep 3

say "R1: fleet send over a relayed daemon link, server down"
server_down
head -c 1000000 /dev/urandom >"$WORK/r1.bin"
as_node bravo env TUNLION_DIRECT=0 timeout 90 "$BIN" --server "$SERVER" -v send "$WORK/r1.bin" --to charlie --json \
  >"$WORK/r1.json" 2>"$WORK/r1.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 0 ] && landed charlie r1.bin "$WORK/r1.bin" \
   && grep -q "riding the local daemon's warm link to 'charlie'" "$WORK/r1.err" \
   && json_ok "$WORK/r1.json" "$(sha "$WORK/r1.bin")"; then
  ok "R1: server down, the fleet send rode the daemon's relayed link (rc 0, byte-exact)"
else
  echo "-- r1.json --"; cat "$WORK/r1.json"; echo "-- r1.err --"; tail -30 "$WORK/r1.err"
  echo "-- up-bravo.log --"; grep -iE "warm-send|fleet-rendezvous" "$WORK/up-bravo.log" | tail -10
  bad "R1: fleet send over a relayed link with the server down (rc=$rc)"
fi

say "R2: server up, ordinary send"
start_backend
sleep 3
head -c 500000 /dev/urandom >"$WORK/r2.bin"
as_node bravo timeout 90 "$BIN" --server "$SERVER" send "$WORK/r2.bin" --to charlie \
  >"$WORK/r2.out" 2>"$WORK/r2.err" </dev/null
rc=$?
echo "## rc=$rc"
if [ "$rc" = 0 ] && landed charlie r2.bin "$WORK/r2.bin"; then
  ok "R2: with the server up the fleet send delivers (rc 0, byte-exact)"
else
  echo "-- r2.err --"; tail -20 "$WORK/r2.err"
  bad "R2: fleet send with the server up (rc=$rc)"
fi

stop_siblings
echo
echo "logs: $WORK"
echo "fleet-send-serverless gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
[ "$FAIL" = 0 ]
