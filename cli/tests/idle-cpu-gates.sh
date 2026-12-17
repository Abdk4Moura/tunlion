#!/usr/bin/env bash
# An idle daemon is idle. Two paired daemons on loopback, linked and left
# alone (nobody polls them), may not spend more than a few percent of a core
# between them. Hermetic, fixture port 8198 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./idle-cpu-gates.sh   (the `--features test-hooks` binary: TUNLION_NAME)
#
# The field shape (dovm, 2026-12-17): `tunlion up` had used 12 h of CPU in 20 h
# with two tokio workers spinning in userspace and a silent log, and spawned
# `ip` about 2.5 times a second. The slow terminal link was that daemon.
#
# Gates:
#   I1  idle    after the link is up and settled, the CPU time (user + system)
#               each daemon uses over a 20 s window is under the budget
#   I2  polled  the same while a client asks A for its links (`list-warm`, what
#               `devices`, the tray and the window do) 2.5 times a second: a
#               status read is cheap, it does not run programs or rebuild state
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8198
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-idle-cpu.XXXXXX")"
SETTLE_SECS=15
WINDOW_SECS=20
# Percent of one core per daemon. A debug build of a daemon doing nothing
# uses about 5; the dovm spin (a release build) was about 60.
BUDGET_PCT=25

PASS=0; FAIL=0; FAILED=""
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

a_pid= b_pid=
cleanup() {
  for p in "$a_pid" "$b_pid"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  backend_stop "${BACKEND_PID:-}"
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build)"; exit 2; }
if ! [ -r /proc/self/stat ]; then
  echo "SKIP: the gate reads /proc"; exit 0
fi

# Never kill what is on the port: it is not ours to stop.
if ss -tln 2>/dev/null | grep -q ":$PORT "; then
  echo "setup: port $PORT is in use by another process; refusing to start"; exit 2
fi
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

# $1 config dir, $2 name, $3 drop dir, $4 log.
start_daemon() {
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$1" TUNLION_NAME="$2" TUNLION_TRANSPORTS=direct,relay \
    "$BIN" up --dir "$3" --server "$SERVER" >"$4" 2>&1 &
  case "$2" in boxa) a_pid=$! ;; boxb) b_pid=$! ;; esac
  local i
  for i in $(seq 1 20); do [ -S "$1/control.sock" ] && break; sleep 0.5; done
}

# Cumulative CPU ticks (utime + stime, all threads) of a process.
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }

mkdir -p "$WORK/A" "$WORK/B" "$WORK/Adrop" "$WORK/Bdrop"
access_identity "$WORK/A" boxa >"$WORK/pair.log" 2>&1 \
  && access_allow "$WORK/A" "$WORK/B" >>"$WORK/pair.log" 2>&1 \
  || { echo "setup: pairing failed"; tail -5 "$WORK/pair.log"; exit 2; }
start_daemon "$WORK/B" boxb "$WORK/Bdrop" "$WORK/upB.log"
start_daemon "$WORK/A" boxa "$WORK/Adrop" "$WORK/upA.log"

# Wait (bounded) until A's link to boxb is Up (the daemon's own verdict line),
# then leave both alone.
linked=0
for _ in $(seq 1 60); do
  if grep -q 'link verdict .* -> Up .*name="boxb"' "$WORK/upA.log" 2>/dev/null; then linked=1; break; fi
  sleep 1
done
[ "$linked" = 1 ] || { echo "setup: A's link to boxb never came Up"; tail -20 "$WORK/upA.log"; exit 2; }
sleep "$SETTLE_SECS"

hz=$(getconf CLK_TCK)
a0=$(cpu_ticks "$a_pid"); b0=$(cpu_ticks "$b_pid"); t0=$(date +%s.%N)
sleep "$WINDOW_SECS"
a1=$(cpu_ticks "$a_pid"); b1=$(cpu_ticks "$b_pid"); t1=$(date +%s.%N)
pct() { python3 -c "print(round(($2 - $1) / $hz / ($4 - $3) * 100, 1))" "$1" "$2" "$3" "$4"; }
pa=$(pct "$a0" "$a1" "$t0" "$t1"); pb=$(pct "$b0" "$b1" "$t0" "$t1")
echo "## idle for ${WINDOW_SECS}s after ${SETTLE_SECS}s settled: boxa ${pa}% of a core, boxb ${pb}% (budget ${BUDGET_PCT}%)"
if python3 -c "import sys; sys.exit(0 if max($pa, $pb) < $BUDGET_PCT else 1)"; then
  ok "I1 idle: boxa ${pa}% and boxb ${pb}% of a core over ${WINDOW_SECS}s, under ${BUDGET_PCT}%"
else
  grep -c "" "$WORK/upA.log" "$WORK/upB.log"
  bad "I1 idle: boxa ${pa}% and boxb ${pb}% of a core over ${WINDOW_SECS}s, budget ${BUDGET_PCT}%"
fi

# I2: a client polling the control socket, as the owner's tools do.
cat >"$WORK/poll.py" <<'PY'
import socket, sys, time
sock_path, secs = sys.argv[1], float(sys.argv[2])
end = time.time() + secs
n = 0
while time.time() < end:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    s.sendall(b'{"op":"list-warm"}\n')
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    n += 1
    time.sleep(0.4)
print(n)
PY
a0=$(cpu_ticks "$a_pid"); t0=$(date +%s.%N)
polls=$(python3 "$WORK/poll.py" "$WORK/A/control.sock" "$WINDOW_SECS")
a1=$(cpu_ticks "$a_pid"); t1=$(date +%s.%N)
pp=$(pct "$a0" "$a1" "$t0" "$t1")
echo "## polled ${polls} times in ${WINDOW_SECS}s: boxa ${pp}% of a core (budget ${BUDGET_PCT}%)"
if python3 -c "import sys; sys.exit(0 if $pp < $BUDGET_PCT else 1)"; then
  ok "I2 polled: boxa ${pp}% of a core over ${WINDOW_SECS}s of ${polls} link reads, under ${BUDGET_PCT}%"
else
  bad "I2 polled: boxa ${pp}% of a core over ${WINDOW_SECS}s of ${polls} link reads, budget ${BUDGET_PCT}%"
fi

echo
echo "idle-cpu gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
