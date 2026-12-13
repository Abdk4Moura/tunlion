#!/usr/bin/env bash
# Self-tests for scripts/ci-worker-liveness.sh. Run directly:
#   bash scripts/test_ci_worker_liveness.sh
#
# Cases: a busy-but-alive daemon (pidfile + accepting control socket,
# spinning a CPU) passes ci_daemon_live; killing it fails within one
# ci_serve_until interval; a live pid with no control socket fails.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$TMP"
}
trap cleanup EXIT

export HOME="$TMP/home"
export WORK="$TMP/work"
export TUNLION_BIN="${TUNLION_BIN:-/bin/true}"
mkdir -p "$HOME/.config/tunlion" "$WORK"
# shellcheck source=scripts/ci-worker-liveness.sh
source "$ROOT/scripts/ci-worker-liveness.sh"

fail=0
expect() { # expect <name> <0=pass-expected|1=fail-expected> <actual-rc>
  if [ "$2" -eq 0 ] && [ "$3" -eq 0 ]; then echo "ok: $1";
  elif [ "$2" -eq 1 ] && [ "$3" -ne 0 ]; then echo "ok: $1";
  else echo "FAIL: $1 (wanted rc=$2, got $3)"; fail=1; fi
}

SOCK="$HOME/.config/tunlion/control.sock"
PIDFILE="$HOME/.config/tunlion/up.pid"

# Dummy daemon: bind the control socket, write the pidfile (pid only,
# first line), then busy-spin. A connect completes via the listen
# backlog even while the process never accepts, mirroring a daemon
# saturated by a cargo build.
python3 - "$SOCK" "$PIDFILE" <<'PY' &
import socket, sys, time
sock_path, pid_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(5)
with open(pid_path, "w") as f:
    f.write(f"{__import__('os').getpid()}\n")
end = time.time() + 120
while time.time() < end:
    pass
PY
DAEMON=$!
PIDS+=("$DAEMON")

# Wait (bounded) for the dummy to publish pidfile + socket.
for _ in $(seq 1 50); do
  [ -f "$PIDFILE" ] && [ -S "$SOCK" ] && break
  sleep 0.1
done

ci_daemon_live; expect "busy-but-alive daemon passes" 0 $?

kill "$DAEMON" 2>/dev/null
wait "$DAEMON" 2>/dev/null

ci_daemon_live; expect "killed daemon fails" 1 $?

# ci_serve_until must notice within one interval: interval 1s, one
# failure allowed, so a dead daemon ends the lease in about a second.
t0=$(date +%s)
ci_serve_until $(( $(date +%s) + 30 )) 1 1 2>/dev/null
rc=$?
elapsed=$(( $(date +%s) - t0 ))
if [ "$rc" -eq 7 ] && [ "$elapsed" -le 4 ]; then
  echo "ok: killed daemon detected within one interval (${elapsed}s)"
else
  echo "FAIL: ci_serve_until on killed daemon rc=$rc after ${elapsed}s (want 7 within 4s)"
  fail=1
fi

# A live pid with no control socket must fail (socket accept is required).
sleep 30 &
SLEEPER=$!
PIDS+=("$SLEEPER")
printf '%s\n' "$SLEEPER" > "$PIDFILE"
rm -f "$SOCK"
ci_daemon_live; expect "live pid without control socket fails" 1 $?
kill "$SLEEPER" 2>/dev/null

# No pidfile at all must fail.
rm -f "$PIDFILE"
ci_daemon_live; expect "missing pidfile fails" 1 $?

if [ "$fail" -ne 0 ]; then
  echo "test_ci_worker_liveness: FAILED"
  exit 1
fi
echo "test_ci_worker_liveness: all cases pass"
