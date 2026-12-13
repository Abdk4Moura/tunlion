#!/usr/bin/env bash
# Liveness probes for a bounded ci-dogfood worker lease.
#
# ci-dogfood.yml fetches this file from the SAME commit it runs (gh api,
# ?ref=$GITHUB_SHA) and sources it. Keeping the probe here rather than inline in
# YAML means the gate suite executes the exact code the workflow executes.
#
# Contract:
#   TUNLION_BIN              the tunlion binary under test (required)
#   CI_WORKER_PROBE_TIMEOUT  per-probe wall-clock bound in seconds (default 5)
#   CI_WORKER_STOP_FILE      a caller-created STOP file ends the lease cleanly
#   CI_WORKER_DAEMON_LOG     daemon log to print on the abnormal path
#
# The probe is about PROCESS HEALTH, not connectivity or status work:
#   - the daemon pid from the pidfile is alive (kill -0), and
#   - its control socket accepts a connection.
# A full `status --json` read is deliberately NOT the probe: on a box
# saturated by a cargo build it can time out while the daemon is
# perfectly alive, which used to tear down healthy leases (the lease
# declared its own daemon gone at 22:32Z). A live daemon whose signaling
# link is degraded still passes. That is a network condition the mesh
# retries; it must not tear down an idle lease.
# Each invocation is bounded, so "three consecutive failures" has a bound.
set -uo pipefail

ci_probe_timeout() { printf '%s\n' "${CI_WORKER_PROBE_TIMEOUT:-5}"; }

ci_config_dir() {
  printf '%s\n' "${TUNLION_CONFIG_DIR:-$HOME/.config/tunlion}"
}

# 0 only when the daemon process is alive and its control socket accepts
# a connection. Connect-only: no request is sent, so no daemon work (link
# reads, reachability, status assembly) is triggered by the probe itself.
ci_daemon_live() {
  local pidfile="${CI_WORKER_PIDFILE:-$(ci_config_dir)/up.pid}"
  local sock="${CI_WORKER_CONTROL_SOCKET:-$(ci_config_dir)/control.sock}"
  local pid
  [ -f "$pidfile" ] || return 1
  pid="$(head -n 1 "$pidfile" 2>/dev/null | tr -d ' \t\r')"
  case "$pid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$pid" 2>/dev/null || return 1
  [ -S "$sock" ] || return 1
  python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1)
try:
    s.connect(sys.argv[1])
except OSError:
    sys.exit(1)
' "$sock" 2>/dev/null
}

# Wait up to $1 seconds for a just-started daemon to answer. Returns 0 on live,
# 7 on timeout. The loop is bounded by the caller's deadline plus at most one
# probe timeout.
ci_require_daemon() {
  local deadline=$(( $(date +%s) + ${1:-60} ))
  while :; do
    ci_daemon_live && return 0
    (( $(date +%s) >= deadline )) && return 7
    sleep 1
  done
}

# Serve an idle lease until $1 (epoch seconds). Returns:
#   0  STOP file or deadline reached
#   7  $3 consecutive status probes failed (default 3)
# A single transient failure is retried after $2 seconds (default 10), so a
# healthy but busy box is not torn down by one failed probe.
ci_serve_until() {
  local end="$1" interval="${2:-10}" max_fail="${3:-3}"
  local stop="${CI_WORKER_STOP_FILE:-${WORK:?WORK or CI_WORKER_STOP_FILE is required}/STOP}"
  local fails=0
  while :; do
    [ ! -f "$stop" ] || return 0
    (( $(date +%s) < end )) || return 0
    if ci_daemon_live; then
      fails=0
    else
      fails=$((fails + 1))
      printf 'worker daemon probe failed (%s/%s)\n' "$fails" "$max_fail" >&2
      (( fails < max_fail )) || return 7
    fi
    sleep "$interval"
  done
}

# Evidence for the abnormal path. The worker is an ephemeral GitHub runner, so
# this output is the only surviving copy of the daemon's last words.
ci_worker_diagnostics() {
  local bin="${TUNLION_BIN:-tunlion}"
  printf '\n== worker diagnostics ==\n'
  printf -- '-- status --json --\n'
  if command -v timeout >/dev/null 2>&1; then
    timeout "$(ci_probe_timeout)" "$bin" status --json 2>&1 || printf 'status rc=%s\n' "$?"
  else
    "$bin" status --json 2>&1 || printf 'status rc=%s\n' "$?"
  fi
  printf -- '-- daemon log tail --\n'
  tail -n 120 "${CI_WORKER_DAEMON_LOG:-$HOME/.config/tunlion/daemon.log}" 2>/dev/null \
    || printf '(no daemon log at %s)\n' "${CI_WORKER_DAEMON_LOG:-$HOME/.config/tunlion/daemon.log}"
  printf -- '-- memory --\n'
  free -m 2>/dev/null || true
  cat /proc/pressure/memory 2>/dev/null || true
}
