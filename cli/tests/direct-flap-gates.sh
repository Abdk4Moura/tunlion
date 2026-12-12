#!/usr/bin/env bash
# #892: a device whose direct QUIC path keeps dying soon after setup is moved
# to WebRTC for a cooldown, and comes back to direct only through the upgrade
# prober's verify window. Hermetic, fixture port 8192 ONLY. Needs the
# `--features test-hooks` binary.
#
#   TUNLION_BIN=/path/to/tunlion ./direct-flap-gates.sh
#
# The field shape (dvps's log, 2026-12-01): direct QUIC to the owner's Mac on a
# mobile carrier came up, carried a few frames and died to the 21 s idle timeout
# 22-33 s later, 37 times out of 51, and every re-dial chose direct again, while
# WebRTC to the same Mac held for 12+ minutes. Here two paired daemons on
# loopback run with the path-drop hook:
#
#   TUNLION_TEST_DIRECT_DIE_AFTER_MS=4000   every primary direct path is lost
#                                           4 s after it is born (both ends see
#                                           a lost path, as with the carrier NAT)
#   TUNLION_TEST_DIRECT_DIE_UNTIL_MS=50000  ...until 50 s of uptime: the network
#                                           heals, a later path holds
#   TUNLION_DIRECT_COOLDOWN_MS=45000        the first cooldown, shortened from
#                                           30 minutes so the gate can see it end
#   TUNLION_TRANSPORTS=direct,relay         no local discovery: on loopback the
#                                           LAN listener would add its own
#                                           direct links beside the ones under
#                                           test (LAN links are not counted)
#
# Gates (each line below is one PASS):
#   F1  strike    the first early death on A counts one strike and changes
#                 nothing; the SECOND puts boxb in a cooldown (level 1)
#   F2  webrtc    after the cooldown starts, A's next link to boxb is built on
#                 WebRTC (DIRECT-COOLDOWN-SKIP) and serves
#   F3  no-direct while the cooldown runs, no sample of A's links shows a direct
#                 link to boxb
#   F4  verify    A goes back to direct only through the upgrade prober: the
#                 cutover comes after the cooldown ended AND after the standby
#                 held the verify window (UPGRADE-VERIFY .. upgraded back)
#   F5  holds     the upgraded direct link to boxb is still the link 20 s later,
#                 and no second cooldown started
#   F6  re-dial   B's daemon restarts 8 s into the cooldown (a new sid): A's
#                 link to it is rebuilt on WebRTC, keeps its prober, and still
#                 returns to direct after the cooldown
#   N1  control   first, the same pair WITHOUT the drop hook, with B restarted
#                 twice inside the early window: no strike, no cooldown, and
#                 A back on direct (a restart is not a flapping path)
#
# Every control-socket sample that fails is "err" and fails F3/N1; it is
# never read as "no direct link".
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8192
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-direct-flap.XXXXXX")"
COOLDOWN_MS=45000
DIE_AFTER_MS=4000
DIE_UNTIL_MS=50000
VERIFY_MS=2500

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== direct-flap gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

pids=()
a_pid= b_pid=
cleanup() {
  for p in "$a_pid" "$b_pid"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  backend_stop "${BACKEND_PID:-}"
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --features test-hooks)"; exit 2; }
if uname -s | grep -qiE "mingw|msys|cygwin|windows"; then
  echo "SKIP: the gate reads the unix control socket"; exit 0
fi

for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

# Every daemon line gets a wall-clock stamp, so the gate can measure the
# cooldown and the verify window from the log itself.
cat >"$WORK/stamp.py" <<'PY'
import sys, time
for line in sys.stdin:
    sys.stdout.write(f"{time.time():.3f} {line}")
    sys.stdout.flush()
PY
# Control-socket readiness probe: exits 0 only when the daemon's loop has
# answered a list-warm request. A bound socket file is not enough: under
# load the loop can take seconds after the banner to process its first
# control request, and a sampler started on file existence alone records
# that startup wait as a sample error (observed on #1249: first sample
# timed out 5s after the banner, every later sample clean).
cat >"$WORK/ctl_ready.py" <<'PY'
import json, socket, sys
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect(sys.argv[1])
    s.sendall(b'{"op":"list-warm"}\n')
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    json.loads(buf.decode())
except Exception:
    sys.exit(1)
PY
# $1 config dir, $2 name, $3 drop dir, $4 log, $5 "hook" to drop direct paths.
start_daemon() {
  local hook=()
  if [ "${5:-}" = hook ]; then
    hook=(TUNLION_TEST_DIRECT_DIE_AFTER_MS=$DIE_AFTER_MS TUNLION_TEST_DIRECT_DIE_UNTIL_MS=$DIE_UNTIL_MS)
  fi
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$1" TUNLION_NAME="$2" \
    "${hook[@]}" \
    TUNLION_TEST_ASSERT_EXIT_UNLOCKED=1 \
    TUNLION_DIRECT_COOLDOWN_MS=$COOLDOWN_MS \
    TUNLION_TRANSPORTS=direct,relay \
    "$BIN" up --dir "$3" --server "$SERVER" > >(python3 -u "$WORK/stamp.py" >>"$4") 2>&1 &
  case "$2" in boxa) a_pid=$! ;; boxb) b_pid=$! ;; esac
  local i
  for i in $(seq 1 20); do
    [ -S "$1/control.sock" ] && break
    sleep 0.5
  done
  # Ready means answered, not merely bound (see ctl_ready.py above). The
  # sampler starts only after this, so its window contains no startup race.
  local ready=0
  for i in $(seq 1 60); do
    if python3 "$WORK/ctl_ready.py" "$1/control.sock" 2>/dev/null; then ready=1; break; fi
    sleep 0.5
  done
  [ "$ready" = 1 ] || { echo "daemon $2 never answered its control socket; log tail:"; tail -20 "$4"; exit 2; }
}
# Wait for the child, not for its argv to disappear. A dying thread-group
# leader can lose its cmdline before the rest of the process has exited.
stop_daemon() {
  local p rc=0
  case "$1" in boxa) p=$a_pid ;; boxb) p=$b_pid ;; esac
  kill -TERM "$p" 2>/dev/null || true
  wait "$p" || rc=$?
  case "$1" in boxa) a_pid= ;; boxb) b_pid= ;; esac
  if [ "$rc" -ne 143 ]; then
    echo "FAIL: $1 did not shut down cleanly (exit $rc); work: $WORK"
    exit 1
  fi
}
# $1 = phase dir: two paired config dirs under it.
pair_dirs() {
  mkdir -p "$1/A" "$1/B" "$1/Adrop" "$1/Bdrop"
  # Paired with a code, and each enrolled in the other's access store (a
  # known device on both ends; no grant is needed for the link itself).
  access_pair "$1/A" boxa "$1/B" boxb >"$1/pair.log" 2>&1 \
    && access_allow "$1/A" "$1/B" >>"$1/pair.log" 2>&1 \
    && access_allow "$1/B" "$1/A" >>"$1/pair.log" 2>&1 \
    || { echo "setup: pairing in $1 failed"; tail -5 "$1/pair.log"; exit 2; }
  env TUNLION_CONFIG_DIR="$1/A" "$BIN" set auto-warm on >>"$WORK/set.log" 2>&1 || true
  env TUNLION_CONFIG_DIR="$1/B" "$BIN" set auto-warm on >>"$WORK/set.log" 2>&1 || true
}

# A's links to boxb, sampled every 0.5 s: "<epoch> <direct-flags>", where a
# control-socket failure is "err" (and counts against the gate, never as "no
# direct link").
cat >"$WORK/links.py" <<'PY'
import json, socket, sys, time
sock_path, out_path, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
end = time.time() + secs
with open(out_path, "w") as out:
    while time.time() < end:
        flags = "err"
        try:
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
            links = [l for l in json.loads(buf.decode()).get("links", [])
                     if l.get("name", "").lower() == "boxb"]
            flags = ",".join("d" if l.get("direct") else "w" for l in links) or "-"
        except Exception:
            flags = "err"
        out.write(f"{time.time():.3f} {flags}\n")
        out.flush()
        time.sleep(0.5)
PY

# ============================================================ negative control
# Same pair, same binary, NO drop hook: the direct path holds, and B's daemon
# is restarted twice (SIGTERM, as an update or `down`/`up` does) inside the
# early-death window of A's link to it. None of that may count as a strike.
say "negative control: no drop hook, B restarted twice inside the early window"
N="$WORK/neg"; pair_dirs "$N"
start_daemon "$N/B" boxb "$N/Bdrop" "$N/upB.log"
start_daemon "$N/A" boxa "$N/Adrop" "$N/upA.log"
python3 "$WORK/links.py" "$N/A/control.sock" "$N/linksA.txt" 75 &
PN=$!; pids+=($PN)
direct_up() {  # wait (bounded) for a direct link on A's samples file $1
  local i
  for i in $(seq 1 40); do
    tail -1 "$1" 2>/dev/null | grep -q ' .*d' && return 0
    sleep 0.5
  done
  return 1
}
direct_up "$N/linksA.txt"; sleep 8
stop_daemon boxb; start_daemon "$N/B" boxb "$N/Bdrop" "$N/upB.log"
sleep 2; direct_up "$N/linksA.txt"; sleep 8
stop_daemon boxb; start_daemon "$N/B" boxb "$N/Bdrop" "$N/upB.log"
wait "$PN"
stop_daemon boxa; stop_daemon boxb

# ============================================================ the flapping path
say "flapping direct for ${DIE_UNTIL_MS} ms, cooldown ${COOLDOWN_MS} ms; B restarts inside the cooldown"
pair_dirs "$WORK"
DA="$WORK/A"; DB="$WORK/B"
start_daemon "$DB" boxb "$WORK/Bdrop" "$WORK/upB.log" hook
start_daemon "$DA" boxa "$WORK/Adrop" "$WORK/upA.log" hook
WINDOW_SECS=200
python3 "$WORK/links.py" "$DA/control.sock" "$WORK/linksA.txt" "$WINDOW_SECS" &
PL=$!
pids+=($PL)
# Restart B (without the hook: a fresh process, a new sid, no flap memory)
# 8 s into A's cooldown. A's link to the new sid must be built on WebRTC
# again, with its prober, and still come back to direct after the cooldown.
T_RESTART=""
for _ in $(seq 1 120); do
  if grep -q "DIRECT-COOLDOWN peer=.* level=1 " "$WORK/upA.log" 2>/dev/null; then
    sleep 8
    stop_daemon boxb
    T_RESTART=$(date +%s.%N)
    start_daemon "$DB" boxb "$WORK/Bdrop" "$WORK/upB.log"
    break
  fi
  sleep 0.5
done
wait "$PL"

first_at() { grep -m1 -E "$2" "$1" | cut -d' ' -f1; }
A="$WORK/upA.log"

# --- instrument present -------------------------------------------------------
drops=$(cat "$WORK/upA.log" "$WORK/upB.log" | grep -c '\[test\] direct path drop' || true)
if [ "$drops" -lt 1 ]; then
  tail -40 "$A"
  echo "REFUSED: the path-drop hook never fired (binary without --features test-hooks?)"
  exit 3
fi

# --- N1: the negative control ------------------------------------------------------
n_strikes=$(grep -cE "direct-flap strike|DIRECT-COOLDOWN" "$N/upA.log" || true)
n_errs=$(awk '$2 == "err"' "$N/linksA.txt" | wc -l)
n_last=$(tail -1 "$N/linksA.txt" | cut -d' ' -f2)
n_drops=$(cat "$N/upA.log" "$N/upB.log" | grep -c '\[test\] direct path drop' || true)
n_restarts=$(grep -c 'tunlion up, [0-9][0-9]* known device' "$N/upB.log" || true)
if [ "$n_strikes" -eq 0 ] && [ "$n_errs" -eq 0 ] && [ "$n_drops" -eq 0 ] && [ "$n_restarts" -eq 3 ] \
   && printf '%s' "$n_last" | grep -q d; then
  ok "N1 control: without the drop hook, B restarted twice inside the early window: no strike, no cooldown, A back on direct"
else
  grep -E "direct-flap|DIRECT-COOLDOWN" "$N/upA.log" | head -10
  bad "N1 control: strikes/cooldowns $n_strikes, sample errors $n_errs, hook drops $n_drops, B starts $n_restarts, last sample '$n_last'"
fi

# --- F1: one strike, then the cooldown on the second ---------------------------
# Each end is folded under every key of the device (petname and uid), so one
# death logs a line per key: count the petname key's.
T_COOL=$(first_at "$A" "DIRECT-COOLDOWN peer=.* level=1 ")
strikes_before=0
if [ -n "$T_COOL" ]; then
  strikes_before=$(awk -v t="$T_COOL" '$1 <= t && /direct-flap strike .*device=name:/' "$A" | wc -l)
fi
if [ -n "$T_COOL" ] && [ "$strikes_before" -eq 1 ]; then
  ok "F1 strike: one strike on the first early death, the cooldown on the second ($(grep -m1 'DIRECT-COOLDOWN peer' "$A" | cut -d' ' -f2-))"
else
  grep -E "direct-flap|DIRECT-COOLDOWN|idle-timed out|direct path drop" "$A" | head -20
  bad "F1 strike: cooldown line '${T_COOL:-absent}', strikes before it: $strikes_before (want exactly 1)"
fi
[ -n "$T_COOL" ] || T_COOL=0
T_END=$(python3 -c "print(f'{$T_COOL + $COOLDOWN_MS / 1000:.3f}')")

# --- F2: the next link is WebRTC, and it serves ----------------------------------
skip_seen=$(awk -v t="$T_COOL" '$1 >= t && /DIRECT-COOLDOWN-SKIP/' "$A" | wc -l)
webrtc_at=$(awk -v t="$T_COOL" -v e="$T_END" '$1 >= t && $1 < e && $2 ~ /w/ {print $1; exit}' "$WORK/linksA.txt")
if [ "$skip_seen" -ge 1 ] && [ -n "$webrtc_at" ]; then
  ok "F2 webrtc: after the cooldown started A built its link to boxb on WebRTC (serving at +$(python3 -c "print(round($webrtc_at - $T_COOL, 1))")s)"
else
  awk -v t="$T_COOL" '$1 >= t' "$WORK/linksA.txt" | head -20
  bad "F2 webrtc: DIRECT-COOLDOWN-SKIP lines: $skip_seen, first WebRTC sample inside the cooldown: '${webrtc_at:-none}'"
fi

# --- F3: no direct link while the cooldown runs ----------------------------------
# A link that was already up when the cooldown started is still being torn
# down for the first two seconds; judge from then to just before the end.
direct_in=$(awk -v s="$T_COOL" -v e="$T_END" '$1 >= s + 2 && $1 < e - 1 && $2 ~ /d/' "$WORK/linksA.txt" | wc -l)
errs_in=$(awk -v s="$T_COOL" -v e="$T_END" '$1 >= s + 2 && $1 < e - 1 && $2 == "err"' "$WORK/linksA.txt" | wc -l)
samples_in=$(awk -v s="$T_COOL" -v e="$T_END" '$1 >= s + 2 && $1 < e - 1' "$WORK/linksA.txt" | wc -l)
if [ "$T_COOL" != "0" ] && [ "$samples_in" -ge 40 ] && [ "$direct_in" -eq 0 ] && [ "$errs_in" -eq 0 ]; then
  ok "F3 no-direct: $samples_in samples inside the cooldown, none with a direct link to boxb, no control-socket error"
else
  bad "F3 no-direct: $direct_in of $samples_in samples inside the cooldown had a direct link to boxb, $errs_in control-socket errors"
fi

# --- F4: back to direct only after the cooldown, through the verify window ------
T_UP=$(awk -v t="$T_COOL" '$1 >= t && /upgraded back to a direct path/ {print $1; exit}' "$A")
T_VER=""
if [ -n "$T_UP" ]; then
  T_VER=$(awk -v u="$T_UP" '$1 <= u && /UPGRADE-VERIFY peer=/ {v=$1} END {print v}' "$A")
fi
if [ -n "$T_UP" ] && [ -n "$T_VER" ] && python3 - "$T_COOL" "$T_END" "$T_VER" "$T_UP" "$VERIFY_MS" <<'PY'
import sys
cool, end, ver, up, verify = map(float, sys.argv[1:])
held = (up - ver) * 1000
print(f"   cooldown {cool:.1f} -> {end:.1f}, verify window from {ver:.1f}, cutover {up:.1f} (held {held:.0f} ms)")
# Both times are the timestamps of two separate log lines, each written a
# little after the instant it names, so on a loaded runner the held time can
# read a few ms under the real window (a run read 2499 ms against 2500). The
# slack keeps the check on the property (the window was held, not skipped or
# cut to a fraction) without failing on log jitter.
slack = 250.0
sys.exit(0 if ver >= end - 1 and held >= verify - slack else 1)
PY
then
  ok "F4 verify: the cutover to direct came after the cooldown and after the standby held the ${VERIFY_MS} ms verify window"
else
  grep -E "UPGRADE|upgraded back|probing for a direct|didn't hold|DIRECT-COOLDOWN" "$A" | tail -20
  bad "F4 verify: cooldown end $T_END, verify window '${T_VER:-none}', cutover '${T_UP:-none}'"
fi

# --- F5: the healed direct link holds ---------------------------------------------
if [ -n "$T_UP" ]; then
  last=$(tail -1 "$WORK/linksA.txt" | cut -d' ' -f1)
  span=$(python3 -c "print(int($last - $T_UP))")
  late=$(awk -v u="$T_UP" '$1 >= u + 3' "$WORK/linksA.txt")
  late_n=$(printf '%s\n' "$late" | grep -c . || true)
  late_direct=$(printf '%s\n' "$late" | awk '$2 ~ /d/' | wc -l)
  recool=$(awk -v u="$T_UP" '$1 >= u && /DIRECT-COOLDOWN peer=/' "$A" | wc -l)
  if [ "$span" -ge 20 ] && [ "$late_n" -ge 30 ] && [ "$late_direct" -eq "$late_n" ] && [ "$recool" -eq 0 ]; then
    ok "F5 holds: the direct link to boxb held for ${span}s after the upgrade ($late_direct/$late_n samples), no second cooldown"
  else
    bad "F5 holds: ${span}s observed after the upgrade, $late_direct/$late_n samples direct, $recool new cooldowns"
  fi
else
  bad "F5 holds: never upgraded back to direct"
fi

# --- F6: a re-dial during the cooldown keeps WebRTC and its way back -----------
# B restarted inside the cooldown, so A's link to boxb was rebuilt for a NEW
# sid during it: that link must again be WebRTC, and the return to direct
# (F4) must come on it.
if [ -n "$T_RESTART" ] && [ -n "$T_UP" ]; then
  rebuilt=$(awk -v r="$T_RESTART" -v e="$T_END" '$1 > r + 1 && $1 < e && $2 ~ /w/ {print $1; exit}' "$WORK/linksA.txt")
  direct_after=$(awk -v r="$T_RESTART" -v e="$T_END" '$1 > r && $1 < e - 1 && $2 ~ /d/' "$WORK/linksA.txt" | wc -l)
  up_after=$(python3 -c "print(1 if $T_UP > $T_RESTART else 0)")
  if [ -n "$rebuilt" ] && [ "$direct_after" -eq 0 ] && [ "$up_after" = 1 ]; then
    ok "F6 re-dial: B restarted inside the cooldown, A rebuilt its link on WebRTC and still came back to direct after the cooldown"
  else
    bad "F6 re-dial: WebRTC after the restart at '${rebuilt:-never}', direct samples before the cooldown ended $direct_after, upgrade after the restart $up_after"
  fi
else
  bad "F6 re-dial: restart at '${T_RESTART:-never}', upgrade at '${T_UP:-never}'"
fi

echo
echo "==========================================="
echo "direct-flap gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
