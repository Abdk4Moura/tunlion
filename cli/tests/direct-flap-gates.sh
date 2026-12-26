#!/usr/bin/env bash
# #892, restated for the durable session (owner decisions 1 and 7): a device
# whose direct path keeps dying soon after it carries is ONE session whose
# direct path flaps underneath it. The session is paused while the path is
# down, never ended, never rebuilt and never moved to a WebRTC link, and it
# settles on the direct path once the path stays healthy. Hermetic, fixture
# port 8192 ONLY. Needs the `--features test-hooks` binary.
#
#   TUNLION_BIN=/path/to/tunlion ./direct-flap-gates.sh
#
# The field shape (dvps's log, 2026-12-01): direct QUIC to the owner's Mac on a
# mobile carrier came up, carried a few frames and died 22-33 s later, 37 times
# out of 51, and every re-dial chose direct again. On the link model each death
# ended the link and everything on it, and the answer was a flap cooldown on
# WebRTC; the link stack deletes that (b08bc8ce1): a path dying is a path
# event under the session. Here two paired daemons on loopback run with the
# path-flap hook:
#
#   TUNLION_TEST_DIRECT_PATH_FLAP_MS=4000   every direct path carries for 4 s,
#                                           then swallows everything for 4 s,
#                                           and so on (both ends)
#   TUNLION_TEST_DIRECT_DIE_UNTIL_MS=50000  ...until 50 s of uptime: the network
#                                           heals and the path holds
#   TUNLION_TRANSPORTS=direct,relay         no local discovery
#
# Gates (each line below is one PASS):
#   F1  one       while the path flaps, A holds one session to boxb: one link
#                 opened, none closed, no verdict Down (until B's restart)
#   F2  no-webrtc no WebRTC link toward boxb is ever built (design step 6)
#   F3  paused    while the path flaps (outside B's restart) nothing closes
#                 the session to boxb and no verdict reads it Down: paused,
#                 never gone (the presence listing leaves a paused session
#                 out, as `devices` reads it offline)
#   F4  settles   after the heal the session answers (verdict Up) within 15 s
#                 and stays Up: a healthy path is not thrashed
#   F5  holds     the session to boxb is direct for the last 20 s, with no
#                 verdict leaving Up in that time
#   F6  re-dial   B's daemon restarts inside the flapping (a new sid, no
#                 hook): A's session to the new B is one more session, not a
#                 WebRTC link, and it is direct at the end
#   N1  control   first, the same pair WITHOUT the hook, with B restarted
#                 twice: A back on its direct session each time, no WebRTC
#
# Every control-socket sample that fails is "err" and fails F3/N1; it is
# never read as "no link".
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
FLAP_MS=4000
DIE_UNTIL_MS=50000

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== direct-flap gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

pids=()
a_pid= b_pid=
a_log= b_log=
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
# $1 config dir, $2 name, $3 drop dir, $4 log, $5 "hook" to drop direct paths.
start_daemon() {
  local hook=()
  if [ "${5:-}" = hook ]; then
    hook=(TUNLION_TEST_DIRECT_PATH_FLAP_MS=$FLAP_MS TUNLION_TEST_DIRECT_DIE_UNTIL_MS=$DIE_UNTIL_MS)
  fi
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$1" TUNLION_NAME="$2" \
    "${hook[@]}" \
    TUNLION_TEST_ASSERT_EXIT_UNLOCKED=1 \
    TUNLION_TRANSPORTS=direct,relay \
    "$BIN" up --dir "$3" --server "$SERVER" > >(python3 -u "$WORK/stamp.py" >>"$4") 2>&1 &
  case "$2" in boxa) a_pid=$! a_log=$4 ;; boxb) b_pid=$! b_log=$4 ;; esac
  local i
  for i in $(seq 1 20); do
    [ -S "$1/control.sock" ] && break
    sleep 0.5
  done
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
    local lg; case "$1" in boxa) lg=$a_log ;; boxb) lg=$b_log ;; esac
    echo "  $1's log, last 40 lines:"; tail -40 "$lg" 2>&1 | cut -c1-240
    exit 1
  fi
}
# $1 = phase dir: two paired config dirs under it.
pair_dirs() {
  mkdir -p "$1/A" "$1/B" "$1/Adrop" "$1/Bdrop"
  # boxb is made a device of boxa's mesh by the pair ceremony, once: one mesh
  # has one owner, so boxa holds the owner key and boxb is a member (no grant is
  # needed for the link itself).
  access_identity "$1/A" boxa >"$1/pair.log" 2>&1 \
    && access_allow "$1/A" "$1/B" >>"$1/pair.log" 2>&1 \
    || { echo "setup: pairing in $1 failed"; tail -5 "$1/pair.log"; exit 2; }
}

# A's links to boxb (the link whose authenticated key is B's own key, read from
# B's config dir: a link is a device's by its key, never by the name it is
# listed under), sampled every 0.5 s: "<epoch> <direct-flags>", where a
# control-socket failure is "err" (and counts against the gate, never as "no
# direct link").
cat >"$WORK/links.py" <<'PY'
import json, socket, sys, time
sock_path, out_path, secs, b_dir = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
b_key = open(b_dir + "/overlay.ed25519", "rb").read()[-32:].hex()
end = time.time() + secs
seen = set()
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
                     if l.get("key") == b_key]
            flags = ",".join("d" if l.get("direct") else "w" for l in links) or "-"
        except Exception as e:
            flags = "err"
            # Why a sample failed, once per kind, for the gate's failure report.
            kind = type(e).__name__ + ": " + str(e)[:120]
            if kind not in seen:
                seen.add(kind)
                with open(out_path + ".errs", "a") as f:
                    f.write(f"{time.time():.3f} {kind}\n")
        out.write(f"{time.time():.3f} {flags}\n")
        out.flush()
        time.sleep(0.5)
PY

# ============================================================ negative control
say "negative control: no hook, B restarted twice"
N="$WORK/neg"; pair_dirs "$N"
start_daemon "$N/B" boxb "$N/Bdrop" "$N/upB.log"
start_daemon "$N/A" boxa "$N/Adrop" "$N/upA.log"
python3 "$WORK/links.py" "$N/A/control.sock" "$N/linksA.txt" 75 "$N/B" &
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
say "direct path flapping every ${FLAP_MS} ms for ${DIE_UNTIL_MS} ms; B restarts inside it"
pair_dirs "$WORK"
DA="$WORK/A"; DB="$WORK/B"
start_daemon "$DB" boxb "$WORK/Bdrop" "$WORK/upB.log" hook
T_START=$(date +%s.%N)
start_daemon "$DA" boxa "$WORK/Adrop" "$WORK/upA.log" hook
WINDOW_SECS=110
python3 "$WORK/links.py" "$DA/control.sock" "$WORK/linksA.txt" "$WINDOW_SECS" "$DB" &
PL=$!
pids+=($PL)
# Restart B (without the hook: a fresh process, a new sid) once A's side of
# the path has dropped three times, while it still flaps.
timeout 60 bash -c "tail -n +1 -F '$WORK/upA.log' 2>/dev/null | grep -m3 -F '[test] direct path down' >/dev/null"
# Taken before the stop: what B's stop ends on A belongs to the restart.
T_RESTART=$(date +%s.%N)
stop_daemon boxb
start_daemon "$DB" boxb "$WORK/Bdrop" "$WORK/upB.log"
wait "$PL"

A="$WORK/upA.log"
T_HEAL=$(python3 -c "print(f'{$T_START + $DIE_UNTIL_MS / 1000:.3f}')")
LAST=$(tail -1 "$WORK/linksA.txt" | cut -d' ' -f1)

# --- instrument present -------------------------------------------------------
flaps=$(grep -c '\[test\] direct path down' "$A" || true)
if [ "$flaps" -lt 2 ]; then
  tail -40 "$A"
  echo "REFUSED: the path-flap hook never fired (binary without --features test-hooks?)"
  exit 3
fi

# --- N1: the negative control ------------------------------------------------------
n_errs=$(awk '$2 == "err"' "$N/linksA.txt" | wc -l)
n_last=$(tail -1 "$N/linksA.txt" | cut -d' ' -f2)
n_restarts=$(grep -c 'tunlion up, [0-9][0-9]* known device' "$N/upB.log" || true)
n_webrtc=$(grep -cE 'link opened .*name="boxb".*route=webrtc' "$N/upA.log" || true)
if [ "$n_errs" -eq 0 ] && [ "$n_restarts" -eq 3 ] && [ "$n_webrtc" -eq 0 ] && printf '%s' "$n_last" | grep -q d; then
  ok "N1 control: without the hook, B restarted twice: A back on a direct session each time, no WebRTC link"
else
  bad "N1 control: sample errors $n_errs, B starts $n_restarts, WebRTC links $n_webrtc, last sample '$n_last'"
fi

# Lines of A's log about its link to boxb, by time window.
in_window() { awk -v s="$1" -v e="$2" '$1 >= s && $1 < e' "$A"; }

# --- F1: one session while the path flaps --------------------------------------
before=$(in_window 0 "$T_RESTART")
opened=$(printf '%s\n' "$before" | grep -cE 'link opened .*name="boxb"' || true)
closed=$(printf '%s\n' "$before" | grep -cE 'link closed .*name="boxb"' || true)
downs=$(printf '%s\n' "$before" | grep -cE 'link verdict .*-> Down .*name="boxb"' || true)
if [ "$opened" -eq 1 ] && [ "$closed" -eq 0 ] && [ "$downs" -eq 0 ]; then
  ok "F1 one: one session to boxb through $flaps path drops before B's restart, none closed, no verdict Down"
else
  printf '%s\n' "$before" | grep -E 'link (opened|closed|verdict).*"boxb"' | head -20
  bad "F1 one: links opened $opened, closed $closed, verdicts Down $downs before B's restart"
fi

# --- F2: never a WebRTC link -------------------------------------------------------
webrtc=$(grep -cE 'link opened .*name="boxb".*route=webrtc' "$A" || true)
w_samples=$(awk '$2 ~ /w/' "$WORK/linksA.txt" | wc -l)
if [ "$webrtc" -eq 0 ] && [ "$w_samples" -eq 0 ]; then
  ok "F2 no-webrtc: no WebRTC link toward boxb was ever built or listed"
else
  bad "F2 no-webrtc: WebRTC links opened $webrtc, samples listing one $w_samples"
fi

# --- F3: paused, never gone ---------------------------------------------------------
# The listing (list-warm) is presence: a session whose path is down is not
# answering now and is left out of it, as `devices` reads it offline. What
# decision 1 holds is the session itself: outside B's restart, while the path
# flaps, nothing closes it and no verdict reads it Down, and every listing
# sample is read (no control-socket error).
paused_ends=$(awk -v s="$T_START" -v h="$T_HEAL" -v r="$T_RESTART" '$1 >= s && $1 < h && !($1 >= r - 1 && $1 < r + 15) && /(link closed .*name="boxb"|link verdict .*-> Down .*name="boxb")/' "$A" | wc -l)
errs=$(awk '$2 == "err"' "$WORK/linksA.txt" | wc -l)
samples=$(awk -v s="$T_START" -v h="$T_HEAL" '$1 >= s && $1 < h' "$WORK/linksA.txt" | wc -l)
if [ "$samples" -ge 20 ] && [ "$paused_ends" -eq 0 ] && [ "$errs" -eq 0 ]; then
  ok "F3 paused: while the path flapped the session to boxb was never closed or read Down ($samples samples, no errors)"
else
  awk -v s="$T_START" -v h="$T_HEAL" '$1 >= s && $1 < h && /(link closed|-> Down).*"boxb"/' "$A" | head -5
  bad "F3 paused: session ends or Down verdicts while the path flapped $paused_ends, sample errors $errs, samples $samples"
fi

# --- F4: settles after the heal ------------------------------------------------------
T_UP=$(awk -v h="$T_HEAL" '$1 >= h && /link verdict .*-> Up .*name="boxb"/ {print $1; exit}' "$A")
LAST_UP=$(awk '/link verdict .*-> Up .*name="boxb"/ {t=$1} END {print t}' "$A")
LAST_ANY=$(awk '/link verdict .*name="boxb"/ {t=$1} END {print t}' "$A")
# Up already through the heal counts as settled at the heal.
state_at_heal=$(awk -v h="$T_HEAL" '$1 < h && /link verdict .*name="boxb"/ {v=$0} END {print v}' "$A" | grep -oE -- '-> [A-Za-z]+' | tail -1)
[ -z "$T_UP" ] && [ "$state_at_heal" = "-> Up" ] && T_UP=$T_HEAL
if [ -n "$T_UP" ] && python3 -c "import sys; sys.exit(0 if $T_UP - $T_HEAL <= 15 else 1)" && [ "$LAST_ANY" = "$LAST_UP" -o -z "$LAST_ANY" ]; then
  ok "F4 settles: the session answered $(python3 -c "print(round($T_UP - $T_HEAL, 1))") s after the heal and stayed Up"
else
  grep -E 'link verdict .*"boxb"' "$A" | tail -10
  bad "F4 settles: Up after the heal at '${T_UP:-never}' (heal $T_HEAL), last verdict change '$LAST_ANY', last Up '$LAST_UP'"
fi

# --- F5: the healed session holds ------------------------------------------------------
late=$(awk -v l="$LAST" '$1 >= l - 20' "$WORK/linksA.txt")
late_n=$(printf '%s\n' "$late" | grep -c . || true)
late_direct=$(printf '%s\n' "$late" | awk '$2 ~ /^d$/' | wc -l)
left_up=$(awk -v l="$LAST" '$1 >= l - 20 && /link verdict Up -> .*name="boxb"/' "$A" | wc -l)
if [ "$late_n" -ge 30 ] && [ "$late_direct" -eq "$late_n" ] && [ "$left_up" -eq 0 ]; then
  ok "F5 holds: one direct session to boxb for the last 20 s ($late_direct/$late_n samples), its verdict never left Up"
else
  bad "F5 holds: $late_direct/$late_n samples one direct session in the last 20 s, verdicts leaving Up $left_up"
fi

# --- F6: B's restart is a new session, never a WebRTC link -----------------------
after=$(in_window "$T_RESTART" 99999999999)
reopened=$(printf '%s\n' "$after" | grep -cE 'link opened .*name="boxb"' || true)
reweb=$(printf '%s\n' "$after" | grep -cE 'link opened .*name="boxb".*route=webrtc' || true)
end_direct=$(tail -1 "$WORK/linksA.txt" | cut -d' ' -f2)
if [ "$reopened" -ge 1 ] && [ "$reweb" -eq 0 ] && [ "$end_direct" = d ]; then
  ok "F6 re-dial: B restarted inside the flapping; A's session to the new B is direct, no WebRTC link"
else
  bad "F6 re-dial: links opened after the restart $reopened (WebRTC $reweb), last sample '$end_direct'"
fi

echo
echo "==========================================="
echo "direct-flap gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
