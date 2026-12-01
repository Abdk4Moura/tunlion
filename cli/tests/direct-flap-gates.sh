#!/usr/bin/env bash
# #892: a device whose direct QUIC path keeps dying soon after setup is moved
# to WebRTC for a cooldown, and comes back to direct only through the upgrade
# prober's verify window. Hermetic, fixture port 8192 ONLY. Needs the
# `--features test-hooks` binary.
#
#   TUNLION_BIN=/path/to/tunlion ./direct-flap-gates.sh
#
# The field shape (dovm's log, 2026-12-01): direct QUIC to the owner's Mac on a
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
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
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
cleanup() {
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

DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB" "$WORK/Adrop" "$WORK/Bdrop"
SECRET=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '[{"name":"boxb","secret":"%s"}]\n' "$SECRET" > "$DA/devices.json"
printf '[{"name":"boxa","secret":"%s"}]\n' "$SECRET" > "$DB/devices.json"
env TUNLION_CONFIG_DIR="$DA" "$BIN" set auto-warm on >"$WORK/set.log" 2>&1 || true
env TUNLION_CONFIG_DIR="$DB" "$BIN" set auto-warm on >>"$WORK/set.log" 2>&1 || true

# Every daemon line gets a wall-clock stamp, so the gate can measure the
# cooldown and the verify window from the log itself.
cat >"$WORK/stamp.py" <<'PY'
import sys, time
for line in sys.stdin:
    sys.stdout.write(f"{time.time():.3f} {line}")
    sys.stdout.flush()
PY
start_daemon() {  # $1 config dir, $2 name, $3 drop dir, $4 log
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$1" TUNLION_NAME="$2" \
    TUNLION_TEST_DIRECT_DIE_AFTER_MS=$DIE_AFTER_MS \
    TUNLION_TEST_DIRECT_DIE_UNTIL_MS=$DIE_UNTIL_MS \
    TUNLION_DIRECT_COOLDOWN_MS=$COOLDOWN_MS \
    TUNLION_TRANSPORTS=direct,relay \
    "$BIN" up --dir "$3" --server "$SERVER" 2>&1 | python3 -u "$WORK/stamp.py" >"$4" &
  pids+=($!)
}
start_daemon "$DB" boxb "$WORK/Bdrop" "$WORK/upB.log"
start_daemon "$DA" boxa "$WORK/Adrop" "$WORK/upA.log"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  for p in $(pgrep -f "$BIN up --dir $WORK" 2>/dev/null); do pids+=("$p"); done
  [ -S "$DA/control.sock" ] && [ -S "$DB/control.sock" ] && break
  sleep 0.5
done

# A's links to boxb, sampled every 0.5 s: "<epoch> <direct-flags>".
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
            links = [l for l in json.loads(buf.decode() or "{}").get("links", [])
                     if l.get("name", "").lower() == "boxb"]
            flags = ",".join("d" if l.get("direct") else "w" for l in links) or "-"
        except Exception:
            pass
        out.write(f"{time.time():.3f} {flags}\n")
        out.flush()
        time.sleep(0.5)
PY
WINDOW_SECS=150
python3 "$WORK/links.py" "$DA/control.sock" "$WORK/linksA.txt" "$WINDOW_SECS" &
PL=$!
pids+=($PL)
say "flapping direct for ${DIE_UNTIL_MS} ms, cooldown ${COOLDOWN_MS} ms; watching ${WINDOW_SECS}s"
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

# --- F1: one strike, then the cooldown on the second ---------------------------
T_COOL=$(first_at "$A" "DIRECT-COOLDOWN peer=.* level=1 ")
strikes_before=0
if [ -n "$T_COOL" ]; then
  strikes_before=$(awk -v t="$T_COOL" '$1 <= t && /direct-flap strike/' "$A" | wc -l)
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
samples_in=$(awk -v s="$T_COOL" -v e="$T_END" '$1 >= s + 2 && $1 < e - 1' "$WORK/linksA.txt" | wc -l)
if [ "$T_COOL" != "0" ] && [ "$samples_in" -ge 40 ] && [ "$direct_in" -eq 0 ]; then
  ok "F3 no-direct: $samples_in samples inside the cooldown, none with a direct link to boxb"
else
  bad "F3 no-direct: $direct_in of $samples_in samples inside the cooldown had a direct link to boxb"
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
sys.exit(0 if ver >= end - 1 and held >= verify else 1)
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

echo
echo "==========================================="
echo "direct-flap gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
