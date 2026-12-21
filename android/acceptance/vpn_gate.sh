#!/usr/bin/env bash
# Emulator end-to-end VPN gate: pair the app with a CLI host, verify
# system-wide mesh resolution and reachability from a second app context, and
# confirm exit-node traffic leaves through the chosen host only while enabled.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${TUNLION_BIN:-$ROOT/target/release/tunlion}"
APP_APK="${APP_APK:-$ROOT/app-apk/app-debug.apk}"
TEST_APK="${TEST_APK:-$ROOT/test-apk/app-debug-androidTest.apk}"
PROBE_APK="${PROBE_APK:-$ROOT/probe-apk/probe-debug.apk}"
PROBE_TEST_APK="${PROBE_TEST_APK:-$ROOT/probe-test-apk/probe-debug-androidTest.apk}"
WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/tunlion-vpn-gate.XXXXXX")"
RESULTS="$ROOT/android/acceptance/results"
mkdir -p "$RESULTS" "$WORK/host" "$WORK/www_mesh" "$WORK/www_exit"
PIDS=()
FAIL=0
pass() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }

have_root() { [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; }
if [ "$(id -u)" = 0 ]; then SUDO=""; elif sudo -n true 2>/dev/null; then SUDO="sudo"; else SUDO=""; fi
require_root() { [ -n "$SUDO" ] || [ "$(id -u)" = 0 ] || { echo "vpn gate needs root or passwordless sudo for the host exit node"; exit 2; }; }
require_root

H() { $SUDO env TUNLION_CONFIG_DIR="$WORK/host" TUNLION_NONINTERACTIVE=1 TUNLION_SERVER=http://127.0.0.1:8188 TUNLION_LOG=debug "$BIN" "$@"; }
cleanup() {
    local rc=$?
    adb logcat -d -v threadtime > "$RESULTS/vpn-logcat.txt" 2>/dev/null || true
    for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    kill "${CTRL_PID:-}" 2>/dev/null || true
    $SUDO env TUNLION_CONFIG_DIR="$WORK/host" TUNLION_NONINTERACTIVE=1 TUNLION_SERVER=http://127.0.0.1:8188 "$BIN" down >/dev/null 2>&1 || true
    $SUDO iptables -D INPUT -p tcp --dport 18082 ! -i tunlion0 -j DROP 2>/dev/null || true
    $SUDO ip addr del 198.51.100.99/32 dev lo 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT
adb wait-for-device

# Signaling fixture on the host (same shape as the other Android emulator jobs).
(cd "$ROOT/backend"; exec timeout -k 5 900 env PORT=8188 FIL_ASYNC_MODE=eventlet \
    FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 \
    FIL_PING_INTERVAL=25 python3 app.py >"$WORK/backend.log" 2>&1) &
PIDS+=("$!")
for _ in $(seq 1 60); do
    curl --connect-timeout 1 --max-time 2 -fsS http://127.0.0.1:8188/api/health >/dev/null 2>&1 && break
    sleep 0.5
done
curl --connect-timeout 1 --max-time 2 -fsS http://127.0.0.1:8188/api/health >/dev/null || { echo "signaling fixture did not become healthy"; exit 1; }

# Host peer: owner identity, default-route advertisement, persistent receiver.
H setup --posture files --primary-device --name desktop-vpn \
    --phrase-out "$WORK/recovery.txt" --yes >/dev/null
H set advertise-routes '0.0.0.0/0,::/0' >/dev/null
H set route-snat true >/dev/null
H up --detach >/dev/null
for _ in $(seq 1 60); do
    H status --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d.get("data",{}).get("l3",{}).get("state") in ("ready", None)' 2>/dev/null && break
    sleep 1
done
H status --json > "$RESULTS/vpn-host-status.json" 2>/dev/null || true

PHONE_NAME="phone-vpn"
rm -f "$WORK/inv.txt"
H add --for "$PHONE_NAME" --allow transfer --allow 'route:0.0.0.0/0' --allow 'route:::/0' \
    --expires 1h --out "$WORK/inv.txt" --yes >/dev/null
[ -s "$WORK/inv.txt" ] || { echo "host made no invitation"; exit 1; }
INVITE_B64="$($SUDO cat "$WORK/inv.txt" | base64 -w0)"

# Two local HTTP services: one on the mesh overlay only (host exposes it),
# one on an address the gate firewall only admits when it arrives on tunlion0.
echo "TUNLION_MESH_OK" > "$WORK/www_mesh/index.html"
echo "TUNLION_EXIT_OK" > "$WORK/www_exit/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$WORK/www_mesh" >"$WORK/mesh-http.log" 2>&1 &
PIDS+=("$!")
$SUDO ip addr add 198.51.100.99/32 dev lo 2>/dev/null || true
$SUDO iptables -I INPUT 1 -p tcp --dport 18082 ! -i tunlion0 -j DROP
python3 -m http.server 18082 --bind 198.51.100.99 --directory "$WORK/www_exit" >"$WORK/exit-http.log" 2>&1 &
PIDS+=("$!")
sleep 1

# Fresh installs: an existing identity/config would poison the join.
adb uninstall com.tunlion.android >/dev/null 2>&1 || true
adb uninstall com.tunlion.probe >/dev/null 2>&1 || true
adb install -r "$APP_APK" >/dev/null
adb install -r "$TEST_APK" >/dev/null
adb install -r "$PROBE_APK" >/dev/null
adb install -r "$PROBE_TEST_APK" >/dev/null

coproc CTRL { exec python3 -u "$ROOT/android/acceptance/vpn_control.py" 19090; }
CTRL_PID=$!
read -r -t 30 -u "${CTRL[0]}" _listen || { echo "control server failed to listen"; exit 1; }

adb shell am instrument -w \
    -e class com.tunlion.android.VpnAcceptanceTest \
    -e inviteBase64 "$INVITE_B64" \
    -e server http://10.0.2.2:8188 \
    -e controlPort 19090 \
    -e phoneName "$PHONE_NAME" \
    com.tunlion.android.test/androidx.test.runner.AndroidJUnitRunner >"$RESULTS/vpn-app.txt" 2>&1 &
APP_TEST_PID=$!
PIDS+=("$APP_TEST_PID")

read -r -t 240 -u "${CTRL[0]}" READY_LINE || { echo "app did not start its VPN and contact the gate"; cat "$RESULTS/vpn-app.txt"; exit 1; }
echo "$READY_LINE"
pass "app joined the CLI host by code, obtained VPN consent and started its VPN"
HOST_NAME="$(python3 - "$READY_LINE" <<'PY'
import re, sys
line = sys.argv[1]
m = re.search(r'devices=([^ ]*)', line)
names = [n for n in m.group(1).split(',') if n] if m else []
print(names[0] if names else "desktop-vpn")
PY
)"
[ -n "$HOST_NAME" ] || HOST_NAME="desktop-vpn"
echo "host name visible to the phone: $HOST_NAME"

# Wait for the host daemon to record the phone, then expose the mesh service.
for _ in $(seq 1 60); do
    H devices --json 2>/dev/null | grep -q "$PHONE_NAME" && break
    sleep 0.5
done
H expose 18081 --to 127.0.0.1:18080 --peer "$PHONE_NAME" >/dev/null
pass "host exposed a local port to the phone on the overlay"

adb shell dumpsys notification --noredact 2>/dev/null | grep -q "Available for inbox transfers" \
    && pass "persistent availability notification is shown while on" \
    || bad "no persistent notification while the VPN is on"

# Resolve and reach the host from ANOTHER app context (com.tunlion.probe).
adb shell am instrument -w \
    -e class com.tunlion.probe.OverlayProbeTest#resolveHostByNameAndReachItOverTheOverlay \
    -e host "$HOST_NAME" -e port 18081 -e expect TUNLION_MESH_OK -e public example.com \
    com.tunlion.probe.test/androidx.test.runner.AndroidJUnitRunner | tee "$RESULTS/vpn-probe-mesh.txt"
grep -F "OK (1 test)" "$RESULTS/vpn-probe-mesh.txt" >/dev/null \
    && pass "another app resolved the host by name and reached it over the overlay" \
    || bad "another app could not resolve/reach the host over the overlay"

run_exit_probe() {
    adb shell am instrument -w \
        -e class com.tunlion.probe.OverlayProbeTest#exitTrafficReachesTheExitNodeOnlyAddress \
        -e address 198.51.100.99 -e port 18082 -e expect TUNLION_EXIT_OK \
        com.tunlion.probe.test/androidx.test.runner.AndroidJUnitRunner
}
# Negative control: without an exit node the default route is absent, so the
# exit-only destination is unreachable from the phone.
run_exit_probe > "$RESULTS/vpn-probe-exit-before.txt" 2>&1 || true
if grep -F "OK (1 test)" "$RESULTS/vpn-probe-exit-before.txt" >/dev/null; then
    bad "exit-only destination was reachable before an exit node was chosen"
else
    pass "negative control: exit-only destination unreachable without an exit node"
fi

printf 'exit_on:%s\n' "$HOST_NAME" >&"${CTRL[1]}"
read -r -t 60 -u "${CTRL[0]}" EXIT_ON_LINE || { echo "exit_on timed out"; cat "$RESULTS/vpn-app.txt"; exit 1; }
echo "$EXIT_ON_LINE"
case "$EXIT_ON_LINE" in *"exit_on:true"*) pass "core selected the exit node and the VPN applied the default routes" ;; *) bad "core did not apply the exit node" ;; esac

run_exit_probe | tee "$RESULTS/vpn-probe-exit-on.txt"
grep -F "OK (1 test)" "$RESULTS/vpn-probe-exit-on.txt" >/dev/null \
    && pass "traffic left through the exit node while it was enabled" \
    || bad "exit-node traffic did not leave through the chosen host"

printf 'exit_off\n' >&"${CTRL[1]}"
read -r -t 60 -u "${CTRL[0]}" EXIT_OFF_LINE || { echo "exit_off timed out"; exit 1; }
echo "$EXIT_OFF_LINE"
case "$EXIT_OFF_LINE" in *"exit_off:true"*) pass "core turned the exit node off" ;; *) bad "core did not turn the exit node off" ;; esac
run_exit_probe > "$RESULTS/vpn-probe-exit-off.txt" 2>&1 || true
if grep -F "OK (1 test)" "$RESULTS/vpn-probe-exit-off.txt" >/dev/null; then
    bad "exit-only destination remained reachable after turning the exit node off"
else
    pass "negative control: turning the exit node off removed the default routes"
fi

printf 'stop\n' >&"${CTRL[1]}"
read -r -t 60 -u "${CTRL[0]}" STOP_LINE || { echo "stop timed out"; exit 1; }
echo "$STOP_LINE"
wait "$APP_TEST_PID" || true
grep -F "OK (1 test)" "$RESULTS/vpn-app.txt" >/dev/null \
    && pass "app VPN acceptance finished cleanly" \
    || bad "app VPN acceptance failed"
git -C "$ROOT" rev-parse HEAD > "$RESULTS/SOURCE_HEAD"
echo "VPN GATE RESULT: $([ "$FAIL" = 0 ] && echo PASS || echo FAIL)"
exit "$FAIL"
