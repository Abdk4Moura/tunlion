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
mkfifo "$WORK/mesh-ready" "$WORK/exit-ready"
PIDS=()
FAIL=0
EXIT_NS="tunlion-vpn-exit"
EXIT_VETH="vpnx0"
EXIT_TARGET="198.51.100.99"
pass() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }
wait_ready() {
    local name=$1 fifo=$2 log=$3 line
    if ! line="$(timeout 60 head -n 1 "$fifo")" || [ "$line" != "ready" ]; then
        echo "$name did not become ready"
        cat "$log" 2>/dev/null || true
        exit 1
    fi
}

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
    $SUDO iptables -D FORWARD -p tcp -d "$EXIT_TARGET" --dport 18082 -i tunlion0 -o "$EXIT_VETH" -j ACCEPT 2>/dev/null || true
    $SUDO iptables -D FORWARD -p tcp -s "$EXIT_TARGET" --sport 18082 -i "$EXIT_VETH" -o tunlion0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    $SUDO iptables -D FORWARD -p tcp -d "$EXIT_TARGET" --dport 18082 ! -i tunlion0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    $SUDO iptables -D OUTPUT -p tcp -d "$EXIT_TARGET" --dport 18082 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    for pid in $($SUDO ip netns pids "$EXIT_NS" 2>/dev/null); do $SUDO kill "$pid" 2>/dev/null || true; done
    $SUDO ip netns del "$EXIT_NS" 2>/dev/null || true
    $SUDO ip link del "$EXIT_VETH" 2>/dev/null || true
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

# Host peer: owner identity, exit node by grant, persistent receiver. The
# owner's grant is the whole of it: the host serves the exit routes a grant
# names it the router for (mesh::route::served_prefixes), and a device
# installs one only on that grant signed at rank 2 or more
# (mesh::route::decide_route). setup signs no route grant, so the owner
# grants both exit routes on this host with the recovery phrase (rank 3), for
# every device of the mesh, before the phone joins: the phone holds the grant
# from its first store, and with it the exit node is in use.
[ -e /dev/net/tun ] || { $SUDO mkdir -p /dev/net; $SUDO mknod /dev/net/tun c 10 200 2>/dev/null || $SUDO modprobe tun; }
H set route-snat true >/dev/null
H setup --posture files --primary-device --name desktop-vpn \
    --phrase-out "$WORK/recovery.txt" --yes >/dev/null
# Unattended, `grant` queues the change (exit 17) and `pending confirm`
# signs the queue with the phrase; the owner key file (rank 1) cannot.
for exit_prefix in 0.0.0.0/0 ::/0; do
    grant_rc=0
    H grant @all "route:$exit_prefix" >>"$WORK/grant-exit.log" 2>&1 || grant_rc=$?
    if [ "$grant_rc" != 17 ]; then
        echo "owner could not queue the exit route grant $exit_prefix (exit $grant_rc, want 17: queued)"
        cat "$WORK/grant-exit.log"
        exit 1
    fi
done
if ! $SUDO cat "$WORK/recovery.txt" | H pending confirm --phrase-file - --yes >>"$WORK/grant-exit.log" 2>&1; then
    echo "owner could not sign the exit route grants with the phrase"
    cat "$WORK/grant-exit.log"
    exit 1
fi
H up --detach >/dev/null
host_l3_ready() {
    python3 - "$RESULTS/vpn-host-status.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        status = json.load(f)
except Exception:
    raise SystemExit(1)
l3 = status.get("l3") if isinstance(status, dict) else None
if not isinstance(l3, dict) or l3.get("state") != "ready" or l3.get("mode") != "kernel":
    raise SystemExit(1)
PY
}
for _ in $(seq 1 60); do
    H status --json > "$RESULTS/vpn-host-status.json" 2> "$WORK/host-status.err" || true
    host_l3_ready && break
    sleep 1
done
if ! host_l3_ready; then
    echo "host kernel L3 did not become ready: status needs l3.state=ready and l3.mode=kernel"
    cat "$WORK/host-status.err" 2>/dev/null || true
    cat "$RESULTS/vpn-host-status.json" 2>/dev/null || true
    echo
    exit 1
fi

PHONE_NAME="phone-vpn"
# Pair by spoken code. A code for the owner's own device enrols the phone in
# the mesh: the host answers the owner's "Add it?" question in its PTY.
# The words are fixed: a trailing group of digits in them changes the code's
# shape (one or two digits stay in the words, three to five are dropped), and
# the code is read from the host's join link, not guessed from its shape.
WORD="amber otter"
# The pairing driver holds this FIFO open until it has the code, so the read
# below ends on that event: one line with the code, or end of file when add
# ended without one.
mkfifo "$WORK/pair-code"
$SUDO env TUNLION_CONFIG_DIR="$WORK/host" TUNLION_SERVER=http://127.0.0.1:8188 \
    python3 "$ROOT/android/acceptance/vpn_pair.py" --bin "$BIN" --config-dir "$WORK/host" \
    --word "$WORD" --code-out "$WORK/pair-code" --log "$WORK/pair.log" >/dev/null 2>"$WORK/pair.err" &
PIDS+=("$!")
PAIR_CODE="$(timeout 60 head -n 1 "$WORK/pair-code" | tr -d '\r\n')" || true
if [ -z "$PAIR_CODE" ]; then
    echo "host made no pairing code"
    cat "$WORK/pair.err" 2>/dev/null
    $SUDO cat "$WORK/pair.log" 2>/dev/null | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'
    exit 1
fi
echo "::add-mask::$PAIR_CODE"

# Two local HTTP services: one on the mesh overlay only (host exposes it),
# and one on a separate LAN behind the host, reachable only when the phone
# routes traffic through the chosen exit node. A network namespace and veth
# make the exit target a real forwarding destination, not one of the host's
# own interface addresses (which the overlay gate refuses as unroutable).
echo "TUNLION_MESH_OK" > "$WORK/www_mesh/index.html"
echo "TUNLION_EXIT_OK" > "$WORK/www_exit/index.html"
python3 "$ROOT/android/acceptance/vpn_http.py" --bind 127.0.0.1 --port 18080 --directory "$WORK/www_mesh" --ready "$WORK/mesh-ready" >"$WORK/mesh-http.log" 2>&1 &
PIDS+=("$!")
wait_ready "mesh HTTP target" "$WORK/mesh-ready" "$WORK/mesh-http.log"
$SUDO sysctl -qw net.ipv4.ip_forward=1
$SUDO ip netns add "$EXIT_NS"
$SUDO ip link add "$EXIT_VETH" type veth peer name vpnx1
$SUDO ip link set vpnx1 netns "$EXIT_NS"
$SUDO ip addr add 198.51.100.1/24 dev "$EXIT_VETH"
$SUDO ip link set "$EXIT_VETH" up
$SUDO ip netns exec "$EXIT_NS" ip link set lo up
$SUDO ip netns exec "$EXIT_NS" ip addr add "$EXIT_TARGET/24" dev vpnx1
$SUDO ip netns exec "$EXIT_NS" ip link set vpnx1 up
$SUDO ip netns exec "$EXIT_NS" ip route add default via 198.51.100.1
$SUDO iptables -I FORWARD 1 -p tcp -d "$EXIT_TARGET" --dport 18082 -i tunlion0 -o "$EXIT_VETH" -j ACCEPT
$SUDO iptables -I FORWARD 2 -p tcp -s "$EXIT_TARGET" --sport 18082 -i "$EXIT_VETH" -o tunlion0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
$SUDO iptables -I FORWARD 3 -p tcp -d "$EXIT_TARGET" --dport 18082 ! -i tunlion0 -j REJECT --reject-with tcp-reset
$SUDO iptables -I OUTPUT 1 -p tcp -d "$EXIT_TARGET" --dport 18082 -j REJECT --reject-with tcp-reset
$SUDO ip netns exec "$EXIT_NS" python3 "$ROOT/android/acceptance/vpn_http.py" --bind "$EXIT_TARGET" --port 18082 --directory "$WORK/www_exit" --ready "$WORK/exit-ready" >"$WORK/exit-http.log" 2>&1 &
wait_ready "exit HTTP target" "$WORK/exit-ready" "$WORK/exit-http.log"

# Fresh installs: an existing identity/config would poison the join.
adb uninstall com.tunlion.android >/dev/null 2>&1 || true
adb uninstall com.tunlion.probe >/dev/null 2>&1 || true
adb install -r "$APP_APK" >/dev/null
adb install -r "$TEST_APK" >/dev/null
adb install -r "$PROBE_APK" >/dev/null
adb install -r "$PROBE_TEST_APK" >/dev/null
# The VPN consent dialog is the person's one-time grant; this automation
# grants that consent for the app before the test turns the VPN on.
adb shell appops set com.tunlion.android ACTIVATE_VPN allow

coproc CTRL { exec python3 -u "$ROOT/android/acceptance/vpn_control.py" 19090; }
CTRL_PID=$!
read -r -t 30 -u "${CTRL[0]}" _listen || { echo "control server failed to listen"; exit 1; }

adb shell am instrument -w \
    -e class com.tunlion.android.VpnAcceptanceTest \
    -e code "$PAIR_CODE" \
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
for field in ("devices", "exitNodes"):
    m = re.search(field + r"=([^ ]*)", line)
    names = [n for n in m.group(1).split(",") if n] if m else []
    if names:
        print(names[0])
        break
PY
)"
[ -n "$HOST_NAME" ] || HOST_NAME="desktop-vpn"
echo "host name visible to the phone: $HOST_NAME"

# Wait for the host daemon to record the phone, then expose the mesh service.
for _ in $(seq 1 60); do
    grep -q "$PHONE_NAME" <<<"$(H devices --json 2>/dev/null)" && break
    sleep 0.5
done
H expose 18081 --to 127.0.0.1:18080 --peer "$PHONE_NAME" >/dev/null
pass "host exposed a local port to the phone on the overlay"

grep -q "Available for inbox transfers" <<<"$(adb shell dumpsys notification --noredact 2>/dev/null)" \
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
        -e address "$EXIT_TARGET" -e port 18082 -e expect TUNLION_EXIT_OK \
        com.tunlion.probe.test/androidx.test.runner.AndroidJUnitRunner
}
# The grant means in use: with the owner's exit grant the phone's internet
# traffic leaves through the host from the start, no choice needed.
granted_probe() {
    for _ in $(seq 1 30); do
        run_exit_probe > "$RESULTS/vpn-probe-exit-granted.txt" 2>&1 && grep -F "OK (1 test)" "$RESULTS/vpn-probe-exit-granted.txt" >/dev/null && return 0
        sleep 2
    done
    return 1
}
granted_probe \
    && pass "the granted exit node carried traffic from the start" \
    || bad "the granted exit node was not in use"

# None on the phone turns it off: the exit-only destination is unreachable.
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

# Naming the granted router again brings it back.
printf 'exit_on:%s\n' "$HOST_NAME" >&"${CTRL[1]}"
read -r -t 60 -u "${CTRL[0]}" EXIT_ON_LINE || { echo "exit_on timed out"; cat "$RESULTS/vpn-app.txt"; exit 1; }
echo "$EXIT_ON_LINE"
case "$EXIT_ON_LINE" in *"exit_on:true"*) pass "core selected the exit node and the VPN applied the default routes" ;; *) bad "core did not apply the exit node" ;; esac
run_exit_probe | tee "$RESULTS/vpn-probe-exit-on.txt"
grep -F "OK (1 test)" "$RESULTS/vpn-probe-exit-on.txt" >/dev/null \
    && pass "traffic left through the exit node while it was enabled" \
    || bad "exit-node traffic did not leave through the chosen host"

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
