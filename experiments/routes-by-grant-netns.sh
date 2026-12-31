#!/usr/bin/env bash
# Subnet routes and exit nodes authorized by grant alone, end to end, on ONE
# host in network namespaces. Needs root (namespaces, a bridge, iptables, and
# a kernel TUN per device). Nothing is set on the router: a grant signed on a
# third device (the owner) is the whole of it.
#
#   [rbg-ownr] owner, signs every grant (recovery phrase: rank 3)
#   [rbg-rtr]  router: on 192.168.77.0/24 (rbg-rl) and the "internet"
#              198.51.100.0/24 (rbg-ri, its default route)
#   [rbg-rcv]  receiver: no default route, so nothing behind the router is
#              reachable without the overlay
#   [rbg-lan]  192.168.77.5, an HTTP host that never runs tunlion
#   [rbg-inet] 198.51.100.20, the "internet": answers with the address it sees
#   the three tunlion namespaces meet on bridge tlbr (10.77.0.0/24), where the
#   host runs the signaling fixture (10.77.0.1).
#
# Steps (each with its negative control first):
#   1. receiver cannot reach 192.168.77.5
#   2. owner grants `rcv route:192.168.77.0/24 --on rtr`: router carries it,
#      receiver reaches the LAN host, which sees the router's address (SNAT)
#   3. owner revokes the grant: the router stops, the receiver cannot reach it
#   4. receiver cannot reach 198.51.100.20; an exit grant signed with the
#      rank-1 owner key is refused
#   5. owner grants `rcv route:0.0.0.0/0 --on rtr` with the phrase (rank 3):
#      the receiver's internet traffic leaves through the router (the far end
#      sees 198.51.100.2), and `status` names the exit node
#   6. receiver sets `exit-node none`: unreachable again; `--unset`: back
#
# Inputs are pinned: the binary is copied before anything runs (a shared
# target dir once swapped a rig binary mid-run), WANT_SHA checks it, and every
# address, port and name is fixed below. Everything this makes is removed on
# exit, the ufw-bypass rule on tlbr included (build-1's ufw drops INPUT from
# the bridge, so the signaling fixture is unreachable without it). KEEP=1
# leaves it all for inspection.
#
#   sudo TUNLION_BIN=/path/to/tunlion WANT_SHA=<sha256> \
#        TUNLION_TEST_PY=/path/to/venv/bin/python experiments/routes-by-grant-netns.sh
#
# Exit codes: 0 every check passed, 1 a check failed, 2 the rig could not be
# set up (no result: a broken precondition is not a product defect).
set -uo pipefail

SRC_BIN=${TUNLION_BIN:?set TUNLION_BIN to the tunlion binary under test}
WANT_SHA=${WANT_SHA:-}
PY=${TUNLION_TEST_PY:-python3}
REPO=$(cd "$(dirname "$0")/.." && pwd)
W=/var/tmp/rbg-e2e
PORT=8391
SERVER="http://10.77.0.1:$PORT"
LAN_URL="http://192.168.77.5:18080/"
INET_URL="http://198.51.100.20:18090/"
FAIL=0
PASS=0

say()  { printf '\n=== %s\n' "$*"; }
ok()   { printf '  PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
bad()  { printf '  FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
die()  { printf '  SETUP %s\n' "$*"; exit 2; }

[ "$(id -u)" = 0 ] || die "needs root"
for t in ip iptables script curl sha256sum; do command -v "$t" >/dev/null || die "needs $t"; done

NSES="rbg-ownr rbg-rtr rbg-rcv rbg-lan rbg-inet"

# Kill this rig's processes by executable path: a config dir is an env var
# and never appears in a command line.
kill_rig() {
  for p in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    case "$(readlink /proc/$p/exe 2>/dev/null)" in "$W/bin/tunlion") kill "$p" 2>/dev/null ;; esac
  done
  [ -f "$W/pids" ] && kill $(cat "$W/pids") 2>/dev/null
  return 0
}

cleanup() {
  say "cleanup"
  kill_rig
  sleep 1
  for ns in $NSES; do ip netns del "$ns" 2>/dev/null; rm -rf "/etc/netns/$ns"; done
  for l in rbgownr-h rbgrtr-h rbgrcv-h tlbr; do ip link del "$l" 2>/dev/null; done
  iptables -D INPUT -i tlbr -j ACCEPT 2>/dev/null
  iptables -D FORWARD -i tlbr -o tlbr -j ACCEPT 2>/dev/null
  echo "  namespaces, links and rules removed"
}
[ "${KEEP:-0}" = 1 ] || trap cleanup EXIT
cleanup >/dev/null 2>&1

rm -rf "$W"; mkdir -p "$W/bin"
cp "$SRC_BIN" "$W/bin/tunlion" || die "cannot copy $SRC_BIN"
GOT_SHA=$(sha256sum "$W/bin/tunlion" | cut -d' ' -f1)
[ -z "$WANT_SHA" ] || [ "$GOT_SHA" = "$WANT_SHA" ] || die "binary sha $GOT_SHA, want $WANT_SHA"
say "binary $("$W/bin/tunlion" --version) sha ${GOT_SHA:0:16}"

# --- the network --------------------------------------------------------------
say "1. namespaces"
ip link add tlbr type bridge && ip addr add 10.77.0.1/24 dev tlbr && ip link set tlbr up || die "bridge"
iptables -I INPUT 1 -i tlbr -j ACCEPT
iptables -I FORWARD 1 -i tlbr -o tlbr -j ACCEPT
for ns in $NSES; do
  ip netns add "$ns" || die "netns $ns"
  ip netns exec "$ns" ip link set lo up
  # A device's /etc/hosts and resolv.conf stay inside its namespace.
  mkdir -p "/etc/netns/$ns"; printf '127.0.0.1 localhost\n' >"/etc/netns/$ns/hosts"; : >"/etc/netns/$ns/resolv.conf"
done
octet=11
for d in ownr rtr rcv; do
  ip link add "rbg${d}-h" type veth peer name "rbg${d}-n" && ip link set "rbg${d}-n" netns "rbg-$d" || die "veth $d"
  ip link set "rbg${d}-h" master tlbr && ip link set "rbg${d}-h" up
  ip netns exec "rbg-$d" ip addr add "10.77.0.$octet/24" dev "rbg${d}-n"
  ip netns exec "rbg-$d" ip link set "rbg${d}-n" up
  octet=$((octet + 1))
done
# The router's LAN and its uplink.
ip link add rbg-rl type veth peer name rbg-ll
ip link set rbg-rl netns rbg-rtr; ip link set rbg-ll netns rbg-lan
ip netns exec rbg-rtr ip addr add 192.168.77.1/24 dev rbg-rl; ip netns exec rbg-rtr ip link set rbg-rl up
ip netns exec rbg-lan ip addr add 192.168.77.5/24 dev rbg-ll; ip netns exec rbg-lan ip link set rbg-ll up
ip link add rbg-ri type veth peer name rbg-ii
ip link set rbg-ri netns rbg-rtr; ip link set rbg-ii netns rbg-inet
ip netns exec rbg-rtr ip addr add 198.51.100.2/24 dev rbg-ri; ip netns exec rbg-rtr ip link set rbg-ri up
ip netns exec rbg-inet ip addr add 198.51.100.20/24 dev rbg-ii; ip netns exec rbg-inet ip link set rbg-ii up
ip netns exec rbg-rtr ip route add default via 198.51.100.20
# The LAN host has no route back to the overlay: only SNAT makes replies work.
ip netns exec rbg-rcv ping -c1 -W2 10.77.0.12 >/dev/null || die "receiver cannot reach the router on tlbr"

# Two HTTP answerers that say which address they see.
serve() {  # ns port word
  ip netns exec "$1" "$PY" -c "
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = ('$3 ' + self.client_address[0] + '\n').encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(('0.0.0.0', $2), H).serve_forever()
" >/dev/null 2>&1 &
  echo $! >>"$W/pids"
}
serve rbg-lan 18080 LAN_OK
serve rbg-inet 18090 INET_OK
sleep 1
grep -q LAN_OK <<<"$(ip netns exec rbg-rtr curl -s --max-time 3 "$LAN_URL")" || die "the LAN host does not answer the router"

# Signaling fixture on the bridge.
(cd "$REPO/backend" && exec env PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25 "$PY" app.py) >"$W/backend.log" 2>&1 &
echo $! >>"$W/pids"
for _ in $(seq 1 40); do ip netns exec rbg-rcv curl -fsS --max-time 1 "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
ip netns exec rbg-rcv curl -fsS --max-time 2 "$SERVER/api/health" >/dev/null || die "signaling fixture not reachable from a namespace (see $W/backend.log)"
ok "network up: three devices on tlbr, a LAN behind the router, an internet behind it"

# --- the devices --------------------------------------------------------------
# One wrapper runs the binary in the namespace its config dir names, with a
# home of its own, and no system bus: a root daemon in a namespace must not
# register names with the host's systemd-resolved.
cat >"$W/tl" <<EOF
#!/bin/bash
d=\${TUNLION_CONFIG_DIR:?}
exec ip netns exec "rbg-\$(basename "\$d")" env HOME="\$d/home" XDG_CONFIG_HOME="\$d/home/.config" XDG_DATA_HOME="\$d/home/.local/share" \\
  DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent \\
  TUNLION_AUTO_PROXY=0 "$W/bin/tunlion" "\$@"
EOF
chmod +x "$W/tl"
T() { local d=$1; shift; TUNLION_CONFIG_DIR="$W/$d" "$W/tl" "$@"; }
for d in ownr rtr rcv; do mkdir -p "$W/$d/home"; done

say "2. owner, and two devices enrolled by the pairing ceremony"
T ownr setup --posture files --primary-device --name ownr --phrase-out "$W/ownr.rec.txt" --yes >"$W/setup.log" 2>&1 || die "owner setup (see $W/setup.log)"
for d in ownr rtr rcv; do
  [ "$d" = ownr ] || T "$d" set name "$d" >/dev/null 2>&1
  T "$d" set stun none >/dev/null 2>&1
done
up() { T "$1" --server "$SERVER" up --dir "$W/$1-drop" >"$W/up-$1.log" 2>&1 & echo $! >>"$W/pids"; }
up ownr
sleep 2
BIN="$W/tl" WORK="$W"
# shellcheck source=cli/tests/lib/ceremony.sh
source "$REPO/cli/tests/lib/ceremony.sh"
for d in rtr rcv; do
  own_device_by_code "$W/ownr" "$W/$d" "enrol-$d" || die "$d did not become one of the owner's devices (see $W/enrol-$d.*.log)"
done
up rtr; up rcv
ok "owner ownr; rtr and rcv enrolled; three daemons up"

# Waits on a condition, bounded: true once it holds.
until_true() {  # seconds command...
  local end=$((SECONDS + $1)); shift
  while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 1; done
  return 1
}
rcv_get() { ip netns exec rbg-rcv curl -s --max-time 3 "$1" 2>/dev/null; }
lan_ok()   { grep -q "LAN_OK" <<<"$(rcv_get "$LAN_URL")"; }
lan_gone() { ! lan_ok; }
inet_ok()  { grep -q "INET_OK 198.51.100.2" <<<"$(rcv_get "$INET_URL")"; }
inet_gone() { ! grep -q INET_OK <<<"$(rcv_get "$INET_URL")"; }
confirm() { T ownr pending confirm --phrase-file - --yes <"$W/ownr.rec.txt" >>"$W/owner-proof.log" 2>&1; }
queued()  { local rc=0; T ownr "$@" >>"$W/owner-proof.log" 2>&1 || rc=$?; [ "$rc" = 17 ]; }
rtr_says() { grep -q "$1" "$W/up-rtr.log"; }

# Discovery: the owner sees what the router says it is on, and that it can
# forward. A fact, not authority: nothing below installs until a grant.
facts() { T ownr devices --json 2>/dev/null | "$PY" -c "
import json,sys
d=json.load(sys.stdin)['data']['devices']
r=[x for x in d if x.get('name')=='rtr']
sys.exit(0 if r and r[0].get('forwards') and any(n['cidr']=='192.168.77.0/24' for n in r[0].get('networks',[])) else 1)"; }
until_true 90 facts && ok "the owner sees rtr forwards and is on 192.168.77.0/24 (rbg-rl)" || bad "rtr's networks never reached the owner"
T ownr devices --json >"$W/owner-devices.json" 2>&1

# The interactive flows at a real terminal (tmux), saved for review: the pick
# list on the owner, and the review of a grant for a network the router is not
# on. Evidence only; the checks below do not depend on them.
CAP="$W/captures"; mkdir -p "$CAP"
capture() {  # name, device, then keys to send after the command, "--", command...
  local name=$1 dev=$2; shift 2
  local keys=(); while [ "$1" != "--" ]; do keys+=("$1"); shift; done; shift
  tmux kill-session -t rbg 2>/dev/null
  tmux new-session -d -s rbg -x 120 -y 36 "env TUNLION_CONFIG_DIR=$W/$dev $W/tl $*; sleep 20"
  sleep 4
  for k in "${keys[@]}"; do tmux send-keys -t rbg "$k"; sleep 2; done
  tmux capture-pane -p -t rbg >"$CAP/$name.txt"
  tmux kill-session -t rbg 2>/dev/null
}
if command -v tmux >/dev/null; then
  capture grant-pick-who ownr -- grant
  capture grant-pick-what ownr -- grant rcv
  capture grant-review-not-on-network ownr -- grant rcv route:10.99.0.0/16 --on rtr
  echo "  captures in $CAP"
fi

# --- 1-3: a LAN, granted then revoked -------------------------------------------
say "3. subnet route by grant"
lan_ok && bad "the receiver reached the LAN before any grant" || ok "negative control: no grant, LAN unreachable"
queued grant rcv route:192.168.77.0/24 --on rtr && confirm || bad "the owner could not sign the LAN grant (see $W/owner-proof.log)"
until_true 90 rtr_says "carrying 192.168.77.0/24" && ok "the router serves the granted prefix (its log: carrying 192.168.77.0/24)" || bad "the router never started carrying 192.168.77.0/24"
until_true 90 lan_ok && ok "the receiver reaches 192.168.77.5 through the router" || bad "the receiver never reached the LAN host"
seen=$(rcv_get "$LAN_URL"); echo "  LAN host saw: $seen"
case "$seen" in *"192.168.77.1"*) ok "SNAT: the LAN host saw the router's address" ;; *) bad "the LAN host did not see the router's address" ;; esac
NAME=$(T ownr grants --json 2>/dev/null | "$PY" -c "
import json,sys
print(next(g['name'] for g in json.load(sys.stdin)['grants'] if '192.168.77.0/24' in g['summary'] and g['counts']))" 2>/dev/null)
[ -n "$NAME" ] || bad "no counting grant for 192.168.77.0/24 in the owner's grants"
queued revoke "$NAME" && confirm || bad "the owner could not sign the revoke"
until_true 90 rtr_says "no longer carrying 192.168.77.0/24" && ok "the router stopped serving it after the revoke" || bad "the router kept carrying 192.168.77.0/24"
until_true 60 lan_gone && ok "the receiver cannot reach the LAN after the revoke" || bad "the LAN stayed reachable after the revoke"

# --- 4-6: an exit node ------------------------------------------------------------
say "4. exit node by grant"
inet_gone && ok "negative control: no exit grant, 198.51.100.20 unreachable" || bad "the internet host was reachable before an exit grant"
rc=0; T ownr grant rcv route:0.0.0.0/0 --on rtr --primary-device --yes >"$W/rank1.log" 2>&1 || rc=$?
if [ "$rc" != 0 ] && [ "$rc" != 17 ] && grep -q '"count": *0' <<<"$(T ownr pending --json 2>/dev/null)"; then
  ok "an exit grant with the rank-1 owner key is refused, nothing signed or queued (exit $rc)"
else
  bad "an exit grant with the rank-1 owner key was signed or queued (exit $rc, see $W/rank1.log)"
fi
queued grant rcv route:0.0.0.0/0 --on rtr && confirm || bad "the owner could not sign the exit grant with the phrase"
until_true 90 inet_ok && ok "the receiver's internet traffic leaves through the router (the far end sees 198.51.100.2)" || bad "the exit route never carried traffic"
T rcv status >"$W/rcv-status.txt" 2>&1
command -v tmux >/dev/null && capture exit-node-menu rcv -- set exit-node
grep -q "exit node: rtr" "$W/rcv-status.txt" && ok "status: exit node: rtr" || bad "status does not name the exit node in use"

say "5. the receiver's own choice"
T rcv set exit-node none >"$W/exit-none.log" 2>&1
until_true 30 inet_gone && ok "exit-node none: the internet host is unreachable again" || bad "exit-node none left the exit route in place"
T rcv set exit-node --unset >"$W/exit-unset.log" 2>&1
until_true 30 inet_ok && ok "exit-node unset: the granted exit node is in use again" || bad "unsetting exit-node did not bring the exit node back"

say "result: $PASS passed, $FAIL failed (logs in $W)"
[ "$FAIL" = 0 ]
