#!/usr/bin/env bash
# L3 overlay throughput between two mesh members, per congestion controller.
# A measurement, not a gate: it prints Mbit/s and the controller's evidence.
#
#   sudo TUNLION_BIN=/path/to/tunlion TUNLION_TEST_VENV=/path/to/python \
#        CC=cubic|bbr|newreno RTT_MS=0|20 ./l3-throughput.sh
#   (a `--features test-hooks` binary: TUNLION_TEST_QUIC_CC picks the
#   controller of the direct link; the binary decides stock or patched BBR)
#
# Topology as cli/tests/slow-link-gates.sh (direct variant): backend and the
# owner in the script's own namespace (the hub, 10.77.0.1), member m1 in
# namespace m1 (10.77.1.2), m2 in m2 (10.77.2.2), the hub forwarding between
# them. Forwarded member-to-member packets get netem delay RTT_MS/2 on each
# veth egress (no rate limit, no jitter). Both members run kernel L3 (the
# default tun-addr auto, root in their namespace); iperf3 runs m1 -> m2 over
# m2's v4 overlay address for DURATION seconds, then the reverse.
#
# Needs root, iperf3, tc netem. Touches nothing outside its namespaces and
# $WORK. Exit 0 measured, 2 setup failed, 3 refused (the stream did not ride
# the overlay).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(cd "$HERE/../../cli" && pwd)"
if [ -z "${L3_TPUT_INSIDE:-}" ]; then
  [ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
  for t in tc ip iptables unshare iperf3; do command -v "$t" >/dev/null || { echo "SKIP: needs $t"; exit 0; }; done
  exec env L3_TPUT_INSIDE=1 unshare --net --mount --propagation private "$0" "$@"
fi
mount -t tmpfs none /etc/ssh 2>/dev/null || { echo "setup: could not cover /etc/ssh"; exit 2; }
mkdir -p /run/netns
mount -t tmpfs none /run/netns || { echo "setup: could not cover /run/netns"; exit 2; }
modprobe -a dummy veth sch_netem tun 2>/dev/null

BIN="${TUNLION_BIN:-$CLI_DIR/../target/release/tunlion}"
PORT=8198
SERVER="http://10.77.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/l3-tput.XXXXXX")"
export HOME="$WORK/home"; mkdir -p "$HOME"
DA="$WORK/owner"
CC=${CC:-cubic}
RTT_MS=${RTT_MS:-0}
DURATION=${DURATION:-15}
# shellcheck source=../../cli/tests/lib/fixture.sh
source "$CLI_DIR/tests/lib/fixture.sh"
trap fixture_cleanup EXIT
wait_line() { grep -qE "$2" < <(timeout "$3" tail -n +1 -F "$1" 2>/dev/null); }
refuse() { echo "REFUSED: $1"; exit 3; }

ip link set lo up
ip link add d0 type dummy
ip addr add 10.77.0.1/32 dev d0
ip link set d0 up
ip route add default dev d0
iptables -A OUTPUT -o d0 ! -d 10.77.0.0/16 -j REJECT
sysctl -qw net.ipv4.ip_forward=1
for n in 1 2; do
  ip netns add "m$n"
  ip link add "h$n" type veth peer name "n$n" netns "m$n"
  ip addr add "10.77.$n.1/24" dev "h$n"
  ip link set "h$n" up
  ip -n "m$n" link set lo up
  ip -n "m$n" addr add "10.77.$n.2/24" dev "n$n"
  ip -n "m$n" link set "n$n" up
  ip -n "m$n" route add default via "10.77.$n.1"
  ip netns exec "m$n" iptables -A OUTPUT -o "n$n" ! -d 10.77.0.0/16 -j REJECT
done
M1=(ip netns exec m1 env TUNLION_CONFIG_DIR="$WORK/m1" "$BIN" --server "$SERVER")
M2=(ip netns exec m2 env TUNLION_CONFIG_DIR="$WORK/m2" "$BIN" --server "$SERVER")
up_member() {  # $1 name (= its namespace)
  mkdir -p "$WORK/$1-drop"
  ip netns exec "$1" env TUNLION_TEST_QUIC_CC="$CC" TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 TUNLION_LOG=debug \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate m1
enroll_delegate m2
up_member m1
up_member m2
for pair in m1:m2 m2:m1; do
  access_grant "$DA" "$WORK/${pair%%:*}" "$WORK/${pair##*:}" shell connect >>"$WORK/grant.log" 2>&1 \
    || fixture_die "setup: the grants $pair failed: $(tail -3 "$WORK/grant.log")"
done
for m in m1 m2; do
  access_store_reached "$DA" "$WORK/$m" 120 "$WORK/up-$m.log" || fixture_die "setup: $ACCESS_REACHED_WHY"
done
"${M1[@]}" reach "$(access_key "$WORK/m2")" --until-direct --timeout 45 >/dev/null 2>&1 \
  || fixture_die "setup: m1 has no direct link to m2"

# m2's v4 overlay address: the one on its TUN (every address but lo and n2).
ov2=$(ip -n m2 -o -4 addr show | awk '$2 != "lo" && $2 != "n2" {split($4, a, "/"); print a[1]; exit}')
[ -n "$ov2" ] || fixture_die "setup: m2 has no overlay v4 address (L3 not up: $(grep -m1 'L3 ' "$WORK/up-m2.log"))"
ov2dev=$(ip -n m2 -o -4 addr show | awk -v a="$ov2" 'index($4, a"/") == 1 {print $2; exit}')

# The delay, on forwarded member-to-member packets only.
if [ "$RTT_MS" -gt 0 ]; then
  half=$((RTT_MS / 2))
  iptables -t mangle -A FORWARD -j MARK --set-mark 1
  for dev in h1 h2; do
    tc qdisc add dev "$dev" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 \
      && tc qdisc add dev "$dev" parent 1:3 handle 30: netem limit 100000 delay "${half}ms" \
      && tc filter add dev "$dev" parent 1: protocol ip prio 1 handle 1 fw flowid 1:3 \
      || { echo "SKIP: netem or the fw filter is not available"; exit 0; }
  done
fi
rtt_path=$(ip netns exec m1 ping -c 10 -i 0.2 -q 10.77.2.2 | awk -F/ '/rtt|round-trip/ {print $5}')
rtt_ov=$(ip netns exec m1 ping -c 10 -i 0.2 -q "$ov2" | awk -F/ '/rtt|round-trip/ {print $5}')
[ -n "$rtt_ov" ] || refuse "m1 cannot ping m2's overlay address $ov2"
echo "## cc=$CC rtt asked ${RTT_MS} ms: path ping ${rtt_path} ms, overlay ping ${rtt_ov} ms; m2 overlay $ov2 on $ov2dev"
echo "## binary $(sha256sum "$BIN" | cut -c1-16)"

ip netns exec m2 iperf3 -s -B "$ov2" -1 -J >"$WORK/iperf-s1.json" 2>&1 &
sleep 1
rx0=$(ip -n m2 -s link show "$ov2dev" | awk '/RX:/ {getline; print $1; exit}')
ip netns exec m1 iperf3 -c "$ov2" -t "$DURATION" -J >"$WORK/iperf-up.json" 2>&1
rx1=$(ip -n m2 -s link show "$ov2dev" | awk '/RX:/ {getline; print $1; exit}')
ip netns exec m2 iperf3 -s -B "$ov2" -1 -J >"$WORK/iperf-s2.json" 2>&1 &
sleep 1
ip netns exec m1 iperf3 -c "$ov2" -t "$DURATION" -R -J >"$WORK/iperf-down.json" 2>&1
mbit() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(round(d["end"]["sum_received"]["bits_per_second"]/1e6,1))' "$1" 2>/dev/null || echo "none"; }
retr() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["end"]["sum_sent"].get("retransmits","?"))' "$1" 2>/dev/null || echo "?"; }
[ $(( ${rx1:-0} - ${rx0:-0} )) -gt 1000000 ] || refuse "m2's overlay device received $(( ${rx1:-0} - ${rx0:-0} )) bytes: the stream did not ride the overlay"
echo "REPORT: cc=$CC rtt=${RTT_MS}ms m1->m2 $(mbit "$WORK/iperf-up.json") Mbit/s (tcp retransmits $(retr "$WORK/iperf-up.json")), m2->m1 $(mbit "$WORK/iperf-down.json") Mbit/s (tcp retransmits $(retr "$WORK/iperf-down.json"))"
grep -hE "congestion|controller|cc=" "$WORK/up-m1.log" "$WORK/up-m2.log" | head -3 | sed 's/^/## /'
echo "## logs: $WORK"
