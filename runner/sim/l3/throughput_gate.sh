#!/usr/bin/env bash
# The L3 throughput gate, with every datagram drop attributed.
#
# Two tunlion daemons (owner in qa, a joined peer in qb) with the kernel L3
# overlay, paired through a local signaling server in a third namespace (qsw)
# that bridges them, so no host firewall or forwarding is involved. netem adds
# RTT_MS of round trip (half on each end). A kernel WireGuard pair on its own
# veth (wa, wb) with the same netem gives the reference.
#
# PASS: the overlay's single-stream TCP (iperf3, 10 s, median of 3) reaches
# RATIO of WireGuard's. Each run prints where datagrams were dropped, from the
# daemons' `addr --json` (l3.datagrams) and the kernel's UDP and softnet
# counters.
#
# Needs root, iperf3, wireguard-tools, and the backend's Python deps.
# usage: BIN=... PY=... throughput_gate.sh [RTT_MS] [RATIO]
set -u
RTT=${1:-20}; RATIO=${2:-0.5}
BIN=$(readlink -f "${BIN:?set BIN to the tunlion binary}")
PY=${PY:-python3}
HERE=$(cd "$(dirname "$0")" && pwd); SRC=$(cd "$HERE/../../.." && pwd)
W=$(mktemp -d /var/tmp/l3gate.XXXXXX)
say() { printf '\n=== %s\n' "$*"; }
down() {
  for n in qa qb qsw wa wb; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done; sleep 1
  for n in qa qb qsw wa wb; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del $n 2>/dev/null; done
}
[ "${KEEP:-0}" = 1 ] || trap down EXIT
down
netem() { # ns dev
  [ "$RTT" = 0 ] || ip netns exec $1 tc qdisc replace dev $2 root netem delay $((RTT / 2))ms limit 200000
}
median() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }

say "kernel WireGuard reference, RTT ${RTT} ms"
ip netns add wa; ip netns add wb
ip link add wa-v netns wa type veth peer name wb-v netns wb
ip -n wa addr add 10.205.0.1/24 dev wa-v; ip -n wb addr add 10.205.0.2/24 dev wb-v
for n in wa wb; do ip -n $n link set lo up; ip -n $n link set $n-v up; netem $n $n-v; done
ka=$(wg genkey); kb=$(wg genkey)
for n in wa wb; do ip -n $n link add wg0 type wireguard; done
ip netns exec wa wg set wg0 private-key <(echo "$ka") listen-port 51820 peer "$(echo "$kb" | wg pubkey)" allowed-ips 10.206.0.2/32 endpoint 10.205.0.2:51820
ip netns exec wb wg set wg0 private-key <(echo "$kb") listen-port 51820 peer "$(echo "$ka" | wg pubkey)" allowed-ips 10.206.0.1/32 endpoint 10.205.0.1:51820
ip -n wa addr add 10.206.0.1/24 dev wg0; ip -n wb addr add 10.206.0.2/24 dev wg0
for n in wa wb; do ip -n $n link set wg0 up; done
ip netns exec wa iperf3 -s -D -p 5202; sleep 0.5
WG=$(for i in 1 2 3; do ip netns exec wb iperf3 -c 10.206.0.1 -p 5202 -t 10 -J | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6))'; done | tee /dev/stderr | median)
echo "  WireGuard median: $WG Mbit/s"
for n in wa wb; do ip netns pids $n | xargs -r kill; ip netns del $n; done

say "two tunlion daemons, kernel L3, RTT ${RTT} ms"
ip netns add qsw; ip netns add qa; ip netns add qb
ip -n qsw link add br0 type bridge; ip -n qsw addr add 10.204.0.1/24 dev br0
ip -n qsw link set br0 up; ip -n qsw link set lo up
i=2
for n in qa qb; do
  ip link add $n-v netns $n type veth peer name sw-$n netns qsw
  ip -n qsw link set sw-$n master br0; ip -n qsw link set sw-$n up
  ip -n $n addr add 10.204.0.$i/24 dev $n-v; ip -n $n link set $n-v up; ip -n $n link set lo up
  i=$((i + 1))
done
URL=http://10.204.0.1:8079
( cd "$SRC/backend" && ip netns exec qsw env PORT=8079 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \
    setsid "$PY" app.py >"$W/backend.log" 2>&1 < /dev/null & )
for _ in $(seq 1 60); do ip netns exec qa curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
A() { ip netns exec qa env TUNLION_CONFIG_DIR="$W/a" HOME="$W/ha" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
B() { ip netns exec qb env TUNLION_CONFIG_DIR="$W/b" HOME="$W/hb" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
ready() { "$@" addr --json 2>/dev/null | python3 -c 'import json,sys; l=json.load(sys.stdin).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)'; }
mkdir -p "$W/a" "$W/b" "$W/ha" "$W/hb"
A set server "$URL" >/dev/null 2>&1
A setup --posture files --primary-device --name owner --phrase-out "$W/phrase.txt" --yes >"$W/setup.log" 2>&1 || { echo "SETUP: owner setup failed"; exit 2; }
A set l3-mode kernel >/dev/null 2>&1
( A up >"$W/a.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready A && break; sleep 2; done
ready A || { echo "SETUP: owner L3 not ready"; tail -20 "$W/a.log"; exit 2; }
A add --for device --name peer --expires 1h --out "$W/peer.key" --yes >/dev/null 2>&1
B set server "$URL" >/dev/null 2>&1
B join --invite-file "$W/peer.key" --name peer --yes >"$W/join.log" 2>&1 || { echo "SETUP: join failed"; exit 2; }
B set l3-mode kernel >/dev/null 2>&1
( B up --dir "$W/drop" >"$W/b.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready B && break; sleep 2; done
ready B || { echo "SETUP: peer L3 not ready"; tail -20 "$W/b.log"; exit 2; }
VA=$(A addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
# iperf3 holds [::]:5201 before the port is published, so the daemon's expose
# proxy cannot take it and traffic crosses the L3 plane itself.
ip netns exec qa iperf3 -s -D -p 5201; sleep 0.5
A grant peer connect --yes >/dev/null 2>&1
A expose 5201 --peer peer --yes >/dev/null 2>&1
for _ in $(seq 1 60); do ip netns exec qb ping -6 -c1 -W1 "$VA" >/dev/null 2>&1 && break; sleep 1; done
for n in qa qb; do netem $n $n-v; done
sleep 2

snap() { # tag
  for s in A B; do $s addr --json 2>/dev/null > "$W/snap-$1-$s.json"; done
  for n in qa qb; do ip netns exec $n cat /proc/net/snmp > "$W/snap-$1-$n.snmp"; done
  cat /proc/net/softnet_stat > "$W/snap-$1.softnet"
}
report() { python3 - "$W" <<'PY'
import json,sys
W=sys.argv[1]
def counters(f):
    d=(json.load(open(f)).get("l3") or {}).get("datagrams") or {}
    out={}
    for l in (d.get("links") or {}).values():
        if isinstance(l,dict): out.update({k:v for k,v in l.items() if isinstance(v,int)})
    for k,v in (d.get("tun") or {}).items(): out["tun_"+k]=v
    return out
keys=["tx_ok","tx_too_big","tx_dropped_in_quinn","rx_dropped_in_quinn","rx_queue_full","rx_stale","tun_write_err","tun_tx_dropped","path_lost_packets"]
for s,who in (("B","sender"),("A","receiver")):
    x=counters(f"{W}/snap-pre-{s}.json"); y=counters(f"{W}/snap-post-{s}.json")
    print(f"    {who}: "+" ".join(f"{k}={y.get(k,0)-x.get(k,0)}" for k in keys if k in y)+f" cwnd={y.get('path_cwnd')}")
def udp(f):
    l=[x.split() for x in open(f) if x.startswith("Udp:")]
    return dict(zip(l[0][1:],map(int,l[1][1:])))
for n in ("qb","qa"):
    x=udp(f"{W}/snap-pre-{n}.snmp"); y=udp(f"{W}/snap-post-{n}.snmp")
    print(f"    {n} udp: RcvbufErrors={y['RcvbufErrors']-x['RcvbufErrors']} SndbufErrors={y['SndbufErrors']-x['SndbufErrors']}")
def sn(f): return sum(int(l.split()[1],16) for l in open(f))
print(f"    host softnet dropped={sn(f'{W}/snap-post.softnet')-sn(f'{W}/snap-pre.softnet')}")
PY
}
L3=$(for i in 1 2 3; do
  snap pre
  m=$(ip netns exec qb iperf3 -c "$VA" -t 10 -J | python3 -c 'import json,sys; e=json.load(sys.stdin)["end"]; print(int(e["sum_received"]["bits_per_second"]/1e6), e["sum_sent"].get("retransmits",0))')
  snap post
  echo "  run $i: ${m% *} Mbit/s, ${m#* } inner retransmits" >&2
  report >&2
  echo "${m% *}"
done | median)
echo "  overlay median: $L3 Mbit/s"

say "RESULT"
NEED=$(python3 -c "print(int($WG * $RATIO))")
echo "  overlay $L3 Mbit/s, WireGuard $WG Mbit/s, need $NEED ($RATIO of WireGuard)"
if [ "$L3" -ge "$NEED" ]; then echo "  PASS"; exit 0; else echo "  FAIL"; exit 1; fi
