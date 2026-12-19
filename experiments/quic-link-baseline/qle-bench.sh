#!/usr/bin/env bash
# Baseline for docs/design/quic-link-extraction.md. Run as root on build-1.
# Two netns (qa, qb) on one veth. Per config: iperf3 TCP 1 and 4 streams, ping RTT,
# host CPU per GB (busy jiffies minus the idle-window rate just before the run).
# usage: qle-bench.sh <config> <netem_rtt_ms> <runs>
#   config: underlay | wg | l3pump | raw | dgram
set -u
CFG=$1; RTT=$2; RUNS=${3:-3}
B=/var/tmp/qle/target/gate/qlbench
R=/var/tmp/qle/results; mkdir -p "$R"
OUT="$R/$CFG-rtt$RTT.txt"; : > "$OUT"
DUR=10
log() { echo "$*" | tee -a "$OUT"; }

# CPU attribution that survives a loaded shared host: kernel threads that do
# network and crypto work (kworker, ksoftirqd; kernel WireGuard encrypts and
# decrypts in kworkers) plus the processes inside the two namespaces. Softirq
# run on return from a syscall is charged to the process that made it.
busy() { cat /proc/[0-9]*/stat 2>/dev/null | awk '$2 ~ /^\((kworker|ksoftirqd)/ {t+=$14+$15} END{print t+0}'; }
pcpu() { local t=0; for p in "$@"; do [ -r /proc/$p/stat ] && t=$((t + $(awk '{print $14+$15}' /proc/$p/stat))); done; echo $t; }

cleanup() {
  for n in qa qb; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done; sleep 0.3
  ip netns del qa 2>/dev/null; ip netns del qb 2>/dev/null; sleep 0.5
}
setup() {
  cleanup
  ip netns add qa; ip netns add qb
  ip link add qa-v netns qa type veth peer name qb-v netns qb
  ip -n qa addr add 10.201.0.1/24 dev qa-v; ip -n qb addr add 10.201.0.2/24 dev qb-v
  for n in qa qb; do ip -n $n link set lo up; ip -n $n link set $n-v up; done
  if [ "$RTT" != 0 ]; then
    half=$((RTT / 2))
    # limit raised: netem's default 1000-packet queue caps a 10 ms leg near 1.2 Gbit/s
    ip netns exec qa tc qdisc replace dev qa-v root netem delay ${half}ms limit 200000
    ip netns exec qb tc qdisc replace dev qb-v root netem delay ${half}ms limit 200000
  fi
}

PIDS=""
SNS=qb; CNS=qa
case $CFG in
  underlay) setup; DST=10.201.0.2 ;;
  wg)
    setup
    ka=$(wg genkey); kb=$(wg genkey); pa=$(echo "$ka" | wg pubkey); pb=$(echo "$kb" | wg pubkey)
    for n in qa qb; do ip -n $n link add wg0 type wireguard; done
    ip netns exec qa wg set wg0 private-key <(echo "$ka") listen-port 51820 peer "$pb" allowed-ips 10.202.0.2/32 endpoint 10.201.0.2:51820
    ip netns exec qb wg set wg0 private-key <(echo "$kb") listen-port 51820 peer "$pa" allowed-ips 10.202.0.1/32 endpoint 10.201.0.1:51820
    ip -n qa addr add 10.202.0.1/24 dev wg0; ip -n qb addr add 10.202.0.2/24 dev wg0
    for n in qa qb; do ip -n $n link set wg0 up; done
    DST=10.202.0.2 ;;
  l3pump)
    setup
    ip netns exec qb nice -n -5 "$B" l3-listen 10.201.0.2:4433 qtun 10.203.0.2/24 1280 2>"$R/l3b.err" & PB=$!
    sleep 0.5
    ip netns exec qa nice -n -5 "$B" l3-connect 10.201.0.2:4433 qtun 10.203.0.1/24 1280 2>"$R/l3a.err" & PA=$!
    sleep 3; PIDS="$PA $PB"
    DST=10.203.0.2 ;;
  raw|dgram)
    setup ;;
  daemon)
    # dpair.sh up must have run. Server on the owner (qa), whose access store
    # holds the grant and the published port; the client is the peer (qb).
    . /var/tmp/qle/dpair.env
    SNS=qa; CNS=qb
    DST=$(ip netns exec qa env TUNLION_CONFIG_DIR=/var/tmp/qle/dpair/a HOME=/var/tmp/qle/dpair/ha /var/tmp/qle/target/gate/tunlion addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
    for n in qa qb; do
      if [ "$RTT" != 0 ]; then ip netns exec $n tc qdisc replace dev $n-v root netem delay $((RTT / 2))ms limit 200000
      else ip netns exec $n tc qdisc del dev $n-v root 2>/dev/null; fi
    done
    ip netns exec qa pkill iperf3; sleep 0.3
    ip netns exec qa nice -n -5 iperf3 -s -D -p 5201; sleep 0.5
    ip netns exec qa ss -ltnp | grep 5201 ;;
esac
log "config=$CFG netem_rtt_ms=$RTT kernel=$(uname -r) load=$(cut -d' ' -f1-3 /proc/loadavg)"
if [ -n "${DST:-}" ] && ! ip netns exec $CNS ping -c 3 -W 2 "$DST" >/dev/null 2>&1; then
  log "NO CONNECTIVITY"; cat "$R"/l3*.err 2>/dev/null | tail -5 | tee -a "$OUT"; cleanup; exit 1
fi

for i in $(seq 1 "$RUNS"); do
  if [ "$CFG" = raw ] || [ "$CFG" = dgram ]; then
    b0=$(busy); sleep 5; b1=$(busy); idle_rate=$(( (b1 - b0) / 5 ))
    if [ $CFG = raw ]; then
      ip netns exec qb nice -n -5 "$B" raw-listen 10.201.0.2:4434 > "$R/raw.out" 2>&1 & S=$!
      sleep 0.3; c0=$(busy); t0=$(date +%s.%N)
      ip netns exec qa nice -n -5 "$B" raw-connect 10.201.0.2:4434 $DUR > "$R/rawc.out" 2>&1 & C=$!
      wait $C; wait $S; c1=$(busy); t1=$(date +%s.%N)
      res="$(cat "$R/raw.out") $(cat "$R/rawc.out")"
      bytes=$(echo "$res" | sed -n 's/.*bytes=\([0-9]*\).*/\1/p')
    else
      ip netns exec qb nice -n -5 "$B" dg-listen 10.201.0.2:4435 > "$R/dg.out" 2>&1 & S=$!
      sleep 0.3; c0=$(busy); t0=$(date +%s.%N)
      ip netns exec qa nice -n -5 "$B" dg-connect 10.201.0.2:4435 $DUR 1400 > "$R/dgc.out" 2>&1 & C=$!
      wait $C; wait $S; c1=$(busy); t1=$(date +%s.%N)
      res="$(cat "$R/dg.out") $(cat "$R/dgc.out")"
      bytes=$(echo "$res" | sed -n 's/.*recv_bytes=\([0-9]*\).*/\1/p')
    fi
    el=$(echo "$t1 - $t0" | bc)
    rx=$(echo "$res" | sed -n 's/.*rx_cpu_s=\([0-9.]*\).*/\1/p'); tx=$(echo "$res" | sed -n 's/.*tx_cpu_s=\([0-9.]*\).*/\1/p')
    cpu_s=$(echo "scale=2; ($c1 - $c0 - $idle_rate * $el) / 100 + ${rx:-0} + ${tx:-0}" | bc)
    gb=$(echo "scale=3; $bytes / 1000000000" | bc)
    log "run=$i $res cpu_s=$cpu_s gb=$gb cpu_s_per_gb=$(echo "scale=2; $cpu_s / $gb" | bc) idle_rate_jps=$idle_rate"
    continue
  fi
  for P in 1 4; do
    [ "$CFG" = daemon ] || { ip netns exec qb nice -n -5 iperf3 -s -1 -D -p 5201 >/dev/null 2>&1; sleep 0.3; }
    b0=$(busy); sleep 5; b1=$(busy); idle_rate=$(( (b1 - b0) / 5 ))
    pp0=$(pcpu $PIDS); c0=$(busy)
    ip netns exec $CNS nice -n -5 iperf3 -c "$DST" -t $DUR -P $P -J > "$R/ip.json" 2>&1
    c1=$(busy); pp1=$(pcpu $PIDS)
    read -r bps bytes retr < <(python3 -c '
import json,sys
j=json.load(open(sys.argv[1])); e=j["end"]
print(int(e["sum_received"]["bits_per_second"]), int(e["sum_received"]["bytes"]), e["sum_sent"].get("retransmits",0))' "$R/ip.json")
    ipc=$(python3 -c '
import json,sys
c=json.load(open(sys.argv[1]))["end"]["cpu_utilization_percent"]; print((c["host_total"]+c["remote_total"])/100*float(sys.argv[2]))' "$R/ip.json" $DUR)
    cpu_s=$(echo "scale=2; ($c1 - $c0 - $idle_rate * $DUR) / 100 + $ipc + ($pp1 - $pp0) / 100" | bc)
    gb=$(echo "scale=3; $bytes / 1000000000" | bc)
    log "run=$i streams=$P mbps=$((bps / 1000000)) retrans=$retr gb=$gb cpu_s=$cpu_s cpu_s_per_gb=$(echo "scale=2; $cpu_s / $gb" | bc) kthread_s=$(echo "scale=2; ($c1 - $c0 - $idle_rate * $DUR) / 100" | bc) iperf_s=$ipc pump_cpu_s=$(echo "scale=2; ($pp1 - $pp0) / 100" | bc) idle_rate_jps=$idle_rate"
  done
  r=$(ip netns exec $CNS ping -c 50 -i 0.05 -q "$DST" | tail -1)
  log "run=$i ping $r"
done
[ "$CFG" = daemon ] || cleanup
