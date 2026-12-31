#!/bin/bash
# TCP through the CONNECT-IP tunnel, masque lane. Run as root, no arguments.
#
# Two namespaces, masque-a (the serving device) and masque-b (the client), joined by one veth
# pair at 0 ms and at 20 ms RTT (tc netem, half the delay on each end). For each RTT:
#   direct  : iperf3 TCP over the veth, no tunnel, as the ceiling;
#   tunnel  : iperf3 TCP over IPv6 through a TUN on each side and one CONNECT-IP session
#             (the lane binary's serve-tun and tun-client), a fresh session per run.
# 3 runs of each, 13 s with the first 3 s omitted. One direction: the client sends.
#
# What root does here: create the namespaces and veth, netem, two persistent TUN devices per tunnel
# run (owned by builder, so builder opens them without privilege), give them addresses and routes.
# Everything that carries traffic runs as builder. No host route, iptables or ufw rule, sysctl or
# change outside the two namespaces; teardown runs on any exit and removes only what this made.
# (The host's INPUT chain never sees this traffic: it stays inside the namespaces, as the earlier
# run-netns.sh run did with no rule. If ufw does drop it on this host, the run fails at the first
# connect and says so; it does not add a rule.)
#
# Version 2 (after the first run found TCP at about 6 % of the datagram goodput with retransmits and
# no counter that said where): each bridge process writes its own counters when told to stop
# (stats-*.json: TUN reads and writes, datagrams too large, queue drops, the connection's loss and
# congestion counters, UDP and IP and interface counters of its namespace), /proc/net/softnet_stat
# goes in every net-*.txt, and the 0 ms run 2 of the tunnel is profiled with perf (as root, because
# perf_event_paranoid is 4; the report runs as builder on a copy).
#
# Every file in $OUT is written BY builder (runuser ... tee), never by root. Root's scratch is a
# mktemp -d directory, removed on exit. Inputs are pinned by sha256 below and checked first.
set -euo pipefail

[ "$#" -eq 0 ] || { echo "usage: run-tun.sh (no arguments)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

BIN=/var/tmp/masque/bin/masque-tun2
BIN_SHA=a79cac5e4847d1ee0194f4779d545de848e837a2ad8bbc860df1daaedb697205
IPERF=/usr/bin/iperf3
IPERF_SHA=39ac8bc6433ea04531966469abea406c6992818dea14c801cdfb044a749cc4f0
OUT=/var/tmp/masque/out-tun2
A=masque-a
B=masque-b
V_A=mq-a
V_B=mq-b
USER_RUN=builder
CAP=120   # seconds: a hung step ends the run, it is not waited for

[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$BIN_SHA" ] || { echo "$BIN does not match the pinned sha256" >&2; exit 2; }
[ "$(sha256sum "$IPERF" | cut -d' ' -f1)" = "$IPERF_SHA" ] || { echo "$IPERF does not match the pinned sha256" >&2; exit 2; }
[ -d "$OUT" ] || { echo "missing $OUT" >&2; exit 2; }
! grep -qE "^($A|$B)( |$)" <<<"$(ip netns list)" || { echo "namespace already exists; refusing" >&2; exit 2; }

WORK=$(mktemp -d)
made_ns=0

teardown() {
  set +e
  exec 5>&- 6>&- 9>&- 4>&- 3>&-
  if [ "$made_ns" = 1 ]; then
    for n in "$A" "$B"; do
      ip netns pids "$n" 2>/dev/null | xargs -r kill -KILL
      ip netns del "$n" 2>/dev/null   # removes the veth end and any TUN left in it
    done
  fi
  jobs -p | xargs -r kill -KILL 2>/dev/null
  rm -rf "$WORK"
}
trap teardown EXIT INT TERM

in_a() { ip netns exec "$A" "$@"; }
in_b() { ip netns exec "$B" "$@"; }
as_user() { runuser -u "$USER_RUN" -- "$@"; }

ip netns add "$A"; ip netns add "$B"; made_ns=1
ip link add "$V_A" netns "$A" type veth peer name "$V_B" netns "$B"
in_a ip addr add 10.77.0.1/24 dev "$V_A"; in_a ip link set "$V_A" up; in_a ip link set lo up
in_b ip addr add 10.77.0.2/24 dev "$V_B"; in_b ip link set "$V_B" up; in_b ip link set lo up
[ "$(in_a cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 0 ] || { echo "IPv6 is off in new namespaces on this host; not changing a sysctl" >&2; exit 2; }

await_line() {  # fd pattern: read lines from the fd until one matches; fails at EOF or after CAP s of silence
  local l
  while read -r -t "$CAP" l <&"$1"; do
    [[ "$l" == $2 ]] && return 0
  done
  echo "no line matching $2 from fd $1" >&2
  return 1
}

bridge_pids() {  # the two bridge processes by command name, not the runuser or ip wrappers
  local ns p
  for ns in "$A" "$B"; do
    for p in $(ip netns pids "$ns"); do
      [ "$(cat "/proc/$p/comm" 2>/dev/null)" = masque-tun2 ] && echo "$p"
    done
  done
}

drain() {  # kill every process in namespace $1, repeat until the list is empty
  local p
  while p=$(ip netns pids "$1") && [ -n "$p" ]; do
    kill -KILL $p 2>/dev/null || true
  done
}

snapshot() {  # $1 = stem; qdisc and interface counters of both ends, written by builder
  {
    echo "# $A $V_A"; in_a tc -s qdisc show dev "$V_A"; in_a ip -s link show dev "$V_A"
    echo "# $B $V_B"; in_b tc -s qdisc show dev "$V_B"; in_b ip -s link show dev "$V_B"
    echo "# softnet_stat (dropped is the 2nd column, squeezed the 3rd, per CPU)"; cat /proc/net/softnet_stat
    echo "# mqs in $A"; in_a ip -s link show dev mqs 2>/dev/null || true
    echo "# mqc in $B"; in_b ip -s link show dev mqc 2>/dev/null || true
  } | as_user tee "$OUT/net-$1.txt" >/dev/null
}

IPERF_ARGS="-t 13 -O 3 -p 5201"

direct_run() {  # rtt n
  local tag="direct-$1-$2"
  mkfifo "$WORK/sv"; exec 5<>"$WORK/sv"
  in_a runuser -u "$USER_RUN" -- "$IPERF" -s -B 10.77.0.1 -p 5201 -1 --forceflush >"$WORK/sv" &
  await_line 5 "*listening*"
  snapshot "$tag-before"
  in_b runuser -u "$USER_RUN" -- "$IPERF" -c 10.77.0.1 $IPERF_ARGS -J | as_user tee "$OUT/iperf-$tag.json" >/dev/null
  snapshot "$tag-after"
  exec 5>&-; drain "$A"; drain "$B"; rm -f "$WORK/sv"
}

tunnel_run() {  # rtt n
  local tag="tunnel-$1-$2" line own assigned
  in_a ip tuntap add dev mqs mode tun user "$USER_RUN"; in_a ip link set mqs mtu 1280
  in_b ip tuntap add dev mqc mode tun user "$USER_RUN"; in_b ip link set mqc mtu 1280
  mkfifo "$WORK/sv" "$WORK/cl" "$WORK/go" "$WORK/is" "$WORK/ss"
  exec 5<>"$WORK/sv" 6<>"$WORK/cl" 9<>"$WORK/go" 4<>"$WORK/is" 3<>"$WORK/ss"
  in_a runuser -u "$USER_RUN" -- "$BIN" serve-tun 10.77.0.1:4433 mqs "$OUT/stats-$tag-server.json" <"$WORK/ss" >"$WORK/sv" &
  local srvp=$!
  read -r -t "$CAP" line <&5; [[ "$line" == ready\ own=* ]] || { echo "server said: $line" >&2; return 1; }
  own=${line#ready own=}
  in_a ip -6 addr add "$own/128" dev mqs nodad; in_a ip link set mqs up
  in_a runuser -u "$USER_RUN" -- "$IPERF" -s -B "$own" -p 5201 -1 --forceflush >"$WORK/is" &
  await_line 4 "*listening*"
  in_b runuser -u "$USER_RUN" -- "$BIN" tun-client 10.77.0.1:4433 mqc "$OUT/stats-$tag-client.json" <"$WORK/go" >"$WORK/cl" &
  local clip=$!
  read -r -t "$CAP" line <&6; [[ "$line" == assigned=* ]] || { echo "client said: $line" >&2; return 1; }
  assigned=${line#assigned=}; assigned=${assigned%% *}
  in_a ip -6 route add "$assigned/128" dev mqs
  in_b ip -6 addr add "$assigned/128" dev mqc nodad; in_b ip link set mqc up
  in_b ip -6 route add "$own/128" dev mqc
  echo go >&9
  snapshot "$tag-before"
  local perfpid=""
  if [ "$1" = 0 ] && [ "$2" = 2 ] && command -v perf >/dev/null; then
    local pids; pids=$(bridge_pids | paste -sd,)
    mkfifo "$WORK/pctl" "$WORK/pack"
    perf record --delay=-1 --control="fifo:$WORK/pctl,$WORK/pack" -F 997 -p "$pids" -o "$WORK/perf.data" 2>"$WORK/perf.err" &
    perfpid=$!
    exec 7>"$WORK/pctl" 8<"$WORK/pack"
    echo enable >&7; read -r _ <&8   # sampling is on before the iperf3 client starts
  fi
  in_b runuser -u "$USER_RUN" -- "$IPERF" -c "$own" -B "$assigned" $IPERF_ARGS -J | as_user tee "$OUT/iperf-$tag.json" >/dev/null
  if [ -n "$perfpid" ]; then
    echo disable >&7; read -r _ <&8
    echo stop >&7; read -r _ <&8 || true
    exec 7>&- 8<&-
    wait "$perfpid" || true
    as_user tee "$OUT/perf-$tag.data" <"$WORK/perf.data" >/dev/null
    as_user sh -c 'perf report --stdio --no-children --sort comm,dso,symbol -i "$1" 2>/dev/null | head -90 > "$2"' sh "$OUT/perf-$tag.data" "$OUT/perf-$tag.txt" || true
    rm -f "$WORK/pctl" "$WORK/pack" "$WORK/perf.data"
  fi
  snapshot "$tag-after"
  echo stop >&9; echo stop >&3    # each bridge writes its counters and exits
  wait "$srvp" "$clip" || true
  exec 5>&- 6>&- 9>&- 4>&- 3>&-
  drain "$A"; drain "$B"
  in_a ip tuntap del dev mqs mode tun; in_b ip tuntap del dev mqc mode tun
  rm -f "$WORK/sv" "$WORK/cl" "$WORK/go" "$WORK/is" "$WORK/ss"
}

for rtt in 0 20; do
  if [ "$rtt" -gt 0 ]; then
    in_a tc qdisc replace dev "$V_A" root netem delay "$((rtt / 2))ms" limit 200000
    in_b tc qdisc replace dev "$V_B" root netem delay "$((rtt / 2))ms" limit 200000
  fi
  for n in 1 2 3; do direct_run "$rtt" "$n"; done
  for n in 1 2 3; do tunnel_run "$rtt" "$n"; done
done
echo "results in $OUT: iperf-*.json, net-*.txt, stats-tunnel-*-{server,client}.json, perf-tunnel-0-2.txt"
