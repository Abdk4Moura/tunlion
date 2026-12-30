#!/bin/bash
# Phase 3 network namespaces for the masque lane. Run as root, no arguments.
#
# Makes two namespaces, masque-a and masque-b, joined by one veth pair, and runs
# the benchmark twice: 0 ms and 20 ms RTT (tc netem, half the delay on each
# end, as runner/sim/l3/throughput_gate.sh does). Everything the benchmark runs
# is started as user builder. Nothing outside the two namespaces changes: no
# host route, no iptables rule, no sysctl. Teardown runs on any exit and
# removes only what this script made.
#
# Contract with the binary (/var/tmp/masque/bin/masque-bench, built by the lane):
#   masque-bench serve 10.77.0.1:4433            prints one line, "ready", when listening
#   masque-bench run   10.77.0.1:4433 <mode> <out-file>
#       mode is quinn or connect-ip; writes JSON to <out-file>; exits when done
set -euo pipefail

[ "$#" -eq 0 ] || { echo "usage: run-netns.sh (no arguments)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

BIN=/var/tmp/masque/bin/masque-bench
OUT=/var/tmp/masque/out
A=masque-a
B=masque-b
V_A=mq-a
V_B=mq-b
USER_RUN=builder

[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 2; }
[ -d "$OUT" ] || { echo "missing $OUT" >&2; exit 2; }
! ip netns list | grep -qE "^($A|$B)( |$)" || { echo "namespace already exists; refusing" >&2; exit 2; }

WORK=$(mktemp -d)   # root-owned, outside builder's tree
made_ns=0

teardown() {
  set +e
  if [ "$made_ns" = 1 ]; then
    for n in "$A" "$B"; do
      ip netns pids "$n" 2>/dev/null | xargs -r kill
      ip netns del "$n" 2>/dev/null   # deleting a namespace removes its end of the veth pair
    done
  fi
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

drain() {  # kill every process in namespace $1, repeat until the list is empty
  local p
  while p=$(ip netns pids "$1") && [ -n "$p" ]; do
    kill -KILL $p 2>/dev/null || true
  done
}

run_one() {  # $1 = rtt in ms (0 or 20), $2 = quinn or connect-ip
  local rtt=$1 mode=$2 fifo="$WORK/ready" srv
  if [ "$rtt" -gt 0 ]; then
    in_a tc qdisc replace dev "$V_A" root netem delay "$((rtt / 2))ms" limit 200000
    in_b tc qdisc replace dev "$V_B" root netem delay "$((rtt / 2))ms" limit 200000
  else
    in_a tc qdisc del dev "$V_A" root 2>/dev/null || true
    in_b tc qdisc del dev "$V_B" root 2>/dev/null || true
  fi
  mkfifo "$fifo"   # opened by this root shell, so builder needs no access
  in_a runuser -u "$USER_RUN" -- "$BIN" serve 10.77.0.1:4433 >"$fifo" &
  srv=$!
  read -r line <"$fifo"                       # blocks until the server says it is listening
  [ "$line" = ready ] || { echo "server said: $line" >&2; return 1; }
  in_b runuser -u "$USER_RUN" -- "$BIN" run 10.77.0.1:4433 "$mode" "$OUT/${mode}-rtt${rtt}.json"
  # runuser forks rather than execs, so killing it can leave the server holding
  # the port. Kill everything in both namespaces and wait until none is left.
  drain "$A"; drain "$B"
  wait "$srv" 2>/dev/null || true
  rm -f "$fifo"
}

for rtt in 0 20; do
  for mode in quinn connect-ip; do
    run_one "$rtt" "$mode"
  done
done
echo "results in $OUT: quinn-rtt0.json connect-ip-rtt0.json quinn-rtt20.json connect-ip-rtt20.json"
