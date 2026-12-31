#!/bin/bash
# Where do the datagrams go? A kernel drop trace of one flood run per mode and RTT. Run as root,
# no arguments.
#
# Same two namespaces and veth as run-netns-pinned.sh, the same pinned bench. For rtt 0 and 20 and
# mode quinn and connect-ip, one flood run (10 s) with the tracepoint skb:kfree_skb recorded system
# wide, ONLY while the client runs (perf's control fifo turns it on and off). kfree_skb fires on a
# dropped packet, not on a delivered one, so the rate is the drop rate. The record holds the
# drop reason and the kernel function that dropped it, no packet contents.
#
# System wide because a drop in softirq is not attributable to a process. Other drops on the host in
# those seconds are in it too; they are counted by reason and location like ours, and the veth
# addresses tell nothing, so read the counts as "drops on this host while the run ran".
# The report is made by root from root's own perf.data (it needs the kernel symbols for the
# location, which a user cannot read), and written to $OUT by builder through tee. Nothing else
# is changed: no sysctl, no tracefs setting left behind (perf enables and disables its event).
# Every wait is bounded. Teardown runs on any exit.
set -euo pipefail

[ "$#" -eq 0 ] || { echo "usage: run-droptrace.sh (no arguments)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

BIN=/var/tmp/masque/bin/masque-bench-pinned
BIN_SHA=a79cac5e4847d1ee0194f4779d545de848e837a2ad8bbc860df1daaedb697205
OUT=/var/tmp/masque/out-droptrace
A=masque-a
B=masque-b
V_A=mq-a
V_B=mq-b
USER_RUN=builder
CAP=120

[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$BIN_SHA" ] || { echo "$BIN does not match the pinned sha256" >&2; exit 2; }
[ -d "$OUT" ] || { echo "missing $OUT" >&2; exit 2; }
command -v perf >/dev/null || { echo "perf is missing" >&2; exit 2; }
grep -q kfree_skb <<<"$(perf list 'skb:kfree_skb' 2>/dev/null)" || { echo "tracepoint skb:kfree_skb is not available" >&2; exit 2; }
! grep -qE "^($A|$B)( |$)" <<<"$(ip netns list)" || { echo "namespace already exists; refusing" >&2; exit 2; }

WORK=$(mktemp -d)
made_ns=0
teardown() {
  set +e
  exec 5>&- 7>&- 8>&-
  if [ "$made_ns" = 1 ]; then
    for n in "$A" "$B"; do
      ip netns pids "$n" 2>/dev/null | xargs -r kill -KILL
      ip netns del "$n" 2>/dev/null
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

drain() {
  local p
  while p=$(ip netns pids "$1") && [ -n "$p" ]; do
    kill -KILL $p 2>/dev/null || true
  done
}

traced_run() {  # rtt mode
  local rtt=$1 mode=$2 tag="$1-$2" fifo="$WORK/ready" line perfpid
  mkfifo "$fifo" "$WORK/ctl" "$WORK/ack"
  exec 5<>"$fifo"
  in_a runuser -u "$USER_RUN" -- "$BIN" serve 10.77.0.1:4433 >"$fifo" &
  read -r -t "$CAP" line <&5
  [ "$line" = ready ] || { echo "server said: $line" >&2; return 1; }
  perf record --delay=-1 --control="fifo:$WORK/ctl,$WORK/ack" -e skb:kfree_skb -a -o "$WORK/perf.data" 2>"$WORK/perf.err" &
  perfpid=$!
  exec 7>"$WORK/ctl" 8<"$WORK/ack"
  echo enable >&7; read -r -t "$CAP" _ <&8
  timeout -s KILL 300 ip netns exec "$B" runuser -u "$USER_RUN" -- "$BIN" run 10.77.0.1:4433 "$mode" flood 1 "$OUT/run-$tag.json"
  echo disable >&7; read -r -t "$CAP" _ <&8
  echo stop >&7; read -r -t "$CAP" _ <&8 || true
  exec 7>&- 8<&-
  timeout "$CAP" tail --pid="$perfpid" -f /dev/null || kill -KILL "$perfpid" 2>/dev/null || true
  # the report, made by root from root's own file; the trace text only (no packet bytes exist in it)
  perf script -i "$WORK/perf.data" -F trace 2>/dev/null > "$WORK/trace.txt" || true
  as_user tee "$OUT/trace-$tag.txt" <"$WORK/trace.txt" >/dev/null
  { echo "# drops by reason and location, $tag"; sed -n 's/.*location=\([^ ]*\).*reason: *\([A-Z_]*\).*/\2 \1/p; s/.*reason=\([A-Z_]*\).*location=\([^ ]*\).*/\1 \2/p' "$WORK/trace.txt" | sort | uniq -c | sort -rn | head -40; echo "# total events: $(wc -l < "$WORK/trace.txt")"; } | as_user tee "$OUT/drops-$tag.txt" >/dev/null
  exec 5>&-; drain "$A"; drain "$B"
  rm -f "$fifo" "$WORK/ctl" "$WORK/ack" "$WORK/perf.data" "$WORK/trace.txt"
}

for rtt in 0 20; do
  if [ "$rtt" -gt 0 ]; then
    in_a tc qdisc replace dev "$V_A" root netem delay "$((rtt / 2))ms" limit 200000
    in_b tc qdisc replace dev "$V_B" root netem delay "$((rtt / 2))ms" limit 200000
  fi
  for mode in quinn connect-ip; do traced_run "$rtt" "$mode"; done
done
echo "results in $OUT: run-<rtt>-<mode>.json, trace-*.txt (raw event text), drops-*.txt (counts by reason and location)"
