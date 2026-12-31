#!/bin/bash
# Phase 3 network namespaces for the masque lane, rerun with the rustls-pinned build
# (masque-bench-pinned, 0.23.46, the ns counters in every run, no per-packet watch notification).
# Results go to a new directory so the earlier set stays. Same method as run-netns.ran-ea84ed94.sh. Run as root, no arguments.
#
# Makes two namespaces, masque-a and masque-b, joined by one veth pair, and runs
# the benchmark at 0 ms and 20 ms RTT (tc netem, half the delay on each end, as
# runner/sim/l3/throughput_gate.sh does). Everything the benchmark runs is started
# as user builder. Nothing outside the two namespaces changes: no host route, no
# iptables rule, no sysctl. Teardown runs on any exit and removes only what this
# script made.
#
# Every file in $OUT is written BY builder (through `runuser ... tee`), never by
# root, so root never writes through a path builder controls. Root's own scratch
# is a mktemp -d directory, removed on exit.
#
# Contract with the binary (/var/tmp/masque/bin/masque-bench, built by the lane):
#   masque-bench serve 10.77.0.1:4433    prints one line, "ready", when listening
#   masque-bench run   10.77.0.1:4433 <mode> <phase> <n> <out-file>
#       one run of one phase; mode quinn|connect-ip, phase stream|flood|ping
#       (stream is quinn only), n the run number; writes JSON to <out-file>
#
# Per run, besides the JSON: `tc -s qdisc` of both veth ends before and after
# (tc-*.txt). For the 0 ms flood run 2 of each mode: `perf record` of the server
# process only, as root, because perf_event_paranoid is 4 (perf-*.txt, a flat
# profile). Nothing is changed to make perf work.
set -euo pipefail

[ "$#" -eq 0 ] || { echo "usage: run-netns.sh (no arguments)" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

BIN=/var/tmp/masque/bin/masque-bench-pinned
BIN_SHA=a79cac5e4847d1ee0194f4779d545de848e837a2ad8bbc860df1daaedb697205
OUT=/var/tmp/masque/out-pinned
CAP=120   # seconds: a hung read ends the run
A=masque-a
B=masque-b
V_A=mq-a
V_B=mq-b
USER_RUN=builder

[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 2; }
[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$BIN_SHA" ] || { echo "$BIN does not match the pinned sha256" >&2; exit 2; }
[ -d "$OUT" ] || { echo "missing $OUT" >&2; exit 2; }
! grep -qE "^($A|$B)( |$)" <<<"$(ip netns list)" || { echo "namespace already exists; refusing" >&2; exit 2; }

WORK=$(mktemp -d)   # root-owned, outside builder's tree
made_ns=0

teardown() {
  set +e
  if [ "$made_ns" = 1 ]; then
    for n in "$A" "$B"; do
      ip netns pids "$n" 2>/dev/null | xargs -r kill -KILL
      ip netns del "$n" 2>/dev/null   # deleting a namespace removes its end of the veth pair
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

drain() {  # kill every process in namespace $1, repeat until the list is empty
  local p
  while p=$(ip netns pids "$1") && [ -n "$p" ]; do
    kill -KILL $p 2>/dev/null || true
  done
}

tc_snapshot() {  # $1 = file name stem; both veth ends, written by builder
  { echo "# $A $V_A"; in_a tc -s qdisc show dev "$V_A"; echo "# $B $V_B"; in_b tc -s qdisc show dev "$V_B"; } | as_user tee "$OUT/tc-$1.txt" >/dev/null
}

server_pid() {  # the benchmark server inside $A (not the runuser or ip wrappers)
  local p
  for p in $(ip netns pids "$A"); do
    [ "$(cat "/proc/$p/comm" 2>/dev/null)" = masque-bench-pi ] && { echo "$p"; return 0; }
  done
  return 1
}

# One run: counters around it, and a server profile when asked ($5 = profile).
one_run() {  # rtt mode phase n profile
  local rtt=$1 mode=$2 phase=$3 n=$4 prof=$5 tag="$1-$2-$3-$4" perfpid=""
  tc_snapshot "$tag-before"
  if [ "$prof" = profile ] && command -v perf >/dev/null; then
    local sp; sp=$(server_pid)
    mkfifo "$WORK/ctl" "$WORK/ack"
    perf record --delay=-1 --control="fifo:$WORK/ctl,$WORK/ack" -F 997 -p "$sp" -o "$WORK/perf.data" 2>"$WORK/perf.err" &
    perfpid=$!
    exec 7>"$WORK/ctl" 8<"$WORK/ack"
    echo enable >&7; read -r -t "$CAP" _ <&8   # sampling is on before the client starts
  fi
  timeout -s KILL 300 ip netns exec "$B" runuser -u "$USER_RUN" -- "$BIN" run 10.77.0.1:4433 "$mode" "$phase" "$n" "$OUT/run-$tag.json"
  if [ -n "$perfpid" ]; then
    echo disable >&7; read -r -t "$CAP" _ <&8
    echo stop >&7; read -r -t "$CAP" _ <&8 || true
    exec 7>&- 8<&-
    timeout "$CAP" tail --pid="$perfpid" -f /dev/null || kill -KILL "$perfpid" 2>/dev/null || true
    # Symbols come from the lane binary: parse them as builder, never as root.
    as_user tee "$OUT/perf-$mode-rtt$rtt.data" <"$WORK/perf.data" >/dev/null
    as_user sh -c 'perf report --stdio --no-children --sort dso,symbol -i "$1" 2>/dev/null | head -70 > "$2"' sh "$OUT/perf-$mode-rtt$rtt.data" "$OUT/perf-$mode-rtt$rtt.txt" || true
    rm -f "$WORK/ctl" "$WORK/ack" "$WORK/perf.data"
  fi
  tc_snapshot "$tag-after"
}

run_mode() {  # rtt mode
  local rtt=$1 mode=$2 fifo="$WORK/ready" n phases
  mkfifo "$fifo"
  in_a runuser -u "$USER_RUN" -- "$BIN" serve 10.77.0.1:4433 >"$fifo" &
  local srv=$!
  exec 5<>"$fifo"; read -r -t "$CAP" line <&5     # until the server says it is listening, at most CAP s
  [ "$line" = ready ] || { echo "server said: $line" >&2; return 1; }
  if [ "$mode" = quinn ]; then phases="stream flood"; else phases="flood"; fi
  for phase in $phases; do
    for n in 1 2 3; do
      if [ "$rtt" = 0 ] && [ "$phase" = flood ] && [ "$n" = 2 ]; then
        one_run "$rtt" "$mode" "$phase" "$n" profile
      else
        one_run "$rtt" "$mode" "$phase" "$n" plain
      fi
    done
  done
  one_run "$rtt" "$mode" ping 1 plain
  # runuser forks rather than execs, so killing it can leave the server holding
  # the port. Kill everything in both namespaces and wait until none is left.
  drain "$A"; drain "$B"
  wait "$srv" 2>/dev/null || true
  exec 5>&-; rm -f "$fifo"
}

for rtt in 0 20; do
  if [ "$rtt" -gt 0 ]; then
    in_a tc qdisc replace dev "$V_A" root netem delay "$((rtt / 2))ms" limit 200000
    in_b tc qdisc replace dev "$V_B" root netem delay "$((rtt / 2))ms" limit 200000
  else
    in_a tc qdisc del dev "$V_A" root 2>/dev/null || true
    in_b tc qdisc del dev "$V_B" root 2>/dev/null || true
  fi
  for mode in quinn connect-ip; do
    run_mode "$rtt" "$mode"
  done
done
echo "results in $OUT: run-<rtt>-<mode>-<phase>-<n>.json, tc-*.txt, perf-*.txt"
