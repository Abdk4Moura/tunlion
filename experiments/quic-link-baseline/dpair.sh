#!/usr/bin/env bash
# Two tunlion test daemons (owner in qa, peer in qb) with the kernel L3 overlay,
# paired through a local signaling server in a third namespace (qsw) that
# bridges qa and qb. No host firewall or forwarding involved.
# usage: dpair.sh up <rtt_ms> | dpair.sh down
set -u
BIN=/var/tmp/qle/target/gate/tunlion
SRC=/var/tmp/qle/src
PY=/work/builder/localdev/venv/bin/python
W=/var/tmp/qle/dpair
ENVF=/var/tmp/qle/dpair.env

down() {
  for n in qa qb qsw; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 1
  for n in qa qb qsw; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del $n 2>/dev/null; done
  rm -f "$ENVF"
}
[ "$1" = down ] && { down; exit 0; }
RTT=${2:-0}
down; rm -rf "$W"; mkdir -p "$W/a" "$W/b" "$W/ha" "$W/hb"
ip netns add qsw; ip netns add qa; ip netns add qb
ip -n qsw link add br0 type bridge; ip -n qsw addr add 10.204.0.1/24 dev br0
ip -n qsw link set br0 up; ip -n qsw link set lo up
i=2
for n in qa qb; do
  ip link add $n-v netns $n type veth peer name sw-$n netns qsw
  ip -n qsw link set sw-$n master br0; ip -n qsw link set sw-$n up
  ip -n $n addr add 10.204.0.$i/24 dev $n-v; ip -n $n link set $n-v up; ip -n $n link set lo up
  if [ "$RTT" != 0 ]; then
    ip netns exec $n tc qdisc replace dev $n-v root netem delay $((RTT / 2))ms limit 200000
  fi
  i=$((i + 1))
done
URL=http://10.204.0.1:8079
( cd "$SRC/backend" && ip netns exec qsw env PORT=8079 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \
    setsid "$PY" app.py >"$W/backend.log" 2>&1 < /dev/null & )
for _ in $(seq 1 60); do ip netns exec qa curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
ip netns exec qa curl -fsS "$URL/api/health" >/dev/null || { echo "FAIL signaling"; tail "$W/backend.log"; exit 1; }

A() { ip netns exec qa env TUNLION_CONFIG_DIR="$W/a" HOME="$W/ha" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
B() { ip netns exec qb env TUNLION_CONFIG_DIR="$W/b" HOME="$W/hb" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
ready() { "$@" addr --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); l=d.get("l3") or (d.get("data") or {}).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)'; }

A set server "$URL" >>"$W/run.log" 2>&1 || { echo "FAIL set server"; exit 1; }
A setup --posture files --primary-device --name owner --phrase-out "$W/phrase.txt" --yes >>"$W/run.log" 2>&1 || { echo "FAIL setup"; tail "$W/run.log"; exit 1; }
A set l3-mode kernel >>"$W/run.log" 2>&1
( A up >"$W/a.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready A && break; sleep 2; done
ready A || { echo "FAIL owner L3"; tail -20 "$W/a.log"; exit 1; }
A add --for device --name peer --expires 1h --out "$W/peer.key" --yes >>"$W/run.log" 2>&1 || { echo "FAIL add"; tail "$W/run.log"; exit 1; }
B set server "$URL" >>"$W/run.log" 2>&1
B join --invite-file "$W/peer.key" --name peer --yes >>"$W/run.log" 2>&1 || { echo "FAIL join"; tail "$W/run.log"; exit 1; }
B set l3-mode kernel >>"$W/run.log" 2>&1
( B up --dir "$W/drop" >"$W/b.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready B && break; sleep 2; done
ready B || { echo "FAIL peer L3"; tail -20 "$W/b.log"; exit 1; }
V6=$(B addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
for _ in $(seq 1 60); do ip netns exec qa ping -6 -c 1 -W 2 "$V6" >/dev/null 2>&1 && break; sleep 2; done
ip netns exec qa ping -6 -c 2 -W 2 "$V6" >/dev/null || { echo "FAIL overlay ping $V6"; tail -20 "$W/a.log"; exit 1; }
PA=$(ip netns pids qa | while read p; do [ "$(readlink /proc/$p/exe)" = "$BIN" ] && echo $p; done | tr '\n' ' ')
PB=$(ip netns pids qb | while read p; do [ "$(readlink /proc/$p/exe)" = "$BIN" ] && echo $p; done | tr '\n' ' ')
echo "DST=$V6" > "$ENVF"; echo "PIDS=\"$PA $PB\"" >> "$ENVF"
# The peer may reach the owner's port 5201: a grant (owner store) and the port
# published to it. The peer's own store is not initialized after a join, so the
# benchmark runs its server on the owner.
A grant peer connect --yes >>"$W/run.log" 2>&1
A expose 5201 --peer peer --yes >>"$W/run.log" 2>&1
grep -h -iE "direct|route" "$W/a.log" | tail -3
echo "READY dst=$V6 pids=$PA $PB"
