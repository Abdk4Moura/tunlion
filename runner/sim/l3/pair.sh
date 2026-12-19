# Sourced by the L3 gates: two tunlion daemons (owner in qa, a joined peer in
# qb) with the kernel L3 overlay, paired through a local signaling server in a
# third namespace (qsw) that bridges them, so no host firewall or forwarding is
# involved. Needs root, iperf3 and the backend's Python deps.
#
# In: BIN (tunlion), PY (python with the backend's deps), W (work dir).
# Out: A and B (run tunlion as owner or peer), VA and VB (overlay IPv6),
#      pair_down (remove everything), netem_on RTT_MS.
SRC=${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}
pair_down() {
  for n in qa qb qsw; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done; sleep 1
  for n in qa qb qsw; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del $n 2>/dev/null; done
}
A() { ip netns exec qa env TUNLION_CONFIG_DIR="$W/a" HOME="$W/ha" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
B() { ip netns exec qb env TUNLION_CONFIG_DIR="$W/b" HOME="$W/hb" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
netem_on() { # RTT_MS: half on each end's egress; 0 removes it
  for n in qa qb; do
    if [ "$1" = 0 ]; then ip netns exec $n tc qdisc del dev $n-v root 2>/dev/null
    else ip netns exec $n tc qdisc replace dev $n-v root netem delay $(($1 / 2))ms limit 200000; fi
  done
}
pair_up() {
  local i n URL=http://10.204.0.1:8079
  pair_down
  mkdir -p "$W/a" "$W/b" "$W/ha" "$W/hb"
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
  ( cd "$SRC/backend" && ip netns exec qsw env PORT=8079 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \
      setsid "$PY" app.py >"$W/backend.log" 2>&1 < /dev/null & )
  for _ in $(seq 1 60); do ip netns exec qa curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
  ready() { "$@" addr --json 2>/dev/null | python3 -c 'import json,sys; l=json.load(sys.stdin).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)'; }
  A set server "$URL" >/dev/null 2>&1
  A setup --posture files --primary-device --name owner --phrase-out "$W/phrase.txt" --yes >"$W/setup.log" 2>&1 || { echo "SETUP: owner setup failed"; return 2; }
  A set l3-mode kernel >/dev/null 2>&1
  ( A up >"$W/a.log" 2>&1 </dev/null & )
  for _ in $(seq 1 60); do ready A && break; sleep 2; done
  ready A || { echo "SETUP: owner L3 not ready"; tail -20 "$W/a.log"; return 2; }
  A add --for device --name peer --expires 1h --out "$W/peer.key" --yes >/dev/null 2>&1
  B set server "$URL" >/dev/null 2>&1
  B join --invite-file "$W/peer.key" --name peer --yes >"$W/join.log" 2>&1 || { echo "SETUP: join failed"; return 2; }
  B set l3-mode kernel >/dev/null 2>&1
  ( B up --dir "$W/drop" >"$W/b.log" 2>&1 </dev/null & )
  for _ in $(seq 1 60); do ready B && break; sleep 2; done
  ready B || { echo "SETUP: peer L3 not ready"; tail -20 "$W/b.log"; return 2; }
  VA=$(A addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
  VB=$(B addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
  for _ in $(seq 1 60); do ip netns exec qb ping -6 -c1 -W1 "$VA" >/dev/null 2>&1 && break; sleep 1; done
}
