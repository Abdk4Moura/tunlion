#!/usr/bin/env bash
# The simulated network for the server-down recording, run on ONE lease.
# Sourced by a pane (`. server-down-sim.sh`), or run with a subcommand:
#
#   server-down-sim.sh setup BIN PYTHON BACKEND_DIR    namespaces, server, pairing
#   server-down-sim.sh teardown                        remove all of it
#
# The topology is the `nat` one of cli/tests/lan-discovery-gates.sh:
#
#   sdA  10.89.1.1   a home machine: accepts nothing unsolicited
#   sdB  10.89.2.1   a cloud VM behind a one-to-one NAT with an open port: it is
#                    reached only at its "public" address 10.67.0.2, which no
#                    interface of B lists
#   the lease's own namespace routes between them and runs a local copy of the
#   introduction server (backend/), which sees B at 10.67.0.2
#
# A and B are paired the ordinary way (`add --for device` on A, `join` on B)
# through that server. Daemons run as the invoking user with their own HOME
# and config dir under /tmp/tl-demo/sim; nothing outside it, the namespaces
# and the SDGATE chain is touched.
#
# Functions for the pane (after sourcing):
#   A CMD...      run CMD in A's namespace, as A
#   B CMD...      run CMD in B's namespace, as B
#   server off    drop A's and B's packets to the server (iptables in each
#                 namespace); `server on` removes the drop; `server` shows the
#                 drop counters
#   restart A|B   stop that daemon and start it again (detached)

SIM=${SIM:-/tmp/tl-demo/sim}
SIM_PORT=${SIM_PORT:-8177}
SIM_PUB=10.67.0.2
SIM_U=$(id -un)

nsx() { local n=$1; shift; sudo -n ip netns exec "$n" "$@"; }
A() { nsx sdA sudo -n -u "$SIM_U" env HOME="$SIM/hA" TUNLION_CONFIG_DIR="$SIM/A" TUNLION_SERVER="http://10.89.1.254:$SIM_PORT" PATH="$SIM/bin:/usr/bin:/bin" "$@"; }
B() { nsx sdB sudo -n -u "$SIM_U" env HOME="$SIM/hB" TUNLION_CONFIG_DIR="$SIM/B" TUNLION_SERVER="http://10.89.2.254:$SIM_PORT" PATH="$SIM/bin:/usr/bin:/bin" "$@"; }

server() {
  local ns
  case "${1:-}" in
    off) for ns in sdA sdB; do nsx $ns iptables -A OUTPUT -p tcp --dport "$SIM_PORT" -j DROP; done; echo "server unreachable from A and B" ;;
    on) for ns in sdA sdB; do nsx $ns iptables -F OUTPUT; done; echo "server reachable again" ;;
    *) for ns in sdA sdB; do printf '%s: ' "$ns"; nsx $ns iptables -L OUTPUT -v -n -x | awk '/DROP/ {print $1 " packets dropped to the server"; f=1} END {if (!f) print "no drop rule"}'; done ;;
  esac
}

restart() {
  local who=${1:?A or B}
  "$who" tunlion down --yes >/dev/null 2>&1
  "$who" tunlion up --detach
}

sim_net() {
  local n
  for n in sdA sdB; do sudo -n ip netns del $n 2>/dev/null; sudo -n ip netns add $n; nsx $n ip link set lo up; done
  sudo -n ip link add sda0 type veth peer name sda1; sudo -n ip link set sda1 netns sdA
  sudo -n ip link add sdb0 type veth peer name sdb1; sudo -n ip link set sdb1 netns sdB
  sudo -n ip addr add 10.89.1.254/24 dev sda0; sudo -n ip link set sda0 up
  sudo -n ip addr add 10.89.2.254/24 dev sdb0; sudo -n ip link set sdb0 up
  nsx sdA ip addr add 10.89.1.1/24 dev sda1; nsx sdA ip link set sda1 up; nsx sdA ip route add default via 10.89.1.254
  nsx sdB ip addr add 10.89.2.1/24 dev sdb1; nsx sdB ip link set sdb1 up; nsx sdB ip route add default via 10.89.2.254
  sudo -n sysctl -qw net.ipv4.ip_forward=1
  # B's public address: DNAT to B, and what the server sees B connect from.
  sudo -n iptables -t nat -A PREROUTING -d "$SIM_PUB" -j DNAT --to-destination 10.89.2.1
  sudo -n iptables -t nat -A INPUT -s 10.89.2.1 -p tcp --dport "$SIM_PORT" -j SNAT --to-source "$SIM_PUB"
  sudo -n ip route replace "$SIM_PUB/32" dev sdb0
  sudo -n iptables -N SDGATE 2>/dev/null; sudo -n iptables -F SDGATE
  sudo -n iptables -C FORWARD -j SDGATE 2>/dev/null || sudo -n iptables -I FORWARD 1 -j SDGATE
  # Open while pairing; sim_nat closes it.
  sudo -n iptables -A SDGATE -s 10.89.0.0/16 -d 10.89.0.0/16 -j ACCEPT
}

# The nat topology: inbound to B only through its public address; nothing
# unsolicited to A. Then the instrument: the topology must be what it claims.
sim_nat() {
  sudo -n iptables -F SDGATE
  sudo -n iptables -A SDGATE -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  sudo -n iptables -A SDGATE -s 10.89.1.0/24 -d 10.89.2.1 -m conntrack --ctstate DNAT -j ACCEPT
  sudo -n iptables -A SDGATE -s 10.89.0.0/16 -d 10.89.0.0/16 -j DROP
  sudo -n conntrack -F >/dev/null 2>&1 || true
  if nsx sdA ping -c1 -W2 10.89.2.1 >/dev/null 2>&1; then echo "REFUSED: A reaches B's own address" >&2; return 3; fi
  if nsx sdB ping -c1 -W2 10.89.1.1 >/dev/null 2>&1; then echo "REFUSED: B reaches A unsolicited" >&2; return 3; fi
  nsx sdA ping -c1 -W2 "$SIM_PUB" >/dev/null 2>&1 || { echo "REFUSED: A does not reach B's public address" >&2; return 3; }
}

sim_setup() {
  local bin=${1:?BIN} py=${2:?PYTHON} backend=${3:?BACKEND_DIR}
  sim_teardown >/dev/null 2>&1
  mkdir -p "$SIM/bin" "$SIM/hA" "$SIM/hB" "$SIM/A" "$SIM/B"
  cp "$bin" "$SIM/bin/tunlion.new.$$" && mv -f "$SIM/bin/tunlion.new.$$" "$SIM/bin/tunlion"
  sim_net || return 3
  ( cd "$backend" && exec env PORT="$SIM_PORT" FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
      FIL_CLAIM_LIMIT=1000000 "$py" app.py ) >"$SIM/backend.log" 2>&1 3>&- 9>&- &
  echo $! > "$SIM/backend.pid"
  local i
  for i in $(seq 1 40); do curl -fsS "http://127.0.0.1:$SIM_PORT/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
  curl -fsS "http://127.0.0.1:$SIM_PORT/api/health" >/dev/null || { echo "no server; log:" >&2; tail -20 "$SIM/backend.log" >&2; return 2; }
  A tunlion setup --posture files --primary-device --yes --name sim-a --phrase-out "$SIM/A/recovery.txt" </dev/null >"$SIM/init.log" 2>&1 || { echo "init failed:" >&2; tail -5 "$SIM/init.log" >&2; return 2; }
  A tunlion up --detach >/dev/null
  A tunlion add --for sim-b --allow shell,transfer --expires 2h --yes --out "$SIM/b.invite" >/dev/null 2>&1 \
    || { echo "add failed" >&2; return 2; }
  B tunlion join --invite-file "$SIM/b.invite" --name sim-b </dev/null >"$SIM/join.log" 2>&1 || { echo "join failed:" >&2; tail -5 "$SIM/join.log" >&2; return 2; }
  # Paired on an open network; now B goes behind its one-to-one NAT and A
  # behind its home NAT, and both daemons start again on that topology.
  A tunlion down --yes >/dev/null 2>&1; B tunlion down --yes >/dev/null 2>&1
  sim_nat || return 3
  A tunlion up --detach >/dev/null
  B tunlion up --detach >/dev/null
  echo "sim ready"
}

sim_teardown() {
  local w
  for w in A B; do [ -d "$SIM/$w" ] && "$w" tunlion down --yes >/dev/null 2>&1; done
  [ -f "$SIM/backend.pid" ] && kill "$(cat "$SIM/backend.pid")" 2>/dev/null
  sudo -n pkill -f "$SIM/bin/tunlion" 2>/dev/null
  sudo -n ip netns del sdA 2>/dev/null; sudo -n ip netns del sdB 2>/dev/null
  sudo -n ip link del sda0 2>/dev/null; sudo -n ip link del sdb0 2>/dev/null
  sudo -n iptables -t nat -D PREROUTING -d "$SIM_PUB" -j DNAT --to-destination 10.89.2.1 2>/dev/null
  sudo -n iptables -t nat -D INPUT -s 10.89.2.1 -p tcp --dport "$SIM_PORT" -j SNAT --to-source "$SIM_PUB" 2>/dev/null
  sudo -n ip route del "$SIM_PUB/32" 2>/dev/null
  sudo -n iptables -D FORWARD -j SDGATE 2>/dev/null; sudo -n iptables -F SDGATE 2>/dev/null; sudo -n iptables -X SDGATE 2>/dev/null
  rm -rf "$SIM"
  echo "sim removed"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  case "${1:-}" in
    setup) shift; sim_setup "$@" ;;
    teardown) sim_teardown ;;
    *) sed -n '2,8p' "$0"; exit 2 ;;
  esac
fi
