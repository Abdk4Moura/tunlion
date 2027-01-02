#!/usr/bin/env bash
# Local discovery with the signaling server blocked (docs/protocol/local-discovery.md).
#
# Two paired daemons in their own network namespaces on one machine, three
# topologies, each run the same way:
#
#   learn    with the server up the daemons link and exchange the lan hello;
#            each side has the other's presence key and addresses on disk
#   reach    the server is then BLOCKED (iptables DROP: connects time out, the
#            harder case than a refusal), both daemons restart, and
#            `reach boxb` from A answers over a link whose route is `lan`
#   send     a one-shot `send --to boxb` from A delivers the file, byte exact,
#            with the server still blocked
#   denied   with network.transports=direct,relay on both sides (lan off),
#            the same reach and send FAIL; nothing reaches B
#
# Topologies:
#   lan      one switch (a bridge in its own namespace); the only path between
#            A and B. Before the blocked phase B's address on it is CHANGED,
#            so the remembered address is stale and only a multicast or
#            broadcast beacon can find B. A stranger M on the same switch
#            captures every beacon and must learn nothing identifying
#            (stranger-blind).
#   wg       a WireGuard tunnel (POINTOPOINT, no multicast, no ARP) is the only
#            path; the underlay carries UDP 51820 only. B's tunnel address is
#            changed before the blocked phase, so only the bounded unicast
#            sweep of the tunnel prefix can find B. doctor must class the
#            tunnel p2p (p2p-class). Falls back to an ipip tunnel (also
#            point-to-point, no multicast) when WireGuard is unavailable, and
#            says so.
#   routed   A and B on different subnets behind a router, the analog of two
#            hosts with different public IPs: no shared link, no multicast,
#            only the addresses remembered from the hello.
#   nat      B is a cloud VM behind a one-to-one NAT with an open port: it is
#            reached only at a "public" address (10.66.0.2, DNAT to B) that no
#            interface of B lists, so its hello cannot carry it. A accepts
#            nothing unsolicited (a home NAT). The server sees B at the public
#            address, so the first link is direct to it. With the server
#            blocked, A re-dials the far address of that last working path
#            (`path` in lan-peers.json, #931): path-kept, reach-lan, send-lan.
#            Then B's inbound is closed too, so both sides are behind NAT, and
#            nothing reconnects (both-nat): that case needs a rendezvous.
#   natrtc   the nat topology, but the first link is WebRTC (the direct-QUIC
#            race forced to fail, TUNLION_DIRECT_TEST_BLOCK=1 with
#            hole-punching off, TUNLION_HOLEPUNCH=0: the punch now races
#            beside rung 1 by default and the local STUN server would let it
#            win, where before the block alone left only WebRTC; a daemon takes
#            direct QUIC whatever TUNLION_DIRECT says, to avoid glare) over
#            ICE with a local STUN server that sees B
#            at its public address: B's server-reflexive candidate is the
#            only pair that works (on-webrtc). The far address of that ICE
#            pair is kept as the path too (#941), and the server-blocked
#            re-dial reaches it the same way: path-kept, reach-lan, send-lan.
#
# Needs root (sudo) for namespaces; daemons run as the invoking user, so the
# L3 overlay is the userspace one and nothing outside $WORK is touched.
#   TUNLION_BIN=/path/to/tunlion ./lan-discovery-gates.sh [lan|wg|routed ...]
# Exit: 0 all pass, 1 a gate failed, 3 refused (a precondition is missing).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT="${LAN_GATE_PORT:-8140}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${LAN_GATE_TMP:-${TMPDIR:-/tmp}}/wt-lan.XXXXXX")"
DA="$WORK/A"; DB="$WORK/B"
U="$(id -un)"
SCENARIOS=("$@"); [ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=(lan wg routed nat natrtc)
# The STUN server both devices list (their `stun` setting, the only STUN a
# client asks; a server's advertised STUN is ignored): the natrtc STUN
# server, which runs only in that scenario (elsewhere nothing answers there,
# as with the default public STUN from inside a namespace).
STUN_PORT=3478
GATE_STUN="stun:10.88.2.254:$STUN_PORT"

source "$HERE/lib/fixture.sh"

refuse() { echo "REFUSED: $*"; exit 3; }
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
$SUDO true 2>/dev/null || refuse "needs passwordless sudo for network namespaces"
command -v ip >/dev/null || refuse "needs iproute2"
command -v iptables >/dev/null || refuse "needs iptables"
[ -x "$BIN" ] || refuse "no binary at $BIN"

NSS=(lanA lanB lanS lanM)
cleanup() {
  for p in "${PIDS[@]:-}"; do $SUDO kill "$p" 2>/dev/null; done
  $SUDO pkill -f "$WORK/" 2>/dev/null
  for n in "${NSS[@]}"; do $SUDO ip netns del "$n" 2>/dev/null; done
  $SUDO ip link del va0 2>/dev/null; $SUDO ip link del vb0 2>/dev/null
  $SUDO iptables -D FORWARD -j LANGATE 2>/dev/null; $SUDO iptables -F LANGATE 2>/dev/null; $SUDO iptables -X LANGATE 2>/dev/null
  nat_rules -D 2>/dev/null
  stun_rules -D 2>/dev/null
  fixture_cleanup
}
trap cleanup EXIT
PIDS=()

nsx() { local n="$1"; shift; $SUDO ip netns exec "$n" "$@"; }
# Run as the invoking user inside a namespace, with that side's config.
asA() { nsx lanA $SUDO -u "$U" env HOME="$WORK/hA" TUNLION_CONFIG_DIR="$DA" "$@"; }
asB() { nsx lanB $SUDO -u "$U" env HOME="$WORK/hB" TUNLION_CONFIG_DIR="$DB" "$@"; }

# ---------------------------------------------------------------- base net --
# Each side reaches the root namespace (and the server there) over its own
# veth. Root forwards between the two subnets only as LANGATE allows.
base_net() {
  for n in "${NSS[@]}"; do $SUDO ip netns del "$n" 2>/dev/null; $SUDO ip netns add "$n"; nsx "$n" ip link set lo up; done
  $SUDO ip link add va0 type veth peer name va1; $SUDO ip link set va1 netns lanA
  $SUDO ip link add vb0 type veth peer name vb1; $SUDO ip link set vb1 netns lanB
  $SUDO ip addr add 10.88.1.254/24 dev va0; $SUDO ip link set va0 up
  $SUDO ip addr add 10.88.2.254/24 dev vb0; $SUDO ip link set vb0 up
  nsx lanA ip addr add 10.88.1.1/24 dev va1; nsx lanA ip link set va1 up; nsx lanA ip route add default via 10.88.1.254
  nsx lanB ip addr add 10.88.2.1/24 dev vb1; nsx lanB ip link set vb1 up; nsx lanB ip route add default via 10.88.2.254
  $SUDO sysctl -qw net.ipv4.ip_forward=1
  $SUDO iptables -N LANGATE 2>/dev/null; $SUDO iptables -F LANGATE
  $SUDO iptables -C FORWARD -j LANGATE 2>/dev/null || $SUDO iptables -I FORWARD 1 -j LANGATE
}
forward_none()   { $SUDO iptables -F LANGATE; $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -j DROP; }
forward_all()    { $SUDO iptables -F LANGATE; $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -j ACCEPT; }
forward_udp()    { $SUDO iptables -F LANGATE
                   $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -p udp --dport "$1" -j ACCEPT
                   $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -p udp --sport "$1" -j ACCEPT
                   # $2: an extra IP protocol the tunnel needs (4 for ipip). Never
                   # all of UDP: then QUIC would cross the underlay and the gate
                   # would not be testing the tunnel at all.
                   [ -n "${2:-}" ] && $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -p "$2" -j ACCEPT
                   $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -j DROP; }
block_server()   { nsx lanA iptables -A OUTPUT -p tcp --dport "$PORT" -j DROP; nsx lanB iptables -A OUTPUT -p tcp --dport "$PORT" -j DROP; }
unblock_server() { nsx lanA iptables -F OUTPUT; nsx lanB iptables -F OUTPUT; }

topo_lan() {
  forward_none
  nsx lanS ip link add br0 type bridge; nsx lanS ip link set br0 up
  for s in A B M; do
    nsx lanS ip link add "s$s" type veth peer name "l$s"
    nsx lanS ip link set "l$s" netns "lan$s"
    nsx lanS ip link set "s$s" master br0; nsx lanS ip link set "s$s" up
  done
  nsx lanA ip addr add 10.77.0.1/24 dev lA; nsx lanA ip link set lA up
  nsx lanB ip addr add 10.77.0.2/24 dev lB; nsx lanB ip link set lB up
  nsx lanM ip addr add 10.77.0.3/24 dev lM; nsx lanM ip link set lM up
}
# Both sides move: no remembered address on the switch is right any more, so
# only a beacon can bring them together.
move_lan() {
  nsx lanA ip addr del 10.77.0.1/24 dev lA; nsx lanA ip addr add 10.77.0.8/24 dev lA
  nsx lanB ip addr del 10.77.0.2/24 dev lB; nsx lanB ip addr add 10.77.0.9/24 dev lB
}

TUNNEL=""
topo_wg() {
  if nsx lanA ip link add wg0 type wireguard 2>/dev/null && command -v wg >/dev/null; then
    TUNNEL=wireguard
    nsx lanB ip link add wg0 type wireguard
    # Key FILES: sudo closes inherited descriptors, so <(...) would hand wg
    # an unreadable path and leave the tunnel keyless (and silent).
    (umask 077; wg genkey > "$WORK/wg-a.key"; wg genkey > "$WORK/wg-b.key")
    # The wg ARM IS OPTIONAL, the instrument is not. Some hosts expose the
    # wireguard netlink interface but not a wg tool that can read a key file
    # (a confined wrapper answers "fopen: Permission denied"), and the ipip
    # arm below is an equally valid underlay: the gates assert discovery, not
    # the tunnel type. Fall back loudly instead of refusing the whole script,
    # so a broken wg install cannot masquerade as a LAN-discovery failure.
    if wg_err=$( { nsx lanA wg set wg0 listen-port 51820 private-key "$WORK/wg-a.key" peer "$(wg pubkey < "$WORK/wg-b.key")" endpoint 10.88.2.1:51820 allowed-ips 10.99.0.0/24 persistent-keepalive 5 \
        && nsx lanB wg set wg0 listen-port 51820 private-key "$WORK/wg-b.key" peer "$(wg pubkey < "$WORK/wg-a.key")" endpoint 10.88.1.1:51820 allowed-ips 10.99.0.0/24 persistent-keepalive 5; } 2>&1 ); then
      forward_udp 51820
    else
      echo "wireguard arm unavailable here ($wg_err); falling back to ipip"
      nsx lanA ip link del wg0 2>/dev/null
      nsx lanB ip link del wg0 2>/dev/null
      TUNNEL=ipip
      nsx lanA ip tunnel add wg0 mode ipip local 10.88.1.1 remote 10.88.2.1
      nsx lanB ip tunnel add wg0 mode ipip local 10.88.2.1 remote 10.88.1.1
      forward_udp 51820 4
    fi
  else
    nsx lanA ip link del wg0 2>/dev/null
    TUNNEL=ipip
    nsx lanA ip tunnel add wg0 mode ipip local 10.88.1.1 remote 10.88.2.1
    nsx lanB ip tunnel add wg0 mode ipip local 10.88.2.1 remote 10.88.1.1
    forward_udp 51820 4
  fi
  nsx lanA ip addr add 10.99.0.1/24 dev wg0; nsx lanA ip link set wg0 up
  nsx lanB ip addr add 10.99.0.2/24 dev wg0; nsx lanB ip link set wg0 up
  # The instrument must be present: a tunnel that carries nothing would make
  # every result below about something else.
  local i; for i in 1 2 3 4 5; do nsx lanA ping -c1 -W2 10.99.0.2 >/dev/null 2>&1 && break; sleep 1; done
  nsx lanA ping -c1 -W2 10.99.0.2 >/dev/null 2>&1 || refuse "the $TUNNEL tunnel does not carry packets"
  # And the underlay must not: only UDP 51820 crosses it.
  if nsx lanA ping -c1 -W2 10.88.2.1 >/dev/null 2>&1; then refuse "the underlay passes more than the tunnel"; fi
  echo "tunnel: $TUNNEL (carries packets; underlay closed to everything else)"
}
# Both ends renumber: only the unicast sweep of the tunnel prefix can find
# the peer (no multicast, no ARP on a point-to-point tunnel).
move_wg() {
  nsx lanA ip addr del 10.99.0.1/24 dev wg0; nsx lanA ip addr add 10.99.0.6/24 dev wg0
  nsx lanB ip addr del 10.99.0.2/24 dev wg0; nsx lanB ip addr add 10.99.0.7/24 dev wg0
}

topo_routed() { forward_all; }
move_routed() { :; }

# B's public address: DNAT to B, and what the server sees B connect from.
NAT_PUB=10.66.0.2
nat_rules() { # $1 = -A or -D
  $SUDO iptables -t nat "$1" PREROUTING -d "$NAT_PUB" -j DNAT --to-destination 10.88.2.1
  $SUDO iptables -t nat "$1" INPUT -s 10.88.2.1 -p tcp --dport "$PORT" -j SNAT --to-source "$NAT_PUB"
}
topo_nat() {
  nat_rules -D 2>/dev/null
  nat_rules -A
  $SUDO ip route replace "$NAT_PUB/32" dev vb0
  $SUDO iptables -F LANGATE
  $SUDO iptables -A LANGATE -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # Inbound to B only through its public address; nothing unsolicited to A.
  $SUDO iptables -A LANGATE -s 10.88.1.0/24 -d 10.88.2.1 -m conntrack --ctstate DNAT -j ACCEPT
  $SUDO iptables -A LANGATE -s 10.88.0.0/16 -d 10.88.0.0/16 -j DROP
  # The instrument: B answers at its public address, not at its own.
  nsx lanB "$PYV" -I -c 'import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("0.0.0.0",47999));s.settimeout(6);d,a=s.recvfrom(64);s.sendto(d,a)' &
  local probe=$!; sleep 0.5
  local got
  got=$(nsx lanA "$PYV" -I -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b"x",("'"$NAT_PUB"'",47999));print(s.recvfrom(64)[1][0])' 2>&1)
  wait "$probe" 2>/dev/null
  [ "$got" = "$NAT_PUB" ] || refuse "the nat topology does not carry A to B's public address ($got)"
  if nsx lanA ping -c1 -W2 10.88.2.1 >/dev/null 2>&1; then refuse "A reaches B's own address; the nat topology is open"; fi
  if nsx lanB ping -c1 -W2 10.88.1.1 >/dev/null 2>&1; then refuse "B reaches A unsolicited; the nat topology is open"; fi
}
move_nat() { :; }
# Close B's public address: now both sides are behind NAT.
close_nat() { $SUDO iptables -D LANGATE -s 10.88.1.0/24 -d 10.88.2.1 -m conntrack --ctstate DNAT -j ACCEPT; }
# natrtc: the nat topology plus a STUN server in the root namespace. B's
# queries to it are source-NATed to B's public address, as a home or cloud
# NAT would map them, so B's server-reflexive candidate is 10.66.0.2.
stun_rules() { # $1 = -A or -D
  $SUDO iptables -t nat "$1" INPUT -s 10.88.2.1 -p udp --dport "$STUN_PORT" -j SNAT --to-source "$NAT_PUB"
}
STUN_PID=""
topo_natrtc() {
  topo_nat
  stun_rules -D 2>/dev/null
  stun_rules -A
  [ -n "$STUN_PID" ] && $SUDO kill "$STUN_PID" 2>/dev/null
  # A minimal RFC 5389 server: a Binding success with XOR-MAPPED-ADDRESS.
  "$PYV" -I -c '
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    d, (ip, port) = s.recvfrom(2048)
    if len(d) < 20 or struct.unpack("!H", d[:2])[0] != 0x0001 or d[4:8] != b"\x21\x12\xa4\x42":
        continue
    addr = struct.unpack("!I", socket.inet_aton(ip))[0] ^ 0x2112A442
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, port ^ 0x2112, addr)
    s.sendto(struct.pack("!HH", 0x0101, len(attr)) + d[4:20] + attr, (ip, port))
' "$STUN_PORT" &
  STUN_PID=$!; PIDS+=("$STUN_PID"); sleep 0.5
  # The instrument: STUN from B maps to B's public address, from A to A's own.
  local q='import os,socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)
s.sendto(struct.pack("!HHI",1,0,0x2112A442)+os.urandom(12),("10.88.2.254",int(sys.argv[1])))
d=s.recv(2048);print(socket.inet_ntoa(struct.pack("!I",struct.unpack("!I",d[28:32])[0]^0x2112A442)))'
  local mb ma
  mb=$(nsx lanB "$PYV" -I -c "$q" "$STUN_PORT" 2>&1)
  ma=$(nsx lanA "$PYV" -I -c "$q" "$STUN_PORT" 2>&1)
  [ "$mb" = "$NAT_PUB" ] || refuse "natrtc: STUN does not map B to its public address ($mb)"
  [ "$ma" = 10.88.1.1 ] || refuse "natrtc: STUN does not map A to its own address ($ma)"
}
move_natrtc() { :; }
# The learn phase's link is WebRTC, not relayed: A's daemon describes its
# path by an ICE candidate pair (only a WebRTC link has one) to B's public
# address.
on_webrtc() {
  asA timeout 15 "$BIN" reach boxb --timeout 5 --json > "$WORK/natrtc-reach.json" 2>&1
  "$PYV" -I - "$WORK/natrtc-reach.json" "$NAT_PUB" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
docs = [json.loads(l) for l in raw.splitlines() if l.strip().startswith("{")]
def walk(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x)
paths = [d for doc in docs for d in walk(doc) if "cand" in d]
good = [p for p in paths if not p.get("relay") and "srflx" in p["cand"] and sys.argv[2] in str(p.get("remote"))]
print(good[0]["cand"] + " to " + str(good[0]["remote"]) if good else "no unrelayed ICE pair to %s in: %s" % (sys.argv[2], raw.strip()[:400]))
sys.exit(0 if good else 1)
PY
}
# A's record of boxb holds the public address of the working path.
path_kept() {
  local deadline=$(( $(date +%s) + 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    "$PYV" -I -c 'import json,sys; v=json.load(open(sys.argv[1])); sys.exit(0 if v.get("boxb",{}).get("path",{}).get("ip")==sys.argv[2] else 1)' \
      "$DA/lan-peers.json" "$NAT_PUB" 2>/dev/null && return 0
    sleep 2
  done
  return 1
}

# ---------------------------------------------------------------- daemons --
DPIDS=()
start_daemons() { # $@ = extra env, e.g. TUNLION_TRANSPORTS=direct,relay
  asA env "$@" TUNLION_LOG=debug TUNLION_NAME=boxa "$BIN" --server "http://10.88.1.254:$PORT" up --dir "$WORK/Adrop" >>"$WORK/upA.log" 2>&1 &
  DPIDS+=($!)
  asB env "$@" TUNLION_LOG=debug TUNLION_NAME=boxb "$BIN" --server "http://10.88.2.254:$PORT" up --dir "$WORK/Bdrop" >>"$WORK/upB.log" 2>&1 &
  DPIDS+=($!)
}
stop_daemons() {
  for p in "${DPIDS[@]:-}"; do $SUDO kill "$p" 2>/dev/null; done
  $SUDO pkill -f "TUNLION_CONFIG_DIR=$WORK" 2>/dev/null
  $SUDO pkill -u "$U" -f "$BIN .*up --dir $WORK" 2>/dev/null
  sleep 2; DPIDS=()
}

# Poll until `reach boxb` from A prints a pong whose route is lan.
reach_lan() {
  local deadline=$(( $(date +%s) + ${1:-75} )) out
  while [ "$(date +%s)" -lt "$deadline" ]; do
    out=$(asA timeout 15 "$BIN" reach boxb --timeout 5 2>&1)
    if grep -q "pong via .*(lan" <<<"$out"; then echo "$out" | grep "pong via"; return 0; fi
    sleep 3
  done
  echo "last reach output: $out"; return 1
}

learned() { # both sides hold the other's record with a key and addresses
  local deadline=$(( $(date +%s) + 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if grep -q '"boxb"' "$DA/lan-peers.json" 2>/dev/null && grep -q '"boxa"' "$DB/lan-peers.json" 2>/dev/null \
       && grep -q '"pk": "[0-9a-f]\{64\}"' "$DA/lan-peers.json" && grep -q '"pk": "[0-9a-f]\{64\}"' "$DB/lan-peers.json"; then
      return 0
    fi
    sleep 2
  done
  return 1
}

capture_start() { # stranger M records every datagram to the discovery port
  nsx lanM "$PYV" -I -c '
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 47820))
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("239.255.84.76"), socket.inet_aton("10.77.0.3")))
s.settimeout(1.0)
out = open(sys.argv[1], "w")
end = time.time() + float(sys.argv[2])
while time.time() < end:
    try:
        d, a = s.recvfrom(4096)
    except socket.timeout:
        continue
    out.write("%s %s\n" % (a[0], d.hex())); out.flush()
' "$WORK/captured.txt" "${1:-90}" &
  PIDS+=($!)
}

stranger_blind() {
  # shellcheck disable=SC2086 # one argument per secret
  "$PYV" -I - "$WORK/captured.txt" "$DA/lan.key" "$DB/lan.key" $SECRETS <<'PY'
import sys
lines = [l.split() for l in open(sys.argv[1]) if l.strip()]
beacons = [bytes.fromhex(h) for _, h in lines]
secrets = [bytes.fromhex(open(sys.argv[2]).read().strip()), bytes.fromhex(open(sys.argv[3]).read().strip())] + [bytes.fromhex(s) for s in sys.argv[4:]]
# Every 4-byte window of a 32-byte key or secret is searched for; a shorter
# input would search an empty window, which every beacon "carries".
short = [len(k) for k in secrets if len(k) != 32]
if short:
    print("an input key or secret is not 32 bytes (%s): nothing was checked" % short); sys.exit(1)
names = [b"boxa", b"boxb"]
presence = [b for b in beacons if len(b) == 34 and b[3] == 1]
if len(presence) < 2:
    print("too few presence beacons captured: %d" % len(presence)); sys.exit(1)
for b in beacons:
    for n in names:
        if n in b:
            print("a beacon carries a device name"); sys.exit(1)
    for k in secrets:
        for i in range(0, 29):
            if k[i:i + 4] in b:
                print("a beacon carries 4 bytes of a key or secret"); sys.exit(1)
seen = {}
for b in presence:
    for off in range(4, 32, 4):
        w = (off, b[off:off + 4])
        if w in seen:
            print("two beacons share bytes %d..%d" % (off, off + 4)); sys.exit(1)
        seen[w] = 1
print("ok: %d datagrams, %d presence beacons, nothing identifying, nothing repeated" % (len(beacons), len(presence)))
PY
}

# --------------------------------------------------------------- scenario --
run_scenario() {
  local name="$1"
  say "$name: setup"
  stop_daemons
  base_net
  "topo_$name"
  rm -rf "$DA" "$DB" "$WORK/Adrop" "$WORK/Bdrop" "$WORK/hA" "$WORK/hB"
  mkdir -p "$DA" "$DB" "$WORK/Adrop" "$WORK/Bdrop" "$WORK/hA" "$WORK/hB"
  # The pair made once in the host namespace (identities, the pairing, and
  # boxb's access store with boxa's files grant), fresh per scenario.
  cp -a "$WORK/tplA/." "$DA/"; cp -a "$WORK/tplB/." "$DB/"
  for d in "$DA" "$DB"; do
    TUNLION_CONFIG_DIR="$d" "$BIN" set stun "$GATE_STUN" >/dev/null 2>&1 \
      || fixture_die "setup: could not set the gate's STUN list in $d"
  done
  # The code pairing's secrets and every pair secret either device stores
  # now (stranger-blind checks no beacon carries any of them).
  SECRETS="$PAIR_SECRETS $(store_secrets "$DA"; store_secrets "$DB")"
  : > "$WORK/upA.log"; : > "$WORK/upB.log"

  say "$name: learn (server up)"
  unblock_server
  # natrtc: the direct-QUIC race fails in the learn phase, so the link is
  # WebRTC (on-webrtc checks it).
  if [ "$name" = natrtc ]; then start_daemons TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0; else start_daemons; fi
  if learned; then ok "$name/learn: both sides remembered the other (key + addresses)"; else bad "$name/learn: no lan hello was exchanged"; fi
  if [ "$name" = nat ] || [ "$name" = natrtc ]; then
    if path_kept; then
      ok "$name/path-kept: A remembered boxb's public address $NAT_PUB, which B's hello never listed"
    else
      bad "$name/path-kept: no path to $NAT_PUB in A's lan-peers.json"
      grep -h "direct\|warm-hold\|route:" "$WORK/upA.log" | tail -5 | sed 's/^/  upA: /'
    fi
    if grep -q "\"$NAT_PUB\"" "$DA/lan-peers.json" && "$PYV" -I -c 'import json,sys; v=json.load(open(sys.argv[1])); sys.exit(1 if any(a["ip"]==sys.argv[2] for a in v["boxb"]["addrs"]) else 0)' "$DA/lan-peers.json" "$NAT_PUB"; then
      ok "$name/not-in-hello: the public address is only the path, not a hello address"
    else
      bad "$name/not-in-hello: the public address is not (only) the remembered path"
    fi
  fi
  if [ "$name" = natrtc ]; then
    if w=$(on_webrtc); then ok "natrtc/on-webrtc: the link the path came from is WebRTC, ICE $w"
    else bad "natrtc/on-webrtc: the learn-phase link was not an unrelayed WebRTC link ($w)"; fi
  fi
  stop_daemons

  say "$name: server blocked"
  "move_$name"
  block_server
  [ "$name" = lan ] && capture_start 100
  start_daemons
  if line=$(reach_lan 90); then ok "$name/reach-lan: $line"; else bad "$name/reach-lan: no lan link with the server blocked ($line)"; fi
  # On the tunnel topology the link must ride the tunnel, nothing else.
  if [ "$name" = wg ]; then
    if grep -q "pong via 10\.99\.0\." <<<"$line"; then ok "wg/on-tunnel: the lan link rides the $TUNNEL tunnel"
    else bad "wg/on-tunnel: the link did not ride the tunnel ($line)"; fi
  fi
  # Evidence of how they met: the daemons' own lines.
  grep -h "lan: \(linked to\|accepted\)" "$WORK/upA.log" "$WORK/upB.log" | sed 's/^/  evidence: /' | head -4
  head -c 300000 /dev/urandom > "$WORK/payload-$name.bin"
  chmod a+r "$WORK/payload-$name.bin"
  out=$(asA timeout 90 "$BIN" --server "http://10.88.1.254:$PORT" send "$WORK/payload-$name.bin" --to boxb --timeout 60 2>&1); rc=$?
  got="$WORK/Bdrop/payload-$name.bin"
  if [ -f "$got" ] && cmp -s "$got" "$WORK/payload-$name.bin"; then ok "$name/send-lan: file delivered byte exact, server blocked"
  else bad "$name/send-lan: rc=$rc, not delivered: $(printf '%s' "$out" | tail -3 | tr '\n' ' ')"; fi
  if [ "$name" = wg ]; then
    dstart=$(date +%s)
    asA timeout 30 "$BIN" doctor --json > "$WORK/doctor-wg.out" 2> "$WORK/doctor-wg.err"; drc=$?
    dsecs=$(( $(date +%s) - dstart ))
    cls=$("$PYV" -I -c 'import json,sys; v=json.load(sys.stdin); print([i["class"] for i in v["lan"]["interfaces"] if i["name"]=="wg0"])' < "$WORK/doctor-wg.out" 2>&1)
    if [ "$cls" = "['p2p']" ]; then ok "wg/p2p-class: doctor classes the $TUNNEL tunnel p2p by its flags"; else
      # A fixed description: the class list is read from the document, and
      # the document is not printed (it can carry the configured server URL).
      bad "wg/p2p-class: doctor did not class the $TUNNEL tunnel exactly p2p"
      # Failure-only evidence: how the doctor run ended and the shape of what
      # it printed, allowlisted constants only (cli/tests/doctor_shape.py).
      echo "  doctor: rc=$drc in ${dsecs}s, stdout $(wc -c < "$WORK/doctor-wg.out") bytes, stderr $(wc -l < "$WORK/doctor-wg.err") lines"
      "$PYV" -I "$HERE/doctor_shape.py" < "$WORK/doctor-wg.out" 2>/dev/null | head -n 6
    fi
  fi
  if [ "$name" = lan ]; then
    sleep 5
    if r=$(stranger_blind); then ok "lan/stranger-blind: $r"; else bad "lan/stranger-blind: $r"; fi
  fi
  stop_daemons

  if [ "$name" = nat ]; then
    say "nat: both behind NAT (B's public address closed), server blocked"
    close_nat
    start_daemons
    if line=$(reach_lan 45); then
      bad "nat/both-nat: a link formed with both sides behind NAT ($line)"
    else
      ok "nat/both-nat: with neither side reachable nothing reconnects without a rendezvous, as documented"
    fi
    stop_daemons
  fi

  say "$name: denied arm (network.transports=direct,relay)"
  rm -f "$WORK/Bdrop/"*
  start_daemons TUNLION_TRANSPORTS=direct,relay
  sleep 25
  out=$(asA timeout 20 "$BIN" reach boxb --timeout 5 2>&1); rrc=$?
  denied_reach=1; grep -q "pong via" <<<"$out" && denied_reach=0
  asA env TUNLION_TRANSPORTS=direct,relay timeout 40 "$BIN" --server "http://10.88.1.254:$PORT" send "$WORK/payload-$name.bin" --to boxb --timeout 15 >/dev/null 2>&1; rc=$?
  # A denied arm is only evidence if the commands RAN: 126/127 is "could not
  # execute", which would make this pass vacuously.
  if [ "$rc" = 126 ] || [ "$rc" = 127 ] || [ "$rrc" = 126 ] || [ "$rrc" = 127 ]; then
    bad "$name/denied: the denied-arm commands did not run (reach rc=$rrc, send rc=$rc)"
  elif [ "$denied_reach" = 1 ] && [ "$rc" != 0 ] && [ ! -f "$WORK/Bdrop/payload-$name.bin" ]; then
    ok "$name/denied: with lan off nothing reached boxb (send rc=$rc)"
  else
    bad "$name/denied: lan off but reach answered ($denied_reach=0 means it did) or send delivered (rc=$rc)"
  fi
  if grep -q "beacon\|lan: linked" "$WORK/upA.log" 2>/dev/null; then :; fi
  stop_daemons
  unblock_server
  cp "$WORK/upA.log" "$WORK/$name-upA.log"; cp "$WORK/upB.log" "$WORK/$name-upB.log"
}

start_backend
# Pair boxa and boxb once, in the host namespace (the backend answers on
# 127.0.0.1 there), and grant boxa files on boxb with owner proof.
mkdir -p "$WORK/tplA" "$WORK/tplB"
# The secrets the code pairing stored are kept for stranger-blind: the
# enrolment below retires that pairing (the reset device takes a new key).
access_pair "$WORK/tplA" boxa "$WORK/tplB" boxb >"$WORK/tpl.log" 2>&1 \
  && PAIR_SECRETS=$(store_secrets "$WORK/tplA"; store_secrets "$WORK/tplB") && [ -n "$PAIR_SECRETS" ] \
  && access_allow "$WORK/tplB" "$WORK/tplA" files >>"$WORK/tpl.log" 2>&1 \
  || fixture_die "setup: pairing and granting the scenario devices failed: $(tail -3 "$WORK/tpl.log" | tr '\n' ' ')"
for s in "${SCENARIOS[@]}"; do run_scenario "$s"; done

echo
echo "logs: $WORK"
echo "lan-discovery gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
[ "$FAIL" = 0 ]
