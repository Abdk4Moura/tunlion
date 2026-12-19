#!/usr/bin/env bash
# The overlay MTU gate: a full-size packet either arrives or its sender is told
# why (ICMPv6 Packet Too Big), never dropped in silence.
#
# Over two paired daemons (pair.sh), at each RTT:
#  1. full size from the first moment: as soon as the link answers, a 1280-byte
#     packet (the TUN MTU) with DF crosses, five of five;
#  2. too big for the link: the peer's TUN MTU is raised past what the link
#     carries, a 1400-byte DF ping is sent, and the sender must get Packet Too
#     Big (ping reports it) instead of silence.
# The relayed path with a server that refuses DONT-FRAGMENT is the transport
# unit gate relay::socket_tests::a_full_size_overlay_packet_crosses_a_relay_that_refuses_dont_fragment.
#
# usage: BIN=... PY=... mtu_gate.sh [RTT_MS...]   (default: 0 20)
set -u
BIN=$(readlink -f "${BIN:?set BIN to the tunlion binary}"); PY=${PY:-python3}
W=$(mktemp -d /var/tmp/l3mtu.XXXXXX)
. "$(dirname "$0")/pair.sh"
[ "${KEEP:-0}" = 1 ] || trap pair_down EXIT
FAIL=0
ok()  { echo "  PASS  $*"; }
bad() { echo "  FAIL  $*"; FAIL=1; }
for RTT in ${@:-0 20}; do
  echo; echo "=== RTT $RTT ms"
  W=$(mktemp -d /var/tmp/l3mtu.XXXXXX)
  pair_up || exit 2
  netem_on "$RTT"
  # 1. 1280 bytes on the wire: 1232 of ICMPv6 payload + 8 + 40.
  got=$(ip netns exec qb ping -6 -M do -s 1232 -c 5 -i 0.2 -W 2 "$VA" 2>&1 | grep -oE "[0-9]+ received" | cut -d' ' -f1)
  [ "${got:-0}" = 5 ] && ok "a full-size (1280-byte) packet crosses from the first moment: 5/5" \
    || bad "a full-size (1280-byte) packet: ${got:-0}/5 arrived"
  # 2. The peer's TUN lets 1448-byte packets out; the link carries less.
  ip -n qb link set tunlion0 mtu 1500
  out=$(ip netns exec qb ping -6 -M do -s 1400 -c 3 -i 0.3 -W 2 "$VA" 2>&1)
  if echo "$out" | grep -qiE "too big|mtu ?= ?[0-9]+"; then
    ok "a packet too big for the link is answered: $(echo "$out" | grep -oiE "(packet too big|mtu ?= ?[0-9]+)" | head -1)"
  else
    bad "a packet too big for the link went unanswered: $(echo "$out" | tail -2 | tr '\n' ' ')"
  fi
  pair_down
done
echo; [ "$FAIL" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit $FAIL
