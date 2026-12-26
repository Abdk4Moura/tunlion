#!/usr/bin/env bash
# A link between two members survives a slow, bufferbloated path: the owner's
# Mac on battery Wi-Fi (2026-12-22) had a base RTT of about 220 ms, and its
# overlay RTT reached 4.2 s while 400 KB of exec output went up the link.
#
#   sudo TUNLION_BIN=/path/to/tunlion TUNLION_TEST_VENV=/path/to/python RATE=256kbit VARIANT=direct ./slow-link-gates.sh
#   (the `--features test-hooks` binary; run it at RATE=64kbit, 256kbit and 1mbit,
#   VARIANT=direct, VARIANT=relayed and VARIANT=failover)
#
# Topology, in a network namespace of the gate's own: the backend and the
# owner's device in the gate's namespace (the hub, address 10.77.0.1), member
# m1 (and later m3) in namespace m1 (10.77.1.2), member m2 in namespace m2
# (10.77.2.2), each joined to the hub by a veth pair, the hub forwarding
# between them. Only forwarded packets, the member-to-member path, are shaped:
# the hub marks them and each veth's egress sends the mark through netem
# (100 ms +- 30 ms each way, so RTT 200 ms) and then tbf at RATE with an 8 s
# queue. Signaling and the owner's links are not shaped. RTT is measured by
# ping over the shaped path, not assumed.
#
# VARIANT=relayed is a CLI pair with no direct path at all: its session is
# born over the TURN relay, as a QUIC path under the session (docs/design/
# durable-peer-session.md 6.2; owner decision 7: a relayed path is never a
# link of its own). The hub drops everything forwarded between m1 and m2
# (proved by the drop counters), runs coturn on 10.77.0.2 and hands it to the
# backend as the ICE servers. Each member's path to the relay is shaped the
# same way, both directions (the member's egress and the hub's egress towards
# it), so the relayed m1 <-> m2 path crosses two shaped legs. The pair's
# session must be a relayed QUIC session (route "relay via ..."), never a
# WebRTC link, coturn must log an ALLOCATE success and relay-port UDP must
# cross the shaped qdiscs, or the gate refuses. (It forced a relay-only
# WebRTC link before, the owner's Mac's transport of 2026-12-22, which CLI
# peers no longer carry a session on.)
#
# VARIANT=failover is the durable session's step 2 (docs/design/
# durable-peer-session.md 6.2, 6.3): the members link directly, as in
# VARIANT=direct, with coturn on 10.77.0.2 handed to them as well, so each
# direct link holds a warm relay path under its connection. The relay's
# traffic to and from the members is shaped as the direct path is. S1 runs,
# then S4; S2 and S3 do not.
#
# Gates:
#   S1 bulk     while a warm `exec m2 -- sh -c 'head -c N /dev/urandom | base64'`
#               from m1 streams (N = 400 KB, then 2 MB), a warm `exec m1 --
#               true` from m2 starts every second. Neither daemon logs "link
#               closed" or a verdict "-> Down" for the other, neither logs more
#               than one "link opened (built)" for the other, every probe
#               succeeds and the bulk output decodes to N bytes
#   S2 rebind   the same with N = 2 MB, while m2's address and source port
#               change under it (10.77.2.2 -> 10.77.2.3, the new address
#               SNATed to ports 20000-29999 as it leaves m2: a NAT rebind), and a
#               warm `shell m2 cat` from m1 opened before the rebind echoes a
#               line typed after it
#   S4 failover (VARIANT=failover) the same with N = 2 MB, while the hub
#               drops everything between m1 and m2 for 30 s and then carries
#               it again: the bulk and a warm `shell m2 cat` opened before the
#               drop carry on over the relay path under the same link (no
#               "link closed", no verdict Down, no second build), the shell
#               echoes a line typed during the drop, both daemons log the
#               switch to the relay and the return to the direct path
#   S3 kx       reports, does not fail: m3's daemon (in m1's namespace, so its
#               path to m2 shares the full queue) starts during a 2 MB bulk;
#               the time from its peer connection to m2 connecting to
#               "CHANNEL-KEYED" or "CHANNEL-KX-REFUSED", to "link opened", the
#               ping RTT over that interval, and a warm exec m3 -> m2
#
# Needs root (network namespaces, veth, iptables, netem and tbf, a tmpfs over
# /etc/ssh and /run/netns in the gate's own mount namespace). Never touches
# the host's network, its daemon or its config: every config dir is under
# $WORK. Exit 0 all passed, 1 a gate failed, 3 refused (the member pair did
# not cross the shaped path, the rebind was not exercised, or, relayed, no
# coturn, a direct path between the members, or a link not over the relay).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"

if [ -z "${SLOW_LINK_INSIDE:-}" ]; then
  if [ "$(id -u)" != 0 ]; then echo "SKIP: the gate needs root (network namespaces, netem and tbf)"; exit 0; fi
  for t in tc ip iptables unshare ping; do
    command -v "$t" >/dev/null || { echo "SKIP: needs $t"; exit 0; }
  done
  exec env SLOW_LINK_INSIDE=1 unshare --net --mount --propagation private "$0" "$@"
fi

# Inside: our own network and mount namespaces.
mount -t tmpfs none /etc/ssh 2>/dev/null || { echo "setup: could not cover /etc/ssh"; exit 2; }
mkdir -p /run/netns
mount -t tmpfs none /run/netns || { echo "setup: could not cover /run/netns"; exit 2; }
modprobe -a dummy veth sch_netem sch_tbf sch_prio cls_fw 2>/dev/null

BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8197
SERVER="http://10.77.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/wt-slow-link.XXXXXX")"
export HOME="$WORK/home"; mkdir -p "$HOME"
RATE=${RATE:-256kbit}
DA="$WORK/owner"

# shellcheck source=cli/tests/lib/fixture.sh
source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
# Returns when REGEX is in FILE, by blocking on the file's own writes.
wait_line() { grep -qE "$2" < <(timeout "$3" tail -n +1 -F "$1" 2>/dev/null); }
# A measurement interval, not a readiness wait.
interval() { timeout "$1" tail -f /dev/null; return 0; }
# A precondition did not hold: no result is reported.
refuse() { echo "REFUSED: $1"; exit 3; }

case "$RATE" in
  *mbit) RATE_BPS=$(( ${RATE%mbit} * 1000000 )) ;;
  *kbit) RATE_BPS=$(( ${RATE%kbit} * 1000 )) ;;
  *) echo "setup: RATE is <n>kbit or <n>mbit, got '$RATE'"; exit 2 ;;
esac
VARIANT=${VARIANT:-direct}
case "$VARIANT" in
  direct) ;;
  relayed|failover) command -v turnserver >/dev/null || refuse "VARIANT=$VARIANT needs coturn (turnserver)" ;;
  *) echo "setup: VARIANT is direct, relayed or failover, got '$VARIANT'"; exit 2 ;;
esac
# Runs a command in namespace $1, the gate's own (the hub) included.
nsx() { local ns=$1; shift; if [ "$ns" = hub ]; then "$@"; else ip netns exec "$ns" "$@"; fi; }

# ------------------------------------------------------------- the network --
# Anything not for 10.77.0.0/16 is refused as it is sent, so nothing waits on
# a STUN server that is not there (the template's routeless namespace fails
# the same way, at once); the default routes exist only so each device's
# default-route source address is a candidate.
ip link set lo up
ip link add d0 type dummy
ip addr add 10.77.0.1/32 dev d0
ip link set d0 up
ip route add default dev d0
iptables -A OUTPUT -o d0 ! -d 10.77.0.0/16 -j REJECT
sysctl -qw net.ipv4.ip_forward=1
for n in 1 2; do
  ip netns add "m$n"
  ip link add "h$n" type veth peer name "n$n" netns "m$n"
  ip addr add "10.77.$n.1/24" dev "h$n"
  ip link set "h$n" up
  ip -n "m$n" link set lo up
  ip -n "m$n" addr add "10.77.$n.2/24" dev "n$n"
  ip -n "m$n" link set "n$n" up
  ip -n "m$n" route add default via "10.77.$n.1"
  ip netns exec "m$n" iptables -A OUTPUT -o "n$n" ! -d 10.77.0.0/16 -j REJECT
done
# S2's rebind removes m2's first address: the second must stay.
ip netns exec m2 sysctl -qw net.ipv4.conf.n2.promote_secondaries=1
# S2's new address leaves m2 from a new port range: a NAT rebind.
ip netns exec m2 iptables -t nat -A POSTROUTING -s 10.77.2.3 -p udp -j SNAT --to-source 10.77.2.3:20000-29999
if [ "$VARIANT" != relayed ]; then
  # The member-to-member path is exactly what the hub forwards.
  iptables -t mangle -A FORWARD -j MARK --set-mark 1
  SHAPED=(hub:h1 hub:h2)
  PING_PATHS=(m2:10.77.1.2)
fi
if [ "$VARIANT" = relayed ]; then
  iptables -A FORWARD -s 10.77.1.0/24 -d 10.77.2.0/24 -j DROP
  iptables -A FORWARD -s 10.77.2.0/24 -d 10.77.1.0/24 -j DROP
  ip netns exec m1 ping -c 2 -W 1 -q 10.77.2.2 >/dev/null 2>&1 && refuse "m1 reached m2 directly through the hub"
  ip netns exec m2 ping -c 2 -W 1 -q 10.77.1.2 >/dev/null 2>&1 && refuse "m2 reached m1 directly through the hub"
  drops=$(iptables -L FORWARD -v -n -x | awk '/DROP/ && /10\.77\.[12]\.0\/24 +10\.77\.[12]\.0\/24/ {printf "%s ", $1}')
  read -r d12 d21 <<<"$drops"
  [ "${d12:-0}" -gt 0 ] && [ "${d21:-0}" -gt 0 ] || refuse "the hub's member-to-member DROP rules counted '${drops}'"
  echo "## no direct m1 <-> m2 path: the hub dropped $d12 and $d21 packets"
  SHAPED=(hub:h1 hub:h2 m1:n1 m2:n2)
  PING_PATHS=(m2:10.77.0.2 m1:10.77.0.2)
fi
if [ "$VARIANT" != direct ]; then
  # The relay has an address of its own, so its traffic is told apart from
  # the owner's: what leaves the relay towards a member and what a member
  # sends to it cross the shaped qdiscs.
  ip addr add 10.77.0.2/32 dev d0
  iptables -t mangle -A OUTPUT -s 10.77.0.2 -p udp --sport 3478 -j MARK --set-mark 1
  iptables -t mangle -A OUTPUT -s 10.77.0.2 -p icmp -j MARK --set-mark 1
  for n in 1 2; do ip netns exec "m$n" iptables -t mangle -A OUTPUT -d 10.77.0.2 -j MARK --set-mark 1; done
  [ "$VARIANT" = failover ] && SHAPED=(hub:h1 hub:h2 m1:n1 m2:n2)
  TURN_USER=tlrelay
  TURN_PASS="$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  turnserver -n --log-file=stdout --simple-log -v \
    --listening-ip=10.77.0.2 --relay-ip=10.77.0.2 --listening-port=3478 \
    --min-port=49200 --max-port=49300 --realm=tunlion.test --lt-cred-mech --no-tls --no-dtls \
    --allow-loopback-peers --user="$TURN_USER:$TURN_PASS" --no-cli \
    --pidfile="$WORK/turnserver.pid" --userdb="$WORK/turndb" >"$WORK/coturn.log" 2>&1 &
  FIX_PIDS+=($!)
  wait_line "$WORK/coturn.log" 'UDP listener opened on: 10\.77\.0\.2:3478' 20 || refuse "coturn did not open its listener: $(tail -5 "$WORK/coturn.log" | tr '\n' ' ')"
  # The backend hands these to every device as its ICE servers.
  export FIL_ICE_SERVERS="[{\"urls\":\"stun:10.77.0.2:3478\"},{\"urls\":\"turn:10.77.0.2:3478?transport=udp\",\"username\":\"$TURN_USER\",\"credential\":\"$TURN_PASS\"}]"
fi

M1=(ip netns exec m1 env TUNLION_CONFIG_DIR="$WORK/m1" "$BIN" --server "$SERVER")
M2=(ip netns exec m2 env TUNLION_CONFIG_DIR="$WORK/m2" "$BIN" --server "$SERVER")
M3=(ip netns exec m1 env TUNLION_CONFIG_DIR="$WORK/m3" "$BIN" --server "$SERVER")

# Every member log line carries its arrival time in ms (the daemon's own stamp
# is to the second; S3 times a key exchange).
cat >"$WORK/stamp.py" <<'PY'
import sys, time
r, w = sys.stdin.buffer, sys.stdout.buffer
for line in iter(r.readline, b""):
    w.write(b"%d " % (time.time() * 1000) + line)
    w.flush()
PY
MEMBER_ENV=()
up_member() {  # $1 name, $2 namespace, $3 log level
  mkdir -p "$WORK/$1-drop"
  ip netns exec "$2" env "${MEMBER_ENV[@]}" TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 TUNLION_LOG="$3" "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" \
    > >(python3 -u "$WORK/stamp.py" >"$WORK/up-$1.log") 2>&1 &
  FIX_PIDS+=($!)
}

# ------------------------------------------------------------------ the fleet --
start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate m1
enroll_delegate m2
enroll_delegate m3
up_member m1 m1 debug
up_member m2 m2 debug
for pair in m1:m2 m2:m1 m3:m2; do
  access_grant "$DA" "$WORK/${pair%%:*}" "$WORK/${pair##*:}" shell >>"$WORK/grant.log" 2>&1 \
    || fixture_die "setup: the shell grant $pair failed: $(tail -3 "$WORK/grant.log")"
done
for m in m1 m2; do
  access_store_reached "$DA" "$WORK/$m" 120 "$WORK/up-$m.log" || fixture_die "setup: $ACCESS_REACHED_WHY"
done
if [ "$VARIANT" != relayed ]; then
  "${M1[@]}" reach "$(access_key "$WORK/m2")" --until-direct --timeout 45 >/dev/null 2>&1 \
    || fixture_die "setup: m1 has no direct link to m2"
else
  wait_line "$WORK/up-m1.log" 'link opened \([a-z-]+\): .*"m2"' 120 || fixture_die "setup: m1 opened no link to m2"
  wait_line "$WORK/up-m1.log" 'link verdict [A-Za-z]+ -> Up .*name="m2".*route=relay via' 120 \
    || refuse "m1 holds no relayed QUIC session with m2: $(grep -F '"m2"' "$WORK/up-m1.log" | grep -E 'link (opened|verdict)' | tail -1)"
fi
"${M1[@]}" exec m2 -- true </dev/null >/dev/null 2>"$WORK/first.err" \
  || fixture_die "setup: the first exec m1 -> m2 failed: $(cat "$WORK/first.err")"
"${M2[@]}" exec m1 -- true </dev/null >/dev/null 2>"$WORK/first.err" \
  || fixture_die "setup: the first exec m2 -> m1 failed: $(cat "$WORK/first.err")"
pair_link=$(grep -F 'link opened' "$WORK/up-m1.log" | grep -F '"m2"' | tail -1)
echo "## m1 -> m2 link: $pair_link"
if [ "$VARIANT" = relayed ]; then
  pair_route=$(grep -F '"m2"' "$WORK/up-m1.log" | grep -E 'link verdict' | tail -1)
  case "$pair_route" in *route=relay\ via*) ;; *) refuse "the m1 -> m2 session is not a relayed QUIC session: $pair_route" ;; esac
  grep -Eqi 'ALLOCATE.*success' "$WORK/coturn.log" || refuse "coturn logged no ALLOCATE success"
fi

# --------------------------------------------------------------- the shaping --
for at in "${SHAPED[@]}"; do
  ns=${at%%:*}; dev=${at##*:}
  nsx "$ns" tc qdisc add dev "$dev" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 \
    && nsx "$ns" tc qdisc add dev "$dev" parent 1:3 handle 30: netem limit 100000 delay 100ms 30ms \
    && nsx "$ns" tc qdisc add dev "$dev" parent 30:1 handle 31: tbf rate "$RATE" burst 4kb latency 8s \
    && nsx "$ns" tc filter add dev "$dev" parent 1: protocol ip prio 1 handle 1 fw flowid 1:3 \
    || { echo "SKIP: netem, tbf or the fw filter is not available"; exit 0; }
done
# How far the shaped path reorders, reported: echo requests 2 ms apart from
# namespace $1 to $2, their sequence numbers in the order the replies arrived.
# netem's queue is sorted by send time, so under jitter a packet that drew a
# shorter delay overtakes one sent before it, as Wi-Fi, cellular and ECMP paths
# reorder too; a link must keep its rate through it.
arrival_order() {
  nsx "$1" ping -n -c 40 -i 0.002 -W 2 "$2" | grep -oE 'icmp_seq=[0-9]+' | cut -d= -f2 | tr '\n' ' '
}
rtt=""
for path in "${PING_PATHS[@]}"; do
  r=$(nsx "${path%%:*}" ping -c 10 -i 0.2 -q "${path##*:}" | awk -F/ '/rtt|round-trip/ {print $5}')
  rtt="${rtt:+$rtt + }${path%%:*} -> ${path##*:} $r"
  order=$(arrival_order "${path%%:*}" "${path##*:}")
  late=$(awk '{n = 0; m = 0; for (i = 1; i <= NF; i++) {if ($i < m) n++; if ($i > m) m = $i}; print n}' <<<"$order")
  echo "## shaped path ${path%%:*} -> ${path##*:}: $late of 40 echo replies 2 ms apart arrived after a later one (arrival order: $order)"
done
rtt_owner=$(ip netns exec m2 ping -c 5 -i 0.2 -q 10.77.0.1 | awk -F/ '/rtt|round-trip/ {print $5}')
echo "## $VARIANT shaped path at rest: ping RTT ${rtt} ms (each leg asked 200 +- 30), rate $RATE, queue 8 s"
echo "## unshaped path m2 <-> owner: ping RTT ${rtt_owner} ms"

# Bytes the tbf on $1 has sent (h1 carries m2 -> m1, the bulk's direction,
# in both variants).
tbf_sent() { tc -s qdisc show dev "$1" | awk '$1 == "qdisc" {q = $2 " " $3} q == "tbf 31:" && $1 == "Sent" {print $2; exit}'; }
# Each shaped tbf's sent bytes, drops and standing queue, one line.
tbf_state() {
  local at
  for at in "${SHAPED[@]}"; do
    nsx "${at%%:*}" tc -s qdisc show dev "${at##*:}" | awk -v at="$at" '$1 == "qdisc" {q = $2 " " $3}
      q == "tbf 31:" && $1 == "Sent" {sent = $2; drop = $7; sub(",", "", drop)}
      q == "tbf 31:" && $1 == "backlog" {printf "%s sent %s dropped %s backlog %s; ", at, sent, drop, $2}'
  done
}
# A link of the daemon logging $1 to member $3 lost (closed, or Down) since
# byte $2 of the log.
pair_losses() { tail -c +"$(($2 + 1))" "$1" | grep -E 'link closed|link verdict [A-Za-z]+ -> Down' | grep -F "\"$3\""; }
pair_builds() { tail -c +"$(($2 + 1))" "$1" | grep -F 'link opened (built)' | grep -cF "\"$3\""; }
# Seconds the bulk may take: three times its encoded size at RATE, plus 2 min.
bulk_bound() { echo $(( $1 * 4 * 8 * 3 / 3 / RATE_BPS + 120 )); }
probe() {  # $1 tag, $2 n
  local s rc
  s=$(date +%s%N)
  timeout 120 "${M2[@]}" exec m1 -- true </dev/null >/dev/null 2>"$WORK/$1.probe.$2.err"; rc=$?
  echo "$2 $rc $(( ($(date +%s%N) - s) / 1000000 ))" >>"$WORK/$1.probes"
}
probe_loop() {  # $1 tag, $2 the bulk's pid
  local i=0
  while kill -0 "$2" 2>/dev/null; do
    i=$((i + 1)); probe "$1" "$i" &
    interval 1
  done
  wait
}

# One bulk exec m1 -> m2 of $2 random bytes, probed from m2 every second; $3,
# when given, runs once the output flows. Sets WHY to what failed (empty: the
# window was clean), BULK_PID while it runs.
bulk_window() {
  local tag=$1 bytes=$2 mid=${3:-} o1 o2 sent0 path ping_pids=() loop_pid s rc secs got sent losses b1 b2 n failed slowest rtt_max=""
  WHY=""
  o1=$(stat -c %s "$WORK/up-m1.log"); o2=$(stat -c %s "$WORK/up-m2.log")
  sent0=$(tbf_sent h1)
  : >"$WORK/$tag.probes"
  for path in "${PING_PATHS[@]}"; do
    nsx "${path%%:*}" ping -D -i 0.5 "${path##*:}" >"$WORK/$tag.ping.${path%%:*}" 2>&1 &
    ping_pids+=($!)
  done
  s=$(date +%s%N)
  timeout "$(bulk_bound "$bytes")" "${M1[@]}" exec m2 -- sh -c "head -c $bytes /dev/urandom | base64" \
    </dev/null >"$WORK/$tag.out" 2>"$WORK/$tag.err" &
  BULK_PID=$!
  probe_loop "$tag" "$BULK_PID" &
  loop_pid=$!
  wait_line "$WORK/$tag.out" . 120 || WHY="$WHY; no bulk output within 120 s"
  [ -n "$mid" ] && "$mid"
  wait "$BULK_PID"; rc=$?
  secs=$(( ($(date +%s%N) - s) / 1000000000 ))
  wait "$loop_pid"
  kill "${ping_pids[@]}" 2>/dev/null; wait "${ping_pids[@]}" 2>/dev/null
  got=$(base64 -d <"$WORK/$tag.out" 2>/dev/null | wc -c)
  sent=$(( $(tbf_sent h1) - sent0 ))
  [ "$sent" -ge "$(stat -c %s "$WORK/$tag.out")" ] \
    || refuse "$tag: the shaped path carried $sent bytes of a $(stat -c %s "$WORK/$tag.out") byte bulk: the member pair did not cross it"
  losses=$(pair_losses "$WORK/up-m1.log" "$o1" m2; pair_losses "$WORK/up-m2.log" "$o2" m1)
  b1=$(pair_builds "$WORK/up-m1.log" "$o1" m2); b2=$(pair_builds "$WORK/up-m2.log" "$o2" m1)
  n=$(wc -l <"$WORK/$tag.probes")
  failed=$(awk '$2 != 0' "$WORK/$tag.probes" | wc -l)
  slowest=$(sort -k3 -n "$WORK/$tag.probes" | tail -1 | cut -d' ' -f3)
  for path in "${PING_PATHS[@]}"; do
    rtt_max="${rtt_max:+$rtt_max, }${path%%:*} $(grep -oE 'time=[0-9.]+' "$WORK/$tag.ping.${path%%:*}" | cut -d= -f2 | sort -n | tail -1)"
  done
  echo "## $tag: bulk exit $rc in ${secs}s, $got of $bytes bytes, shaped bytes $sent; $n probes, $failed failed, slowest ${slowest:-none} ms; ping RTT max ${rtt_max} ms; $(tbf_state)builds m1=$b1 m2=$b2"
  [ -n "$losses" ] && echo "$losses" | sed "s/^/## $tag link lost: /" | head -10
  [ "$rc" = 0 ] || WHY="$WHY; bulk exit $rc: $(tail -2 "$WORK/$tag.err" | tr '\n' ' ')"
  [ "$got" = "$bytes" ] || WHY="$WHY; $got of $bytes bytes"
  [ -z "$losses" ] || WHY="$WHY; link lost ($(echo "$losses" | wc -l) lines)"
  [ "$b1" -le 1 ] && [ "$b2" -le 1 ] || WHY="$WHY; builds m1=$b1 m2=$b2"
  [ "$n" -gt 0 ] && [ "$failed" = 0 ] || WHY="$WHY; $failed of $n probes failed"
  WHY=${WHY#; }
}

# ----------------------------------------------------------------------- S1 --
for bytes in 400000 2000000; do
  bulk_window "s1-$bytes" "$bytes"
  if [ -z "$WHY" ]; then
    ok "S1 bulk $bytes B at $RATE: the m1 <-> m2 link held, every probe answered, the output whole"
  else
    bad "S1 bulk $bytes B at $RATE: $WHY"
  fi
done

# Echoes a line typed before $1 (a fifo) is written and one typed after.
cat >"$WORK/holdshell.py" <<'PY'
import os, pty, select, sys, time, json, fcntl, termios, struct
go, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.execvp(argv[0], argv)
buf = b""
def until(want, secs):
    global buf
    end = time.monotonic() + secs
    while want not in buf:
        left = end - time.monotonic()
        if left <= 0: return False
        r, _, _ = select.select([fd], [], [], left)
        if r:
            try: c = os.read(fd, 65536)
            except OSError: return False
            if not c: return False
            buf += c
    return True
def done(ok, stage, ms=None):
    print(json.dumps({"ok": ok, "stage": stage, "ms": ms, "seen": buf[-200:].decode(errors="replace")}), flush=True)
    sys.exit(0)
os.write(fd, b"before\r")
if not until(b"before\r\nbefore", 60): done(False, "before")
print("ready", flush=True)
open(go).read()
t = time.monotonic()
os.write(fd, b"after\r")
ok = until(b"after\r\nafter", 120)
done(ok, "after", round((time.monotonic() - t) * 1000))
PY
summary() {
  echo
  echo "slow-link gates, $VARIANT at $RATE (path RTT ${rtt} ms at rest): $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
  [ "$FAIL" = 0 ]
}

# ----------------------------------------------------------------------- S4 --
if [ "$VARIANT" = failover ]; then
  mkfifo "$WORK/s4.go"
  m1_path0=$(stat -c %s "$WORK/up-m1.log"); m2_path0=$(stat -c %s "$WORK/up-m2.log")
  silence() {
    python3 "$WORK/holdshell.py" "$WORK/s4.go" "${M1[@]}" shell m2 cat >"$WORK/s4.shell" 2>"$WORK/s4.shell.err" &
    SHELL_PID=$!
    wait_line "$WORK/s4.shell" '^ready|"ok"' 120
    kill -0 "$BULK_PID" 2>/dev/null || WHY="$WHY; the bulk ended before the drop"
    iptables -I FORWARD -s 10.77.1.0/24 -d 10.77.2.0/24 -j DROP
    iptables -I FORWARD -s 10.77.2.0/24 -d 10.77.1.0/24 -j DROP
    echo "## s4: the hub drops everything between m1 and m2"
    timeout 30 sh -c 'echo go >"$1"' _ "$WORK/s4.go"
    interval 30
    drops=$(iptables -L FORWARD -v -n -x | awk '/DROP/ && /10\.77\.[12]\.0\/24 +10\.77\.[12]\.0\/24/ {printf "%s ", $1}')
    iptables -D FORWARD -s 10.77.1.0/24 -d 10.77.2.0/24 -j DROP
    iptables -D FORWARD -s 10.77.2.0/24 -d 10.77.1.0/24 -j DROP
    echo "## s4: the direct path carries again (the hub dropped ${drops}packets)"
    read -r d12 d21 <<<"$drops"
    [ "${d12:-0}" -gt 0 ] || [ "${d21:-0}" -gt 0 ] || refuse "s4: the hub dropped nothing between m1 and m2: the direct path was not cut"
  }
  bulk_window s4 2000000 silence
  wait "$SHELL_PID"
  shell_out=$(tail -1 "$WORK/s4.shell")
  echo "## s4: shell across the drop: $shell_out"
  python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get('ok') else 1)" "$shell_out" 2>/dev/null \
    || WHY="${WHY:+$WHY; }the shell did not echo during the drop"
  for m in m1 m2; do
    off=m1_path0; [ "$m" = m2 ] && off=m2_path0
    # The bulk can finish over the relay before the direct path is back: the
    # return comes once a probe round after the hub carries again validates
    # it, so wait for that line, bounded, before reading the route changes.
    grep -qE 'path: peer \S+ now on Direct' < <(timeout 30 tail -c +"$(( ${!off} + 1 ))" -F "$WORK/up-$m.log" 2>/dev/null)
    switches=$(tail -c +"$(( ${!off} + 1 ))" "$WORK/up-$m.log" | grep -oE 'path: peer \S+ now on (Relay|Direct|Both)' | awk '{print $NF}' | tr '\n' ' ')
    echo "## s4: $m's route changes: ${switches:-none}"
    case " $switches" in *" Relay "*Direct*) ;; *) WHY="${WHY:+$WHY; }$m did not log the relay and then the direct path" ;; esac
  done
  if [ -z "$WHY" ]; then
    ok "S4 failover at $RATE: the direct path was cut for 30 s during a 2 MB bulk; the link held over the relay path, the shell echoed, and the session returned to the direct path"
  else
    bad "S4 failover at $RATE: $WHY"
  fi
  summary
  exit
fi

# ----------------------------------------------------------------------- S2 --
mkfifo "$WORK/s2.go"
rebind() {
  python3 "$WORK/holdshell.py" "$WORK/s2.go" "${M1[@]}" shell m2 cat >"$WORK/s2.shell" 2>"$WORK/s2.shell.err" &
  SHELL_PID=$!
  wait_line "$WORK/s2.shell" '^ready|"ok"' 120
  kill -0 "$BULK_PID" 2>/dev/null || WHY="$WHY; the bulk ended before the rebind"
  ip -n m2 addr add 10.77.2.3/24 dev n2
  ip -n m2 addr del 10.77.2.2/24 dev n2
  ip -n m2 route replace default via 10.77.2.1
  echo "## s2: m2 rebound to 10.77.2.3 (SNAT 20000-29999) during the bulk"
  timeout 30 sh -c 'echo go >"$1"' _ "$WORK/s2.go"
}
bulk_window s2 2000000 rebind
wait "$SHELL_PID"
shell_out=$(tail -1 "$WORK/s2.shell")
snat=$(ip netns exec m2 iptables -t nat -L POSTROUTING -v -n -x | awk '/SNAT/ && /10\.77\.2\.3/ {print $1; exit}')
echo "## s2: shell across the rebind: $shell_out; SNAT rule matched ${snat:-0} packets"
[ "${snat:-0}" -gt 0 ] || refuse "s2: no packet of m2 left from its new address: the rebind was not exercised"
python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get('ok') else 1)" "$shell_out" 2>/dev/null \
  || WHY="${WHY:+$WHY; }the shell did not echo after the rebind"
if [ -z "$WHY" ]; then
  ok "S2 rebind at $RATE: m2's address and port changed during a 2 MB bulk; the link held and the shell echoed after"
else
  bad "S2 rebind at $RATE: $WHY"
fi

# ----------------------------------------------------------------------- S3 --
fresh_link() {
  M3_START=$(date +%s%3N)
  M3_TBF_START=$(tbf_state)
  up_member m3 m1 trace
  # "link opened (built)" is said when the build starts; the link is live
  # once its key exchange ends (CHANNEL-KEYED), or refused.
  local pid=""
  wait_line "$WORK/up-m3.log" 'link opened \([a-z-]+\): .*"m2"' 120 \
    && pid=$(grep -m1 -oE 'link opened \([a-z-]+\): pid=[^ ]+ name="m2"' "$WORK/up-m3.log" | sed -E 's/.*pid=([^ ]+).*/\1/')
  [ -n "$pid" ] && wait_line "$WORK/up-m3.log" "CHANNEL-(KEYED|KX-REFUSED) \\($pid" 120
  M3_TBF_KX=$(tbf_state)
  local s
  s=$(date +%s%N)
  timeout 120 "${M3[@]}" exec m2 -- true </dev/null >/dev/null 2>"$WORK/s3-exec.err"
  M3_EXEC="exit $? in $(( ($(date +%s%N) - s) / 1000000 )) ms"
}
# S2 may have lost m1's link to m2; S3 measures a fresh link beside a bulk,
# so it starts once m1 holds m2 again: a verdict Up after m1's last loss of m2.
m2k=$(access_key "$WORK/m2" | cut -c1-20)
lost_at=$(grep -bE "link (closed|verdict [A-Za-z]+ -> Down).*key=$m2k" "$WORK/up-m1.log" | tail -1 | cut -d: -f1)
grep -qE -- "-> Up .*key=$m2k" < <(timeout 120 tail -c +"$(( ${lost_at:-0} + 1 ))" -F "$WORK/up-m1.log" 2>/dev/null) \
  || fixture_die "s3: m1 holds no live link to m2 120 s after S2"
bulk_window s3 2000000 fresh_link
echo "## s3: the m1 <-> m2 window: ${WHY:-clean}; warm exec m3 -> m2: $M3_EXEC $(tail -1 "$WORK/s3-exec.err")"
echo "## s3: shaped tbfs when m3 started: $M3_TBF_START"
echo "## s3: shaped tbfs when m3's link to m2 opened or was refused: $M3_TBF_KX"
# m3's sid for m2 is the pid its "link opened" line names; every key-exchange
# line is shown with its peer, in ms from m3's start.
python3 - "$WORK/up-m3.log" "$M3_START" "$WORK"/s3.ping.* <<'PY'
import os, re, sys
log, start, pings = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
names, events = {}, []
for line in open(log, errors="replace"):
    stamp, _, text = line.partition(" ")
    if not stamp.isdigit():
        continue
    t = int(stamp) - start
    m = re.search(r'link opened \(([a-z-]+)\): pid=(\S+) name="?([^" ]+)"?', text)
    if m:
        names[m.group(2)] = m.group(3)
        events.append((t, m.group(2), "link opened (" + m.group(1) + ") " + text.split("): ", 1)[1].strip()))
    m = re.search(r"\[pc-state\] (\S+) -> (\S+)", text)
    if m:
        events.append((t, m.group(1), "pc " + m.group(2)))
    m = re.search(r"CHANNEL-(KEYED|KX-REFUSED) \((\S+): (.*)\)", text)
    if m:
        events.append((t, m.group(2), "CHANNEL-" + m.group(1) + " " + m.group(3)))
for t, pid, what in events:
    print(f"## s3 +{t} ms {names.get(pid, pid)}: {what}")
m2 = [p for p, n in names.items() if n == "m2"]
mine = [(t, w) for t, p, w in events if p in m2]
connected = next((t for t, w in mine if w == "pc connected"), None)
keyed = next((t for t, w in mine if w.startswith("CHANNEL-")), None)
opened = next((t for t, w in mine if w.startswith("link opened")), None)
until = next((t for t in (keyed, opened) if t is not None), None)
legs = []
for ping in pings:
    rtts = []
    for line in open(ping, errors="replace"):
        m = re.match(r"\[([0-9.]+)\].*time=([0-9.]+)", line)
        if m and until is not None and 0 <= float(m.group(1)) * 1000 - start <= until:
            rtts.append(float(m.group(2)))
    rtts.sort()
    leg = os.path.basename(ping).rsplit(".", 1)[1]
    legs.append(f"{leg}: min {rtts[0]:.0f} median {rtts[len(rtts) // 2]:.0f} max {rtts[-1]:.0f} ms over {len(rtts)} pings" if rtts else f"{leg}: no ping in the interval")
rtt = "; ".join(legs)
kx = f"{keyed - connected} ms" if None not in (keyed, connected) else "not seen (no WebRTC key exchange with m2)"
at = lambda t: "not seen" if t is None else f"+{t} ms"
print(f"REPORT: S3 kx: m3 -> m2 fresh link: pc connected {at(connected)}, connected -> key exchange end {kx}, "
      f"link opened {at(opened)}; ping RTT {rtt}")
PY

summary
