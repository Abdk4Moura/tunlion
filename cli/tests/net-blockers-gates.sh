#!/usr/bin/env bash
# Launch blockers from the final blind acceptance test: nothing on the mesh may
# hold a client open with no answer, and status says what is really bound.
#
#   TUNLION_BIN=/path/to/tunlion ./net-blockers-gates.sh
#
# Gates:
#   S1  after a restart, every port in expose.json that `status --json` calls
#       bound is one the daemon reported binding, and an applied `expose`
#       survives the restart (startup used to refuse expose.json after a
#       userspace fallback while the live apply bound the same port)
#   S2  with the daemon down, status reports nothing as bound
#   S3  an exposed port listens on both overlay addresses (IPv4 and IPv6),
#       as `status --json` reports from the daemon's own record
#   L1  `tunlion logs -f | head -2` exits within 5 s of head exiting
#   P1  SOCKS CONNECT to a port on bravo's localhost that bravo did not share
#       gets REP 0x02 (not allowed by ruleset) within 5 s. It used to hang.
#       docs/design-access.md section 3 rule 6: LAN-like reach covers the
#       overlay address and all interfaces, never localhost; a service bound
#       only to 127.0.0.1 or ::1 is reached only when explicitly shared.
#   P1b SOCKS CONNECT from a device bravo knows (paired by code) but that is
#       not a member of the mesh, to a port bravo listens on, gets REP 0x02
#       (not allowed by ruleset) within 5 s:
#       the policy refusal path, rule 6's "outside parties reach only granted,
#       named, published services".
#   P2  SOCKS CONNECT to an unknown peer gets REP 0x04 within 2 s
#   P3  (control) SOCKS CONNECT to a permitted live port carries HTTP
#   P4  SOCKS CONNECT to a permitted port with nothing listening gets 0x05
#   F1  (control) a forward to a live peer carries HTTP
#   F2  with the peer killed, a connection to the forward is CLOSED within
#       the 10 s bound (+ slack), not held open until the client gives up
#   F3  while the peer is known unreachable, the next connection is closed
#       at once
#   F4  the forward says so on its stderr
#   P5  SOCKS CONNECT to the offline peer gets REP 0x04 within the bound
#   P6  SOCKS CONNECT to a port the peer EXPOSED with nothing listening gets
#       REP 0x05 within 5 s. It got 0x00 and then 0 bytes until the client
#       gave up (the overlay listener took the handshake, and a dropped
#       userspace stream never sent its FIN)
#   P7  (control) the same exposed port with a listener carries HTTP
#   X1  `expose --peer alpha` on bravo, which holds the mesh's access store
#       from its join (L2 off so only the overlay relay carries it): alpha,
#       the named peer, is carried
#   X2  delta, a member of the same mesh with no grant on bravo, not named,
#       is not carried
#   X3  (control for X2) with delta named too, delta is carried, so X2's
#       refusal is the share's, not a path that never works
#   X4  `expose --peer` naming no known device is refused, and nothing is saved
#
# One mesh per owner: bravo and delta are alpha's devices by the code
# ceremony (the store's signed Enrol), so a grant on bravo is the owner's,
# signed at alpha with owner proof; charlie is paired with bravo by code and
# is never a member.
#
# P3/F1/P7/X1/X3 are the controls: P1/P2/P4/P6/X2/F2/F3 could all pass on a
# build that refuses everything.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8161
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-net-blockers.XXXXXX")"
DA="$WORK/A"
BDIR="$WORK/bravo"
SOCKS_PORT=39180

source "$HERE/lib/fixture.sh"
cleanup() {
  env TUNLION_CONFIG_DIR="$BDIR" timeout 15 "$BIN" down -y >/dev/null 2>&1
  env TUNLION_CONFIG_DIR="$WORK/delta" timeout 15 "$BIN" down -y >/dev/null 2>&1
  fixture_cleanup
  pkill -f "$WORK" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN; build first"; exit 2; }
echo "## binary under test: $BIN"
"$BIN" --version | sed 's/^/##   /'

# A minimal SOCKS5 client that reports the REP byte and how long the reply
# took. curl folds every failure into one exit code; the gates need the byte.
cat >"$WORK/socks.py" <<'PY'
import socket, sys, time
host, port, pw, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4].encode(), int(sys.argv[5])
t = time.time()
s = socket.create_connection((host, port), timeout=40)
def need(n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("closed after %d bytes" % len(b))
        b += c
    return b
got = None
try:
    s.sendall(b"\x05\x01\x02"); assert need(2) == b"\x05\x02"
    s.sendall(b"\x01" + bytes([7]) + b"tunlion" + bytes([len(pw)]) + pw); assert need(2) == b"\x01\x00"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(dst)]) + dst + dport.to_bytes(2, "big"))
    r = need(10); got = r[1]
    out = "rep=%d secs=%.1f" % (r[1], time.time() - t)
    if r[1] == 0:
        s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        line = s.makefile("rb").readline().decode(errors="replace").strip()
        out += " http=%s" % (line.split(" ")[1] if " " in line else "none")
    print(out)
except socket.timeout:
    if got is None:
        print("rep=none secs=%.1f (no reply: hung)" % (time.time() - t))
    else:
        print("rep=%d secs=%.1f http=none (granted, then held: no data and no close)" % (got, time.time() - t))
except Exception as e:
    print("rep=none secs=%.1f (%s)" % (time.time() - t, e))
PY
# $1 = device name, $2 = port. Prints "rep=N secs=S [http=CODE]".
socks() { "$PYV" "$WORK/socks.py" 127.0.0.1 "$SOCKS_PORT" "$(cat "$DA/proxy.token" 2>/dev/null)" "$1" "$2"; }
rep_of()  { printf '%s' "$1" | sed -n 's/.*rep=\([0-9a-z]*\).*/\1/p'; }
secs_of() { printf '%s' "$1" | sed -n 's/.*secs=\([0-9.]*\).*/\1/p'; }
http_of() { printf '%s' "$1" | sed -n 's/.*http=\([0-9a-z]*\).*/\1/p'; }
le() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a != "" && a+0 <= b+0)}'; }

start_backend
init_owner "$DA"
# Debug level on alpha's daemon: when a SOCKS answer is slow, the warm-path
# decisions (which link, refused or zombie) are what explain it.
ACCEPTOR_LOG=debug start_acceptor "$DA"
enroll_delegate bravo --allow transfer,mount
# alpha and bravo are members of one mesh, and alpha holds no connect grant
# on bravo: a port alpha holds no grant for is refused (P1); P3 adds the
# connect grant, which the owner signs. bravo shares the localhost ports the
# arms below reach. Rule 6 keeps localhost out of LAN-like reach, so an
# unshared localhost port is refused.
for p in 39557 39777 39998; do
  # Saved even with no daemon to bind it yet (expose then exits nonzero, by
  # design).
  env TUNLION_CONFIG_DIR="$BDIR" "$BIN" expose "$p" --peer mine >/dev/null 2>&1
  grep -q "\"port\": *$p\b\|\"port\":$p\b" "$BDIR/expose.json" 2>/dev/null \
    || fixture_die "setup: bravo did not save the share of $p"
done
# The store's enrolment, read from both ends: alpha files bravo FLEET under
# bravo's own key, and bravo files alpha FLEET under alpha's.
if ! fleet_tier_is "$DA" "$(access_key "$BDIR")" FLEET || ! fleet_tier_is "$BDIR" "$(access_key "$DA")" FLEET; then
  echo "setup failed: alpha and bravo are not FLEET in one mesh, so nothing below would prove anything"
  env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>&1 | sed 's/^/    alpha| /' | tail -8
  env TUNLION_CONFIG_DIR="$BDIR" "$BIN" devices 2>&1 | sed 's/^/    bravo| /' | tail -8
  exit 2
fi

status_json() { env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" status --json 2>/dev/null; }
# $1 = port. Prints true|false|missing for that port's `bound` in status --json.
bound_of() {
  status_json | "$PYV" -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print('missing'); sys.exit()
e=[x for x in d.get('exposed',[]) if x.get('port')==int(sys.argv[1])]
print(str(e[0].get('bound')).lower() if e else 'missing')
" "$1"
}
bravo_up_detached() {
  env TUNLION_CONFIG_DIR="$BDIR" TUNLION_AUTO_PROXY=0 timeout 40 "$BIN" --server "$SERVER" up --detach --dir "$WORK/bdrop" \
    >"$WORK/bravo-detach.out" 2>&1
  for _ in $(seq 1 30); do
    env TUNLION_CONFIG_DIR="$BDIR" timeout 5 "$BIN" status >/dev/null 2>&1 && break
    sleep 0.5
  done
  sleep 3
}

# ----------------------------------------------------------------- S1 / S2
say "S1/S2: status reports the exposed ports the daemon actually bound"
bravo_up_detached
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" expose 39555 --peer mine >"$WORK/expose.out" 2>&1
sed 's/^/   /' "$WORK/expose.out"
live=$(bound_of 39555)
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" down -y >/dev/null 2>&1
sleep 2
bravo_up_detached
after=$(bound_of 39555)
echo "## L3 mode: $(grep -ohE 'L3 overlay [^ ]+ \([a-z]+' "$BDIR/daemon.log" 2>/dev/null | tail -1)"
echo "## bound before restart=$live after restart=$after"
grep -E 'expos|NOT honored' "$BDIR/daemon.log" 2>/dev/null | sed 's/^/   /' | tail -4
if [ "$after" = "true" ] && [ "$live" = "true" ] && ! grep -q 'NOT honored' "$BDIR/daemon.log" 2>/dev/null; then
  ok "S1: an applied expose is still bound after a restart, and status says so"
else
  bad "S1: expose live=$live after-restart=$after (status and the daemon disagree, or the restart dropped it)"
fi

# A published port listens on BOTH overlay addresses: mesh DNS answers a
# device name with its IPv4 and its IPv6 overlay address, and a port on one
# family alone is refused by name.
fams=$(status_json | "$PYV" -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print('none'); sys.exit()
e=[x for x in d.get('exposed',[]) if x.get('port')==39555]
a=e[0].get('addrs',[]) if e else []
print(' '.join(sorted(set('v6' if ':' in x else 'v4' for x in a))) or 'none', '|', json.dumps(e[0].get('addrErrors',{}) if e else {}))
")
echo "## 39555 listens on: $fams"
case "$fams" in
  "v4 v6 |"*) ok "S3: an exposed port listens on the IPv4 and the IPv6 overlay address" ;;
  *) bad "S3: an exposed port is not on both overlay families: $fams" ;;
esac

# ---------------------------------------------------------------------- L1
say "L1: logs -f exits when its reader goes away"
t0=$(date +%s.%N)
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 sh -c "'$BIN' logs -f | head -2" >"$WORK/logs.out" 2>&1
rcL=$?
t1=$(date +%s.%N)
el=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')
echo "## logs -f | head -2: rc=$rcL after ${el}s, $(wc -l <"$WORK/logs.out") lines"
if [ "$rcL" -ne 124 ] && le "$el" 5; then
  ok "L1: logs -f | head -2 exited ${el}s after head took its lines"
else
  bad "L1: logs -f | head -2 did not exit when head closed (rc=$rcL, ${el}s)"
fi

env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" down -y >/dev/null 2>&1
sleep 2
down_state=$(bound_of 39555)
echo "## with the daemon down: bound=$down_state"
if [ "$down_state" = "false" ]; then
  ok "S2: with the daemon down, status reports the exposed port as not bound"
else
  bad "S2: status reports bound=$down_state for a port nothing serves"
fi

# --------------------------------------------------------------- SOCKS proxy
# bravo's daemon in the foreground, L2 OFF first (no TUNLION_L2): every
# loopback tunnel is refused by policy, and 39090 is not exposed.
BPID=""
start_bravo() {  # $1 = on|off (L2)
  if [ -n "$BPID" ]; then
    kill "$BPID" 2>/dev/null
    for _ in $(seq 1 20); do kill -0 "$BPID" 2>/dev/null || break; sleep 0.5; done
    kill -9 "$BPID" 2>/dev/null
  fi
  env TUNLION_CONFIG_DIR="$BDIR" timeout 15 "$BIN" down -y >/dev/null 2>&1
  sleep 2
  if [ "$1" = on ]; then
    env TUNLION_CONFIG_DIR="$BDIR" TUNLION_L2=1 TUNLION_AUTO_PROXY=0 "$BIN" --server "$SERVER" up --dir "$WORK/bdrop" >"$WORK/up-b-$1.log" 2>&1 &
  else
    env TUNLION_CONFIG_DIR="$BDIR" TUNLION_AUTO_PROXY=0 "$BIN" --server "$SERVER" up --dir "$WORK/bdrop" >"$WORK/up-b-$1.log" 2>&1 &
  fi
  BPID=$!
  FIX_PIDS+=($BPID)
  sleep 6
  grep -qs 'tunlion up,' "$WORK/up-b-$1.log" || { echo "bravo ($1) did not start:"; tail -5 "$WORK/up-b-$1.log"; exit 2; }
}
# Wait until alpha's daemon holds a link to bravo (bounded).
await_link() {
  for _ in $(seq 1 30); do
    env TUNLION_CONFIG_DIR="$DA" timeout 15 "$BIN" --server "$SERVER" reach bravo >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "## alpha never reached bravo"; return 1
}

say "P1/P2: SOCKS answers an unlistened port and an unknown peer fast"
start_bravo off
# The documented shape, `tunlion forward <device>:<port> --socks`: the target
# is required by the parser and the proxy then serves every device name. It is
# the same proxy_serve the daemon's auto-proxy runs, on a port of our own so
# the two daemons on this runner cannot race for 1080.
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" forward bravo:39777 --socks --port "$SOCKS_PORT" >"$WORK/proxy.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 20); do grep -qs "SOCKS5 proxy on" "$WORK/proxy.log" && break; sleep 0.5; done
grep -qs "SOCKS5 proxy on" "$WORK/proxy.log" || { echo "proxy did not start:"; tail -5 "$WORK/proxy.log"; exit 2; }
await_link

A_MARK=$(wc -l <"$WORK/up.log" 2>/dev/null || echo 0)
r=$(socks bravo 39090); echo "## P1 bravo:39090 -> $r"
# What alpha's daemon decided while answering P1 (warm link chosen, refused
# or zombie). Printed every time so a slow pass is as explainable as a fail.
tail -n +"$((A_MARK + 1))" "$WORK/up.log" 2>/dev/null | grep -Ei 'warm|zombie|link|left|supersed|bravo' | head -30 | sed 's/^/##   alpha: /'
# Rule 6 (see the header): bravo did not share 39090, and a port on its
# localhost is never LAN-like reach, so the engine refuses it: policy, REP 2.
if [ "$(rep_of "$r")" = "2" ] && le "$(secs_of "$r")" 5; then
  ok "P1: a localhost port bravo did not share got REP 0x02 in $(secs_of "$r")s"
else
  bad "P1: an unshared localhost port answered '$r' (want rep=2 within 5s)"
fi
r=$(socks nosuch 80); echo "## P2 nosuch:80 -> $r"
if [ "$(rep_of "$r")" = "4" ] && le "$(secs_of "$r")" 2; then
  ok "P2: an unknown name got REP 0x04 in $(secs_of "$r")s"
else
  bad "P2: unknown peer answered '$r' (want rep=4 within 2s)"
fi

say "P6/P7: an EXPOSED port, nothing listening and then something (L2 off: only the overlay carries it)"
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" expose 39557 --peer mine >"$WORK/expose-p6.out" 2>&1
sed 's/^/   /' "$WORK/expose-p6.out"
sleep 3
r=$(socks bravo 39557); echo "## P6 bravo:39557 (exposed, nothing listening) -> $r"
if [ "$(rep_of "$r")" = "5" ] && le "$(secs_of "$r")" 5; then
  ok "P6: an exposed port with nothing listening got REP 0x05 in $(secs_of "$r")s, not 'granted' and then held"
else
  bad "P6: exposed port with nothing listening answered '$r' (want rep=5 within 5s)"
fi
# `cd && server &` backgrounds the whole list in a subshell, so $! named that
# subshell, cleanup killed it, and the server outlived the run, holding its
# port and answering the next run's arms with 404 from a deleted directory.
( cd "$WORK" || exit 1; $PYV -m http.server 39557 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! >"$WORK/http-p7.pid" )
FIX_PIDS+=($(cat "$WORK/http-p7.pid"))
sleep 2
r=$(socks bravo 39557); echo "## P7 bravo:39557 (exposed, live) -> $r"
if [ "$(rep_of "$r")" = "0" ] && [ "$(http_of "$r")" = "200" ]; then
  ok "P7: the same exposed port, now live, is carried (HTTP 200)"
else
  bad "P7: the control failed ('$r'); P6 proves nothing if the exposed port is never carried"
fi

say "X1-X4: expose after setup shares with exactly the peers it names"
# delta: a member of the same mesh (alpha's device by the code ceremony), with
# no grant on bravo. A member reaches its siblings over the link its own
# daemon holds, so delta's daemon runs.
DDIR="$WORK/delta"
mkdir -p "$DDIR"
env TUNLION_CONFIG_DIR="$DDIR" "$BIN" set name delta >/dev/null 2>&1
access_allow "$DA" "$DDIR" >"$WORK/delta-access.log" 2>&1 \
  || bad "X-setup: making delta one of alpha's devices failed: $(tail -3 "$WORK/delta-access.log" | tr '\n' ' ')"
fleet_tier_is "$DA" "$(access_key "$DDIR")" FLEET \
  || bad "X-setup: alpha does not file delta FLEET"
access_daemon_up "$DDIR" delta "$WORK/up-delta.log" \
  || bad "X-setup: delta's daemon did not start: $(tail -3 "$WORK/up-delta.log" | tr '\n' ' ')"
[ -n "${ACCESS_DAEMON_PID:-}" ] && FIX_PIDS+=("$ACCESS_DAEMON_PID")
# X2's refusal must be the share's, not a link that is not up yet.
access_link_up "$DDIR" "$BDIR" || bad "X-setup: delta's daemon never held a direct link to bravo"
D_SOCKS_PORT=39182
env TUNLION_CONFIG_DIR="$DDIR" "$BIN" --server "$SERVER" forward bravo:39777 --socks --port "$D_SOCKS_PORT" >"$WORK/proxy-d.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 20); do grep -qs "SOCKS5 proxy on" "$WORK/proxy-d.log" && break; sleep 0.5; done
dsocks() { "$PYV" "$WORK/socks.py" 127.0.0.1 "$D_SOCKS_PORT" "$(cat "$DDIR/proxy.token" 2>/dev/null)" "$1" "$2"; }
( cd "$WORK" || exit 1; $PYV -m http.server 39558 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! >"$WORK/http-x.pid" )
FIX_PIDS+=($(cat "$WORK/http-x.pid"))
KA=$(access_key "$DA"); KD=$(access_key "$DDIR")
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" expose 39558 --peer "$KA" >"$WORK/expose-x1.out" 2>&1
echo "## expose 39558 --peer alpha: rc=$?"; sed 's/^/   /' "$WORK/expose-x1.out"
sleep 3
r=$(socks bravo 39558); echo "## X1 alpha -> bravo:39558 (shared with alpha) -> $r"
if [ "$(rep_of "$r")" = "0" ] && [ "$(http_of "$r")" = "200" ]; then
  ok "X1: the peer the share names is carried (HTTP 200)"
else
  bad "X1: the named peer was not carried ('$r'); X2 proves nothing if the share never works"
fi
r=$(dsocks bravo 39558); echo "## X2 delta -> bravo:39558 (enrolled, not named) -> $r"
if [ -n "$(rep_of "$r")" ] && [ "$(rep_of "$r")" != "0" ] && [ -z "$(http_of "$r")" ]; then
  ok "X2: an enrolled peer the share does not name is not carried (rep=$(rep_of "$r"))"
else
  bad "X2: a peer the share does not name answered '$r' (want a refusal, no HTTP)"
fi
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" expose 39558 --peer "$KA,$KD" >"$WORK/expose-x3.out" 2>&1
echo "## expose 39558 --peer alpha,delta: rc=$?"; sed 's/^/   /' "$WORK/expose-x3.out"
sleep 3
r=$(dsocks bravo 39558); echo "## X3 delta -> bravo:39558 (now named) -> $r"
if [ "$(rep_of "$r")" = "0" ] && [ "$(http_of "$r")" = "200" ]; then
  ok "X3: once the share names delta, delta is carried (HTTP 200)"
else
  bad "X3: the control failed ('$r'); X2's refusal is not shown to be the share's"
fi
env TUNLION_CONFIG_DIR="$BDIR" timeout 20 "$BIN" expose 39559 --peer nosuch-device >"$WORK/expose-x4.out" 2>&1
x4=$?
echo "## expose 39559 --peer nosuch-device: rc=$x4"; sed 's/^/   /' "$WORK/expose-x4.out"
if [ "$x4" != "0" ] && grep -q "nosuch-device" "$WORK/expose-x4.out" \
   && ! grep -q "\"port\": *39559\b\|\"port\":39559\b" "$BDIR/expose.json"; then
  ok "X4: a --peer naming no known device is refused and nothing is saved"
else
  bad "X4: expose --peer nosuch-device rc=$x4, or 39559 was saved anyway"
fi

say "P3/P4: L2 on, a live port and a closed one"
access_grant "$DA" "$DA" "$BDIR" connect >"$WORK/bravo-access.log" 2>&1 \
  || bad "P3-setup: the owner's connect grant on bravo failed: $(tail -3 "$WORK/bravo-access.log" | tr '\n' ' ')"
start_bravo on
( cd "$WORK" || exit 1; $PYV -m http.server 39777 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! >"$WORK/http.pid" )
FIX_PIDS+=($(cat "$WORK/http.pid"))
sleep 2
await_link
r=$(socks bravo 39777); echo "## P3 bravo:39777 -> $r"
if [ "$(rep_of "$r")" = "0" ] && [ "$(http_of "$r")" = "200" ]; then
  ok "P3: a permitted live port is carried (HTTP 200)"
else
  bad "P3: the control failed ('$r'); P1/P2/P4 prove nothing if every CONNECT fails"
fi
r=$(socks bravo 39998); echo "## P4 bravo:39998 -> $r"
if [ "$(rep_of "$r")" = "5" ] && le "$(secs_of "$r")" 5; then
  ok "P4: nothing listening on the peer's port got REP 0x05 in $(secs_of "$r")s"
else
  bad "P4: closed port answered '$r' (want rep=5 within 5s)"
fi

# P1b: the refusal path of P1. charlie is paired with bravo but is not a
# member of the mesh, so bravo's engine refuses it even a LISTENING port (rule 6:
# outside parties reach only granted, named, published services). The answer
# is policy, REP 0x02, and it must come fast, not hang.
say "P1b: a policy refusal of a listening port answers REP 0x02 fast"
CDIR="$WORK/charlie"
access_pair "$CDIR" charlie "$BDIR" bravo >"$WORK/charlie-pair.log" 2>&1 \
  || bad "P1b-setup: pairing charlie with bravo failed: $(tail -3 "$WORK/charlie-pair.log" | tr '\n' ' ')"
C_SOCKS_PORT=39181
env TUNLION_CONFIG_DIR="$CDIR" "$BIN" --server "$SERVER" forward bravo:39777 --socks --port "$C_SOCKS_PORT" >"$WORK/proxy-c.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 20); do grep -qs "SOCKS5 proxy on" "$WORK/proxy-c.log" && break; sleep 0.5; done
r=$("$PYV" "$WORK/socks.py" 127.0.0.1 "$C_SOCKS_PORT" "$(cat "$CDIR/proxy.token" 2>/dev/null)" bravo 39777)
echo "## P1b charlie -> bravo:39777 (listening, charlie not enrolled) -> $r"
if [ "$(rep_of "$r")" = "2" ] && le "$(secs_of "$r")" 5; then
  ok "P1b: a listening port bravo's engine refuses got REP 0x02 in $(secs_of "$r")s"
else
  sed 's/^/   proxy-c| /' "$WORK/proxy-c.log" | tail -5
  bad "P1b: a policy-refused listening port answered '$r' (want rep=2 within 5s)"
fi

# ------------------------------------------------------------------ forward
say "F1-F4: a forward to a peer that dies closes its clients"
# The local port sits in the kernel's ephemeral range, so any outgoing connection
# of this job can hold it when the forward binds ("local port N is already in
# use", then every curl below gets 000 and F1 to F4 fail together). The forward
# says so itself, so a refused port is retried on another one.
FPORT=39802
for _try in 1 2 3; do
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" forward bravo:39777 --lport "$FPORT" >"$WORK/fwd.log" 2>&1 &
  FWD_PID=$!
  FIX_PIDS+=($FWD_PID)
  for _ in $(seq 1 24); do grep -qsE 'ready|listening on|already in use' "$WORK/fwd.log" && break; sleep 0.5; done
  grep -qs 'already in use' "$WORK/fwd.log" || break
  echo "## F1 local port $FPORT was taken; retrying on $((FPORT + 10))"
  kill "$FWD_PID" 2>/dev/null
  FPORT=$((FPORT + 10))
done
code=$(timeout 20 curl -s -o /dev/null -w '%{http_code}' -m 15 "http://127.0.0.1:$FPORT/" 2>/dev/null)
echo "## F1 curl via the forward: $code"
if [ "$code" = "200" ]; then
  ok "F1: the forward carries HTTP while the peer is up"
else
  bad "F1: the control failed (http=$code); F2/F3 prove nothing if the forward never worked"
fi

kill -9 "$BPID" 2>/dev/null
sleep 1
curl_close() {  # prints "rc=N secs=S"
  local t0 t1 rc
  t0=$(date +%s.%N)
  curl -s -o /dev/null -m 40 "http://127.0.0.1:$FPORT/" >/dev/null 2>&1
  rc=$?
  t1=$(date +%s.%N)
  echo "rc=$rc secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')"
}
c1=$(curl_close); echo "## F2 first connection after the kill: $c1"
rc1=$(printf '%s' "$c1" | sed -n 's/rc=\([0-9]*\).*/\1/p')
if [ "$rc1" != "28" ] && [ "$rc1" != "0" ] && le "$(secs_of "$c1")" 15; then
  ok "F2: the connection was closed in $(secs_of "$c1")s (curl rc=$rc1), not held open"
else
  bad "F2: a connection to a forward whose peer is dead: $c1 (want closed within 15s)"
fi
c2=$(curl_close); echo "## F3 next connection: $c2"
rc2=$(printf '%s' "$c2" | sed -n 's/rc=\([0-9]*\).*/\1/p')
if [ "$rc2" != "28" ] && [ "$rc2" != "0" ] && le "$(secs_of "$c2")" 4; then
  ok "F3: while the peer is unreachable, the next connection closed at once ($(secs_of "$c2")s)"
else
  bad "F3: the next connection: $c2 (want closed within 4s)"
fi
fwd=$(tr -d '\r' <"$WORK/fwd.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
printf '%s\n' "$fwd" | grep -avE '^\s*$' | sed 's/^/   /' | tail -6
if printf '%s\n' "$fwd" | grep -q "cannot reach bravo"; then
  ok "F4: the forward said on stderr that it cannot reach bravo"
else
  bad "F4: the forward never said the peer is unreachable"
fi

say "P5: SOCKS to the offline peer"
r=$(socks bravo 39777); echo "## P5 bravo:39777 (bravo dead) -> $r"
if [ "$(rep_of "$r")" = "4" ] && le "$(secs_of "$r")" 15; then
  ok "P5: the offline peer got REP 0x04 in $(secs_of "$r")s"
else
  bad "P5: offline peer answered '$r' (want rep=4 within 15s)"
fi

echo
echo "==========================================="
echo "net-blockers gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
[ "$FAIL" = "0" ]
