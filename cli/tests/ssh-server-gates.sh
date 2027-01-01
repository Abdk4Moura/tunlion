#!/usr/bin/env bash
# The built-in ssh server between two real daemons with kernel overlays, on a
# disposable Linux runner (root): an owner on this host and its own device
# "peer" in a network namespace, joined by a veth, a hermetic signaling
# backend. The peer holds a shell grant on the owner; the owner holds none on
# the peer.
#
#   $1 = tunlion binary   $2 = backend directory   $3 = evidence directory
#
# Gates (a plain OpenSSH client, no key, no password, no ~/.ssh):
#   S1 login     `ssh root@<owner overlay>` runs a command as the account the
#                grant covers; the host key is the owner's device key, pinned
#                with StrictHostKeyChecking=yes (no prompt, no round trip)
#   S2 in front  port 22 on the owner's overlay is tunlion's even with a host
#                listener on 0.0.0.0:22 / [::]:22, which stays on 127.0.0.1
#   S3 refused   the owner (no grant on the peer) is refused in one sentence
#                naming who, as which account and what would allow it, fast
#   S4 files     scp up and down, sftp batch, rsync over ssh
#   S5 forward   -W to the owner's loopback works; to another address refused
#   S6 exit      the remote exit code is ssh's exit code
#   S7 terminal  -tt on a real terminal: the client's size, the exit code
#   S8 tunlion   `tunlion ssh owner` takes the built-in server: no bootstrap
#   L  latency   warm p50/p95 of `ssh true` against `tunlion exec true` (the
#                native shell path over the same warm link), printed; the gate
#                holds ssh within 100 ms of exec at p50
#   C  cold      COLD_N times: restart the peer's daemon and time its first
#                `ssh true` and, after another restart, its first `tunlion
#                exec true` (link setup included); printed
#
# VARIANT=relayed (coturn, and a `--features test-hooks` binary): every link
# rides the TURN relay (direct, hole punching and LAN off), so the same gates
# and timings run relayed.
#
# Nothing here is safe against a host you keep.
set -uo pipefail
BIN="$(readlink -f "${1:?binary}")"
BACKEND="$(readlink -f "${2:?backend}")"
EV="${3:?evidence}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PYV="${TUNLION_TEST_VENV:-python3}"
PORT=8188
URL="http://10.234.0.1:$PORT"
NS=tlssh
MESH="cissh$((RANDOM % 100000))"
BOUND_MS=30000

fail() { echo "FAIL: $*" >&2; exit 2; }
# Output is matched only after the command that wrote it finished: under
# pipefail a piped grep -q reads a present line as missing (output.sh).
# shellcheck source=cli/tests/lib/output.sh
source "$ROOT/cli/tests/lib/output.sh"
[ "$(id -u)" = 0 ] || fail "needs root on a disposable runner (run through sudo)"
[ -x "$BIN" ] || fail "no tunlion binary at $BIN"
[ -d "$BACKEND" ] || fail "no backend directory at $BACKEND"
for c in ip ss systemctl resolvectl ping "$PYV"; do
  command -v "$c" >/dev/null 2>&1 || fail "missing command: $c"
done
[ -c /dev/net/tun ] || fail "no /dev/net/tun"
systemctl is-active --quiet systemd-resolved || fail "systemd-resolved is not running"
if ! grep -Eq '^hosts:.*[[:space:]]resolve([[:space:]]|$)' /etc/nsswitch.conf 2>/dev/null \
   && ! cmp -s /etc/resolv.conf /run/systemd/resolve/stub-resolv.conf 2>/dev/null; then
  fail "systemd-resolved is not in the name-service path"
fi
ip link show dev tunlion0 >/dev/null 2>&1 && fail "runner is not clean: tunlion0 already exists"
output_has -Eq "^$NS([[:space:]]|$)" ip netns list && fail "runner is not clean: namespace $NS exists"
ip link show dev tlss0 >/dev/null 2>&1 && fail "runner is not clean: tlss0 already exists"
ip link show dev tlss1 >/dev/null 2>&1 && fail "runner is not clean: tlss1 already exists"
output_has -Eq "[:.]$PORT([[:space:]]|$)" ss -ltn && fail "runner is not clean: port $PORT already in use"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tl-ssh-server.XXXXXX")"
EV="$(mkdir -p "$EV" && cd "$EV" && pwd)"
HOST_CFG="$WORK/host"; PEER_CFG="$WORK/peer"
HOST_DROP="$WORK/host-drop"; PEER_DROP="$WORK/peer-drop"
HOST_LOG="$WORK/host.log"; PEER_LOG="$WORK/peer.log"
OUT="$WORK/out.txt"; ERR="$WORK/err.txt"
FIFO="$WORK/child.fifo"
SIB_FIFO="$WORK/sibling.fifo"
HOLD_FIFO="$WORK/holder.fifo"
PIDS=(); CHILD_PID=""; SIBLING_PID=""; HOLDER_PID=""; NS_CREATED=0; VETH_CREATED=0
FAILS=0
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/run.log"; }
rec() { # rec NAME PASS|FAIL detail...
  local name="$1" state="$2"; shift 2
  echo "$name $state $*" | tee -a "$EV/results.txt"
  [ "$state" = PASS ] || FAILS=$((FAILS + 1))
}
die() { log "FAIL: $*"; exit 2; }
# shellcheck source=cli/tests/lib/backend.sh
source "$ROOT/cli/tests/lib/backend.sh"
# shellcheck source=cli/tests/lib/wait_log.sh
source "$ROOT/cli/tests/lib/wait_log.sh"

cleanup() {
  [ -n "${SIBLING_PID:-}" ] && kill -9 "$SIBLING_PID" 2>/dev/null || true
  [ -n "${CHILD_PID:-}" ] && kill -9 "$CHILD_PID" 2>/dev/null || true
  [ -n "${HOLDER_PID:-}" ] && kill -9 "$HOLDER_PID" 2>/dev/null || true
  local p cfg
  for cfg in "$HOST_CFG" "$PEER_CFG"; do
    [ -f "$cfg/up.pid" ] || continue
    p=$(cat "$cfg/up.pid" 2>/dev/null || true)
    [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
  done
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true; done
  if [ "${NS_CREATED:-0}" = 1 ]; then
    for p in $(ip netns pids "$NS" 2>/dev/null); do kill -9 "$p" 2>/dev/null || true; done
    ip netns del "$NS" 2>/dev/null || true
  fi
  if [ "${VETH_CREATED:-0}" = 1 ]; then
    ip link del tlss0 2>/dev/null || true
  fi
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && wait "$p" 2>/dev/null || true; done
  # The daemons' own logs are the evidence a FAIL line points at; WORK goes.
  [ -f "${HOST_LOG:-}" ] && cp "$HOST_LOG" "$EV/host.log" 2>/dev/null || true
  [ -f "${PEER_LOG:-}" ] && cp "$PEER_LOG" "$EV/peer.log" 2>/dev/null || true
  [ -n "${WORK:-}" ] && rm -rf "$WORK"
  [ -d "${EV:-}" ] && chmod -R a+rX "$EV" 2>/dev/null || true
}
trap cleanup EXIT

log "root kernel-L3 chaos: systemd $(systemctl --version | head -1); $(resolvectl --version 2>&1 | head -1 || true)"

# The hermetic backend and the two ends: owner daemon on this host, peer daemon
# in a namespace.  The owner starts first so its own signaling retry supplies
# the real backend-ready event: first the failed dial, then after the backend
# starts, "signaling reconnected, re-announcing presence" before any health request.
mkdir -p "$HOST_CFG" "$PEER_CFG" "$HOST_DROP" "$PEER_DROP"

ip netns add "$NS" || die "ip netns add $NS"
NS_CREATED=1
ip link add tlss0 type veth peer name tlss1 || die "create veth"
VETH_CREATED=1
ip link set tlss1 netns "$NS"
ip addr add 10.234.0.1/24 dev tlss0
ip link set tlss0 up
ip netns exec "$NS" ip addr add 10.234.0.2/24 dev tlss1
ip netns exec "$NS" ip link set tlss1 up
ip netns exec "$NS" ip link set lo up

VARIANT=${VARIANT:-direct}
LINK_ENV=()
if [ "$VARIANT" = relayed ]; then
  command -v turnserver >/dev/null || fail "VARIANT=relayed needs coturn (turnserver)"
  TURN_PORT=3479; TURN_USER=tlrelay
  TURN_PASS="$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  turnserver -n --log-file=stdout --simple-log -v \
    --listening-ip=10.234.0.1 --relay-ip=10.234.0.1 --listening-port="$TURN_PORT" \
    --min-port=49200 --max-port=49400 --realm=tunlion.test --lt-cred-mech --no-tls --no-dtls \
    --allow-loopback-peers --user="$TURN_USER:$TURN_PASS" --no-cli \
    --pidfile="$WORK/turnserver.pid" --userdb="$WORK/turndb" >"$WORK/coturn.log" 2>&1 &
  PIDS+=($!)
  wait_log "$WORK/coturn.log" 1 "UDP listener opened on: 10\.234\.0\.1:$TURN_PORT" 20 || die "coturn did not listen: $(tail -5 "$WORK/coturn.log")"
  export FIL_ICE_SERVERS="[{\"urls\":\"stun:10.234.0.1:$TURN_PORT\"},{\"urls\":\"turn:10.234.0.1:$TURN_PORT?transport=udp\",\"username\":\"$TURN_USER\",\"credential\":\"$TURN_PASS\"}]"
  LINK_ENV=(TUNLION_TEST_WEBRTC_RELAY_ONLY=1 TUNLION_TEST_NO_DIRECT=1 TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0 TUNLION_TRANSPORTS=direct,relay)
fi
log "variant: $VARIANT"
H() { env "${LINK_ENV[@]}" TUNLION_CONFIG_DIR="$HOST_CFG" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
HS() { env "${LINK_ENV[@]}" TUNLION_CONFIG_DIR="$HOST_CFG" TUNLION_L2=1 TUNLION_LOG=debug TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
P() { ip netns exec "$NS" env "${LINK_ENV[@]}" TUNLION_CONFIG_DIR="$PEER_CFG" HOME="$WORK" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
H set server "$URL" >>"$EV/setup.log" 2>&1 || die "owner set server"
H setup --posture files --primary-device --name owner --phrase-out "$WORK/phrase.txt" --yes >>"$EV/setup.log" 2>&1 || die "owner setup"
H set l3-mode kernel >>"$EV/setup.log" 2>&1 || die "owner l3-mode"
H set mesh-name "$MESH" >>"$EV/setup.log" 2>&1 || die "owner set mesh-name"
H pending confirm --phrase-file - --yes <"$WORK/phrase.txt" >>"$EV/setup.log" 2>&1 || die "confirm mesh name"

start_host() {
  HS up --dir "$HOST_DROP" >>"$HOST_LOG" 2>&1 </dev/null &
  HOST_PID=$!
  PIDS+=("$HOST_PID")
}
: > "$HOST_LOG"; : > "$PEER_LOG"
HFROM=1
start_host
wait_log "$HOST_LOG" "$HFROM" "waiting for network: can't reach the tunlion server yet" 30 \
  || die "owner daemon did not report the signaling server absent: $(tail -20 "$HOST_LOG")"
backend_start "$BACKEND" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1
PIDS+=("$BACKEND_PID")
wait_log "$HOST_LOG" "$HFROM" 'signaling reconnected, re-announcing presence|network is back; connected to' 30 \
  || die "owner daemon never connected to the signaling server: $(tail -20 "$HOST_LOG")"
wait_log "$HOST_LOG" "$HFROM" 'L3 overlay .* on tunlion0' 60 || die "owner kernel L3 never ready: $(tail -20 "$HOST_LOG")"
wait_log "$HOST_LOG" "$HFROM" "device names: .*${MESH}.*resolve on this host" 60 || die "owner names never registered: $(tail -30 "$HOST_LOG")"
OWNER_V6=$(H addr --json | "$PYV" -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
OWNER_V4=$(H addr --json | "$PYV" -c 'import json,sys; print(json.load(sys.stdin)["overlayV4"])')
log "owner overlay $OWNER_V4 $OWNER_V6"

curl -fsS --max-time 30 "$URL/api/health" >/dev/null || die "signaling server did not start"
# An owned-device join key makes the peer one of the owner's fleet devices,
# so the owner's store grant is gossiped to it.  The file invitation path
# creates a paired device instead, which receives no access-store objects.
H join-key create --own-devices --name peer --expires 2h --phrase-file - --json \
  <"$WORK/phrase.txt" >"$WORK/peer.key.json" 2>>"$EV/setup.log" || die "owner join key"
chmod 600 "$WORK/peer.key.json"
"$PYV" -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$WORK/peer.key.json" \
  > "$WORK/peer.key" || die "peer join key token"
chmod 600 "$WORK/peer.key"
P set server "$URL" >>"$EV/setup.log" 2>&1 || die "peer set server"
P set l3-mode kernel >>"$EV/setup.log" 2>&1 || die "peer l3-mode"
PFROM=1
P --name-as peer up --join-key-file - --dir "$PEER_DROP" >>"$PEER_LOG" 2>&1 <"$WORK/peer.key" &
PIDS+=($!)
wait_log "$PEER_LOG" "$PFROM" 'L3 overlay .* on tunlion0' 60 || die "peer kernel L3 never ready: $(tail -20 "$PEER_LOG")"
PEER_V6=$(P addr --json | "$PYV" -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
log "peer overlay $PEER_V6"
wait_log "$HOST_LOG" "$HFROM" "fleet device 'peer' joined the mesh" 60 || die "owner never joined peer: $(tail -20 "$HOST_LOG")"

# The owner signs a device-layer shell grant for the peer on itself (target is
# this device, so it signs directly and does not queue a pending confirmation).
# The grant is host-local and in the owner store when the command returns; the
# peer waits for its own applied event before it is asked to exec on the owner.
OWNER_KEY=$("$PYV" -c 'import sys; print(open(sys.argv[1],"rb").read()[-32:].hex())' "$HOST_CFG/overlay.ed25519")
PEER_KEY=$("$PYV" -c 'import sys; print(open(sys.argv[1],"rb").read()[-32:].hex())' "$PEER_CFG/overlay.ed25519")
GFROM=$(( $(wc -l < "$PEER_LOG") + 1 ))
H grant "$PEER_KEY" shell --on "$OWNER_KEY" --json >>"$EV/setup.log" 2>&1 || die "grant peer shell on owner"
wait_log "$PEER_LOG" "$GFROM" 'access store: [0-9]+ object\(s\) applied from' 60 || die "peer never held the shell grant: $(tail -20 "$PEER_LOG")"
wait_log "$HOST_LOG" "$HFROM" 'L3 route to' 60 || die "owner never installed the L3 peer route: $(tail -20 "$HOST_LOG")"
wait_log "$HOST_LOG" "$HFROM" "names: 'peer' served on this host" 60 || die "owner never served the peer name: $(tail -20 "$HOST_LOG")"


# ---------------------------------------------------------------- ssh gates --
SSH_FROM=1
wait_log "$HOST_LOG" "$SSH_FROM" 'ssh on the overlay: port 22' 60 || die "owner ssh server never listened: $(tail -20 "$HOST_LOG")"
wait_log "$PEER_LOG" "$SSH_FROM" 'ssh on the overlay: port 22' 60 || die "peer ssh server never listened: $(tail -20 "$PEER_LOG")"

# The known_hosts line for a device key (what `tunlion ssh` pins).
kh_line() { # alias keyhex
  "$PYV" -c 'import base64,struct,sys
k=bytes.fromhex(sys.argv[2]); t=b"ssh-ed25519"
blob=struct.pack(">I",len(t))+t+struct.pack(">I",len(k))+k
print(sys.argv[1], "ssh-ed25519", base64.b64encode(blob).decode())' "$1" "$2"
}
KH="$WORK/known_hosts"
{ kh_line owner "$OWNER_KEY"; kh_line peer "$PEER_KEY"; } > "$KH"
SSHO=(-F /dev/null -o "UserKnownHostsFile=$KH" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o PubkeyAuthentication=no -o ConnectTimeout=10)
# From the peer (in its namespace) to the owner, and back.
PS() { ip netns exec "$NS" env HOME="$WORK" ssh "${SSHO[@]}" -o HostKeyAlias=owner "$@"; }
HSH() { env HOME="$WORK" ssh "${SSHO[@]}" -o HostKeyAlias=peer "$@"; }

# S2 first: a host listener on 22 (this runner's sshd, or one we start), so
# every gate below runs with the port taken on the host.
HOST22=""
if output_has -q . ss -ltnH '( sport = :22 )'; then
  HOST22="the runner's own listener"
else
  "$PYV" -c 'import socket,time
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("::",22)); s.listen(8)
while True:
    c,_=s.accept(); c.sendall(b"SSH-2.0-host-listener\r\n"); c.close()' >"$EV/host22.log" 2>&1 &
  PIDS+=($!)
  HOST22="a test listener on [::]:22"
fi
out=$(timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; head -c 40 <&3' 2>&1)
log "host port 22 on loopback: ${out%%$'\r'*} ($HOST22)"

# S1
out=$(PS "root@$OWNER_V6" 'id -un; echo "$SSH_CONNECTION" | wc -w' 2>"$ERR"); rc=$?
if [ "$rc" = 0 ] && [ "$(head -1 <<<"$out")" = root ]; then
  rec ssh-S1-login PASS "no key, pinned device key, ran as root"
else
  rec ssh-S1-login FAIL "rc=$rc out=$out err=$(cat "$ERR")"
fi
if [ "$rc" = 0 ] && [ -n "$out" ]; then
  rec ssh-S2-in-front PASS "overlay:22 is tunlion's while $HOST22 holds the host's 22"
else
  rec ssh-S2-in-front FAIL "rc=$rc err=$(cat "$ERR")"
fi
[ -s "$ERR" ] && log "S1 stderr (should be empty): $(cat "$ERR")"

# S3
t0=$(date +%s%N)
out=$(HSH "root@$PEER_V6" 'echo should-not-run' 2>"$ERR"); rc=$?
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
if [ "$rc" != 0 ] && [ -z "$out" ] && grep -q "may not log in to peer as root" "$ERR" && grep -q "tunlion grant" "$ERR" && [ "$ms" -lt 5000 ]; then
  rec ssh-S3-refused PASS "in ${ms} ms: $(grep 'may not log in' "$ERR" | head -1)"
else
  rec ssh-S3-refused FAIL "rc=$rc ms=$ms out=$out err=$(cat "$ERR")"
fi

# S4
printf 'file body\n' > "$WORK/src.txt"
chmod 644 "$WORK/src.txt"; chmod 755 "$WORK"
SCP=(ip netns exec "$NS" env HOME="$WORK" scp "${SSHO[@]}" -o HostKeyAlias=owner)
"${SCP[@]}" "$WORK/src.txt" "root@[$OWNER_V6]:$WORK/up.txt" 2>"$ERR"; rc1=$?
"${SCP[@]}" "root@[$OWNER_V6]:$WORK/up.txt" "$WORK/down.txt" 2>>"$ERR"; rc2=$?
printf 'put %s %s\n' "$WORK/src.txt" "$WORK/sftp.txt" > "$WORK/batch"
ip netns exec "$NS" env HOME="$WORK" sftp "${SSHO[@]}" -o HostKeyAlias=owner -b "$WORK/batch" "root@[$OWNER_V6]" >/dev/null 2>>"$ERR"; rc3=$?
ip netns exec "$NS" env HOME="$WORK" rsync -e "ssh ${SSHO[*]} -o HostKeyAlias=owner" "$WORK/src.txt" "root@[$OWNER_V6]:$WORK/rsync.txt" 2>>"$ERR"; rc4=$?
if [ "$rc1$rc2$rc3$rc4" = 0000 ] && cmp -s "$WORK/src.txt" "$WORK/up.txt" && cmp -s "$WORK/src.txt" "$WORK/down.txt" \
   && cmp -s "$WORK/src.txt" "$WORK/sftp.txt" && cmp -s "$WORK/src.txt" "$WORK/rsync.txt"; then
  rec ssh-S4-files PASS "scp up/down, sftp, rsync byte-exact"
else
  rec ssh-S4-files FAIL "scp=$rc1/$rc2 sftp=$rc3 rsync=$rc4 err=$(cat "$ERR")"
fi

# S5
mkfifo "$WORK/echo.fifo"
"$PYV" -c 'import socket,sys
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(4); print(s.getsockname()[1], flush=True)
while True:
    c,_=s.accept(); d=c.recv(100); c.sendall(d); c.close()' > "$WORK/echo.fifo" 2>/dev/null &
PIDS+=($!)
read -r EPORT < "$WORK/echo.fifo"
out=$(printf 'round trip' | PS -W "127.0.0.1:$EPORT" "root@$OWNER_V6" 2>"$ERR"); rc=$?
out2=$(PS -W "192.0.2.1:80" "root@$OWNER_V6" </dev/null 2>&1); rc2=$?
if [ "$rc" = 0 ] && [ "$out" = "round trip" ] && [ "$rc2" != 0 ] && grep -q "forwarding reaches only" <<<"$out2"; then
  rec ssh-S5-forward PASS "-W to the owner's loopback; another address refused in words"
else
  rec ssh-S5-forward FAIL "rc=$rc out=$out err=$(cat "$ERR") refused-rc=$rc2 refused=$out2"
fi

# S6
PS "root@$OWNER_V6" 'exit 7' </dev/null 2>"$ERR"; rc=$?
if [ "$rc" = 7 ]; then rec ssh-S6-exit PASS "exit 7 came back"; else rec ssh-S6-exit FAIL "rc=$rc err=$(cat "$ERR")"; fi

# S7
out=$(ip netns exec "$NS" env HOME="$WORK" script -qec "stty cols 101 rows 33; ssh ${SSHO[*]} -o HostKeyAlias=owner -tt root@$OWNER_V6 'stty size; exit 4'; echo rc=\$?" /dev/null 2>&1 </dev/null)
if grep -q "33 101" <<<"$out" && grep -q "rc=4" <<<"$out"; then
  rec ssh-S7-terminal PASS "the client's 101x33 and exit 4"
else
  rec ssh-S7-terminal FAIL "$out"
fi

# S8
BOOT_BEFORE=$(grep -c "ssh host keys sent" "$HOST_LOG" || true)
out=$(P ssh owner -- id -un 2>"$ERR" </dev/null); rc=$?
BOOT_AFTER=$(grep -c "ssh host keys sent" "$HOST_LOG" || true)
if [ "$rc" = 0 ] && [ "$out" = root ] && [ "$BOOT_BEFORE" = "$BOOT_AFTER" ]; then
  rec ssh-S8-tunlion-ssh PASS "tunlion ssh owner reached the built-in server with no bootstrap"
else
  rec ssh-S8-tunlion-ssh FAIL "rc=$rc out=$out bootstraps=$BOOT_BEFORE->$BOOT_AFTER err=$(cat "$ERR")"
fi

# L: warm latency, same link, same command.
N=${LAT_N:-30}
: > "$EV/lat-ssh.txt"; : > "$EV/lat-exec.txt"
P --server "$URL" exec owner -- true </dev/null >/dev/null 2>&1   # the warm link
for _ in $(seq "$N"); do
  t0=$(date +%s%N); PS "root@$OWNER_V6" true </dev/null >/dev/null 2>&1; t1=$(date +%s%N)
  echo $(( (t1 - t0) / 1000000 )) >> "$EV/lat-ssh.txt"
  t0=$(date +%s%N); P --server "$URL" exec owner -- true </dev/null >/dev/null 2>&1; t1=$(date +%s%N)
  echo $(( (t1 - t0) / 1000000 )) >> "$EV/lat-exec.txt"
done
pct() { sort -n "$1" | awk -v p="$2" '{a[NR]=$1} END {i=int((NR*p+99)/100); if(i<1)i=1; print a[i]}'; }
S50=$(pct "$EV/lat-ssh.txt" 50); S95=$(pct "$EV/lat-ssh.txt" 95)
E50=$(pct "$EV/lat-exec.txt" 50); E95=$(pct "$EV/lat-exec.txt" 95)
log "latency warm $VARIANT (ms, n=$N): ssh p50=$S50 p95=$S95; tunlion exec p50=$E50 p95=$E95"
if [ $((S50 - E50)) -le 100 ]; then
  rec ssh-L-latency PASS "ssh p50 $S50 ms p95 $S95 ms vs exec p50 $E50 ms p95 $E95 ms"
else
  rec ssh-L-latency FAIL "ssh p50 $S50 ms p95 $S95 ms vs exec p50 $E50 ms p95 $E95 ms"
fi

# C: cold, the first connection after the peer's daemon starts.
COLD_N=${COLD_N:-5}
: > "$EV/cold-ssh.txt"; : > "$EV/cold-exec.txt"
restart_peer() {
  P down --yes >>"$EV/setup.log" 2>&1 || true
  local from=$(( $(wc -l < "$PEER_LOG") + 1 ))
  P up --dir "$PEER_DROP" >>"$PEER_LOG" 2>&1 </dev/null &
  PIDS+=($!)
  wait_log "$PEER_LOG" "$from" 'L3 peer owner' 90 || die "peer never routed to the owner after a restart: $(tail -20 "$PEER_LOG")"
}
for _ in $(seq "$COLD_N"); do
  restart_peer
  t0=$(date +%s%N); PS "root@$OWNER_V6" true </dev/null >/dev/null 2>>"$EV/cold-ssh.err"; rc=$?; t1=$(date +%s%N)
  echo "$(( (t1 - t0) / 1000000 )) rc=$rc" >> "$EV/cold-ssh.txt"
  restart_peer
  t0=$(date +%s%N); P --server "$URL" exec owner -- true </dev/null >/dev/null 2>>"$EV/cold-exec.err"; rc=$?; t1=$(date +%s%N)
  echo "$(( (t1 - t0) / 1000000 )) rc=$rc" >> "$EV/cold-exec.txt"
done
cut -d' ' -f1 "$EV/cold-ssh.txt" > "$EV/cold-ssh.ms"; cut -d' ' -f1 "$EV/cold-exec.txt" > "$EV/cold-exec.ms"
log "latency cold $VARIANT (ms, n=$COLD_N, from the peer daemon's route): ssh p50=$(pct "$EV/cold-ssh.ms" 50) p95=$(pct "$EV/cold-ssh.ms" 95); tunlion exec p50=$(pct "$EV/cold-exec.ms" 50) p95=$(pct "$EV/cold-exec.ms" 95)"
if grep -qv ' rc=0$' "$EV/cold-ssh.txt" "$EV/cold-exec.txt"; then
  rec ssh-C-cold FAIL "a cold run failed: $(cat "$EV/cold-ssh.txt" "$EV/cold-exec.txt" | tr '\n' ' ')"
else
  rec ssh-C-cold PASS "every cold ssh and exec ran"
fi

log "results: $(( $(grep -c ' PASS ' "$EV/results.txt") )) pass, $FAILS fail"
[ "$FAILS" = 0 ]
