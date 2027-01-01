#!/usr/bin/env bash
# Real overlay chaos on a clean, disposable Linux runner (root, systemd-resolved):
#
#   A  a remote `exec` child is started by the owner's kernel-L3 daemon and
#      escapes the recorded process group with setsid.  It must NOT inherit the
#      daemon's TUN fd (close-on-exec).  SIGKILL the daemon while the child
#      lives, restart, and prove the stale interface does not own our address:
#      `ping -6 peer` by system name answers within an event-timed bound.
#   B  a separate interface owned by a holder process keeps the same overlay
#      address while a root daemon starts in explicit kernel mode.  The daemon
#      must fail closed and must not delete the foreign interface or address.
#
#   $1 = tunlion binary   $2 = backend directory   $3 = evidence directory
#
# Requires root (sudo), /dev/net/tun, systemd-resolved in the resolver path,
# ip, ss, ping and a disposable runner whose namespace/link/port are unused.
# Nothing here is safe against a host you keep.
set -uo pipefail
BIN="$(readlink -f "${1:?binary}")"
BACKEND="$(readlink -f "${2:?backend}")"
EV="${3:?evidence}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PYV="${TUNLION_TEST_VENV:-python3}"
PORT=8187
URL="http://10.233.0.1:$PORT"
NS=tlchaos
MESH="cioverlay$((RANDOM % 100000))"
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
ip link show dev tlch0 >/dev/null 2>&1 && fail "runner is not clean: tlch0 already exists"
ip link show dev tlch1 >/dev/null 2>&1 && fail "runner is not clean: tlch1 already exists"
output_has -Eq "[:.]$PORT([[:space:]]|$)" ss -ltn && fail "runner is not clean: port $PORT already in use"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tl-overlay-chaos.XXXXXX")"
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
    ip link del tlch0 2>/dev/null || true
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
ip link add tlch0 type veth peer name tlch1 || die "create veth"
VETH_CREATED=1
ip link set tlch1 netns "$NS"
ip addr add 10.233.0.1/24 dev tlch0
ip link set tlch0 up
ip netns exec "$NS" ip addr add 10.233.0.2/24 dev tlch1
ip netns exec "$NS" ip link set tlch1 up
ip netns exec "$NS" ip link set lo up

H() { env TUNLION_CONFIG_DIR="$HOST_CFG" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
HS() { env TUNLION_CONFIG_DIR="$HOST_CFG" TUNLION_L2=1 TUNLION_LOG=debug TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
P() { ip netns exec "$NS" env TUNLION_CONFIG_DIR="$PEER_CFG" HOME="$WORK" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_AUTO_PROXY=0 "$BIN" "$@"; }
# Names reach this host's lookups: tunlion's own verdict (`status --json`
# names.system_wide, the one decision doctor and the daemon also read), never
# the wording of a log line.
names_wide_within() { # secs
  local i
  for i in $(seq 1 $(( $1 * 2 ))); do
    [ "$(H status --json 2>/dev/null | "$PYV" -c 'import json,sys; print((json.load(sys.stdin).get("names") or {}).get("system_wide"))' 2>/dev/null)" = True ] && return 0
    sleep 0.5
  done
  return 1
}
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
wait_log "$HOST_LOG" "$HFROM" 'signaling reconnected, re-announcing presence' 30 \
  || die "owner daemon never connected to the signaling server: $(tail -20 "$HOST_LOG")"
wait_log "$HOST_LOG" "$HFROM" 'L3 overlay .* on tunlion0' 60 || die "owner kernel L3 never ready: $(tail -20 "$HOST_LOG")"
names_wide_within 60 || die "owner names never system-wide: $(H status --json 2>&1 | grep -o '"names":{[^}]*}'); $(tail -30 "$HOST_LOG")"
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

out=$(ping -6 -c1 -W 3 peer 2>&1); rc=$?
printf '%s\n' "$out" > "$EV/baseline-ping.txt"
if [ "$rc" = 0 ] && grep -qF "from $PEER_V6" <<<"$out"; then
  rec chaos-baseline-ping PASS "ping -6 peer answered from $PEER_V6 before the kill"
else
  rec chaos-baseline-ping FAIL "rc=$rc out=$out"
fi

# The remote child escapes the recorded process group with setsid.  On the
# unfixed build it inherited the daemon's TUN fd, so after the daemon dies the
# old tunlion0 (the second interface holding our address) stays alive across
# the next daemon's leftover sweep.  The fixed build marks the fd close-on-exec.
# The leader also starts a sibling with the same script without the setsid
# flag, so it stays in the recorded process group after the leader's
# parent-death signal kills the leader; kill_leftover_groups then finds a live
# recorded group and must really sweep it.  Its FIFO handshake proves it is
# alive before SIGKILL.
cat > "$WORK/child.py" <<'PY'
import os, signal, sys
if sys.argv[2:3] == ["setsid"]:
    os.setsid()
f = os.open(sys.argv[1], os.O_WRONLY)
os.write(f, (str(os.getpid()) + "\n").encode())
os.close(f)
signal.pause()
PY
chmod 0644 "$WORK/child.py"
rm -f "$FIFO" "$SIB_FIFO"; mkfifo "$FIFO" "$SIB_FIFO"
PY_ABS=$(readlink -f "$(command -v "$PYV")")
REMOTE_CMD="'$PY_ABS' '$WORK/child.py' '$FIFO' setsid </dev/null >/dev/null 2>&1 & '$PY_ABS' '$WORK/child.py' '$SIB_FIFO' </dev/null >/dev/null 2>&1 & exec '$PY_ABS' -c 'import signal; signal.pause()'"
P --server "$URL" exec owner -- /bin/sh -c "$REMOTE_CMD" >"$OUT" 2>"$ERR" </dev/null &
EXEC_CLIENT=$!
PIDS+=("$EXEC_CLIENT")
CHILD_PID=$(timeout 60 /bin/cat "$FIFO" 2>/dev/null | tr -d '\r\n')
SIBLING_PID=$(timeout 60 /bin/cat "$SIB_FIFO" 2>/dev/null | tr -d '\r\n')
case "$SIBLING_PID" in
  ''|*[!0-9]*) rec chaos-sibling-alive FAIL "no same-group sibling pid (client out=$(cat "$OUT" 2>/dev/null) err=$(tail -3 "$ERR" 2>/dev/null))"; SIBLING_PID="";;
esac
case "$CHILD_PID" in
  ''|*[!0-9]*) rec chaos-remote-child FAIL "no remote exec child pid (client out=$(cat "$OUT" 2>/dev/null) err=$(tail -3 "$ERR" 2>/dev/null))"; CHILD_PID="";;
  *) if kill -0 "$CHILD_PID" 2>/dev/null; then
       ls -l "/proc/$CHILD_PID/fd" > "$EV/chaos-child-fds.txt" 2>&1 || true
       rec chaos-remote-child PASS "remote exec child $CHILD_PID is alive (cmd=$(ps -o args= -p "$CHILD_PID" | tr -d '\n'))"
     else
       rec chaos-remote-child FAIL "remote exec child $CHILD_PID gone before kill"
     fi;;
esac

if [ -n "$CHILD_PID" ]; then
  inherited=0
  for f in /proc/"$CHILD_PID"/fd/*; do
    [ "$(readlink "$f" 2>/dev/null || true)" = "/dev/net/tun" ] && inherited=1
  done
  if [ "$inherited" = 0 ]; then
    rec chaos-child-no-inherited-fd PASS "remote exec child $CHILD_PID has no inherited /dev/net/tun fd"
  else
    rec chaos-child-no-inherited-fd FAIL "remote exec child $CHILD_PID inherited /dev/net/tun"
  fi
  DPID=$(H status --json | "$PYV" -c 'import json,sys; print(json.load(sys.stdin).get("pid") or "")')
  [ -n "$DPID" ] || die "no owner daemon pid"
  if [ -n "$SIBLING_PID" ]; then
    SIBLING_PGID=$(ps -o pgid= -p "$SIBLING_PID" 2>/dev/null | tr -d ' ')
    if kill -0 "$SIBLING_PID" 2>/dev/null && [ -n "$SIBLING_PGID" ] && [ "$SIBLING_PGID" != "$SIBLING_PID" ]; then
      rec chaos-sibling-alive PASS "same-group sibling $SIBLING_PID is alive in pgid $SIBLING_PGID before daemon SIGKILL"
    else
      rec chaos-sibling-alive FAIL "same-group sibling $SIBLING_PID is not alive in its inherited group before kill"
    fi
  fi
  T0=$(monotonic_ms)
  kill -9 "$DPID" 2>/dev/null
  wait "$HOST_PID" 2>/dev/null
  kill -0 "$CHILD_PID" 2>/dev/null && rec chaos-child-survived-kill PASS "child $CHILD_PID outlived daemon $DPID SIGKILL" || rec chaos-child-survived-kill FAIL "child did not survive daemon SIGKILL"
  if [ -n "$(ip -6 addr show dev tunlion0 2>/dev/null | grep -F "$OWNER_V6/128")" ]; then
    echo "old tunlion0 still holds $OWNER_V6/128 after daemon SIGKILL" >> "$EV/interface-evidence.txt"
  fi

  HFROM=$(( $(wc -l < "$HOST_LOG") + 1 ))
  start_host
  if wait_log "$HOST_LOG" "$HFROM" 'ended [0-9]+ remote command\(s\) a previous daemon left running' 60; then
    rec chaos-leftover-sweep PASS "the restarted daemon swept the recorded exec group's surviving sibling"
  else
    rec chaos-leftover-sweep FAIL "the restarted daemon never logged the leftover sweep: $(tail -25 "$HOST_LOG")"
  fi
  if [ -z "$SIBLING_PID" ]; then
    rec chaos-sibling-swept FAIL "no same-group sibling pid to verify after the restart sweep"
  else
    sib_state=$(ps -o stat= -p "$SIBLING_PID" 2>/dev/null | tr -d ' ')
    case "$sib_state" in
      ''|Z*) rec chaos-sibling-swept PASS "restart sweep killed same-group sibling $SIBLING_PID";;
      *) rec chaos-sibling-swept FAIL "same-group sibling $SIBLING_PID survived the restart sweep (state $sib_state)";;
    esac
  fi
  kill -0 "$CHILD_PID" 2>/dev/null && rec chaos-child-survived-sweep PASS "setsid child $CHILD_PID survived the restart sweep" || rec chaos-child-survived-sweep FAIL "the sweep killed the escaped child"

  ready=1
  wait_log "$HOST_LOG" "$HFROM" 'L3 overlay .* on tunlion0' 60 || ready=0
  names_wide_within 60 || ready=0
  wait_log "$HOST_LOG" "$HFROM" 'L3 route to' 60 || ready=0
  wait_log "$HOST_LOG" "$HFROM" "names: 'peer' served on this host" 60 || ready=0
  if [ "$ready" = 1 ]; then
    out=$(ping -6 -c1 -W 3 peer 2>&1); rc=$?
    T1=$(monotonic_ms); elapsed=$((T1 - T0))
    printf '%s\n' "$out" > "$EV/restart-ping.txt"
    if [ "$rc" = 0 ] && grep -qF "from $PEER_V6" <<<"$out"; then
      if [ "$elapsed" -le "$BOUND_MS" ]; then
        rec chaos-ping-by-name PASS "ping -6 peer answered from $PEER_V6 ${elapsed}ms after SIGKILL (bound ${BOUND_MS}ms)"
      else
        rec chaos-ping-by-name FAIL "ping -6 peer answered after ${elapsed}ms, past ${BOUND_MS}ms"
      fi
    else
      rec chaos-ping-by-name FAIL "ping -6 peer failed after restart: rc=$rc out=$out"
    fi
  else
    rec chaos-ping-by-name FAIL "restarted daemon never became kernel-L3 and name-ready: $(tail -40 "$HOST_LOG")"
  fi
  kill -9 "$CHILD_PID" 2>/dev/null || true
  CHILD_PID=""
fi
[ -n "$SIBLING_PID" ] && kill -9 "$SIBLING_PID" 2>/dev/null || true
SIBLING_PID=""

# ---- separate second-interface owner: a foreign interface holds our address -
# Stop the owner daemon, hold a TUN named tunlion0 with our overlay addresses
# from a helper process, and start the daemon in explicit kernel mode.  It must
# fail closed without deleting the foreign interface or address.
H down --yes >>"$EV/setup.log" 2>&1 || true
wait "$HOST_PID" 2>/dev/null || true
cat > "$WORK/hold-tun.py" <<'PY'
import fcntl, os, signal, struct, sys
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
fd = os.open("/dev/net/tun", os.O_RDWR)
req = struct.pack("16sH", b"tunlion0", IFF_TUN | IFF_NO_PI) + b"\0" * 22
fcntl.ioctl(fd, TUNSETIFF, req)
with open(sys.argv[1], "w") as f:
    f.write(str(os.getpid()) + "\n")
signal.pause()
PY
rm -f "$HOLD_FIFO"; mkfifo "$HOLD_FIFO"
"$PYV" "$WORK/hold-tun.py" "$HOLD_FIFO" >"$EV/holder.log" 2>&1 &
HOLD_PID=$!
PIDS+=("$HOLD_PID")
HOLD_READY=$(timeout 30 /bin/cat "$HOLD_FIFO" 2>/dev/null | tr -d '\r\n')
case "$HOLD_READY" in
  ''|*[!0-9]*) rec chaos-second-interface FAIL "holder did not open tunlion0: $HOLD_READY";;
  *)
    # A setup step that failed is the gate's, never the daemon's.
    setup_err=$( { ip -6 addr add "$OWNER_V6/128" dev tunlion0 \
                   && ip -4 addr add "$OWNER_V4/32" dev tunlion0 \
                   && ip link set tunlion0 up; } 2>&1 ) || setup_err="${setup_err:-failed}"
    HFROM=$(( $(wc -l < "$HOST_LOG") + 1 ))
    if [ -n "$setup_err" ]; then
      rec chaos-second-interface FAIL "the gate could not configure the foreign tunlion0: $setup_err"
    else
      start_host
      if wait_log "$HOST_LOG" "$HFROM" 'L3 disabled:' 60; then
        # One read of the interface, kept as evidence, then each fact on its own.
        held=$(ip -d addr show dev tunlion0 2>&1); held_rc=$?
        { echo "holder pid $HOLD_PID"; echo "ip -d addr show dev tunlion0 (rc=$held_rc):"; printf '%s\n' "$held"; } \
          > "$EV/second-interface.txt"
        if ! kill -0 "$HOLD_PID" 2>/dev/null; then
          rec chaos-second-interface FAIL "the foreign holder $HOLD_PID exited (interface state in second-interface.txt)"
        elif [ "$held_rc" != 0 ]; then
          rec chaos-second-interface FAIL "the foreign tunlion0 is gone while its holder lives: $held"
        elif ! grep -qF "$OWNER_V6/128" <<<"$held"; then
          rec chaos-second-interface FAIL "the foreign tunlion0 lost $OWNER_V6/128: $held"
        else
          rec chaos-second-interface PASS "daemon failed closed on the foreign tunlion0 owner and left $OWNER_V6/128 untouched"
        fi
      else
        rec chaos-second-interface FAIL "daemon did not report the conflicting second interface: $(tail -30 "$HOST_LOG")"
      fi
    fi
    kill -9 "$HOLD_PID" 2>/dev/null || true
    wait "$HOLD_PID" 2>/dev/null || true;;
esac

log "results: $(( $(grep -c ' PASS ' "$EV/results.txt") )) pass, $FAILS fail"
[ "$FAILS" = 0 ]
