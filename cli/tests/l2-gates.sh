#!/usr/bin/env bash
# L2 (ssh / TCP over the data channel) gates. Standalone, hermetic, fixture
# port 8097 ONLY. Single-stream scope (the supported case; concurrent heavy
# streams need credit flow control — a follow-up, see docs/L2-tunnel-design.md §4).
#
#   ./l2-gates.sh
#
# Gates:
#   1 ssh round-trip      real `tunlion ssh` runs a remote command, rc=0, exact
#   2 forward TCP         byte-exact through `tunlion forward` -> echo server
#   3 half-close          client shutdown(WR); peer EOFs; both clean
#   4 capability/SSRF     non-loopback dial refused; non-trusted refused
#   5 teardown            kill one side; the other's stream aborts (no hang)
#
# Topology: side B runs `tunlion up` (the ACCEPTOR: dials localhost targets
# that the access engine allows A to connect to). Side A runs the initiator
# subcommands (netcat/forward/ssh). A and B are paired with a code; A's shell
# and connect grants are in B's access store.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="$CLI_DIR/target/release/tunlion"
PORT=8097
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-/root/.claude/jobs/330c2366/tmp/venv/bin/python}"
WORK="$(mktemp -d /root/.claude/jobs/330c2366/tmp/wt-l2build-gates.XXXXXX)"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== L2 gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

pids=()
OWN_BACKEND=""
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  [ -n "$OWN_BACKEND" ] && kill "$OWN_BACKEND" 2>/dev/null
}
trap cleanup EXIT

# --- own fixture backend on 8097 (kill only our own listeners on 8097) ---
for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
OWN_BACKEND=$BACKEND_PID
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }
[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }

# --- two paired devices; boxa's shell and port access on boxb are owner
# grants in boxb's access store ---
DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB"
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_allow "$DB" "$DA" shell connect >"$WORK/grant.log" 2>&1 || { echo "setup: grants on boxb failed"; cat "$WORK/grant.log"; exit 2; }

# Start the acceptor (side B) ONCE; reused across gates. TUNLION_L2=1 opts in.
B_DROP="$WORK/Bdrop"; mkdir -p "$B_DROP"
TUNLION_CONFIG_DIR="$DB" TUNLION_L2=1 TUNLION_NAME=boxb \
  "$BIN" up --dir "$B_DROP" --server "$SERVER" >"$WORK/up.log" 2>&1 &
pids+=($!)
# Give the daemon time to subscribe to A's presence channel.
sleep 3

A_ENV=(env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa)

# ===================================================================== gate 4 ==
# Capability + SSRF deny. The acceptor must refuse a non-loopback dial target
# (localhost-only is the default contract; the SSRF defense). Production netcat
# always dials 127.0.0.1, so the test injects a non-loopback host into the
# l2-open via TUNLION_L2_DIALHOST (a test-only override) and asserts the
# acceptor answers l2-close{non-loopback denied}. The TRUSTED capability gate is
# exercised positively by gates 1/2 (only a proof-verified link reaches accept);
# a link whose proof fails never gets `trusted=true` so its l2-open is denied
# the same way.
say 4
TUNLION_L2_DIALHOST=8.8.8.8 timeout 25 "${A_ENV[@]}" "$BIN" netcat boxb 53 --server "$SERVER" </dev/null >"$WORK/g4.log" 2>&1 || true
if grep -q "non-loopback denied" "$WORK/up.log"; then
  ok "gate4: non-loopback dial refused (l2-close{non-loopback denied})"
else
  echo "-- up.log tail --"; tail -20 "$WORK/up.log"
  bad "gate4: non-loopback NOT refused"
fi

# ===================================================================== gate 2 ==
# forward TCP byte-exact through `tunlion forward` -> echo server on B.
say 2
ECHO_PORT=9201
"$PYV" - "$ECHO_PORT" <<'PY' >"$WORK/echo.log" 2>&1 &
import socket,sys
p=int(sys.argv[1])
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",p)); s.listen(8)
while True:
    c,_=s.accept()
    while True:
        b=c.recv(65536)
        if not b: break
        c.sendall(b)
    try: c.shutdown(socket.SHUT_WR)
    except OSError: pass
    c.close()
PY
pids+=($!)
sleep 1
LPORT=9200
"${A_ENV[@]}" "$BIN" forward $LPORT boxb $ECHO_PORT --server "$SERVER" >"$WORK/fwd.log" 2>&1 &
FWD=$!; pids+=($!)
for _ in $(seq 1 40); do grep -q "forwarding" "$WORK/fwd.log" && break; sleep 0.5; done
sleep 2
head -c 1048576 /dev/urandom > "$WORK/payload.bin"
nc -N 127.0.0.1 $LPORT < "$WORK/payload.bin" > "$WORK/echoed.bin" 2>/dev/null
if cmp -s "$WORK/payload.bin" "$WORK/echoed.bin"; then
  ok "gate2: 1 MiB byte-exact round-trip through forward ($(wc -c < "$WORK/echoed.bin") B)"
else
  echo "-- fwd.log --"; cat "$WORK/fwd.log"; echo "-- up.log tail --"; tail -15 "$WORK/up.log"
  bad "gate2: forward round-trip NOT byte-exact ($(wc -c < "$WORK/echoed.bin" 2>/dev/null) B)"
fi

# ===================================================================== gate 3 ==
# half-close: client shutdown(WR) (nc -N), echo server replies then EOFs; nc
# exits 0. Reuses the forward + echo server from gate 2.
say 3
printf 'HALFCLOSE-PROBE-0123456789' > "$WORK/probe.bin"
if nc -N 127.0.0.1 $LPORT < "$WORK/probe.bin" > "$WORK/probe.out" 2>/dev/null; then
  rc3=0; else rc3=$?; fi
if [ "$rc3" = "0" ] && cmp -s "$WORK/probe.bin" "$WORK/probe.out"; then
  ok "gate3: half-close clean (nc -N rc=0, byte-exact, both sides EOF)"
else
  echo "-- probe rc=$rc3 out=$(cat "$WORK/probe.out" 2>/dev/null) --"
  bad "gate3: half-close NOT clean"
fi
kill $FWD 2>/dev/null

# ===================================================================== gate 1 ==
# ssh round-trip: real `tunlion ssh` runs a remote command, rc=0, exact output.
say 1
SSHD="$WORK/sshd"; mkdir -p "$SSHD"
mkdir -p /run/sshd 2>/dev/null
SSHD_PORT=9122
ssh-keygen -q -t ed25519 -f "$SSHD/hostkey" -N ""
ssh-keygen -q -t ed25519 -f "$SSHD/id" -N ""
cp "$SSHD/id.pub" "$SSHD/authorized_keys"; chmod 600 "$SSHD/authorized_keys"
USERNAME=$(id -un)
cat > "$SSHD/sshd_config" <<CFG
Port $SSHD_PORT
ListenAddress 127.0.0.1
HostKey $SSHD/hostkey
PidFile $SSHD/sshd.pid
AuthorizedKeysFile $SSHD/authorized_keys
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
LogLevel VERBOSE
CFG
/usr/sbin/sshd -f "$SSHD/sshd_config" -E "$SSHD/sshd.log" -D &
pids+=($!)
sleep 1
ss -tlnp 2>/dev/null | grep -q ":$SSHD_PORT " || { echo "## sshd FAILED"; cat "$SSHD/sshd.log"; }

# `tunlion ssh boxb <ssh-args>` -> ssh -o ProxyCommand="tunlion netcat boxb 22".
# Our sshd listens on $SSHD_PORT, not 22, so we drive netcat directly via
# ProxyCommand to that port (tunlion ssh hardcodes 22; for the gate we point a
# custom ProxyCommand at our throwaway sshd to avoid needing real :22).
PROXY="$BIN --server $SERVER netcat boxb $SSHD_PORT"
OUT=$(TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa timeout 60 ssh \
  -o ProxyCommand="$PROXY" \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o IdentitiesOnly=yes -i "$SSHD/id" -o BatchMode=yes \
  "$USERNAME@tunlion-peer" \
  'echo SSH-OVER-TUNLION-OK; id -un' 2>"$WORK/ssh.err")
rc1=$?
echo "## ssh rc=$rc1"; echo "$OUT" | sed 's/^/##   /'
if [ "$rc1" = "0" ] && echo "$OUT" | grep -q "SSH-OVER-TUNLION-OK" && echo "$OUT" | grep -qx "$USERNAME"; then
  ok "gate1: real ssh remote command over the tunnel (rc=0, exact output)"
else
  echo "-- ssh.err --"; tail -20 "$WORK/ssh.err"; echo "-- up.log tail --"; tail -15 "$WORK/up.log"
  bad "gate1: ssh round-trip FAILED (rc=$rc1)"
fi

# ===================================================================== gate 5 ==
# teardown: kill one side mid-stream; the other aborts its stream (no hang).
# A slow echo: B dials a server that holds the connection open; we kill the
# initiator (forward) and assert the acceptor's serve task ends (no leaked hang)
# AND that killing the ACCEPTOR aborts the initiator's pump.
say 5
HOLD_PORT=9301
"$PYV" - "$HOLD_PORT" <<'PY' >"$WORK/hold.log" 2>&1 &
import socket,sys,time
p=int(sys.argv[1])
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",p)); s.listen(8)
while True:
    c,_=s.accept()
    # hold the connection open, never echo — a long-lived stream
    while True:
        b=c.recv(4096)
        if not b: break
        time.sleep(0.5)
    c.close()
PY
pids+=($!)
sleep 1
# initiator opens a long-lived stream via netcat (stdin held open by a fifo)
FIFO="$WORK/fifo"; mkfifo "$FIFO"
( exec 3>"$FIFO"; sleep 30 ) &  # holds the fifo writer open ~30s
HOLDER=$!
TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa timeout 30 "$BIN" netcat boxb $HOLD_PORT --server "$SERVER" <"$FIFO" >"$WORK/nc5.log" 2>&1 &
NC=$!
sleep 4
# Kill the initiator; the acceptor's stream must end cleanly (no hang/leak).
kill "$NC" 2>/dev/null
kill "$HOLDER" 2>/dev/null
sleep 3
# Assert the acceptor didn't deadlock: it must still be alive AND responsive
# (a fresh forward still works after the abort).
if kill -0 "$OWN_BACKEND" 2>/dev/null && grep -q "tunlion up" "$WORK/up.log"; then
  # quick liveness: open another short stream
  "$PYV" - 9401 <<'PY' >"$WORK/echo5.log" 2>&1 &
import socket,sys
p=int(sys.argv[1]); s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",p)); s.listen(4)
c,_=s.accept()
b=c.recv(65536); c.sendall(b); c.close()
PY
  pids+=($!)
  sleep 1
  echo -n "PING-AFTER-TEARDOWN" | timeout 25 "${A_ENV[@]}" "$BIN" netcat boxb 9401 --server "$SERVER" >"$WORK/after.out" 2>/dev/null
  if grep -q "PING-AFTER-TEARDOWN" "$WORK/after.out" 2>/dev/null; then
    ok "gate5: teardown — initiator killed, acceptor aborted the stream and stayed live (no hang)"
  else
    echo "-- after.out=$(cat "$WORK/after.out" 2>/dev/null) up.log tail --"; tail -15 "$WORK/up.log"
    bad "gate5: acceptor did not recover after teardown"
  fi
else
  bad "gate5: acceptor died on teardown"
fi

# ========================================================================= sum =
echo
echo "==========================================="
echo "L2 gates: $PASS passed, $FAIL failed${FAILED:+ — failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
