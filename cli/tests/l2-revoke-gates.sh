#!/usr/bin/env bash
# #235-shape for l2-open: a revoked certificate must stop an ALREADY-ESTABLISHED
# forward stream. The denial arrives as a stream close (the client's connection
# breaks), never a hang. Standalone, hermetic, fixture port 8114 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./l2-revoke-gates.sh
#
# Gates:
#   A  the forward streams before the revoke           (positive control)
#   A2 a healthy forward survives its own recheck       (no-revoke control)
#   B  after the revoke the client's connection closes within the bound
#   C  and the forward PROCESS ends with the denied exit code (4), saying why on
#      its stderr. It used to keep listening and reset every new client while
#      the reason went only to its log, so a supervisor never saw it stop.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8114
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-l2-revoke.XXXXXX")"
DA="$WORK/A"
GRACE=12
COUNTER_PORT=9011

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow shell
# bravo is one of alpha's devices: its verbs ride its own daemon's link (a member is never dialed cold).
start_member "$WORK/bravo" bravo

# A counter server on the acceptor host (127.0.0.1:$COUNTER_PORT): each fresh
# TICK-N proves continuous data-plane liveness, not a buffer replay.
python3 -c "
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',$COUNTER_PORT)); s.listen(5)
while True:
    c,_=s.accept(); c.settimeout(60)
    i=0
    try:
        while True:
            i+=1; c.sendall(('TICK-%d\n'%i).encode()); time.sleep(1)
    except Exception: pass
    c.close()
" >/dev/null 2>&1 &
FIX_PIDS+=($!)
sleep 1

env TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" forward "alpha:$COUNTER_PORT" --lport 0 >"$WORK/fwd.log" 2>&1 &
FWD_PID=$!
FIX_PIDS+=($FWD_PID)
# The forward's local port is the kernel's (`--lport 0`): no other gate or
# outgoing connection of this job can hold it.
FWD_LPORT=$(listen_port "$WORK/fwd.log" "l2-revoke gate A") \
  || { bad "gateA: the forward never said which local port it listens on"; tail -5 "$WORK/fwd.log"; exit 1; }

# ===================================================================== GATE A ==
say A
( timeout 45 nc 127.0.0.1 "$FWD_LPORT" >"$WORK/counter.out" 2>/dev/null ) &
NC_PID=$!; FIX_PIDS+=($NC_PID)
sleep 6
echo "## before revoke: $(tail -3 "$WORK/counter.out" | tr '\n' ' ')"
if tail -3 "$WORK/counter.out" | grep -q "TICK-"; then
  ok "gateA: the live forward streams before the revoke"
else
  bad "gateA: forward never established, the rest proves nothing"
  echo "-- fwd.log --"; tail -5 "$WORK/fwd.log"
  exit 1
fi

# ==================================================================== GATE A2 ==
say A2
sleep 8
if kill -0 "$NC_PID" 2>/dev/null && tail -1 "$WORK/counter.out" | grep -qE "TICK-1[2-9]|TICK-2"; then
  ok "gateA2: a healthy forward survives a recheck cycle (no false close)"
else
  bad "gateA2: the recheck closed a forward that was NOT revoked"
fi

# ===================================================================== GATE B ==
# The stream must close (the client's connection breaks), not keep flowing and
# not hang. A still-alive nc after the bound is a live stream (the bug); an nc
# that cannot be reaped is a wedge.
#
# A dead nc alone is satisfied by ANY close (the forward process dying, the
# link dropping, nc's own timeout), none of which is a revocation. So the
# revoke must itself succeed, and the acceptor must say it closed the stream
# BECAUSE the peer was revoked (the critical line l2.rs prints on that branch).
say B
REASON="l2: peer revoked, closing the live stream"
reason_before=$(grep -cF "$REASON" "$WORK/up.log" 2>/dev/null || true)
access_freeze "$DA" "$WORK/bravo" >"$WORK/revoke.out" 2>&1
revoke_rc=$?
sleep "$GRACE"
reason_after=$(grep -cF "$REASON" "$WORK/up.log" 2>/dev/null || true)
echo "## revoke rc=$revoke_rc; acceptor revoked-close lines: $reason_before -> $reason_after"
if [ "$revoke_rc" != "0" ]; then
  bad "gateB: the revoke itself failed (rc $revoke_rc): $(tail -2 "$WORK/revoke.out" | tr '\n' ' ')"
elif kill -0 "$NC_PID" 2>/dev/null; then
  bad "gateB: the revoked forward still streams (nc alive after ${GRACE}s)"
elif [ "$reason_after" -le "$reason_before" ]; then
  bad "gateB: the client's connection closed, but the acceptor never logged '$REASON', so it was not closed for the revocation"
  echo "-- up.log (tail) --"; tail -8 "$WORK/up.log"
else
  ok "gateB: the revoked forward closed the client's connection within ${GRACE}s, and the acceptor names the revocation"
fi

# ===================================================================== GATE C ==
# The forward itself must stop: a policy refusal is final, so it exits with the
# denied code (4, exit_codes::ExitKind::Denied from #393) and names the reason on
# stderr. Still running here means it keeps a listener that only resets clients.
say C
# One fresh client as well, the case a user hits: a NEW connection after the
# revoke is refused by policy. Harmless when the forward has already exited.
( timeout 5 nc 127.0.0.1 "$FWD_LPORT" </dev/null >/dev/null 2>&1 ) || true
for _ in $(seq 1 "$GRACE"); do kill -0 "$FWD_PID" 2>/dev/null || break; sleep 1; done
if kill -0 "$FWD_PID" 2>/dev/null; then
  bad "gateC: the forward is still running after its access was revoked"
  echo "-- fwd.log --"; tail -5 "$WORK/fwd.log"
  # What the forward's daemon holds: the refusals it keeps and the key the
  # forward's CLI resolves alpha to, so a red here names its cause.
  echo "-- bravo daemon: held refusals --"
  "$PYV" - "$WORK/bravo" <<'PY' || true
import json, os, socket, sys
for root, _, files in os.walk(sys.argv[1]):
    for f in files:
        if not f.endswith(".sock"):
            continue
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        try:
            s.connect(os.path.join(root, f))
            s.sendall(b'{"op":"list-warm"}\n')
            buf = b""
            while True:
                chunk = s.recv(1 << 20)
                if not chunk:
                    break
                buf += chunk
        except OSError as e:
            print(f, e)
            continue
        for line in buf.decode(errors="replace").splitlines():
            try:
                v = json.loads(line)
            except ValueError:
                continue
            print("refused:", json.dumps(v.get("refused")))
            print("links:", json.dumps([{k: l.get(k) for k in ("name", "verified", "key")} for l in v.get("links", [])]))
PY
  echo "-- bravo: devices --"
  env TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" devices --json 2>&1 | "$PYV" -c 'import json,sys; print([(d.get("name"), d.get("key")) for d in json.load(sys.stdin)["data"]["devices"]])' || true
else
  wait "$FWD_PID"; FWD_RC=$?
  fwdlog=$(tr -d '\r' <"$WORK/fwd.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
  if [ "$FWD_RC" -eq 4 ] && printf '%s\n' "$fwdlog" | grep -q 'device revoked' \
     && printf '%s\n' "$fwdlog" | grep -q 'stopped'; then
    ok "gateC: the revoked forward exited 4 and said why"
  else
    bad "gateC: the forward ended rc=$FWD_RC without the denied code and reason"
    echo "-- fwd.log --"; printf '%s\n' "$fwdlog" | tail -5
  fi
fi

# ===================================================================== GATE D ==
# Revoking the GRANT a live forward was admitted on (not freezing the device)
# ends it: the stream's own recheck asks the engine again and finds the grant
# gone. charlie may only send files; alpha shares one port with it (`expose
# --peer charlie`, a connect grant), charlie forwards it, and alpha stops the
# share (`expose --off`, which revokes that grant). A forward opened without
# its recheck (recv/servers.rs passing none) keeps streaming here.
say D
COUNTER2_PORT=$((COUNTER_PORT + 1))
python3 -c "
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',$COUNTER2_PORT)); s.listen(5)
while True:
    c,_=s.accept(); c.settimeout(60)
    i=0
    try:
        while True:
            i+=1; c.sendall(('TICK-%d\\n'%i).encode()); time.sleep(1)
    except Exception: pass
    c.close()
" >/dev/null 2>&1 &
FIX_PIDS+=($!)
enroll_delegate charlie --allow transfer
# charlie is a member too: its forward rides its own daemon's link.
start_member "$WORK/charlie" charlie
env TUNLION_CONFIG_DIR="$DA" "$BIN" expose "$COUNTER2_PORT" --peer charlie >"$WORK/expose.out" 2>&1
expose_rc=$?
sleep 2
env TUNLION_CONFIG_DIR="$WORK/charlie" "$BIN" --server "$SERVER" forward "alpha:$COUNTER2_PORT" --lport 0 >"$WORK/fwd2.log" 2>&1 &
FWD2_PID=$!; FIX_PIDS+=($FWD2_PID)
FWD2_LPORT=$(listen_port "$WORK/fwd2.log" "l2-revoke gate D") || FWD2_LPORT=""
( [ -n "$FWD2_LPORT" ] && timeout 60 nc 127.0.0.1 "$FWD2_LPORT" >"$WORK/counter2.out" 2>/dev/null ) &
NC2_PID=$!; FIX_PIDS+=($NC2_PID)
sleep 6
# The acceptor logs a live stream its recheck ended as stream_cut_line
# (filament-peerloop liveness.rs): a withdrawn grant is not a revoke, an
# expiry or a forget, so it is the line that names the engine's reason.
WITHDRAWN="l2: access ended, closing the live stream ("
withdrawn_before=$(grep -cF "$WITHDRAWN" "$WORK/up.log" 2>/dev/null || true)
if [ "$expose_rc" != 0 ] || ! tail -3 "$WORK/counter2.out" | grep -q "TICK-"; then
  bad "gateD: the shared port never streamed to charlie (expose rc $expose_rc), the rest proves nothing"
  tail -n 3 "$WORK/expose.out" "$WORK/fwd2.log"
else
  env TUNLION_CONFIG_DIR="$DA" "$BIN" expose "$COUNTER2_PORT" --off --yes >"$WORK/unexpose.out" 2>&1
  unexpose_rc=$?
  sleep "$GRACE"
  withdrawn_after=$(grep -cF "$WITHDRAWN" "$WORK/up.log" 2>/dev/null || true)
  echo "## unexpose rc=$unexpose_rc; acceptor withdrawn-close lines: $withdrawn_before -> $withdrawn_after"
  if [ "$unexpose_rc" != 0 ]; then
    bad "gateD: revoking the share's grant failed (rc $unexpose_rc): $(tail -2 "$WORK/unexpose.out" | tr '\n' ' ')"
  elif kill -0 "$NC2_PID" 2>/dev/null; then
    bad "gateD: the forward still streams after the grant it was admitted on was revoked"
  elif [ "$withdrawn_after" -le "$withdrawn_before" ]; then
    bad "gateD: the client's connection closed, but the acceptor never said the stream's access was withdrawn"
    tail -8 "$WORK/up.log"
  else
    ok "gateD: revoking the grant (not the device) closed the live forward, and the acceptor names why"
  fi
fi

echo
echo "==========================================="
echo "l2-revoke gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
