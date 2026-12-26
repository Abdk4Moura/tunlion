#!/usr/bin/env bash
# Tunlion: a relayed session gains a direct path, over a real TURN relay.
#
# Owner decision 7 (docs/design/durable-peer-session.md, section 8): QUIC over
# TURN is the session's warm relay path, and "a relayed path is a new link" is
# never built. So there is no relay->direct upgrade any more (no prober, no
# verify window, no handoff to a second link): a session born over the relay
# learns the peer's direct addresses from its MACed announce, challenges them,
# and sends on the direct path once one answers, under the same QUIC
# connection (design 6.3, step 4). This gate holds that over coturn, the
# relay production runs, where relay-quic-gates.sh U1 uses the in-process
# fixture.
#
# How the relay phase and the heal are made:
#   - TUNLION_DIRECT_TEST_BLOCK=file:<path> blocks every direct path while the
#     file exists: the race's direct candidates and a relayed session's own
#     direct path (path_socket::UdpSocket::learned_only). Punching is off
#     (TUNLION_HOLEPUNCH=0), so the two daemons' session is born over coturn.
#   - Removing the file mid-transfer is the network healing.
#   - RUN F adds TUNLION_TEST_DIRECT_PATH_FLAP_MS (test-hooks): the direct
#     path the session gains then carries for N ms and swallows everything
#     for N ms, over and over (a flaky direct path).
#
# ASSERTS, RUNS times each:
#   RUN U (the network heals):
#     (a) the session was born over the relay, as relayed QUIC (no WebRTC
#         link between two CLIs), and had no direct path while blocked,
#     (b) once direct opens it gains a direct path within U_BOUND_MS, while
#         the transfer is still running,
#     (c) the same session throughout: no link built or proven after the
#         heal on either end, one link to the peer from first to last,
#     (d) the transfer completes byte-exact (sha256), with no cut and no
#         resume.
#   RUN F (a flaky direct path):
#     (e) the session moves between its paths as the direct one comes and
#         goes, never to a new link, and the transfer completes byte-exact
#         with no cut and no resume.
#
# Isolated: own backend on a private port, own coturn on private ports, own
# TUNLION_CONFIG_DIRs, the BUILT --features test-hooks binary. Never the live
# daemon / installed CLI / production TURN.
#
# Usage (from repo root or anywhere):  runner/sim/relay_upgrade_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CLI_DIR="$ROOT/cli"
BIN="${FILJOB_BIN:-$CLI_DIR/target/release/tunlion}"
PORT="${TUNLION_TEST_PORT:-8096}"
SERVER="http://127.0.0.1:$PORT"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/relay-upgrade.XXXXXX")"
PYV="${TUNLION_TEST_VENV:-/root/.claude/jobs/330c2366/tmp/venv/bin/python}"
[ -x "$PYV" ] || PYV="$(command -v python3)"

# coturn (local TURN) — private ports, loopback only.
TURN_PORT="${TURN_PORT:-34580}"
TURN_MINP="${TURN_MINP:-34600}"
TURN_MAXP="${TURN_MAXP:-34699}"
TURN_SECRET="${TURN_SECRET:-filament-sim-secret}"

# 2 GB: in flight on loopback coturn (about 70 MiB/s) across the heal and the
# first probe rounds after it.
BIG_BYTES="${BIG_BYTES:-2000000000}"
RUNS="${RUNS:-2}"                          # determinism: repeat the whole gate
# A relayed session's paths are challenged every 2 s (path_socket
# PROBE_EVERY), its learned direct addresses among them while it has no
# trusted direct path: the first round after the heal validates one.
U_BOUND_MS="${U_BOUND_MS:-5000}"
FLAP_MS="${FLAP_MS:-1500}"

PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
hashof() { sha256sum "$1" | cut -d' ' -f1; }
pids=()
DA="$WORK/devA"; DB="$WORK/devB"
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  for d in "$DA" "$DB"; do
    [ -d "$d" ] && TUNLION_CONFIG_DIR="$d" timeout 20 "$BIN" down --yes >/dev/null 2>&1
  done
  [ -n "${OWN_BACKEND:-}" ] && kill "$OWN_BACKEND" 2>/dev/null
  [ -n "${OWN_TURN:-}" ] && kill "$OWN_TURN" 2>/dev/null
  # TUNLION_KEEP_WORK=1 keeps the logs (daemons, sends, coturn, backend).
  if [ "${TUNLION_KEEP_WORK:-0}" = "1" ]; then
    echo "work dir kept: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# The flaky-direct run drives an env-gated test hook (TUNLION_TEST_*), which
# ships ONLY in a `--features test-hooks` build (stripped from default/release).
if [ -z "${FILJOB_BIN:-}" ]; then
  ( cd "$CLI_DIR" && cargo build --release --features test-hooks ) || { echo "build failed"; exit 2; }
fi
[ -x "$BIN" ] || { echo "build first: (cd cli && cargo build --release --features test-hooks)"; exit 2; }
if ! command -v turnserver >/dev/null; then
  # In CI (TUNLION_REQUIRE_TURN=1) a missing relay is a failure, never a skip:
  # without TURN the gate measures nothing.
  if [ "${TUNLION_REQUIRE_TURN:-0}" = "1" ]; then
    echo "::error::turnserver (coturn) is not installed; the relay gate cannot run"
    exit 1
  fi
  echo "turnserver (coturn) not installed, skipping the relay gate"; exit 2
fi

# Wait for a line matching $3 in file $1 from line $2 on, up to $4 s: lines are
# read as `tail -F` hands them over, so nothing polls.
wait_line() {
  local end=$((SECONDS + $4)) line left rc=1 tfd tpid
  exec {tfd}< <(exec tail -n +"$2" -F "$1" 2>/dev/null)
  tpid=$!
  while left=$((end - SECONDS)); [ "$left" -gt 0 ]; do
    IFS= read -r -t "$left" -u "$tfd" line || break
    if [[ $line =~ $3 ]]; then rc=0; break; fi
  done
  kill "$tpid" 2>/dev/null
  exec {tfd}<&-
  return $rc
}

# ---- local coturn (real TURN relay on loopback) -----------------------------
say "setup: local coturn (static-auth-secret) on 127.0.0.1:$TURN_PORT"
turnserver -n --no-tls --no-dtls --no-cli \
  --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
  --listening-port="$TURN_PORT" --min-port="$TURN_MINP" --max-port="$TURN_MAXP" \
  --realm=tunlion.sim --lt-cred-mech --fingerprint \
  --allow-loopback-peers \
  --static-auth-secret="$TURN_SECRET" \
  >"$WORK/turn.log" 2>&1 &
OWN_TURN=$!
# Alive AND listening on the UDP port: a turnserver that started but could not
# bind (port taken, a distro service holding it) leaves no relay at all, and
# every later "born over the relay" check would then be measuring nothing.
turn_listening() {
  # grep reads all of its input (no -q): under pipefail an early-exiting grep
  # fails the pipeline when awk takes SIGPIPE, which a host with many sockets
  # (a long ss listing) hits every time.
  ss -ulnH 2>/dev/null | awk '{print $4}' | grep -E "(^|:)$TURN_PORT\$" >/dev/null
}
wait_line "$WORK/turn.log" 1 'Total General servers|listener opened on|IPv4. UDP listener' 15 || true
if kill -0 "$OWN_TURN" 2>/dev/null && turn_listening; then
  ok "coturn up and listening on udp 127.0.0.1:$TURN_PORT (relay candidates available)"
else
  echo "::error::coturn did not start or is not listening on udp $TURN_PORT"
  bad "coturn failed to start"; tail -n 20 "$WORK/turn.log"
  echo "RESULT: $PASS passed, $FAIL failed"; exit 1
fi

# ---- own fixture backend, pointed at the local TURN --------------------------
( cd "$ROOT/backend" && PORT="$PORT" FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
    FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25 \
    FIL_TURN_HOST="turn:127.0.0.1:$TURN_PORT?transport=udp" \
    FIL_TURN_SECRET="$TURN_SECRET" FIL_TURN_TTL=3600 \
    exec "$PYV" app.py >"$WORK/backend.log" 2>&1 ) &
OWN_BACKEND=$!
if ! curl -fsS --retry 40 --retry-connrefused --retry-delay 0 --max-time 30 "$SERVER/api/health" >/dev/null 2>&1; then
  echo "no backend at $SERVER"; tail "$WORK/backend.log"; exit 2
fi
if curl -fsS "$SERVER/api/config" | grep -q '"turn:127.0.0.1'; then
  ok "backend hands out the local TURN relay (/api/config)"
else
  bad "backend not serving TURN — relay route can't form"
  curl -fsS "$SERVER/api/config" | head -c 400; echo
  echo "RESULT: $PASS passed, $FAIL failed"; exit 1
fi

# ---- payload ----------------------------------------------------------------
BIG="$WORK/big.bin"; head -c "$BIG_BYTES" /dev/urandom >"$BIG"; H_BIG=$(hashof "$BIG")

# ---- pair A<->B: boxa's invitation, boxb joins (both daemons hold the link) --
say "setup: pair boxa and boxb"
pair() {
  mkdir -p "$DA" "$DB" "$WORK/pairdrop"
  TUNLION_CONFIG_DIR="$DA" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DA.rec.txt" --yes || return 1
  TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --detach --dir "$WORK/pairdrop" || return 1
  TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for boxb --out "$WORK/inv.txt" --yes || return 1
  TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" join --invite-file "$WORK/inv.txt" --name boxb --no-interactive || return 1
  TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes
}
if pair >"$WORK/pair.log" 2>&1; then
  ok "paired (boxa and boxb)"
else
  bad "pairing setup"; tail -n 8 "$WORK/pair.log"
  echo "RESULT: $PASS passed, $FAIL failed"; exit 1
fi

# ---- one run: $1 tag, $2 extra env for both daemons (KEY=VAL ...) -----------
# Sets A_BORN A_QUIC A_WEBRTC A_DIRECT_BEFORE A_DIRECT_MS A_RUNNING A_NEW
# A_LINKS A_CUT A_RC A_EXACT A_SWITCHES. Leaves the logs.
BLOCK="$WORK/direct-blocked"
one_run() {
  local tag="$1" extra="$2" DGA="$WORK/$1-dropA" DGB="$WORK/$1-dropB" pid
  mkdir -p "$DGA" "$DGB"; touch "$BLOCK"
  local env="TUNLION_LOG=debug TUNLION_DIRECT_TEST_BLOCK=file:$BLOCK TUNLION_HOLEPUNCH=0 $extra"
  local LA LB LA_U LB_U U0
  LA=$( { wc -l <"$DA/daemon.log"; } 2>/dev/null || echo 0); LB=$( { wc -l <"$DB/daemon.log"; } 2>/dev/null || echo 0)
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DB" $env "$BIN" up --detach --dir "$DGB" --server "$SERVER" >"$WORK/$tag-upB.log" 2>&1
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" $env "$BIN" up --detach --dir "$DGA" --server "$SERVER" >"$WORK/$tag-upA.log" 2>&1
  logs_since() { tail -n +"$(($1 + 1))" "$DA/daemon.log"; tail -n +"$(($2 + 1))" "$DB/daemon.log"; }
  A_BORN=no; pid=""
  if wait_line "$DA/daemon.log" "$((LA + 1))" 'verdict Proving -> Up.*name="boxb".*route=relay via' 30; then
    A_BORN=yes
    pid=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep -m1 'verdict Proving -> Up.*name="boxb".*route=relay via' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p')
  fi
  A_QUIC=$(logs_since "$LA" "$LB" | grep -c 'DIRECT-CONNECT ok (route: relay via' || true)
  A_WEBRTC=$(logs_since "$LA" "$LB" | grep -c 'tunlion: ESTABLISH peer=' || true)
  # The send rides boxa's daemon link: the session under test.
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$DA" $env timeout 240 "$BIN" -v send "$BIG" --to boxb --server "$SERVER" >"$WORK/$tag-send.log" 2>&1 &
  local SEND=$!; pids+=("$SEND")
  touch "$WORK/$tag-send.log"
  wait_line "$WORK/$tag-send.log" 1 'warm' 10 || true
  LA_U=$(wc -l <"$DA/daemon.log"); LB_U=$(wc -l <"$DB/daemon.log")
  A_DIRECT_BEFORE=$(logs_since "$LA" "$LB" | grep -c 'path: peer .* now on Direct' || true)
  # The network heals.
  rm -f "$BLOCK"; U0=$(date +%s%N)
  A_DIRECT_MS=""; A_RUNNING=no
  if wait_line "$DA/daemon.log" "$((LA_U + 1))" 'path: peer .* now on Direct' 30; then
    A_DIRECT_MS=$(( ($(date +%s%N) - U0) / 1000000 ))
    kill -0 "$SEND" 2>/dev/null && A_RUNNING=yes
  fi
  A_RC=0; wait "$SEND" || A_RC=$?
  A_CUT=no
  if grep "interrupted\|resuming at\|warm link ended\|warm link died\|no warm link" "$WORK/$tag-send.log" >/dev/null \
     || logs_since "$LA" "$LB" | grep "warm-send to 'boxb' ended (the warm link died" >/dev/null; then A_CUT=yes; fi
  A_NEW=$(logs_since "$LA_U" "$LB_U" | grep -c 'DIRECT-CONNECT ok\|verdict new -> Proving' || true)
  A_LINKS=$(tail -n +"$((LA + 1))" "$DA/daemon.log" | grep 'link verdict .*name="boxb"' | sed -n 's/.* pid=\([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' ')
  A_SWITCHES=$(logs_since "$LA_U" "$LB_U" | grep -c 'path: peer .* now on ' || true)
  A_EXACT=no
  [ -f "$DGB/big.bin" ] && [ "$(hashof "$DGB/big.bin")" = "$H_BIG" ] && A_EXACT=yes
  A_ONE=no; [ -n "$pid" ] && [ "$A_LINKS" = "$pid " ] && A_ONE=yes
  TUNLION_CONFIG_DIR="$DA" "$BIN" down --yes >>"$WORK/$tag-upA.log" 2>&1
  TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >>"$WORK/$tag-upB.log" 2>&1
  rm -f "$DGB/big.bin"
  echo "  born over the relay: $A_BORN (relayed QUIC: ${A_QUIC}x, WebRTC builds: ${A_WEBRTC}x, direct while blocked: ${A_DIRECT_BEFORE}x)"
  echo "  direct path ${A_DIRECT_MS:-never} ms after the heal (send still running: $A_RUNNING); path changes after it: $A_SWITCHES; links built after it: $A_NEW; one link: $A_ONE (boxa's links to boxb: ${A_LINKS:-none})"
  echo "  send rc=$A_RC; cut or resumed: $A_CUT; byte-exact: $A_EXACT"
  if [ "$A_ONE" != yes ] || [ "$A_EXACT" != yes ]; then
    logs_since "$LA" "$LB" | grep -h "path: peer\|DIRECT-CONNECT\|DIRECT-BLOCKED\|link verdict\|relay allocat" | tail -16 | sed 's/^/    /'
  fi
}

GATE_OK=1
for n in $(seq 1 "$RUNS"); do
  say "RUN U $n/$RUNS: a session born over the relay gains a direct path when the network heals"
  one_run "upU$n" ""
  if [ "$A_BORN" = yes ] && [ "$A_QUIC" -ge 1 ] && [ "$A_WEBRTC" -eq 0 ] && [ "$A_DIRECT_BEFORE" -eq 0 ]; then
    ok "[upU$n] (a) born over the relay as relayed QUIC, no direct path while blocked"
  else
    bad "[upU$n] (a) not born over the relay alone (born=$A_BORN quic=$A_QUIC webrtc=$A_WEBRTC direct_before=$A_DIRECT_BEFORE)"; GATE_OK=0
  fi
  if [ -n "$A_DIRECT_MS" ] && [ "$A_DIRECT_MS" -le "$U_BOUND_MS" ] && [ "$A_RUNNING" = yes ]; then
    ok "[upU$n] (b) gained a direct path ${A_DIRECT_MS} ms after the heal, mid-transfer"
  else
    bad "[upU$n] (b) no direct path within ${U_BOUND_MS} ms of the heal mid-transfer (${A_DIRECT_MS:-never} ms, running=$A_RUNNING)"; GATE_OK=0
  fi
  if [ "$A_ONE" = yes ] && [ "$A_NEW" -eq 0 ]; then
    ok "[upU$n] (c) the same session throughout, no new link"
  else
    bad "[upU$n] (c) not one session (links: $A_LINKS; built after the heal: $A_NEW)"; GATE_OK=0
  fi
  if [ "$A_EXACT" = yes ] && [ "$A_RC" -eq 0 ] && [ "$A_CUT" = no ]; then
    ok "[upU$n] (d) the transfer is byte-exact (sha256), no cut, no resume"
  else
    bad "[upU$n] (d) the transfer (rc=$A_RC exact=$A_EXACT cut=$A_CUT)"; GATE_OK=0
  fi

  say "RUN F $n/$RUNS: the direct path the session gains is flaky"
  one_run "flakyF$n" "TUNLION_TEST_DIRECT_PATH_FLAP_MS=$FLAP_MS"
  if [ "$A_BORN" = yes ] && [ "$A_ONE" = yes ] && [ "$A_NEW" -eq 0 ] && [ "$A_EXACT" = yes ] && [ "$A_RC" -eq 0 ] && [ "$A_CUT" = no ]; then
    ok "[flakyF$n] (e) a flaky direct path: $A_SWITCHES path changes, one session, byte-exact, no cut"
  else
    bad "[flakyF$n] (e) a flaky direct path (born=$A_BORN one=$A_ONE new=$A_NEW exact=$A_EXACT rc=$A_RC cut=$A_CUT)"; GATE_OK=0
  fi
done

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$GATE_OK" = "1" ] && [ "$FAIL" = "0" ]
