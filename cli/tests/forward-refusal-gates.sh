#!/usr/bin/env bash
# #232/#268: what `forward` tells the user when the peer says no.
#
#   TUNLION_BIN=/path/to/tunlion ./forward-refusal-gates.sh
#
# This gate exists because there was none: #268 was found by hand across two
# machines. A peer that refuses every tunnel is reproduced on one host by a
# daemon whose access engine refuses the port: charlie has alpha enrolled but
# shares nothing, so a forward to its localhost is "not shared" there. bravo
# has alpha enrolled and shares the ports below (expose, which publishes them
# and grants members connect), so a forward to them is allowed. A forward
# targets the peer's localhost, which rule 6 keeps out of LAN-like reach.
#
# Gates:
#   A  a forward to a peer that refuses the port fails FAST, at startup: it asks
#      the peer once before claiming "ready" and exits nonzero on its refusal (#268)
#   B  and the user is told the peer refused, with the engine's reason      (#232)
#   C  it never claims "ready" or that the peer forwarded anything         (#232)
#   D  to a peer that allows it, with a live target, the forward works      (control)
#   E  to that peer with NOTHING on the remote port, the forward stays up,
#      explains the refusal ONCE on its own stderr, and counts every failed
#      connection (and only connections, never its probes) in its exit line
#   F  with a local daemon that has NO link to the (offline) peer, the forward
#      says it is listening with no link, and claims neither "ready" nor any
#      success (gate C's question for the warm path)
#
# D is the control that matters. A, B and C could all be satisfied by a build
# that refuses everything, which would "pass" while destroying the feature.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# The default path is a trap on this box: ~/.cargo/config.toml sets a SHARED
# `target-dir = /root/.cargo-target`, so `cargo build` does NOT write to
# cli/target/release. Running the gate without TUNLION_BIN silently picked up a
# three-day-old binary and failed every assertion for reasons that had nothing
# to do with the code under test. Prefer the shared dir when it holds a newer
# build, and say which one was chosen.
_default_bin() {
    local a="$CLI_DIR/target/release/tunlion"
    local b="/root/.cargo-target/release/tunlion"
    if [ -x "$b" ] && { [ ! -x "$a" ] || [ "$b" -nt "$a" ]; }; then echo "$b"; else echo "$a"; fi
}
BIN="${TUNLION_BIN:-$(_default_bin)}"
PORT=8116
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-fwd-refusal.XXXXXX")"
DA="$WORK/A"
# The bound that separates "refused" from "hung". #268 hung until curl's own
# timeout at 25s; a refusal lands in single digits.
FAST=12

source "$HERE/lib/fixture.sh"
trap 'fixture_cleanup; pkill -f "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN; build first"; exit 2; }
echo "## binary under test: $BIN"
"$BIN" --version | sed 's/^/##   /'

start_backend
init_owner "$DA"

BDIR="$WORK/bravo"
# One mesh per owner: a device alpha enrolled holds alpha's store and cannot
# set up its own, and alpha's own devices are never dialed cold (a member is
# reached over the link its daemon holds). The cold path this gate is about
# (serve_cold_connection) is the path between PAIRED devices, so bravo and
# charlie are other people's devices, each its own owner, paired with alpha
# (`add --for person` / `join`, lib/access.sh access_pair): the link and its
# identity, and each peer's own engine decides what alpha may reach on it.
access_pair "$DA" alpha "$BDIR" bravo || fixture_die "setup: pairing alpha and bravo failed"
access_pair "$DA" alpha "$WORK/charlie" charlie || fixture_die "setup: pairing alpha and charlie failed"
# bravo shares the two ports the forwards below reach on its localhost, with
# alpha (expose: the store publishes them and grants the named peer connect);
# charlie shares nothing. Rule 6 excludes localhost from LAN-like reach, so an
# unshared localhost port is refused. bravo is not explicit-only, charlie is.
for p in 19787 19988; do
  # Saved even with no daemon to bind it yet (expose then exits nonzero, by
  # design); the store reads the saved binding.
  env TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" expose "$p" --peer "$(access_key "$DA")" >"$WORK/expose-$p.log" 2>&1
  grep -q "\"port\": *$p\b\|\"port\":$p\b" "$WORK/bravo/expose.json" 2>/dev/null \
    || fixture_die "setup: bravo did not save the share of $p: $(tail -2 "$WORK/expose-$p.log" | tr '\n' ' ')"
done
for d in bravo:off charlie:on; do
  env TUNLION_CONFIG_DIR="$WORK/${d%%:*}" "$BIN" set explicit-only "${d##*:}" >/dev/null 2>&1 \
    || fixture_die "setup: set explicit-only on ${d%%:*} failed"
done

# alpha's daemon stays down, deliberately. With a local daemon up, `forward` takes the
# WARM path (ctl::try_open bridges through the daemon) instead of the cold one,
# and the refusal reporting under test lives in serve_cold_connection. Leaving
# the daemon running would exercise a different path from the one being
# asserted, which is exactly the warm/cold confound that briefly made an earlier
# A/B look like a fix. Stop it so the path is the one named in the assertions.
env TUNLION_CONFIG_DIR="$DA" "$BIN" down >/dev/null 2>&1
sleep 2

# Assert the precondition rather than discovering it three gates later. Without
# this, gateA "passed" in 0.0s with curl rc=7, connection refused because
# nothing was listening, which is indistinguishable in the assertion from a
# fast, correct refusal by the peer.
if ! env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null | grep -q bravo; then
  echo "setup failed: bravo is not paired with alpha, so nothing below would prove anything"
  sed 's/^/    /' "$WORK/bravo-join.log" 2>/dev/null | tail -5
  exit 2
fi

# $1 = "on" (bravo, which allows the forward) | "off" (charlie, which refuses
# the port): starts that peer's daemon in its own dir and points FWD_PEER at it.
ACCEPTOR_PID=""
FWD_PEER=bravo
start_acceptor_l2() {
  # Kill the PREVIOUS acceptor by pid. `pkill -f TUNLION_CONFIG_DIR=...` matched
  # nothing: `env VAR=v prog` execs prog, so the assignment is in the
  # environment and never in argv. The old daemon survived, the second `up`
  # found its pidfile and printed "daemon already running; following its log"
  # instead of serving, and the control could never run.
  if [ -n "$ACCEPTOR_PID" ]; then
    kill "$ACCEPTOR_PID" 2>/dev/null
    for _ in $(seq 1 20); do kill -0 "$ACCEPTOR_PID" 2>/dev/null || break; sleep 0.5; done
    kill -9 "$ACCEPTOR_PID" 2>/dev/null
  fi
  env TUNLION_CONFIG_DIR="$BDIR" "$BIN" down >/dev/null 2>&1
  env TUNLION_CONFIG_DIR="$WORK/charlie" "$BIN" down >/dev/null 2>&1
  sleep 2
  if [ "$1" = on ]; then FWD_PEER=bravo; else FWD_PEER=charlie; fi
  env TUNLION_CONFIG_DIR="$WORK/$FWD_PEER" "$BIN" --server "$SERVER" up --dir "$WORK/$FWD_PEER-drop" \
    >"$WORK/up-$1.log" 2>&1 &
  ACCEPTOR_PID=$!
  FIX_PIDS+=($ACCEPTOR_PID)
  sleep 6
  # "daemon already running ... following its log" is NOT serving, so match the
  # banner a real acceptor prints and reject the follow-mode message explicitly.
  if grep -qs 'already running' "$WORK/up-$1.log" || ! grep -qs 'tunlion up,' "$WORK/up-$1.log"; then
    echo "acceptor ($1) did not start:"; sed 's/^/    /' "$WORK/up-$1.log" | tail -5; exit 2
  fi
}

# $1 = the gate, $2 = remote port, $3 = curls to make (default 1). The local
# port is the kernel's (`--lport 0`, read back by listen_port). Leaves the
# log in $WORK/fwd-$1.log. FORWARD_EXITED/FWD_RC/FWD_SECS record a forward that
# ended by itself before listening (the fail-fast refusal of gate A).
run_forward() {
  local gate="$1" rport="$2" ncurl="${3:-1}" lport=""
  # Reset every per-run result: a forward that never listens sets none of
  # them, and under `set -u` a gate reading a stale or unset one aborted the
  # whole suite instead of reporting that the forward never came up.
  FORWARD_UP=0; FORWARD_EXITED=0; FWD_RC=""; FWD_SECS=""; CURL_RC=""; ELAPSED=""
  local s0; s0=$(date +%s)
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" forward "$FWD_PEER:$rport" --lport 0 \
    >"$WORK/fwd-$gate.log" 2>&1 &
  local fpid=$!
  echo $fpid >"$WORK/fwd.pid"
  FIX_PIDS+=($fpid)
  # Wait (bounded) for either "listening" or the process ending by itself.
  for _ in $(seq 1 $((FAST * 2))); do
    if ! kill -0 "$fpid" 2>/dev/null; then
      wait "$fpid"; FWD_RC=$?
      FORWARD_EXITED=1; FWD_SECS=$(( $(date +%s) - s0 ))
      return
    fi
    grep -qsE 'ready|listening on' "$WORK/fwd-$gate.log" && break
    sleep 0.5
  done
  # The forward must actually be listening before the client speaks, or curl's
  # ECONNREFUSED reads exactly like a fast refusal from the peer and every
  # assertion below becomes a coin flip. Same reason the cross-machine rig
  # aborts when the acceptor fails to come up.
  if ! grep -qsE 'ready|listening on' "$WORK/fwd-$gate.log"; then
    echo "## forward did not start listening:"; sed 's/^/    /' "$WORK/fwd-$gate.log" | tail -5
    FORWARD_UP=0
    return
  fi
  lport=$(listen_port "$WORK/fwd-$gate.log" "forward-refusal gate $gate") || {
    echo "## forward did not name the port it listens on:"; sed 's/^/    /' "$WORK/fwd-$gate.log" | tail -5
    FORWARD_UP=0
    return
  }
  FORWARD_UP=1
  local t0 t1 i
  for i in $(seq 1 "$ncurl"); do
    t0=$(date +%s.%N)
    timeout "$FAST" curl -s -o /dev/null "http://127.0.0.1:$lport/" >/dev/null 2>&1
    CURL_RC=$?
    t1=$(date +%s.%N)
    ELAPSED=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')
    sleep 1
  done
  sleep 2
  # SIGTERM, then wait for the exit: the forward prints its final count on the
  # way out, and a gate reading the log before that line lands reads a race.
  local fp; fp=$(cat "$WORK/fwd.pid")
  kill "$fp" 2>/dev/null
  for _ in $(seq 1 20); do kill -0 "$fp" 2>/dev/null || break; sleep 0.25; done
}

# ------------------------------------------------------------ gates A, B, C
say "forward-refusal gates A/B/C: a peer whose engine refuses the port"
start_acceptor_l2 off
run_forward A 19989
fwd=$(tr -d '\r' <"$WORK/fwd-A.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
echo "## forward said:"; printf '%s\n' "$fwd" | grep -avE '^\s*$' | sed 's/^/   /' | tail -6
echo "## forward exited=$FORWARD_EXITED rc=${FWD_RC:-} after ${FWD_SECS:-?}s (up=$FORWARD_UP)"

# The forward asks the peer once before it claims anything, so an acceptor that
# refuses every tunnel ends it AT STARTUP, nonzero, well inside the hang bound.
# Listening first and letting the first client find out is the #232 defect.
if [ "$FORWARD_EXITED" -eq 1 ] && [ "${FWD_RC:-0}" -ne 0 ] && [ "${FWD_SECS:-99}" -le "$FAST" ]; then
  ok "gateA: refused at startup in ${FWD_SECS}s (rc=$FWD_RC), no hang and no listener"
elif [ "${FORWARD_UP:-0}" -eq 1 ]; then
  bad "gateA: listened (and claimed ready) although the peer refuses every tunnel (#232)"
else
  bad "gateA: the forward neither failed fast nor listened (exited=$FORWARD_EXITED rc=${FWD_RC:-})"
fi

if printf '%s\n' "$fwd" | grep -qi 'refused the connection' \
   && printf '%s\n' "$fwd" | grep -qi 'not shared'; then
  ok "gateB: the refusal reached the user with its reason"
else
  bad "gateB: the peer refused and the forward never said why (#232)"
fi

# Passing on the absence of ONE exact phrase ('first connection forwarded')
# meant any rewording of a false success claim ("forwarded to", "the link is
# live", "connected") passed, and so did a forward that printed nothing at all.
# So: the refusal must be present with a non-empty reason (what the user SHOULD
# see), and no success-shaped claim may appear anywhere in the output. The
# accept-time line "first connection accepted, opening to" is allowed: accepting
# the local connection is true, and claims nothing about the peer. Since the
# forward now asks the peer before listening (#392), a "tunlion: ready" line on
# a refused forward is also a false success claim.
SUCCESS_RE='forwarded|link is live|is live|connected to|delivered|succeeded|success|tunlion: ready'
if ! printf '%s\n' "$fwd" | grep -qiE 'refused the connection: *[^ ]'; then
  bad "gateC: no refusal with a reason was printed, so the absence of a success claim proves nothing"
elif printf '%s\n' "$fwd" | grep -qiE "$SUCCESS_RE"; then
  bad "gateC: claims success on a refused forward (#232): $(printf '%s\n' "$fwd" | grep -iE "$SUCCESS_RE" | head -1)"
else
  ok "gateC: the refusal is reported and nothing claims the peer forwarded it"
fi

# ---------------------------------------------------------------- gate D
say "forward-refusal gate D: a peer that allows the forward, with a live target (control)"
start_acceptor_l2 on
# A real target on the acceptor side, so a working forward has something to serve.
# `cd && server &` backgrounds the whole list, so $! was a subshell and the
# server outlived the gate's cleanup (still serving 19787 after a passing run).
# The cd runs first; $! is the server itself.
( cd "$WORK" || exit 1; $PYV -m http.server 19787 >/dev/null 2>&1 & echo $! >"$WORK/http.pid" )
FIX_PIDS+=($(cat "$WORK/http.pid"))
sleep 2
run_forward D 19787
fwd2=$(tr -d '\r' <"$WORK/fwd-D.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
echo "## curl rc=$CURL_RC after ${ELAPSED}s"
if [ "${FORWARD_UP:-0}" -ne 1 ]; then
  bad "gateD: the forward never listened, so the control measured nothing"
elif [ "$CURL_RC" -eq 0 ]; then
  ok "gateD: a permitted forward to a live target still works"
else
  bad "gateD: the control failed (rc=$CURL_RC); A/B/C prove nothing if every forward is refused"
fi
# Same shape as gateC: absence of the one phrase 'refused the connection'
# passed on any reworded refusal, and on a control that never ran. So D2 needs
# a forward that actually carried the request (D's own evidence) before the
# absence of every refusal-shaped word means anything.
REFUSAL_RE='refus|denied|reject|not allowed|not permitted|forbidden'
if [ "${FORWARD_UP:-0}" -ne 1 ] || [ "$CURL_RC" -ne 0 ]; then
  bad "gateD2: the working-path forward did not carry the request (rc=$CURL_RC), so there is nothing to judge"
elif printf '%s\n' "$fwd2" | grep -qiE "$REFUSAL_RE"; then
  bad "gateD2: cried refusal on a forward that worked: $(printf '%s\n' "$fwd2" | grep -iE "$REFUSAL_RE" | head -1)"
else
  ok "gateD2: the working forward carried the request and printed no refusal"
fi

# ---------------------------------------------------------------- gate E
say "forward-refusal gate E: L2 ON, nothing listening on the remote port"
# 19988: nothing listens there. The forward must still start (a service may come
# up later), and the refusals must reach the forward's own stderr, not only a
# peer's log. The contract changed with the forward status view: a browser
# retrying a dead port used to scroll one identical line per connection, so the
# FIRST refusal is explained (what it means, what to do) and every later one is
# COUNTED, with a periodic "still refused" and the count in the line the
# forward prints when it stops. The startup probe may explain the refusal, but
# it is not a connection and is never counted, so the count must be exactly
# the three connections made here: fewer means connections went unreported,
# more means probes were counted as connections.
run_forward E 19988 3
fwd3=$(tr -d '\r' <"$WORK/fwd-E.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
echo "## forward said:"; printf '%s\n' "$fwd3" | grep -avE '^\s*$' | sed 's/^/   /' | tail -8
nexp=$(printf '%s\n' "$fwd3" | grep -c 'nothing is listening on bravo port 19988' || true)
stopped=$(printf '%s\n' "$fwd3" | grep 'forward to bravo:19988 stopped:' | tail -1)
if [ "${FORWARD_UP:-0}" -ne 1 ]; then
  bad "gateE: the forward did not stay up for a merely closed remote port"
elif [ "$nexp" -ne 1 ]; then
  bad "gateE: $nexp explanations of the refusal (want exactly one, then a count)"
elif ! printf '%s\n' "$stopped" | grep -q '3 connections (3 refused)'; then
  bad "gateE: the final count does not name the 3 refused connections: ${stopped:-no final line}"
else
  ok "gateE: the refusal was explained once and all 3 connections were counted"
fi

# ---------------------------------------------------------------- gate F
say "forward-refusal gate F: a local daemon with no link to an offline peer"
# Gate C's question for the warm path: with a local daemon up but no link to
# the peer (bravo is down), nothing has answered, so the forward must say it is
# LISTENING with no link yet, and must not claim "ready" or any success.
start_acceptor "$DA"
if [ -n "$ACCEPTOR_PID" ]; then
  kill "$ACCEPTOR_PID" 2>/dev/null
  for _ in $(seq 1 20); do kill -0 "$ACCEPTOR_PID" 2>/dev/null || break; sleep 0.5; done
  kill -9 "$ACCEPTOR_PID" 2>/dev/null
fi
env TUNLION_CONFIG_DIR="$BDIR" "$BIN" down >/dev/null 2>&1
sleep 4
run_forward F 19988 1
fwd4=$(tr -d '\r' <"$WORK/fwd-F.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')
echo "## forward said:"; printf '%s\n' "$fwd4" | grep -avE '^\s*$' | sed 's/^/   /' | tail -6
if [ "${FORWARD_UP:-0}" -ne 1 ]; then
  bad "gateF: the forward did not start listening while bravo was offline"
elif ! printf '%s\n' "$fwd4" | grep -q 'no link to bravo yet'; then
  bad "gateF: the forward did not say that no link to bravo exists yet"
elif printf '%s\n' "$fwd4" | grep -qiE "$SUCCESS_RE"; then
  bad "gateF: claims success with no link to the peer: $(printf '%s\n' "$fwd4" | grep -iE "$SUCCESS_RE" | head -1)"
else
  ok "gateF: listening with no link, and no claim that the peer is reached"
fi

echo
echo "==========================================="
echo "forward-refusal gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
