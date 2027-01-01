#!/usr/bin/env bash
# Tunlion CLI — standing test gates (docs/design/resilience-cli.md Part 4).
#
# Every ledger item that claims VERIFIED is exercised here. Run against a
# local backend (default http://127.0.0.1:8077, started for you if absent
# when TUNLION_TEST_AUTOSTART=1) or any TUNLION_TEST_SERVER.
#
#   ./gates.sh              run gates 0-9 (no docker needed)
#   ./gates.sh --with-relay also run gate 10 (TURN relay via local coturn; docker)
#
# TWO TIERS (docs/design/resilience-cli.md Part 4):
#   SKIP_BROWSER=1 ./gates.sh --with-relay   the DETERMINISTIC CORE — every
#       gate here is deterministic BY CONSTRUCTION (CLI-only, seeded loss,
#       fixture-pinned). This is the commit/merge gate; it must be 100%.
#   ./gates.sh --with-relay                  core + the real-headless-browser
#       interop gates (5,6,12,13,16). Those exercise real Chromium + WebRTC
#       ICE/DTLS, timing-dependent BY NATURE; on a contended host they are
#       best-effort (run on a quiescent CI runner). The G-i glare under churn
#       is tracked as a product bug, not a test knob.
#
# Browser gates need playwright (npm i playwright in this dir; chromium is
# fetched on first run).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# Correctness gates build DEBUG by default (~20s incremental) instead of the LTO
# release build (~4min) -- these gates verify BEHAVIOUR via the TUNLION_TEST_*
# hooks, not throughput, so they don't need release codegen. Set
# TUNLION_GATE_RELEASE=1 only when a gate is measuring MB/s.
if [ -n "${TUNLION_GATE_RELEASE:-}" ]; then
  GATE_PROFILE_DIR=release; GATE_BUILD_FLAG=--release
else
  GATE_PROFILE_DIR=debug; GATE_BUILD_FLAG=
fi
# #249: this assumed cargo writes to cli/target, which is false on any machine
# that sets `target-dir` (this one shares /root/.cargo-target across worktrees,
# see ~/.cargo/config.toml). The build step below then SUCCEEDED while every gate
# tried to exec a path that does not exist: "1 passed, 31 failed", each failure
# reading `No such file or directory` rather than naming the cause. Ask cargo
# where it actually writes instead of assuming.
_target_dir() {
    ( cd "$CLI_DIR" && cargo metadata --format-version 1 --no-deps 2>/dev/null ) \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])' 2>/dev/null \
      || echo "$CLI_DIR/target"
}
# TUNLION_GATE_BIN: a binary already built by `cargo build $GATE_BUILD_FLAG
# --features test-hooks` (the exact build below). gates-core.yml builds it once
# and hands the same file to every shard, instead of each shard paying for the
# single-threaded fat-LTO release link again.
if [ -n "${TUNLION_GATE_BIN:-}" ]; then
  GATE_TARGET_DIR="(prebuilt, TUNLION_GATE_BIN)"
  BIN="$TUNLION_GATE_BIN"
else
  GATE_TARGET_DIR="${CARGO_TARGET_DIR:-$(_target_dir)}"
  BIN="$GATE_TARGET_DIR/$GATE_PROFILE_DIR/tunlion"
fi
# GATES_PORT: the fixture backend's port (default 8077). Shards that run at the
# same time on one host each take their own, so no shard's backend (or its
# kill-whatever-holds-the-port startup below) touches another's.
GATES_PORT="${GATES_PORT:-8077}"
SERVER="${TUNLION_TEST_SERVER:-http://127.0.0.1:$GATES_PORT}"
WORK="${TUNLION_TEST_WORK:-$(mktemp -d /tmp/filament-gates.XXXXXX)}"
WITH_RELAY=0
[ "${1:-}" = "--with-relay" ] && WITH_RELAY=1

# SHARDS. GATES_ONLY is a space-separated list of gate ids (the `want` ids
# below); empty, the default, runs every gate exactly as before. gates-core.yml
# runs the suite as parallel shards (cli/tests/gates-shards.txt) and applies the
# ratchet to the shards' logs combined, so the full set is still what it judges.
# Every gate block is wrapped in `if want <id>`; code outside those blocks (the
# backend, the payloads, the helpers) runs in every shard.
GATES_ONLY="${GATES_ONLY:-}"
want() {
  [ -z "$GATES_ONLY" ] && return 0
  case " $GATES_ONLY " in *" $1 "*) return 0 ;; esac
  return 1
}
if [ -n "$GATES_ONLY" ]; then
  _known=" $(grep -oE '^if want [A-Za-z0-9]+' "$HERE/gates.sh" | awk '{print $3}' | tr '\n' ' ') "
  for _g in $GATES_ONLY; do
    case "$_known" in *" $_g "*) ;; *) echo "GATES_ONLY: no gate '$_g' (known:$_known)" >&2; exit 2 ;; esac
  done
  # 14b and 14c reuse gate 14's pairing (its config dirs), so they cannot run
  # in a shard without it.
  for _g in 14b 14c; do
    if want "$_g" && ! want 14; then echo "GATES_ONLY: gate $_g needs gate 14 in the same shard" >&2; exit 2; fi
  done
fi

# THE LAN LOCK. A daemon (`up`) and a pairing host (`add`) bind this host's
# fixed LAN ports: the QUIC listener 47821 (falling back to its last port, then
# any) and discovery 47820 (shared with SO_REUSEPORT, so a unicast datagram
# lands on just one of the sockets bound there); a `join` listens on 47820 too.
# Run one suite at a time and at most one gate holds them, which is what every
# gate below was measured under. Shards running at the same time on one host
# set GATES_LAN_LOCK to one shared file, and the gates that bind those ports
# (7, 14 to 14c, 17, 17b, 19, 21) hold it for their whole block, so they still
# never overlap. Unset, both calls do nothing. The wait happens before a gate's
# own clocks start, so no gate's time bound includes it.
if [ -n "${GATES_LAN_LOCK:-}" ]; then exec 9>>"$GATES_LAN_LOCK"; fi
lan_lock() {
  [ -n "${GATES_LAN_LOCK:-}" ] || return 0
  flock -n 9 && return 0
  local t0; t0=$(date +%s)
  flock 9
  echo "(waited $(( $(date +%s) - t0 ))s for another shard's LAN gate to finish)"
}
lan_unlock() { [ -n "${GATES_LAN_LOCK:-}" ] || return 0; flock -u 9; }

# Hermetic: never let the operator's real config/devices leak into gates
# (a configured display name broke --to selection in gate 7 once).
export TUNLION_CONFIG_DIR="$WORK/cfg"; mkdir -p "$WORK/cfg"
unset TUNLION_NAME 2>/dev/null || true

PASS=0; FAIL=0; FAILED_GATES=""
say()  { printf '\n\033[1m== gate %s ==\033[0m\n' "$*"; }
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED_GATES="$FAILED_GATES $1"; }
hashof() { sha256sum "$1" | cut -d' ' -f1; }
# `kill -9 <pid>` on a `timeout`-wrapped background job kills only the wrapper.
# SIGKILL cannot be caught, so timeout never forwards it and the real process is
# ORPHANED. Measured: gate 11b's second receiver survived every run and was
# still resident hours later, twice. Send TERM first, which timeout DOES
# forward, give it a moment, then SIGKILL the wrapper and any surviving child.
kill_tree() {
  local pid
  for pid in "$@"; do
    [ -n "$pid" ] || continue
    kill -TERM "$pid" 2>/dev/null
  done
  sleep 0.5
  for pid in "$@"; do
    [ -n "$pid" ] || continue
    pkill -9 -P "$pid" 2>/dev/null
    kill -9 "$pid" 2>/dev/null
  done
}

wait_for_exit() {
  local pid="$1" seconds="$2" i
  for i in $(seq 1 $((seconds * 2))); do
    kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null; return; }
    sleep 0.5
  done
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  return 124
}
# Wait for a process that MUST exit, but never without bound. gate 2 used a
# bare `wait` on its sender, and when the sender wedged the whole job sat there
# until the 90-minute ceiling cancelled it, with nothing in the log to say what
# the process was doing. On the deadline, capture what it is blocked on (state,
# wait channel per thread, sockets, the tail of its logs) and only then kill it,
# so a wedge fails THIS gate loudly and the gates after it still run.
# Returns the exit code, or 124 when it had to be killed.
bounded_wait() {  # $1 = pid, $2 = seconds, $3 = label, rest = logs to show
  local p="$1" secs="$2" label="$3" i t f
  shift 3
  for i in $(seq 1 $((secs * 2))); do
    kill -0 "$p" 2>/dev/null || { wait "$p" 2>/dev/null; return $?; }
    sleep 0.5
  done
  echo "===== WEDGE: $label, pid $p still running after ${secs}s"
  ps -o pid,stat,etimes,wchan:24,args -p "$p" 2>/dev/null | sed 's/^/    /'
  for t in /proc/"$p"/task/*; do
    [ -d "$t" ] && printf '    thread %s %s\n' "${t##*/}" "$(cat "$t/wchan" 2>/dev/null)"
  done | head -20
  ss -tunap 2>/dev/null | grep -E "pid=$p[,)]" | sed 's/^/    /' | head -20
  for f in "$@"; do
    echo "  [${f##*/}]"
    tail -n 30 "$f" 2>/dev/null | sed 's/^/    /'
  done
  # Say so when it was already on its way out: past the bound is still past the
  # bound, but "exited while being captured" is a slow path, not a hang.
  kill -0 "$p" 2>/dev/null || echo "  (it exited while the state above was being captured)"
  echo "===== END WEDGE"
  kill -9 "$p" 2>/dev/null
  wait "$p" 2>/dev/null
  return 124
}
# L1-a: a `send --word <phrase>` now mints its OWN numeric nameplate (the phrase
# is only the SPAKE2 password), so the receiver must claim the FULL minted code,
# not the spoken phrase. CODE_WORD is a valid 2-word phrase (clears the >=2-word
# strength floor). wait_code <send.log> [phrase] echoes the minted `phrase-NNNN`
# code once the sender prints it (the same shape gate9 greps).
CODE_WORD="gigantic-element"
wait_code() {
  local log="$1" word="${2:-$CODE_WORD}" code="" i
  for i in $(seq 1 60); do
    code=$(grep -oiE "$word-[0-9]{3,5}" "$log" | head -1)
    [ -n "$code" ] && { echo "$code"; return 0; }
    sleep 0.3
  done
  return 1
}
pids=()
cleanup() { backend_stop "${BACKEND_PID:-}"; for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done; [ -n "${OWN_BACKEND:-}" ] && kill "$OWN_BACKEND" 2>/dev/null; }
trap cleanup EXIT

# Determinism: the suite owns its OWN fixture backend with the claim
# rate-limit pinned sky-high (FIL_CLAIM_LIMIT) — the prod 5/min limit is a
# security control, but in a test it turns the suite's many rapid claims into
# a timing-window lottery ('slow-down' flakes). Pinning it makes the claim
# path deterministic. (Set TUNLION_TEST_SERVER to point at an external
# server and skip the autostart — but then you own the claim limit.)
# #249: this used to default to a hardcoded venv inside a job directory
# (/root/.claude/jobs/330c2366/...) that no longer exists. The autostart below is
# gated on `-x "$PYV0"`, so a missing interpreter SKIPPED the backend silently
# and the run died two lines later on "no backend at ...", which reads as an
# environment problem rather than a stale path in this script. That is a large
# part of why the deterministic core has not been runnable, let alone wired into
# CI. Prefer the override, then a venv if one is present, then whatever python3
# is on PATH; the backend's deps are ordinary (flask, flask-socketio, eventlet).
_pick_python() {
    if [ -n "${TUNLION_TEST_VENV:-}" ]; then echo "$TUNLION_TEST_VENV"; return; fi
    for c in "$CLI_DIR/../backend/.venv/bin/python" "$CLI_DIR/../.venv/bin/python"; do
        [ -x "$c" ] && { echo "$c"; return; }
    done
    command -v python3 2>/dev/null || echo python3
}
PYV0="$(_pick_python)"
OWN_BACKEND=""
if [ -z "${TUNLION_TEST_SERVER:-}" ] && [ -x "$PYV0" ]; then
  for pid in $(ss -tlnp 2>/dev/null | grep ":$GATES_PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
  sleep 1
  # FIL_PING_TIMEOUT high: a CPU-starved headless browser stays connected
  # instead of dropping → reconnecting → triggering the stale-answer glare.
  backend_start "$CLI_DIR/../backend" "$PYV0" "$WORK/fixture-backend.log" \
    PORT=$GATES_PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
    FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
  OWN_BACKEND=$BACKEND_PID
  for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
fi
curl -fsS "$SERVER/api/health" >/dev/null || {
  echo "no backend at $SERVER"
  echo "  interpreter tried: $PYV0"
  [ -n "$OWN_BACKEND" ] && { echo "  it was started; its log:"; sed 's/^/    /' "$WORK/fixture-backend.log" 2>/dev/null | tail -8; } \
                        || echo "  autostart was SKIPPED: that interpreter is not executable"
  exit 2
}
# Gate 0 (unit tests) is the only gate that does not exec $BIN, so a shard of
# gate 0 alone neither builds nor needs it.
NEEDS_BIN=0
for _g in ${GATES_ONLY:-all}; do [ "$_g" = 0 ] || NEEDS_BIN=1; done
if [ $NEEDS_BIN -eq 1 ]; then
# These gates drive env-gated test hooks (TUNLION_TEST_*), which now ship ONLY
# in a `--features test-hooks` build (stripped from default/release).
if [ -z "${TUNLION_GATE_BIN:-}" ]; then
( cd "$CLI_DIR" && cargo build $GATE_BUILD_FLAG --features test-hooks -q ) || { echo "build failed"; exit 2; }
fi
# Assert the binary the gates will EXEC exists, rather than discovering it 31
# failures later. A build that succeeded says nothing about where this script
# then looks.
[ -x "$BIN" ] || {
  echo "built, but no executable at the path the gates use:"
  echo "  BIN=$BIN"
  echo "  target dir resolved to: $GATE_TARGET_DIR"
  exit 2
}
echo "gates: using $BIN"
fi

# The browser gates load frontend/dist via the LOCAL backend, so the bundle
# must be SAME-ORIGIN. `npm run build` bakes frontend/.env.production
# (the Cloudflare prod API base) — a dist built that way signals via PROD
# while the gate CLI sits on 127.0.0.1, and every Playwright gate times out
# (cost: a full suite of red herrings, 2026-06-07). Rebuild with the
# override if the poison marker is present.
FRONT="$CLI_DIR/../frontend"
if grep -qs "api\.tunlion\.autumated\.com" "$FRONT"/dist/assets/*.js 2>/dev/null; then
  echo "dist is prod-pointing — rebuilding same-origin for gates…"
  ( cd "$FRONT" && VITE_TUNLION_API= npm run build >/dev/null 2>&1 ) || { echo "frontend rebuild failed"; exit 2; }
fi

# payloads
SMALL="$WORK/small.bin"; BIG="$WORK/big.bin"
head -c $((5 * 1024 * 1024))  /dev/urandom > "$SMALL"
head -c $((80 * 1024 * 1024)) /dev/urandom > "$BIG"
H_SMALL=$(hashof "$SMALL"); H_BIG=$(hashof "$BIG")

if want 0; then
# ---------------------------------------------------------------- gate 0 ----
say "0: unit tests"
if ( cd "$CLI_DIR" && cargo test -q ) >"$WORK/g0.log" 2>&1; then ok "unit tests"; else
  # Name the failing tests on the verdict line itself: the ratchet job prints
  # only that line, and a log with no test name sent the reader hunting.
  names=$(awk '/^failures:$/{f=1;next} f&&/^    [A-Za-z0-9_:]+$/{printf "%s ",$1} f&&/^test result:/{exit}' "$WORK/g0.log")
  bad "unit tests (failed: ${names:-see the unit job log})"
  # The failing tests' own output (the panic and, for the terminal-driven cells,
  # both terminals' tails) sits in the "failures:" section, not in the last five
  # lines: printing only those left a failed shard with just "15 passed; 1 failed".
  if grep -q '^failures:$' "$WORK/g0.log"; then awk '/^failures:$/{f=1} f' "$WORK/g0.log" | head -n 400; else tail -n 80 "$WORK/g0.log"; fi
fi
PYV="$PYV0"
if [ -x "$PYV" ]; then
  if ( cd "$CLI_DIR/.." && "$PYV" -m unittest backend.tests.test_pair_codes ) >"$WORK/g0b.log" 2>&1; then
    ok "pair-code variance/security tests"
  else bad "pair-code tests"; cat "$WORK/g0b.log"; fi
fi
fi  # want 0

if want 1; then
# ---------------------------------------------------------------- gate 1 ----
say "1: one-time code transfer + code burn"
D="$WORK/g1"; mkdir -p "$D"
# -v on both ends: the `route:` line has been a DEBUG line since #66 (it is
# shown under -v; the relay banner is the part every user sees), so without it
# the route half of this gate had nothing to read and was red on every run.
"$BIN" -v send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g1-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g1-send.log") || { bad "code transfer (no code minted)"; tail -n 3 "$WORK/g1-send.log"; }
if [ -n "${W:-}" ] && timeout 90 "$BIN" -v receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g1-recv.log" 2>&1 \
   && wait $SP && [ "$(hashof "$D/small.bin")" = "$H_SMALL" ]; then
  ok "code transfer, hashes match, clean exits"
else bad "code transfer"; tail -n 3 "$WORK/g1-send.log" "$WORK/g1-recv.log"; fi
# C2: same-machine peers must BOTH report local (is_own_addr handles the
# multi-homed case), and nothing may misreport relayed.
# The labels are the transport's (`Peer::route`, and a direct-QUIC link's own
# route): a same-host path has been "direct over lo" since v0.4.1 and a relayed
# one "relay". This gate still grepped "route: local" and "route: relayed", so
# its first half could not pass and its second could not fail. Now it reads the
# labels the code prints, and the "not relayed" half also requires that the
# relay banner (what a user is actually shown) is absent.
if [ "$(grep -hcE 'route: (local|direct over lo)' "$WORK/g1-send.log" "$WORK/g1-recv.log" | paste -sd+ | bc)" -ge 2 ] \
   && ! grep -hqE "route: relay|on relay, via a TURN server" "$WORK/g1-send.log" "$WORK/g1-recv.log"; then
  ok "route detection: local on both ends, no false relayed"
else bad "route detection"; grep -h "route:" "$WORK/g1-send.log" "$WORK/g1-recv.log"; fi
if timeout 30 "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g1-burn.log" 2>&1; then
  bad "code burn (second claim was accepted!)"
else
  grep -q "code rejected" "$WORK/g1-burn.log" && ok "code burns on first use" || { bad "code burn (wrong error)"; tail -n 2 "$WORK/g1-burn.log"; }
fi
fi  # want 1

if want 2; then
# ---------------------------------------------------------------- gate 2 ----
say "2: chaos: receiver killed mid-transfer, fresh code resumes (C4/C6/C7)"
D="$WORK/g2"; mkdir -p "$D"
# TUNLION_TEST_TRANSFER_STALL_MS: the kill below has to land MID-transfer.
# Once two processes of one install stopped falling back to WebRTC after the
# code ceremony, 80 MB moved over QUIC in about half a second, inside the first
# 0.5s poll, and the receiver finished before it could be killed (measured:
# "delivered" at 160 MB/s). 3ms per chunk stretches it to ~5s, the same remedy
# and the same arithmetic as gate 11b.
G2ROOM="g2room$$"
TUNLION_TEST_TRANSFER_STALL_MS=${TUNLION_TEST_TRANSFER_STALL_MS:-3} \
  "$BIN" send "$BIG" --word "$CODE_WORD" --room "$G2ROOM" --server "$SERVER" >"$WORK/g2-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g2-send.log") || { bad "kill-resume (no code minted)"; tail -n 3 "$WORK/g2-send.log"; }
"$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g2-recv1.log" 2>&1 &
R1=$!; pids+=($R1)
for _ in $(seq 1 60); do
  sz=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((10 * 1024 * 1024)) ] && break
  sleep 0.5
done
# NOT kill_tree: this receiver is started WITHOUT a timeout wrapper, so $R1 is
# the real process and SIGKILL reaches it. kill_tree sends SIGTERM first, which
# `tunlion receive` handles gracefully and uses to clean up its partial file,
# leaving nothing for the resume half of this gate to resume from. The gate
# needs an abrupt death, which is the whole premise of "receiver killed
# mid-transfer". Regression from #287, whose commit message claimed it touched
# only timeout-wrapped sites; this one is not, and I did not check before
# changing it.
kill -9 $R1 2>/dev/null; wait $R1 2>/dev/null
# This used to render a missing .part as a bare `?` inside a success-path echo,
# and it fired for five consecutive runs while reading as cosmetic. If there is
# no partial file at the instant we have just killed a receiver mid-transfer,
# the gate's PREMISE has already failed and everything after it measures
# nothing. Fail here, loudly, instead of resuming from a file that is not there.
G2SZ=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
echo "(killed receiver at ${G2SZ} bytes)"
if [ "$G2SZ" -eq 0 ]; then
  bad "kill-resume: no partial file to resume from (receiver wrote nothing, or cleaned up on exit)"
  tail -n 3 "$WORK/g2-recv1.log" 2>/dev/null
fi
# A claimed code cannot authorize a different receiver. The interrupted send
# must fail honestly, and the spent code must stay burned. Resume is a fresh
# send and fresh authenticated claim into the same folder, not a room bypass.
# Adversarial: a non-ceremony peer joins the sender's own room while the
# authentic receiver is dead. It has no PAKE claim on this code, so it must
# receive nothing; only a fresh send with a fresh code can move the partial.
D2="$WORK/g2-replacement"; mkdir -p "$D2"
timeout 60 "$BIN" receive -y --dir "$D2" --room "$G2ROOM" --server "$SERVER" >"$WORK/g2-roompeer.log" 2>&1 &
R2=$!; pids+=($R2)
bounded_wait $SP 60 "interrupted code sender" "$WORK/g2-send.log"; RCS1=$?
timeout 30 "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g2-replay.log" 2>&1
RCREPLAY=$?
G2ROOMPEER=$(ls -A "$D2" 2>/dev/null | tr '\n' ' ')
kill -9 $R2 2>/dev/null; wait $R2 2>/dev/null
G2AUTH=0
if [ $RCS1 -eq 6 ] && [ $RCREPLAY -ne 0 ] && [ $RCREPLAY -ne 124 ] \
   && grep -q "code rejected" "$WORK/g2-replay.log" \
   && [ -z "$G2ROOMPEER" ] \
   && [ "$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)" -eq "$G2SZ" ]; then
  G2AUTH=1
fi
G2WORD="gentle-dolphin"
"$BIN" send "$BIG" --word "$G2WORD" --server "$SERVER" >"$WORK/g2-resend.log" 2>&1 &
SP=$!; pids+=($SP)
W2=$(wait_code "$WORK/g2-resend.log" "$G2WORD") || { bad "kill-resume (no fresh code minted)"; tail -n 3 "$WORK/g2-resend.log"; }
# The resume proof is DEBUG; verbosity does not change resume behavior.
timeout 180 "$BIN" -v receive "$W2" -y --dir "$D" --server "$SERVER" >"$WORK/g2-recv2.log" 2>&1
RC2=$?
# BOUNDED. This was a bare `wait $SP`, and a sender whose event loop had parked
# on its dead receiver never exited, so the job hung until it was cancelled at
# 90 minutes (ten cancelled Gates Core runs on 2026-10-09/10, every one in this
# gate). The replacement receiver has already finished or timed out here; a
# sender still running a minute later is wedged.
bounded_wait $SP 60 "kill-resume sender" "$WORK/g2-resend.log" "$WORK/g2-recv2.log"; RCS=$?
if [ $RCS -eq 124 ]; then
  bad "kill-resume: sender still running 60s after the replacement receiver finished (wedged, state above)"
elif [ "$G2AUTH" -eq 1 ] && [ "$W2" != "$W" ] \
   && [ $RC2 -eq 0 ] && [ $RCS -eq 0 ] && [ "$(hashof "$D/big.bin")" = "$H_BIG" ] \
   && grep -q "resuming at" "$WORK/g2-recv2.log"; then
  ok "kill-resume: replacement receiver resumed, hash matches"
else bad "kill-resume"; tail -n 4 "$WORK/g2-send.log" "$WORK/g2-replay.log" "$WORK/g2-resend.log" "$WORK/g2-recv2.log"; fi
fi  # want 2

if want 2b; then
# --------------------------------------------------------------- gate 2b ----
# The half of gate 2 that was never asserted: the receiver is killed mid-transfer
# and NOTHING replaces it. The sender must notice within a bounded time and exit
# nonzero saying the peer is gone, instead of waiting forever. A receiver killed
# with SIGKILL never closes its SCTP association, so every write the sender then
# makes waits for an acknowledgement that cannot come; before the fix one such
# write parked the sender's whole event loop for the life of the process.
say "2b: dead receiver: killed mid-transfer, nothing replaces it, the sender gives up honestly"
D="$WORK/g2b"; mkdir -p "$D"
# TUNLION_ADOPT_ACTIVE_MS holds the dead link in the sender's link table for
# 15s after the kill (it is dropped once idle that long), which guarantees the
# sender's 10s `state` ping is written to the dead channel at least once. That
# write is exactly what parked the event loop forever; at the default 3s the
# ping only landed in the window by chance, which is why the hang was
# intermittent. Pinning it makes this gate fail every time the bug is present.
# The transfer stall is gate 2's, for gate 2's reason: the kill must land mid-transfer.
TUNLION_ADOPT_ACTIVE_MS=15000 TUNLION_REJOIN_SECS=10 TUNLION_TEST_TRANSFER_STALL_MS=${TUNLION_TEST_TRANSFER_STALL_MS:-3} \
  "$BIN" send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g2b-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g2b-send.log") || { bad "dead receiver (no code minted)"; tail -n 3 "$WORK/g2b-send.log"; }
"$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g2b-recv.log" 2>&1 &
R1=$!; pids+=($R1)
for _ in $(seq 1 60); do
  sz=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((10 * 1024 * 1024)) ] && break
  sleep 0.5
done
G2BSZ=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
# SIGKILL, not kill_tree, for the reason gate 2 gives: the premise is an abrupt
# death, and SIGTERM lets the receiver close cleanly.
kill -9 $R1 2>/dev/null; wait $R1 2>/dev/null
T0=$(date +%s)
# Two honest ways out, and the bound has to cover the slower one. Measured in
# CI: the rejoin path (15s until the dead link is dropped, then the 10s window)
# exits in 25-26s; the reconnect path (five attempts at the dead peer, then
# "lost the receiving peer") took about 90s. 150s is the wedge line.
bounded_wait $SP 150 "dead-receiver sender" "$WORK/g2b-send.log"; RCS=$?
T1=$(date +%s)
# With the exit-code taxonomy present, "the peer is gone" is 6 (unreachable);
# a build without it can only promise nonzero.
WANT_RC=nonzero
grep -q "EXIT CODES" <<<"$("$BIN" --help 2>&1)" && WANT_RC=6
if [ "$G2BSZ" -eq 0 ]; then
  bad "dead receiver: the receiver wrote nothing before it was killed, so nothing was mid-transfer"
elif [ $RCS -eq 124 ]; then
  bad "dead receiver: sender still running 150s after its receiver was killed (wedged, state above)"
elif [ $RCS -eq 0 ]; then
  bad "dead receiver: sender exited 0 though its receiver died at ${G2BSZ} of $((80 * 1024 * 1024)) bytes"
elif [ "$WANT_RC" = 6 ] && [ $RCS -ne 6 ]; then
  bad "dead receiver: sender exited $RCS, not 6 (unreachable)"; tail -n 3 "$WORK/g2b-send.log"
elif ! grep -qE "unreachable|lost the receiving peer|no usable path" "$WORK/g2b-send.log"; then
  bad "dead receiver: sender exited $RCS without saying the peer is gone"; tail -n 3 "$WORK/g2b-send.log"
elif grep -q "waiting up to" "$WORK/g2b-send.log" && ! grep -q "waiting up to 10s" "$WORK/g2b-send.log"; then
  # The wait it announces must be the one it enforces (TUNLION_REJOIN_SECS=10
  # here); it printed 120s while waiting 45s, and gave up after ~15s.
  bad "dead receiver: the sender announced a wait it does not enforce"; grep "waiting up to" "$WORK/g2b-send.log"
elif grep -q "the other device  disconnected" "$WORK/g2b-send.log"; then
  bad "dead receiver: the disconnect line printed an empty name"; grep "disconnected" "$WORK/g2b-send.log"
elif grep -q "did not come back within" "$WORK/g2b-send.log" && ! grep -q "new code" "$WORK/g2b-send.log"; then
  bad "dead receiver: a code send gave up without saying the code is used up and a new send is needed"; tail -n 2 "$WORK/g2b-send.log"
else
  ok "dead receiver: sender gave up in $((T1 - T0))s, exit $RCS, said the peer is gone"
fi
fi  # want 2b

if want 3; then
# ---------------------------------------------------------------- gate 3 ----
say "3: corruption guard — same name+size, different content restarts (C7)"
D="$WORK/g3"; mkdir -p "$D"
head -c $((2 * 1024 * 1024)) /dev/zero > "$D/small.bin.part"
printf '{"size":%s,"head":"00deadbeef"}' "$(stat -c %s "$SMALL")" > "$D/small.bin.part.meta"
"$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g3-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g3-send.log") || { bad "corruption guard (no code minted)"; tail -n 3 "$WORK/g3-send.log"; }
# "different content" is a DEBUG (resilience-internal) line, so -v surfaces it.
if [ -n "${W:-}" ] && timeout 90 "$BIN" -v receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g3-recv.log" 2>&1 \
   && wait $SP && [ "$(hashof "$D/small.bin")" = "$H_SMALL" ] \
   && grep -q "different content" "$WORK/g3-recv.log"; then
  ok "head mismatch detected, restarted from 0, hash matches"
else bad "corruption guard"; tail -n 3 "$WORK/g3-recv.log"; fi
fi  # want 3

if want 4; then
# ---------------------------------------------------------------- gate 4 ----
say "4: directory tar + stdin pipe"
D="$WORK/g4"; mkdir -p "$D" "$WORK/srcdir/sub"
echo "hello" > "$WORK/srcdir/a.txt"; head -c 1048576 /dev/urandom > "$WORK/srcdir/sub/b.bin"
R4="g4room$$"
"$BIN" receive -y --dir "$D" --room "$R4" --server "$SERVER" >"$WORK/g4-recv.log" 2>&1 &
R=$!; pids+=($R); sleep 3
G4=0
timeout 60 "$BIN" send "$WORK/srcdir" --room "$R4" --server "$SERVER" >"$WORK/g4-send.log" 2>&1 || G4=1
wait_for_exit $R 30 || G4=1
tar tf "$D/srcdir.tar" >/dev/null 2>&1 || G4=1
"$BIN" receive -y --dir "$D" --room "$R4" --server "$SERVER" >"$WORK/g4b-recv.log" 2>&1 &
R=$!; pids+=($R); sleep 3
echo "pipe payload" | timeout 60 "$BIN" send - --name note.txt --room "$R4" --server "$SERVER" >"$WORK/g4b-send.log" 2>&1 || G4=1
wait_for_exit $R 30
[ "$(cat "$D/note.txt" 2>/dev/null)" = "pipe payload" ] || G4=1
[ $G4 -eq 0 ] && ok "dir tar + stdin round-trip" || bad "dir/stdin"
fi  # want 4

if want 5; then
# ---------------------------------------------------------------- gate 5 ----
say "5: CLI -> browser (playwright)"
if [ -z "${SKIP_BROWSER:-}" ] && [ -d "$HERE/node_modules/playwright" ]; then
  RM5="g5room$$"
  ( cd "$HERE" && node browser-receiver.js "$SERVER/rooms/$RM5" >"$WORK/g5-pw.log" 2>&1 ) &
  PW=$!; pids+=($PW); sleep 6
  G5=0
  timeout 120 "$BIN" send "$SMALL" --room "$RM5" --server "$SERVER" >"$WORK/g5-send.log" 2>&1 || G5=1
  wait $PW || G5=1
  if [ $G5 -eq 0 ] && grep -q "RECEIVE COMPLETE" "$WORK/g5-pw.log"; then
    ok "browser received from CLI"
  else bad "CLI->browser"; tail -n 3 "$WORK/g5-pw.log" "$WORK/g5-send.log"; fi
else
  echo "SKIP (run: cd $HERE && npm i playwright && npx playwright install chromium)"
fi
fi  # want 5

if want 6; then
# ---------------------------------------------------------------- gate 6 ----
say "6: browser -> CLI, two human-paced sends (C1 + C9, playwright)"
if [ -z "${SKIP_BROWSER:-}" ] && [ -d "$HERE/node_modules/playwright" ]; then
  D="$WORK/g6"; mkdir -p "$D"
  FA="$WORK/g6-a.bin"; FB="$WORK/g6-b.bin"
  head -c $((4 * 1024 * 1024)) /dev/urandom > "$FA"
  head -c $((1024 * 1024)) /dev/urandom > "$FB"
  RM6="g6room$$"
  timeout 240 "$BIN" receive -y --dir "$D" --room "$RM6" --server "$SERVER" >"$WORK/g6-recv.log" 2>&1 &
  R=$!; pids+=($R); sleep 2
  G6=0
  ( cd "$HERE" && timeout 200 node browser-sender.js "$SERVER/rooms/$RM6" "$FA" "$FB" >"$WORK/g6-pw.log" 2>&1 ) || G6=1
  wait $R || G6=1
  if [ $G6 -eq 0 ] && [ "$(hashof "$D/g6-a.bin")" = "$(hashof "$FA")" ] \
     && [ "$(hashof "$D/g6-b.bin")" = "$(hashof "$FB")" ] \
     && grep -q "done (2 files)" "$WORK/g6-recv.log"; then
    ok "CLI received both browser sends; stayed alive between them"
  else bad "browser->CLI"; tail -n 4 "$WORK/g6-pw.log" "$WORK/g6-recv.log"; fi
else
  echo "SKIP (playwright not installed)"
fi
fi  # want 6

if want 7; then
lan_lock
# ---------------------------------------------------------------- gate 7 ----
say "7: --to peer selection (C13)"
# PREMISE CHANGED, PROPERTY KEPT. This gate used to run two room receivers
# named by $USER and `send --to bob`, which picked a peer by DISPLAY NAME in
# the auto room. #221 made `send --to` name a KNOWN device and refuse anything
# else up front ("no known device by that name"), deliberately: a name
# substring in a shared room is not an identity. So the old command was
# refused before it connected and this gate had been red on every runner since.
# The property is unchanged: with a bystander receiver present that accepts
# anything (-y, same auto room), a targeted send lands at the named device and
# nowhere else. "bob" is now a real paired device (code ceremony, no file)
# serving its inbox with `up`.
DA="$WORK/g7-alice"; DB="$WORK/g7-bob"; mkdir -p "$DA" "$DB"
C7S="$WORK/g7-cfg-sender"; C7B="$WORK/g7-cfg-bob"; mkdir -p "$C7S" "$C7B"
G7=0
TUNLION_CONFIG_DIR="$C7S" timeout 90 "$BIN" add --name bob --word "$CODE_WORD" --server "$SERVER" >"$WORK/g7-add.log" 2>&1 &
P7=$!; pids+=($P7)
C7=$(wait_code "$WORK/g7-add.log") || { G7=1; echo "  no pairing code from add"; tail -n 3 "$WORK/g7-add.log"; }
if [ -n "${C7:-}" ]; then
  TUNLION_CONFIG_DIR="$C7B" timeout 90 "$BIN" join "$C7" --name sender --server "$SERVER" >"$WORK/g7-join.log" 2>&1 || G7=1
fi
wait $P7 || G7=1
USER=alice "$BIN" receive -y --dir "$DA" --server "$SERVER" >"$WORK/g7-alice.log" 2>&1 &
RA=$!; pids+=($RA)
TUNLION_CONFIG_DIR="$C7B" timeout 120 "$BIN" up --dir "$DB" --server "$SERVER" >"$WORK/g7-bob.log" 2>&1 &
RB=$!; pids+=($RB); sleep 3
TUNLION_CONFIG_DIR="$C7S" timeout 60 "$BIN" send "$SMALL" --to bob --server "$SERVER" >"$WORK/g7-send.log" 2>&1 || G7=1
sleep 2; kill_tree $RA $RB
if [ $G7 -eq 0 ] && [ "$(hashof "$DB/small.bin" 2>/dev/null)" = "$H_SMALL" ] && [ ! -e "$DA/small.bin" ]; then
  ok "--to bob delivered to bob only"
else bad "--to selection"; tail -n 3 "$WORK/g7-add.log" "$WORK/g7-join.log" "$WORK/g7-send.log" "$WORK/g7-bob.log"; fi
lan_unlock
fi  # want 7

if want 8; then
# ---------------------------------------------------------------- gate 8 ----
say "8: consent — no tty, no -y declines (C14)"
D="$WORK/g8"; mkdir -p "$D"
R8="g8room$$"
"$BIN" receive --dir "$D" --room "$R8" --server "$SERVER" </dev/null >"$WORK/g8-recv.log" 2>&1 &
R=$!; pids+=($R); sleep 3
G8=0
timeout 60 "$BIN" send "$SMALL" --room "$R8" --server "$SERVER" >"$WORK/g8-send.log" 2>&1; G8=$?
kill $R 2>/dev/null
# #274: a send whose every file was declined now exits NONZERO and suppresses
# the completion line. This gate used to require exit 0 while printing
# "declined", which is precisely the contract #274 called a bug: a script could
# not tell a delivered transfer from a refused one. Asserting 1 specifically,
# not merely nonzero, so a `timeout` kill (124) cannot satisfy this gate.
# Now 4, not 1: the exit-code taxonomy (cli/src/exit_codes.rs, `tunlion --help`
# EXIT CODES) gives "every file declined by the peer" the denied code; a partial
# send (some delivered) is 8.
if [ $G8 -eq 4 ] && grep -q "declined" "$WORK/g8-send.log" \
   && grep -q "no files delivered" "$WORK/g8-send.log" && [ ! -e "$D/small.bin" ]; then
  ok "offer declined without consent; sender reported the decline and exited 4 (denied)"
else bad "consent decline"; tail -n 3 "$WORK/g8-send.log" "$WORK/g8-recv.log"; fi
fi  # want 8

if want 9; then
# ---------------------------------------------------------------- gate 9 ----
say "9: bulk transfer completes (C8a backpressure regression guard)"
# An absolute MB/s floor IS non-determinism — it encodes machine/load speed.
# The deterministic property is: 80 MB transfers correctly within a CEILING
# generous enough that only a genuine hang/backpressure-break trips it (240s
# = ~0.33 MB/s; a working transfer beats that by 20-50x even under heavy
# load). Speed is logged, never asserted.
D="$WORK/g9"; mkdir -p "$D"
R9="g9room$$"
"$BIN" receive -y --dir "$D" --room "$R9" --server "$SERVER" >"$WORK/g9-recv.log" 2>&1 &
R=$!; pids+=($R); sleep 3
T0=$(date +%s.%N)
timeout 240 "$BIN" send "$BIG" --room "$R9" --server "$SERVER" >"$WORK/g9-send.log" 2>&1
RC=$?
T1=$(date +%s.%N)
wait_for_exit $R 30
RATE=$(python3 -c "print(f'{80/max(($T1-$T0)-4.5,0.1):.1f}')")
echo "(~${RATE} MB/s effective — informational, not asserted)"
if [ $RC -eq 0 ] && [ "$(hashof "$D/big.bin")" = "$H_BIG" ]; then
  ok "80 MB transferred + hash match within ceiling (${RATE} MB/s)"
else bad "bulk transfer (rc=$RC, ${RATE} MB/s — a hang/backpressure break, not slowness)"; fi
fi  # want 9

# --------------------------------------------------------------- gate 10 ----
kill_port() { # fixture backends (werkzeug reloader forks; kill by port)
  for pid in $(ss -tlnp 2>/dev/null | grep ":$1 " | grep -oP 'pid=\K[0-9]+' | sort -u); do
    kill "$pid" 2>/dev/null
  done
}
kill_8078() { kill_port 8078; }
VENV_PY="$PYV0"

if want 12; then
# --------------------------------------------------------------- gate 12 ----
# C1 against PRODUCTION's config: a backend serving chunkSize 65536 makes the
# browser frame 64 KiB + 4 = 65540-byte messages. The CLI must advertise
# a=max-message-size and read with a >64K buffer (detached channel) or the
# first chunk kills the channel. This is the live-prod scenario, no deploy
# of the backend required.
say "12: browser with 64 KiB prod framing -> CLI (C1)"
if [ -z "${SKIP_BROWSER:-}" ] && [ -d "$HERE/node_modules/playwright" ] && [ -x "$VENV_PY" ]; then
  kill_port 8079; sleep 1
  backend_start "$CLI_DIR/../backend" "$VENV_PY" "$WORK/g12-backend.log" \
    PORT=8079 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CHUNK_SIZE=65536 \
    FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
  BK12=$BACKEND_PID; pids+=($BK12); sleep 4
  D="$WORK/g12"; mkdir -p "$D"
  FA="$WORK/g12-a.bin"; FB="$WORK/g12-b.bin"
  head -c $((4 * 1024 * 1024)) /dev/urandom > "$FA"; head -c $((1024 * 1024)) /dev/urandom > "$FB"
  RM="g12room$$"
  timeout 240 "$BIN" receive -y --dir "$D" --room "$RM" --server http://127.0.0.1:8079 >"$WORK/g12-recv.log" 2>&1 &
  R=$!; pids+=($R); sleep 2
  G12=0
  ( cd "$HERE" && timeout 200 node browser-sender.js "http://127.0.0.1:8079/rooms/$RM" "$FA" "$FB" >"$WORK/g12-pw.log" 2>&1 ) || G12=1
  wait $R || G12=1
  kill $BK12 2>/dev/null; kill_port 8079
  if [ $G12 -eq 0 ] && [ "$(hashof "$D/g12-a.bin")" = "$(hashof "$FA")" ] \
     && [ "$(hashof "$D/g12-b.bin")" = "$(hashof "$FB")" ]; then
    ok "CLI received 65540-byte browser frames (prod config, no backend deploy)"
  else bad "prod-framing browser->CLI"; tail -n 3 "$WORK/g12-pw.log" "$WORK/g12-recv.log"; fi
else
  echo "SKIP (needs playwright + backend venv)"
fi
fi  # want 12

if want 10; then
if [ $WITH_RELAY -eq 1 ] && [ -x "$PYV0" ] && command -v docker >/dev/null 2>&1; then
  say "10: TURN relay path + route detection (C2/C17, docker coturn)"
  kill_8078; sleep 1
  TS=testsecret$RANDOM
  # --allow-loopback-peers: coturn 403s loopback peer addresses by default,
  # and in this hermetic setup BOTH peers are 127.0.0.1. Test-only flag.
  # PINNED. `coturn/coturn` (latest) dropped `--no-dtls`, so the container
  # printed its usage and exited 255 within a second; -d --rm hid that, and the
  # gate reported a relay failure that was really "no TURN server". 4.6.2
  # accepts every flag below.
  CT=$(docker run -d --rm --network host coturn/coturn:4.6.2 -n \
        --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 --listening-port=3478 \
        --static-auth-secret="$TS" --realm=tunlion.test --no-tls --no-dtls \
        --allow-loopback-peers --cli-password=x 2>/dev/null)
  VENV_PY="$PYV0"
  backend_start "$CLI_DIR/../backend" "$VENV_PY" "$WORK/g10-backend.log" \
    PORT=8078 FIL_TURN_HOST="turn:127.0.0.1:3478" FIL_TURN_SECRET="$TS"
  BK=$BACKEND_PID; pids+=($BK); sleep 4
  # A TURN server that is not running makes every relay assertion below
  # meaningless, so say that instead of blaming the product.
  [ -n "$CT" ] && [ "$(docker inspect -f '{{.State.Running}}' "$CT" 2>/dev/null)" = "true" ] \
    || echo "  coturn is NOT running (container ${CT:-none}); the relay result below is not a product verdict"
  D="$WORK/g10"; mkdir -p "$D"
  "$BIN" -v send "$SMALL" --word "$CODE_WORD" --relay --server http://127.0.0.1:8078 >"$WORK/g10-send.log" 2>&1 &
  SP=$!; pids+=($SP)
  W=$(wait_code "$WORK/g10-send.log") || { bad "relay (no code minted)"; tail -n 3 "$WORK/g10-send.log"; }
  G10=0
  timeout 120 "$BIN" -v receive "$W" -y --relay --dir "$D" --server http://127.0.0.1:8078 >"$WORK/g10-recv.log" 2>&1 || G10=1
  wait $SP || G10=1
  [ -n "$CT" ] && docker logs "$CT" >"$WORK/g10-coturn.log" 2>&1
  kill $BK 2>/dev/null; kill_8078; docker stop "$CT" >/dev/null 2>&1
  # relay-only ICE policy guarantees the path; the route line is reporting.
  # Require it on at least one end (a very fast transfer can exit before the
  # sender's detector fires). The transport labels a relayed path "relay"
  # (`net::ROUTE_RELAY`); the CLI compared against "relayed", so the relay
  # banner every user is promised on a relayed transfer never printed. Both
  # are required now: the -v route line, and the banner at default verbosity.
  if [ $G10 -eq 0 ] && [ "$(hashof "$D/small.bin")" = "$H_SMALL" ] \
     && grep -hqE "route: relay" "$WORK/g10-send.log" "$WORK/g10-recv.log" \
     && grep -hq "on relay, via a TURN server" "$WORK/g10-send.log" "$WORK/g10-recv.log"; then
    ok "relayed transfer via coturn; route: relayed reported"
  else bad "relay"; tail -n 3 "$WORK/g10-send.log" "$WORK/g10-recv.log"; grep -h "route:\|relay" "$WORK/g10-send.log" "$WORK/g10-recv.log" | head -5; tail -n 5 "$WORK/g10-coturn.log" 2>/dev/null; fi
elif [ $WITH_RELAY -eq 1 ]; then
  # Was a FAILURE, not a skip. The gate launched its backend with a hardcoded
  # interpreter path from a job directory that no longer exists, so it reported
  # "relay (no code minted)" and "relay" when the truth was that no python ever
  # ran. Gate 12 guarded on -x and skipped cleanly; this one did not, and three
  # of the fourteen failures in the first complete run were that one missing
  # file. A gate that cannot run must say so, not invent a product failure.
  say "10: TURN relay path + route detection (C2/C17, docker coturn)"
  echo "SKIP (needs a usable python and docker; set TUNLION_TEST_VENV to point at one)"
fi
fi  # want 10

if want 11; then
# --------------------------------------------------------------- gate 11 ----
say "11: spent code — a same-uid replacement receiver gets nothing"
D="$WORK/g11"; D2="$WORK/g11-replacement"; mkdir -p "$D" "$D2"
# The spent code authorizes exactly the peer whose PAKE ceremony confirmed
# (5709eb28e). A later signaling peer is not that receiver even when it claims
# the same install uid: same-uid supersede was removed deliberately because a
# different process can set the uid. The replacement must receive NOTHING and
# the sender must fail honestly with the partial kept. The flowing-link keep
# (#28) is gate 11b; this gate is the dead-link half.
TUNLION_TEST_TRANSFER_STALL_MS=${TUNLION_TEST_TRANSFER_STALL_MS:-3} \
  "$BIN" -v send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g11-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g11-send.log") || { bad "uid supersede (no code minted)"; tail -n 3 "$WORK/g11-send.log"; }
TUNLION_UID="samedevice$$" "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/g11-recv1.log" 2>&1 &
R1=$!; pids+=($R1)
for _ in $(seq 1 60); do
  sz=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((10 * 1024 * 1024)) ] && break
  sleep 0.5
done
# Freeze (don't kill): the server lease stays alive, so the replacement with
# the SAME uid joins while the ceremony peer is still present but not moving.
kill -STOP $R1 2>/dev/null
sleep 3
# The replacement is a never-authenticated room listener. It must store nothing.
TUNLION_UID="samedevice$$" timeout 60 "$BIN" receive -y --dir "$D2" --server "$SERVER" >"$WORK/g11-recv2.log" 2>&1
RC2=$?
# bounded wait: a hung sender must fail the gate, not the whole suite
RCS=99
for _ in $(seq 1 90); do kill -0 $SP 2>/dev/null || { wait $SP; RCS=$?; break; }; sleep 1; done
kill -9 $SP 2>/dev/null
kill -9 $R1 2>/dev/null
REPLACEMENT="$(ls -A "$D2" 2>/dev/null | tr '\n' ' ')"
if [ $RCS -ne 0 ] && [ -z "$REPLACEMENT" ] \
   && grep -qE "receiver is unreachable|could not come back" "$WORK/g11-send.log" \
   && [ ! -f "$D/big.bin" ] \
   && [ "$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)" -gt $((10 * 1024 * 1024)) ]; then
  ok "spent code: replacement receiver got nothing, sender failed honestly"
else
  bad "uid supersede"
  echo "  replacement dir: [$REPLACEMENT] sender exit $RCS, replacement exit $RC2"
  tail -n 4 "$WORK/g11-send.log" "$WORK/g11-recv2.log"
fi
fi  # want 11

if want 11b; then
# -------------------------------------------------------------- gate 11b ----
# The inverse of gate 11 (#28): when the same device reconnects its signaling
# socket (same uid, new sid) WHILE the original link is actively transferring,
# the sender must KEEP the flowing link — the data channel is independent of
# the socket. Pre-fix, the unconditional C6 supersede tore down the live
# transfer (issue #28). Same R2 wiring as gate 11, so if R2 ever failed to
# reach the sender, gate 11 would fail first — keeping this 'no supersede'
# assertion honest. Default idle threshold (3s) >> a healthy inter-frame gap.
say "11b: active same-uid link survives a live reconnect (#28)"
D1B="$WORK/g11b1"; D2B="$WORK/g11b2"; mkdir -p "$D1B" "$D2B"
# -v on the sender: "keeping active link" is a DEBUG (resilience-internal) line.
# The gate needs the transfer STILL FLOWING when R2 rejoins. Without a stall it
# raced the machine: 80 MB at the ~96 MB/s gate 9 measures is under a second, and
# the 8 MB threshold below is crossed in ~0.08s, inside the first poll. On a fast
# runner the transfer finished before the reconnect, "keeping active link" never
# printed, and the gate failed BECAUSE the machine was quick. Same problem, and
# the same remedy, as TUNLION_TEST_PAIR_STALL in gate 17b.
#
# 3ms is chosen, not guessed: 80 MB in ~60 KiB chunks is ~1365 chunks, so 3ms
# each adds ~4.1s and the transfer lasts ~4.9s. R2 is spawned within ~0.6s (a
# 0.5s poll plus process start), so the reconnect lands mid-flight with about 8x
# margin, and the suite pays four seconds. 25ms would have added 34s.
TUNLION_TEST_TRANSFER_STALL_MS=${TUNLION_TEST_TRANSFER_STALL_MS:-3} \
  "$BIN" -v send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g11b-send.log" 2>&1 &
SP=$!; pids+=($SP)
W2=$(wait_code "$WORK/g11b-send.log") || { bad "flow-preserve (no code minted)"; tail -n 3 "$WORK/g11b-send.log"; }
TUNLION_UID="livedev$$" "$BIN" receive "$W2" -y --dir "$D1B" --server "$SERVER" >"$WORK/g11b-recv1.log" 2>&1 &
R1=$!; pids+=($R1)
for _ in $(seq 1 60); do
  sz=$(stat -c %s "$D1B/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((8 * 1024 * 1024)) ] && break
  sleep 0.5
done
# Same device rejoins (same uid, new sid) while R1 keeps flowing — must NOT
# supersede. R1 is left running; R2 is a never-adopted bystander we reap.
TUNLION_UID="livedev$$" timeout 120 "$BIN" receive -y --dir "$D2B" --server "$SERVER" >"$WORK/g11b-recv2.log" 2>&1 &
R2B=$!; pids+=($R2B)
RCS=99
for _ in $(seq 1 120); do kill -0 $SP 2>/dev/null || { wait $SP; RCS=$?; break; }; sleep 1; done
# MIXED PAIR, deliberately. $R1 is unwrapped and $R2B is timeout-wrapped, so
# only the second needs kill_tree's TERM-first forwarding. SIGTERM on $R1 is
# safe HERE because this is teardown after the assertion loop has already waited
# out $SP: R1 is deliberately left running as the surviving link and R2 is a
# never-adopted bystander, so neither death is load-bearing. That is the fact
# that makes it safe, and it was unwritten until now. Contrast gate 2, where an
# abrupt kill IS the premise and TERM-first broke it.
kill_tree $R1 $R2B
# True positive: assert the sender SAW the reconnect and DELIBERATELY kept the
# link ("keeping active link") — not merely the absence of a supersede line,
# which a never-arriving R2 would also produce.
if [ $RCS -eq 0 ] && [ "$(hashof "$D1B/big.bin")" = "$H_BIG" ] \
   && grep -q "keeping active link" "$WORK/g11b-send.log" \
   && ! grep -q "superseding old link" "$WORK/g11b-send.log"; then
  ok "active link preserved across same-uid reconnect (kept deliberately, no supersede)"
else bad "flow-preserve (#28)"; tail -n 4 "$WORK/g11b-send.log" "$WORK/g11b-recv1.log"; fi
fi  # want 11b

if want 11c; then
# -------------------------------------------------------------- gate 11c ----
# #28 second half (the socket-reconnect TRIGGER): when the server fires a
# peer-left for the ACTIVE link's old sid while its data channel is still
# alive (a signaling reconnect mid-transfer), the sender must NOT drop the
# link — it DEFERS the drop and the transfer completes on the same live
# channel. 11b covered the same-uid SUPERSEDE path (a new sid arrives); this
# covers the peer-left path, which used to drop unconditionally and kill the
# transfer. TUNLION_TEST_INJECT_PEER_LEFT deterministically injects the
# synthetic peer-left for the active sid at a byte offset WITHOUT touching the
# data channel (a SIGSTOP/kill can't isolate the socket from the channel).
# A/B BY CONSTRUCTION: the same hook with TUNLION_TEST_NO_DEFER reverts to the
# old unconditional drop and MUST fail to complete — so a regression that
# silently stops deferring is caught, not papered over. Pin the idle threshold
# default (3s) >> a healthy inter-frame gap so the live channel reads flowing.
say "11c: active link survives a peer-left on a still-flowing channel (#28 trigger)"
DC="$WORK/g11c"; mkdir -p "$DC"
INJC=$((8 * 1024 * 1024))
# Default idle threshold (3s) >> a healthy inter-frame gap, so the live channel
# reads flowing when the synthetic peer-left lands and the defer engages. (Don't
# pin it HIGH here: a high threshold keeps the sender's reaped-link alive ~30s
# after `done.`, which holds the receiver's socket open past its own clean exit
# and trips the recv timeout — measured 3/3 red. The reap never fires
# mid-transfer at the 3s default anyway: the channel stays busy throughout.)
# A) baseline: defer disabled — the injected peer-left drops the live link and
#    the transfer cannot complete on it.
DCA="$WORK/g11ca"; mkdir -p "$DCA"
# -v on the sender: "injecting synthetic peer-left" / "deferring drop" are DEBUG.
TUNLION_TEST_INJECT_PEER_LEFT=$INJC TUNLION_TEST_NO_DEFER=1 \
  "$BIN" -v send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g11ca-send.log" 2>&1 &
SPA=$!; pids+=($SPA)
WCA=$(wait_code "$WORK/g11ca-send.log") || { bad "deferred-drop (no code minted)"; tail -n 3 "$WORK/g11ca-send.log"; }
timeout 90 "$BIN" receive "$WCA" -y --dir "$DCA" --server "$SERVER" >"$WORK/g11ca-recv.log" 2>&1
RCA=$?
RCSA=99; for _ in $(seq 1 60); do kill -0 $SPA 2>/dev/null || { wait $SPA; RCSA=$?; break; }; sleep 1; done
kill -9 $SPA 2>/dev/null
HCA="x"; [ -f "$DCA/big.bin" ] && HCA=$(hashof "$DCA/big.bin")
base_ok=0; { [ $RCA -ne 0 ] || [ $RCSA -ne 0 ] || [ "$HCA" != "$H_BIG" ]; } \
  && grep -q "injecting synthetic peer-left" "$WORK/g11ca-send.log" && base_ok=1
# B) fix: defer active — the link is kept, transfer completes on it, no supersede.
TUNLION_TEST_INJECT_PEER_LEFT=$INJC \
  "$BIN" -v send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g11c-send.log" 2>&1 &
SPB=$!; pids+=($SPB)
WC=$(wait_code "$WORK/g11c-send.log") || { bad "deferred-drop (no code minted)"; tail -n 3 "$WORK/g11c-send.log"; }
timeout 120 "$BIN" receive "$WC" -y --dir "$DC" --server "$SERVER" >"$WORK/g11c-recv.log" 2>&1
RCB=$?
RCSB=99; for _ in $(seq 1 150); do kill -0 $SPB 2>/dev/null || { wait $SPB; RCSB=$?; break; }; sleep 1; done
kill -9 $SPB 2>/dev/null
HCB="x"; [ -f "$DC/big.bin" ] && HCB=$(hashof "$DC/big.bin")
if [ "$base_ok" = "1" ] && [ $RCB -eq 0 ] && [ $RCSB -eq 0 ] && [ "$HCB" = "$H_BIG" ] \
   && grep -q "injecting synthetic peer-left" "$WORK/g11c-send.log" \
   && grep -q "deferring drop" "$WORK/g11c-send.log" \
   && ! grep -q "superseding old link" "$WORK/g11c-send.log"; then
  ok "deferred drop: flowing link survives its peer-left, transfer completes (A/B proven)"
else bad "deferred-drop (#28 trigger)"; tail -n 4 "$WORK/g11c-send.log" "$WORK/g11ca-send.log"; fi
fi  # want 11c

if want 13; then
# --------------------------------------------------------------- gate 13 ----
say "13: multi-link — CLI + two browsers, nobody wedges (C18)"
if [ -z "${SKIP_BROWSER:-}" ] && [ -d "$HERE/node_modules/playwright" ]; then
  RM13="g13room$$"
  ( cd "$HERE" && timeout 180 node two-browsers.js "$RM13" >"$WORK/g13-pw.log" 2>&1 ) &
  PW=$!; pids+=($PW); sleep 8
  G13=0
  timeout 120 "$BIN" send "$SMALL" --room "$RM13" --server "$SERVER" >"$WORK/g13-send.log" 2>&1 || G13=1
  wait $PW || G13=1
  if [ $G13 -eq 0 ] && grep -q "C18 PASS" "$WORK/g13-pw.log"; then
    ok "CLI answered both browsers; transfer completed with bystander"
  else bad "multi-link"; tail -n 3 "$WORK/g13-pw.log" "$WORK/g13-send.log"; fi
else
  echo "SKIP (playwright not installed)"
fi
fi  # want 13

if want 14; then
lan_lock
# --------------------------------------------------------------- gate 14 ----
say "14: daemon — pair, introduce-grade trust, room-less up receives (C19/C20/C12)"
DA="$WORK/g14a"; DB="$WORK/g14b"; DD="$WORK/g14drop"; mkdir -p "$DA" "$DB" "$DD"
TUNLION_CONFIG_DIR="$DA" "$BIN" -v send "$SMALL" --word "$CODE_WORD" --remember boxb --server "$SERVER" >"$WORK/g14-s1.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g14-s1.log") || { bad "daemon (no code minted)"; tail -n 3 "$WORK/g14-s1.log"; }
TUNLION_CONFIG_DIR="$DB" timeout 60 "$BIN" -v receive "$W" -y --remember boxa --dir "$DB" --server "$SERVER" >"$WORK/g14-r1.log" 2>&1
wait $SP
TUNLION_CONFIG_DIR="$DB" timeout 90 "$BIN" up --dir "$DD" --server "$SERVER" >"$WORK/g14-up.log" 2>&1 &
UP=$!; pids+=($UP); sleep 3
G14=0
TUNLION_CONFIG_DIR="$DA" timeout 60 "$BIN" send "$BIG" --to boxb --server "$SERVER" >"$WORK/g14-s2.log" 2>&1 || G14=1
sleep 1; kill $UP 2>/dev/null
if [ $G14 -eq 0 ] && [ "$(hashof "$DD/big.bin")" = "$H_BIG" ] \
   && grep -q "identity verified" "$WORK/g14-up.log" \
   && ! grep -q "listening in room" "$WORK/g14-up.log"; then
  ok "daemon: verified identity, room-less, received + hash match"
else bad "daemon"; tail -n 3 "$WORK/g14-up.log" "$WORK/g14-s2.log"; fi
want 14b || lan_unlock
fi  # want 14

if want 14b; then
lan_lock
# --------------------------------------------------------------- gate 14b ---
say "14b: a daemon receiver SIGKILLed mid-transfer and restarted 4s later: the sender picks it up and finishes"
# The blind run: the sender ignored the replacement daemon and failed with exit 8
# after 26 s ("delivery not confirmed"), because its delivery-ack wait ran out
# while the receiver was away, and a re-run was needed to resume. Reuses gate
# 14's pairing (DA sends to boxb, whose daemon runs on DB). NOT in the ratchet
# yet: gate 14 itself (and 7, `send --to`) is red on the CI runner, so this
# gate's premise fails there before the behaviour it checks is reached
# (measured: the daemon received 0 bytes). Ratchet it with gate 14.
DD2="$WORK/g14bdrop"; mkdir -p "$DD2"
TUNLION_CONFIG_DIR="$DB" "$BIN" up --dir "$DD2" --server "$SERVER" >"$WORK/g14b-up1.log" 2>&1 &
UP1=$!; pids+=($UP1); sleep 3
TUNLION_TEST_TRANSFER_STALL_MS=10 TUNLION_CONFIG_DIR="$DA" \
  "$BIN" send "$BIG" --to boxb --server "$SERVER" >"$WORK/g14b-send.log" 2>&1 &
SP=$!; pids+=($SP)
for _ in $(seq 1 120); do
  sz=$(stat -c %s "$DD2/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((4 * 1024 * 1024)) ] && break
  sleep 0.5
done
G14BSZ=$(stat -c %s "$DD2/big.bin.part" 2>/dev/null || echo 0)
# No timeout wrapper on the daemon, so SIGKILL reaches the real process.
kill -9 $UP1 2>/dev/null; wait $UP1 2>/dev/null
sleep 4
TUNLION_CONFIG_DIR="$DB" timeout 150 "$BIN" up --dir "$DD2" --server "$SERVER" >"$WORK/g14b-up2.log" 2>&1 &
UP2=$!; pids+=($UP2)
T0=$(date +%s)
bounded_wait $SP 120 "daemon-restart sender" "$WORK/g14b-send.log" "$WORK/g14b-up2.log"; RCS=$?
T1=$(date +%s)
kill_tree $UP2
echo "  killed the daemon at ${G14BSZ} bytes; sender exit $RCS $((T1 - T0))s after the restart"
if [ "$G14BSZ" -eq 0 ]; then
  bad "daemon-restart: the daemon received nothing before it was killed, so nothing was mid-transfer"
  tail -n 5 "$WORK/g14b-up1.log" "$WORK/g14b-send.log"
elif [ $RCS -eq 0 ] && [ "$(hashof "$DD2/big.bin" 2>/dev/null)" = "$H_BIG" ] \
   && ! grep -q "120s" "$WORK/g14b-send.log"; then
  ok "daemon-restart: the sender picked up the restarted daemon and delivered, hash matches"
else
  bad "daemon-restart"; tail -n 5 "$WORK/g14b-send.log" "$WORK/g14b-up2.log"
fi
want 14c || lan_unlock
fi  # want 14b

if want 14c; then
lan_lock
# --------------------------------------------------------------- gate 14c ---
say "14c: one peer's failed adoption never ends the daemon: logged, still serving, the next transfer lands"
# The blind run: a real two-machine `up` EXITED 9 s after a restart with
# "direct fallback adoption failed for peer ... ICE config: no answer within
# 3s". Every per-peer step in the serving loop ended the process with `?`.
# TUNLION_TEST_FAIL_ADOPT=1 fails the daemon's first adoption the same way
# (the known-device adoption when boxa's sender appears). A build without the
# fix dies right there, so the alive and status checks below fail on it.
# Reuses gate 14's pairing (DA sends to boxb, whose daemon runs on DB).
DD3="$WORK/g14cdrop"; mkdir -p "$DD3"
G14C="$WORK/g14c.bin"; head -c $((2 * 1024 * 1024)) /dev/urandom > "$G14C"; H_G14C=$(hashof "$G14C")
# No timeout wrapper: $! is the daemon itself, so `status` must name this pid.
TUNLION_TEST_FAIL_ADOPT=1 TUNLION_CONFIG_DIR="$DB" "$BIN" -v up --dir "$DD3" --server "$SERVER" >"$WORK/g14c-up.log" 2>&1 &
UPC=$!; pids+=($UPC); sleep 3
# The attempt that meets the injected failure. Its own outcome is not the
# claim (the direct dial may still win); the daemon outliving it is.
RC1=0
TUNLION_CONFIG_DIR="$DA" timeout 60 "$BIN" send "$SMALL" --to boxb --server "$SERVER" >"$WORK/g14c-s1.log" 2>&1 || RC1=$?
FIRED=""
for _ in $(seq 1 20); do
  grep -q "PEER-STEP-FAILED.*TUNLION_TEST_FAIL_ADOPT" "$WORK/g14c-up.log" && { FIRED=yes; break; }
  sleep 0.5
done
ALIVE=""; kill -0 $UPC 2>/dev/null && ALIVE=yes
ST14C=$(TUNLION_CONFIG_DIR="$DB" timeout 20 "$BIN" status 2>&1)
RC2=0
TUNLION_CONFIG_DIR="$DA" timeout 60 "$BIN" send "$G14C" --to boxb --server "$SERVER" >"$WORK/g14c-s2.log" 2>&1 || RC2=$?
ALIVE2=""; kill -0 $UPC 2>/dev/null && ALIVE2=yes
kill_tree $UPC
echo "  hook fired: ${FIRED:-no}; alive after it: ${ALIVE:-no}, after the next send: ${ALIVE2:-no}; first send exit $RC1, next send exit $RC2"
echo "  status: $(echo "$ST14C" | head -1)"
if [ "$FIRED" != "yes" ]; then
  bad "daemon-survives-peer-failure: the injected adoption failure never reached the daemon, so nothing was tested"
  tail -n 5 "$WORK/g14c-up.log"
elif [ "$ALIVE" = "yes" ] && [ "$ALIVE2" = "yes" ] \
   && grep -q "up (pid $UPC)" <<<"$ST14C" \
   && [ $RC2 -eq 0 ] && [ "$(hashof "$DD3/g14c.bin" 2>/dev/null)" = "$H_G14C" ]; then
  ok "daemon-survives-peer-failure: the daemon logged the failed adoption, stayed up, and the next transfer delivered, hash matches"
else
  bad "daemon-survives-peer-failure"; tail -n 8 "$WORK/g14c-up.log" "$WORK/g14c-s2.log"
fi
lan_unlock
fi  # want 14c

if want 15; then
# --------------------------------------------------------------- gate 15 ----
say "15: paired recv holds the line when the sender vanishes (C21)"
D="$WORK/g15"; mkdir -p "$D"
# The sender really vanishes: SIGKILLed mid-transfer, no clean leave. This gate
# used to make the sender leave by having the receiver DECLINE (no -y, no
# tty), and asserted that the receiver then held the line and blamed the
# sender. That was the launch-blocker lie: a receiver that refused the offer
# itself now ends at once with its own reason (exit 2, `no_tty`; asserted by
# scripting-contract-gates K2). C21 is about a sender that goes away, so the
# sender goes away. TUNLION_TEST_TRANSFER_STALL_MS keeps the kill mid-transfer
# (the same remedy as gates 2 and 11b).
TUNLION_TEST_TRANSFER_STALL_MS=${TUNLION_TEST_TRANSFER_STALL_MS:-3} \
  "$BIN" send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g15-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g15-send.log") || { bad "stepped-away wait (no code minted)"; tail -n 3 "$WORK/g15-send.log"; }
TUNLION_REJOIN_SECS=8 timeout 90 "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" </dev/null >"$WORK/g15-recv.log" 2>&1 &
RP=$!; pids+=($RP)
for _ in $(seq 1 60); do
  sz=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((2 * 1024 * 1024)) ] && break
  sleep 0.5
done
kill -9 $SP 2>/dev/null; wait $SP 2>/dev/null
T0=$(date +%s)
wait $RP; RC=$?
T1=$(date +%s)
# A sender lost mid-transfer is announced as "sender disconnected mid-transfer,
# waiting up to 8s" (before any transfer it was "stepped away, holding the
# line up to 8s"): either way the receiver must say it holds, and for how long.
if [ $RC -ne 0 ] && grep -qE "(holding the line|waiting) up to 8s" "$WORK/g15-recv.log" \
   && grep -q "did not come back within 8s" "$WORK/g15-recv.log" \
   && [ $((T1 - T0)) -ge 8 ]; then
  ok "stepped-away sender: held ${TUNLION_REJOIN_SECS:-8}s window, then failed honestly"
else bad "stepped-away wait"; tail -n 3 "$WORK/g15-recv.log"; fi
fi  # want 15

if want 16; then
say "16: known-device rendezvous + remember consent (C12/C20/C27 web)"
# The gate lives in known-device-gates.sh so browser-gates.yml can run it on its
# own: this suite's CI job runs with SKIP_BROWSER=1, and a browser gate that only
# runs here ran nowhere.
if [ -z "${SKIP_BROWSER:-}" ] && [ -d "$HERE/node_modules/playwright" ]; then
  TUNLION_BIN="$BIN" TUNLION_TEST_SERVER="$SERVER" KD_WORK="$WORK/g16" \
    bash "$HERE/known-device-gates.sh" >"$WORK/g16.log" 2>&1
  if [ $? -eq 0 ]; then
    ok "consent-gated store; --to found it cross-room as the one known device; decline purged the sender's half"
  else bad "known-device"; tail -n 12 "$WORK/g16.log"; fi
else
  echo "SKIP (run: cd $HERE && npm i playwright && npx playwright install chromium)"
fi
fi  # want 16

if want 17; then
lan_lock
say "17: pair ceremony — no file, both stores hold the SAME secret (C29)"
# --word on every `add` below (and in 17b and 19): from a script, `add` with no
# words refuses, because a code minted for a person to read out has nobody to
# read it here (the non-TTY refusal says exactly this and names --word). These
# gates ran `add --name X` bare and were refused before any ceremony started.
DA17="$WORK/g17a"; DB17="$WORK/g17b"; mkdir -p "$DA17" "$DB17"
TUNLION_CONFIG_DIR="$DA17" timeout 90 "$BIN" add --name boxb --word "$CODE_WORD" --server "$SERVER" >"$WORK/g17-a.log" 2>&1 &
P17=$!; pids+=($P17); sleep 4
C17=$(grep -oE '[A-Za-z]+-[A-Za-z]+-[0-9]+' "$WORK/g17-a.log" | head -1 | tr 'A-Z' 'a-z')
G17=0
TUNLION_CONFIG_DIR="$DB17" timeout 90 "$BIN" join "$C17" --name boxa --server "$SERVER" >"$WORK/g17-b.log" 2>&1 || G17=1
wait $P17 || G17=1
# The channel id is in `devices --json`; the table stopped printing it, so this
# compared two empty strings and the gate could not pass.
CHA=$(TUNLION_CONFIG_DIR="$DA17" "$BIN" devices --json 2>/dev/null | grep -oE '"channel": *"[0-9a-f]+"' | head -1)
CHB=$(TUNLION_CONFIG_DIR="$DB17" "$BIN" devices --json 2>/dev/null | grep -oE '"channel": *"[0-9a-f]+"' | head -1)
if [ $G17 -eq 0 ] && [ -n "$CHA" ] && [ "$CHA" = "$CHB" ]; then
  ok "pair ceremony: both exited clean; channel ids match (one mutual secret)"
else bad "pair-ceremony"; tail -n 3 "$WORK/g17-a.log" "$WORK/g17-b.log"; fi
lan_unlock
fi  # want 17

if want 17b; then
lan_lock
say "17b: pair ceremony fails FAST when it can't complete (no 10-min orphan)"
# The D3/D5 divergence the monitor kept catching: a claimer whose creator
# vanishes (or never connects) used to sit in the room for the full 600s TTL.
# The claimer here connects but STALLS (hook) so the ceremony can't finish;
# the budget (shortened to 5s) must bail it with a clear message — NOT the
# 600s code TTL, and well under the 90s timeout backstop.
DC="$WORK/g17c"; mkdir -p "$DC/a" "$DC/b"
TUNLION_CONFIG_DIR="$DC/a" timeout 120 "$BIN" add --name gone --word "$CODE_WORD" --server "$SERVER" >"$WORK/g17c-a.log" 2>&1 &
CR=$!; pids+=($CR); sleep 4
CX=$(grep -oE '[A-Za-z]+-[A-Za-z]+-[0-9]+' "$WORK/g17c-a.log" | head -1 | tr 'A-Z' 'a-z')
T0=$(date +%s)
TUNLION_TEST_PAIR_STALL=1 TUNLION_PAIR_GRACE_SECS=5 TUNLION_CONFIG_DIR="$DC/b" \
  timeout 90 "$BIN" join "$CX" --name orphan --server "$SERVER" >"$WORK/g17c-b.log" 2>&1
RC=$?; T1=$(date +%s)
kill $CR 2>/dev/null; wait $CR 2>/dev/null
if [ $RC -ne 0 ] && [ $((T1 - T0)) -lt 30 ] \
   && grep -q "before setup finished" "$WORK/g17c-b.log"; then
  ok "ceremony bailed in $((T1 - T0))s with a clear message (was: 600s orphan)"
else bad "pair fail-fast"; echo "  rc=$RC walltime=$((T1-T0))s"; tail -n 3 "$WORK/g17c-b.log"; fi
lan_unlock
fi  # want 17b

if want 18; then
# --------------------------------------------------------------- gate 18 ----
say "18: recv quiet-exit when peer-left never arrives (G-k)"
# The quiet-exit fallback: a transfer completes but the peer-left event is
# LOST (delivery is best-effort — observed live under load). recv must notice
# everything is done + nobody attached and exit 0 on its own.
#
# Simulating the loss: TUNLION_TEST_DROP_PEER_LEFT makes recv drop incoming
# peer-left events at exactly the delivery boundary. (A SIGSTOP'd sender can't
# do it: engine.io's ping timeout reaps the frozen client in ~30 s and the
# legit peer-left wins the race against link teardown — measured.)
D="$WORK/g18"; mkdir -p "$D"
TUNLION_TEST_SILENT_AFTER_DELIVERY=1 \
  "$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g18-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/g18-send.log") || { bad "quiet-exit (G-k) (no code minted)"; tail -n 3 "$WORK/g18-send.log"; }
# The test precondition is "the file arrived AND the sender is GONE, but the
# peer-left notification was LOST". So the sender VANISHES the instant it has
# the delivery ack: TUNLION_TEST_SILENT_AFTER_DELIVERY stops it there, before
# it closes anything, as a peer that loses power or its network goes silent
# and its transport ends only at the idle or verdict timeout, after the
# quiet-exit must already have fired. A sender that finishes closes its
# transport, and a SIGKILL on localhost closes its sockets: either way the
# receiver sees the transport end within a second, retires the link (the
# transport's end is a retire edge) and the receive ends on that path before
# the quiet-exit, so the gate no longer exercised what it names (a signal from
# this script, even SIGSTOP, lands after the sender's own close). The dropped
# peer-left is the test hook below; the stopped sender is killed once the
# receive has ended.
T0=$(date +%s)
TUNLION_TEST_DROP_PEER_LEFT=1 TUNLION_QUIET_EXIT_SECS=3 \
  timeout 120 "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" </dev/null >"$WORK/g18-recv.log" 2>&1
RC=$?
T1=$(date +%s)
kill -9 $SP 2>/dev/null; wait $SP 2>/dev/null
if [ $RC -eq 0 ] \
   && grep -qF "(the sender is still connected but sent nothing more; a code receive ends here, add --keep-open to wait for more files)" "$WORK/g18-recv.log" \
   && grep -F "done (1 file" "$WORK/g18-recv.log" >/dev/null \
   && [ "$(hashof "$D/small.bin")" = "$H_SMALL" ] \
   && [ $((T1 - T0)) -lt 90 ]; then
  ok "quiet-exit fired (peer-left dropped), exited 0 in $((T1 - T0))s, hash matches"
else
  bad "quiet-exit (G-k)"; echo "  RC=$RC walltime=$((T1 - T0))s"; tail -n 6 "$WORK/g18-recv.log"
fi
fi  # want 18

if want 18b; then
# -------------------------------------------------------------- gate 18b ----
# Gate 18 Mode B (the contention flake #28 could not previously reproduce): a
# transfer COMPLETES, the sender's peer-left is LOST (as in gate 18), but the
# sender's departure also puts the receiver's now-pointless link into the C4
# reconnect loop. The link FLAPS (establish → connect → die → Stuck → establish
# …); each cycle RESETS attempts (so MAX_ATTEMPTS never caps it) and re-arms
# expected_secret (so digest_says_alone never holds) → conn.links never empties
# → the quiet-exit never fires → RC=124 hang to the timeout. Standalone it
# passes (no contention to trigger the flap); only under suite load did the
# departure-into-reconnect race fire — a heisenbug. This makes it DETERMINISTIC.
#
# TUNLION_TEST_CHURN_AFTER_COMPLETE forces the post-completion flap from the
# recv loop (close + re-inject Ev::Stuck with attempts reset, mirroring the wild
# flap) ONCE the file is on disk. A/B with ONE binary via
# TUNLION_TEST_DISABLE_MODEB_DROP:
#   A (baseline, drop disabled): on_stuck re-establishes → link persists → hang
#     → RC=124. This is the bug, reproduced on demand.
#   B (fix): on_stuck sees recv_done and DROPS the link (nothing left to fetch)
#     → conn.links empties → no link left to churn → quiet-exit fires fast.
# The fence is recv_done == (completed>0 && by_sid.is_empty() && !keep_open), so
# a MID-transfer link (by_sid non-empty) is never dropped — gate 2 (kill-resume)
# and gate 11c (deferred-drop) reconnect paths are untouched (unit-tested too).
say "18b: recv exits on post-completion link churn — Mode B (RC=124 flake, #28)"
# WebRTC for this gate, by construction. The Mode B flap is a WebRTC
# phenomenon: the churn hook closes the link's PeerConnection and `on_stuck`
# acts only on a link whose PeerConnection is down. Until fix/known-red-gates
# these same-install transfers always fell back to WebRTC by accident (the
# promotion to direct never worked); now they reach QUIC, where a direct link
# has no PeerConnection to close, the baseline never flapped, and the A half
# could not show the bug it exists to show. TUNLION_DIRECT=0 restores the
# premise explicitly instead of by accident.
export TUNLION_DIRECT=0
H_DIR="$WORK/g18b"; mkdir -p "$H_DIR"
# A) baseline: Mode-B drop disabled → the post-completion flap hangs to timeout.
# -v on the receivers: the flap line ("connection stuck while connecting,
# retrying") and "nothing left to fetch" are DEBUG (resilience-internal) lines.
DA="$H_DIR/a"; mkdir -p "$DA"
"$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g18ba-send.log" 2>&1 &
SPA=$!; pids+=($SPA)
WA=$(wait_code "$WORK/g18ba-send.log") || { bad "gate-18b Mode B (no code minted)"; tail -n 3 "$WORK/g18ba-send.log"; }
# Depart only AFTER the receiver verified the file. A fixed six-second kill
# sometimes interrupted the handshake or transfer, testing a missing file
# instead of post-completion churn. The receiver's original 30s bound remains.
modeb_depart_after_delivery() {
  local sender="$1" receiver="$2" log="$3" i
  for i in $(seq 1 300); do
    grep -q 'small.bin verified (whole-file sha256 matched), acked' "$log" && break
    kill -0 "$receiver" 2>/dev/null || break
    sleep 0.1
  done
  kill -9 "$sender" 2>/dev/null
}
# The ladder's own stops (a departed sid, an answering link that heard no
# offer, the retire of a link whose transport ended) would also end this
# flap; the baseline turns them off too, so it keeps the reconnect-always
# ladder the bug needs. The fixed side keeps the retire of an ended transport
# off too: it pre-empts the Mode-B drop this gate names (the churn closes the
# PeerConnection, which ends the transport), and has its own test
# (registry::an_ended_transport_is_a_retire_edge_once).
TUNLION_TEST_DISABLE_MODEB_DROP=1 TUNLION_TEST_CHURN_AFTER_COMPLETE=1 \
  TUNLION_TEST_DISABLE_DEPARTED_STOP=1 TUNLION_TEST_DISABLE_NO_OFFER_STOP=1 \
  TUNLION_TEST_DISABLE_END_RETIRE=1 \
  TUNLION_TEST_DROP_PEER_LEFT=1 TUNLION_QUIET_EXIT_SECS=2 \
  timeout 30 "$BIN" -v receive "$WA" -y --dir "$DA" --server "$SERVER" </dev/null >"$WORK/g18ba-recv.log" 2>&1 &
R18A=$!; pids+=($R18A)
modeb_depart_after_delivery "$SPA" "$R18A" "$WORK/g18ba-recv.log" &
K18A=$!; pids+=($K18A)
wait "$R18A"
RCA=$?
wait "$K18A" 2>/dev/null
kill -9 $SPA 2>/dev/null; wait $SPA 2>/dev/null
# Baseline MUST hang (RC=124) yet still have the bytes on disk (it's the EXIT
# that's broken, not the transfer) and show the flap, never a clean drop.
base_ok=0
{ [ $RCA -eq 124 ] && [ "$(hashof "$DA/small.bin" 2>/dev/null)" = "$H_SMALL" ] \
  && grep -q "stuck while connecting" "$WORK/g18ba-recv.log" \
  && ! grep -q "nothing left to fetch" "$WORK/g18ba-recv.log"; } && base_ok=1
# B) fix: Mode-B drop on → on_stuck drops the dead link, quiet-exit fires fast.
DB="$H_DIR/b"; mkdir -p "$DB"
"$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/g18bb-send.log" 2>&1 &
SPB=$!; pids+=($SPB)
WB=$(wait_code "$WORK/g18bb-send.log") || { bad "gate-18b Mode B (no code minted)"; tail -n 3 "$WORK/g18bb-send.log"; }
T0=$(date +%s)
TUNLION_TEST_CHURN_AFTER_COMPLETE=1 TUNLION_TEST_DROP_PEER_LEFT=1 TUNLION_QUIET_EXIT_SECS=2 \
  TUNLION_TEST_DISABLE_END_RETIRE=1 \
  timeout 30 "$BIN" -v receive "$WB" -y --dir "$DB" --server "$SERVER" </dev/null >"$WORK/g18bb-recv.log" 2>&1 &
R18B=$!; pids+=($R18B)
modeb_depart_after_delivery "$SPB" "$R18B" "$WORK/g18bb-recv.log" &
K18B=$!; pids+=($K18B)
wait "$R18B"
RCB=$?
wait "$K18B" 2>/dev/null
T1=$(date +%s)
kill -9 $SPB 2>/dev/null; wait $SPB 2>/dev/null
if [ "$base_ok" = "1" ] && [ $RCB -eq 0 ] \
   && [ "$(hashof "$DB/small.bin" 2>/dev/null)" = "$H_SMALL" ] \
   && grep -q "nothing left to fetch" "$WORK/g18bb-recv.log" \
   && grep -F "done (1 file" "$WORK/g18bb-recv.log" >/dev/null \
   && [ $((T1 - T0)) -lt 15 ]; then
  ok "Mode B: baseline hung (RC=$RCA), fix dropped dead link + exited in $((T1-T0))s (A/B proven)"
else
  bad "gate-18b Mode B"; echo "  base_ok=$base_ok RCA=$RCA RCB=$RCB fix_walltime=$((T1-T0))s"
  tail -n 6 "$WORK/g18bb-recv.log" "$WORK/g18ba-recv.log"
fi
unset TUNLION_DIRECT
fi  # want 18b

if want 19; then
lan_lock
# --------------------------------------------------------------- gate 19 ----
say "19: gate L — lossy session emits still converge (C30; loss=0.5 seed=16)"
# Seed 16's drop pattern is 'DD....': BOTH processes lose their first two
# session emits (join + subscribe). The rendezvous can then only happen via
# the convergent session's repair loop — which is exactly what's under test.
# Deterministic by seed; this exact choreography found two implementation
# bugs by hand before becoming a gate (a tick starved behind a blocking
# 600s read; see C30 in the ledger).
DA19="$WORK/g19a"; DB19="$WORK/g19b"; D19="$WORK/g19"; mkdir -p "$DA19" "$DB19" "$D19"
TUNLION_CONFIG_DIR="$DA19" timeout 90 "$BIN" add --name boxb --word "$CODE_WORD" --server "$SERVER" >"$WORK/g19-pa.log" 2>&1 &
P19=$!; pids+=($P19); sleep 4
C19=$(grep -oE '[A-Za-z]+-[A-Za-z]+-[0-9]+' "$WORK/g19-pa.log" | head -1 | tr 'A-Z' 'a-z')
G19=0
TUNLION_CONFIG_DIR="$DB19" timeout 90 "$BIN" join "$C19" --name boxa --server "$SERVER" >"$WORK/g19-pb.log" 2>&1 || G19=1
wait $P19 || G19=1
TUNLION_TEST_EMIT_LOSS=0.5 TUNLION_TEST_EMIT_SEED=16 TUNLION_CONFIG_DIR="$DB19" \
  timeout 120 "$BIN" up --dir "$D19" --server "$SERVER" </dev/null >"$WORK/g19-up.log" 2>&1 &
U19=$!; pids+=($U19); sleep 2
T0=$(date +%s)
TUNLION_TEST_EMIT_LOSS=0.5 TUNLION_TEST_EMIT_SEED=16 TUNLION_CONFIG_DIR="$DA19" \
  timeout 120 "$BIN" send "$SMALL" --to boxb --server "$SERVER" >"$WORK/g19-send.log" 2>&1 || G19=1
T1=$(date +%s)
kill $U19 2>/dev/null; wait $U19 2>/dev/null
if [ $G19 -eq 0 ] && [ "$(hashof "$D19/small.bin")" = "$H_SMALL" ] && [ $((T1 - T0)) -lt 60 ]; then
  ok "lossy rendezvous converged in $((T1 - T0))s (both sides dropped join+subscribe)"
else bad "gate-L convergence"; tail -n 4 "$WORK/g19-up.log" "$WORK/g19-send.log"; fi
lan_unlock
fi  # want 19

# ============================================================================
# L1-a — PAKE first-pairing gates (spec docs/protocol/pake-pairing.md §10)
# ----------------------------------------------------------------------------
# These SEVEN gates verify the SPAKE2 first-pairing change. They are validated
# by STANDALONE scripts under /root/.claude/jobs/330c2366/tmp/wt-l1a-gates/ on
# PORT 8093 (NOT 8077 — this suite's fixture), because the PAKE security
# properties want their own deterministic, two-tier harness:
#
#   gate L1a-1 mutual-key       gate1_mutual_key.sh  — two real `tunlion pair`
#       processes, same code → byte-identical pinned secret; confirmation passes.
#   gate L1a-2 adversarial      the key schedule's adversaries are the model
#       (proofs/pairing_key_schedule_model.py) and filament-pair's unit tests.
#   gate L1a-3 wrongpw-burns    gate3_wrongpw_burn.sh — wrong password REFUSED,
#       nothing stored, nameplate BURNED (no silent same-code retry).
#   gate L1a-4 browser<->cli    known-answer vectors
#       (crates/filament-pair/vectors/pair_session_v1.json), checked natively and
#       against the committed browser module (pakeVectors.test.mjs).
#   gate L1a-5 caps deny-default cargo test capability_deny_by_default — empty
#       caps refuse a gated action; "transfer" is the L0 baseline; not escalatable.
#   gate L1a-6 downgrade-refused gate6_downgrade.sh — a v:2-stripping server
#       (FIL_FORCE_V1) is refused; no v2 path stores a server-readable secret.
#   gate L1a-7 no-regression    gate7_noregression.sh — vanilla send/recv still
#       transfers; remembered v2 devices reconnect via the unchanged proof path.
#       (Plus: existing gates 0/19 below still pass — pairing is additive.)
#
# Backend crypto: backend/tests/test_pair_codes.py::PakeV2Nameplate (incl. the
# relay-blind NEGATIVE assertion that words never reach the server). Shared
# SPAKE2 crate: `cargo test` in pake/ (10 unit tests incl. reflection-rejected).
# ============================================================================

if want 20; then
say "20: U1 implicit identity: minted once by a verb that signs, never by one that only looks"
# There is no implicit identity: only `setup` mints one. `id` on a fresh dir
# answers "no identity yet" with exit 9 (ExitKind::NoIdentity) and writes
# nothing, `id --json` answers `"identity": null` with exit 9 and writes
# nothing, and a verb that SIGNS (`add --for`) refuses with "no identity. Run
# `tunlion setup` first" and writes nothing. `setup --primary-device` then makes
# the key once (0600) and says so; `id` prints the same identity twice; a
# second `setup` refuses; the bare tour screen and the opt-out mint nothing.
D20="$WORK/g20-cfg"; rm -rf "$D20"
D20Z="$WORK/g20-fresh"; rm -rf "$D20Z"
TUNLION_CONFIG_DIR="$D20Z" "$BIN" id >"$WORK/g20-0.out" 2>"$WORK/g20-0.err"; R20Z=$?
D20J="$WORK/g20-json"; rm -rf "$D20J"
TUNLION_CONFIG_DIR="$D20J" "$BIN" id --json >"$WORK/g20-j.out" 2>"$WORK/g20-j.err"; R20J=$?
J20=$(python3 -c "
import json,sys
v=json.load(open('$WORK/g20-j.out'))
print('ok' if v.get('identity',1) is None and v.get('ok') is False and v['error']['exit']==9 else 'bad')
" 2>/dev/null)
TUNLION_CONFIG_DIR="$D20" "$BIN" --server "$SERVER" add --for g20peer --out "$WORK/g20-inv1.txt" --yes </dev/null >"$WORK/g20-1.out" 2>"$WORK/g20-1.err"; R20S1=$?
TUNLION_CONFIG_DIR="$D20" "$BIN" --server "$SERVER" add --for g20peer2 --out "$WORK/g20-inv2.txt" --yes </dev/null >"$WORK/g20-2.out" 2>"$WORK/g20-2.err"; R20S2=$?
N20A=$(grep -c "no identity. Run .tunlion setup. first" "$WORK/g20-1.err"); N20B=$(grep -c "no identity. Run .tunlion setup. first" "$WORK/g20-2.err")
S20K=$([ -e "$D20/access/owner-device.pkcs8" ] && echo made || echo none)
TUNLION_CONFIG_DIR="$D20" "$BIN" setup --posture files --primary-device --yes --name g20 --phrase-out "$WORK/g20-rec" >"$WORK/g20-set1.log" 2>&1; R20M=$?
M20K=$(stat -c %a "$D20/access/owner-device.pkcs8" 2>/dev/null)
# The config dir holds the identity key: setup makes it owner-only whatever the
# umask (a directory the refused `add` above already made proves nothing).
D20U="$WORK/g20-umask"; rm -rf "$D20U"
( umask 002; TUNLION_CONFIG_DIR="$D20U" "$BIN" setup --posture files --primary-device --yes --name g20u --phrase-out "$WORK/g20u-rec" >/dev/null 2>&1 )
M20D=$(stat -c %a "$D20U" 2>/dev/null); M20A=$(stat -c %a "$D20U/access" 2>/dev/null)
TUNLION_CONFIG_DIR="$D20" "$BIN" id >"$WORK/g20-id1.out" 2>&1; R20A=$?
TUNLION_CONFIG_DIR="$D20" "$BIN" id >"$WORK/g20-id2.out" 2>&1; R20B=$?
TUNLION_CONFIG_DIR="$D20" "$BIN" setup --posture files --primary-device --yes --name g20 --phrase-out "$WORK/g20-rec2" >"$WORK/g20-init.log" 2>&1; R20I=$?
D20T="$WORK/g20-tour"; rm -rf "$D20T"
TUNLION_CONFIG_DIR="$D20T" "$BIN" >"$WORK/g20-t.log" 2>&1; R20T=$?
D20N="$WORK/g20-noimplicit"; rm -rf "$D20N"
TUNLION_NO_IMPLICIT_INIT=1 TUNLION_CONFIG_DIR="$D20N" "$BIN" id >"$WORK/g20-n.log" 2>&1; R20N=$?
TUNLION_NO_IMPLICIT_INIT=1 TUNLION_CONFIG_DIR="$D20N" "$BIN" --server "$SERVER" add --for g20peer --out "$WORK/g20-invn.txt" --yes </dev/null >"$WORK/g20-g.log" 2>&1; R20G=$?
if [ $R20Z -eq 9 ] && grep -q "no identity yet" "$WORK/g20-0.err" && [ ! -e "$D20Z/access/owner-device.pkcs8" ] \
   && [ $R20J -eq 9 ] && [ "$J20" = ok ] && [ ! -e "$D20J/access/owner-device.pkcs8" ] \
   && [ $R20S1 -ne 0 ] && [ $R20S2 -ne 0 ] && [ "$N20A" = 1 ] && [ "$N20B" = 1 ] && [ "$S20K" = none ] \
   && [ $R20M -eq 0 ] && [ "$M20K" = 600 ] && [ "$M20D" = 700 ] && [ "$M20A" = 700 ] \
   && [ $R20A -eq 0 ] && [ $R20B -eq 0 ] && cmp -s "$WORK/g20-id1.out" "$WORK/g20-id2.out" \
   && [ $R20I -ne 0 ] && grep -q "already set up here" "$WORK/g20-init.log" \
   && [ $R20T -eq 0 ] && grep -q "do this:" "$WORK/g20-t.log" && [ ! -e "$D20T/access/owner-device.pkcs8" ] \
   && [ $R20N -eq 9 ] && grep -q "no identity yet" "$WORK/g20-n.log" \
   && [ $R20G -ne 0 ] && grep -q "Run .tunlion setup. first" "$WORK/g20-g.log" && [ ! -e "$D20N/access/owner-device.pkcs8" ]; then
  ok "U1: only setup makes the identity (key $M20K, dir $M20D, access $M20A); a signing verb with none refuses and writes nothing, setup twice refuses; id and id --json mint nothing (exit 9), tour and opt-out mint nothing"
else
  bad "u1-implicit-init"
  echo "  rc: id-fresh=$R20Z id-json=$R20J/$J20 sign=$R20S1/$R20S2 lines=$N20A/$N20B key=$M20K dir=$M20D id=$R20A/$R20B init=$R20I tour=$R20T optout-id=$R20N optout-grant=$R20G"
  tail -n 3 "$WORK/g20-0.err" "$WORK/g20-j.out" "$WORK/g20-1.err" "$WORK/g20-2.err" "$WORK/g20-init.log" "$WORK/g20-t.log" "$WORK/g20-n.log" "$WORK/g20-g.log"
fi
fi  # want 20

if want 21; then
lan_lock
say "21: up waits for the network instead of exiting; up --detach reports a dead daemon"
# Item 7: a daemon whose server is unreachable (127.0.0.1:9, nothing listens)
# must stay up, say it is waiting, and keep retrying; it used to exit at once.
# Item 6: `up --detach` used to print "daemon detached" and exit 0 for a
# daemon that died a moment later. Here the daemon dies at startup (its --dir
# is a regular FILE, so creating it fails): --detach must exit nonzero and
# quote the daemon's own last output. And for the waiting daemon, --detach
# must not claim it is serving.
# Each config dir gets an identity first: `up` with no identity AND nothing
# paired now refuses with exit 9 (it would serve no one), which is not what
# this gate measures. A device that has either still runs `up`.
g21_init() { TUNLION_CONFIG_DIR="$1" "$BIN" setup --posture files --primary-device --name "$2" --phrase-out "$1.rec.txt" --yes >/dev/null 2>&1; }
D21="$WORK/g21-cfg"; rm -rf "$D21"; mkdir -p "$D21"; g21_init "$D21" g21a
TUNLION_CONFIG_DIR="$D21" "$BIN" --server http://127.0.0.1:9 up --dir "$WORK/g21-drop" >"$WORK/g21-up.log" 2>&1 &
P21=$!; pids+=($P21)
sleep 6
A21=0; kill -0 $P21 2>/dev/null && A21=1
W21=$(grep -c "waiting for network" "$WORK/g21-up.log")
PIDLINES=$(wc -l < "$D21/up.pid" 2>/dev/null | tr -d ' ')
PIDVAL=$(cat "$D21/up.pid" 2>/dev/null)
kill "$P21" 2>/dev/null; wait "$P21" 2>/dev/null
D21B="$WORK/g21-cfg-b"; rm -rf "$D21B"; mkdir -p "$D21B"; g21_init "$D21B" g21b
: > "$WORK/g21-notadir"
TUNLION_CONFIG_DIR="$D21B" timeout 30 "$BIN" --server "$SERVER" up --detach --dir "$WORK/g21-notadir" >"$WORK/g21-detach.log" 2>&1; R21D=$?
D21C="$WORK/g21-cfg-c"; rm -rf "$D21C"; mkdir -p "$D21C"; g21_init "$D21C" g21c
TUNLION_CONFIG_DIR="$D21C" timeout 30 "$BIN" --server http://127.0.0.1:9 up --detach --dir "$WORK/g21-drop-c" >"$WORK/g21-detach-wait.log" 2>&1; R21W=$?
P21C=$(cat "$D21C/up.pid" 2>/dev/null)
[ -n "$P21C" ] && kill "$P21C" 2>/dev/null
if [ "$A21" = 1 ] && [ "$W21" -ge 1 ] && [ "$PIDLINES" = 1 ] && [ "$PIDVAL" = "$P21" ] \
   && [ $R21D -ne 0 ] && [ $R21D -ne 124 ] && grep -q "exited during startup" "$WORK/g21-detach.log" \
   && ! grep -q "detached and serving" "$WORK/g21-detach.log" \
   && [ $R21W -eq 0 ] && grep -q "not connected yet" "$WORK/g21-detach-wait.log" \
   && ! grep -q "detached and serving" "$WORK/g21-detach-wait.log"; then
  ok "daemon waits for the network (alive after 6s, says so), up.pid is the pid alone, --detach exits $R21D on a dead daemon and does not claim a waiting one is serving"
else
  bad "daemon-network-wait"
  echo "  alive=$A21 waiting-lines=$W21 pidlines=$PIDLINES pid=$PIDVAL/$P21 detach-dead=$R21D detach-wait=$R21W"
  tail -n 5 "$WORK/g21-up.log" "$WORK/g21-detach.log" "$WORK/g21-detach-wait.log"
fi
lan_unlock
fi  # want 21

if want 22; then
say "22: exit codes from the blind automation run: usage is 2, an offline known device is 6, fast"
# Each of these exited 1 before. Usage (2): a missing local file for `send`
# (and its --json names the local file, not the peer), non-interactive `init`
# without --recovery-file/--yes, `add <name> --for <name>`, `setup
# --window-secs 0`, and `grant` with an unknown verb (checked before any
# state, so on any device). Offline (6): `send --to` a known device whose daemon is
# not running answers after the short offline wait, not the 60 s timeout.
D22="$WORK/g22-cfg"; rm -rf "$D22"; mkdir -p "$D22"
TUNLION_CONFIG_DIR="$D22" "$BIN" --server "$SERVER" send "$WORK/g22-no-such-file" --to nobody >"$WORK/g22-send.out" 2>"$WORK/g22-send.err"; R22S=$?
TUNLION_CONFIG_DIR="$D22" "$BIN" --server "$SERVER" send "$WORK/g22-no-such-file" --to nobody --json >"$WORK/g22-sendj.out" 2>"$WORK/g22-sendj.err"; R22SJ=$?
J22=$(python3 -c "
import json
v=json.load(open('$WORK/g22-sendj.out'))
e=v['error']
print('ok' if v['ok'] is False and e['code']=='usage' and e['exit']==2 and 'g22-no-such-file' in e['message'] and 'peer' not in e['message'].lower() else 'bad')
" 2>/dev/null)
D22I="$WORK/g22-init"; rm -rf "$D22I"
TUNLION_CONFIG_DIR="$D22I" "$BIN" setup --no-interactive --name g22 </dev/null >"$WORK/g22-init.log" 2>&1; R22I=$?
TUNLION_CONFIG_DIR="$D22" "$BIN" add g22a --for g22b </dev/null >"$WORK/g22-add.log" 2>&1; R22A=$?
TUNLION_CONFIG_DIR="$D22" "$BIN" setup --window-secs 0 >"$WORK/g22-setup.log" 2>&1; R22W=$?
TUNLION_CONFIG_DIR="$D22" "$BIN" grant g22peer nosuchcap >"$WORK/g22-grant.log" 2>&1; R22G=$?
# A known device that never comes online. The secret only names its channel.
printf pairings-by-key-1 > "$D22/devices.format"
printf '[{"label":"g22off","secret":"%s"}]' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$D22/devices.json"
T22=$(date +%s)
TUNLION_CONFIG_DIR="$D22" timeout 50 "$BIN" --server "$SERVER" send "$SMALL" --to g22off >"$WORK/g22-off.out" 2>"$WORK/g22-off.err"; R22O=$?
E22=$(( $(date +%s) - T22 ))
if [ $R22S -eq 2 ] && [ $R22SJ -eq 2 ] && [ "$J22" = ok ] \
   && [ $R22I -eq 2 ] && grep -q "non-interactive setup requires --yes and --phrase-out" "$WORK/g22-init.log" \
   && [ $R22A -eq 2 ] && grep -q "named the invitee twice" "$WORK/g22-add.log" \
   && [ $R22W -eq 2 ] && grep -q "window-secs must be greater than zero" "$WORK/g22-setup.log" \
   && [ $R22G -eq 2 ] && grep -q "unknown verb 'nosuchcap'" "$WORK/g22-grant.log" \
   && [ $R22O -eq 6 ] && grep -q "is offline" "$WORK/g22-off.err" && [ "$E22" -lt 40 ]; then
  ok "exit codes: send missing file / init / add twice / a bad setup argument / grant with an unknown verb are usage (2), send to an offline known device is 6 in ${E22}s"
else
  bad "exit-codes-blind-run"
  echo "  rc: send-missing=$R22S json=$R22SJ/$J22 init=$R22I add-twice=$R22A setup=$R22W grant=$R22G offline=$R22O in ${E22}s"
  tail -n 3 "$WORK/g22-send.err" "$WORK/g22-sendj.out" "$WORK/g22-init.log" "$WORK/g22-add.log" "$WORK/g22-setup.log" "$WORK/g22-grant.log" "$WORK/g22-off.err"
fi
fi  # want 22

if want T1; then
# ---------------------------------------------------------------- gate T1 ----
say "T1/T2: a source send cannot read is a fast local error (exit 2) and reaches no receiver; a FIFO or device never hangs"
# The blind run: a mode-000 file printed "ok", then blamed the network (exit 6,
# "re-run the same tunlion send to resume"), or stalled until killed, and left
# unread, unread.part and unread.part.meta on the receiver; an EMPTY mode-000
# file reported "ok unread 0 B" (exit 0); a FIFO and /dev/zero hung silently.
# A receiver waits in a room the whole time: it must receive nothing at all.
DT1="$WORK/gT1"; rm -rf "$DT1"; mkdir -p "$DT1/rx"
RT1="gT1room$$"
"$BIN" receive -y --dir "$DT1/rx" --room "$RT1" --server "$SERVER" >"$WORK/gT1-recv.log" 2>&1 &
RT1P=$!; pids+=($RT1P); sleep 3
echo secret >"$DT1/unread"; chmod 000 "$DT1/unread"
: >"$DT1/unread-empty"; chmod 000 "$DT1/unread-empty"
mkfifo "$DT1/fifo"
t1_run() {  # $1 = label, $2 = path; prints "rc seconds"
  local t0 rc
  t0=$(date +%s)
  timeout 30 "$BIN" send "$2" --room "$RT1" --server "$SERVER" >"$WORK/gT1-$1.out" 2>"$WORK/gT1-$1.err"; rc=$?
  echo "$rc $(( $(date +%s) - t0 ))"
}
read -r T1U T1US <<<"$(t1_run unread "$DT1/unread")"
read -r T1E T1ES <<<"$(t1_run empty "$DT1/unread-empty")"
read -r T1F T1FS <<<"$(t1_run fifo "$DT1/fifo")"
read -r T1Z T1ZS <<<"$(t1_run zero /dev/zero)"
sleep 2
T1RX=$(ls -A "$DT1/rx" | tr '\n' ' ')
kill_tree $RT1P
chmod 600 "$DT1/unread" "$DT1/unread-empty" 2>/dev/null
echo "  unreadable: rc=$T1U ${T1US}s; empty unreadable: rc=$T1E ${T1ES}s; fifo: rc=$T1F ${T1FS}s; /dev/zero: rc=$T1Z ${T1ZS}s; receiver holds: [$T1RX]"
if [ "$(id -u)" = 0 ]; then
  bad "unreadable-source: running as root, which can read a mode-000 file, so this gate cannot test it"
elif [ "$T1U" = 2 ] && [ "$T1E" = 2 ] && [ "$T1F" = 2 ] && [ "$T1Z" = 2 ] \
   && [ "$T1US" -le 5 ] && [ "$T1ES" -le 5 ] && [ "$T1FS" -le 5 ] && [ "$T1ZS" -le 5 ] \
   && grep -q "$DT1/unread'" "$WORK/gT1-unread.err" && grep -qi "permission denied" "$WORK/gT1-unread.err" \
   && grep -q "not a regular file" "$WORK/gT1-fifo.err" && grep -q "tunlion send -" "$WORK/gT1-fifo.err" \
   && grep -q "not a regular file" "$WORK/gT1-zero.err" \
   && ! grep -qh "^ok \|lost the receiving peer\|  ok " "$WORK"/gT1-*.err "$WORK"/gT1-*.out \
   && [ -z "$T1RX" ]; then
  ok "unreadable-source: mode-000 (and empty), FIFO and /dev/zero refused in seconds with exit 2 and the reason; the receiver got nothing"
else
  bad "unreadable-source"
  tail -n 2 "$WORK/gT1-unread.err" "$WORK/gT1-empty.err" "$WORK/gT1-fifo.err" "$WORK/gT1-zero.err" "$WORK/gT1-recv.log"
fi
fi  # want T1

if want T1b; then
# --------------------------------------------------------------- gate T1b ----
say "T1b: a source that stops being readable mid-transfer cancels it on both ends, exit 2, nothing left behind"
# The source is truncated while it is being sent (the read the sender does
# next returns end-of-file early). The sender must stop as a local problem,
# never retry or blame the peer, and the receiver must discard its partial.
DT1B="$WORK/gT1b"; rm -rf "$DT1B"; mkdir -p "$DT1B/rx"
cp "$BIG" "$DT1B/shrinks.bin"
RT1B="gT1broom$$"
"$BIN" receive -y --dir "$DT1B/rx" --room "$RT1B" --server "$SERVER" >"$WORK/gT1b-recv.log" 2>&1 &
RT1BP=$!; pids+=($RT1BP); sleep 3
TUNLION_TEST_TRANSFER_STALL_MS=10 \
  "$BIN" send "$DT1B/shrinks.bin" --room "$RT1B" --server "$SERVER" >"$WORK/gT1b-send.log" 2>&1 &
ST1B=$!; pids+=($ST1B)
for _ in $(seq 1 120); do
  sz=$(stat -c %s "$DT1B/rx/shrinks.bin.part" 2>/dev/null || echo 0)
  [ "$sz" -gt $((2 * 1024 * 1024)) ] && break
  sleep 0.5
done
T1BSZ=$(stat -c %s "$DT1B/rx/shrinks.bin.part" 2>/dev/null || echo 0)
truncate -s 1048576 "$DT1B/shrinks.bin"
T0=$(date +%s)
wait_for_exit $ST1B 60; RT1BS=$?
T1BT=$(( $(date +%s) - T0 ))
wait_for_exit $RT1BP 60; RT1BR=$?
T1BRX=$(ls -A "$DT1B/rx" | tr '\n' ' ')
echo "  part at truncation: $T1BSZ; sender rc=$RT1BS in ${T1BT}s; receiver rc=$RT1BR; receiver holds: [$T1BRX]"
if [ "$T1BSZ" -eq 0 ]; then
  bad "shrinking-source: nothing was received before the truncation, so nothing was mid-transfer"
elif [ $RT1BS -eq 2 ] && [ "$T1BT" -le 20 ] && grep -q "shorter than offered" "$WORK/gT1b-send.log" \
   && ! grep -q "lost the receiving peer" "$WORK/gT1b-send.log" \
   && [ $RT1BR -ne 0 ] && [ $RT1BR -ne 124 ] && grep -q "the sender cancelled" "$WORK/gT1b-recv.log" \
   && [ -z "$T1BRX" ]; then
  ok "shrinking-source: sender stopped in ${T1BT}s with exit 2, the receiver discarded its partial and said why"
else
  bad "shrinking-source"
  tail -n 3 "$WORK/gT1b-send.log" "$WORK/gT1b-recv.log"
fi
fi  # want T1b

if want T3; then
# ---------------------------------------------------------------- gate T3 ---
say "T3: receive -o - into a slow pipe streams in order, verified (no seek on a pipe)"
# Every `receive <code> -o - | reader` failed "Invalid seek (os error 29)": the
# stdout writer used positional writes, which a pipe refuses. The reader here
# is deliberately slow so the pipe fills and writes block.
D="$WORK/gT3"; mkdir -p "$D"
"$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/gT3-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/gT3-send.log") || { bad "stdout-pipe (no code minted)"; tail -n 3 "$WORK/gT3-send.log"; }
if [ -n "${W:-}" ]; then
  { timeout 120 "$BIN" receive "$W" -y -o - --server "$SERVER" 2>"$WORK/gT3-recv.log"; echo $? >"$WORK/gT3-recv.rc"; } \
    | python3 -c '
import sys, time
out = open(sys.argv[1], "wb")
while True:
    b = sys.stdin.buffer.read(65536)
    if not b:
        break
    out.write(b)
    time.sleep(0.05)
' "$D/out.bin"
  RCR=$(cat "$WORK/gT3-recv.rc" 2>/dev/null || echo missing)
  wait_for_exit $SP 60; RCS=$?
  if [ "$RCR" = 0 ] && [ $RCS -eq 0 ] && [ "$(hashof "$D/out.bin")" = "$H_SMALL" ] \
     && ! grep -qi "invalid seek\|could not save" "$WORK/gT3-recv.log" "$WORK/gT3-send.log"; then
    ok "stdout-pipe: -o - into a slow pipe is byte-exact, and the sender got a verified ack (exit 0 both)"
  else
    bad "stdout-pipe"
    echo "  receiver rc=$RCR sender rc=$RCS"
    tail -n 4 "$WORK/gT3-recv.log" "$WORK/gT3-send.log"
  fi
fi
fi  # want T3

if want T3b; then
# --------------------------------------------------------------- gate T3b ---
say "T3b: -o - stays byte-exact when the transfer moves to the direct path mid-stream"
# T3 failed about 1 run in 10 with out.bin 61440 bytes too long while both ends
# said "delivered + verified": the offer had been accepted on the first link,
# the path promote moved to direct, the sender re-offered the same transfer
# there, and `-o -` (which had no .part for the C23 duplicate guard to key on)
# opened a SECOND stdout sink. Both wrote; the second sink's own digest matched.
# Holding the direct path back makes that order the rule, not the exception:
# without the fix this failed 10 of 10 (2 of them with both ends exit 0).
# The receive also runs the way a supervisor that drops privileges runs it:
# from a directory it cannot write, with a stdout pipe it may write but not
# reopen (mode 0, as another user's 0600 pipe is to it). The sink reopened
# /dev/stdout and exited 4 with a bare "Permission denied (os error 13)" there
# (chaos corpus send-stdout-promote, 24 of 24). Root bypasses both modes, so
# this half only bites in an unprivileged run, which is how CI runs it.
D="$WORK/gT3b"; mkdir -p "$D" "$D/ro"; chmod 0555 "$D/ro"
TUNLION_TEST_DIRECT_DELAY_MS=1500 "$BIN" send "$SMALL" --word "$CODE_WORD" --server "$SERVER" >"$WORK/gT3b-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/gT3b-send.log") || { bad "stdout-promote (no code minted)"; tail -n 3 "$WORK/gT3b-send.log"; }
if [ -n "${W:-}" ]; then
  TUNLION_TEST_DIRECT_DELAY_MS=1500 python3 -c '
import os, subprocess, sys, time
out_path, rc_path, err_path, ro, argv = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
argv[0] = os.path.abspath(argv[0])
r, w = os.pipe()
os.fchmod(w, 0)
with open(err_path, "wb") as err:
    p = subprocess.Popen(["timeout", "120"] + argv, stdout=w, stderr=err, stdin=subprocess.DEVNULL, cwd=ro)
os.close(w)
with open(out_path, "wb") as out, os.fdopen(r, "rb") as src:
    while True:
        b = src.read(65536)
        if not b:
            break
        out.write(b)
        time.sleep(0.05)
open(rc_path, "w").write(str(p.wait()))
' "$D/out.bin" "$WORK/gT3b-recv.rc" "$WORK/gT3b-recv.log" "$D/ro" \
    "$BIN" receive "$W" -y -o - --server "$SERVER"
  RCR=$(cat "$WORK/gT3b-recv.rc" 2>/dev/null || echo missing)
  wait_for_exit $SP 60; RCS=$?
  if [ "$RCR" = 0 ] && [ $RCS -eq 0 ] && [ "$(hashof "$D/out.bin")" = "$H_SMALL" ]; then
    ok "stdout-promote: -o - across a mid-stream path promote is byte-exact and verified (exit 0 both)"
  else
    bad "stdout-promote"
    echo "  receiver rc=$RCR sender rc=$RCS, out.bin $(wc -c <"$D/out.bin") of $(wc -c <"$SMALL") bytes"
    tail -n 4 "$WORK/gT3b-recv.log" "$WORK/gT3b-send.log"
  fi
fi
fi  # want T3b

if want T4; then
# ---------------------------------------------------------------- gate T4 ---
say "T4: one-shot receiver whose sender is SIGKILLed mid-transfer gives up honestly and in bounded time"
# Was: ~96 s, then "lost the sender after 5 attempts; the partial is kept,
# re-run `tunlion receive <code>` to resume" (exit 1) for a code that had
# already burned, plus five "polite-role: legacy path" debug lines at the
# default verbosity. Now: the rejoin bound (25 s), exit 6 where the exit-code
# taxonomy exists, a message naming what was kept and the resume that works.
D="$WORK/gT4"; mkdir -p "$D"
TUNLION_TEST_TRANSFER_STALL_MS=10 \
  "$BIN" send "$BIG" --word "$CODE_WORD" --server "$SERVER" >"$WORK/gT4-send.log" 2>&1 &
SP=$!; pids+=($SP)
W=$(wait_code "$WORK/gT4-send.log") || { bad "sender-killed (no code minted)"; tail -n 3 "$WORK/gT4-send.log"; }
if [ -n "${W:-}" ]; then
  "$BIN" receive "$W" -y --dir "$D" --server "$SERVER" >"$WORK/gT4-recv.log" 2>&1 &
  R=$!; pids+=($R)
  for _ in $(seq 1 120); do
    sz=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
    [ "$sz" -gt $((4 * 1024 * 1024)) ] && break
    sleep 0.5
  done
  GT4SZ=$(stat -c %s "$D/big.bin.part" 2>/dev/null || echo 0)
  # The sender runs without a timeout wrapper, so SIGKILL reaches it.
  kill -9 $SP 2>/dev/null; wait $SP 2>/dev/null
  T0=$(date +%s)
  wait_for_exit $R 120; RCR=$?
  T1=$(date +%s)
  WANT_RC=nonzero
  grep -q "EXIT CODES" <<<"$("$BIN" --help 2>&1)" && WANT_RC=6
  if [ "$GT4SZ" -eq 0 ]; then
    bad "sender-killed: nothing was received before the kill, so nothing was mid-transfer"
  elif [ $RCR -eq 124 ] || [ $RCR -eq 0 ]; then
    bad "sender-killed: receiver exit $RCR (124 = still running after 120s)"; tail -n 4 "$WORK/gT4-recv.log"
  elif [ "$WANT_RC" = 6 ] && [ $RCR -ne 6 ]; then
    bad "sender-killed: receiver exited $RCR, not 6 (the sender is unreachable)"; tail -n 4 "$WORK/gT4-recv.log"
  elif [ $((T1 - T0)) -gt 60 ]; then
    bad "sender-killed: receiver took $((T1 - T0))s to give up (bound 60s)"; tail -n 4 "$WORK/gT4-recv.log"
  elif ! grep -q "unreachable" "$WORK/gT4-recv.log" || ! grep -q "big.bin.part (" "$WORK/gT4-recv.log" \
       || ! grep -q "new code" "$WORK/gT4-recv.log" || grep -q "receive <code>\` to resume" "$WORK/gT4-recv.log" \
       || [ ! -s "$D/big.bin.part" ]; then
    bad "sender-killed: the message is not the true one, or the partial it names is not there"; tail -n 4 "$WORK/gT4-recv.log"
  elif grep -q "polite-role" "$WORK/gT4-recv.log"; then
    bad "sender-killed: debug lines at the default verbosity"; grep -m2 "polite-role" "$WORK/gT4-recv.log"
  else
    ok "sender-killed: receiver gave up in $((T1 - T0))s, exit $RCR, named the kept partial and the resume that works"
  fi
fi
fi  # want T4

if want L2; then
# --------------------------------------------------------- L2 tunnel gates ---
# ssh / TCP over the data channel (docs/L2-tunnel-design.md). These run their
# OWN fixture backend on port 8097 (NOT this suite's 8077) and are OPT-IN:
# they are NOT part of the deterministic-core commit gate (single-stream scope;
# real sshd; longer-running). Run them standalone with `tests/l2-gates.sh`, or
# inline here with `L2_GATES=1 ./gates.sh`.
if [ "${L2_GATES:-0}" = "1" ]; then
  say "L2: ssh/TCP tunnel (port 8097 — delegates to l2-gates.sh)"
  if bash "$HERE/l2-gates.sh"; then
    ok "L2 tunnel gates (ssh round-trip, forward, half-close, cap/SSRF deny, teardown)"
  else
    bad "L2 tunnel gates"
  fi
fi
fi  # want L2

# ---------------------------------------------------------------- summary ---
printf '\n\033[1m%d passed, %d failed%s\033[0m\n' "$PASS" "$FAIL" "${FAILED_GATES:+ —$FAILED_GATES}"
echo "artifacts: $WORK"
[ $FAIL -eq 0 ]
