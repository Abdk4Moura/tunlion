#!/usr/bin/env bash
# Mixed-build gates: two daemons of DIFFERENT builds against each other.
#
#   TUNLION_BIN_A=/path/old/tunlion TUNLION_BIN_B=/path/new/tunlion \
#     bash cli/tests/mixed-build-gates.sh
#
# Device A runs build A, device B runs build B, every command on each side
# through that side's own binary (a dispatcher on PATH picks it by the config
# dir). Pairing, then exec and a file send, each must either WORK or be
# REFUSED BY VERSION in its own output, in the sentence that says so:
#   - pairing: "tunlion version without the current pairing key exchange"
#   - the WebRTC channel: "runs version N of the link key exchange"
#   - state: "written by a newer tunlion" / "written by an older release"
# The direct link's version refusal never passes a step: two builds of
# different link protocols refuse the direct path and link over WebRTC, so
# exec and send must still work.
# Anything else (a failure with another message, or a step that never ends)
# fails the gate: a silent hang between builds is the bug this exists for.
# Every step is bounded; a bound that runs out is a failure named "hang".
#
# CI: .github/workflows/mixed-builds.yml builds the PR head, the last release
# tag and the previous commit of the PR base, and runs this both ways.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
source "$HERE/lib/backend.sh"
source "$HERE/lib/wait_log.sh"

BIN_A="${TUNLION_BIN_A:?set TUNLION_BIN_A to build A}"
BIN_B="${TUNLION_BIN_B:?set TUNLION_BIN_B to build B}"
case "$BIN_A" in /*) ;; *) BIN_A="$(pwd)/$BIN_A" ;; esac
case "$BIN_B" in /*) ;; *) BIN_B="$(pwd)/$BIN_B" ;; esac
[ -x "$BIN_A" ] && [ -x "$BIN_B" ] || { echo "SETUP: both builds must be executable"; exit 2; }
PORT="${MIXED_PORT:-8197}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-mixed.XXXXXX")"
DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB"
export TUNLION_NONINTERACTIVE=1

# The one binary every fixture calls: build A for A's config dir, build B
# for anything else.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/tunlion" <<EOF
#!/bin/sh
case "\${TUNLION_CONFIG_DIR:-}" in
  "$DA"|"$DA"/*|"$DA".*) exec "$BIN_A" "\$@" ;;
  *) exec "$BIN_B" "\$@" ;;
esac
EOF
chmod +x "$WORK/bin/tunlion"
BIN="$WORK/bin/tunlion"
source "$HERE/lib/access.sh"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== mixed-build %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

echo "A: $("$BIN_A" --version 2>&1 | head -1)"
echo "B: $("$BIN_B" --version 2>&1 | head -1)"

pids=()
cleanup() {
  for d in "$DA" "$DB"; do env TUNLION_CONFIG_DIR="$d" timeout 20 "$BIN" down >/dev/null 2>&1; done
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
}
trap cleanup EXIT

backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
pids+=("$BACKEND_PID")
# The backend says when it listens (eventlet's "wsgi starting up on"); wait
# for that line, then ask it once.
wait_log "$WORK/backend.log" 1 "wsgi starting up on" 30
curl -fsS "$SERVER/api/health" >/dev/null || { echo "SETUP: no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

# The version refusals a step may end in, by what the step needs. The direct
# link's refusal is never one: two builds of different link protocols still
# link over WebRTC (the CHANGELOG says so), so exec and send must work
# unless the WebRTC channel itself refuses by version.
REFUSED_PAIRING='tunlion version without the current pairing key exchange|of the link key exchange|written by a newer tunlion|written by an older release'
REFUSED_LINK='of the link key exchange'

# verdict STEP RC ALLOWED OWN_LOG... [-- CONTEXT_LOG...]: PASS when rc is 0,
# or when the step's OWN output says a refusal ALLOWED for it; FAIL
# otherwise (rc 124/137: the step's bound ran out). The daemons' logs are
# context, shown on a failure, never read for the verdict: they say the
# direct link's refusal on every mixed run, whatever the step did.
verdict() {
  local step=$1 rc=$2 allowed=$3; shift 3
  local own=() ctx=() f
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do own+=("$1"); shift; done
  [ "${1:-}" = "--" ] && shift
  ctx=("$@")
  if [ "$rc" = 0 ]; then ok "$step"; return 0; fi
  local said
  said=$(cat "${own[@]}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
  if grep -qiE "$allowed" <<<"$said"; then
    ok "$step (refused by version: $(grep -oiE "$allowed" <<<"$said" | head -1))"
    return 1
  fi
  case "$rc" in 124|137) bad "$step: hang (no answer within its bound)" ;; *) bad "$step: failed (rc $rc) with no version refusal of its own" ;; esac
  for f in "${own[@]}" "${ctx[@]}"; do [ -f "$f" ] && { echo "-- $f --"; tail -n 15 "$f"; }; done
  return 1
}

say "pairing (A offers, B joins)"
access_pair "$DA" boxa "$DB" boxb >"$WORK/pair.log" 2>&1
verdict "pairing" $? "$REFUSED_PAIRING" "$WORK/pair.log" "$DA/pair-add.log" "$DB/pair-join.log" || {
  echo; echo "== mixed-build gates: $PASS passed, $FAIL failed (later steps need the pairing) =="
  [ "$FAIL" = 0 ]; exit
}

say "A becomes one of B's devices, granted shell (exec) and files"
timeout 300 bash -c "$(declare -f); $(declare -p BIN SERVER WORK 2>/dev/null); access_allow '$DB' '$DA' shell files" >"$WORK/allow.log" 2>&1
ALLOW=$?
verdict "enrol and grant" $ALLOW "$REFUSED_PAIRING" "$WORK/allow.log" "$WORK"/member-*.log || {
  echo; echo "== mixed-build gates: $PASS passed, $FAIL failed (exec and send need the grant) =="
  [ "$FAIL" = 0 ]; exit
}

say "daemons up"
access_daemon_up "$DB" boxb "$WORK/upB.log" || bad "daemon B did not start"
access_daemon_up "$DA" boxa "$WORK/upA.log" || bad "daemon A did not start"

say "exec A -> B"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" exec boxb -- /bin/echo mixed-exec-ok \
  >"$WORK/exec.out" 2>"$WORK/exec.err" </dev/null
rc=$?
if [ "$rc" = 0 ] && ! grep -q mixed-exec-ok "$WORK/exec.out"; then rc=1; echo "exec exited 0 without the output" >>"$WORK/exec.err"; fi
verdict "exec" $rc "$REFUSED_LINK" "$WORK/exec.out" "$WORK/exec.err" -- "$WORK/upA.log" "$WORK/upB.log"

say "file send A -> B"
head -c $((256 * 1024)) /dev/urandom >"$WORK/mixed.bin"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/mixed.bin" --to boxb \
  >"$WORK/send.log" 2>&1 </dev/null
rc=$?
if [ "$rc" = 0 ]; then
  got=$(find "$DB.drop" -name 'mixed.bin*' -type f 2>/dev/null | head -1)
  if [ -z "$got" ] || ! cmp -s "$got" "$WORK/mixed.bin"; then rc=1; echo "send exited 0 but the file did not land whole in $DB.drop" >>"$WORK/send.log"; fi
fi
verdict "send" $rc "$REFUSED_LINK" "$WORK/send.log" -- "$WORK/upA.log" "$WORK/upB.log"

echo
echo "== mixed-build gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )} =="
[ "$FAIL" = 0 ]
