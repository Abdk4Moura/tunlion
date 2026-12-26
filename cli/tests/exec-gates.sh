#!/usr/bin/env bash
# `tunlion exec` end-to-end gates. Standalone, hermetic, fixture port 8104 ONLY.
# Proves argv[] crosses EXACTLY (spaces/quotes/globs intact on both platforms by
# construction -- the vector is never joined, split, or re-parsed), stdout and
# stderr stay separate, exit codes surface, and real byte traffic works.
#
#   TUNLION_BIN=/path/to/tunlion ./exec-gates.sh
#
# Gates:
#   A  NEGATIVE no-grant -- acceptor serving, initiator NOT granted: refused,
#      nonzero, reason names the capability (exercises authorize_exec live).
#   AQ1-AQ4 ASKING -- a plain refusal files nothing and prints the command
#      that asks; --request files one (with its window), names it and the
#      approve command, waits; deny ends it (exit 4); a bare approve grants
#      the asked window and the waiting command runs.
#   B  SPACES -- an argument with spaces arrives as ONE argv element.
#   S  STATUS THROUGH EXEC -- `exec boxB -- tunlion status` sees boxB's daemon
#      (the served child keeps the daemon's TUNLION_CONFIG_DIR).
#   C  QUOTES -- single and double quotes inside one argument survive byte-exact.
#   D  GLOB LITERAL -- `*.log` arrives literally (proves no shell expansion).
#   E  STDERR SPLIT -- bytes written to each stream land on the right local
#      descriptor, exit code intact.
#   F  EXIT CODES -- remote `exit 3` surfaces as our rc=3.
#   G  SIGNAL DEATH -- remote kill -9 surfaces as 137 (unix only: no portable
#      Windows equivalent exists; the 128+signal MAPPING is unit-tested).
#   H  BULK BYTES -- 1 MiB through `cat` matches local sha256 (binary-safe bulk).
#   I  RSYNC-OVER-EXEC -- real rsync across the link (skipped cleanly when rsync
#      is absent on PATH). `rsync -e '<tunlion> exec'` appends
#      `boxb rsync --server ...`, which our trailing-argv shape takes directly --
#      itself an argv-exactness proof under a real workload.
#   J  NEGATIVE revoked -- grant revoked, same command refused again.
#   K  REVOKED MID-SESSION -- a live exec ends when the grant is revoked.
#      J and K are PENDING on batch-item revoke (lib/access.sh).
#   L  SHELL-USER -- a root acceptor with `--shell-user nobody` runs the exec
#      as nobody (unix; needs root or passwordless sudo, as CI runners have).
#   M  KILL -9 THE INITIATOR -- the remote process tree is gone within 20 s.
#   N  SIGTERM THE INITIATOR (timeout 5) -- rc 124, remote gone within 5 s.
#   O  CTRL-C -- forwarded as SIGINT, rc 130, remote tree gone.
#   P  | head -2 -- the remote producer is gone within 5 s of head exiting.
#   Q1 KILL -9 THE SERVING DAEMON -- its served command is gone within 5 s,
#      with no restart (Linux: parent-death signal).
#   Q2 ...and a restarted daemon ends the tree the dead one left, then holds
#      no record of it.
#   R  FORGET -- granted exec works, then after `devices forget` the same exec
#      is refused within seconds as an unrecognized device (exit 4), with no
#      "tunnel up" claim and no "serving is off" / grant advice.
#   W1 WARM -- a REAL second process (`up` on A) holds the link; a separate
#      `exec` rides it over the Unix control socket. stdout/stderr/exit exact,
#      and no "waiting" line on a pipe. W2 is the explicit cold fallback, W3
#      proves `-q` stays silent, W4 kills the daemon mid-exec and proves the
#      command is never replayed.
#
# PLATFORM NOTE, stated honestly: executed here on Linux. The wire property
# under test (array preserved, never re-parsed) is platform-independent code --
# no cfg branches touch the argv path -- but the test BINARIES differ per
# platform (/bin/echo vs cmd builtins). The ECHO/SH/CAT variables below are the
# single porting point; the kill-137 gate is uname-guarded to unix.
#
# Topology: side B = acceptor with an access store, side A = initiator, paired;
# boxa's authority on boxb is a grant in boxb's store (lib/access.sh).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8104
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-exec-gates.XXXXXX")"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== exec gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

# --- platform command mapping (the single porting point) ---
if uname -s | grep -qiE "mingw|msys|cygwin|windows"; then
    PLATFORM="windows"
    ECHO_BIN="cmd"; ECHO_PREFIX="/c echo"
    SH_BIN="cmd"; SH_C="/C"
    CAT_BIN="cmd"; CAT_PREFIX="/C type"
else
    PLATFORM="unix"
    ECHO_BIN="/bin/echo"; ECHO_PREFIX=""
    SH_BIN="/bin/sh"; SH_C="-c"
    CAT_BIN="/bin/cat"; CAT_PREFIX=""
fi

pids=()
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
}
trap cleanup EXIT

# --- own fixture backend on $PORT ---
for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
pids+=("$BACKEND_PID")
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }
[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }

DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB"
# Paired identities; what boxa may do on boxb is a grant in boxb's store.
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_root "$DB" || { echo "setup: access store on boxb failed"; exit 2; }
# boxa is enrolled in boxb's mesh (a member it knows), with no grant yet.
access_allow "$DB" "$DA" >"$WORK/enrol.log" 2>&1 || { echo "setup: enrolling boxa failed"; cat "$WORK/enrol.log"; exit 2; }

A_ENV=(env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa)

start_acceptor() { # [log file name, default up.log]
  local drop="$WORK/Bdrop"; mkdir -p "$drop"
  env TUNLION_L2=1 TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
    "$BIN" up --dir "$drop" --server "$SERVER" >"$WORK/${1:-up.log}" 2>&1 &
  pids+=($!)
  sleep 3
  start_initiator
}

# boxa is a member of boxb's mesh, not a paired peer: it reaches boxb over the
# link its own daemon holds, so its daemon runs (once) wherever it execs.
start_initiator() {
  access_daemon_up "$DA" boxa "$WORK/upA.log" || return 1
  [ -n "${ACCESS_DAEMON_PID:-}" ] && pids+=("$ACCESS_DAEMON_PID")
  access_link_up "$DA" "$DB"
}

# ===================================================================== GATE A ==
# NEGATIVE: serving acceptor, initiator with NO grant. Refused, nonzero, reason.
say A
start_acceptor
OUTA=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" SHOULD-NOT-RUN 2>"$WORK/A.err" </dev/null)
rcA=$?
echo "## (no-grant) rc=$rcA out='$OUTA'"
if [ "$rcA" != "0" ] \
   && ! echo "$OUTA" | grep -q "SHOULD-NOT-RUN" \
   && grep -qi "refused\|not granted\|no shell cap" "$WORK/A.err"; then
  ok "gateA: ungranted exec REFUSED (nonzero + reason)"
else
  echo "-- A.err --"; cat "$WORK/A.err"; tail -5 "$WORK/up.log"
  bad "gateA: ungranted exec NOT refused cleanly (rc=$rcA)"
fi

# =================================================================== GATE AQ ==
# ASKING FOR ACCESS. A refused exec files NOTHING on the acceptor unless the
# person asks (owner, 2026-12-01: "No silent requests"). Non-TTY: exit 4 with
# the exact command that asks. `--request [--for W]` asks, says which request
# is waiting and the command that answers it, and waits; a bare `requests
# approve <id>` on the acceptor grants the window asked for and the command
# then runs. A denial ends the wait with exit 4.
pending_from_a() { # count of pending asks from boxa on B
  python3 -c "
import json,sys
try: r=json.load(open(sys.argv[1]))
except Exception: r=[]
print(sum(1 for x in r if x.get('device')==sys.argv[2] and x.get('status')=='pending'))" "$DB/requests.json" "$(access_key "$DA")"
}
req_id_from_a() { # the newest pending ask id from boxa
  python3 -c "
import json,sys
r=[x for x in json.load(open(sys.argv[1])) if x.get('device')==sys.argv[2] and x.get('status')=='pending']
print(max(r,key=lambda x:x['id'])['id'] if r else '')" "$DB/requests.json" "$(access_key "$DA")" 2>/dev/null
}
say AQ1
OUTQ1=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" SHOULD-NOT-RUN 2>"$WORK/AQ1.err" </dev/null)
rcQ1=$?
cat "$WORK/AQ1.err"
if [ "$rcQ1" = "4" ] && [ "$(pending_from_a)" = "0" ] \
   && grep -q "same exec again with --request" "$WORK/AQ1.err" && grep -q "tunlion shell boxb --request" "$WORK/AQ1.err" \
   && ! grep -q SHOULD-NOT-RUN "$WORK/AQ1.err" \
   && ! grep -q "Request [0-9]* is waiting" "$WORK/AQ1.err"; then
  ok "gateAQ1: a plain refused exec (non-TTY) asks nothing, exits 4, and prints the command that asks"
else
  bad "gateAQ1: refused exec filed a request or did not name --request (rc=$rcQ1, pending=$(pending_from_a))"
fi

say AQ2
# Ask for 2h and give up after 4 s: the wording names the queued request and
# the command that answers it, never `tunlion grant`.
OUTQ2=$(TUNLION_ASK_WAIT_SECS=4 timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb --request --for 2h -- "$ECHO_BIN" SHOULD-NOT-RUN 2>"$WORK/AQ2.err" </dev/null)
rcQ2=$?
cat "$WORK/AQ2.err"
QID=$(req_id_from_a)
WANTS=$(python3 -c "
import json,sys
r=[x for x in json.load(open(sys.argv[1])) if x.get('id')==int(sys.argv[2] or 0)]
print(r[0].get('wants_secs') if r else '')" "$DB/requests.json" "$QID" 2>/dev/null)
if [ "$rcQ2" = "4" ] && [ -n "$QID" ] && [ "$WANTS" = "7200" ] \
   && grep -q "Request $QID is waiting on 'boxb'. On 'boxb':  tunlion requests approve $QID" "$WORK/AQ2.err" \
   && grep -q "has not answered request $QID" "$WORK/AQ2.err" \
   && ! grep -q "tunlion grant" "$WORK/AQ2.err"; then
  ok "gateAQ2: --request --for 2h filed request $QID for 2h, named it and its approve command, and timed out with exit 4"
else
  bad "gateAQ2: the asked request was not filed or not worded as queued (rc=$rcQ2 id='$QID' wants='$WANTS')"
fi

say AQ3
# Deny: the waiting asker hears it and exits 4.
( TUNLION_ASK_WAIT_SECS=60 timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb --request -- "$ECHO_BIN" SHOULD-NOT-RUN >"$WORK/AQ3.out" 2>"$WORK/AQ3.err" </dev/null; echo $? >"$WORK/AQ3.rc" ) &
QPID=$!
for _ in $(seq 1 40); do grep -q "is waiting on" "$WORK/AQ3.err" 2>/dev/null && break; sleep 0.5; done
QID3=$(req_id_from_a)
env TUNLION_CONFIG_DIR="$DB" "$BIN" requests deny "$QID3" >"$WORK/AQ3-deny.out" 2>&1
wait "$QPID"
cat "$WORK/AQ3.err"
if [ "$(cat "$WORK/AQ3.rc")" = "4" ] && grep -q "denied request $QID3" "$WORK/AQ3.err" && ! grep -q SHOULD-NOT-RUN "$WORK/AQ3.out"; then
  ok "gateAQ3: a denied ask ends the wait with exit 4 and says so"
else
  bad "gateAQ3: the deny did not reach the waiting asker (rc=$(cat "$WORK/AQ3.rc") id=$QID3)"
fi

say AQ4
# Approve with NO flags: the window asked for (1d here), and the command runs.
( TUNLION_ASK_WAIT_SECS=60 timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb --request --for 1d -- "$ECHO_BIN" ASKED-AND-RAN >"$WORK/AQ4.out" 2>"$WORK/AQ4.err" </dev/null; echo $? >"$WORK/AQ4.rc" ) &
QPID=$!
for _ in $(seq 1 40); do grep -q "is waiting on" "$WORK/AQ4.err" 2>/dev/null && break; sleep 0.5; done
QID4=$(req_id_from_a)
T4=$(date +%s)
env TUNLION_CONFIG_DIR="$DB" "$BIN" requests approve "$QID4" >"$WORK/AQ4-approve.out" 2>&1 </dev/null
rcA4=$?
wait "$QPID"
cat "$WORK/AQ4-approve.out" "$WORK/AQ4.err"
# The window is an engine grant on boxb (a member has no device record to hold
# a cap end): the shell grant with an end that counts now.
END4=$(env TUNLION_CONFIG_DIR="$DB" "$BIN" grants --json 2>/dev/null | python3 -c "
import json,sys
rows=[r for r in json.load(sys.stdin).get('grants',[]) if r.get('counts') and 'shell' in r.get('summary','') and r.get('until')]
print(max(r['until'] for r in rows) if rows else 'none')" 2>/dev/null)
if [ "$rcA4" = "0" ] && [ "$(cat "$WORK/AQ4.rc")" = "0" ] && grep -qx "ASKED-AND-RAN" "$WORK/AQ4.out" \
   && grep -q "1d, the window it asked for" "$WORK/AQ4-approve.out" \
   && [ "$END4" != none ] && [ "$END4" -ge $((T4 + 86400 - 10)) ] && [ "$END4" -le $((T4 + 86400 + 10)) ]; then
  ok "gateAQ4: bare approve granted the asked 1d window (ends $END4) and the waiting exec ran"
else
  bad "gateAQ4: bare approve or the waiting exec failed (approve rc=$rcA4 exec rc=$(cat "$WORK/AQ4.rc") end=$END4)"
fi

# =================================================================== grant ====
# An owner grant with no end, for the gates below (AQ4's approved window ends).
access_allow "$DB" "$DA" shell >"$WORK/grant.log" 2>&1 || { echo "## grant failed"; cat "$WORK/grant.log"; }

# ===================================================================== GATE B ==
# SPACES: one argv element with spaces arrives whole.
say B
OUTB=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" 'hello world' 2>"$WORK/B.err" </dev/null)
rcB=$?
echo "## (spaces) rc=$rcB out='$OUTB'"
if [ "$rcB" = "0" ] && [ "$OUTB" = "hello world" ]; then
  ok "gateB: spaced argument arrived as ONE argv element"
else
  echo "-- B.err --"; cat "$WORK/B.err"
  bad "gateB: spaces NOT preserved (rc=$rcB out='$OUTB')"
fi

# ===================================================================== GATE S ==
# STATUS THROUGH EXEC: `exec boxB -- tunlion status` reports boxB's OWN daemon
# as up. boxB runs with TUNLION_CONFIG_DIR, as any hermetic or relocated daemon
# does; the served child used to lose that variable and read the default
# config dir instead: "not running", or, on a box whose default config has a
# daemon of its own, that other daemon. So the pid must be boxB's. The exit
# code is not asserted: the hermetic boxB has no identity, which `status`
# reports as 9 whatever the daemon's state.
say S
BPID=$(head -1 "$DB/up.pid" 2>/dev/null | tr -d '[:space:]')
OUTS=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxB -- "$BIN" status 2>&1 </dev/null)
rcS=$?
echo "## (status via exec) rc=$rcS boxB pid=$BPID first='$(printf '%s' "$OUTS" | grep -m1 'up (pid\|not running')'"
if [ -n "$BPID" ] && printf '%s' "$OUTS" | grep -q "up (pid $BPID)" \
   && ! printf '%s' "$OUTS" | grep -qi "not running"; then
  ok "gateS: status run through exec sees the daemon that served it (pid $BPID)"
else
  echo "-- S out --"; printf '%s\n' "$OUTS"
  bad "gateS: status through exec did NOT see boxB's daemon pid=$BPID (rc=$rcS)"
fi

# ==================================================================== GATE X ==
# SESSION ENV: like an ssh login under pam_systemd, a served child of a uid
# with a live session (/run/user/<uid> its own, mode 0700; a `bus` socket its
# own) gets XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS for it, and a uid
# without one gets neither (never the daemon's own values). The expectation
# is computed from this host, so both shapes are asserted wherever it runs.
say X
XUID=$(id -u); XRUN="/run/user/$XUID"; WANT_XDG=""; WANT_BUS=""
if [ "$PLATFORM" = "unix" ] && [ "$(uname -s)" = "Linux" ] && [ -d "$XRUN" ] && [ ! -L "$XRUN" ] \
   && [ "$(stat -c '%u %a' "$XRUN")" = "$XUID 700" ]; then
  WANT_XDG="$XRUN"
  if [ -S "$XRUN/bus" ] && [ ! -L "$XRUN/bus" ] && [ "$(stat -c '%u' "$XRUN/bus")" = "$XUID" ]; then
    WANT_BUS="unix:path=$XRUN/bus"
  fi
fi
if [ "$PLATFORM" = "unix" ]; then
  OUTX=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- \
    "$SH_BIN" "$SH_C" 'printf "%s|%s" "$XDG_RUNTIME_DIR" "$DBUS_SESSION_BUS_ADDRESS"' 2>"$WORK/X.err" </dev/null)
  rcX=$?
  echo "## (session env) rc=$rcX out='$OUTX' want='$WANT_XDG|$WANT_BUS'"
  if [ "$rcX" = "0" ] && [ "$OUTX" = "$WANT_XDG|$WANT_BUS" ]; then
    ok "gateX: exec child got exactly its own uid's session env ('$OUTX')"
  else
    echo "-- X.err --"; cat "$WORK/X.err"
    bad "gateX: exec child session env wrong (rc=$rcX out='$OUTX' want='$WANT_XDG|$WANT_BUS')"
  fi
else
  echo "SKIP gateX: session runtime env is unix only (Windows is unit-tested)"
fi

# ===================================================================== GATE C ==
# QUOTES: single and double quotes inside one argument survive byte-exact.
say C
OUTC=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" 'say "hi" and '"'"'bye'"'" 2>"$WORK/C.err" </dev/null)
rcC=$?
echo "## (quotes) rc=$rcC out='$OUTC'"
if [ "$rcC" = "0" ] && [ "$OUTC" = 'say "hi" and '"'"'bye'"'" ]; then
  ok "gateC: quotes survived byte-exact (no shell re-parse)"
else
  echo "-- C.err --"; cat "$WORK/C.err"
  bad "gateC: quotes NOT preserved (rc=$rcC out='$OUTC')"
fi

# ===================================================================== GATE D ==
# GLOB LITERAL: `*.log` arrives literally -- proves no shell expansion.
say D
OUTD=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" '*.log' 2>"$WORK/D.err" </dev/null)
rcD=$?
echo "## (glob) rc=$rcD out='$OUTD'"
if [ "$rcD" = "0" ] && [ "$OUTD" = '*.log' ]; then
  ok "gateD: glob arrived literally (no shell expansion)"
else
  echo "-- D.err --"; cat "$WORK/D.err"
  bad "gateD: glob NOT literal (rc=$rcD out='$OUTD')"
fi

# ===================================================================== GATE E ==
# STDERR SPLIT: each stream lands on the right local descriptor.
say E
OUTE=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$SH_BIN" "$SH_C" 'echo out; echo err >&2' 2>"$WORK/E.err" </dev/null)
rcE=$?
echo "## (split) rc=$rcE out='$OUTE' err='$(cat "$WORK/E.err")'"
if [ "$rcE" = "0" ] && [ "$OUTE" = "out" ] && grep -qx "err" "$WORK/E.err"; then
  ok "gateE: stdout/stderr split correctly"
else
  echo "-- E.err --"; cat "$WORK/E.err"
  bad "gateE: streams NOT split (rc=$rcE out='$OUTE')"
fi

# ================================================================== GATE E2 ==
# STDIN ROUND-TRIP: bytes on our stdin reach the remote child's stdin and
# come back (the rsync gate's precondition, isolated -- every earlier gate
# uses empty stdin).
say E2
OUTE2=$(echo "STDIN-ROUNDTRIP-67890" | timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$CAT_BIN" 2>"$WORK/E2.err")
rcE2=$?
echo "## (stdin) rc=$rcE2 out='$OUTE2'"
if [ "$rcE2" = "0" ] && [ "$OUTE2" = "STDIN-ROUNDTRIP-67890" ]; then
  ok "gateE2: stdin bytes reached the remote child and returned"
else
  echo "-- E2.err --"; cat "$WORK/E2.err"
  bad "gateE2: stdin round-trip FAILED (rc=$rcE2 out='$OUTE2')"
fi

# ================================================================== GATE E3 ==
# EPIPE: a flooded stdin against an early-exiting child (`yes | head -1`)
# must end cleanly (output + rc 0), not hang: a write error to the dead
# child's stdin is treated as EOF and the loop still waits for its exit.
say E3
yes | timeout 20 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- head -n 1 >"$WORK/E3.out" 2>"$WORK/E3.err"
rcE3=${PIPESTATUS[1]}
OUTE3=$(cat "$WORK/E3.out")
echo "## (epipe) rc=$rcE3 out='$OUTE3'"
if [ "$rcE3" = "0" ] && [ "$OUTE3" = "y" ]; then
  ok "gateE3: flooded stdin vs early exit ended cleanly (output + rc 0)"
else
  echo "-- E3.err --"; cat "$WORK/E3.err"
  bad "gateE3: EPIPE case hung or mis-reported (rc=$rcE3 out='$OUTE3')"
fi

# ===================================================================== GATE F ==
# EXIT CODES: remote exit status becomes our exit code.
say F
timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$SH_BIN" "$SH_C" 'exit 3' 2>"$WORK/F.err" </dev/null
rcF=$?
echo "## (exit 3) rc=$rcF"
if [ "$rcF" = "3" ]; then
  ok "gateF: remote exit 3 surfaced as our rc=3"
else
  echo "-- F.err --"; cat "$WORK/F.err"
  bad "gateF: exit code NOT surfaced (rc=$rcF)"
fi

# ===================================================================== GATE G ==
# SIGNAL DEATH -> 137. Unix only: no portable Windows equivalent exists, and
# the 128+signal MAPPING itself is unit-tested (status_mapping_is_shell_convention).
say G
if [ "$PLATFORM" = "unix" ]; then
  timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$SH_BIN" "$SH_C" 'kill -9 $$' 2>"$WORK/G.err" </dev/null
  rcG=$?
  echo "## (kill -9) rc=$rcG"
  if [ "$rcG" = "137" ]; then
    ok "gateG: signal death surfaced as 137 (128+SIGKILL)"
  else
    echo "-- G.err --"; cat "$WORK/G.err"
    bad "gateG: signal death NOT 137 (rc=$rcG)"
  fi
else
  echo "SKIP gateG: signal-death has no portable Windows equivalent (mapping is unit-tested)"
fi

# ===================================================================== GATE H ==
# BULK BYTES: 1 MiB through `cat` matches local sha256 (binary-safe bulk).
say H
head -c 1048576 /dev/urandom > "$WORK/bulk.bin"
sha256sum "$WORK/bulk.bin" | awk '{print $1}' > "$WORK/bulk.want"
timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$CAT_BIN" "$WORK/bulk.bin" 2>"$WORK/H.err" </dev/null | sha256sum | awk '{print $1}' > "$WORK/bulk.got"
rcH=${PIPESTATUS[0]}
echo "## (bulk) rc=$rcH"
if [ "$rcH" = "0" ] && cmp -s "$WORK/bulk.want" "$WORK/bulk.got"; then
  ok "gateH: 1 MiB bulk bytes match sha256"
else
  echo "-- H.err --"; cat "$WORK/H.err"
  bad "gateH: bulk bytes MISMATCH (rc=$rcH)"
fi

# ===================================================================== GATE I ==
# RSYNC-OVER-EXEC: real rsync across the link; skipped cleanly without rsync.
say I
if command -v rsync >/dev/null 2>&1; then
  mkdir -p "$WORK/rsrc" "$WORK/rdest"
  echo "rsync-payload-$(date +%s)" > "$WORK/rsrc/payload.txt"
  timeout 60 ${A_ENV[@]} rsync -av -e "$BIN --server $SERVER exec" "$WORK/rsrc/" "boxb:$WORK/rdest/" >"$WORK/I.log" 2>&1
  rcI=$?
  echo "## (rsync) rc=$rcI"
  if [ "$rcI" = "0" ] && cmp -s "$WORK/rsrc/payload.txt" "$WORK/rdest/payload.txt"; then
    ok "gateI: rsync-over-exec transferred byte-identical"
  else
    echo "-- I.log --"; cat "$WORK/I.log"
    bad "gateI: rsync-over-exec FAILED (rc=$rcI)"
  fi
else
  echo "SKIP gateI: no rsync on PATH"
fi

# ============================================================ LIFETIME GATES ==
# A remote command never outlives its initiator. Before, `exec boxb -- sleep
# 300` killed locally (kill -9 OR a plain SIGTERM from `timeout`) left the
# sleep running as a child of boxb's daemon for the full five minutes, and a
# `seq` behind `| head -2` was still producing 19 s after head exited. Unix
# only: the gates find the remote processes with pgrep by their exact argv
# (both ends share this host, so the patterns are anchored at the program path
# and never match the initiator's own `tunlion exec ...` command line).
gone_within() { # <seconds> <pgrep -f pattern>...: 0 once none of them match
  local secs=$1; shift
  local end=$(( $(date +%s) + secs ))
  while :; do
    local alive=0
    for pat in "$@"; do pgrep -f -- "$pat" >/dev/null 2>&1 && alive=1; done
    [ "$alive" = 0 ] && return 0
    [ "$(date +%s)" -ge "$end" ] && return 1
    sleep 0.25
  done
}
started_within() { # <seconds> <pattern>: 0 once it matches
  local secs=$1 pat=$2
  local end=$(( $(date +%s) + secs ))
  until pgrep -f -- "$pat" >/dev/null 2>&1; do
    [ "$(date +%s)" -ge "$end" ] && return 1
    sleep 0.25
  done
}

# ===================================================================== GATE M ==
# KILL -9 THE INITIATOR: the remote TREE (a shell, a backgrounded child and a
# foreground child) is gone within 20 s. Nothing reaches the acceptor from a
# SIGKILLed process, so this is the heartbeat bound, and the backgrounded
# child proves the whole process group is ended, not only its leader.
say M
if [ "$PLATFORM" = "unix" ]; then
  "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- /bin/sh -c '/bin/sleep 3011 & /bin/sleep 3012; wait' \
    >/dev/null 2>"$WORK/M.err" </dev/null &
  MPid=$!
  if started_within 30 '^/bin/sleep 3012$'; then
    kill -9 "$MPid" 2>/dev/null; wait "$MPid" 2>/dev/null
    t0=$(date +%s)
    if gone_within 20 '^/bin/sleep 3011$' '^/bin/sleep 3012$'; then
      ok "gateM: kill -9 of the initiator ended the whole remote tree in $(( $(date +%s) - t0 ))s"
    else
      echo "-- M.err --"; cat "$WORK/M.err"; tail -15 "$WORK/up.log"
      pkill -f '^/bin/sleep 301[12]$' 2>/dev/null
      bad "gateM: the remote tree outlived a SIGKILLed initiator by 20s"
    fi
  else
    kill -9 "$MPid" 2>/dev/null
    echo "-- M.err --"; cat "$WORK/M.err"
    bad "gateM: the remote command never started"
  fi
else
  echo "SKIP gateM: the remote process check uses pgrep (unix)"
fi

# ===================================================================== GATE N ==
# SIGTERM THE INITIATOR (`timeout 5`, the tester's exact shape): rc 124, and the
# remote sleep is gone within 5 s, because the initiator forwards the signal
# and closes the session before it exits rather than waiting on a heartbeat.
say N
if [ "$PLATFORM" = "unix" ]; then
  timeout 5 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- /bin/sleep 3013 \
    >/dev/null 2>"$WORK/N.err" </dev/null
  rcN=$?
  t0=$(date +%s)
  if [ "$rcN" = "124" ] && gone_within 5 '^/bin/sleep 3013$'; then
    ok "gateN: SIGTERM to the initiator ended the remote command in $(( $(date +%s) - t0 ))s (rc=$rcN)"
  else
    echo "-- N.err --"; cat "$WORK/N.err"; tail -15 "$WORK/up.log"
    pkill -f '^/bin/sleep 3013$' 2>/dev/null
    bad "gateN: the remote command outlived a SIGTERMed initiator (rc=$rcN)"
  fi
else
  echo "SKIP gateN: the remote process check uses pgrep (unix)"
fi

# ===================================================================== GATE O ==
# CTRL-C: SIGINT to the initiator reaches the remote command as SIGINT (a
# trap there sees it), the initiator exits 130, and nothing is left running.
say O
if [ "$PLATFORM" = "unix" ]; then
  MARK="$WORK/O.int"
  "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- /bin/sh -c \
    "trap 'echo INT > $MARK; exit 130' INT; /bin/sleep 3014 & wait" \
    >/dev/null 2>"$WORK/O.err" </dev/null &
  OPid=$!
  if started_within 30 '^/bin/sleep 3014$'; then
    sleep 1
    kill -INT "$OPid" 2>/dev/null
    wait "$OPid"; rcO=$?
    gone_within 5 '^/bin/sleep 3014$'; goneO=$?
    if [ "$rcO" = "130" ] && [ "$goneO" = "0" ] && [ -s "$MARK" ]; then
      ok "gateO: Ctrl-C was forwarded as SIGINT, rc=130, remote tree gone"
    else
      echo "-- O.err --"; cat "$WORK/O.err"; tail -15 "$WORK/up.log"
      pkill -f '^/bin/sleep 3014$' 2>/dev/null
      bad "gateO: Ctrl-C not forwarded (rc=$rcO gone=$goneO trap=$( [ -s "$MARK" ] && echo yes || echo no))"
    fi
  else
    kill -9 "$OPid" 2>/dev/null
    echo "-- O.err --"; cat "$WORK/O.err"
    bad "gateO: the remote command never started"
  fi
else
  echo "SKIP gateO: the remote process check uses pgrep (unix)"
fi

# ===================================================================== GATE P ==
# A CLOSED LOCAL STDOUT: `exec ... | head -2` prints two lines, and the remote
# producer is gone within 5 s of head exiting (EPIPE semantics over the link),
# not still counting toward ten million.
say P
if [ "$PLATFORM" = "unix" ] && command -v seq >/dev/null 2>&1; then
  SEQ=$(command -v seq)
  OUTP=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$SEQ" 1 99999917 2>"$WORK/P.err" </dev/null | head -2)
  t0=$(date +%s)
  if [ "$OUTP" = "$(printf '1\n2')" ] && gone_within 5 "^$SEQ 1 99999917\$"; then
    ok "gateP: | head -2 printed two lines and the remote producer was gone in $(( $(date +%s) - t0 ))s"
  else
    echo "-- P.err --"; cat "$WORK/P.err"; tail -15 "$WORK/up.log"
    pkill -f "^$SEQ 1 99999917\$" 2>/dev/null
    bad "gateP: the remote producer outlived a closed local stdout (out='$OUTP')"
  fi
else
  echo "SKIP gateP: needs unix and seq"
fi

# ===================================================================== GATE J ==
# NEGATIVE revoked: same command refused again after revoke.
say J
access_pending_arm "gateJ: revoked exec REFUSED (nonzero + reason)"

# ===================================================================== GATE K ==
# REVOKED MID-SESSION: a long exec dies (nonzero + revoked reason) when the
# shell grant is revoked underneath it.
say K
access_pending_arm "gateK: mid-session revoke ended the exec (nonzero + reason)"

# ===================================================================== GATE Q ==
# KILL -9 THE SERVING DAEMON: nothing it served outlives it. Found by the blind
# acceptance run: `exec alpha -- sleep 304`, then `kill -9` of alpha's daemon,
# left the sleep running with PPID 1, and it survived a fresh `up`. Two shapes
# at once. Q1, a lone command (the reported one): gone within 5 s of the kill,
# with no restart (the kernel's parent-death signal, Linux). Q2, a tree whose
# leader forked: the leader is gone with Q1, and the children it left are
# ended by the NEXT daemon at its start, which also finds nothing left over
# afterwards (the served-groups record is cleared).
say Q
if [ "$PLATFORM" = "unix" ] && [ "$(uname -s)" = "Linux" ]; then
  "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- /bin/sleep 3017 \
    >/dev/null 2>"$WORK/Q1.err" </dev/null &
  Q1Pid=$!
  "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- /bin/sh -c '/bin/sleep 3018 & /bin/sleep 3019; wait' \
    >/dev/null 2>"$WORK/Q2.err" </dev/null &
  Q2Pid=$!
  if started_within 30 '^/bin/sleep 3017$' && started_within 30 '^/bin/sleep 3019$'; then
    DPID=$(cat "$DB/up.pid" 2>/dev/null)
    GROUPS_BEFORE=$(wc -l <"$DB/exec.groups" 2>/dev/null || echo 0)
    kill -9 "$DPID" 2>/dev/null
    # The daemon is this shell's child (start_acceptor): reap it, or it stays a
    # zombie that kill -0 still finds, and the restart below meets "a daemon
    # is running but is not responding" instead of the leftovers it must end.
    wait "$DPID" 2>/dev/null
    t0=$(date +%s)
    gone_within 5 '^/bin/sleep 3017$'; goneQ1=$?
    gone_within 5 "^/bin/sh -c /bin/sleep 3018 & /bin/sleep 3019; wait\$"; goneLeader=$?
    echo "## (kill -9 daemon pid=$DPID) recorded groups=$GROUPS_BEFORE lone gone=$goneQ1 leader gone=$goneLeader after $(( $(date +%s) - t0 ))s"
    if [ "$goneQ1" = "0" ] && [ "$goneLeader" = "0" ] && [ "$GROUPS_BEFORE" -ge 2 ]; then
      ok "gateQ1: kill -9 of the serving daemon ended its served command in $(( $(date +%s) - t0 ))s, no restart"
    else
      ps -eo pid,ppid,pgid,args | grep -E '/bin/sleep 301[789]|sleep 3018' | grep -v grep
      bad "gateQ1: a served command outlived the SIGKILLed daemon (lone gone=$goneQ1 leader gone=$goneLeader groups=$GROUPS_BEFORE)"
    fi
    kill -9 "$Q1Pid" "$Q2Pid" 2>/dev/null; wait "$Q1Pid" "$Q2Pid" 2>/dev/null
    start_acceptor up-Q.log
    t1=$(date +%s)
    gone_within 10 '^/bin/sleep 3018$' '^/bin/sleep 3019$'; goneQ2=$?
    if [ "$goneQ2" = "0" ] && [ ! -e "$DB/exec.groups" ] \
       && grep -q "remote command(s) a previous daemon left running" "$WORK/up-Q.log"; then
      ok "gateQ2: the restarted daemon ended the dead daemon's leftover tree and holds no record after"
    else
      ps -eo pid,ppid,pgid,args | grep -E '/bin/sleep 301[89]' | grep -v grep
      echo "-- up-Q.log --"; head -20 "$WORK/up-Q.log"; ls -la "$DB/exec.groups" 2>/dev/null
      bad "gateQ2: leftovers survived the restart (gone=$goneQ2 record=$([ -e "$DB/exec.groups" ] && echo kept || echo cleared))"
    fi
    pkill -f '^/bin/sleep 301[789]$' 2>/dev/null
  else
    kill -9 "$Q1Pid" "$Q2Pid" 2>/dev/null
    echo "-- Q1.err --"; cat "$WORK/Q1.err"; echo "-- Q2.err --"; cat "$WORK/Q2.err"
    bad "gateQ1: the remote commands never started"
    bad "gateQ2: the remote commands never started"
  fi
else
  echo "SKIP gateQ1/Q2: the parent-death signal and /proc process checks are Linux"
fi

# ================================================================ GATE W1-W6 ==
# WARM REUSE, as a REAL two-process path: an `up` daemon on A holds the link,
# and a separate `exec` process rides it over the Unix control socket. These
# gates assert the promises that make the fast path safe:
#   W1  warm: stdout/stderr/exit byte-exact, and no "waiting" line on a pipe.
#   W2  explicit cold fallback (TUNLION_NO_WARM_REUSE=1) stays exact.
#   W3  `-q`: no transient status leaks into a successful run's stderr.
#   W5  a FROZEN serving daemon (SIGSTOP) pauses the exec, which carries on
#       after SIGCONT (owner decision 1: a frozen daemon is running)
#       bound and never replays.
#   W4  killing the local daemon mid-exec NEVER replays the command.
#   W6  on a real PTY: the 300ms wait line appears late and is erased before
#       the final error.
say W1-W6
A_DROP="$WORK/Adrop"; mkdir -p "$A_DROP"
start_initiator
# Wait for the control socket to answer, then for warm-hold to actually hold
# the link (the debug line names the peer).
warm_ready=0
for _ in $(seq 1 40); do
  if env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" status --json >/dev/null 2>&1 \
     && grep -qE "warm-hold: (established connection to|skip) 'boxb'" "$WORK/upA.log"; then
    warm_ready=1; break
  fi
  sleep 0.5
done
if [ "$warm_ready" != "1" ]; then
  echo "-- upA.log --"; tail -20 "$WORK/upA.log"
fi
CMD_W=(/bin/sh -c 'printf out; printf err >&2; exit 7')
# Portable milliseconds (BSD date has no %N).
now_ms() { "$PYV" -c 'import time; print(int(time.time()*1000))'; }
t0=$(now_ms)
OUTW=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v exec boxb -- "${CMD_W[@]}" 2>"$WORK/W.err" </dev/null)
rcW=$?
elW=$(( $(now_ms) - t0 ))
echo "## (warm) rc=$rcW out='$OUTW' ${elW}ms"
if [ "$rcW" = "7" ] && [ "$OUTW" = "out" ] \
   && grep -qx "err" "$WORK/W.err" \
   && grep -q "riding the local daemon's warm link" "$WORK/W.err" \
   && ! grep -q "waiting for known device" "$WORK/W.err"; then
  ok "gateW1: warm exec rode the daemon link (${elW}ms), stdout/stderr/rc exact, no wait line on a pipe"
else
  echo "-- W.err --"; cat "$WORK/W.err"; echo "-- upA.log --"; tail -20 "$WORK/upA.log"
  bad "gateW1: warm exec did not ride the link byte-exactly (rc=$rcW out='$OUTW')"
fi

# A member has no cold dial: with its daemon's link not used, the exec is
# refused at once, with the reason (the daemon holds the only link), and
# nothing hangs or runs.
t0=$(now_ms)
OUTC=$(TUNLION_NO_WARM_REUSE=1 timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v exec boxb -- "$ECHO_BIN" SHOULD-NOT-RUN 2>"$WORK/Wcold.err" </dev/null)
rcC=$?
elC=$(( $(now_ms) - t0 ))
echo "## (no daemon link) rc=$rcC out='$OUTC' ${elC}ms"
if [ "$rcC" != "0" ] && [ "$rcC" != "124" ] && [ "$elC" -lt 15000 ] \
   && ! echo "$OUTC" | grep -q "SHOULD-NOT-RUN" \
   && grep -q "the daemon holds none now\|link this device's daemon holds" "$WORK/Wcold.err"; then
  ok "gateW2: a member with no daemon link is refused at once (${elC}ms), saying its daemon holds the only link, nothing ran"
else
  echo "-- Wcold.err --"; cat "$WORK/Wcold.err"
  bad "gateW2: a member with no daemon link was not refused with the reason (rc=$rcC out='$OUTC' ${elC}ms)"
fi
echo "## measured: warm=${elW}ms refused=${elC}ms"

OUTQ=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" -q exec boxb -- "${CMD_W[@]}" 2>"$WORK/Wq.err" </dev/null)
rcQ=$?
echo "## (-q) rc=$rcQ out='$OUTQ' stderr_bytes=$(wc -c <"$WORK/Wq.err")"
# The command's own stderr ("err") is expected; the assertion is that no
# TUNLION status/debug line joined it under -q.
if [ "$rcQ" = "7" ] && [ "$OUTQ" = "out" ] \
   && [ "$(cat "$WORK/Wq.err")" = "err" ] \
   && ! grep -q "waiting for known device\|riding the local daemon\|still reaching" "$WORK/Wq.err"; then
  ok "gateW3: -q printed no status on a successful warm exec, stdout/rc exact"
else
  echo "-- Wq.err --"; cat "$WORK/Wq.err"
  bad "gateW3: -q leaked status or changed the result (rc=$rcQ out='$OUTQ')"
fi

# W5: the SERVING peer's daemon freezes (SIGSTOP) while the link stays alive.
# Owner decision 1 (2026-12-26): a frozen daemon is a running one, so the
# session is paused, never ended: the exec keeps waiting through the freeze,
# nothing is lost or replayed, and it carries on when the daemon is
# continued (SIGCONT). It ended at the 12 s silence on the link model.
say W5
( timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- \
    /bin/sh -c 'echo START; sleep 20; echo DONE' >"$WORK/W5.out" 2>"$WORK/W5.err" </dev/null
  echo $? >"$WORK/W5.rc" ) &
W5P=$!
timeout 15 bash -c "until grep -q START '$WORK/W5.out' 2>/dev/null; do sleep 0.2; done" # allowance: time (polling the exec's output for its first line, bounded at 15 s)
BDPID=$(cat "$DB/up.pid" 2>/dev/null || true)
t0=$(now_ms)
[ -n "$BDPID" ] && kill -STOP "$BDPID" 2>/dev/null
# The freeze lasts 15 s, past the old 12 s bound; the exec must still run.
sleep 15 # allowance: time (the freeze lasting is the subject)
ended_frozen=no; [ -f "$WORK/W5.rc" ] && ended_frozen=yes
[ -n "$BDPID" ] && kill -CONT "$BDPID" 2>/dev/null
wait "$W5P" 2>/dev/null
took=$(( $(now_ms) - t0 ))
rc5=$(cat "$WORK/W5.rc" 2>/dev/null || echo missing)
echo "## (peer frozen 15 s pid=$BDPID) rc=$rc5 ${took}ms ended-while-frozen=$ended_frozen out='$(cat "$WORK/W5.out" | tr '\n' ' ')'"
if [ -n "$BDPID" ] && [ "$ended_frozen" = no ] && [ "$rc5" = "0" ] \
   && [ "$(grep -c START "$WORK/W5.out")" = 1 ] && [ "$(grep -c DONE "$WORK/W5.out")" = 1 ]; then
  ok "gateW5: a frozen serving daemon paused the exec for 15 s, which carried on after SIGCONT (rc=0, START and DONE once each)"
else
  echo "-- W5.err --"; cat "$WORK/W5.err"
  bad "gateW5: a frozen serving daemon ended or broke the exec (rc=$rc5, ended while frozen: $ended_frozen, ${took}ms)"
fi

# No replay: a warm command's stdout starts, then the DAEMON dies. The remote
# tree is ended by link death; a cold replay would run the whole command again
# and eventually print DONE. It must never do that.
# Precondition: the exec must actually ride warm. W5's freeze outlasts the
# heartbeat Down deadline, so the link was retired and is still redialling
# here; a warm miss at this point is the client's designed-safe cold
# fallback (the daemon never accepted the exec), which completes rc=0
# without ever testing daemon death mid-exec. Probe with a trivial command
# until one truly rides warm before starting the timed command.
# The daemon redials the retired link; block on the event that it holds a
# direct link again, then probe once that the exec rides it.
access_link_up "$DA" "$DB" || echo "## the link to boxb is not back"
timeout 10 "${A_ENV[@]}" "$BIN" --server "$SERVER" -v exec boxb -- /bin/true >/dev/null 2>"$WORK/W4probe.err"
grep -q "riding the local daemon's warm link" "$WORK/W4probe.err" || echo "## the probe did not ride warm"
( timeout 25 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- \
    /bin/sh -c 'echo START; sleep 8; echo DONE' >"$WORK/WK.out" 2>"$WORK/WK.err" </dev/null
  echo $? >"$WORK/WK.rc" ) &
CPID=$!
# Mid-exec means after the command's first output: the kill waits for START
# (the read returns on the byte, lib/ceremony.sh), not a fixed 2 s that a
# loaded box can spend before the command has even started.
started=0; _ceremony_wait "$WORK/WK.out" "START" 20 && started=1
APID=$(cat "$DA/up.pid" 2>/dev/null || true)
kill -9 "$APID" 2>/dev/null
wait "$CPID" 2>/dev/null
rcK=$(cat "$WORK/WK.rc" 2>/dev/null || echo missing)
echo "## (daemon killed mid-exec pid=$APID, started=$started) rc=$rcK out='$(cat "$WORK/WK.out")'"
if [ "$started" != 1 ]; then
  echo "-- WK.err --"; cat "$WORK/WK.err"
  bad "gateW4: the warm exec never printed START, so daemon death mid-exec was not exercised (rc=$rcK)"
elif [ "$rcK" != "0" ] && grep -q START "$WORK/WK.out" && ! grep -q DONE "$WORK/WK.out"; then
  ok "gateW4: daemon death mid-exec failed loudly and the command was never replayed (rc=$rcK)"
else
  echo "-- WK.err --"; cat "$WORK/WK.err"
  bad "gateW4: a dead warm link replays or silently succeeds (rc=$rcK out='$(cat "$WORK/WK.out")')"
fi


# W6: the UX line itself, on a REAL PTY. A known-but-offline device makes the
# cold establish slow enough to cross the 300 ms delay. Assert the wait line
# appears only after the delay, and that a clear (\r ESC[2K) lands before the
# final error, so the transient never sits under the command's output.
say W6
if [ "$PLATFORM" != "unix" ]; then
  echo "SKIP gateW6: PTY timing is unix only"
else
  "$PYV" - "$DA/devices.json" <<'PY'
import json, secrets, sys
p = sys.argv[1]
d = json.load(open(p))
# A pairing record as the product writes one: label, device key, secret. A
# record with the retired "name" field is no record at all, so the exec
# failed at name lookup (exit 3) and never waited.
d.append({"label": "ghost", "deviceKey": secrets.token_hex(32), "secret": secrets.token_hex(32)})
json.dump(d, open(p, "w"))
PY
  "$PYV" - "$BIN" "$DA" "$SERVER" >"$WORK/W6.txt" <<'PY'
import os, pty, select, subprocess, sys, time, json
bin, cfg, server = sys.argv[1:4]
master, slave = pty.openpty()
env = os.environ.copy()
env.update(TUNLION_CONFIG_DIR=cfg, TUNLION_NAME="boxa", TERM="xterm", NO_COLOR="1")
t0 = time.time()
p = subprocess.Popen([bin, "--server", server, "exec", "ghost", "--", "/bin/true"],
                     stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
os.close(slave)
buf = b""
first = None
deadline = t0 + 30
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            chunk = b""
        if chunk:
            buf += chunk
            if first is None and b"waiting for known device" in buf:
                first = time.time() - t0
            continue
    if p.poll() is not None:
        # Drain anything the child wrote just before exiting.
        for _ in range(20):
            r, _, _ = select.select([master], [], [], 0.01)
            if not r:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                break
            buf += chunk
        break
if p.poll() is None:
    p.kill()
rc = p.wait()
os.close(master)
wait_at = buf.find(b"waiting for known device")
err_at = buf.find(b"did not answer")
if err_at < 0:
    err_at = buf.find(b"Error:")
cleared = 0
if wait_at >= 0 and err_at > wait_at:
    cleared = 1 if b"\r\x1b[2K" in buf[wait_at:err_at] else 0
print("rc=%d" % rc)
print("first_ms=%d" % int(first * 1000) if first is not None else "first_ms=-1")
print("has_wait=%d" % (1 if wait_at >= 0 else 0))
print("has_error=%d" % (1 if err_at >= 0 else 0))
print("cleared=%d" % cleared)
PY
  W6_RC=$(sed -n 's/^rc=//p' "$WORK/W6.txt")
  W6_FIRST=$(sed -n 's/^first_ms=//p' "$WORK/W6.txt")
  W6_WAIT=$(sed -n 's/^has_wait=//p' "$WORK/W6.txt")
  W6_ERR=$(sed -n 's/^has_error=//p' "$WORK/W6.txt")
  W6_CLEAR=$(sed -n 's/^cleared=//p' "$WORK/W6.txt")
  echo "## (pty) rc=$W6_RC first_ms=$W6_FIRST wait=$W6_WAIT error=$W6_ERR cleared_before_error=$W6_CLEAR"
  if [ "$W6_RC" = "6" ] && [ "$W6_WAIT" = "1" ] && [ "$W6_ERR" = "1" ] \
     && [ "$W6_CLEAR" = "1" ] && [ "$W6_FIRST" -ge 250 ] && [ "$W6_FIRST" -le 2000 ]; then
    ok "gateW6: 300ms deferred wait line appeared at ${W6_FIRST}ms on a PTY and was cleared before the error"
  else
    echo "-- W6.txt --"; cat "$WORK/W6.txt"
    bad "gateW6: deferred wait line timing/erase was not observed on a PTY"
  fi
fi

# Forget runs after warm controls: restoring devices.json does not undo the
# live daemon's revocation state, and must not reauthorize a forgotten secret.
# ===================================================================== GATE L ==
# --shell-user REACHES EXEC: a ROOT acceptor started with `--shell-user nobody`
# must run `exec -- id -un` as nobody. Before the fix exec ignored the flag and
# spawned as the daemon user (root), while help and the security doc promised
# the drop. Unix only (Windows refuses exec under --shell-user instead; that
# decision is unit-tested). Needs root: on a box with neither root nor
# passwordless sudo the gate is skipped, and CI's count assertion catches that.
# The root daemon gets its OWN config dir (root-owned files would break the
# other gates' dir) and an isolated HOME, so it writes nothing of the runner's.
say L
if [ "$PLATFORM" != "unix" ]; then
  echo "SKIP gateL: --shell-user exec drop is unix only (refusal is unit-tested)"
elif [ "$(id -u)" != "0" ] && ! sudo -n true 2>/dev/null; then
  echo "SKIP gateL: needs root or passwordless sudo"
else
  if [ "$(id -u)" = "0" ]; then AS_ROOT=(); else AS_ROOT=(sudo -n); fi
  # Stop the unprivileged acceptor so only the root one answers as boxb (the
  # backend in $pids keeps running; the acceptor is matched by its drop dir).
  for p in $(pgrep -f -- "--dir $WORK/Bdrop" 2>/dev/null); do kill "$p" 2>/dev/null; done
  sleep 2
  DR="$WORK/Broot"; RHOME="$WORK/Broot-home"; RDROP="$WORK/Broot-drop"
  mkdir -p "$DR" "$RHOME" "$RDROP"
  # boxb's identity, pairing and access store (with boxa's grant), not its
  # runtime files.
  cp -a "$DB/." "$DR/"
  rm -f "$DR/up.pid" "$DR"/*.sock "$DR/exec.groups"
  "${AS_ROOT[@]}" env HOME="$RHOME" XDG_CONFIG_HOME="$RHOME/.config" TUNLION_L2=1 \
    TUNLION_CONFIG_DIR="$DR" TUNLION_NAME=boxb \
    "$BIN" up --dir "$RDROP" --server "$SERVER" --shell-user nobody >"$WORK/upL.log" 2>&1 &
  sleep 4
  # W4 killed boxa's daemon, and a member reaches boxb only over the link its
  # own daemon holds: bring it up and wait for its link to the root acceptor.
  start_initiator || echo "## boxa holds no link to the root acceptor"
  OUTL=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- id -un 2>"$WORK/L.err" </dev/null)
  rcL=$?
  echo "## (--shell-user nobody) rc=$rcL out='$OUTL'"
  if [ "$rcL" = "0" ] && [ "$OUTL" = "nobody" ]; then
    ok "gateL: exec under --shell-user nobody ran as nobody"
  else
    echo "-- L.err --"; cat "$WORK/L.err"; echo "-- upL.log --"; tail -20 "$WORK/upL.log"
    bad "gateL: exec did NOT run as the --shell-user account (rc=$rcL out='$OUTL')"
  fi
  OUTLENV=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- \
    /bin/sh -c 'printf "%s|%s|%s|%s" "$HOME" "$USER" "$SHELL" "$XDG_CONFIG_HOME"' \
    2>"$WORK/L-env.err" </dev/null)
  rcLENV=$?
  echo "## (--shell-user nobody env) rc=$rcLENV out='$OUTLENV'"
  if [ "$rcLENV" = "0" ] && [[ "$OUTLENV" == *"|nobody|"* ]] \
     && [[ "$OUTLENV" != "$RHOME"* && "$OUTLENV" != *"|$RHOME/"* ]]; then
    ok "gateL: --shell-user env named nobody and did not use the daemon HOME/XDG"
  else
    echo "-- L-env.err --"; cat "$WORK/L-env.err"; echo "-- upL.log --"; tail -20 "$WORK/upL.log"
    bad "gateL: --shell-user env leaked the daemon profile (rc=$rcLENV out='$OUTLENV')"
  fi
  # The daemon is root's: stop it as root. Matched by its unique drop dir.
  for p in $(pgrep -f -- "--dir $RDROP" 2>/dev/null); do "${AS_ROOT[@]}" kill "$p" 2>/dev/null; done
  sleep 1
  "${AS_ROOT[@]}" chown -R "$(id -u):$(id -g)" "$DR" "$RHOME" "$RDROP" 2>/dev/null
  # L stopped the unprivileged acceptor; R needs boxb serving again.
  start_acceptor up-after-L.log
fi

# ===================================================================== GATE R ==
# REMOVED: boxb's owner removes boxa (a member is removed with owner proof, not
# forgotten). Positive control first (granted, exec runs), then the removal,
# then the same exec: refused (the device is revoked: it must join again), with no "tunnel up" claim and nothing run.
say R
# W4 killed boxa's daemon: a member reaches boxb over its own daemon's link.
start_initiator
OUTR0=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" BEFORE-REMOVE 2>"$WORK/R0.err" </dev/null)
rcR0=$?
env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" remove boxa --yes >"$WORK/removeR.log" 2>&1
access_confirm "$DB" >>"$WORK/removeR.log" 2>&1
rcRF=$?
t0=$(date +%s)
# The removal has returned: every member boxb held a link to has confirmed it
# (or is named 'not told yet'), so the very next exec is refused.
OUTR=$(timeout 40 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec boxb -- "$ECHO_BIN" SHOULD-NOT-RUN 2>"$WORK/R.err" </dev/null)
rcR=$?
elR=$(( $(date +%s) - t0 ))
echo "## (before remove) rc=$rcR0 out='$OUTR0'; (remove+confirm) rc=$rcRF; (after) rc=$rcR in ${elR}s out='$OUTR'"
if [ "$rcR0" = "0" ] && [ "$OUTR0" = "BEFORE-REMOVE" ] && [ "$rcRF" = "0" ] \
   && [ "$rcR" != "0" ] && [ "$elR" -lt 40 ] \
   && ! echo "$OUTR" | grep -q "SHOULD-NOT-RUN" \
   && grep -q "device revoked\|removed from this mesh" "$WORK/R.err" \
   && ! grep -qi "tunnel up\|serving is off\|tunlion grant" "$WORK/R.err"; then
  ok "gateR: after remove, exec was refused as revoked in ${elR}s (rc=$rcR, no tunnel claim, nothing ran)"
else
  echo "-- R0.err --"; cat "$WORK/R0.err"; echo "-- removeR.log --"; cat "$WORK/removeR.log"
  echo "-- R.err --"; cat "$WORK/R.err"
  bad "gateR: a removed device's exec was not refused as removed (before rc=$rcR0, after rc=$rcR in ${elR}s)"
fi

# ========================================================================= sum =
echo
echo "==========================================="
echo "exec gates: $PASS passed, $FAIL failed, $ACCESS_PENDING pending${FAILED:+ — failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
