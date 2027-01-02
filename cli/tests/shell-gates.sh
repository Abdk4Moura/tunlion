#!/usr/bin/env bash
# `tunlion shell` (native PTY) denial + positive gates. Standalone, hermetic,
# fixture port 8103 ONLY. Proves that a shell refusal reaches the initiator as a
# nonzero exit + a reason, instead of an empty success (the #219/#223 defect).
#
#   TUNLION_BIN=/path/to/tunlion ./shell-gates.sh
#
# Gates:
#   A  NEGATIVE no-cap — a paired device WITHOUT a shell grant is refused; exit
#      nonzero and the reason names the capability.
#   B  POSITIVE granted — `tunlion shell <peer> -- 'echo HELLO'` returns 0 with
#      HELLO on stdout.
#   G  INTERACTIVE clean exit — `tunlion shell boxb` under a pty over the warm
#      link, `exit 0`: rc 0, no "refused"/"no such session", and the tty modes
#      after equal the modes before (the terminal is restored).
#   C  NEIGHBOUR `-- true` — a legitimately fast-exiting remote command stays
#      exit 0 with no output; it must NOT be reported as a denial.
#   D  NEGATIVE revoked: after the grant is revoked, the shell is refused
#      (nonzero, reason). PENDING: waits on batch-item revoke.
#   A1 PRECISE no-cap: that refusal names the real cause (no grant there) and
#      the grant fix (`tunlion grant`), and never claims
#      serving is off.
#   E2 LIVE grant: a device that held nothing (boxc) is granted AFTER the daemon
#      is up (#219 repro order) and is served WITHOUT a restart.
#   F2 `up --detach` with matching settings while it runs: returns at once, 0.
#   F3 `up --detach --userspace` while it runs with the SAME shell posture: the
#      daemon reports its launch flags, so the unapplied --userspace is named
#      (exit 10) instead of passing as "same settings".
#
# Topology: side B = acceptor with an access store; A and C are paired
# identities. What each may do on B is a grant in B's store (lib/access.sh).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8103
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-shell-gates.XXXXXX")"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== shell gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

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

DA="$WORK/A"; DB="$WORK/B"; DC="$WORK/C"; mkdir -p "$DA" "$DB" "$DC"
# Paired identities (the link knows each key); what boxa may do on boxb is a
# grant in boxb's access store, made below.
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_pair "$DC" boxc "$DB" boxb || { echo "setup: pairing boxc and boxb failed"; exit 2; }
access_root "$DB" || { echo "setup: access store on boxb failed"; exit 2; }
# boxa is enrolled in boxb's mesh (a member it knows), with no grant yet.
access_allow "$DB" "$DA" >"$WORK/enrol.log" 2>&1 || { echo "setup: enrolling boxa failed"; cat "$WORK/enrol.log"; exit 2; }
access_allow "$DB" "$DC" >"$WORK/enrol-c.log" 2>&1 || { echo "setup: enrolling boxc failed"; cat "$WORK/enrol-c.log"; exit 2; }

A_ENV=(env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa)

start_acceptor() {
  local drop="$WORK/Bdrop"; mkdir -p "$drop"
  env TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
    "$BIN" up --dir "$drop" --server "$SERVER" >"$WORK/up.log" 2>&1 &
  pids+=($!)
  sleep 3
}
# boxa is one of boxb's devices: it reaches boxb over the link its own daemon
# holds (a member has no cold dial), so that daemon is part of the fixture.
start_initiator() {
  access_daemon_up "$DA" boxa "$WORK/upA.log" || { echo "setup: boxa's daemon did not come up"; exit 2; }
  pids+=("$ACCESS_DAEMON_PID")
}

# ===================================================================== GATE A ==
# NEGATIVE: no shell grant yet, acceptor serving shell. Refused, nonzero, reason
# names the capability.
say A
start_acceptor
start_initiator
OUTA=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell boxb -- 'echo SHOULD-NOT-RUN' 2>"$WORK/A.err" </dev/null)
rcA=$?
echo "## (no-cap) rc=$rcA out='$OUTA'"
if [ "$rcA" != "0" ] \
   && ! grep -q "SHOULD-NOT-RUN" <<<"$OUTA" \
   && grep -qi "refused\|not granted\|no shell cap" "$WORK/A.err"; then
  ok "gateA: no-cap device REFUSED a shell (nonzero + reason)"
else
  echo "-- A.err --"; cat "$WORK/A.err"; tail -5 "$WORK/up.log"
  bad "gateA: no-cap refusal NOT clean (rc=$rcA)"
fi

# ==================================================================== GATE A1 ==
# The SAME refusal, read for what it tells the user: the cause is the missing
# grant and the fix is a grant made with owner proof, not "serving is off".
say A1
if grep -q "refused a shell: .*it opens a shell only to a device granted one" "$WORK/A.err" \
   && grep -q "tunlion grant " "$WORK/A.err" \
   && ! grep -qi "serving is off" "$WORK/A.err"; then
  ok "gateA1: no-cap refusal names the missing grant and the fix, not 'serving is off'"
else
  echo "-- A.err --"; cat "$WORK/A.err"
  bad "gateA1: no-cap refusal did not name the precise cause and fix"
fi

# ===================================================================== grant ===
# No fixture grant: run the grant the refusal PRINTED, exactly as printed, on
# the device it names. Gate B then proves the shell works through it, so the
# hint is shown to work as typed (only the binary path is substituted).
# The refusal says where: on boxb itself (`Or its owner runs on 'boxb'`), or,
# boxa being a device of boxb's mesh, here on boxa with owner proof (`run here
# (it asks for owner proof)`): with no person at the prompt it is queued, and
# the owner's phrase confirms it, as a person confirms a queued change. boxb's
# daemon then applies it from the link.
PRINTED=$(sed -n "s/.*Or its owner runs on 'boxb': \(tunlion grant [^ ]* shell\).*/\1/p" "$WORK/A.err" | head -1)
WHERE=boxb
if [ -z "$PRINTED" ]; then
  # Worded "Or its owner can grant it with owner proof, on any of its
  # devices: <cmd>" since a1677c9c3 (refusal::owner_grant_shell_text).
  PRINTED=$(sed -n "s/.*Or its owner can grant it with owner proof, on any of its devices: \(tunlion grant [^ ]* shell --on [^ ]*\).*/\1/p" "$WORK/A.err" | head -1)
  WHERE=boxa
fi
echo "## printed grant, to run on $WHERE: '$PRINTED'"
if [ -n "$PRINTED" ]; then
  read -ra GRANT_ARGV <<<"${PRINTED#tunlion }"
  if [ "$WHERE" = boxb ]; then
    env TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb "$BIN" "${GRANT_ARGV[@]}" </dev/null >"$WORK/grant.log" 2>&1; grc=$?
  else
    "${A_ENV[@]}" "$BIN" "${GRANT_ARGV[@]}" </dev/null >"$WORK/grant.log" 2>&1; grc=$?
    if [ "$grc" = 17 ]; then
      "${A_ENV[@]}" "$BIN" pending confirm --phrase-file - --yes --json <"$(access_phrase "$DB")" >>"$WORK/grant.log" 2>&1; grc=$?
    fi
    if [ "$grc" = 0 ]; then
      access_store_reached "$DA" "$DB" 30 "$WORK/up.log" >>"$WORK/grant.log" 2>&1 || grc=reach
    fi
  fi
  if [ "$grc" = 0 ]; then
    ok "gateA1b: the grant the refusal printed ran as typed on $WHERE: $PRINTED"
  else
    cat "$WORK/grant.log"
    bad "gateA1b: the printed grant failed on $WHERE ($grc): $PRINTED"
  fi
else
  bad "gateA1b: the refusal printed no grant to run"
fi

# ===================================================================== GATE B ==
# POSITIVE: granted by the printed grant (gate A1b), one-shot exec returns the
# command output, rc=0.
say B
OUTB=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell boxb -- 'echo HELLO' 2>"$WORK/B.err" </dev/null)
rcB=$?
echo "## (granted) rc=$rcB out='$OUTB'"
if [ "$rcB" = "0" ] && grep -q "HELLO" <<<"$OUTB"; then
  ok "gateB: granted shell ran a remote command (rc=0, output)"
else
  echo "-- B.err --"; cat "$WORK/B.err"; tail -5 "$WORK/up.log"
  bad "gateB: granted shell FAILED (rc=$rcB)"
fi

# ===================================================================== GATE A2 ==
# POSITIVE via daemon: the same one-shot, but routed through an
# initiator-side daemon (warm path) instead of a cold establish. Used to
# fail with "peer closed the shell request" although the acceptor granted
# (inbound L2 frames misrouted on a non-serving daemon closed the verify
# pipe). Asserts CLIENT rc/output, never the server log.
say A2
OUTA2=$(timeout 40 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell boxb -- 'echo DAEMON-WARM-OK' 2>"$WORK/A2.err" </dev/null)
rcA2=$?
echo "## (daemon warm) rc=$rcA2 out='$OUTA2'"
if [ "$rcA2" = "0" ] && grep -q "DAEMON-WARM-OK" <<<"$OUTA2"; then
  ok "gateA2: daemon-mediated one-shot shell ran (rc=0, output)"
else
  echo "-- A2.err --"; cat "$WORK/A2.err"; tail -5 "$WORK/up.log"
  bad "gateA2: daemon-mediated one-shot FAILED (rc=$rcA2 out='$OUTA2')"
fi

# ===================================================================== GATE G ==
# INTERACTIVE clean exit. A first-time-user test typed `exit` in an interactive
# `tunlion shell` over the warm link and got "shell refused by 'boxb': no such
# session", exit 1, and a terminal left in raw mode (stair-stepping until
# `stty sane`): the warm bridge cannot tell a clean exit from a drop, so it
# hands off to a resume-only attach, and the acceptor's "no such session"
# answer was read as a refusal whose exit path skipped the raw-mode guard.
# Drive the real thing under a pty: attach, prove the shell runs, `exit 0`.
# Asserts the CLIENT: rc 0, no refusal text, and the tty's modes after the
# client exits are exactly the modes before it started (`stty -g` equality).
say G
GRES=$("$PYV" - "$BIN" "$SERVER" "$DA" "$WORK/G.out" <<'PYEOF'
import os, select, subprocess, sys, termios, time
binp, server, cfg, outp = sys.argv[1:5]
master, slave = os.openpty()
before = termios.tcgetattr(slave)
env = dict(os.environ, TUNLION_CONFIG_DIR=cfg, TUNLION_NAME="boxa", TERM="xterm")
p = subprocess.Popen([binp, "--server", server, "shell", "boxb"],
                     stdin=slave, stdout=slave, stderr=slave, env=env,
                     start_new_session=True)
buf = b""
def pump(secs, until=None):
    global buf
    end = time.time() + secs
    while time.time() < end:
        if until is not None and until in buf:
            return True
        if p.poll() is not None:
            r, _, _ = select.select([master], [], [], 0.2)
            if not r:
                return until is not None and until in buf
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                buf += os.read(master, 65536)
            except OSError:
                return until is not None and until in buf
    return until is not None and until in buf
os.write(master, b"echo G-$((40+2))\n")
attached = pump(40, b"G-42")
os.write(master, b"exit 0\n")
rc = None
end = time.time() + 60
while time.time() < end:
    pump(0.5)
    rc = p.poll()
    if rc is not None:
        break
if rc is None:
    p.kill()
    rc = "hung"
pump(1)
after = termios.tcgetattr(slave)
with open(outp, "wb") as f:
    f.write(buf)
print("attached=%s rc=%s restored=%s" % (attached, rc, before == after))
PYEOF
)
echo "## (interactive exit 0) $GRES"
if [ "$GRES" = "attached=True rc=0 restored=True" ] \
   && ! grep -qi "refused\|no such session" "$WORK/G.out"; then
  ok "gateG: interactive shell left with 'exit 0' exits 0, quietly, and restores the tty"
else
  echo "-- G.out --"; cat -v "$WORK/G.out"; tail -5 "$WORK/upA-G.log"
  bad "gateG: interactive clean exit misreported or left the tty changed ($GRES)"
fi


say C
OUTC=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell boxb -- 'true' 2>"$WORK/C.err" </dev/null)
rcC=$?
echo "## (-- true) rc=$rcC out='$OUTC'"
if [ "$rcC" = "0" ] && [ -z "$OUTC" ]; then
  ok "gateC: -- true stayed exit 0 with no output (not a false denial)"
else
  echo "-- C.err --"; cat "$WORK/C.err"
  bad "gateC: -- true mis-reported (rc=$rcC)"
fi

# ===================================================================== GATE D ==
# NEGATIVE: revoke the grant, then the same shell is refused.
say D
access_pending_arm "gateD: revoked shell REFUSED (nonzero + reason)"

# ==================================================================== GATE E2 ==
# LIVE: grant on the RUNNING daemon (#219 repro order), no restart. A device
# that held nothing (boxc) is granted while boxb runs and is served at once.
say E2
# boxc is one of boxb's devices too: its own daemon holds the link it uses.
access_daemon_up "$DC" boxc "$WORK/upC.log" || echo "## boxc daemon did not come up"
pids+=("$ACCESS_DAEMON_PID")
access_link_up "$DC" "$DB" || echo "## boxc holds no link to boxb"
OUTE2P=$(timeout 30 env TUNLION_CONFIG_DIR="$DC" TUNLION_NAME=boxc "$BIN" --server "$SERVER" shell boxb -- 'echo BEFORE-GRANT' 2>"$WORK/E2p.err" </dev/null)
rcE2P=$?
access_allow "$DB" "$DC" shell >"$WORK/grant2.log" 2>&1; rcG2=$?
OUTE2=$(timeout 30 env TUNLION_CONFIG_DIR="$DC" TUNLION_NAME=boxc "$BIN" --server "$SERVER" shell boxb -- 'echo LIVE-GRANT-OK' 2>"$WORK/E2.err" </dev/null)
rcE2=$?
echo "## (granted live, no restart) rc=$rcE2 out='$OUTE2'"
if [ "$rcE2P" != "0" ] && ! grep -q BEFORE-GRANT <<<"$OUTE2P" && [ "$rcG2" = "0" ] \
   && [ "$rcE2" = "0" ] && grep -q "LIVE-GRANT-OK" <<<"$OUTE2"; then
  ok "gateE2: a grant on the running daemon applied without a restart (rc=0, output)"
else
  echo "-- grant2.log --"; cat "$WORK/grant2.log"
  echo "-- E2.err --"; cat "$WORK/E2.err"; tail -5 "$WORK/up.log"
  bad "gateE2: grant did not apply to the running daemon (rc=$rcE2)"
fi

# ==================================================================== GATE F2 ==
say F2
timeout 20 env TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb "$BIN" --server "$SERVER" \
  up --detach >"$WORK/F2.out" 2>&1 </dev/null
rcF2=$?
echo "## (up --detach, same settings) rc=$rcF2"
if [ "$rcF2" = "0" ] && grep -q "already running" "$WORK/F2.out" \
   && ! grep -q "following its log" "$WORK/F2.out"; then
  ok "gateF2: up --detach over a matching daemon returned at once (exit 0)"
else
  echo "-- F2.out --"; cat "$WORK/F2.out"
  bad "gateF2: up --detach over a matching daemon blocked or failed (rc=$rcF2)"
fi

# ==================================================================== GATE F3 ==
# The posture gap: a flag other than the shell posture, given over a daemon whose
# shell posture matches, used to read as "nothing to do" and was dropped.
say F3
timeout 20 env TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb "$BIN" --server "$SERVER" \
  up --detach --userspace >"$WORK/F3.out" 2>&1 </dev/null
rcF3=$?
echo "## (up --detach --userspace, same shell posture) rc=$rcF3"
if [ "$rcF3" = "10" ] && grep -q "different settings" "$WORK/F3.out" \
   && grep -q -- "--userspace (running without it)" "$WORK/F3.out" \
   && grep -qF "tunlion down --yes && tunlion up --detach --server=$SERVER --userspace" "$WORK/F3.out" \
   && ! grep -q "nothing to do" "$WORK/F3.out"; then
  ok "gateF3: up --detach --userspace over a kernel-overlay daemon named the unapplied flag (exit 10)"
else
  echo "-- F3.out --"; cat "$WORK/F3.out"
  bad "gateF3: --userspace over a running daemon was not reported (rc=$rcF3)"
fi

# ========================================================================= sum =
echo
echo "==========================================="
echo "shell gates: $PASS passed, $FAIL failed, $ACCESS_PENDING pending${FAILED:+ — failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
