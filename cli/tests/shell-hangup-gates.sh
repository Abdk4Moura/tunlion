#!/usr/bin/env bash
# #927: a `tunlion shell` client that is CLOSED (its terminal window goes
# away: SIGHUP, or it is terminated or killed) must end its remote shell and
# release the stream, while a link that merely DROPS keeps the shell for a
# reattach. Before the fix a closed client left the remote shell running and
# its stream registered, and after 8 such sessions the peer refused new
# shells with "too many streams". Standalone, hermetic, fixture port 8283 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./shell-hangup-gates.sh
#
# The client device (bravo) runs its own daemon, so its shells ride the warm
# link (the product topology: a member is never dialed cold). The cold path
# still exists for a PAIRED device, so the cold gates run from delta, paired
# with alpha by a code and granted a shell, with no daemon.
# Every remote shell `exec`s into an idle `sleep 92700`, which writes nothing:
# the shape that hid the leak (an idle prompt gives the bridge nothing to fail
# on). The instrument counts those processes on the serving side.
#
# Gates:
#   I0  instrument: an open shell IS counted on the serving side (a counter
#       that always reads 0 would pass every hangup gate below)
#   W0  control: that shell rode the warm link (no cold attach)
#   H1  SIGHUP to a warm client ends its remote shell
#   H2  SIGKILL of a warm client ends its remote shell
#   L1  10 warm open+hangup cycles (more than the 8-stream link cap) leave no
#       remote shell behind, and every one of them opened
#   L2  after them a new shell still opens and answers (was: "too many streams")
#   X1  10 warm execs, then a shell still opens (exec releases its streams)
#   X2  SIGHUP to a warm `exec` ends its remote command
#   N1  negative control: a half-closed warm client (a scripted one-shot at
#       stdin EOF) is NOT taken for a hangup; its command finishes and is read
#   N2  negative control: the client's daemon dying (a dropped warm link, the
#       client alive) keeps the SAME remote shell, which the client reattaches
#       once its daemon is back
#   H3  SIGHUP to that reattached client ends its shell
#   H4  SIGTERM to a fresh cold client (delta, paired) ends its remote shell
#   K1  a NAMED session (TUNLION_SHELL_SESSION) is detached, not ended, when
#       its client is closed, warm (bravo) and cold (delta) alike (the
#       owner's choice: naming asks to outlive it)
#   F0  control: before a freeze the frozen device has a detached and an
#       attached shell and the other device a detached one
#   F1  freezing a device in the access store ends ALL its shells promptly
#   F2  negative control: the device that was not frozen keeps its shell
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8283
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-shell-hangup.XXXXXX")"
DA="$WORK/A"
DB="$WORK/bravo"
MARK=92700
CYCLES=10

source "$HERE/lib/fixture.sh"
trap 'pkill -f "^(/bin/)?sleep 927[0-9][0-9]$" 2>/dev/null; fixture_cleanup' EXIT

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow shell
# A second device for the cut gates' control: it is never frozen.
enroll_delegate charlie --allow shell
DC="$WORK/charlie"
env TUNLION_CONFIG_DIR="$DB" "$BIN" set verbosity debug >/dev/null 2>&1 \
  || fixture_die "setup: could not save verbosity debug for bravo"
start_spoke "$DB" bravo
BRAVO_UP_PID="${FIX_PIDS[-1]}"
start_member "$DC" charlie
# delta: PAIRED with alpha (a code, `add --for person`), never enrolled, and
# granted a shell by alpha's owner. A paired device dials cold; it runs no
# daemon, so every shell it opens is a cold one.
DD="$WORK/delta"
access_pair "$DA" alpha "$DD" delta >"$WORK/delta-pair.log" 2>&1 \
  || fixture_die "setup: pairing delta with alpha failed: $(tail -3 "$WORK/delta-pair.log" | tr '\n' ' ')"
access_grant "$DA" "$DD" "$DA" shell >"$WORK/delta-grant.log" 2>&1 \
  || fixture_die "setup: granting delta a shell on alpha failed: $(tail -3 "$WORK/delta-grant.log" | tr '\n' ' ')"

# The driver: run the client on a pty and act on a plan. Steps:
#   wait TEXT SECS | send TEXT | sleep SECS | signal NAME | exit SECS
#   | waitfile PATH SECS (the gate says when, by creating PATH)
# Writes a JSON report (each step, and the client's exit code).
cat > "$WORK/drive.py" <<'PY'
import json, os, pty, select, signal, sys, time
out, report, plan = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
argv = sys.argv[4:]
pid, fd = pty.fork()
if pid == 0:
    import fcntl, struct, termios
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.execvp(argv[0], argv)
buf = bytearray()
rep = {"steps": [], "exited": None, "pid": pid}
def pump(timeout):
    r, _, _ = select.select([fd], [], [], timeout)
    if r:
        try:
            data = os.read(fd, 65536)
        except OSError:
            return False
        if not data:
            return False
        buf.extend(data)
        with open(out, "wb") as f:
            f.write(buf)
    return True
alive = True
for step in plan:
    kind, arg = step[0], step[1]
    if kind == "wait":
        end = time.monotonic() + step[2]
        while time.monotonic() < end and alive and arg.encode() not in buf:
            alive = pump(0.2)
        ok = arg.encode() in buf
        rep["steps"].append({"wait": arg, "ok": ok})
        if not ok:
            break
    elif kind == "send":
        os.write(fd, arg.encode())
    elif kind == "sleep":
        end = time.monotonic() + arg
        while time.monotonic() < end:
            pump(0.1)
    elif kind == "waitfile":
        end = time.monotonic() + step[2]
        while time.monotonic() < end and not os.path.exists(arg):
            pump(0.2)
        rep["steps"].append({"waitfile": arg, "ok": os.path.exists(arg)})
    elif kind == "signal":
        os.kill(pid, getattr(signal, arg))
        rep["steps"].append({"signal": arg})
    elif kind == "exit":
        end = time.monotonic() + arg
        while time.monotonic() < end:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                rep["exited"] = os.waitstatus_to_exitcode(status)
                break
            pump(0.1)
if rep["exited"] is None:
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass
with open(out, "wb") as f:
    f.write(buf)
json.dump(rep, open(report, "w"))
PY

# Remote shells left on the serving side (each one exec'd into the marker).
# An exec resolves its program to a path, so both spellings are counted.
remote() { pgrep -f "^(/bin/|/usr/bin/)?sleep ${1:-$MARK}\$" | wc -l | tr -d ' '; }
# Wait up to $2 seconds for the count to reach $1; print the final count.
settle() {
  local want="$1" secs="$2" n
  for _ in $(seq 1 $((secs * 4))); do
    n=$(remote "${3:-$MARK}")
    [ "$n" = "$want" ] && break
    sleep 0.25
  done
  remote "${3:-$MARK}"
}
l2_joins() { grep -c '"ev":"join".*"room":"l2-' "$WORK/backend.log" 2>/dev/null || true; }
jq_get() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$@"; }
opened() { [ "$(jq_get "$1" 'any(x.get("ok") for x in d["steps"] if x.get("wait") == "READY-42")')" = "True" ]; }
# A plan: prove the remote shell answers, turn it into the idle marker, then
# the steps in $1 (a JSON list).
plan() {  # $1 = steps (JSON), $2 = marker (default $MARK)
  python3 -c 'import json,sys; print(json.dumps([["sleep", 2], ["send", "echo READY-$((6*7))\r"], ["wait", "READY-42", 30], ["send", "exec sleep " + sys.argv[2] + "\r"], ["sleep", 1.5]] + json.loads(sys.argv[1])))' "$1" "${2:-$MARK}"
}
shell_client() {  # $1 = tag, $2 = plan steps (JSON), $3 = config dir (default bravo's)
  python3 "$WORK/drive.py" "$WORK/$1.tty" "$WORK/$1.json" "$(plan "$2")" \
    env TUNLION_CONFIG_DIR="${3:-$DB}" "$BIN" --server "$SERVER" shell alpha
}
# Reattaches of a live session, as the acceptor (alpha) logs each one.
reattaches() { grep -c "l2: pty REATTACHED" "$WORK/up.log" 2>/dev/null || true; }

for _ in $(seq 1 40); do
  grep -q "✓ alpha" "$WORK/up-bravo.log" 2>/dev/null && break
  sleep 1
done
grep -q "✓ alpha" "$WORK/up-bravo.log" 2>/dev/null \
  || fixture_die "setup: bravo's daemon never linked to alpha; there is no warm link to test"
sleep 3
pkill -f "^sleep $MARK\$" 2>/dev/null
[ "$(remote)" = "0" ] || fixture_die "setup: stray marker processes before the first gate"

# ================================================================ I0 W0 H1 ==
say "I0 W0 H1 a warm client closed by SIGHUP"
before=$(l2_joins)
shell_client h1 '[["sleep", 2], ["signal", "SIGHUP"], ["exit", 10]]' &
DRV=$!
# I0 is read while the client is still up: the driver holds the session for
# a few seconds after the exec, so sample inside that window.
seen=0
for _ in $(seq 1 120); do
  [ "$(remote)" -ge 1 ] && { seen=1; break; }
  sleep 0.25
done
wait "$DRV"
opened_now=$(l2_joins)
if [ "$seen" = "1" ] && opened "$WORK/h1.json"; then
  ok "I0: the open shell was counted on the serving side"
else
  tail -c 600 "$WORK/h1.tty" | tr -d '\r'
  fixture_die "I0: the instrument never saw the open shell; every gate below would pass blind"
fi
if [ "$((opened_now - before))" = "0" ]; then
  ok "W0: the shell rode the warm link"
else
  fixture_die "W0: the shell made $((opened_now - before)) cold attach(es); the warm gates would test the cold path"
fi
left=$(settle 0 8)
echo "  remote shells left 8 s after SIGHUP: $left (client exit $(jq_get "$WORK/h1.json" 'd["exited"]'))"
if [ "$left" = "0" ]; then
  ok "H1: SIGHUP to a warm client ended its remote shell"
else
  bad "H1: $left remote shell(s) left running after the warm client was closed"
  pkill -f "^sleep $MARK\$"
fi

# ======================================================================= H2 ==
say "H2 a warm client killed outright"
shell_client h2 '[["signal", "SIGKILL"], ["exit", 10]]'
left=$(settle 0 8)
if opened "$WORK/h2.json" && [ "$left" = "0" ]; then
  ok "H2: SIGKILL of a warm client ended its remote shell"
else
  bad "H2: opened=$(opened "$WORK/h2.json" && echo yes || echo no), $left remote shell(s) left after SIGKILL"
  pkill -f "^sleep $MARK\$"
fi

# ==================================================================== L1 L2 ==
say "L1 L2 $CYCLES warm open+close cycles, then one more shell"
ok_opens=0
for i in $(seq 1 "$CYCLES"); do
  shell_client "l-$i" '[["signal", "SIGHUP"], ["exit", 10]]'
  opened "$WORK/l-$i.json" && ok_opens=$((ok_opens + 1))
  sleep 1
done
left=$(settle 0 8)
echo "  opened $ok_opens of $CYCLES; remote shells left: $left"
grep -ah "too many streams" "$WORK"/l-*.tty 2>/dev/null | head -1 | tr -d '\r' | sed 's/^/  refusal seen: /'
# L2 runs BEFORE any cleanup: whatever the cycles left behind is still there.
shell_client l-final '[["signal", "SIGHUP"], ["exit", 10]]'
if [ "$ok_opens" = "$CYCLES" ] && [ "$left" = "0" ]; then
  ok "L1: $CYCLES closed clients left no remote shell, and every one opened"
else
  bad "L1: $ok_opens of $CYCLES opened, $left remote shell(s) left behind"
fi
if opened "$WORK/l-final.json"; then
  ok "L2: a new shell still opens after the cycles"
else
  bad "L2: the shell after the cycles did not open: $(tr -d '\r' < "$WORK/l-final.tty" | grep -a 'refused\|too many' | head -2 | tr '\n' ' ')"
fi
[ "$(settle 0 8)" = "0" ] || pkill -f "^sleep $MARK\$"

# ==================================================================== X1 X2 ==
say "X1 X2 exec"
for i in $(seq 1 "$CYCLES"); do
  timeout 30 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" exec alpha -- true \
    >/dev/null 2>"$WORK/x-$i.err" || echo "  exec $i failed: $(tail -1 "$WORK/x-$i.err")"
done
shell_client x-after '[["signal", "SIGHUP"], ["exit", 10]]'
if opened "$WORK/x-after.json"; then
  ok "X1: $CYCLES execs released their streams (a shell opens after them)"
else
  bad "X1: no shell after $CYCLES execs: $(tr -d '\r' < "$WORK/x-after.tty" | grep -a 'refused\|too many' | head -2 | tr '\n' ' ')"
fi
settle 0 8 >/dev/null
env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" exec alpha -- /bin/sleep $((MARK + 1)) \
  >/dev/null 2>&1 &
XPID=$!
for _ in $(seq 1 80); do [ "$(remote $((MARK + 1)))" -ge 1 ] && break; sleep 0.25; done
xseen=$(remote $((MARK + 1)))
kill -HUP "$XPID" 2>/dev/null
wait "$XPID" 2>/dev/null
xleft=$(settle 0 15 $((MARK + 1)))
if [ "$xseen" -ge 1 ] && [ "$xleft" = "0" ]; then
  ok "X2: SIGHUP to a warm exec ended its remote command"
else
  bad "X2: exec seen=$xseen, $xleft remote command(s) left after SIGHUP"
  pkill -f "^(/bin/)?sleep $((MARK + 1))\$"
fi

# ======================================================================= N1 ==
say "N1 a half-closed one-shot is not a hangup"
# Scripted: stdin is /dev/null, so the client shuts its write half at once
# and keeps reading. The command answers again only after 3 s, several of
# the bridge's hangup polls later. It speaks first so the warm open verifies
# (a silent first 2.5 s reads as a zombie link and falls back to cold, which
# would not exercise the daemon's bridge at all).
before=$(l2_joins)
timeout 40 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" \
  shell alpha -- 'echo START; sleep 3; echo HALF-$((6*7))' </dev/null >"$WORK/n1.out" 2>"$WORK/n1.err"
n1rc=$?
n1cold=$(( $(l2_joins) - before ))
if grep -q "HALF-42" "$WORK/n1.out" && [ "$n1rc" = "0" ] && [ "$n1cold" = "0" ]; then
  ok "N1: the half-closed warm one-shot ran to the end and was read (rc 0)"
else
  bad "N1: rc=$n1rc, cold attaches=$n1cold, output: $(tr -d '\r' < "$WORK/n1.out" | head -2 | tr '\n' ' ') $(tail -2 "$WORK/n1.err" | tr '\n' ' ')"
fi

# ==================================================================== N2 H3 ==
say "N2 H3 the client's daemon dies (client alive), comes back, then the client is closed"
# The client is closed only once the gate has seen the reattach (n2.go).
python3 "$WORK/drive.py" "$WORK/n2.tty" "$WORK/n2.json" \
  "$(plan "[[\"waitfile\", \"$WORK/n2.go\", 90], [\"signal\", \"SIGHUP\"], [\"exit\", 10]]")" \
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha &
DRV=$!
for _ in $(seq 1 120); do [ "$(remote)" -ge 1 ] && break; sleep 0.25; done
pid_before=$(pgrep -f "^sleep $MARK\$" | head -1)
before=$(reattaches)
kill -KILL "$BRAVO_UP_PID" 2>/dev/null
timeout 10 tail --pid="$BRAVO_UP_PID" -f /dev/null
# Started again, as its service manager would. A member has no cold path:
# the session comes back over this daemon's link or not at all.
log_from=$(( $(wc -l <"$WORK/up.log") + 1 ))
start_spoke "$DB" bravo
BRAVO_UP_PID="${FIX_PIDS[-1]}"
# Block on alpha's log until it records the reattach (one bound, no poll).
timeout 60 grep -m1 -q "l2: pty REATTACHED" < <(exec tail -n +"$log_from" -F "$WORK/up.log" 2>/dev/null)
pid_after=$(pgrep -f "^sleep $MARK\$" | head -1)
reattached=$(( $(reattaches) - before ))
touch "$WORK/n2.go"
if [ -n "$pid_before" ] && [ "$pid_before" = "$pid_after" ] && [ "$reattached" -ge 1 ]; then
  ok "N2: the dropped warm link kept the same remote shell ($pid_before), reattached once the daemon was back"
else
  bad "N2: before=$pid_before after=$pid_after reattaches=$reattached"
fi
wait "$DRV"
left=$(settle 0 8)
if opened "$WORK/n2.json" && [ "$reattached" -ge 1 ] && [ "$left" = "0" ]; then
  ok "H3: SIGHUP to the reattached client ended its remote shell"
else
  bad "H3: $left remote shell(s) left after the reattached client was closed"
  pkill -f "^sleep $MARK\$"
fi

# ======================================================================= H4 ==
say "H4 a fresh cold client closed by SIGTERM"
# delta is paired, not a member, and runs no daemon: its shell is a cold one.
before=$(l2_joins)
shell_client h4 '[["signal", "SIGTERM"], ["exit", 10]]' "$DD"
h4cold=$(( $(l2_joins) - before ))
left=$(settle 0 8)
if opened "$WORK/h4.json" && [ "$h4cold" -ge 1 ] && [ "$left" = "0" ]; then
  ok "H4: SIGTERM to a cold client ended its remote shell (exit $(jq_get "$WORK/h4.json" 'd["exited"]'))"
else
  bad "H4: opened=$(opened "$WORK/h4.json" && echo yes || echo no), cold attaches=$h4cold, $left remote shell(s) left after SIGTERM"
  pkill -f "^sleep $MARK\$"
fi

# ==================================================================== K1 ==
say "K1 a NAMED session only detaches when its client is closed"
# bravo's named shell rides its daemon's link (the daemon detaches it), delta's
# is a cold one (the client's own hangup path detaches it). The owner keeps
# this: naming a session is how a user asks for it to outlive the terminal.
named_client() {  # $1 = tag, $2 = config dir, $3 = session name, $4 = marker, $5 = steps
  python3 "$WORK/drive.py" "$WORK/$1.tty" "$WORK/$1.json" "$(plan "$5" "$4")" \
    env TUNLION_SHELL_SESSION="$3" TUNLION_CONFIG_DIR="$2" "$BIN" --server "$SERVER" shell alpha
}
named_client k1 "$DB" keep-b 92703 '[["signal", "SIGHUP"], ["exit", 10]]'
named_client k1-cold "$DD" keep-d 92706 '[["signal", "SIGHUP"], ["exit", 10]]'
sleep 4
if opened "$WORK/k1.json" && [ "$(remote 92703)" = "1" ] \
   && opened "$WORK/k1-cold.json" && [ "$(remote 92706)" = "1" ]; then
  ok "K1: a named session survived its client's SIGHUP (detached, not ended), warm and cold"
else
  bad "K1: warm opened=$(opened "$WORK/k1.json" && echo yes || echo no) alive $(remote 92703), cold opened=$(opened "$WORK/k1-cold.json" && echo yes || echo no) alive $(remote 92706)"
fi
pkill -f "^sleep 92706\$" 2>/dev/null

# ==================================================================== F0-F2 ==
say "F0-F2 freezing a device ends its shells, attached and detached"
# Control first: charlie's named shell, detached the same way.
named_client f-charlie "$DC" keep-c 92704 '[["signal", "SIGHUP"], ["exit", 10]]'
# An ATTACHED bravo shell, held open across the freeze.
python3 "$WORK/drive.py" "$WORK/f-att.tty" "$WORK/f-att.json" \
  "$(plan '[["sleep", 40], ["signal", "SIGHUP"], ["exit", 10]]' 92705)" \
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha &
FDRV=$!
for _ in $(seq 1 120); do [ "$(remote 92705)" -ge 1 ] && break; sleep 0.25; done
# bravo's own device key: the key the freeze below names.
BHEX=$(access_key "$DB")
pre="b:$(remote 92703)/$(remote 92705) c:$(remote 92704)"
if [ "$pre" = "b:1/1 c:1" ] && [ -n "$BHEX" ]; then
  ok "F0: before the freeze: bravo has a detached and an attached shell, charlie a detached one"
else
  bad "F0: before the freeze the shells were $pre (bravo key '${BHEX:0:16}'); F1/F2 test nothing"
fi
# alpha's access store exists already (enroll_delegate set it up and
# enrolled bravo and charlie with owner proof); freeze bravo there the same way.
t0=$(date +%s)
access_freeze "$DA" "$DB" >"$WORK/freeze.out" 2>&1 \
  || echo "  freeze: $(tail -2 "$WORK/freeze.out" | tr '\n' ' ')"
gone=""
for _ in $(seq 1 40); do
  if [ "$(remote 92703)" = "0" ] && [ "$(remote 92705)" = "0" ]; then gone=$(( $(date +%s) - t0 )); break; fi
  sleep 0.25
done
if [ -n "$gone" ]; then
  ok "F1: the frozen device's detached AND attached shells ended ${gone}s after the freeze"
else
  bad "F1: 10 s after the freeze bravo still had detached=$(remote 92703) attached=$(remote 92705) shells"
  grep -aE "frozen|access|ended .* shell" "$WORK/up.log" | tail -5
fi
if [ "$(remote 92704)" = "1" ]; then
  ok "F2: the device that was not frozen kept its detached shell"
else
  bad "F2: charlie's detached shell is gone ($(remote 92704)); the cut ended a device it did not name"
fi
kill "$FDRV" 2>/dev/null; wait "$FDRV" 2>/dev/null
pkill -f "^sleep 9270[345]\$" 2>/dev/null

echo
echo "==========================================="
echo "shell-hangup gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
