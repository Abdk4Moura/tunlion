#!/usr/bin/env bash
# An interactive `tunlion shell` over the daemon's warm link must end the
# moment the remote shell exits, and a link that drops under it must be
# resumed without writing anything into the terminal (it IS the remote
# display). Standalone, hermetic, fixture port 8231 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./shell-exit-gates.sh
#
# The client device runs its own daemon (the product topology), so its shell
# rides the warm link. Its saved verbosity is `debug`: every diagnostic line is
# enabled, which is the worst case for what can leak onto the terminal. The
# client runs on a real pseudo-terminal driven by a small python driver, which
# records every byte the client writes.
#
# Gates:
#   E0  control: the shell rode the warm link (no cold attach for the open)
#   E1  `exit` ends the client within 3 s
#   E2  `exit` makes no cold attach (the old resume-only attach after every
#       warm exit cost a full establish and printed its diagnostics)
#   E3  `exit` writes no diagnostic text to the terminal
#   S0  control: freezing the client's daemon past the link idle timeout
#       killed its warm link and forced a reattach (counted by the acceptor)
#   S1  that link death, decided by a LIVE daemon, is resumed and never
#       recorded as a clean exit (the costly misclassification)
#   R0  control: killing the client's daemon and starting it again (a member
#       has no cold path: its shells come back over its daemon's link) forced
#       a reattach
#   R1  a warm link killed mid-session is resumed: the SAME remote program
#       keeps printing, every tick once and in order
#   R2  nothing of the reconnect reached the terminal while the shell owned it
#   R3  every line the client wrote itself starts at column 0 (no staircase)
#   R4  the reconnect diagnostics went to the session log (the instrument is
#       present: R2 passing on a client that printed nothing proves nothing)
#       and the client named that file once, after the session
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8231
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-shell-exit.XXXXXX")"
DA="$WORK/A"
DB="$WORK/bravo"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow shell
env TUNLION_CONFIG_DIR="$DB" "$BIN" set verbosity debug >/dev/null 2>&1 \
  || fixture_die "setup: could not save verbosity debug for bravo"
start_spoke "$DB" bravo
BRAVO_UP_PID="${FIX_PIDS[-1]}"

# The driver: run the client on a pty, record everything it writes, act on a
# plan. Steps: wait TEXT SECS | send TEXT | run SHELL | exit SECS. Writes a
# JSON report of when each step happened and how the client ended.
cat > "$WORK/drive.py" <<'PY'
import json, os, pty, select, signal, subprocess, sys, time
out, report, plan = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
argv = sys.argv[4:]
pid, fd = pty.fork()
if pid == 0:
    # A real terminal has a size; a 0x0 pty is not what a user runs on.
    import fcntl, struct, termios
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.execvp(argv[0], argv)
buf = bytearray()
t0 = time.monotonic()
rep = {"steps": [], "exited": None, "elapsed": None}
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
    at = time.monotonic() - t0
    if kind == "wait":
        secs = step[2]
        end = time.monotonic() + secs
        ok = False
        while time.monotonic() < end and alive:
            if arg.encode() in buf:
                ok = True
                break
            alive = pump(0.2)
        ok = ok or arg.encode() in buf
        rep["steps"].append({"wait": arg, "ok": ok, "at": at})
        if not ok:
            break
    elif kind == "send":
        os.write(fd, arg.encode())
        rep["steps"].append({"send": arg, "at": at})
    elif kind == "run":
        subprocess.run(arg, shell=True)
        rep["steps"].append({"run": arg, "at": at})
    elif kind == "exit":
        end = time.monotonic() + arg
        while time.monotonic() < end:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                rep["exited"] = os.waitstatus_to_exitcode(status)
                break
            pump(0.1)
        rep["elapsed"] = time.monotonic() - t0 - at
        rep["steps"].append({"exit": arg, "at": at, "exited": rep["exited"]})
# Drain what is left, then make sure the client is gone.
for _ in range(10):
    if not pump(0.1):
        break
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

# Cold attaches made by bravo's shell client: one `l2-` room join each.
cat > "$WORK/joins.sh" <<SH
grep -c '"ev":"join".*"room":"l2-' "$WORK/backend.log" 2>/dev/null || true
SH
l2_joins() { sh "$WORK/joins.sh"; }
# Reattaches of a live session, as the acceptor (alpha) logs each one. The
# member's reattach rides its daemon's link, so it is no `l2-` room join.
reattaches() { grep -c "l2: pty REATTACHED" "$WORK/up.log" 2>/dev/null || true; }
# A plan for a login shell: wait for it to answer a computed echo, then the
# steps in $1 (a JSON list).
login_plan() {
  python3 -c 'import json,sys; print(json.dumps([["run", "sleep 4"], ["send", "echo READY-$((6*7))\r"], ["wait", "READY-42", 30]] + json.loads(sys.argv[1])))' "$1"
}
jq_get() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$@"; }

# The warm link must exist before the gates mean anything.
for _ in $(seq 1 40); do
  grep -q "✓ alpha" "$WORK/up-bravo.log" 2>/dev/null && break
  sleep 1
done
grep -q "✓ alpha" "$WORK/up-bravo.log" 2>/dev/null \
  || fixture_die "setup: bravo's daemon never linked to alpha; there is no warm link to test"
sleep 3

# =============================================================== E0-E3 ======
say "E0-E3 exit over the warm link"
before=$(l2_joins)
# The driver snapshots the join count once the prompt is up, so the open and
# the exit are counted apart.
# A plain `tunlion shell alpha`, no command: the owner's case. READY-42 is
# computed by the remote shell, so the typed line's echo cannot satisfy it.
python3 "$WORK/drive.py" "$WORK/e.tty" "$WORK/e.json" \
  "$(login_plan '[["run","sh '"$WORK"'/joins.sh > '"$WORK"'/e.open"],["send","exit\r"],["exit",15]]')" \
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha
after=$(l2_joins)
opened=$(cat "$WORK/e.open" 2>/dev/null || echo "$before")
if [ "$(jq_get "$WORK/e.json" 'any(x.get("ok") for x in d["steps"] if x.get("wait") == "READY-42")')" != "True" ]; then
  tail -c 800 "$WORK/e.tty" | tr -d '\r'
  fixture_die "E0: the remote prompt never appeared; nothing below means anything"
fi
if [ "$((opened - before))" = "0" ]; then
  ok "E0: the shell opened over the warm link (no cold attach)"
else
  fixture_die "E0: the shell did not ride the warm link ($((opened - before)) cold attaches); E1-E3 would test the cold path"
fi
elapsed=$(jq_get "$WORK/e.json" 'round(d["elapsed"] or 99, 2)')
code=$(jq_get "$WORK/e.json" 'd["exited"]')
echo "  exit took ${elapsed}s, client exit code $code, cold attaches after exit: $((after - opened))"
if [ "$code" = "0" ] && python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= 3.0 else 1)" "$elapsed"; then
  ok "E1: exit ended the client in ${elapsed}s"
else
  bad "E1: exit took ${elapsed}s (code $code)"
fi
if [ "$((after - opened))" = "0" ]; then
  ok "E2: exit made no cold attach"
else
  bad "E2: exit made $((after - opened)) cold attach(es) to learn the shell had ended"
fi
if grep -aqE 'ICE-CONFIG|TURN over|relay candidate|tunnel up|DIRECT-CONNECT|still reaching' "$WORK/e.tty"; then
  bad "E3: exit printed connection diagnostics"; grep -aE 'ICE-CONFIG|TURN over|tunnel up|still reaching' "$WORK/e.tty" | head -5
else
  ok "E3: exit printed no connection diagnostics"
fi

TICKER='i=0; while [ $i -lt 300 ]; do i=$((i+1)); echo tick-$i; sleep 1; done'
ticks_of() {  # $1 = capture: the tick numbers in order
  python3 - "$1" <<'PY'
import re, sys
data = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
print(' '.join(re.findall(r'tick-(\d+)', data)))
PY
}
contiguous() {  # $1 = tick list, $2 = at least this many
  python3 -c "
import sys
t=[int(x) for x in sys.argv[1].split()]
sys.exit(0 if t and t==list(range(1,len(t)+1)) and len(t)>=int(sys.argv[2]) else 1)" "$1" "$2"
}

# =============================================================== S0-S1 ======
# The direction that costs most: the daemon is ALIVE and decides how the
# bridge ended. Its link dies (the daemon is frozen past the 21 s idle
# timeout), so the bridge closes on a dead link. Recorded as an exit, that
# would end a session the user expects back.
say "S0-S1 the daemon's link dies, the daemon lives"
before=$(reattaches)
# The ticker typed into a login shell (the `shell alpha` case again); R
# below covers `shell alpha -- <command>`.
python3 "$WORK/drive.py" "$WORK/s.tty" "$WORK/s.json" \
  "$(login_plan "$(python3 -c 'import json,sys; print(json.dumps([["send", sys.argv[1] + "\r"], ["wait", "tick-3", 40], ["run", "kill -STOP %s; sleep 30; kill -CONT %s" % (sys.argv[2], sys.argv[2])], ["wait", "tick-45", 60], ["send", "\u0003"], ["send", "exit\r"], ["exit", 20]]))' "$TICKER" "$BRAVO_UP_PID")")" \
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha
after=$(reattaches)
if [ "$((after - before))" -ge 1 ]; then
  ok "S0: the dead link forced a reattach ($((after - before)))"
else
  bad "S0: no reattach happened, the dead link was not exercised"
fi
ticks=$(ticks_of "$WORK/s.tty")
if contiguous "$ticks" 45; then
  ok "S1: a link that died under a live daemon was resumed, ticks 1..$(echo "$ticks" | wc -w) once each"
else
  bad "S1: the session was not resumed (recorded as an exit?): $(echo "$ticks" | tr ' ' '\n' | tail -10 | tr '\n' ' ')"
fi

# =============================================================== R0-R4 ======
say "R0-R4 the client's daemon dies mid-session"
# The thawed daemon re-links to alpha; R must open over that warm link again.
for _ in $(seq 1 40); do
  [ "$(grep -c "✓ alpha" "$WORK/up-bravo.log")" -ge 2 ] && break
  sleep 1
done
sleep 5
rm -f "$DB/shell-session.log"
before=$(reattaches)
# The daemon is killed outright, then started again the way its service
# manager would: the client keeps the session and reattaches over the new link.
cat > "$WORK/restart-bravo.sh" <<SH
kill -KILL $BRAVO_UP_PID
tail --pid=$BRAVO_UP_PID -f /dev/null
env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" up --dir "$WORK/bravo-drop" >"$WORK/up-bravo-2.log" 2>&1 &
SH
python3 "$WORK/drive.py" "$WORK/r.tty" "$WORK/r.json" \
  "[[\"wait\",\"tick-3\",40],[\"run\",\"sh $WORK/restart-bravo.sh\"],[\"wait\",\"tick-30\",60],[\"send\",\"\\u0003\"],[\"exit\",20]]" \
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha -- "$TICKER"
after=$(reattaches)
if [ "$((after - before))" -ge 1 ]; then
  ok "R0: the drop forced a reattach ($((after - before)))"
else
  bad "R0: no reattach happened, the drop was not exercised"
fi
python3 - "$WORK/r.tty" <<'PY' > "$WORK/r.ticks"
import re, sys
data = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')
print(' '.join(re.findall(r'tick-(\d+)', data)))
PY
ticks=$(cat "$WORK/r.ticks")
if python3 -c "
import sys
t=[int(x) for x in sys.argv[1].split()]
sys.exit(0 if t and t==list(range(1,len(t)+1)) and len(t)>=30 else 1)" "$ticks"; then
  ok "R1: the same remote program kept running across the drop, ticks 1..$(echo "$ticks" | wc -w) once each"
else
  bad "R1: the session was not resumed intact: $(echo "$ticks" | tr ' ' '\n' | head -40 | tr '\n' ' ')"
fi
# Everything the client wrote between the first and last tick is the remote
# display. Nothing of the client's own may be in it.
if python3 - "$WORK/r.tty" "$WORK/s.tty" <<'PY'
import sys
bad = 0
for path in sys.argv[1:]:
    data = open(path, 'rb').read()
    first, last = data.find(b'tick-1\r'), data.rfind(b'tick-')
    mid = data[first:last] if first >= 0 else b''
    leak = [w for w in (b'tunlion', b'ICE-CONFIG', b'TURN over', b'still reaching', b'[DEAD]', b'rotating') if w in mid]
    if leak:
        print(path, 'leaked:', leak)
        bad = 1
sys.exit(bad)
PY
then
  ok "R2: nothing of the reconnect was written into the session"
else
  bad "R2: the reconnect wrote into the remote display"
fi
# Column 0: every `tunlion` line in the whole capture is at the start of a row.
if python3 - "$WORK/r.tty" "$WORK/s.tty" "$WORK/e.tty" <<'PY'
import re, sys
bad = []
for path in sys.argv[1:]:
    data = open(path, 'rb').read()
    for m in re.finditer(rb'tunlion:', data):
        # The capture is what the terminal received. A line starts at column
        # 0 only after a CR: in raw mode the tty adds none, so a bare LF
        # leaves the next line where the last one ended (the staircase).
        # Cooked output reaches the capture as CR LF, raw output must too.
        before = data[max(0, m.start() - 16):m.start()]
        before = re.sub(rb'\x1b\[[0-9;?]*[A-Za-z]', b'', before)
        if m.start() > 0 and not before.endswith((b'\r', b'\r\n')):
            bad.append((path, data[max(0, m.start() - 20):m.start() + 30]))
for b in bad[:5]:
    print('mid-row:', b)
sys.exit(1 if bad else 0)
PY
then
  ok "R3: every line the client printed starts at column 0"
else
  bad "R3: the client printed a line mid-row (staircase)"
fi
if grep -qE 'ICE-CONFIG|tunnel up|DIRECT-CONNECT|candidate|reattach' "$DB/shell-session.log" 2>/dev/null \
   && grep -aq 'shell-session.log' "$WORK/r.tty"; then
  ok "R4: the reconnect diagnostics are in the session log, and the client said where"
else
  bad "R4: the diverted diagnostics are missing (log: $(wc -l < "$DB/shell-session.log" 2>/dev/null || echo none) lines)"
fi

echo
echo "==========================================="
echo "shell-exit gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
