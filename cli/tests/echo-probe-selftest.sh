#!/usr/bin/env bash
# The keystroke echo probe (lib/echo_probe.py, the link-latency gate's L4)
# times a keystroke until ITS echo, never until some other byte that happens
# to be the same character. A remote prompt holds letters ("runner@fv-az..."),
# and a shell redraws it as a key arrives: a probe that typed letters counted
# the redraw as the echo and reported 0.5 ms over a 100 ms path.
#
#   ./echo-probe-selftest.sh
#
# Gate:
#   E1 the probe, against a fake remote that redraws a prompt holding every
#      letter, digit and common prompt sign the moment a key arrives and
#      echoes the key itself 100 ms later, reports every keystroke at 100 ms
#      or more
#   E2 the same with a shell-integration prompt (OSC 3008 carrying cwd,
#      hostname and ids): control-sequence bytes are not prompt text and must
#      not consume the marker alphabet, so every keystroke is still timed to
#      its own echo
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-echo-probe.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
LAG_MS=100
cat >"$WORK/fake_remote.py" <<'PY'
import os, select, sys, termios, tty, time
lag = float(sys.argv[1]) / 1000
fd = sys.stdin.fileno()
tty.setraw(fd, termios.TCSANOW)  # keep what was typed; from here the fake echoes, not the line discipline
prompt = b"\r" + bytes(range(0x61, 0x7b)) + b"0123456789@:~$#-./ \x1b[?2004h"
out = sys.stdout.buffer
line = b""
ready = False
due = []  # (when, key): the echo of each key, LAG after it arrived
while True:
    now = time.monotonic()
    while due and due[0][0] <= now:
        out.write(due.pop(0)[1]); out.flush()
    # Wait for the next key or the next echo that falls due, whichever is first.
    r, _, _ = select.select([fd], [], [], max(0.0, due[0][0] - now) if due else None)
    if not r:
        continue
    b = os.read(fd, 1)
    if not b:
        break
    if not ready:
        # The probe's first command (it may have been typed before the raw
        # switch, so its end is a CR or an LF).
        line += b
        if b in (b"\r", b"\n") and b"RE''ADY" in line:
            out.write(b"\r\nREADY\r\n" + prompt); out.flush()
            ready, line = True, b""
        continue
    if b == b"\x15":
        line = b""
        continue
    line += b
    if line.endswith(b"exit\r") or line.endswith(b"exit\n"):
        break
    # A shell redraws its line as a key arrives; the key's echo comes LAG later.
    out.write(prompt); out.flush()
    due.append((time.monotonic() + lag, b))
PY
out=$(timeout 60 python3 "$HERE/lib/echo_probe.py" 20 python3 "$WORK/fake_remote.py" "$LAG_MS")
echo "## probe against a fake remote with a ${LAG_MS} ms echo: $out"
if python3 -c "
import json,sys
d=json.loads(sys.argv[1]); ms=d.get('ms',[])
sys.exit(0 if 'error' not in d and len(ms)==20 and min(ms) >= $LAG_MS - 2 else 1)" "$out"; then
  echo "PASS: E1 every keystroke timed to its own echo (each >= ${LAG_MS} ms)"
else
  echo "FAIL: E1 the probe counted a keystroke before its echo: $out"
  exit 1
fi

# E2: shell-integration prompt (OSC 3008 metadata) around the visible prompt.
# The control bytes hold many punctuation characters but are not prompt text;
# the probe must still choose 20 markers and time each to its own echo.
cat >"$WORK/fake_remote_osc.py" <<'PY'
import os, select, sys, termios, tty, time
lag = float(sys.argv[1]) / 1000
fd = sys.stdin.fileno()
tty.setraw(fd, termios.TCSANOW)
prompt = (b"\r\x1b]3008;end=4d55fdd2-44eb-4c4f-81f7-7a1bd1af02e8;exit=success\x1b\\"
          b"\x1b]3008;start=7773a48c-99ee-4f8a-85cc-482f51eae03d;type=shell;"
          b"machineid=5ccdd1910c0641b2af53aac32049f007;user=root;hostname=runnervmee2he;"
          b"bootid=328a4558-406e-4369-99f5-bca4568ab4ff;pid=11582;"
          b"cwd=/home/runner/work/_temp/latency/wt-link-latency.MvvcL1/home\x1b\\"
          b"root@runnervmee2he:~# ")
out = sys.stdout.buffer
line = b""
ready = False
due = []
while True:
    now = time.monotonic()
    while due and due[0][0] <= now:
        out.write(due.pop(0)[1]); out.flush()
    r, _, _ = select.select([fd], [], [], max(0.0, due[0][0] - now) if due else None)
    if not r:
        continue
    b = os.read(fd, 1)
    if not b:
        break
    if not ready:
        line += b
        if b in (b"\r", b"\n") and b"RE''ADY" in line:
            out.write(b"\r\nREADY\r\n" + prompt); out.flush()
            ready, line = True, b""
        continue
    if b == b"\x15":
        line = b""
        continue
    line += b
    if line.endswith(b"exit\r") or line.endswith(b"exit\n"):
        break
    out.write(prompt); out.flush()
    due.append((time.monotonic() + lag, b))
PY
out=$(timeout 60 python3 "$HERE/lib/echo_probe.py" 20 python3 "$WORK/fake_remote_osc.py" "$LAG_MS")
echo "## probe against a fake remote with an OSC 3008 prompt and a ${LAG_MS} ms echo: $out"
if python3 -c "
import json,sys
d=json.loads(sys.argv[1]); ms=d.get('ms',[])
sys.exit(0 if 'error' not in d and len(ms)==20 and min(ms) >= $LAG_MS - 2 else 1)" "$out"; then
  echo "PASS: E2 every keystroke timed to its own echo with an OSC 3008 prompt (each >= ${LAG_MS} ms)"
else
  echo "FAIL: E2 the probe lost keystrokes or counted a redraw in an OSC 3008 prompt: $out"
  exit 1
fi
