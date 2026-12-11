#!/usr/bin/env python3
"""Drive a command in a real pseudo-terminal, step by step, for gates that
need a person at the prompt (an owner-proof screen, a number to read).

    pty_steps.py LOG STEPS_JSON -- COMMAND...

STEPS_JSON is a list of steps, run in order. Each waits for its regex in the
output seen since the previous step (ANSI codes stripped), up to `timeout`
seconds (default 60), then acts:

    {"expect": "Confirm and apply", "send": "y\\r"}
    {"expect": "filament-invite:v2:(\\S+)", "save": "/path/token.txt",
     "sh": "some command run with the match saved first"}

`wait` lets the output run on that many seconds first (a key read starts
after its line is drawn); `save` writes the whole match to a file; `sh` runs a shell command and waits
for it. The transcript goes to LOG. Exit: the command's own exit code, 98
when a step timed out (the command is killed), 97 on a step's `sh` failing.
"""
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>]|\r")


def main():
    log_path, steps_path = sys.argv[1], sys.argv[2]
    cmd = sys.argv[sys.argv.index("--") + 1:]
    steps = json.load(open(steps_path))
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    # A real window size: screens that draw a QR or a box read it.
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 160, 0, 0))
    log = open(log_path, "wb")
    seen = b""

    def pump(deadline):
        nonlocal seen
        while time.time() < deadline:
            r, _, _ = select.select([fd], [], [], 0.2)
            if fd in r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    return False
                if not chunk:
                    return False
                log.write(chunk)
                log.flush()
                seen += chunk
                return True
        return True

    for step in steps:
        rx = re.compile(step["expect"].encode())
        deadline = time.time() + step.get("timeout", 60)
        m = None
        alive = True
        while time.time() < deadline:
            m = rx.search(ANSI.sub(b"", seen))
            if m:
                break
            if not alive:
                break
            alive = pump(min(deadline, time.time() + 0.5))
        if not m:
            log.write(b"\n[pty_steps] timed out waiting for: " + step["expect"].encode() + b"\n")
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            sys.exit(98)
        seen = ANSI.sub(b"", seen)[m.end():]
        if "wait" in step:
            # Let the screen settle (a key read starts after its line is drawn).
            pump(time.time() + float(step["wait"]))
        if "save" in step:
            with open(step["save"], "wb") as f:
                f.write(m.group(0))
        if "sh" in step:
            if subprocess.call(step["sh"], shell=True) != 0:
                log.write(b"\n[pty_steps] step command failed: " + step["sh"].encode() + b"\n")
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                sys.exit(97)
        if "send" in step:
            os.write(fd, step["send"].encode())
    # Drain to the end: until the pty closes, at most `drain` seconds.
    end = time.time() + float(os.environ.get("PTY_STEPS_DRAIN", "120"))
    while time.time() < end and pump(time.time() + 1.0):
        pass
    if time.time() >= end:
        log.write(b"\n[pty_steps] the command did not end; killed\n")
        os.kill(pid, signal.SIGKILL)
    _, status = os.waitpid(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
    sys.exit(rc if rc >= 0 else 128 - rc)


if __name__ == "__main__":
    main()
