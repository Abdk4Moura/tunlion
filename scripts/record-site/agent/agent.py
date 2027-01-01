#!/usr/bin/env python3
"""A small scripted coding agent, for the recordings.

It behaves the way a coding agent given tunlion does: every remote step is
`tunlion exec <device> -- ...`; it reads the exit code, and when tunlion
refuses (exit 4, a line on stderr) it either asks for access with the same
exec plus `--request --for <window>` (what tunlion's own refusal tells it to
run) or stops. Nothing it prints is made up: each line is its own plan, the
command it ran, the command's output, or tunlion's refusal (first line,
verbatim).

  agent.py PLAN.json

PLAN: {"task": "...", "steps": [{"id": "clone", "say": "...", "on": "build-box",
        "cwd": "/dir", "argv": [...], "ask": "1h", "last": true}, ...]}

AGENT_EVENTS (a file, optional): one line per event ("start ID", "end ID
EXIT") for the recorder to follow; it is not shown.
"""
import json
import os
import subprocess
import sys
import threading
import time

TL = os.environ.get("TL", "tunlion")
PACE = float(os.environ.get("AGENT_PACE", "1"))
EVENTS = os.environ.get("AGENT_EVENTS")
DIM, BOLD, GREEN, RED, CYAN, YEL, RESET = "\033[2m", "\033[1m", "\033[32m", "\033[31m", "\033[36m", "\033[33m", "\033[0m"
DENIED = 4  # tunlion's exit code for a refusal


def event(s):
    if EVENTS:
        with open(EVENTS, "a") as f:
            f.write(f"{time.time():.3f} {s}\n")


def out(s=""):
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def pause(s):
    time.sleep(s * PACE)


def say(text):
    out(f"{CYAN}agent>{RESET} {text}")
    pause(1.0)


def quote(a):
    if a and all(c.isalnum() or c in "-_./:@=~%+," for c in a):
        return a
    return "'" + a.replace("'", "'\\''") + "'"


def run(argv, live_err=False):
    """Run, streaming stdout indented (and stderr dimmed as it arrives with
    live_err); return (exit, stderr lines)."""
    out(f"{DIM}  $ {' '.join(quote(a) for a in argv)}{RESET}")
    pause(0.4)
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    err = []

    def pump_err():
        for line in p.stderr:
            err.append(line.rstrip("\n"))
            if live_err:
                out(f"{DIM}    {line.strip()}{RESET}")
    t = threading.Thread(target=pump_err, daemon=True)
    t.start()
    for line in p.stdout:
        out("    " + line.rstrip("\n"))
    p.wait()
    t.join(timeout=3)
    return p.returncode, err


def refusal(err):
    """tunlion's refusal sentence: the first `Error:` line, verbatim."""
    for line in err:
        if line.startswith("Error: "):
            return line[len("Error: "):]
    return None


def step(s):
    event(f"start {s['id']}")
    if s.get("say"):
        say(s["say"])
    base = [TL, "exec", s["on"]] + (["--cwd", s["cwd"]] if s.get("cwd") else [])
    code, err = run(base + ["--"] + s["argv"])
    why = refusal(err) if code == DENIED else None
    if why is None:
        for line in err:
            out(f"    {line}")
        out(f"  {GREEN if code == 0 else RED}exit {code}{RESET}")
        event(f"end {s['id']} {code}")
        pause(0.8)
        return code == 0
    out(f"  {RED}exit {code}{RESET}  {YEL}tunlion refused:{RESET} {why}")
    event(f"refused {s['id']}")
    pause(1.6)
    if s.get("ask"):
        say(f"No access to {s['on']}. Asking its owner for {s['ask']}; my command runs once approved.")
        argv = [TL, "exec", s["on"], "--request", "--for", s["ask"]] + base[3:] + ["--"] + s["argv"]
        event(f"ask {s['id']}")
        code, err = run(argv, live_err=True)
        out(f"  {GREEN if code == 0 else RED}exit {code}{RESET}")
        event(f"end {s['id']} {code}")
        pause(0.8)
        return code == 0
    event(f"end {s['id']} {code}")
    return False


def main():
    plan = json.load(open(sys.argv[1]))
    if plan.get("task"):
        say(f"Task: {plan['task']}")
    for s in plan["steps"]:
        ok = step(s)
        if not ok and s.get("on_refusal"):
            say(s["on_refusal"])
        if not ok and s.get("stop", True):
            break
    event("done")
    pause(1.0)


if __name__ == "__main__":
    main()
