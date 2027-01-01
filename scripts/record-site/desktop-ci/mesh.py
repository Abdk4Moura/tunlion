#!/usr/bin/env python3
"""A throwaway tunlion mesh for the desktop captures, on one machine.

    mesh.py up   --cli TUNLION --backend SRC/backend --work DIR
    mesh.py down --work DIR

It starts the commit's own signaling backend on a free localhost port, then
three devices, each with its own TUNLION_CONFIG_DIR and HOME under DIR:

    laptop  the owner's first device (setup --primary-device), the one the
            desktop window shows
    studio  one of the owner's devices, joined with an own-devices join key
    nas     the same

and three rules, so the Rules page is not empty: laptop may open a shell on
studio and studio may open folders on nas (timed grants), and nas may send
files to laptop.

It is the portable twin of build-1's sitemedia rig (rig.sh): the same
devices and backend, but no `script` or fifos, so it runs the same on
Linux, macOS and Windows (Git Bash or plain Python). The pairing-code
ceremony of cli/tests/lib/ceremony.sh needs a Linux pty; a join key is the
non-interactive way to add one of your own devices, and gives the same
Devices rows.

Nothing here touches a real mesh: the server is this run's localhost
backend, and DIR holds every key. DIR/env.json says how to run each device
(the desktop window reads the same variables).
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request

DEVICES = ["laptop", "studio", "nas"]
WIN = os.name == "nt"


def log(*a):
    print("mesh:", *a, file=sys.stderr, flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def dev_env(work, name, server):
    """The environment of one device: its own config dir and home."""
    home = os.path.join(work, "home-" + name)
    e = dict(os.environ)
    e.update({
        "HOME": home,
        "TUNLION_CONFIG_DIR": os.path.join(work, name),
        "TUNLION_SERVER": server,
        "TUNLION_AUTO_PROXY": "0",
        "TUNLION_L2": "1",
        "TUNLION_NONINTERACTIVE": "1",
        "TUNLION_COLOR": "never",
        "NO_COLOR": "1",
        # The desktop's own state (window route requests, the tray lock).
        "TUNLION_DESKTOP_STATE": os.path.join(work, "desktop-state-" + name),
    })
    if WIN:
        e["USERPROFILE"] = home
        e["APPDATA"] = os.path.join(home, "AppData", "Roaming")
        e["LOCALAPPDATA"] = os.path.join(home, "AppData", "Local")
    return e


def run(cli, env, *args, stdin=None, check=True, timeout=120):
    p = subprocess.run([cli, *args], env=env, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise SystemExit(f"mesh: `tunlion {' '.join(args)}` failed ({p.returncode}):\n{p.stdout}\n{p.stderr}")
    return p


def wait_health(server, secs=60):
    end = time.time() + secs
    while time.time() < end:
        try:
            with urllib.request.urlopen(server + "/api/health", timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def start_backend(work, backend, python):
    port = free_port()
    server = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    # The gate fixture's settings (rig.sh): a long ping window, no claim
    # limit. eventlet where it imports; Flask's threading server elsewhere.
    env.update({"PORT": str(port), "FIL_CLAIM_LIMIT": "1000000", "FIL_PING_TIMEOUT": "120",
                "FIL_PING_INTERVAL": "25", "PYTHONUNBUFFERED": "1"})
    mode = os.environ.get("RS_ASYNC_MODE") or ("threading" if WIN else "eventlet")
    env["FIL_ASYNC_MODE"] = mode
    if mode == "eventlet":
        env["FIL_SELF_MONKEYPATCH"] = "1"
    logf = open(os.path.join(work, "backend.log"), "w")
    kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WIN else {"start_new_session": True}
    p = subprocess.Popen([python, "app.py"], cwd=backend, env=env, stdout=logf, stderr=subprocess.STDOUT, **kw)
    with open(os.path.join(work, "backend.pid"), "w") as f:
        f.write(str(p.pid))
    if not wait_health(server):
        log(open(os.path.join(work, "backend.log")).read()[-3000:])
        raise SystemExit("mesh: the backend did not answer /api/health")
    log(f"backend ({mode}) at {server}")
    return server


def up(a):
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    server = start_backend(work, os.path.abspath(a.backend), a.python)
    for n in DEVICES:
        os.makedirs(os.path.join(work, "home-" + n), exist_ok=True)
        os.makedirs(os.path.join(work, n + "-drop"), exist_ok=True)
        if WIN:
            os.makedirs(os.path.join(work, "home-" + n, "AppData", "Local"), exist_ok=True)
            os.makedirs(os.path.join(work, "home-" + n, "AppData", "Roaming"), exist_ok=True)
    envs = {n: dev_env(work, n, server) for n in DEVICES}
    rec = os.path.join(work, "laptop.rec.txt")

    # laptop: the owner's first device. The recovery phrase goes to a file
    # in DIR (it dies with the runner) and is only ever piped to the CLI.
    run(a.cli, envs["laptop"], "--server", server, "setup", "--posture", "files", "--primary-device",
        "--name", "laptop", "--phrase-out", rec, "--yes")
    run(a.cli, envs["laptop"], "up", "--detach", "--dir", os.path.join(work, "laptop-drop"))
    phrase = open(rec).read()

    # studio and nas: own devices, each with a single-use join key.
    for n in DEVICES[1:]:
        p = run(a.cli, envs["laptop"], "join-key", "create", "--own-devices", "--name", n, "--expires", "2h",
                "--phrase-file", "-", "--json", stdin=phrase)
        token = json.loads(p.stdout)["token"]
        run(a.cli, envs[n], "--name-as", n, "up", "--join-key-file", "-", "--detach",
            "--dir", os.path.join(work, n + "-drop"), stdin=token)
        log(f"{n} joined")

    # Wait until laptop lists both as its own, online.
    end = time.time() + 120
    while True:
        p = run(a.cli, envs["laptop"], "devices", "--json", check=False)
        listed = p.stdout
        if all(f'"{n}"' in listed for n in DEVICES[1:]) and listed.count('"online": true') + listed.count('"online":true') >= 2:
            break
        if time.time() > end:
            log("devices after 120 s:\n" + listed + p.stderr)
            break
        time.sleep(2)

    # Rules: a timed shell grant and a files grant, both signed by the owner.
    for args in (["grant", "laptop", "shell", "--on", "studio", "--until", "8h"],
                 ["grant", "studio", "folders", "--on", "nas", "--until", "1d"],
                 ["grant", "nas", "files", "--on", "laptop"]):
        # On laptop itself the device signs at once; on another device the
        # change is queued and confirmed below with the recovery phrase.
        p = run(a.cli, envs["laptop"], *args, "--json", check=False)
        log(f"{' '.join(args)}: rc {p.returncode} {p.stdout.strip()[:300]} {p.stderr.strip()[:300]}")
    p = run(a.cli, envs["laptop"], "pending", "confirm", "--phrase-file", "-", "--yes", stdin=phrase, check=False)
    log(f"pending confirm: rc {p.returncode} {p.stdout.strip()[:300]} {p.stderr.strip()[:300]}")

    with open(os.path.join(work, "env.json"), "w") as f:
        json.dump({"server": server, "devices": {n: {k: envs[n][k] for k in envs[n] if k.startswith(("TUNLION", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "NO_COLOR"))} for n in DEVICES}}, f, indent=1)
    log("up: " + run(a.cli, envs["laptop"], "devices", check=False).stdout)
    p = run(a.cli, envs["laptop"], "rules", check=False)
    log("rules: " + p.stdout + p.stderr)


def down(a):
    work = os.path.abspath(a.work)
    try:
        server = json.load(open(os.path.join(work, "env.json")))["server"]
    except Exception:
        server = ""
    if a.cli and server:
        for n in DEVICES:
            subprocess.run([a.cli, "down", "--yes"], env=dev_env(work, n, server), capture_output=True, timeout=60)
    try:
        pid = int(open(os.path.join(work, "backend.pid")).read())
        if WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)
        else:
            os.killpg(pid, signal.SIGTERM)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["up", "down"])
    ap.add_argument("--cli", default="")
    ap.add_argument("--backend", default="")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--work", required=True)
    a = ap.parse_args()
    up(a) if a.cmd == "up" else down(a)


if __name__ == "__main__":
    main()
