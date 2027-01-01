#!/usr/bin/env python3
"""The owner's rehearsal: his real flows, run by a machine before he is asked.

Started by scripts/owner-rehearsal.sh (which sets up the X tools and the
Android SDK paths); see docs/owner-rehearsal.md. One commit's CLI, desktop
AppImage and Android APK; the owner is the desktop app on a private X
display; the phone is a fresh Android emulator; everything talks to a local
signaling backend on a free port. Nothing touches the box's own tunlion
service, the operator's HOME or any live mesh.

Every step has a hard time limit and ends in one plain line:
    PASS <step>: <what held>
    FAIL <step>: <what did not>
A step that depends on a failed one is SKIP. Exit 0 only when every step
passed, 1 on any FAIL, 3 when a precondition is unmet (nothing measured).
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_SLUG = "Abdk4Moura/tunlion"
ANDROID_PKG = "com.tunlion.android"
DESK_NAME = "rehearsal-desk"
PHONE_NAME = "rehearsal-phone"

class Refused(Exception):
    """A precondition is unmet: report nothing measured (exit 3)."""


class StepFailed(Exception):
    pass


class StepTimeout(Exception):
    pass


class StepSkipped(Exception):
    """This box cannot run the step (named why): the run is not a full pass."""


def _alarm(_sig, _frm):
    raise StepTimeout()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Run:
    def __init__(self, args):
        self.args = args
        self.sha = args.sha
        self.work = Path(args.work).resolve()
        self.out = Path(args.out).resolve()
        for d in ("shots", "logs"):
            (self.out / d).mkdir(parents=True, exist_ok=True)
        self.tmp = self.out / "run"
        self.tmp.mkdir(exist_ok=True)
        self.results = {}
        self.procs = []
        self.log_f = open(self.out / "rehearsal.log", "a", buffering=1)
        self.step = ""
        self.shot_n = 0
        self.extra_fails = 0

    # ---- reporting -------------------------------------------------------
    def log(self, msg):
        line = f"{time.strftime('%H:%M:%S')} [{self.step or '-'}] {msg}"
        self.log_f.write(line + "\n")
        if self.args.verbose:
            print(line, flush=True)

    def extra_verdict(self, kind, step, text):
        """A finding inside a step that does not stop it (counted as a FAIL)."""
        self.extra_fails += kind == "FAIL"
        self.verdict(kind, step, text)

    def verdict(self, kind, step, text):
        line = f"{kind} {step}: {text}"
        print(line, flush=True)
        self.log_f.write(line + "\n")
        with open(self.out / "report.txt", "a") as f:
            f.write(line + "\n")

    # ---- processes -------------------------------------------------------
    def sh(self, argv, timeout=60, env=None, check=True, input=None, cwd=None):
        self.log("$ " + " ".join(str(a) for a in argv))
        try:
            r = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout,
                               env=env, input=input, cwd=cwd)
        except subprocess.TimeoutExpired:
            raise StepFailed(f"'{' '.join(str(a) for a in argv[:4])}' did not end within {timeout} s")
        if r.stdout.strip():
            self.log("  > " + r.stdout.strip()[-2000:].replace("\n", "\n  > "))
        if r.stderr.strip():
            self.log("  ! " + r.stderr.strip()[-2000:].replace("\n", "\n  ! "))
        if check and r.returncode != 0:
            raise StepFailed(f"'{' '.join(str(a) for a in argv[:4])}' exited {r.returncode}: "
                             f"{(r.stderr or r.stdout).strip().splitlines()[-1:] or ''}")
        return r

    def spawn(self, argv, log, env=None, cwd=None):
        self.log("& " + " ".join(str(a) for a in argv) + f"  > {log}")
        f = open(log, "ab")
        p = subprocess.Popen([str(a) for a in argv], stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env=env, cwd=cwd, start_new_session=True)
        self.procs.append(p)
        return p

    def wait_for(self, what, fn, timeout, every=0.5):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            last = fn()
            if last:
                return last
            time.sleep(every)
        raise StepFailed(f"{what} (waited {timeout} s)")

    def cleanup(self):
        self.step = "cleanup"
        for hook in getattr(self, "cleanups", []):
            try:
                hook()
            except Exception as e:  # cleanup never masks the verdict
                self.log(f"cleanup: {e}")
        for p in reversed(self.procs):
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        time.sleep(1)
        for p in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass

    def on_cleanup(self, fn):
        self.__dict__.setdefault("cleanups", []).insert(0, fn)


# =========================================================================
# Step 1: the commit's three artifacts, and the version each reports.

def gh_artifact(run, name, dest):
    """Download the newest unexpired CI artifact `name` built from run.sha."""
    r = run.sh(["gh", "api", "-X", "GET", f"repos/{REPO_SLUG}/actions/artifacts", "-f", f"name={name}",
                "-f", "per_page=100"], timeout=60)
    arts = [a for a in json.loads(r.stdout).get("artifacts", [])
            if not a.get("expired") and a.get("workflow_run", {}).get("head_sha") == run.sha]
    if not arts:
        return None
    a = sorted(arts, key=lambda a: a["created_at"])[-1]
    dest.mkdir(parents=True, exist_ok=True)
    run.sh(["gh", "run", "download", str(a["workflow_run"]["id"]), "-R", REPO_SLUG, "-n", name, "-D", dest],
           timeout=600)
    return a["workflow_run"]["id"]


def step_artifacts(run):
    sha = run.sha
    cache = run.work / "cache" / sha
    cache.mkdir(parents=True, exist_ok=True)
    src = run.work / "src"
    # The source of this commit: the CLI is built from it, the backend runs from it.
    if not (src / ".git").exists():
        run.sh(["git", "clone", "-q", "--filter=blob:none", f"https://github.com/{REPO_SLUG}.git", src], timeout=900)
    tree = cache / "src"
    if not (tree / ".git").exists():
        run.sh(["git", "-C", src, "fetch", "-q", "origin", sha], timeout=300)
        run.sh(["git", "-C", src, "worktree", "add", "-f", "--detach", tree, sha], timeout=300)
    run.src = tree

    # The CLI: given, cached, or built here (release, as the AppImage bundles it).
    cli = Path(run.args.cli) if run.args.cli else cache / "tunlion"
    if not cli.exists():
        env = dict(os.environ, CARGO_TARGET_DIR=str(run.work / "target"))
        run.log("building the CLI (release) at " + sha)
        run.sh(["nice", "-n", "10", "cargo", "build", "--release", "--locked", "-p", "tunlion"], timeout=3000,
               env=env, cwd=tree)
        shutil.copy2(run.work / "target" / "release" / "tunlion", cli)
    run.cli = cli

    # The AppImage: given, or the desktop-weight artifact of this commit.
    if run.args.appimage:
        appimage = Path(run.args.appimage)
    else:
        d = cache / "desktop"
        found = list(d.glob("**/*.AppImage"))
        if not found and gh_artifact(run, f"tunlion-desktop-Linux-{sha}", d) is None:
            raise Refused(f"no desktop AppImage built from {sha[:9]}: run desktop-weight on a branch at that "
                          f"commit (gh workflow run desktop-weight.yml --ref BRANCH) or pass --appimage")
        found = list(d.glob("**/*.AppImage"))
        if not found:
            raise Refused(f"the desktop artifact of {sha[:9]} holds no AppImage")
        appimage = found[0]
    appdir = run.tmp / "app"
    if not appdir.exists():
        appimage.chmod(0o755)
        run.sh([appimage, "--appimage-extract"], timeout=180, cwd=run.tmp)
        (run.tmp / "squashfs-root").rename(appdir)
    run.appdir = appdir
    run.app_cli = appdir / "usr" / "bin" / "tunlion"

    # The APK: given, or the Android workflow's debug APK of this commit.
    if run.args.apk:
        apk = Path(run.args.apk)
    else:
        d = cache / "apk"
        found = list(d.glob("**/app-debug.apk"))
        if not found and gh_artifact(run, "tunlion-android-debug", d) is None:
            raise Refused(f"no Android debug APK built from {sha[:9]}: run the Android workflow at that commit "
                          f"or pass --apk")
        apk = list(d.glob("**/app-debug.apk"))[0]
    run.apk = apk

    # Every actor reports this exact commit.
    short = sha[:7]
    v_cli = run.sh([run.cli, "--version"]).stdout.strip()
    v_app = run.sh([run.app_cli, "--version"]).stdout.strip()
    aapt = sorted(Path(os.environ["ANDROID_HOME"], "build-tools").glob("*/aapt2"))[-1]
    res = run.sh([aapt, "dump", "resources", apk], timeout=120).stdout
    m = re.search(r"string/build_sha\s*\n\s*\(\)\s*\"([0-9a-f]+)\"", res)
    v_apk = m.group(1) if m else "?"
    badge = run.sh([aapt, "dump", "badging", apk], timeout=120).stdout
    m = re.search(r"versionName='([^']+)'", badge)
    v_apk_name = m.group(1) if m else "?"
    (run.out / "logs" / "versions.txt").write_text(
        f"commit   {sha}\ncli      {v_cli}\nappimage {v_app}\napk      {v_apk_name} build_sha={v_apk}\n")
    wrong = []
    if f"({short}" not in v_cli:
        wrong.append(f"CLI says '{v_cli}'")
    if f"({short}" not in v_app:
        wrong.append(f"the AppImage's tunlion says '{v_app}'")
    if not sha.startswith(v_apk):
        wrong.append(f"the APK's build_sha is '{v_apk}'")
    semver = v_cli.split()[1] if len(v_cli.split()) > 1 else "?"
    if v_apk_name != semver:
        wrong.append(f"the APK's versionName is '{v_apk_name}', the CLI's {semver}")
    if wrong:
        raise StepFailed("not every actor is this commit: " + "; ".join(wrong))
    return f"CLI, AppImage and APK all report {semver} at {sha[:9]}"


# =========================================================================
# The local signaling backend (the repo's own, from this commit).

def step_backend(run):
    run.port = free_port()
    run.server = f"http://127.0.0.1:{run.port}"
    py = os.environ.get("TUNLION_TEST_VENV", "python3")
    env = dict(os.environ, PORT=str(run.port), FIL_ASYNC_MODE="eventlet", FIL_SELF_MONKEYPATCH="1",
               FIL_CLAIM_LIMIT="1000000", FIL_PING_TIMEOUT="120", FIL_PING_INTERVAL="25")
    run.backend_log = run.out / "logs" / "backend.log"
    run.spawn([py, "app.py"], run.backend_log, env=env, cwd=run.src / "backend")

    def healthy():
        try:
            return subprocess.run(["curl", "-fsS", "--max-time", "2", run.server + "/api/health"],
                                  capture_output=True, timeout=5).returncode == 0
        except subprocess.TimeoutExpired:
            return False
    run.wait_for(f"the backend did not answer on {run.server}", healthy, 40)

    def tel():
        lines = [l for l in run.backend_log.read_text(errors="replace").splitlines() if l.startswith("TEL ")]
        (run.out / "logs" / "tel.log").write_text("\n".join(lines) + "\n")
    run.on_cleanup(tel)
    return f"backend on {run.server}"


# =========================================================================
# A device's CLI, with its own config, HOME and the local backend.

class Device:
    def __init__(self, run, name, exe):
        self.run, self.name, self.exe = run, name, exe
        self.root = run.tmp / name
        self.home = self.root / "home"
        self.cfg = self.root / "cfg"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg.mkdir(parents=True, exist_ok=True)

    def env(self, **extra):
        e = {k: v for k, v in os.environ.items() if not k.startswith("TUNLION_")}
        e.update(HOME=str(self.home), TUNLION_CONFIG_DIR=str(self.cfg), TUNLION_SERVER=self.run.server,
                 TUNLION_NONINTERACTIVE="1", NO_COLOR="1", XDG_CONFIG_HOME=str(self.home / ".config"),
                 XDG_RUNTIME_DIR=str(self.root / "xdg-run"))
        (self.root / "xdg-run").mkdir(mode=0o700, exist_ok=True)
        e.update(extra)
        return e

    def cli(self, *args, timeout=60, check=True, input=None):
        return self.run.sh([self.exe, *args], timeout=timeout, env=self.env(), check=check, input=input)

    def json(self, *args, timeout=30):
        r = self.cli(*args, "--json", timeout=timeout, check=False)
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            raise StepFailed(f"'{' '.join(args)} --json' on {self.name} gave no JSON: {r.stdout[-200:]!r}")

    def devices(self):
        d = self.json("devices")
        data = d.get("data", d)
        return data.get("devices", []) if isinstance(data, dict) else []

    def stop(self):
        self.cli("down", "--yes", timeout=30, check=False)

    def row(self, name):
        """This device's `devices --json` row for `name` (by name or command name), or None."""
        for r in self.devices():
            if name in (r.get("name"), r.get("commandName")):
                return r
        return None

    def online(self, name):
        r = self.row(name)
        return r if r and (r.get("online") or r.get("status") == "online") else None


def step_owner_setup(run):
    desk = Device(run, "desk", run.app_cli)
    run.desk = desk
    desk.cli("setup", "--posture", "files", "--primary-device", "--name", DESK_NAME,
             "--phrase-out", str(desk.root / "phrase.txt"), "--yes", timeout=90)
    run.on_cleanup(desk.stop)
    return f"{DESK_NAME} is the owner's primary device (file owner key), config {desk.cfg}"


# =========================================================================
# The desktop app, on a private X display and D-Bus session bus.

class Desktop:
    """Drives the AppImage's window through its accessibility tree (lib/bus.py)."""

    def __init__(self, run):
        self.run = run
        self.bin = run.appdir / "usr" / "bin"
        self.win = None
        self.wpid = None

    def bus(self, *args, timeout=20):
        return self.run.sh(["python3", HERE / "lib" / "bus.py", *args], timeout=timeout, check=False,
                           env=self.run.xenv)

    def find_window(self):
        r = subprocess.run(["pgrep", "-f", f"^{self.bin}/tunlion-popover --window"], capture_output=True, text=True)
        pids = r.stdout.split()
        if not pids:
            return False
        for w in subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", pids[0]], capture_output=True,
                                text=True, env=self.run.xenv).stdout.split():
            self.win, self.wpid = w, pids[0]
            return True
        return False

    def tree(self):
        t = self.bus("a11y-dump", self.wpid, "1200").stdout
        (self.run.tmp / "desk-tree.txt").write_text(t)
        return t

    def has(self, rx):
        return re.search(rx, self.tree(), re.M)

    def wait_has(self, rx, timeout, what):
        return self.run.wait_for(what, lambda: self.has(rx), timeout, every=0.7)

    def wait_row(self, name_rx, timeout, what):
        """A device's row in the sidebar. Your own offline devices sit in the
        "Show N offline" fold (devices-view-spec 3.2; window.rs side_items),
        so a person opens the fold to find one; this does the same."""
        rx = rf"\[page tab[^\]]*\] {name_rx}"

        def seen():
            t = self.tree()
            if re.search(rx, t, re.M):
                return True
            if re.search(r"\[push button[^\]]*\] Show \d+ offline", t):
                self.click(r"Show \d+ offline.*", "push button")
            return False
        return self.run.wait_for(what, seen, timeout, every=0.7)

    def click(self, name_rx, role=None):
        args = ["a11y-find", self.wpid, name_rx] + ([role] if role else [])
        r = self.bus(*args)
        if r.returncode != 0 or not r.stdout.split():
            raise StepFailed(f"the window shows no element named /{name_rx}/")
        x, y = r.stdout.split()[:2]
        self.run.sh(["xdotool", "windowactivate", "--sync", self.win], check=False, env=self.run.xenv, timeout=10)
        self.run.sh(["xdotool", "mousemove", "--window", self.win, x, y], env=self.run.xenv, timeout=10)
        time.sleep(0.1)
        self.run.sh(["xdotool", "click", "1"], env=self.run.xenv, timeout=10)
        time.sleep(0.5)

    def type(self, text):
        self.run.sh(["xdotool", "type", "--delay", "40", "--", text], env=self.run.xenv, timeout=30)

    def shot(self, what):
        self.run.shot_n += 1
        f = self.run.out / "shots" / f"{self.run.shot_n:02d}-desktop-{what}.png"
        # The app's window only (import -window ID), never the screen.
        self.run.sh(["import", "-window", self.win, f], env=self.run.xenv, timeout=20, check=False)


def start_x(run):
    """Xvfb + openbox + a private session bus with the a11y and tray services."""
    xroot = os.environ.get("XROOT")
    if not xroot or not Path(xroot, "wrap").is_dir():
        raise Refused("XROOT is not set to the unpacked X tools (see docs/owner-rehearsal.md)")
    disp = None
    # Each lane has its own range of display numbers, so lanes started
    # together never race for the same one.
    base = run.args.display_base
    for n in range(base, base + 20):
        if not Path(f"/tmp/.X11-unix/X{n}").exists() and not Path(f"/tmp/.X{n}-lock").exists():
            disp = f":{n}"
            break
    env = dict(os.environ)
    env["DISPLAY"] = disp
    env.pop("WAYLAND_DISPLAY", None)
    run.spawn(["Xvfb", disp, "-screen", "0", "1600x1000x24", "-xkbdir", f"{xroot}/usr/share/X11/xkb",
               "-nolisten", "tcp"], run.out / "logs" / "xvfb.log", env=env)
    run.wait_for("Xvfb did not start", lambda: subprocess.run(["xdpyinfo", "-display", disp], capture_output=True,
                                                               env=env).returncode == 0, 20)
    run.spawn(["openbox"], run.out / "logs" / "openbox.log", env=env)
    busdir = run.tmp / "bus"
    busdir.mkdir(exist_ok=True)
    conf = busdir / "bus.conf"
    conf.write_text(f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path={busdir}/sock</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
""")
    run.spawn(["dbus-daemon", f"--config-file={conf}", "--nofork"], run.out / "logs" / "dbus.log", env=env)
    run.wait_for("the private bus did not start", lambda: (busdir / "sock").exists(), 10, every=0.1)
    env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={busdir}/sock"
    env.pop("AT_SPI_BUS_ADDRESS", None)
    ready = busdir / "ready"
    run.spawn(["python3", HERE / "lib" / "bus.py", "serve", ready], run.out / "logs" / "buspy.log", env=env)
    run.wait_for("lib/bus.py did not start", ready.exists, 10, every=0.1)
    reg = os.environ.get("REHEARSAL_REGISTRYD", f"{xroot}/wrap/at-spi2-registryd")
    env_nodisp = {k: v for k, v in env.items() if k != "DISPLAY"}
    run.spawn([reg], run.out / "logs" / "registryd.log", env=env_nodisp)
    time.sleep(0.5)
    run.xenv = env


def open_window(run, d):
    """Wait for the app's window; close the tray's first-run popover (Done)."""
    run.wait_for("no desktop window within 60 s", d.find_window, 60)
    time.sleep(2)
    fp = subprocess.run(["pgrep", "-f", f"^{d.bin}/tunlion-popover .*--first"], capture_output=True,
                        text=True).stdout.split()
    if fp:
        sw, sp = d.win, d.wpid
        w = subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", fp[0]], capture_output=True, text=True,
                           env=run.xenv).stdout.split()
        if w:
            d.win, d.wpid = w[0], fp[0]
            try:
                d.click("Done", "push button")
            except StepFailed:
                os.kill(int(fp[0]), signal.SIGTERM)
        d.win, d.wpid = sw, sp
    d.find_window()


def step_desktop_launch(run):
    start_x(run)
    desk = run.desk
    d = Desktop(run)
    run.desktop = d
    # Every command the app runs is logged, then run by the app's own tunlion.
    calls = run.out / "logs" / "desktop-calls.log"
    wrapper = run.tmp / "desk-cli"
    # A code's or a join key's output is also kept (the outcome line, the key
    # the window shows masked), for the checks and the evidence.
    run.desk_out = run.out / "logs" / "desktop-cli-out.log"
    # `up` is exec'd (the tray owns that pid); every other call is timed.
    wrapper.write_text(f"""#!/bin/bash
t0=$(date +%s%N)
case "$1" in
  up) echo "$(date +%H:%M:%S.%3N) $*" >> {calls}; exec {run.app_cli} "$@";;
  add|join-key) {run.app_cli} "$@" | tee -a {run.desk_out}; rc=${{PIPESTATUS[0]}};;
  *) {run.app_cli} "$@"; rc=$?;;
esac
echo "$(date -d @$((t0 / 1000000000)) +%H:%M:%S) $* -> $rc in $(( ($(date +%s%N) - t0) / 1000000 )) ms" >> {calls}
exit $rc
""")
    wrapper.chmod(0o755)
    state = desk.root / "desktop-state"
    state.mkdir(exist_ok=True)
    env = desk.env()
    env.pop("TUNLION_NONINTERACTIVE", None)
    env.update({k: v for k, v in run.xenv.items() if k in ("DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "PATH")})
    env.update(TUNLION_DESKTOP_CLI=str(wrapper), TUNLION_DESKTOP_STATE=str(state),
               TUNLION_DESKTOP_NO_AUTOSTART="1", TUNLION_DESKTOP_NO_UPDATE_CHECK="1", TUNLION_DESKTOP_NO_NOTICES="1")
    for kv in os.environ.get("REHEARSAL_APP_ENV", "").split():
        k, _, v = kv.partition("=")
        env[k] = v
    run.spawn([run.appdir / "AppRun"], run.out / "logs" / "desktop-app.log", env=env)
    run.on_cleanup(lambda: shutil.copy2(state / "daemon.log", run.out / "logs" / "desktop-daemon.log")
                   if (state / "daemon.log").exists() else None)
    open_window(run, d)
    # The app started its own daemon (the tray's sidecar `up`): status answers.
    run.wait_for("the desktop's daemon never answered status", lambda: desk.json("status").get("daemon")
                 or desk.json("status").get("running"), 60, every=1.5)
    d.wait_has(r"\] Requests", 30, "the window never drew its sidebar")
    # The window has read its daemon: it names this computer and shows the
    # fleet. On a first start the window can read before the daemon answers;
    # if it never reads again, that is a finding of its own, and the app is
    # started once more (the daemon now running) so the later steps can run.
    named = rf"\[page tab\] This computer, {DESK_NAME}"
    try:
        d.wait_has(named, 60, "")
        run.extra_verdict("PASS", "desktop-first-read", f"on its first start the window named this computer "
                          f"{DESK_NAME} without a restart")
    except StepFailed:
        (run.out / "logs" / "desktop-tree-first-read.txt").write_text(d.tree())
        d.shot("first-read-stale")
        run.extra_verdict("FAIL", "desktop-first-read", f"on its first start the window never named this computer "
                          f"{DESK_NAME} within 60 s (it shows: {re.findall(r'This computer, [^,]*', d.tree())}); "
                          f"started the app again with its daemon running")
        for pat in ("tunlion-popover", "tunlion-tray", "tunlion-desktop", "AppRun"):
            subprocess.run(["pkill", "-f", f"^{run.appdir}/(usr/bin/)?{pat}"], capture_output=True)
        time.sleep(2)
        run.spawn([run.appdir / "AppRun"], run.out / "logs" / "desktop-app.log", env=env)
        open_window(run, d)
        d.wait_has(named, 60, f"started again, the window still never named this computer {DESK_NAME}")
    d.wait_has(r"\[page tab\] Fleet", 60, "the window never showed the Fleet (the owner key here)")
    d.shot("window")
    return f"window {d.win} (pid {d.wpid}), daemon up"


# =========================================================================
# The phone: a fresh emulator, the commit's APK, the local backend.

class Phone:
    def __init__(self, run):
        self.run = run
        self.serial = f"emulator-{run.args.emulator_port}"
        self.adb = [Path(os.environ["ANDROID_HOME"]) / "platform-tools" / "adb", "-s", self.serial]

    def sh(self, *args, timeout=30, check=True):
        return self.run.sh([*self.adb, *args], timeout=timeout, check=check)

    def nodes(self):
        self.sh("shell", "uiautomator", "dump", "/sdcard/ui.xml", timeout=30, check=False)
        x = self.sh("exec-out", "cat", "/sdcard/ui.xml", timeout=20, check=False).stdout
        try:
            root = ET.fromstring(x[x.find("<"):]) if "<" in x else None
        except ET.ParseError:
            return []
        out = []
        for n in (root.iter("node") if root is not None else []):
            b = re.findall(r"\d+", n.get("bounds", ""))
            out.append({"text": n.get("text", ""), "desc": n.get("content-desc", ""),
                        "rid": n.get("resource-id", ""), "bounds": [int(v) for v in b] if len(b) == 4 else None})
        return out

    def texts(self):
        return [n["text"] or n["desc"] for n in self.nodes() if n["text"] or n["desc"]]

    def find(self, rx):
        for n in self.nodes():
            if n["bounds"] and (re.fullmatch(rx, n["text"]) or re.fullmatch(rx, n["desc"])):
                return n
        return None

    def tap(self, rx, timeout=20):
        n = self.run.wait_for(f"the phone shows nothing named /{rx}/", lambda: self.find(rx), timeout, every=1)
        x1, y1, x2, y2 = n["bounds"]
        self.sh("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
        time.sleep(1)

    def shot(self, what):
        self.run.shot_n += 1
        f = self.run.out / "shots" / f"{self.run.shot_n:02d}-phone-{what}.png"
        r = subprocess.run([*map(str, self.adb), "exec-out", "screencap", "-p"], capture_output=True, timeout=30)
        f.write_bytes(r.stdout)

    def run_as(self, *cmd, check=False):
        return self.sh("shell", "run-as", ANDROID_PKG, *cmd, check=check)


def boot_emulator(run):
    """A fresh emulator (wiped data) on the rehearsal's own AVD and port."""
    ah = Path(os.environ["ANDROID_HOME"])
    avd = run.args.avd
    phone = Phone(run)
    up = subprocess.run([*map(str, phone.adb), "get-state"], capture_output=True, text=True, timeout=10)
    if up.stdout.strip() == "device":
        raise Refused(f"{phone.serial} is already running; the rehearsal boots its own (stop it or pick "
                      f"--emulator-port)")
    env = dict(os.environ)
    if os.environ.get("REHEARSAL_EMU_LIBS"):
        env["LD_LIBRARY_PATH"] = os.environ["REHEARSAL_EMU_LIBS"]
    run.spawn([ah / "emulator" / "emulator", "-avd", avd, "-port", str(run.args.emulator_port), "-no-window",
               "-no-audio", "-no-snapshot", "-wipe-data", "-no-boot-anim", "-gpu", "swiftshader_indirect",
               "-accel", "on"], run.out / "logs" / "emulator.log", env=env)
    run.on_cleanup(lambda: subprocess.run([*map(str, phone.adb), "emu", "kill"], capture_output=True, timeout=30))
    run.wait_for("the emulator did not finish booting", lambda: phone.sh(
        "shell", "getprop", "sys.boot_completed", check=False, timeout=10).stdout.strip() == "1", 420, every=3)
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        phone.sh("shell", "settings", "put", "global", k, "0")
    return phone


def step_phone_install(run):
    phone = boot_emulator(run)
    run.phone = phone
    phone.sh("install", "-r", "-g", run.apk, timeout=240)
    # The debug APK is debuggable: its state folder is written before the first
    # start, pointing it at the local backend (the emulator reaches the host's
    # loopback at 10.0.2.2). Nothing else is preset.
    phone.run_as("mkdir", "-p", "files/tunlion/state", check=True)
    cfg = f"server http://10.0.2.2:{run.port}\n"
    phone.sh("shell", f"echo '{cfg.strip()}' | run-as {ANDROID_PKG} sh -c 'cat > files/tunlion/state/config'")
    got = phone.run_as("cat", "files/tunlion/state/config").stdout.strip()
    if f"10.0.2.2:{run.port}" not in got:
        raise StepFailed(f"the app's config does not name the local backend: {got!r}")
    phone.sh("logcat", "-c", check=False)
    phone.sh("shell", "am", "start", "-n", f"{ANDROID_PKG}/.MainActivity")
    phone.run.wait_for("the app never showed its first screen", lambda: phone.find("I have a code or an invitation"),
                       60, every=2)
    phone.shot("first-run")
    run.on_cleanup(lambda: (run.out / "logs" / "phone-logcat.txt").write_text(
        phone.sh("logcat", "-d", "-v", "threadtime", check=False, timeout=60).stdout))
    run.on_cleanup(lambda: (run.out / "logs" / "phone-engine.log").write_text(
        phone.run_as("cat", "files/tunlion/state/engine.log").stdout))
    return f"{phone.serial} booted fresh, APK installed, pointed at the local backend"


# =========================================================================
# Step 3: the phone becomes one of the owner's own devices, by the code the
# desktop shows under Let someone in > My own new device, someone at it.

def last_result(run, verb):
    """The last `--json` result line the desktop's `tunlion <verb>` printed."""
    res = {}
    if getattr(run, "desk_out", None) and run.desk_out.exists():
        for line in run.desk_out.read_text(errors="replace").splitlines():
            try:
                v = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(v, dict) and v.get("verb") == verb and "event" not in v:
                res = v
    return res


def step_pair_phone(run):
    d, phone, desk = run.desktop, run.phone, run.desk
    d.click("Let someone in.*", "page tab")
    d.wait_has(r"My own new device, someone at it", 20, "Let someone in shows no 'My own new device' path")
    d.click("My own new device, someone at it.*")
    d.wait_has(r"Show pairing code", 15, "My own new device has no 'Show pairing code'")
    d.click("What the device is called|phone")
    d.type(PHONE_NAME)
    d.click("Show pairing code", "push button")
    m = d.wait_has(r"The code: (\S+)", 45, "the desktop never showed a pairing code")
    code = m.group(1)
    d.shot("code-shown")
    run.log(f"code {code}")

    # The phone: type the code the way a person does.
    field = r"Code, join key or invitation.*"
    for _ in range(4):
        if phone.find(field):
            break
        phone.tap("I have a code or an invitation", timeout=20)
        time.sleep(2)
    phone.tap(field, timeout=20)
    phone.sh("shell", "input", "text", code.replace(" ", "%s"))
    time.sleep(1)
    phone.shot("code-typed")
    phone.sh("shell", "input", "keyevent", "111")  # hide the keyboard
    phone.tap("Join with this code", timeout=20)

    # Both sides end: the phone says it joined, the desktop says the device is in.
    t_end = time.time() + run.args.pair_timeout
    phone_said = desk_said = ""
    answered = ""
    while time.time() < t_end:
        tx = phone.texts()
        # The desktop asks its person whether the device is theirs (the
        # terminal's "Add it?"): the owner compares the key it shows with the
        # phone's screen, then answers Yes.
        if not answered and d.has(r"Yes: .* is one of my devices"):
            tree = d.tree()
            d.shot("confirm-asked")
            key = re.search(r"KEY: (key [0-9a-f ]+)", tree)
            answered = key.group(1).strip() if key else "?"
            run.log(f"desktop asks: is this one of your devices? {answered}; phone shows "
                    f"{[t for t in tx if 'key ' in t.lower()][:4]}")
            d.click(r"Yes: .* is one of my devices.*", "push button")
            continue
        if any("This phone joined" in t for t in tx):
            phone_said = "This phone joined"
        elif any(re.search(r"(?i)did not|couldn't|could not|failed|expired|nothing was joined", t) for t in tx):
            phone_said = next(t for t in tx if re.search(r"(?i)did not|couldn't|could not|failed|expired|nothing "
                                                          r"was joined", t))
        m = re.search(r"\[(?:text|label)[^\]]*\] (.*(?:one of your devices|now|joined|cancel|No code|not).*)$",
                      d.tree(), re.M) if not desk_said else None
        if m and "sheet" not in m.group(1) and not re.search(r"asks to be one of your devices|Compare this|Adding |"
                                                              r"Not adding ", m.group(1)):
            desk_said = m.group(1)
        if phone_said and (desk_said or phone_said != "This phone joined"):
            break
        time.sleep(2)
    phone.shot("after-join")
    d.shot("after-join")
    tel = [l for l in run.backend_log.read_text(errors="replace").splitlines() if l.startswith("TEL ")]
    run.log("backend TEL lines so far:\n" + "\n".join(tel[-40:]))
    outcome = last_result(run, "add").get("outcome", "none yet")
    desk_said = f"{desk_said} (add outcome: {outcome}; asked to confirm: {answered or 'never'})"
    if phone_said != "This phone joined":
        raise StepFailed(f"the phone did not join with the desktop's code within {run.args.pair_timeout} s "
                         f"(phone: '{phone_said or 'still joining'}'; desktop: '{desk_said or 'still waiting'}'; "
                         f"{len(tel)} TEL lines in logs/tel.log)")

    # The desktop lists the phone as one of the owner's own devices.
    rows = run.wait_for("desktop `devices --json` never listed the phone", lambda: [
        r for r in desk.devices() if PHONE_NAME in json.dumps(r)], 60, every=2)
    (run.out / "logs" / "desk-devices.json").write_text(json.dumps(desk.devices(), indent=1))
    row = rows[0]
    # FLEET is the tier of the owner's own devices (cli devices_view); a code
    # that ends as EXTERNAL or PAIRED made a device of someone else's.
    if row.get("tier") != "FLEET":
        raise StepFailed(f"the desktop lists the phone as {row.get('tier')} (membership {row.get('membership')}), "
                         f"not as one of its own devices (FLEET); desktop said: '{desk_said}'")
    d.wait_row(re.escape(PHONE_NAME), 60, "the desktop window never listed the phone")
    d.shot("phone-listed")

    # The phone lists the desktop among its own devices, and holds its certificate.
    try:
        phone.tap("Done", timeout=10)
    except StepFailed:
        pass
    tx = run.wait_for("the phone's device list never showed the desktop", lambda: (
        lambda t: t if any(DESK_NAME in x for x in t) else None)(phone.texts()), 90, every=3)
    phone.shot("home-lists-desktop")
    if "PAIRED" in tx or not any(re.search(r"(?i)^yours$|your devices", x) for x in tx):
        raise StepFailed(f"the phone lists {DESK_NAME}, but not among its own devices (its headings: "
                         f"{[x for x in tx if x.isupper()]})")
    files = phone.run_as("find", "files/tunlion/state", "-type", "f").stdout
    (run.out / "logs" / "phone-state-files.txt").write_text(files)
    # The core's local certificate record: {"cert": {...}} at identity/device-cert.json
    # (filament-peerloop LOCAL_DEVICE_CERT_FILE, read by identity_flow.rs). adb joins a
    # shell command's words with spaces, so no `sh -c '...'` here.
    cert = "files/tunlion/state/identity/device-cert.json"
    raw = phone.run_as("cat", cert).stdout
    try:
        held = isinstance(json.loads(raw).get("cert"), dict)
    except (ValueError, AttributeError):
        held = False
    if not held:
        raise StepFailed(f"the phone joined but holds no device certificate ({cert}: {raw.strip()[:120] or 'absent'})")
    return f"phone joined as {PHONE_NAME}; desktop lists it as own (page and devices --json); phone lists " \
           f"{DESK_NAME}; certificate in {cert}"


# =========================================================================
# Step 4: a second Linux device joins with a join key from the desktop's
# Let someone in > My own device, nobody at it.

CLI_NAME = "rehearsal-cli"
# The window's own sentence when it cannot make a key here (window_model::key_way_line).
KEY_REFUSED = r"can't make a join key|Make it in a terminal|no phone can be asked"


def step_pair_cli(run):
    d, desk = run.desktop, run.desk
    d.click("Let someone in.*", "page tab")
    # A code still open (a pairing that did not end) keeps the other paths shut.
    if d.bus("a11y-find", d.wpid, "Cancel code", "push button").returncode == 0:
        d.click("Cancel code", "push button")
        time.sleep(1)
    d.wait_has(r"My own device, nobody at it", 20, "Let someone in shows no 'My own device, nobody at it' path "
               "(it is shown only where the owner key is)")
    d.click("My own device, nobody at it.*")
    d.wait_has(r"Make key|Ask your phone|" + KEY_REFUSED, 20, "the join key form never opened")
    d.shot("join-key-form")
    tree = d.tree()
    note = ""
    refused = re.search(rf"[^\n]*({KEY_REFUSED})[^\n]*", tree)
    if refused:
        # The window sends the owner to a terminal: do what it says, on the
        # desktop's own tunlion, with the phrase (no Touch ID on Linux).
        note = "; the window could not make it (" + refused.group(0).strip()[:160] + "), so the key came from " \
               "`join-key create` in the desktop's terminal as the window says"
        run.extra_verdict("NOTE", "join-key-needs-phone", "on Linux the window makes no join key without the "
                          "owner's phone: " + refused.group(0).strip()[:200])
        r = desk.cli("join-key", "create", "--group", "servers", "--expires", "1d", "--phrase-file", "-", "--json",
                     input=(desk.root / "phrase.txt").read_text(), timeout=90, check=False)
        try:
            token = json.loads(r.stdout.strip().splitlines()[-1]).get("token")
        except (json.JSONDecodeError, IndexError):
            token = None
    else:
        d.click("Make key|Ask your phone", "push button")
        d.wait_has(r"The join key, (shown|hidden)", 120, "the window never showed a join key")
        d.shot("join-key-shown")
        token = last_result(run, "join-key").get("token")
    if not token:
        raise StepFailed("no join key was made" + note)
    run.join_token = token
    cli2 = Device(run, "cli2", run.cli)
    run.cli2 = cli2
    (cli2.root / "drop").mkdir(exist_ok=True)
    env = cli2.env(TUNLION_JOIN_KEY=token)
    cli2.proc = run.spawn([run.cli, "up", "--name-as", CLI_NAME, "--dir", cli2.root / "drop"],
                          run.out / "logs" / "cli2-up.log", env=env)
    run.on_cleanup(cli2.stop)
    row = run.wait_for(f"the desktop never listed {CLI_NAME} online", lambda: desk.online(CLI_NAME), 90, every=2)
    if row.get("tier") not in ("FLEET", "KEY"):
        raise StepFailed(f"the desktop lists {CLI_NAME} as {row.get('tier')}, not as one of its own devices")
    # Join key devices are folded under one sidebar row per key ("1 device,
    # group servers · through a join key"); unfolded, the device is named.
    m = d.wait_has(rf"\[page tab[^\]]*\] ({re.escape(CLI_NAME)}|\d+ devices?, .*through a join key)", 60,
                   f"the desktop window never listed {CLI_NAME}")
    if m.group(1) != CLI_NAME:
        d.click(re.escape(m.group(1)), "page tab")
        if d.bus("a11y-find", d.wpid, "Each one by its key name", "push button").returncode == 0:
            d.click("Each one by its key name", "push button")
        kn = row.get("keyName") or "?"
        d.wait_has(rf"\] .*({re.escape(CLI_NAME)}|{re.escape(kn[:8])})", 20,
                   f"the join key's page names neither {CLI_NAME} nor its key name {kn}")
        (run.out / "logs" / "desktop-tree-join-key-page.txt").write_text(d.tree())
        d.shot("join-key-page")
    run.wait_for(f"{CLI_NAME} never listed {DESK_NAME}", lambda: cli2.row(DESK_NAME), 60, every=2)
    d.shot("cli-listed")
    run.cli2_key = row.get("keyName") or CLI_NAME
    return f"{CLI_NAME} joined by join key ({row.get('tier')}); both list each other{note}"


# =========================================================================
# Step 5: the flows between the owner's devices.

def step_send(run):
    desk, cli2 = run.desk, run.cli2
    out = []
    for frm, to, to_name, label in ((desk, cli2, CLI_NAME, "desktop to cli"), (cli2, desk, DESK_NAME, "cli to desktop")):
        f = frm.root / f"rehearsal-{frm.name}.bin"
        f.write_bytes(os.urandom(3 * 1024 * 1024 + 17))
        want = subprocess.run(["sha256sum", f], capture_output=True, text=True).stdout.split()[0]
        r = frm.cli("send", f, "--to", to_name, timeout=120, check=False)
        if r.returncode != 0:
            raise StepFailed(f"send {label} exited {r.returncode}: {(r.stderr or r.stdout).strip()[-200:]}")

        def arrived():
            for g in to.root.rglob(f.name):
                if g.is_file() and g.stat().st_size == f.stat().st_size:
                    return g
            return None
        g = run.wait_for(f"the file sent {label} never arrived on {to.name}", arrived, 30)
        got = subprocess.run(["sha256sum", g], capture_output=True, text=True).stdout.split()[0]
        if got != want:
            raise StepFailed(f"the file sent {label} arrived changed ({got[:12]} != {want[:12]})")
        out.append(label)
    return "3 MB, byte-identical, " + " and ".join(out)


def exec_ok(run, frm, to_name, what):
    r = frm.cli("exec", to_name, "--", "echo", "rehearsal-exec-ok", timeout=60, check=False)
    if "rehearsal-exec-ok" not in r.stdout:
        raise StepFailed(f"exec {what} did not run (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-200:]}")


def step_exec(run):
    desk, cli2 = run.desk, run.cli2
    # A join key device lets nobody run commands on it until the owner says
    # so; the CLI's own hint names the grant (owner proof: the phrase here).
    r = desk.cli("grant", DESK_NAME, "shell", "--on", "group:servers", "--json", timeout=60, check=False)
    if r.returncode == 17:
        desk.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=(desk.root / "phrase.txt").read_text(),
                 timeout=90)
    elif r.returncode != 0:
        raise StepFailed(f"the owner could not grant {DESK_NAME} shell on group servers (exit {r.returncode}): "
                         f"{(r.stderr or r.stdout).strip()[-200:]}")
    run.wait_for(f"exec to {CLI_NAME} after the owner's grant", lambda: "rehearsal-exec-ok" in desk.cli(
        "exec", CLI_NAME, "--", "echo", "rehearsal-exec-ok", timeout=30, check=False).stdout, 60, every=2)
    t = time.time()
    exec_ok(run, desk, CLI_NAME, "desktop to cli (warm)")
    warm = time.time() - t
    # Right after the far side's daemon restarts.
    cli2.stop()
    run.wait_for(f"{CLI_NAME}'s daemon did not end on `down`", lambda: cli2.proc.poll() is not None, 60, every=1)
    cli2.proc = run.spawn([run.cli, "up", "--name-as", CLI_NAME, "--dir", cli2.root / "drop"],
                          run.out / "logs" / "cli2-up.log", env=cli2.env())
    t = time.time()
    run.wait_for(f"exec to {CLI_NAME} right after its restart", lambda: (
        desk.cli("exec", CLI_NAME, "--", "echo", "rehearsal-exec-ok", timeout=30, check=False).stdout.find(
            "rehearsal-exec-ok") >= 0), 60, every=1)
    return f"desktop runs a command on {CLI_NAME}: warm {warm:.1f} s, {time.time() - t:.1f} s after a daemon restart"


def step_grant(run):
    """A timed shell grant to the cli device on the desktop; Extend and End
    now pressed in the desktop's Rules page; exec follows each."""
    d, desk, cli2 = run.desktop, run.desk, run.cli2
    # The owner names the device as every list shows it. If the CLI refuses
    # that name, the refusal is its own line, and the key name is used.
    r = desk.cli("grant", CLI_NAME, "shell", "--until", "2h", "--json", timeout=60, check=False)
    if r.returncode != 0:
        run.extra_verdict("FAIL", "grant-by-name", f"`grant {CLI_NAME} shell` is refused although `devices` lists "
                          f"{CLI_NAME} ({(r.stderr or r.stdout).strip().splitlines()[-1][:200]}); granted by key name")
        desk.cli("grant", run.cli2_key, "shell", "--until", "2h", "--json", timeout=60)
    else:
        run.extra_verdict("PASS", "grant-by-name", f"`grant {CLI_NAME} shell` takes the name `devices` lists")
    exec_ok(run, cli2, DESK_NAME, "cli to desktop under the grant")
    d.click("Rules.*", "page tab")
    rule = d.wait_has(r"Extend by 1 hour: ([^\n]*may open a shell[^\n]*)", 30, "the Rules page shows no Extend for the timed grant")
    d.shot("rules-timed-grant")
    before = json.dumps(desk.json("grants"))
    this = rule.group(1).split(",")[0]  # "<who> may open a shell on <device>"
    d.click(rf"Extend by 1 hour: {re.escape(this)}.*", "push button")
    d.wait_has(r"\] Extended", 30, "Extend 1 hour said nothing")
    run.wait_for("Extend 1 hour changed nothing in `grants`", lambda: json.dumps(desk.json("grants")) != before, 30, 2)
    # A person presses End now on the row as it reads after the extension.
    was = rule.group(1)
    run.wait_for("the Rules page never showed the extended end", lambda: (
        lambda m: m and m.group(1) != was)(d.has(rf"End now: ({re.escape(this)}[^\n]*)")), 30, every=1)
    d.click(rf"End now: {re.escape(this)}.*", "push button")
    # End now asks first (Cancel is the default); the asked action runs it.
    d.click(r"End (?!now:).* now", "push button")
    d.shot("rules-end-now")
    run.wait_for(f"End now did not stop {CLI_NAME}'s exec on the desktop", lambda: "rehearsal-exec-ok" not in cli2.cli(
        "exec", DESK_NAME, "--", "echo", "rehearsal-exec-ok", timeout=30, check=False).stdout, 60, every=3)
    run.wait_for(f"End now left '{this}' on the Rules page", lambda: not d.has(rf"End now: {re.escape(this)}"), 30, 1)
    # The owner's own rule on another device (the group rule `exec` made,
    # owner-signed), revoked from the primary device's window. This Linux
    # primary holds a file owner key and no Touch ID, Windows Hello or OS
    # password prompt, so the window cannot reach a proof: it must say so and
    # offer to approve in a terminal, never "Waiting for your primary device"
    # on the primary itself. The terminal's confirmation is then done as the
    # exec step does it (`pending confirm`, the phrase).
    grp = d.wait_has(r"\[list item\] (\S+ may open a shell on servers)[^\n]*", 20, "the owner's group rule is not on the Rules page")
    d.click(rf"{re.escape(grp.group(1))}.*", "list item")
    d.click(rf"Revoke: {re.escape(grp.group(1))}.*", "push button")
    d.click(rf"Revoke {re.escape(grp.group(1))}", "push button")
    d.wait_has(r"Approve in a terminal", 30, "the window offered no way to approve the owner's revoke here")
    d.shot("rules-owner-revoke")
    if d.has(r"Waiting for your primary device"):
        raise StepFailed("the window said it waits for the primary device, on the primary device")
    desk.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=(desk.root / "phrase.txt").read_text(), timeout=90)
    run.wait_for("the owner's revoke, approved, did not land", lambda: not any(
        r.get("sentence", "").startswith(grp.group(1)) and r.get("state") == "counts" for r in desk.json("rules").get("rules", [])), 30, 1)
    return f"grant ({rule.group(1)[:80]}) extended and ended from the desktop; exec followed each"


def step_rename(run):
    """Rename the phone (one of the owner's own devices) from the desktop;
    the desktop, the other Linux device and the phone show the new name."""
    global PHONE_NAME_NOW
    d, desk, cli2, phone = run.desktop, run.desk, run.cli2, run.phone
    new = "rehearsal-phone-2"
    d.wait_row(re.escape(PHONE_NAME), 30, "the desktop window no longer lists the phone")
    d.click(rf"{re.escape(PHONE_NAME)}.*", "page tab")
    d.click(rf"More for {re.escape(PHONE_NAME)}")
    d.click("Rename…")
    d.wait_has(r"The new name", 15, "Rename… opened no name field")
    d.click("The new name")
    run.sh(["xdotool", "key", "ctrl+a"], env=run.xenv)
    d.type(new)
    d.click("Rename", "push button")
    d.wait_row(re.escape(new), 60, "the desktop's sidebar never showed the new name")
    d.shot("renamed")
    run.wait_for("the desktop's `devices --json` never showed the new name", lambda: desk.row(new), 60, every=2)
    PHONE_NAME_NOW = new
    run.wait_for(f"{CLI_NAME}'s `devices --json` never showed the new name", lambda: cli2.row(new), 90, every=3)
    tx = phone.texts()
    if not any(new in t for t in tx):
        raise StepFailed(f"the phone does not show its new name {new} (it shows {[t for t in tx][:12]})")
    phone.shot("renamed")
    return f"{PHONE_NAME} renamed {new} from the desktop; the desktop, {CLI_NAME} and the phone show it"


PHONE_NAME_NOW = PHONE_NAME


def step_group(run):
    d, desk = run.desktop, run.desk
    g = "rehearsal-group"
    d.click("Groups.*", "page tab")
    d.click("Create a group", "push button")
    d.wait_has(r"Group name", 15, "Create a group opened no name field")
    d.click("Group name")
    d.type(g)
    d.click("First device")
    time.sleep(0.8)
    d.shot("group-first-device")
    d.click(rf"{re.escape(PHONE_NAME_NOW)}.*")
    d.click("Create( group)?", "push button")
    run.wait_for(f"`groups --json` never listed {g}", lambda: g in json.dumps(desk.json("groups")), 60, every=2)
    d.shot("group-created")
    d.click(rf"{re.escape(g)}.*")
    d.click(rf"Delete {re.escape(g)}")
    for confirm in ("Delete( group)?", "Yes.*"):
        if d.bus("a11y-find", d.wpid, confirm, "push button").returncode == 0:
            d.click(confirm, "push button")
            break
    run.wait_for(f"{g} was never deleted", lambda: g not in json.dumps(desk.json("groups")), 60, every=2)
    return f"{g} created with {PHONE_NAME_NOW} and deleted from the desktop"


def step_remove(run):
    """Remove the phone from the desktop: gone from the desktop, the other
    Linux device and the phone itself (removal forgets)."""
    d, desk, cli2, phone = run.desktop, run.desk, run.cli2, run.phone
    name = PHONE_NAME_NOW
    d.wait_row(re.escape(name), 30, f"the desktop window no longer lists {name}")
    d.click(rf"{re.escape(name)}.*", "page tab")
    d.click(rf"Remove {re.escape(name)} from your mesh for good")
    time.sleep(1)
    d.shot("remove-asked")
    for confirm in (r"Remove( .*)?", r"Yes.*"):
        if d.bus("a11y-find", d.wpid, confirm, "push button").returncode == 0:
            d.click(confirm, "push button")
            break
    run.wait_for(f"the desktop still lists {name} after Remove", lambda: desk.row(name) is None, 90, every=3)
    run.wait_for(f"the desktop window still shows {name}", lambda: not d.has(rf"\] {re.escape(name)}\b"), 30, 1)
    run.wait_for(f"{CLI_NAME} still lists {name}", lambda: cli2.row(name) is None, 90, every=3)
    run.wait_for("the phone still lists the owner's devices after its removal", lambda: not any(
        DESK_NAME in t for t in phone.texts()), 120, every=4)
    phone.shot("removed")
    return f"{name} removed from the desktop; gone from the desktop, {CLI_NAME} and the phone"


def step_ssh(run):
    """The owner's own ssh client to the cli device over tunlion, to a private
    sshd on a spare port (the box's sshd and HOME are never used): warm, and
    right after the device's daemon restarts."""
    desk, cli2 = run.desk, run.cli2
    sd = cli2.root / "sshd"
    sd.mkdir(exist_ok=True)
    key = desk.home / ".ssh" / "id_ed25519"
    key.parent.mkdir(mode=0o700, exist_ok=True)
    if not key.exists():
        run.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key])
    run.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", sd / "host_key"]) if not (sd / "host_key").exists() \
        else None
    shutil.copy2(key.with_suffix(".pub"), sd / "authorized_keys")
    port = free_port()
    (sd / "sshd_config").write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {sd}/host_key\nPidFile {sd}/sshd.pid\n"
        f"AuthorizedKeysFile {sd}/authorized_keys\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n"
        f"KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n")
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    run.spawn([sshd, "-D", "-e", "-f", sd / "sshd_config"], run.out / "logs" / "cli2-sshd.log")
    run.wait_for("the private sshd did not listen", lambda: subprocess.run(
        ["ss", "-ltn", f"sport = :{port}"], capture_output=True, text=True).stdout.count("LISTEN") > 0, 15, 0.3)

    def ssh_once():
        # ssh finds ~/.ssh from the passwd entry, not $HOME: name the key.
        # The device's ssh port is TUNLION_SSH_PORT (ssh's own -p is not the far port).
        r = run.sh([desk.exe, "ssh", CLI_NAME, "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                    "echo", "rehearsal-ssh-ok"], timeout=60, check=False, env=desk.env(TUNLION_SSH_PORT=str(port)))
        return "rehearsal-ssh-ok" in r.stdout, r
    ok, r = ssh_once()
    if not ok:
        # tunlion pins the device's /etc/ssh host keys (sshkeys.rs); the
        # private sshd has its own key, which the box's sshd keys (root-only)
        # cannot replace. Pin it beside them, as the device's own sshd would
        # be, and try again.
        kh = desk.cfg / "ssh" / "known_hosts"
        alias = kh.read_text().split()[0] if kh.exists() and kh.read_text().strip() else None
        if alias:
            pub = (sd / "host_key.pub").read_text().split()
            with open(kh, "a") as f:
                f.write(f"{alias} {pub[0]} {pub[1]}\n")
            ok, r = ssh_once()
    if not ok:
        raise StepFailed(f"ssh to {CLI_NAME} (warm) did not run (exit {r.returncode}): "
                         f"{(r.stderr or r.stdout).strip()[-240:]}")
    cli2.stop()
    run.wait_for(f"{CLI_NAME}'s daemon did not end on `down`", lambda: cli2.proc.poll() is not None, 60, every=1)
    cli2.proc = run.spawn([run.cli, "up", "--name-as", CLI_NAME, "--dir", cli2.root / "drop"],
                          run.out / "logs" / "cli2-up.log", env=cli2.env())
    t = time.time()
    run.wait_for(f"ssh to {CLI_NAME} right after its restart", lambda: ssh_once()[0], 90, every=1)
    return f"ssh to {CLI_NAME} (private sshd on :{port}): warm, and {time.time() - t:.1f} s after a daemon restart"


ROUTER_NAME = "rehearsal-router"
# The root helper the exit node step calls through REHEARSAL_ROOT_HELPER,
# installed by its own `install` (docs/owner-rehearsal.md).
ROOT_HELPER = HERE / "exit-router.sh"


def step_exit_node(run):
    """Exit node. A Linux router forwards only with the kernel TUN, so the
    router runs in a network namespace of its own, built by the root helper
    (exit-router.sh) and run as the rehearsal's user with CAP_NET_ADMIN only;
    its tunlion0 is in that namespace, never the host's. The owner grants the
    exit route with the recovery phrase (rank 3; a file owner key is rank 1
    and an exit route needs 2). The desktop (and the phone, when paired) must
    list it, select it, send traffic out through it (the phone: to an address
    only the router reaches) and stop when it is turned off."""
    helper = os.environ.get("REHEARSAL_ROOT_HELPER", "").split()
    if not helper:
        raise StepSkipped(f"needs the root helper for the router's network namespace ({ROOT_HELPER.name} "
                          f"through REHEARSAL_ROOT_HELPER, docs/owner-rehearsal.md); not installed on this box")
    desk = run.desk
    rid = os.urandom(2).hex()

    def root(*a, timeout=60, check=True):
        return run.sh([*helper, *a], timeout=timeout, check=check)
    up = root("up", rid).stdout
    run.on_cleanup(lambda: root("down", rid, check=False))
    m = re.search(r"host (\S+)", up)
    if not m:
        raise StepFailed(f"the root helper made no namespace: {up!r}")
    host_ip = m.group(1)
    router = Device(run, "router", run.cli)
    desk = run.desk
    r = desk.cli("join-key", "create", "--group", "servers", "--expires", "1d", "--phrase-file", "-", "--json",
                 input=(desk.root / "phrase.txt").read_text(), timeout=90, check=False)
    try:
        router_token = json.loads(r.stdout.strip().splitlines()[-1]).get("token")
    except (json.JSONDecodeError, IndexError):
        router_token = None
    if not router_token:
        raise StepFailed("could not make a join key for the router: " + (r.stderr or r.stdout)[-300:])
    renv = router.env(TUNLION_SERVER=f"http://{host_ip}:{run.port}", TUNLION_JOIN_KEY=router_token)
    run.sh([run.cli, "set", "route-snat", "true"], env=renv)
    envargs = [f"{k}={v}" for k, v in renv.items() if k.startswith(("TUNLION_", "HOME", "XDG_", "NO_COLOR"))]
    run.spawn([*helper, "run", rid, "router", "--", "env", *envargs, run.cli, "up", "--name-as", ROUTER_NAME],
              run.out / "logs" / "router-up.log")
    www = run.tmp / "www-exit"
    www.mkdir(exist_ok=True)
    (www / "index.html").write_text("TUNLION_EXIT_OK\n")
    run.spawn([*helper, "run", rid, "target", "--", "python3", "-m", "http.server", "18082", "--bind",
               "198.51.100.99", "--directory", www], run.out / "logs" / "exit-target.log")
    row = run.wait_for(f"the desktop never listed {ROUTER_NAME} online", lambda: desk.online(ROUTER_NAME), 90, 2)
    rkey = row.get("keyName") or ROUTER_NAME
    st = router.json("status")
    l3 = (st.get("data", st) or {}).get("l3") or {}
    if l3.get("mode") != "kernel":
        raise StepFailed(f"the router's overlay is {l3.get('mode')!r}, not the kernel TUN: {json.dumps(l3)[:200]}")
    # The owner grants the exit route to the desktop (and the phone), on the router, with the phrase.
    receivers = [DESK_NAME] + ([PHONE_NAME_NOW] if run.results.get("pair-phone") == "PASS" else [])
    for who in receivers:
        r = desk.cli("grant", who, "route:0.0.0.0/0", "--on", rkey, "--json", timeout=60, check=False)
        if r.returncode not in (0, 17):
            raise StepFailed(f"the owner could not grant {who} the exit route on {ROUTER_NAME} (exit {r.returncode}): "
                             f"{(r.stderr or r.stdout).strip()[-200:]}")
    desk.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=(desk.root / "phrase.txt").read_text(),
             timeout=90)

    def exits(dev):
        s2 = dev.json("status")
        return ((s2.get("data", s2) or {}).get("l3") or {}).get("exits") or {}
    run.wait_for(f"the desktop's status never listed {ROUTER_NAME} as an exit node it may use", lambda: any(
        rkey in a or ROUTER_NAME in a for a in exits(desk).get("allowed", [])), 90, every=3)
    # The desktop's Settings picker offers it (the words the owner sees).
    d = run.desktop
    d.click("Settings.*", "page tab")
    # The picker's rows are in the tree only while it is open: open it, read
    # them, close it.
    d.click(r"Exit node", "combo box")
    d.wait_has(rf"\] ({re.escape(ROUTER_NAME)}|{re.escape(rkey[:8])})", 60,
               f"the desktop's Settings never offered {ROUTER_NAME} as an exit node")
    d.shot("settings-exit-node")
    run.sh(["xdotool", "key", "Escape"], env=run.xenv, timeout=10)
    pick = ROUTER_NAME if any(ROUTER_NAME in a for a in exits(desk).get("allowed", [])) else rkey
    desk.cli("set", "exit-node", pick, timeout=30)
    # Only a kernel TUN can capture this device's traffic: a desktop on the
    # userspace overlay (no CAP_NET_ADMIN, as the AppImage's own daemon runs
    # here) lists and picks an exit it can never put in use.
    st = desk.json("status")
    mode = ((st.get("data", st) or {}).get("l3") or {}).get("mode")
    if mode == "kernel":
        run.wait_for(f"the desktop never put {ROUTER_NAME} in use",
                     lambda: exits(desk).get("inUse") in (pick, ROUTER_NAME, rkey), 60, 2)
    desk.cli("set", "exit-node", "none", timeout=30)
    run.wait_for("the desktop's exit node stayed in use after None", lambda: not exits(desk).get("inUse"), 60, 2)
    if mode == "kernel":
        said = f"{ROUTER_NAME} (kernel TUN, own namespace) listed, offered, put in use and turned off on the desktop"
    else:
        run.verdict("NOTE", "exit-node-desktop-userspace",
                    f"the desktop's overlay is {mode}: it lists and picks {ROUTER_NAME} but cannot put it in use, "
                    f"and its status says no reason (inUse stays null)")
        said = (f"{ROUTER_NAME} (kernel TUN, own namespace) listed, offered and picked on the desktop; "
                f"in use not checked there (its overlay is {mode})")
    if "phone" not in " ".join(receivers):
        return said + "; the phone's egress is not checked (the phone is not paired)"
    return said + "; " + phone_exit_egress(run, ROUTER_NAME)


def phone_exit_egress(run, router):
    """The phone's traffic to an address only the router reaches: through the
    exit node while it is on, not at all once it is off (the probe APK, as the
    Android VPN gate does)."""
    phone = run.phone
    for name in ("tunlion-probe-debug", "tunlion-probe-acceptance"):
        d = run.work / "cache" / run.sha / name
        if not list(d.glob("**/*.apk")) and gh_artifact(run, name, d) is None:
            raise StepFailed(f"no {name} APK built from {run.sha[:9]} (the Android workflow's artifact)")
        phone.sh("install", "-r", "-g", list(d.glob("**/*.apk"))[0], timeout=240)
    phone.sh("shell", "appops", "set", ANDROID_PKG, "ACTIVATE_VPN", "allow")
    phone.sh("shell", "am", "start", "-n", f"{ANDROID_PKG}/.MainActivity")
    phone.tap("This phone", timeout=30)
    phone.tap(r"Exit node.*", timeout=30)
    phone.tap(rf"{re.escape(router)}.*", timeout=30)
    phone.shot("exit-node-on")

    def probe():
        r = phone.sh("shell", "am", "instrument", "-w", "-e", "class",
                     "com.tunlion.probe.OverlayProbeTest#exitTrafficReachesTheExitNodeOnlyAddress",
                     "-e", "address", "198.51.100.99", "-e", "port", "18082", "-e", "expect", "TUNLION_EXIT_OK",
                     "com.tunlion.probe.test/androidx.test.runner.AndroidJUnitRunner", timeout=120, check=False)
        return "OK (1 test)" in r.stdout
    run.wait_for("the phone's traffic never left through the exit node", probe, 90, every=3)
    phone.tap(r"Exit node.*", timeout=30)
    phone.tap(r"None|Off", timeout=30)
    phone.shot("exit-node-off")
    run.wait_for("the exit-only address stayed reachable after the exit node was turned off",
                 lambda: not probe(), 60, every=3)
    return "the phone's traffic left through it, and stopped when turned off"


# The steps in order: (name, function, hard limit in seconds, steps it needs).
STEPS = [
    ("artifacts", step_artifacts, 3600, []),
    ("backend", step_backend, 60, ["artifacts"]),
    ("owner-setup", step_owner_setup, 120, ["backend"]),
    ("desktop-launch", step_desktop_launch, 180, ["owner-setup"]),
    ("phone-install", step_phone_install, 600, ["backend"]),
    ("pair-phone", step_pair_phone, 420, ["desktop-launch", "phone-install"]),
    ("pair-cli", step_pair_cli, 240, ["desktop-launch"]),
    ("send", step_send, 240, ["pair-cli"]),
    ("exec", step_exec, 300, ["pair-cli"]),
    ("ssh", step_ssh, 240, ["exec"]),
    ("grant", step_grant, 240, ["pair-cli"]),
    ("rename", step_rename, 240, ["pair-phone", "pair-cli"]),
    ("group", step_group, 180, ["rename"]),
    ("exit-node", step_exit_node, 420, ["pair-cli"]),
    ("remove", step_remove, 240, ["pair-phone", "pair-cli"]),
]
PHONE_STEPS = {"phone-install", "pair-phone"}

# Lanes: independent groups of steps, each run as its own instance (its own
# backend port, X display, emulator and AVD, namespace), so the three run at
# once (scripts/owner-rehearsal.sh --lanes). A lane runs its steps and the
# steps they need, with the same checks as the single run; a step outside the
# lane is not run and not reported. `prep` fetches or builds the artifacts
# once, before the lanes start.
BASE_STEPS = {"artifacts", "backend", "owner-setup", "desktop-launch"}
LANES = {
    "prep": {"artifacts"},
    "A": BASE_STEPS | {"phone-install", "pair-phone", "pair-cli", "rename", "group", "remove"},
    "B": BASE_STEPS | {"pair-cli", "send", "exec", "ssh", "grant"},
    "C": BASE_STEPS | {"phone-install", "pair-phone", "pair-cli", "exit-node"},
}
# Per lane: X display range start, emulator port, AVD (a clone of
# owner-rehearsal; owner-rehearsal.sh makes it).
LANE_DEFAULTS = {"A": (140, 5630, "owner-rehearsal-a"), "B": (160, 5650, "owner-rehearsal-b"),
                 "C": (180, 5670, "owner-rehearsal-c")}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sha", help="the full commit sha")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cli")
    ap.add_argument("--appimage")
    ap.add_argument("--apk")
    ap.add_argument("--avd")
    ap.add_argument("--emulator-port", type=int)
    ap.add_argument("--display-base", type=int)
    ap.add_argument("--lane", choices=sorted(LANES), help="run one lane's steps (see LANES)")
    ap.add_argument("--pair-timeout", type=int, default=120)
    ap.add_argument("--only", default="", help="stop after this step")
    ap.add_argument("--no-phone", action="store_true", help="development: skip the emulator and its steps")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    dbase, dport, davd = LANE_DEFAULTS.get(args.lane, (120, 5610, "owner-rehearsal"))
    args.avd = args.avd or davd
    args.emulator_port = args.emulator_port or dport
    args.display_base = args.display_base or dbase

    run = Run(args)
    (run.out / "report.txt").write_text("")
    signal.signal(signal.SIGALRM, _alarm)
    fails = skips = 0
    rc = 0
    t0 = time.time()
    try:
        for name, func, limit, needs in STEPS:
            run.step = name
            if args.lane and name not in LANES[args.lane]:
                run.log(f"not in lane {args.lane}")
                continue
            missing = [n for n in needs if run.results.get(n) != "PASS"]
            if args.no_phone and name in PHONE_STEPS:
                missing = ["the phone (--no-phone)"]
            if missing:
                run.results[name] = "SKIP"
                skips += 1
                run.verdict("SKIP", name, f"needs {', '.join(missing)}")
                continue
            ts = time.time()
            signal.alarm(limit)
            try:
                what = func(run)
                run.results[name] = "PASS"
                run.verdict("PASS", name, f"{what} ({time.time() - ts:.0f} s)")
            except StepSkipped as e:
                run.results[name] = "SKIP"
                skips += 1
                run.verdict("SKIP", name, str(e))
            except (StepTimeout, StepFailed) as e:
                signal.alarm(0)
                run.results[name] = "FAIL"
                fails += 1
                why = f"did not finish within its {limit} s limit" if isinstance(e, StepTimeout) else str(e)
                run.verdict("FAIL", name, why)
                if getattr(run, "desktop", None) is not None and run.desktop.wpid:
                    try:
                        (run.out / "logs" / f"desktop-tree-{name}.txt").write_text(run.desktop.tree())
                        run.desktop.shot(f"{name}-failed")
                    except Exception:
                        pass
            finally:
                signal.alarm(0)
            if name == args.only:
                break
        fails += run.extra_fails
        rc = 1 if fails else 3 if skips else 0
    except Refused as e:
        rc = 3
        run.verdict("REFUSED", run.step, str(e))
    finally:
        signal.alarm(0)
        run.cleanup()
    word = {0: "PASS", 1: "FAIL", 3: "INCOMPLETE" if skips and not fails else "REFUSED"}[rc]
    lane = f" lane {args.lane}" if args.lane else ""
    print(f"{word}: owner rehearsal{lane} of {args.sha[:9]} in "
          f"{time.time() - t0:.0f} s; evidence in {run.out}", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
