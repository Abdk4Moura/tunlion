#!/usr/bin/env python3
"""The Android app's screens for the marketing site, from an emulator on build-1.

Started by android.sh (which sets the SDK paths and the image venv); run it
as `bash scripts/record-site/android.sh SHA OUTDIR`.

What it makes (OUTDIR/publish/, light and dark each):
  android-owner-approval   the owner's phone asked to approve: pick one of three
  android-vpn-on           the phone available (VPN on), the mesh's devices listed
  android-exit-node        the exit node picker
  android-exit-node-pick.webm   a few seconds of choosing an exit node (light)
and OUTDIR/publish/manifest-android.json. Raw PNGs go to OUTDIR/raw/android/.

Real state where the emulator can have it: a throwaway mesh on a local
backend (three CLI devices with their own config dirs, the owner's "laptop"
among them), the phone joined as one of the owner's own devices by the
owner's pairing code, its VPN turned on, and an exit route the owner granted
it. An owner approval needs a chip key the phone enrols with a hardware
attestation, and the emulator has no secure hardware, so that screen comes
from the debug build's demo mode (fixed sample devices), and its manifest
entry says so. Any real capture that cannot be made falls back to demo mode
the same way, and says so.

Nothing here touches the box's tunlion service or any live mesh: every device
has its own TUNLION_CONFIG_DIR and HOME under the scratch folder, which is
deleted at the end with the AVD.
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

PKG = "com.tunlion.android"
PAGES = {
    "owner-approval": ["docs/owner-keys.html"],
    "vpn-on": ["use-cases/home-network.html"],
    "exit-node": ["use-cases/exit-node.html", "docs/routes-and-exit-nodes.html"],
    "exit-node-pick": ["use-cases/exit-node.html", "docs/routes-and-exit-nodes.html"],
}
WHAT = {
    "owner-approval": "Owner approval on the phone: pick the number the asking device shows, one of three",
    "vpn-on": "The phone available (VPN on) with the mesh's devices listed by name",
    "exit-node": "The exit node picker on the phone",
    "exit-node-pick": "Choosing an exit node on the phone (a few seconds)",
}
DEMO_NOTE = "debug build's demo mode: fixed sample devices; nothing is sent or changed"
# Real names for the throwaway mesh's devices (only names; each is a CLI in its own config dir).
OWNER, OTHERS = "laptop", ["studio", "nas"]
EXIT = "nas"
PHONE = "phone"


def log(*a):
    print("android:", *a, file=sys.stderr, flush=True)


class Fail(Exception):
    pass


def wait_for(what, fn, timeout, every=1.0):
    end = time.time() + timeout
    while True:
        try:
            v = fn()
        except Exception as e:  # noqa: BLE001 - a probe that raises is "not yet"
            v, err = None, e
        if v:
            return v
        if time.time() > end:
            raise Fail(what)
        time.sleep(every)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Ctx:
    def known_exits(self):
        return {EXIT, "build-1", "nas"}

    def __init__(self, a):
        self.sha = a.sha
        self.out = Path(a.outdir)
        self.work = Path(a.work)
        self.cache = self.work / "cache" / a.sha
        self.me = self.work / "android"
        self.scratch = self.me / "scratch"
        self.raw = self.out / "raw" / "android"
        self.pub = self.out / "publish"
        self.port = a.emulator_port
        self.serial = f"emulator-{self.port}"
        self.ah = Path(os.environ["ANDROID_HOME"])
        self.adb_argv = [str(self.ah / "platform-tools" / "adb"), "-s", self.serial]
        self.procs = []
        self.cleanups = []
        self.entries = []
        self.failed = []
        self.logf = None

    # ---- processes
    def sh(self, argv, timeout=60, check=True, env=None, input=None, cwd=None):
        argv = [str(x) for x in argv]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, input=input, cwd=cwd)
        except subprocess.TimeoutExpired:
            raise Fail(f"timed out after {timeout}s: {' '.join(argv)[:160]}")
        self.logf.write(f"$ {' '.join(argv)[:400]}\n{r.stdout[-2000:]}{r.stderr[-2000:]}[exit {r.returncode}]\n")
        self.logf.flush()
        if check and r.returncode != 0:
            raise Fail(f"exit {r.returncode}: {' '.join(argv)[:160]}: {(r.stderr or r.stdout).strip()[-300:]}")
        return r

    def spawn(self, argv, logname, env=None, cwd=None):
        f = open(self.scratch / logname, "ab")
        p = subprocess.Popen([str(x) for x in argv], stdout=f, stderr=subprocess.STDOUT, env=env, cwd=cwd,
                             start_new_session=True)
        self.procs.append(p)
        with open(self.scratch / "pids", "a") as f:
            f.write(f"{p.pid}\n")
        return p

    def reap_leftovers(self):
        """Processes a killed earlier run left (its backend, emulator, daemons): only ours, by pid file and path."""
        pids = []
        if (self.scratch / "pids").exists():
            pids += (self.scratch / "pids").read_text().split()
        pids += [f.read_text().strip() for f in self.scratch.glob("mesh/*/cfg/up.pid")]
        for pid in pids:
            try:
                cmd = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace")
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                continue
            if str(self.me) in cmd or str(self.scratch) in cmd or cwd.startswith(str(self.cache / "src")) \
                    or "site-record" in cmd:
                try:
                    os.killpg(int(pid), signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(int(pid), signal.SIGTERM)
                    except OSError:
                        pass

    def cleanup(self):
        for fn in reversed(self.cleanups):
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                log(f"cleanup: {e}")
        for p in reversed(self.procs):
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                    p.wait(10)
                except Exception:  # noqa: BLE001
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except Exception:  # noqa: BLE001
                        pass

    # ---- the phone
    def adb(self, *args, timeout=30, check=True):
        return self.sh([*self.adb_argv, *args], timeout=timeout, check=check)

    def shell(self, cmd, timeout=30, check=False):
        return self.adb("shell", cmd, timeout=timeout, check=check)

    def nodes(self):
        self.adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", timeout=30, check=False)
        x = self.adb("exec-out", "cat", "/sdcard/ui.xml", timeout=20, check=False).stdout
        try:
            root = ET.fromstring(x[x.find("<"):]) if "<" in x else None
        except ET.ParseError:
            return []
        out = []
        for n in (root.iter("node") if root is not None else []):
            b = [int(v) for v in re.findall(r"-?\d+", n.get("bounds", ""))]
            out.append({"text": n.get("text", ""), "desc": n.get("content-desc", ""), "cls": n.get("class", ""),
                        "bounds": b if len(b) == 4 else None})
        return out

    def texts(self):
        return [n["text"] or n["desc"] for n in self.nodes() if n["text"] or n["desc"]]

    def find(self, rx):
        for n in self.nodes():
            if n["bounds"] and (re.fullmatch(rx, n["text"], re.S) or re.fullmatch(rx, n["desc"], re.S)):
                return n
        return None

    def tap_xy(self, x, y):
        self.adb("shell", "input", "tap", str(x), str(y))

    def tap(self, rx, timeout=20):
        n = wait_for(f"the phone shows nothing named /{rx}/ (it shows {self.texts()[:25]})",
                     lambda: self.find(rx), timeout, every=1)
        x1, y1, x2, y2 = n["bounds"]
        self.tap_xy((x1 + x2) // 2, (y1 + y2) // 2)
        time.sleep(1.2)

    def has(self, rx):
        return any(re.search(rx, t) for t in self.texts())

    def screencap(self, path):
        r = subprocess.run([*self.adb_argv, "exec-out", "screencap", "-p"], capture_output=True, timeout=30)
        if not r.stdout.startswith(b"\x89PNG"):
            raise Fail("screencap gave no PNG")
        path.write_bytes(r.stdout)

    def run_as(self, *cmd, check=False):
        return self.adb("shell", "run-as", PKG, *cmd, check=check)


# =========================================================================
# The emulator: our own AVD (made here, deleted at the end) on our own port.

AVD_CONFIG = """PlayStore.enabled=no
abi.type=x86_64
avd.ini.encoding=UTF-8
disk.dataPartition.size=6442450944
hw.cpu.arch=x86_64
hw.cpu.ncore=4
hw.device.manufacturer=Google
hw.device.name=pixel_6
hw.gpu.enabled=yes
hw.gpu.mode=swiftshader_indirect
hw.keyboard=no
hw.lcd.density=420
hw.lcd.height=2400
hw.lcd.width=1080
hw.mainKeys=no
hw.ramSize=2048M
hw.battery=yes
hw.initialOrientation=portrait
image.sysdir.1=system-images/android-34/google_apis/x86_64/
sdcard.size=256M
showDeviceFrame=no
tag.display=Google APIs
tag.id=google_apis
fastboot.forceColdBoot=yes
"""


def boot(c):
    up = subprocess.run([*c.adb_argv, "get-state"], capture_output=True, text=True, timeout=10)
    if up.stdout.strip() == "device":
        log(f"{c.serial} is running (a previous run of this script?); stopping it first")
        subprocess.run([*c.adb_argv, "emu", "kill"], capture_output=True, timeout=30)
        time.sleep(5)
    avd_home = c.me / "avd"
    (avd_home / "site-record.avd").mkdir(parents=True, exist_ok=True)
    (avd_home / "site-record.ini").write_text(
        f"avd.ini.encoding=UTF-8\npath={avd_home}/site-record.avd\ntarget=android-34\n")
    (avd_home / "site-record.avd" / "config.ini").write_text(AVD_CONFIG)
    env = dict(os.environ, ANDROID_AVD_HOME=str(avd_home))
    if os.environ.get("RS_EMU_LIBS"):
        env["LD_LIBRARY_PATH"] = os.environ["RS_EMU_LIBS"]
    c.spawn(["nice", c.ah / "emulator" / "emulator", "-avd", "site-record", "-port", c.port, "-no-window",
             "-no-audio", "-no-snapshot", "-wipe-data", "-no-boot-anim", "-gpu", "swiftshader_indirect",
             "-accel", "on"], "emulator.log", env=env)
    c.cleanups.append(lambda: subprocess.run([*c.adb_argv, "emu", "kill"], capture_output=True, timeout=30))
    wait_for("the emulator did not boot", lambda: c.adb("shell", "getprop", "sys.boot_completed",
                                                          check=False, timeout=10).stdout.strip() == "1", 420, 3)
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        c.shell(f"settings put global {k} 0")
    # No heads-up banners over the content; no rotation; screen on.
    c.shell("settings put global heads_up_notifications_enabled 0")
    c.shell("settings put system accelerometer_rotation 0")
    c.shell("settings put system screen_off_timeout 1800000")
    c.shell("svc power stayon true")
    c.shell("wm dismiss-keyguard")
    clean_status_bar(c)


def clean_status_bar(c):
    """SystemUI demo mode: 09:41, full battery, full Wi-Fi, no mobile, no notification icons."""
    c.shell("settings put global sysui_demo_allowed 1")
    c.shell("am broadcast -a com.android.systemui.demo -e command exit")
    time.sleep(1)
    for extras in ("-e command enter", "-e command clock -e hhmm 0941",
                   "-e command battery -e level 100 -e plugged false -e powersave false",
                   "-e command network -e wifi show -e level 4 -e fully true -e mobile hide -e airplane hide",
                   "-e command notifications -e visible false", "-e command status -e volume hide -e bluetooth hide "
                   "-e location hide -e alarm hide -e sync hide -e tty hide -e eri hide -e mute hide -e speakerphone hide"):
        c.shell(f"am broadcast -a com.android.systemui.demo {extras}")
    c.shell("cmd statusbar collapse")


def set_theme(c, theme):
    c.shell(f"cmd uimode night {'yes' if theme == 'dark' else 'no'}")
    time.sleep(2)
    clean_status_bar(c)


def install(c, apk, server_port):
    c.adb("install", "-r", "-g", apk, timeout=240)
    c.run_as("mkdir", "-p", "files/tunlion/state", check=True)
    c.shell(f"echo 'server http://10.0.2.2:{server_port}' | run-as {PKG} sh -c 'cat > files/tunlion/state/config'")
    got = c.run_as("cat", "files/tunlion/state/config").stdout
    if f"10.0.2.2:{server_port}" not in got:
        raise Fail(f"the app's config does not name the local backend: {got!r}")
    # The VPN consent, given once, as a person's "OK" would.
    c.shell(f"appops set {PKG} ACTIVATE_VPN allow")
    # Demo mode is allowed only with this file in the app's own folder (MainActivity.demoAllowed).
    c.shell(f"mkdir -p /sdcard/Android/data/{PKG}/files && touch /sdcard/Android/data/{PKG}/files/demo-enabled")


def launch(c, demo=False, screen=None):
    c.shell(f"am force-stop {PKG}")
    # A stop takes the VPN service with it; the real captures switch it on again.
    extra = " --ez tl.demo true" if demo else ""
    if screen:
        extra += f" --es tl.demo.screen {screen}"
    c.shell(f"am start -W -n {PKG}/.MainActivity{extra}", timeout=60)
    time.sleep(3)


# =========================================================================
# The throwaway mesh: a local backend and three CLI devices.

class Dev:
    def __init__(self, c, name):
        self.c, self.name = c, name
        self.root = c.scratch / "mesh" / name
        self.home, self.cfg = self.root / "home", self.root / "cfg"
        for d in (self.home, self.cfg, self.root / "drop", self.root / "xdg"):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root / "xdg", 0o700)

    def env(self, **kw):
        e = {k: v for k, v in os.environ.items() if not k.startswith("TUNLION_")}
        e.update(HOME=str(self.home), TUNLION_CONFIG_DIR=str(self.cfg), TUNLION_SERVER=self.c.server,
                 TUNLION_NONINTERACTIVE="1", TUNLION_AUTO_PROXY="0", NO_COLOR="1",
                 XDG_CONFIG_HOME=str(self.home / ".config"), XDG_RUNTIME_DIR=str(self.root / "xdg"))
        e.update(kw)
        return e

    def cli(self, *args, timeout=60, check=True, input=None):
        return self.c.sh([self.c.cli, *args], timeout=timeout, env=self.env(), check=check, input=input)

    def json(self, *args, timeout=30):
        r = self.cli(*args, "--json", timeout=timeout, check=False)
        for line in reversed(r.stdout.strip().splitlines()):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return {}

    def devices(self):
        d = self.json("devices")
        d = d.get("data", d)
        return d.get("devices", []) if isinstance(d, dict) else []

    def up(self):
        self.cli("up", "--detach", "--dir", self.root / "drop", timeout=60)
        self.c.cleanups.append(lambda: self.cli("down", "--yes", timeout=30, check=False))


class Pty:
    """A CLI run at a terminal (script(1)), answered by writing to its input, as a person types."""

    def __init__(self, c, dev, args, tag):
        self.c = c
        self.logp = c.scratch / f"{tag}.log"
        self.logp.write_bytes(b"")
        cmd = " ".join(shq(x) for x in ["env", "-u", "TUNLION_NONINTERACTIVE", str(c.cli), *args])
        self.p = subprocess.Popen(["script", "-qefc", cmd, "/dev/null"], stdin=subprocess.PIPE,
                                  stdout=open(self.logp, "wb"), stderr=subprocess.STDOUT, env=dev.env(),
                                  start_new_session=True)
        c.procs.append(self.p)

    def text(self):
        return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", self.logp.read_text(errors="replace"))

    def wait(self, rx, timeout):
        return wait_for(f"the terminal never said /{rx}/; it said: {self.text()[-400:]!r}",
                        lambda: re.search(rx, self.text()), timeout, 0.3)

    def send(self, s):
        try:
            self.p.stdin.write(s.encode())
            self.p.stdin.flush()
        except (BrokenPipeError, OSError):
            pass


def shq(s):
    return "'" + s.replace("'", "'\\''") + "'"


def own_device_by_code(c, owner, joiner):
    """The ceremony.sh own_device_by_code, CLI to CLI: owner's code, joiner types it, owner says yes."""
    o = Pty(c, owner, ["add", "--for", "device", "--via", "code"], f"add-{joiner.name}")
    o.wait(r"press Enter for a generated pair", 40)
    o.send("\r")
    code = o.wait(r"tunlion\.net/j#([a-z0-9-]+)[^a-z0-9-]", 40).group(1)
    j = Pty(c, joiner, ["join", code], f"join-{joiner.name}")
    o.wait(r"Add it\? \[y/N\]", 60)
    o.send("y\r")
    j.wait(r"reachable when this window is closed", 60)
    j.send("n")
    o.wait(r"is one of your devices", 60)
    time.sleep(1)
    o.send("n")
    for p in (o.p, j.p):
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGTERM)


def start_mesh(c):
    c.server_port = free_port()
    c.server = f"http://127.0.0.1:{c.server_port}"
    py = os.environ.get("TUNLION_TEST_VENV", "python3")
    env = dict(os.environ, PORT=str(c.server_port), FIL_ASYNC_MODE="eventlet", FIL_SELF_MONKEYPATCH="1",
               FIL_CLAIM_LIMIT="1000000", FIL_PING_TIMEOUT="120", FIL_PING_INTERVAL="25")
    # A copy of the backend pinned to loopback (app.py binds 0.0.0.0); the emulator reaches the
    # host's loopback at 10.0.2.2, so nothing of build-1 is published (as backend.sh does).
    be = c.scratch / "backend-src"
    shutil.copytree(c.cache / "src" / "backend", be, ignore=shutil.ignore_patterns("__pycache__"))
    app = (be / "app.py").read_text()
    if 'host="0.0.0.0"' not in app and 'host="127.0.0.1"' not in app:
        raise Fail("cannot pin the backend to 127.0.0.1 (app.py no longer names its host)")
    (be / "app.py").write_text(app.replace('host="0.0.0.0"', 'host="127.0.0.1"'))
    c.spawn([py, "app.py"], "backend.log", env=env, cwd=be)
    wait_for(f"the backend did not answer on {c.server}", lambda: subprocess.run(
        ["curl", "-fsS", "--max-time", "2", c.server + "/api/health"], capture_output=True).returncode == 0, 60, 0.5)
    owner = Dev(c, OWNER)
    owner.cli("setup", "--posture", "files", "--primary-device", "--name", OWNER,
              "--phrase-out", owner.root / "phrase.txt", "--yes", timeout=120)
    owner.up()
    devs = {OWNER: owner}
    for n in OTHERS:
        d = Dev(c, n)
        d.cli("set", "name", n, check=False)
        own_device_by_code(c, owner, d)
        d.up()
        devs[n] = d
    wait_for("the owner never saw every device online", lambda: all(
        any(r.get("name") == n and (r.get("online") or r.get("status") == "online") for r in owner.devices())
        for n in OTHERS), 120, 2)
    c.devs = devs
    log(f"mesh up on {c.server}: {OWNER} (owner), {', '.join(OTHERS)}")


def pair_phone(c):
    """The phone joins as one of the owner's own devices by the owner's code, typed on the phone."""
    owner = c.devs[OWNER]
    launch(c)
    wait_for("the app never showed its first screen", lambda: c.find(r"I have a code or an invitation.*"), 60, 2)
    o = Pty(c, owner, ["add", "--for", "device", "--via", "code"], "add-phone")
    o.wait(r"press Enter for a generated pair", 40)
    o.send("\r")
    code = o.wait(r"tunlion\.net/j#([a-z0-9-]+)[^a-z0-9-]", 40).group(1)
    field = r"Code, join key or invitation.*"
    for _ in range(4):
        if c.find(field):
            break
        c.tap(r"I have a code or an invitation.*", timeout=20)
        time.sleep(2)
    c.tap(field)
    c.adb("shell", "input", "text", code)
    time.sleep(1)
    c.adb("shell", "input", "keyevent", "111")
    c.tap(r"Join with this code.*")
    o.wait(r"Add it\? \[y/N\]", 90)
    o.send("y\r")
    o.wait(r"is one of your devices", 90)
    time.sleep(1)
    o.send("n")
    wait_for(f"the phone never said it joined (it shows {c.texts()[:20]})",
             lambda: c.has(r"This phone joined"), 90, 2)
    try:
        c.tap(r"Done", timeout=10)
    except Fail:
        pass
    c.phone_row = wait_for("the owner never listed the phone", lambda: next(
        (r for r in owner.devices() if r.get("name") not in c.devs), None), 60, 2)
    log(f"phone joined as {c.phone_row.get('name')} (tier {c.phone_row.get('tier')})")
    # The owner names it, as a person does (the emulator's own model name is no name).
    old = c.phone_row.get("name")
    if old != PHONE:
        owner.cli("devices", "rename", old, PHONE, timeout=60, check=False)
        owner.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=(owner.root / "phrase.txt").read_text(),
                  timeout=90, check=False)
        c.phone_row = next((r for r in owner.devices() if r.get("name") == PHONE), c.phone_row)


def grant_exit(c):
    """The owner grants the phone an exit route through nas (confirmed with the phrase, rank 3)."""
    owner, ex = c.devs[OWNER], c.devs[EXIT]
    ex.cli("set", "route-snat", "true", check=False)
    phone = c.phone_row.get("keyName") or c.phone_row.get("name")
    r = owner.cli("grant", phone, "route:0.0.0.0/0", "--on", EXIT, "--json", timeout=60, check=False)
    if r.returncode not in (0, 17):
        raise Fail(f"the owner could not grant the phone the exit route: {(r.stderr or r.stdout).strip()[-300:]}")
    owner.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=(owner.root / "phrase.txt").read_text(),
              timeout=90, check=False)


# =========================================================================
# Captures

def shot(c, what, theme, source, command, notes, redactions=None, settle=2.0):
    time.sleep(settle)
    c.raw.mkdir(parents=True, exist_ok=True)
    png = c.raw / f"android-{what}-{theme}.png"
    c.screencap(png)
    # No public address may be on a published screen (the mesh uses private and ULA addresses only).
    public = [t for t in c.texts() if PUBLIC_IP.search(t)]
    if public:
        raise Fail(f"{what} ({theme}) shows a public address: {public[:3]}")
    c.shots[(what, theme)] = dict(png=png, source=source, command=command, notes=notes,
                                  redactions=redactions or [])
    log(f"shot {png.name} ({source})")


def home_top(c):
    """Scroll the home page to its top."""
    for _ in range(3):
        c.adb("shell", "input", "swipe", "540", "700", "540", "2000", "150")
    time.sleep(1)


def hero_on(c):
    return c.find(r"(?s).*Available.*") is not None


def bring_front(c):
    """The app to the front without stopping it (a stop would take the VPN down)."""
    c.shell(f"am start -W -n {PKG}/.MainActivity", timeout=60)
    time.sleep(2)


def real_vpn_on(c, theme):
    launch(c)
    wait_for("the phone's home never listed the mesh", lambda: (lambda t: all(n in t for n in c.devs))(c.texts()), 90, 3)
    if not c.has(r"^Available"):
        # The switch in the hero: turn this phone available (the VPN starts).
        sw = wait_for("no availability switch on the home screen", lambda: next(
            (n for n in c.nodes() if n["desc"] == "Make this phone available" or "Switch" in n["cls"]), None), 30)
        x1, y1, x2, y2 = sw["bounds"]
        c.tap_xy((x1 + x2) // 2, (y1 + y2) // 2)
    wait_for("the phone never said Available", lambda: c.has(r"^Available"), 90, 2)
    wait_for("the VPN never came up", lambda: "tun" in c.shell("ip -o link").stdout
             or "VPN" in c.shell("dumpsys connectivity | grep -m1 -o 'VPN CONNECTED'").stdout, 60, 2)
    # Every device online, not a half-drawn list.
    wait_for("the phone never reached every device", lambda: (lambda t: not any("not reached" in x or "offline" in x
             for x in t) and sum(x == "online" for x in t) >= len(c.devs))(c.texts()), 90, 3)
    # The owner's name for the phone reaches it over the mesh (the hero shows it).
    try:
        wait_for("", lambda: c.has(rf"(?<![Tt]his ){PHONE}\b"), 90, 3)
    except Fail:
        c.failed.append(f"vpn-on ({theme}): the phone does not show the name {PHONE!r} the owner gave it")
    time.sleep(3)
    home_top(c)
    shot(c, "vpn-on", theme, "real", "tunlion: phone joined by the owner's code, then Available switched on",
         f"real throwaway mesh on a local backend: {OWNER} (owner), {', '.join(OTHERS)}, and this emulator as the "
         f"owner's own device; the VPN is on (Android VpnService)")


def open_exit_picker(c):
    c.tap(r"(?s)Exit node.*", timeout=30)
    wait_for("the exit node sheet never opened", lambda: c.find(r"Close exit node choices"), 20)
    time.sleep(1.5)


def close_sheet(c):
    if c.find(r"Close exit node choices"):
        c.tap(r"Close exit node choices")


def real_exit_picker(c, theme):
    bring_front(c)
    home_top(c)
    wait_for("the phone never offered an exit node", lambda: c.find(r"(?s)Exit node.*"), 90, 3)
    open_exit_picker(c)
    t = c.texts()
    choosable = [n for n in c.devs if n in t and not (t.index(n) + 1 < len(t) and t[t.index(n) + 1].startswith("not "))]
    if not choosable:
        why = next((t[t.index(n) + 1] for n in c.devs if n in t and t.index(n) + 1 < len(t)), "")
        close_sheet(c)
        raise Fail(f"the picker offers no device to choose ({why[:120]})")
    shot(c, "exit-node", theme, "real", f"tunlion grant <phone> route:0.0.0.0/0 --on {EXIT}; the phone's Exit node row",
         f"real throwaway mesh: the owner ({OWNER}) granted this phone an exit route through {EXIT}")
    close_sheet(c)


def demo_screen(c, what, theme, why):
    launch(c, demo=True)
    wait_for("demo mode never drew its home", lambda: c.has(r"^Pixel 6a$"), 30)
    note = DEMO_NOTE + (f" ({why})" if why else "")
    if what == "owner-approval":
        wait_for("demo mode shows no ask", lambda: c.find(r"Which number does .* show\?"), 30)
        home_top(c)
        shot(c, what, theme, "demo", "am start --ez tl.demo true (debug APK)", note)
    elif what == "vpn-on":
        home_top(c)
        # The asks are not this capture's subject: scroll them out of the way is not possible without
        # losing the hero, so the demo's asks stay; say so.
        shot(c, what, theme, "demo", "am start --ez tl.demo true (debug APK)", note)
    elif what == "exit-node":
        open_exit_picker(c)
        shot(c, what, theme, "demo", "am start --ez tl.demo true (debug APK); Exit node row", note)
        close_sheet(c)


def record_pick(c, source):
    """A few seconds of choosing an exit node (light): open the sheet, pick one, the row shows it.
    Where to tap is read before the recording starts (a UI dump takes seconds and would stall the video)."""
    c.raw.mkdir(parents=True, exist_ok=True)
    dev_mp4 = "/sdcard/pick.mp4"
    home_top(c)
    row = c.find(r"(?s)Exit node.*")
    open_exit_picker(c)
    rows = [n for n in c.nodes() if n["bounds"] and n["text"] and n["bounds"][1] > 1000]
    current = c.find(r"(?s)Exit node.*")
    target = next((n for n in rows if n["text"] == EXIT), None) or next(
        (n for n in rows if n["text"] in c.known_exits()), None)
    close_sheet(c)
    time.sleep(1)
    if not (row and target):
        return None, False
    center = lambda n: (str((n["bounds"][0] + n["bounds"][2]) // 2), str((n["bounds"][1] + n["bounds"][3]) // 2))
    c.shell(f"rm -f {dev_mp4}")
    rec = subprocess.Popen([*c.adb_argv, "shell", "screenrecord", "--time-limit", "30", "--bit-rate", "8000000",
                            dev_mp4], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # The encoder starts seconds after the command on an emulator: act only once frames are being written.
    def size():
        out = c.shell(f"stat -c %s {dev_mp4}").stdout.strip()
        return int(out) if out.isdigit() else 0
    wait_for("screenrecord never started writing", lambda: size() > 0, 20, 0.3)
    time.sleep(1.2)
    c.adb("shell", "input", "tap", *center(row))
    time.sleep(2.0)
    c.adb("shell", "input", "tap", *center(target))
    time.sleep(2.5)
    c.shell("pkill -INT screenrecord")
    rec.wait(20)
    time.sleep(1.5)
    mp4 = c.raw / "android-exit-node-pick.mp4"
    c.adb("pull", dev_mp4, mp4, timeout=60)
    return mp4, True


# =========================================================================
# Publishing: WebP (and AVIF) from the PNGs, WebM from the recording, the manifest.

PUBLIC_IP = re.compile(r"\b(?!0\.|10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)"
                       r"(\d{1,3}\.){3}\d{1,3}\b")


def publish(c):
    c.pub.mkdir(parents=True, exist_ok=True)
    from PIL import Image, features  # the venv's Pillow (android.sh)
    avif = features.check("avif")
    for (what, theme), s in sorted(c.shots.items()):
        im = Image.open(s["png"]).convert("RGB")
        base = f"android-{what}-{theme}"
        im.save(c.pub / f"{base}.webp", "WEBP", quality=90, method=6)
        files = [f"{base}.webp"]
        if avif:
            im.save(c.pub / f"{base}.avif", "AVIF", quality=70)
            files.append(f"{base}.avif")
        for f in files:
            c.entries.append(entry(c, f, what, theme, s))
    if getattr(c, "video", None):
        mp4, s = c.video
        webm = c.pub / "android-exit-node-pick-light.webm"
        ff = shutil.which("ffmpeg") or os.environ.get("RS_FFMPEG")
        if ff:
            c.sh(["nice", ff, "-y", "-loglevel", "error", "-i", mp4, "-vf", "fps=30,scale=540:-2,tpad=stop_mode=clone:stop_duration=1.5", "-an", "-c:v", "libvpx-vp9",
                  "-b:v", "0", "-crf", "34", "-row-mt", "1", webm], timeout=600)
            c.entries.append(entry(c, webm.name, "exit-node-pick", "light", s))
        else:
            c.failed.append("exit-node-pick: no ffmpeg on this box to make the WebM (raw MP4 kept)")
    (c.pub / "manifest-android.json").write_text(json.dumps(c.entries, indent=1) + "\n")


def entry(c, f, what, theme, s):
    return {"file": f, "what": WHAT[what], "page": "; ".join(PAGES[what]), "device": "Android emulator (android-34 google_apis "
            "x86_64, Pixel 6 profile, 1080x2400 @ 420 dpi), debug APK", "commit": c.sha,
            "command": s["command"], "redactions": s["redactions"] + ["status bar: SystemUI demo mode (09:41, full "
            "battery and Wi-Fi, no notifications)"], "theme": theme,
            "notes": ("real state: " if s["source"] == "real" else "") + s["notes"]}


# =========================================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sha")
    ap.add_argument("outdir")
    ap.add_argument("--work", default=os.environ.get("RS_WORK", "/work/builder/agents/site-record"))
    ap.add_argument("--emulator-port", type=int, default=int(os.environ.get("RS_EMU_PORT", "5620")))
    ap.add_argument("--keep", action="store_true", help="keep the emulator and scratch (development)")
    ap.add_argument("--no-real", action="store_true", help="demo mode only (no mesh)")
    ap.add_argument("--apk", help="this APK instead of the commit's (development)")
    a = ap.parse_args()
    c = Ctx(a)
    c.shots = {}
    if c.scratch.exists():
        c.reap_leftovers()
        time.sleep(2)
        shutil.rmtree(c.scratch, ignore_errors=True)
    c.scratch.mkdir(parents=True)
    c.logf = open(c.scratch / "android.log", "w")
    # A re-run replaces this part's files whole: nothing stale from an earlier run is left to publish.
    shutil.rmtree(c.raw, ignore_errors=True)
    for f in list(c.pub.glob("android-*")) + [c.pub / "manifest-android.json"]:
        f.unlink(missing_ok=True)
    c.raw.mkdir(parents=True, exist_ok=True)
    apks = [Path(a.apk)] if a.apk else sorted((c.cache / "apk").glob("**/*.apk"))
    c.cli = c.cache / "cli" / "tunlion"
    if not apks:
        print(f"no APK under {c.cache}/apk (run fetch.sh {a.sha} first)")
        return 3
    if not c.cli.exists() and not a.no_real:
        print(f"no CLI at {c.cli} (run fetch.sh {a.sha} first)")
        return 3
    rc = 0
    try:
        real = not a.no_real
        if real:
            try:
                start_mesh(c)
            except Fail as e:
                c.failed.append(f"mesh: {e}")
                real = False
        boot(c)
        install(c, apks[0], getattr(c, "server_port", 9))
        phone_ok = exit_ok = False
        if real:
            try:
                pair_phone(c)
                phone_ok = True
            except Fail as e:
                c.failed.append(f"pair-phone: {e}")
        if phone_ok:
            try:
                grant_exit(c)
                exit_ok = True
            except Fail as e:
                c.failed.append(f"exit grant: {e}")
        for theme in ("light", "dark"):
            set_theme(c, theme)
            # 1. Owner approval: demo only (no chip key on an emulator).
            demo_screen(c, "owner-approval", theme, "an approval needs the phone's hardware-attested chip key, "
                        "which an emulator cannot have")
            # 2. VPN on, devices by name.
            done = False
            if phone_ok:
                try:
                    real_vpn_on(c, theme)
                    done = True
                except Fail as e:
                    c.failed.append(f"vpn-on ({theme}), real: {e}")
            if not done:
                demo_screen(c, "vpn-on", theme, "the real mesh capture failed" if real else "")
            # 3. Exit node picker.
            done = False
            if exit_ok:
                try:
                    real_exit_picker(c, theme)
                    done = True
                except Fail as e:
                    c.failed.append(f"exit-node ({theme}), real: {e}")
            if not done:
                demo_screen(c, "exit-node", theme, "on build-1 no mesh device can offer an exit route: that needs the "
                            "kernel TUN, which needs root here" if real else "")
        # The short loop, light only.
        set_theme(c, "light")
        src = c.shots.get(("exit-node", "light"), {}).get("source", "demo")
        if src == "demo":
            launch(c, demo=True)
        else:
            bring_front(c)
        wait_for("home never drew", lambda: c.find(r"(?s)Exit node.*"), 60, 2)
        mp4, picked = record_pick(c, src)
        s = dict(c.shots[("exit-node", "light")])
        s["command"] = s["command"] + "; adb screenrecord"
        c.video = (mp4, s) if picked else None
        if not picked:
            c.failed.append("exit-node-pick: no exit node row to pick in the recording")
        publish(c)
    except Fail as e:
        c.failed.append(str(e))
        rc = 1
    finally:
        if not a.keep:
            c.cleanup()
            shutil.rmtree(c.me / "avd", ignore_errors=True)
        c.logf.close()
        shutil.copy(c.scratch / "android.log", c.raw / "android.log")
        for f in ("backend.log", "emulator.log"):
            if (c.scratch / f).exists():
                shutil.copy(c.scratch / f, c.raw / f)
        if not a.keep:
            shutil.rmtree(c.scratch, ignore_errors=True)
    for f in c.failed:
        print(f"android: not as planned: {f}")
    want = {(w, t) for w in ("owner-approval", "vpn-on", "exit-node") for t in ("light", "dark")}
    missing = want - set(c.shots)
    if missing:
        print(f"android: missing captures: {sorted(missing)}")
        return 1
    print(f"android: {len(c.entries)} files in {c.pub}" + (f"; {len(c.failed)} fallbacks, see above" if c.failed else ""))
    return rc


if __name__ == "__main__":
    sys.exit(main())
