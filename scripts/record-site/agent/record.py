#!/usr/bin/env python3
"""Record the "agent-ready" story against one commit, on build-1.

  record.py SHA OUTDIR --cli PATH --appdir PATH --src PATH [--keep]

A throwaway mesh on a local backend from SRC (the commit's source):

  studio     the owner's desktop: the commit's Linux desktop app (AppImage,
             extracted at APPDIR) on a private Xvfb display at scale 2, as the
             owner's primary device (a file owner key: Linux has no Touch ID)
  build-box  a build server, one of the owner's own devices (an
             --own-devices join key); its daemon runs as this account, so it
             lends only this account
  agent      the coding agent's sandbox, joined with a group join key that
             expires in an hour

The story, recorded as it happens (nothing is staged after the fact):

  1. owner terminal (studio): tunlion grant agent shell --on ACCOUNT@build-box
     --until 1h, then tunlion pending confirm (the owner key on this device)
  2. agent terminal: a scripted coding agent (agent.py) clones demo-app on
     build-box, builds it and runs its tests, all through `tunlion exec`
  3. it needs studio, has no grant there, is refused (exit 4), and asks with
     `tunlion exec studio --request --for 1h`; the owner presses the ask's
     accept button in the desktop app's Requests page; the same command runs
  4. it starts a long run on build-box; the owner presses End now on the
     desktop app's Rules page; the run is cut, and the agent's next exec gets
     tunlion's refusal; the agent stops

Outputs (the record-site part contract): OUTDIR/publish/agent-*.svg|txt
(terminal casts), agent-desktop-*.webp (the app's window only, import
-window), manifest-agent.json; raw material under OUTDIR/raw/agent.
Exit 0 when every capture was made; the last line says what is missing.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for cand in (HERE.parent / "owner-rehearsal", HERE.parent.parent / "owner-rehearsal"):
    if (cand / "rehearsal.py").exists():
        sys.path.insert(0, str(cand))
        REH = cand
        break
else:
    sys.exit("agent: rehearsal.py not found (scripts/owner-rehearsal)")
import rehearsal as R  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("sha")
ap.add_argument("outdir")
ap.add_argument("--cli", required=True)
ap.add_argument("--appdir", required=True)
ap.add_argument("--src", required=True)
ap.add_argument("--py", default=os.environ.get("RS_PY", "python3"), help="a python with pyte and PIL")
ap.add_argument("--keep", action="store_true", help="keep the mesh up at the end (touch RAW/stop)")
args = ap.parse_args()

OUT = Path(args.outdir).resolve()
RAW = OUT / "raw" / "agent"
PUB = OUT / "publish"
if RAW.exists():
    shutil.rmtree(RAW)
for d in (RAW, PUB, RAW / "casts", RAW / "snaps"):
    d.mkdir(parents=True, exist_ok=True)
for f in list(PUB.glob("agent-*")) + [PUB / "manifest-agent.json"]:  # this part's earlier files only
    if f.is_file():
        f.unlink()
ACCOUNT = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
R.DESK_NAME = "studio"
missing = []


class A:  # what rehearsal.Run reads from its arguments
    sha = args.sha
    work = str(RAW / "work")
    out = str(RAW)
    verbose = True
    cli = appimage = apk = None


run = R.Run(A)
run.src = Path(args.src)
run.cli = Path(args.cli)
run.appdir = Path(args.appdir).resolve()  # the process command lines name the real path
run.app_cli = run.appdir / "usr" / "bin" / "tunlion"
WS = Path("/tmp/agent-work")  # the agent's working folder on build-box (shown on screen; agent.sh holds a lock)


def say(s):
    print(f"agent: {s}", flush=True)
    run.log(s)


def tl_dir(dev, exe):
    """A PATH folder where `tunlion` is this device's binary."""
    d = dev.root / "path"
    d.mkdir(exist_ok=True)
    link = d / "tunlion"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(exe)
    return d


# ---------------------------------------------------------------- display
def start_display():
    """Xvfb at 3200x2000 (the app at scale 2), openbox, the private bus and the
    a11y services: rehearsal.start_x with the recording's size and fonts."""
    xroot = os.environ["XROOT"]
    fc = RAW / "fc"
    (fc / "cache").mkdir(parents=True, exist_ok=True)
    fonts = os.environ.get("RS_FONTS", "")
    (fc / "fonts.conf").write_text(f"""<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  {'<dir>' + fonts + '</dir>' if fonts else ''}
  <dir>{xroot}/usr/share/fonts/truetype/dejavu</dir>
  <cachedir>{fc}/cache</cachedir>
  <alias binding="strong"><family>sans-serif</family><prefer><family>Inter</family><family>DejaVu Sans</family></prefer></alias>
  <match target="pattern"><test qual="all" name="family" compare="not_eq"><string>DejaVu Sans Mono</string></test><test qual="all" name="family" compare="not_eq"><string>monospace</string></test><edit name="family" mode="prepend_first"><string>Inter</string></edit></match>
</fontconfig>
""")
    os.environ["REHEARSAL_APP_ENV"] = (f"LD_LIBRARY_PATH={xroot}/usr/lib/x86_64-linux-gnu FONTCONFIG_FILE={fc}/fonts.conf "
                                       f"XKB_CONFIG_ROOT={xroot}/usr/share/X11/xkb SLINT_SCALE_FACTOR=2 "
                                       f"WINIT_X11_SCALE_FACTOR=2")
    orig = R.Run.spawn

    def spawn(self, argv, log, env=None, cwd=None):
        argv = [str(a) for a in argv]
        if argv and argv[0] == "Xvfb":
            argv[argv.index("1600x1000x24")] = "3200x2000x24"
        return orig(self, argv, log, env=env, cwd=cwd)
    R.Run.spawn = spawn
    try:
        R.start_x(run)
    finally:
        R.Run.spawn = orig


def launch_app(desk):
    d = R.Desktop(run)
    run.desktop = d
    calls = RAW / "logs" / "desktop-calls.log"
    wrapper = run.tmp / "desk-cli"
    wrapper.write_text(f"""#!/bin/bash
t0=$(date +%s%N)
case "$1" in
  up) echo "$(date +%H:%M:%S.%3N) $*" >> {calls}; exec {run.app_cli} "$@";;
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
    for kv in os.environ["REHEARSAL_APP_ENV"].split():
        k, _, v = kv.partition("=")
        env[k] = v
    run.spawn([run.appdir / "AppRun"], RAW / "logs" / "desktop-app.log", env=env)
    R.open_window(run, d)
    run.wait_for("the desktop's daemon never answered status",
                 lambda: desk.json("status").get("running"), 90, every=1.5)
    d.wait_has(r"\[page tab\] Fleet", 90, "the window never showed the Fleet (the owner key here)")
    return d


SNAP_N = [0]


def snap(d, name, folder=None):
    """The app's window only (rehearsal.Desktop.shot refuses nothing else: it
    names the window by id). Into RAW/snaps[/folder]/."""
    d.find_window()
    dest = RAW / "snaps" / (folder or "")
    dest.mkdir(parents=True, exist_ok=True)
    SNAP_N[0] += 1
    f = dest / (f"{SNAP_N[0]:02d}.png" if folder else f"{name}.png")
    r = subprocess.run(["import", "-window", d.win, f], env=run.xenv, capture_output=True, timeout=30)
    if r.returncode != 0:
        missing.append(f"window capture {name}")
    return f


def tree_to(d, name):
    (RAW / "logs" / f"tree-{name}.txt").write_text(d.tree())


# ---------------------------------------------------------------- casts
def record(spec, name, env, cwd):
    f = RAW / "casts" / f"{name}.json"
    f.write_text(json.dumps(spec))
    say(f"recording {name}")
    r = subprocess.run(["python3", HERE.parent / "lib" / "record.py", f, RAW / "casts" / f"{name}.cast"],
                       env=env, cwd=cwd, capture_output=True, text=True, timeout=spec.get("limit", 900))
    run.log(f"record {name}: {r.stdout.strip()} {r.stderr.strip()[-600:]}")
    if r.returncode != 0:
        missing.append(f"cast {name} incomplete ({(r.stderr or r.stdout).strip()[-200:]})")


def events():
    p = RAW / "agent-events"
    return p.read_text().splitlines() if p.exists() else []


def wait_event(rx, timeout):
    return run.wait_for(f"the agent never reached /{rx}/", lambda: any(re.search(rx, e) for e in events()),
                        timeout, every=0.3)


# ---------------------------------------------------------------- main
def main():
    start_display()
    R.step_backend(run)
    R.step_owner_setup(run)
    desk = run.desk
    phrase = (desk.root / "phrase.txt").read_text()
    d = launch_app(desk)
    say("the desktop app is up (studio, the owner's primary device)")

    def key(*what, expires):
        r = desk.cli("join-key", "create", *what, "--expires", expires, "--phrase-file", "-", "--json",
                     input=phrase, timeout=90)
        return json.loads(r.stdout.strip().splitlines()[-1])["token"]
    devs = {}
    for name, what, exp in (("build-box", ["--own-devices", "--name", "build-box"], "1h"),
                            ("agent", ["--group", "agents"], "1h")):
        dev = R.Device(run, name, run.cli)
        (dev.root / "drop").mkdir(exist_ok=True)
        dev.proc = run.spawn([run.cli, "up", "--name-as", name, "--dir", dev.root / "drop"],
                             RAW / "logs" / f"{name}-up.log", env=dev.env(TUNLION_JOIN_KEY=key(*what, expires=exp)))
        run.on_cleanup(dev.stop)
        devs[name] = dev
    box, agent = devs["build-box"], devs["agent"]
    for n in devs:
        run.wait_for(f"studio never listed {n} online", lambda n=n: desk.online(n), 120, every=2)
    run.wait_for("the agent never listed build-box", lambda: agent.row("build-box"), 90, every=2)
    say("mesh: studio (desktop app), build-box, agent")

    # demo-app: an origin repository on build-box's side, and the agent's folder
    if WS.exists():
        shutil.rmtree(WS)
    (WS / "origin").mkdir(parents=True)
    src = WS / "origin" / "demo-app"
    shutil.copytree(HERE / "demo-app", src)
    (src / "test.sh").chmod(0o755)
    g = ["git", "-c", "user.name=demo", "-c", "user.email=demo@example.com"]
    for c in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-q", "-m", "demo-app"]):
        subprocess.run(g + c, cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "clone", "-q", "--bare", src, WS / "demo-app.git"], check=True)
    shutil.rmtree(WS / "origin")
    run.on_cleanup(lambda: shutil.rmtree(WS, ignore_errors=True))

    # ---- 1. the owner grants the agent a shell as this account, for 1 hour
    oenv = desk.env()
    oenv.pop("TUNLION_NONINTERACTIVE", None)
    oenv["PATH"] = f"{tl_dir(desk, run.app_cli)}:{os.environ['PATH']}"
    record({"cols": 92, "rows": 16, "device": "studio", "ps1": "studio $ ", "title": "The owner lets an agent in",
            "steps": [
                {"type": "cmd", "text": f"tunlion grant agent shell --on {ACCOUNT}@build-box --until 1h",
                 "wait": r"\[Y/n\]: ", "after": 1.2},
                {"type": "keys", "text": "y\r", "wait": "prompt", "after": 1.2},
                {"type": "cmd", "text": "tunlion rules", "after": 2.5},
            ]}, "grant", oenv, desk.root)
    run.wait_for("the grant never reached the agent", lambda: "ok" in agent.cli(
        "exec", "build-box", "--", "echo", "ok", timeout=40, check=False).stdout, 60, every=1)

    # ---- 2-4. the agent's terminal, with the owner's window acting on cue
    plan = {"task": "make demo-app's tests pass, on build-box", "steps": [
        {"id": "clone", "say": "Cloning demo-app on build-box (shell there, as " + ACCOUNT + ", for 1 hour).",
         "on": "build-box", "cwd": str(WS), "argv": ["git", "clone", "-q", str(WS / "demo-app.git"), "demo-app"]},
        {"id": "build", "say": "Building it.", "on": "build-box", "cwd": str(WS / "demo-app"), "argv": ["make"]},
        {"id": "test", "say": "Running the tests.", "on": "build-box", "cwd": str(WS / "demo-app"),
         "argv": ["make", "test"]},
        {"id": "studio", "say": "The benchmark belongs on studio, the owner's desktop.", "on": "studio",
         "argv": ["sh", "-c", "uname -sm; echo cores: $(nproc)"], "ask": "1h"},
        {"id": "soak", "say": "Back on build-box for the long soak run.", "on": "build-box",
         "cwd": str(WS / "demo-app"), "argv": ["make", "soak"], "stop": False},
        {"id": "retry", "say": "The run stopped. Trying once more.", "on": "build-box",
         "cwd": str(WS / "demo-app"), "argv": ["make", "soak"],
         "on_refusal": "My access to build-box has ended. Stopping here and reporting back."},
    ]}
    (RAW / "plan.json").write_text(json.dumps(plan, indent=1))
    bin_dir = tl_dir(agent, run.cli)
    shutil.copy2(HERE / "agent.py", bin_dir / "agent.py")
    (bin_dir / "coding-agent").write_text(f"#!/bin/sh\nexec python3 -u {bin_dir}/agent.py {RAW}/plan.json\n")
    (bin_dir / "coding-agent").chmod(0o755)
    aenv = agent.env(AGENT_EVENTS=str(RAW / "agent-events"), TL="tunlion", TUNLION_ASK_WAIT_SECS="120")
    aenv.pop("TUNLION_NONINTERACTIVE", None)
    aenv["PATH"] = f"{bin_dir}:{os.environ['PATH']}"
    t = threading.Thread(target=record, args=({"cols": 112, "rows": 30, "device": "agent", "ps1": "agent $ ",
                                              "title": "A coding agent on tunlion", "limit": 600, "tail": 2.5,
                                              "steps": [{"type": "cmd", "text": "coding-agent",
                                                         "timeout": 500, "after": 1.0}]},
                                             "agent", aenv, agent.root))
    t.start()

    # 3. the ask reaches studio; the owner accepts it in the window
    wait_event(r" ask studio$", 240)
    run.wait_for("studio never listed the agent's ask", lambda: desk.json("requests").get("asks"), 30, every=0.5)
    d.click(r"Requests.*", "page tab")
    m = d.wait_has(r"\[push button\] ((Allow|Approve|Accept)[^\n]*)", 30, "the ask has no accept button")
    tree_to(d, "ask")
    snap(d, "ask-card")
    snap(d, "", folder="approve")
    accept = m.group(1)
    say(f"pressing '{accept}'")
    d.click(re.escape(accept), "push button")
    time.sleep(1.2)
    snap(d, "", folder="approve")
    wait_event(r" end studio 0$", 60)
    time.sleep(0.8)
    snap(d, "", folder="approve")

    # 4. The owner ends the agent's rule on build-box while the soak run goes:
    # from the owner's terminal (the window's Rules page shows it before and
    # after). The window's own End now is probed at the end (see probe_end_now).
    wait_event(r" start soak$", 60)
    d.click(r"Rules.*", "page tab")
    d.wait_has(r"\[push button\] End now: [^\n]*build-box", 30, "the Rules page shows no build-box rule")
    snap(d, "rules-before")
    snap(d, "", folder="end-now")
    time.sleep(3)
    t_end = time.time()
    record({"cols": 92, "rows": 16, "device": "studio", "ps1": "studio $ ", "title": "The owner ends it now",
            "steps": [
                {"type": "cmd", "text": "tunlion rules", "after": 1.5,
                 "capture": r"([0-9a-f]{12}) +counts +\S+ may open a shell on build-box", "var": "rule"},
                {"type": "cmd", "text": "tunlion grants end-rule {rule}", "wait": r"\[Y/n\]: ", "after": 1.0},
                {"type": "keys", "text": "y\r", "wait": "prompt", "after": 3.0},
            ]}, "end", oenv, desk.root)
    try:
        wait_event(r" (end|refused) soak", 30)
        cut = next(float(e.split()[0]) for e in events() if re.search(r" (refused|end) soak", e))
        (RAW / "cut.txt").write_text(f"the soak run ended {cut - t_end:.1f} s after the owner's end-rule cast "
                                     f"began (typing, the prompt and the signature included)\n")
    except R.StepFailed:
        missing.append("the agent's soak run was not cut within 30 s of the owner's end-rule")
    time.sleep(2)
    d.click(r"Rules.*", "page tab")
    time.sleep(1.5)
    snap(d, "", folder="end-now")
    snap(d, "rules-after")
    t.join(timeout=300)
    say("agent cast done")

    # ---- history: what the build box recorded (the owner's view)
    record({"cols": 92, "rows": 22, "device": "studio", "ps1": "studio $ ", "title": "What build-box recorded",
            "steps": [{"type": "cmd", "text": "tunlion history build-box", "after": 2.5}]}, "history", oenv, desk.root)
    probe_end_now(d, desk, phrase)
    if args.keep:
        say(f"holding; touch {RAW}/stop")
        while not (RAW / "stop").exists():
            time.sleep(2)


def probe_end_now(d, desk, phrase):
    """Evidence, not published: the window's own End now on a rule of another
    device (the debug run on 48b225f found it queues for owner confirmation
    and the window offers no way to confirm it)."""
    r = desk.cli("grant", "agent", "shell", "--on", "build-box", "--until", "1h", "--json", check=False, timeout=60)
    if r.returncode == 17:
        desk.cli("pending", "confirm", "--phrase-file", "-", "--yes", input=phrase, check=False, timeout=90)
    d.click(r"Rules.*", "page tab")
    try:
        m = d.wait_has(r"\[push button\] (End now: [^\n]*build-box[^\n]*)", 30, "no rule to end")
        d.click(re.escape(m.group(1)), "push button")
        c = d.wait_has(r"\[push button\] (End [^\n]*build-box now)$", 15, "End now asked nothing")
        d.click(re.escape(c.group(1)) + "$", "push button")
        time.sleep(8)
        tree = d.tree()
        rules = desk.json("rules").get("rules", [])
        left = [x["sentence"] for x in rules if x.get("verb") == "shell" and x.get("on", {}).get("name") == "build-box"]
        pend = desk.json("pending", "list")
        said = re.findall(r"\[label\] ([^\n]*(Waiting|confirm|Ended|ended)[^\n]*)", tree)
        (RAW / "logs" / "probe-end-now.txt").write_text(
            f"rule still counts after the window's End now + 8 s: {left}\nwindow said: {said}\n"
            f"pending list: {json.dumps(pend)[:1500]}\n\n{tree}")
        say(f"probe: window End now left {left}; said {[x[0] for x in said]}")
    except R.StepFailed as e:
        say(f"probe: {e}")


def publish():
    spec = [
        {"cast": str(RAW / "casts" / "grant.cast"), "name": "agent-grant", "title": "studio: the owner lets an agent in",
         "what": "The owner grants the coding agent a shell on build-box as a non-root account for one hour, signs it at the prompt with the owner key on this device, and lists the rules.",
         "page": "use-cases/agents.html (agent-ready, step 1)", "device": "studio (the owner's desktop, primary device, file owner key)",
         "command": f"tunlion grant agent shell --on {ACCOUNT}@build-box --until 1h (signed at its prompt with the owner key on this device); tunlion rules",
         "notes": "Throwaway mesh on an isolated local backend. The rules name the agent by its key: a key-joined device has no name on the owner's devices in this build.", "max_gap": 1.5},
        {"cast": str(RAW / "casts" / "agent.cast"), "name": "agent-session", "title": "agent: clone, build, test, ask, cut off",
         "what": "A scripted coding agent works through tunlion exec: clones demo-app on build-box, builds and tests it, is refused on studio and asks with --request (the owner accepts in the desktop app; the same command then runs), starts a long run that is cut when the owner ends its rule (agent-end), and stops on tunlion's refusal.",
         "page": "use-cases/agents.html (agent-ready, steps 2 to 4)", "device": "agent (key-joined sandbox) to build-box and studio",
         "command": "coding-agent (scripts/record-site/agent/agent.py: tunlion exec DEVICE [--cwd DIR] -- ARGV; on exit 4, tunlion exec DEVICE --request --for 1h -- ARGV)",
         "notes": "The agent prints the first line of tunlion's refusal verbatim (the later remedy lines are not shown). exec has no --json in this build: the agent reads exit codes. demo-app is cloned from a local bare repository.", "max_gap": 2.0},
        {"cast": str(RAW / "casts" / "end.cast"), "name": "agent-end", "title": "studio: the owner ends the agent's access now",
         "what": "While the agent's long run is going on build-box, the owner lists the rules and ends the agent's shell on build-box, signing at the prompt. The agent's run is cut (see agent-session).",
         "page": "use-cases/agents.html (agent-ready, step 4)", "device": "studio (the owner's desktop, primary device)",
         "command": "tunlion rules; tunlion grants end-rule <the rule's name> (signed at its prompt)",
         "notes": "Recorded at the same time as the agent's session.", "max_gap": 1.5},
        {"cast": str(RAW / "casts" / "history.cast"), "name": "agent-history", "title": "studio: what build-box recorded",
         "what": "tunlion history build-box after the session: one verified entry per exec (who, when, allowed or denied); no command text.",
         "page": "use-cases/agents.html (audit)", "device": "studio (owner) reading build-box's hash-chained history",
         "command": "tunlion history build-box", "notes": "", "max_gap": 2.0},
    ]
    (RAW / "render.json").write_text(json.dumps(spec, indent=1))
    r = subprocess.run([args.py, HERE.parent / "lib" / "render_casts.py", "agent", args.sha, OUT, RAW / "render.json"],
                       capture_output=True, text=True)
    print(r.stdout, r.stderr, flush=True)
    if r.returncode != 0:
        missing.append("cast render: " + r.stdout.strip().splitlines()[-1:][0] if r.stdout.strip() else "cast render failed")
    casts = json.load(open(PUB / "manifest-agent.json")) if (PUB / "manifest-agent.json").exists() else []
    env = dict(os.environ, RS_PREFIX="agent-desktop", RS_LITE="")
    r = subprocess.run([args.py, HERE.parent / "lib" / "publish_stills.py", "agent-desktop", args.sha, OUT, RAW / "snaps",
                        HERE / "pages.json"], capture_output=True, text=True, env=env)
    print(r.stdout, r.stderr, flush=True)
    wins = json.load(open(PUB / "manifest-agent-desktop.json")) if (PUB / "manifest-agent-desktop.json").exists() else []
    (PUB / "manifest-agent-desktop.json").unlink(missing_ok=True)
    cut = (RAW / "cut.txt").read_text().strip() if (RAW / "cut.txt").exists() else ""
    for e in wins:
        if cut and "end-now" in e["file"]:
            e["notes"] = (e["notes"] + " Measured: " + cut + ".").strip()
    json.dump(casts + wins, open(PUB / "manifest-agent.json", "w"), indent=1)


rc = 0
try:
    main()
except (R.StepFailed, R.Refused, Exception) as e:  # the captures made so far are still published
    missing.append(f"stopped: {e}")
    rc = 1
finally:
    try:
        if getattr(run, "desktop", None) is not None and run.desktop.wpid:
            tree_to(run.desktop, "last")
    except Exception:
        pass
    run.cleanup()
try:
    publish()
except Exception as e:
    missing.append(f"publish: {e}")
print("agent: " + ("all captures made" if not missing else "missing: " + "; ".join(missing)), flush=True)
sys.exit(1 if missing else rc)
