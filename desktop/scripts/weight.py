#!/usr/bin/env python3
"""Weigh tunlion desktop on this machine. Fails when a target regresses.

    python3 desktop/scripts/weight.py --bin-dir DIR [--installer FILE ...]
        [--installed-dir DIR] [--electron] [--budget desktop/weight-budget.json]
        [--out weight.json]

DIR holds the three binaries side by side, as installed: tunlion-desktop,
tunlion-tray and tunlion.

What it measures, with psutil, for each process tree (children included):
- the installer files' sizes;
- the installed size (the bundled tunlion counts);
- idle: the tray alone, with no webview. The daemon it started is reported
  separately;
- open: the tray plus the window process, its webview processes and the
  dashboard child, for the popover (tray view) and the dashboard window;
- closed again: the webview must be gone;
- optionally, an Electron hello-world on the same machine, for comparison.

RSS is the main number. Linux also gets PSS, which splits shared pages
fairly: RSS counts a shared library in every process that maps it. macOS
WebKit runs its web content in XPC services that are not children of the
app, so their RSS is added by name.
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

import psutil

MB = 1024 * 1024
SYS = platform.system().lower()  # linux, darwin, windows
EXE = ".exe" if SYS == "windows" else ""


def tree(p):
    try:
        return [p] + p.children(recursive=True)
    except psutil.NoSuchProcess:
        return []


def webkit_xpc():
    """macOS: the WebKit XPC services (web content, networking, GPU)."""
    if SYS != "darwin":
        return []
    out = []
    for p in psutil.process_iter(["name"]):
        n = p.info.get("name") or ""
        if n.startswith("com.apple.WebKit"):
            out.append(p)
    return out


def mac_footprint(pid):
    """macOS: the process's physical footprint (what Activity Monitor calls
    Memory: its private, dirty and compressed pages), from vmmap. psutil
    cannot read USS there without root. Bytes, or None."""
    try:
        out = subprocess.run(["vmmap", "--summary", str(pid)], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in out.splitlines():
        if line.strip().startswith("Physical footprint:"):
            v = line.split(":", 1)[1].strip()
            unit = v[-1].upper()
            try:
                n = float(v[:-1]) if unit in "KMG" else float(v)
            except ValueError:
                return None
            return int(n * {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}.get(unit, 1))
    return None


def weigh(procs):
    """Per process tree:
    - RSS: counts shared pages once in every process; reported, not gated.
    - Private memory, which the gates judge:
      - Linux: PSS (shared pages split fairly);
      - Windows: USS (the private working set);
      - macOS: the physical footprint (psutil needs root for USS there).
    """
    rss = pss = priv = 0
    names = []
    seen = set()
    for p in procs:
        if p.pid in seen:
            continue
        seen.add(p.pid)
        try:
            r = p.memory_info().rss
            name = p.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        rss += r
        names.append(f"{name}:{r // 1024}K")
        if SYS == "darwin":
            priv += mac_footprint(p.pid) or 0
            continue
        try:
            full = p.memory_full_info()
            priv += getattr(full, "uss", 0)
            if SYS == "linux":
                pss += full.pss
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return {"rss_mb": round(rss / MB, 1), "pss_mb": round(pss / MB, 1) if SYS == "linux" else None,
            "uss_mb": round(priv / MB, 1), "procs": names}


def is_cli(p):
    try:
        return os.path.basename(p.exe() or "").startswith("tunlion") and "tunlion-" not in os.path.basename(p.exe())
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def split_daemon(tray):
    """The tray's tree, minus the daemon it started (`tunlion up`), which is
    reported apart."""
    app, daemon = [], []
    for p in tree(tray):
        try:
            cmd = p.cmdline()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        if is_cli(p) and len(cmd) > 1 and cmd[1] == "up":
            daemon += tree(p)
        elif p not in daemon:
            app.append(p)
    return [p for p in app if p not in daemon], daemon


def dir_size(d):
    total = 0
    for root, _, files in os.walk(d):
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                total += os.path.getsize(fp)
    return total


def find_uis():
    """Live window processes. A second launch hands its view to the first
    and exits, so the harness's own exited launches (zombies) are skipped."""
    out = []
    for p in psutil.process_iter(["name", "exe"]):
        try:
            if os.path.basename(p.info.get("exe") or "") == "tunlion-desktop" + EXE and p.status() != psutil.STATUS_ZOMBIE:
                out.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return out


# Process names of web content (WebKitGTK, WebView2, macOS WebKit).
WEBVIEW_NAMES = ("WebKitWebProcess", "msedgewebview2", "com.apple.WebKit")


def count_dashboards(cli):
    """`tunlion dashboard` processes started from this app's tunlion."""
    n = 0
    for p in psutil.process_iter(["exe", "cmdline"]):
        try:
            cmd = p.info.get("cmdline") or []
            if p.info.get("exe") and os.path.samefile(p.info["exe"], cli) and "dashboard" in cmd and p.status() != psutil.STATUS_ZOMBIE:
                n += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
    return n


def ui_log_lines(state):
    lp = os.path.join(state, "ui.log")
    try:
        return open(lp, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return []


def close_probe(bins, env, extra_env):
    """Open the popover, hand the window to it through a second launch
    (the single-instance path), then send the tray's close request. Returns
    how long the window process took to exit, whether it needed the 5 s
    fallback, and the ui.log lines it wrote (#866)."""
    state = env["TUNLION_DESKTOP_STATE"]
    e = dict(env, **extra_env)
    before = len(ui_log_lines(state))
    subprocess.Popen([bins["tunlion-desktop"], "--view", "tray"], env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(8)
    subprocess.Popen([bins["tunlion-desktop"], "--view", "window"], env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(8)
    opened = bool(find_uis())
    t0 = time.time()
    open(os.path.join(state, "ui-close.request"), "w").close()
    while time.time() - t0 < 15 and find_uis():
        time.sleep(0.1)
    took = round(time.time() - t0, 1)
    left = bool(find_uis())
    for ui in find_uis():
        for c in tree(ui):
            try:
                c.kill()
            except psutil.NoSuchProcess:
                pass
    settle(2)
    lines = ui_log_lines(state)[before:]
    return {"opened": opened, "seconds_to_exit": took, "still_running": left,
            "fallback": any("leaving directly" in l for l in lines), "log": lines}


def find_ui():
    u = find_uis()
    return u[0] if u else None


def settle(seconds):
    time.sleep(seconds)


def electron_app(work):
    """Install Electron once and write a tiny app that loads the URL in
    $ELECTRON_URL (a data: hello-world, or the real dashboard page)."""
    d = os.path.join(work, "electron-app")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "package.json"), "w") as f:
        json.dump({"name": "baseline", "version": "1.0.0", "main": "main.js"}, f)
    with open(os.path.join(d, "main.js"), "w") as f:
        f.write(
            "const { app, BrowserWindow } = require('electron')\n"
            "app.whenReady().then(() => { const w = new BrowserWindow({ width: 1100, height: 760 });"
            " w.loadURL(process.env.ELECTRON_URL) })\n"
        )
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    subprocess.run([npm, "install", "--no-audit", "--no-fund", "electron@33.4.11"], cwd=d, check=True,
                   stdout=subprocess.DEVNULL)
    exe = {
        "linux": "node_modules/electron/dist/electron",
        "darwin": "node_modules/electron/dist/Electron.app/Contents/MacOS/Electron",
        "windows": "node_modules/electron/dist/electron.exe",
    }[SYS]
    return d, os.path.join(d, exe)


def electron_measure(d, exe, url, extra=()):
    """Weigh Electron showing `url`. `extra` processes (the dashboard child
    serving the page) are counted with it, as the app's own row counts its
    dashboard child. The URL goes in the environment, not argv."""
    args = [exe, "."] + (["--no-sandbox"] if SYS == "linux" else [])
    env = dict(os.environ, ELECTRON_URL=url)
    p = subprocess.Popen(args, cwd=d, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(12)
    w = weigh(tree(psutil.Process(p.pid)) + list(extra))
    for c in tree(psutil.Process(p.pid))[::-1]:
        try:
            c.kill()
        except psutil.Error:
            pass
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass
    w["dist_mb"] = round(dir_size(os.path.join(d, "node_modules", "electron", "dist")) / MB, 1)
    return w


def electron_on_dashboard(d, exe, cli, env):
    """Electron showing the SAME dashboard page the app's window shows:
    a fresh `tunlion dashboard --json`, its one-time link read from stdout."""
    child = subprocess.Popen([cli, "dashboard", "--json"], env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        line = json.loads(child.stdout.readline())
        return electron_measure(d, exe, line["url"], extra=[psutil.Process(child.pid)])
    finally:
        child.kill()
        child.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True)
    ap.add_argument("--installer", action="append", default=[])
    ap.add_argument("--installed-dir")
    ap.add_argument("--electron", action="store_true")
    ap.add_argument("--budget")
    ap.add_argument("--out", default="weight.json")
    ap.add_argument("--settle", type=float, default=15)
    a = ap.parse_args()

    res = {"os": SYS, "machine": platform.machine(), "cpus": os.cpu_count(),
           "ram_gb": round(psutil.virtual_memory().total / 1024 ** 3, 1)}
    res["installers"] = {os.path.basename(i): round(os.path.getsize(i) / MB, 2) for i in a.installer}
    bins = {n: os.path.join(a.bin_dir, n + EXE) for n in ("tunlion-desktop", "tunlion-tray", "tunlion")}
    # macOS: the tray is the main executable of its helper app inside the
    # bundle (desktop/packaging/macos/tray-Info.plist), not in Contents/MacOS.
    helper = os.path.join(a.bin_dir, "..", "Helpers", "tunlion-tray.app", "Contents", "MacOS", "tunlion-tray")
    if SYS == "darwin" and os.path.isfile(helper):
        bins["tunlion-tray"] = os.path.normpath(helper)
    res["binaries_mb"] = {n: round(os.path.getsize(p) / MB, 2) for n, p in bins.items()}
    # The Slint popover, beside the tray (in the helper app on macOS). Its
    # memory is weighed by popover_bench.py (open_popover).
    pop = os.path.join(os.path.dirname(bins["tunlion-tray"]), "tunlion-popover" + EXE)
    if os.path.isfile(pop):
        res["binaries_mb"]["tunlion-popover"] = round(os.path.getsize(pop) / MB, 2)
    if a.installed_dir:
        res["installed_mb"] = round(dir_size(a.installed_dir) / MB, 1)

    work = tempfile.mkdtemp(prefix="tl-weight-")
    env = dict(os.environ)
    env.update({
        "TUNLION_CONFIG_DIR": os.path.join(work, "config"),
        "TUNLION_DESKTOP_STATE": os.path.join(work, "state"),
        "TUNLION_DESKTOP_NO_AUTOSTART": "1",
        "TUNLION_NONINTERACTIVE": "1",
        # Browser mode must not launch a real browser on a runner.
        "TUNLION_DESKTOP_NO_OPEN": "1",
        # A CI desktop gives a new window no focus, so the popover would
        # close itself on blur before it could be measured.
        "TUNLION_DESKTOP_POPOVER_STAYS": "1",
        "TUNLION_DESKTOP_NO_UPDATE_CHECK": "1",
    })
    # An identity, so the daemon and the dashboard child can start.
    init = subprocess.run([bins["tunlion"], "init", "--json", "--yes", "--name", "weight-" + SYS,
                           "--recovery-file", os.path.join(work, "recovery.txt")],
                          env=env, capture_output=True, text=True, timeout=120)
    res["init_ok"] = init.returncode == 0
    if init.returncode != 0:
        print("weight: tunlion init failed:", init.stdout[-400:], init.stderr[-400:], file=sys.stderr)

    # Measure the webview path first, whatever this platform's default for
    # "Open the dashboard in my browser" is.
    os.makedirs(env["TUNLION_DESKTOP_STATE"], exist_ok=True)
    # The first run (reported, not gated): the owner's Q6 opens the popover
    # once after install, and on a display where nothing takes focus it
    # stays open. Its cost is the popover's, gated by open_popover
    # (popover_bench.py); it is shown here so it stays visible.
    with open(os.path.join(env["TUNLION_DESKTOP_STATE"], "prefs.json"), "w") as f:
        json.dump({"open_in_browser": False}, f)
    first = subprocess.Popen([bins["tunlion-tray"]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(a.settle)
    fapp, fdaemon = split_daemon(psutil.Process(first.pid))
    res["first_run"] = weigh(fapp)
    open(os.path.join(env["TUNLION_DESKTOP_STATE"], "quit.request"), "w").close()
    try:
        first.wait(40)
    except subprocess.TimeoutExpired:
        first.kill()
    for p in fapp + fdaemon:
        try:
            p.kill()
        except psutil.Error:
            pass

    # Then the steady state: idle, closed and browser are gated on it, so the
    # first-run popover is marked seen.
    with open(os.path.join(env["TUNLION_DESKTOP_STATE"], "prefs.json"), "w") as f:
        json.dump({"open_in_browser": False, "first_run_seen": True}, f)
    tray = subprocess.Popen([bins["tunlion-tray"]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(a.settle)
    tp = psutil.Process(tray.pid)
    app, daemon = split_daemon(tp)
    res["idle"] = weigh(app)
    res["daemon"] = weigh(daemon)

    for view, args in (("open_tray", ["--view", "tray"]), ("open_window", ["--view", "window"])):
        subprocess.Popen([bins["tunlion-desktop"], *args], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        settle(a.settle)
        ui = find_ui()
        app, _ = split_daemon(tp)
        res[view] = weigh(app + (tree(ui) if ui else []) + webkit_xpc())
        res[view]["ui_running"] = ui is not None
        # The window really ran: a web content process exists in the tree.
        res[view]["webview_seen"] = any(n.split(":")[0].startswith(WEBVIEW_NAMES) for n in res[view]["procs"])

    res["ui_processes_while_open"] = len(find_uis())
    # The APP closes itself: the tray's polite close request, the same path
    # Quit uses. The harness kills nothing.
    open(os.path.join(env["TUNLION_DESKTOP_STATE"], "ui-close.request"), "w").close()
    deadline = time.time() + 10
    while time.time() < deadline and find_uis():
        time.sleep(0.25)
    settle(3)
    res["dashboards_left_after_close"] = count_dashboards(bins["tunlion"])
    app, _ = split_daemon(tp)
    res["closed"] = weigh(app)
    res["closed"]["ui_running"] = find_ui() is not None
    res["closed_fallback"] = any("leaving directly" in l for l in ui_log_lines(env["TUNLION_DESKTOP_STATE"]))

    # #866: how the window process leaves on a close request, the default
    # way and the old inline single-instance way, side by side.
    res["close_probe"] = close_probe(bins, env, {})
    res["close_probe_inline"] = close_probe(bins, env, {"TUNLION_DESKTOP_SI_INLINE": "1"})
    for k in ("close_probe", "close_probe_inline"):
        print(f"weight: {k}: exit in {res[k]['seconds_to_exit']} s, fallback {res[k]['fallback']}, log {res[k]['log']}")

    # Browser mode: the tray starts a dashboard child and hands its link to
    # the OS opener (skipped here). No webview, no window process. What the
    # app adds is the tray plus that child; the browser tab is the browser's.
    open(os.path.join(env["TUNLION_DESKTOP_STATE"], "open-browser.request"), "w").close()
    settle(6)
    app, _ = split_daemon(tp)
    res["open_browser"] = weigh(app)
    res["open_browser"]["ui_running"] = find_ui() is not None

    if a.electron:
        try:
            ed, eexe = electron_app(work)
            res["electron_dashboard"] = electron_on_dashboard(ed, eexe, bins["tunlion"], env)
        except Exception as e:
            res["electron_dashboard"] = {"error": str(e)}

    # Quit: the tray stops the daemon it started.
    os.makedirs(env["TUNLION_DESKTOP_STATE"], exist_ok=True)
    open(os.path.join(env["TUNLION_DESKTOP_STATE"], "quit.request"), "w").close()
    try:
        tray.wait(40)
        res["quit_ok"] = True
    except subprocess.TimeoutExpired:
        tray.kill()
        res["quit_ok"] = False
    res["daemon_left_running"] = any(p.is_running() for p in daemon)

    if a.electron:
        # The baselines must never hide the app's own numbers.
        try:
            ed, eexe = electron_app(work)
            res["electron"] = electron_measure(ed, eexe, "data:text/html,<h1>hello</h1>")
        except Exception as e:
            res["electron"] = {"error": str(e)}

    # The window against Electron showing the same page, in the private metric.
    pk = "pss_mb" if SYS == "linux" else "uss_mb"
    if pk in res.get("electron_dashboard", {}):
        res["window_vs_electron_same_page"] = {"app": res["open_window"][pk], "electron": res["electron_dashboard"][pk], "metric": pk}

    # The app's own logs (never a link or a secret), for when a gate fails.
    res["logs"] = {}
    for name in ("tray.log", "ui.log", "updater.log"):
        lp = os.path.join(env["TUNLION_DESKTOP_STATE"], name)
        if os.path.isfile(lp):
            res["logs"][name] = open(lp, encoding="utf-8", errors="replace").read().splitlines()[-30:]

    with open(a.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))

    if a.budget:
        budget = json.load(open(a.budget))
        b = budget.get(SYS, {})
        fails = []
        def over(name, got, limit):
            if got is not None and limit is not None and got > limit:
                fails.append(f"{name}: {got} > {limit}")
        key = "pss_mb" if SYS == "linux" else "uss_mb"
        # (1) HARD gate on the default states: idle, closed, browser mode.
        for state in ("idle", "closed", "open_browser"):
            over(f"{state} private MB ({key}, default-state gate)", res[state][key], b.get("default_private_mb"))
        over(f"closed private MB ({key}) vs idle + 2", res["closed"][key], round(res["idle"][key] + 2, 1))
        # (2) Ratchet on the opt-in webview states: no regression beyond the
        # tolerance from the recorded value.
        tol = budget.get("ratchet_tolerance", 0.10)
        for state, base in b.get("ratchet_private_mb", {}).items():
            over(f"{state} private MB ({key}, ratchet {base} +{int(tol * 100)}%)", res[state][key], round(base * (1 + tol), 1))
        # The window against Electron showing the same page (reported, not gated).
        ed = res.get("electron_dashboard", {})
        if key in ed:
            res["window_vs_electron_same_page"] = {"app": res["open_window"][key], "electron": ed[key], "metric": key}
            print(f"weight: window open {res['open_window'][key]} MB vs Electron on the same page {ed[key]} MB ({key})")
        over("installed MB", res.get("installed_mb"), b.get("installed_mb"))
        for n, mb in res["installers"].items():
            for pat, limit in b.get("installer_mb", {}).items():
                if n.endswith(pat):
                    over(f"installer {n} MB", mb, limit)
        # Close releases everything: after the window closes, the tree is
        # back to the idle number.
        if res["open_browser"]["ui_running"]:
            fails.append("browser mode started a window process")
        if not res.get("init_ok"):
            fails.append("tunlion init failed, so nothing below measured a real app")
        for v in ("open_tray", "open_window"):
            if not res[v]["ui_running"] or not res[v]["webview_seen"]:
                fails.append(f"{v}: the window did not run (ui_running={res[v]['ui_running']}, webview={res[v]['webview_seen']})")
        if res["dashboards_left_after_close"]:
            fails.append(f"{res['dashboards_left_after_close']} dashboard child(ren) outlived the window")
        # The close request must work by itself; the 5 s fallback is a
        # safety net only (#866).
        if res["closed_fallback"] or res["close_probe"]["fallback"]:
            fails.append("the window process needed the 5 s fallback to leave on a close request")
        if not res["close_probe"]["opened"] or res["close_probe"]["still_running"]:
            fails.append("close probe: the window did not open, or did not leave")
        if res["closed"]["ui_running"]:
            fails.append("the window process outlived its window")
        if not res["quit_ok"] or res["daemon_left_running"]:
            fails.append("Quit did not stop the daemon the app started")
        for f in fails:
            print("weight: REGRESSION:", f)
        if fails:
            sys.exit(1)
        print("weight: within budget")


if __name__ == "__main__":
    main()
