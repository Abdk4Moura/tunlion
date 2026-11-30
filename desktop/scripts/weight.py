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


def weigh(procs):
    """RSS (counts shared pages in every process), PSS on Linux (shares
    them fairly), and USS (pages private to the process, on every OS)."""
    uss = 0
    rss = pss = 0
    names = []
    seen = set()
    for p in procs:
        if p.pid in seen:
            continue
        seen.add(p.pid)
        try:
            rss += p.memory_info().rss
            full = p.memory_full_info()
            uss += getattr(full, "uss", 0)
            if SYS == "linux":
                pss += full.pss
            names.append(f"{p.name()}:{p.memory_info().rss // 1024}K")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return {"rss_mb": round(rss / MB, 1), "pss_mb": round(pss / MB, 1) if SYS == "linux" else None,
            "uss_mb": round(uss / MB, 1), "procs": names}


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


def find_ui():
    u = find_uis()
    return u[0] if u else None


def settle(seconds):
    time.sleep(seconds)


def electron_baseline(work):
    """A minimal Electron window: one BrowserWindow with a line of HTML."""
    d = os.path.join(work, "electron-hello")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "package.json"), "w") as f:
        json.dump({"name": "hello", "version": "1.0.0", "main": "main.js"}, f)
    with open(os.path.join(d, "main.js"), "w") as f:
        f.write(
            "const { app, BrowserWindow } = require('electron')\n"
            "app.whenReady().then(() => { const w = new BrowserWindow({ width: 400, height: 300 });"
            " w.loadURL('data:text/html,<h1>hello</h1>') })\n"
        )
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    subprocess.run([npm, "install", "--no-audit", "--no-fund", "electron@33.4.11"], cwd=d, check=True,
                   stdout=subprocess.DEVNULL)
    exe = {
        "linux": "node_modules/electron/dist/electron",
        "darwin": "node_modules/electron/dist/Electron.app/Contents/MacOS/Electron",
        "windows": "node_modules/electron/dist/electron.exe",
    }[SYS]
    args = [os.path.join(d, exe), "."]
    if SYS == "linux":
        args += ["--no-sandbox"]
    p = subprocess.Popen(args, cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle(12)
    w = weigh(tree(psutil.Process(p.pid)))
    p.terminate()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
    w["dist_mb"] = round(dir_size(os.path.join(d, "node_modules", "electron", "dist")) / MB, 1)
    return w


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
    res["binaries_mb"] = {n: round(os.path.getsize(p) / MB, 2) for n, p in bins.items()}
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
    with open(os.path.join(env["TUNLION_DESKTOP_STATE"], "prefs.json"), "w") as f:
        json.dump({"open_in_browser": False}, f)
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

    # Browser mode: the tray starts a dashboard child and hands its link to
    # the OS opener (skipped here). No webview, no window process. What the
    # app adds is the tray plus that child; the browser tab is the browser's.
    open(os.path.join(env["TUNLION_DESKTOP_STATE"], "open-browser.request"), "w").close()
    settle(6)
    app, _ = split_daemon(tp)
    res["open_browser"] = weigh(app)
    res["open_browser"]["ui_running"] = find_ui() is not None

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
        try:
            res["electron"] = electron_baseline(work)
        except Exception as e:  # the baseline must never hide our own numbers
            res["electron"] = {"error": str(e)}

    with open(a.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))

    if a.budget:
        b = json.load(open(a.budget)).get(SYS, {})
        fails = []
        def over(name, got, limit):
            if got is not None and limit is not None and got > limit:
                fails.append(f"{name}: {got} > {limit}")
        over("idle RSS MB", res["idle"]["rss_mb"], b.get("idle_rss_mb"))
        over("open (tray) RSS MB", res["open_tray"]["rss_mb"], b.get("open_rss_mb"))
        over("open (window) RSS MB", res["open_window"]["rss_mb"], b.get("open_rss_mb"))
        over("installed MB", res.get("installed_mb"), b.get("installed_mb"))
        for n, mb in res["installers"].items():
            for pat, limit in b.get("installer_mb", {}).items():
                if n.endswith(pat):
                    over(f"installer {n} MB", mb, limit)
        # Close releases everything: after the window closes, the tree is
        # back to the idle number.
        over("closed RSS MB (idle budget)", res["closed"]["rss_mb"], b.get("idle_rss_mb"))
        over("closed RSS MB vs idle + 2", res["closed"]["rss_mb"], round(res["idle"]["rss_mb"] + 2, 1))
        if res["open_browser"]["ui_running"]:
            fails.append("browser mode started a window process")
        if not res.get("init_ok"):
            fails.append("tunlion init failed, so nothing below measured a real app")
        for v in ("open_tray", "open_window"):
            if not res[v]["ui_running"] or not res[v]["webview_seen"]:
                fails.append(f"{v}: the window did not run (ui_running={res[v]['ui_running']}, webview={res[v]['webview_seen']})")
        if res["dashboards_left_after_close"]:
            fails.append(f"{res['dashboards_left_after_close']} dashboard child(ren) outlived the window")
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
