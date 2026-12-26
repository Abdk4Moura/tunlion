#!/usr/bin/env python3
"""The popover benchmark, on macOS, Linux and Windows: the Slint popover
(`tunlion-popover`), the process the tray starts on a click. Used by
desktop-weight.yml (the open_popover gate) and popover-bench.sh. The Slint
trial and the Rune trial were measured with the same harness.

    popover_bench.py --direct BIN --label NAME [--idle-tray TRAY]
        [--cycles 20] [--asks 3] [--budget desktop/weight-budget.json]
    popover_bench.py --window --direct BIN --label NAME [--cycles 3]

With --window it opens the app window (`BIN --window --me bench`) instead
of the popover, under the same contract, and reports its weight beside
RSS; no budget applies to it yet.

The harness starts BIN itself for each open, as the tray does (`BIN --ask
ID --at X,Y --me NAME`), weighs it once its first frame is on screen, then
ends it. With --idle-tray, a shipping tray runs beside it and is weighed
idle before, after one cycle and after the last one.

The contract a popover binary meets to be measured:
  - TUNLION_POPOVER_T0_NS: Unix ns of the "click" (set by the harness, or
    the tray). TUNLION_POPOVER_TIMING: a file to which the popover appends
    ONE JSON line per open, once its first frame is on screen, with
    {"first_frame_ms": <ms since t0>, "data_ms": <ms until asks shown>}.
  - Data comes from TUNLION_DESKTOP_CLI (here a fake `tunlion` that answers
    `status`, `requests`, `set name`, `devices` from a fixture and accepts
    `requests approve|deny`), so no real daemon or grant is touched.
  - TUNLION_DESKTOP_POPOVER_STAYS=1: the popover does not close on focus
    loss (the harness closes it). TUNLION_DESKTOP_NO_NOTICES=1: the idle
    tray never shows the fixture asks as notifications.

With --budget, it fails when, on this OS (weight-budget.json):
  - the popover open (private memory, the largest of the weighed cycles) is
    over open_popover_private_mb;
  - the idle tray, before or after the cycles, is over default_private_mb,
    or grew more than 1 MB over the cycles;
  - an open drew no first frame.

Private memory, which the pass criteria judge: the vmmap physical footprint
on macOS, PSS on Linux, USS on Windows (psutil). RSS is not used.

Output: one JSON document (--out), and a short table on stdout.
"""
import argparse
import json
import os
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

SYS = platform.system().lower()  # darwin, linux, windows
MB = 1024 * 1024

FIXTURE = {
    "api_version": 1,
    "asks": [
        {"ago": "1m ago", "capability": "shell", "id": 3, "peer": "jane"},
        {"ago": "4m ago", "capability": "transfer", "id": 4, "peer": "phone", "wants": "3d"},
        {"ago": "9m ago", "capability": "mount", "id": 5, "peer": "web", "wants": "never"},
    ],
    "devices": {"online": 2, "total": 4},
    "ending_soon": [],
    "ok": True,
    "verb": "requests",
}


# The fake `tunlion`'s answer (POSIX): under the state lock, log the call,
# wait the `slow` seconds if asked, drop the ask, and replace requests.json
# whole.
FAKE_ANSWER = r"""import fcntl, json, os, sys, time
d, args = sys.argv[1], sys.argv[2:]
with open(os.path.join(d, "state.lock"), "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    with open(os.path.join(d, "calls.log"), "a") as f:
        f.write(" ".join(args) + "\n")
    try:
        time.sleep(float(open(os.path.join(d, "slow")).read()))
    except FileNotFoundError:
        pass
    p = os.path.join(d, "requests.json")
    r = json.load(open(p))
    r["asks"] = [a for a in r["asks"] if str(a["id"]) != args[2]]
    with open(p + ".new", "w") as f:
        json.dump(r, f)
    os.replace(p + ".new", p)
"""


def replace_file(path, text, mode=None):
    """Write `path` whole: a reader sees the old file or the new one, never
    half of either."""
    with open(path + ".new", "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path + ".new", mode)
    os.replace(path + ".new", path)


def write_fake_cli(d, asks=3):
    """A `tunlion` that answers from fixture files, drops an ask once it is
    approved or denied (nothing real changes), and appends each call's
    arguments to calls.log beside it.

    Its state changes one at a time, as the daemon's do: an answer holds the
    state lock from logging its call until requests.json is replaced, and a
    fresh fixture written here takes the same lock. So an answer still
    running when the next fixture is written (the tray finishes it after the
    popover is gone) lands before that fixture, never inside or after it."""
    if SYS == "windows":
        return write_fake_files(d, asks)
    import fcntl
    with open(os.path.join(d, "state.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return write_fake_files(d, asks)


def write_fake_files(d, asks):
    j = lambda name, v: replace_file(os.path.join(d, name), json.dumps(v))
    fx = dict(FIXTURE)
    fx["asks"] = FIXTURE["asks"][:asks]
    j("requests.json", fx)
    j("status.json", {"running": True, "responding": True, "pid": 1})
    j("name.json", {"ok": True, "value": "bench"})
    j("devices.json", {"devices": []})
    j("ok.json", {"ok": True})
    if SYS == "windows":
        p = os.path.join(d, "tunlion.cmd")
        replace_file(p, ("@echo off\r\necho %*>> \"%~dp0calls.log\"\r\n"
                         "if \"%1\"==\"status\" type \"%~dp0status.json\" & exit /b 0\r\n"
                         "if \"%1\"==\"set\" type \"%~dp0name.json\" & exit /b 0\r\n"
                         "if \"%1\"==\"devices\" type \"%~dp0devices.json\" & exit /b 0\r\n"
                         "if \"%1\"==\"requests\" if \"%2\"==\"--json\" type \"%~dp0requests.json\" & exit /b 0\r\n"
                         "type \"%~dp0ok.json\"\r\nexit /b 0\r\n"))
        return p
    replace_file(os.path.join(d, "answer.py"), FAKE_ANSWER)
    p = os.path.join(d, "tunlion")
    replace_file(p, "#!/bin/sh\nD=$(dirname \"$0\")\n"
                 # An answer logs its own call, under the state lock.
                 "case \"$1 $2\" in 'requests approve'|'requests deny') ;; *) echo \"$*\" >> \"$D/calls.log\";; esac\n"
                 "case \"$1 $2\" in\n"
                 "  'status '*) cat \"$D/status.json\";;\n"
                 "  'set '*) cat \"$D/name.json\";;\n"
                 "  'devices '*) cat \"$D/devices.json\";;\n"
                 "  'requests --json') cat \"$D/requests.json\";;\n"
                 # An answered ask leaves the list, as with the real daemon.
                 # A file `slow` beside it (seconds) makes answers that slow.
                 "  'requests approve'|'requests deny')\n"
                 "    python3 \"$D/answer.py\" \"$D\" \"$@\" || exit 1\n"
                 "    [ \"$2\" = approve ] && echo \"ok ask $3 granted for $7.\" >&2\n"
                 "    cat \"$D/ok.json\";;\n"
                 "  *) cat \"$D/ok.json\";;\nesac\n", 0o755)
    return p


# ---------------------------------------------------------------------------
# Processes and private memory

def children(pid):
    """Direct and indirect children of pid."""
    if SYS == "windows":
        import psutil
        try:
            return [c.pid for c in psutil.Process(pid).children(recursive=True)]
        except psutil.NoSuchProcess:
            return []
    out = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout
    kids = {}
    for line in out.splitlines():
        try:
            p, pp = (int(x) for x in line.split())
        except ValueError:
            continue
        kids.setdefault(pp, []).append(p)
    res, todo = [], [pid]
    while todo:
        for c in kids.get(todo.pop(), []):
            res.append(c)
            todo.append(c)
    return res


def name_of(pid):
    if SYS == "windows":
        import psutil
        try:
            return psutil.Process(pid).name()
        except psutil.NoSuchProcess:
            return ""
    return subprocess.run(["ps", "-o", "comm=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()


def private_bytes(pid):
    """Private memory of one process, in bytes (None if gone)."""
    if SYS == "darwin":
        try:
            out = subprocess.run(["vmmap", "--summary", str(pid)], capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            return None
        for line in out.splitlines():
            if line.strip().startswith("Physical footprint:"):
                v = line.split(":", 1)[1].strip()
                unit = v[-1].upper()
                n = float(v[:-1]) if unit in "KMG" else float(v)
                return int(n * {"K": 1024, "M": MB, "G": 1024 * MB}.get(unit, 1))
        return None
    if SYS == "linux":
        try:
            with open(f"/proc/{pid}/smaps_rollup") as f:
                for line in f:
                    if line.startswith("Pss:"):
                        return int(line.split()[1]) * 1024
        except OSError:
            return None
        return None
    import psutil
    try:
        return psutil.Process(pid).memory_full_info().uss
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def rss_bytes(pid):
    """Resident memory of one process, in bytes (None if gone). Shared pages
    count once per process, so it is reported, never judged."""
    if SYS == "linux":
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) * 1024
        except OSError:
            return None
        return None
    if SYS == "darwin":
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return int(out) * 1024 if out.isdigit() else None
    import psutil
    try:
        return psutil.Process(pid).memory_info().rss
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def mb_once(pids):
    tot = 0
    for p in pids:
        b = private_bytes(p)
        if b:
            tot += b
    return tot / MB


def mb(pids, samples=3, gap=0.7):
    """The median of a few samples: macOS compresses and purges pages in the
    background, so one footprint reading can be off by megabytes."""
    v = []
    for i in range(samples):
        if i:
            time.sleep(gap)
        v.append(mb_once(pids))
    return round(statistics.median(v), 2)


def terminate(p):
    try:
        if SYS == "windows":
            p.kill()
        else:
            p.send_signal(signal.SIGTERM)
        p.wait(timeout=5)
    except Exception:
        try:
            p.kill()
            p.wait(timeout=5)
        except Exception:
            pass


# ---------------------------------------------------------------------------

def timings(path):
    try:
        with open(path) as f:
            return [json.loads(l) for l in f if l.strip().startswith("{")]
    except OSError:
        return []


def wait_timing(path, n, limit=20.0):
    end = time.time() + limit
    while time.time() < end:
        t = timings(path)
        if len(t) >= n:
            return t[n - 1]
        time.sleep(0.02)
    return None


def main():
    # `--write-fake-cli DIR`: only write the fake `tunlion` (and its fixture)
    # into DIR and print its path, for checks that start the popover
    # themselves (the Windows screen-reader tree in desktop-weight.yml).
    if len(sys.argv) == 3 and sys.argv[1] == "--write-fake-cli":
        os.makedirs(sys.argv[2], exist_ok=True)
        print(write_fake_cli(sys.argv[2]))
        return
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--direct", required=True, help="popover binary started per open")
    ap.add_argument("--idle-tray", help="a shipping tray to weigh idle beside it")
    ap.add_argument("--budget", help="weight-budget.json: fail over open_popover_private_mb or the idle gate")
    ap.add_argument("--label", required=True)
    ap.add_argument("--env", action="append", default=[], help="K=V for the tray or popover")
    ap.add_argument("--cycles", type=int, default=20)
    ap.add_argument("--ask", default="3")
    ap.add_argument("--at", default="900,40" if SYS != "windows" else "1200,1040")
    ap.add_argument("--settle", type=float, default=1.5, help="seconds after first frame before weighing")
    ap.add_argument("--idle-settle", type=float, default=6.0)
    ap.add_argument("--size", action="append", default=[], help="a file whose size to report")
    ap.add_argument("--keep-open", type=float, default=0.0, help="leave the first popover open this many seconds (screen reader, scaling checks)")
    ap.add_argument("--asks", type=int, default=3, help="how many fixture asks (0 to 3)")
    ap.add_argument("--window", action="store_true", help="open the app window (BIN --window) instead of the popover")
    ap.add_argument("--out")
    a = ap.parse_args()

    work = tempfile.mkdtemp(prefix="popbench-")
    state = os.path.join(work, "state")
    os.makedirs(state)
    cli = write_fake_cli(work, a.asks)
    timing = os.path.join(work, "timing.jsonl")
    env = dict(os.environ)
    env.update({
        "TUNLION_DESKTOP_STATE": state,
        "TUNLION_DESKTOP_CLI": cli,
        "TUNLION_DESKTOP_NO_AUTOSTART": "1",
        "TUNLION_DESKTOP_NO_NOTICES": "1",
        "TUNLION_DESKTOP_NO_UPDATE_CHECK": "1",
        "TUNLION_DESKTOP_POPOVER_STAYS": "1",
        "TUNLION_POPOVER_TIMING": timing,
    })
    for kv in a.env:
        k, _, v = kv.partition("=")
        env[k] = v
    res = {"label": a.label, "os": SYS, "machine": platform.machine(), "release": platform.release(),
           "metric": {"darwin": "footprint", "linux": "pss", "windows": "uss"}[SYS], "cycles": a.cycles, "asks": a.asks,
           "sizes_mb": {os.path.basename(s): round(os.path.getsize(s) / MB, 2) for s in a.size if os.path.exists(s)}}
    tray = None
    try:
        tray_bin = a.idle_tray
        if tray_bin:
            tray = subprocess.Popen([tray_bin], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(a.idle_settle)
            res["idle_before_mb"] = mb([tray.pid])
        opens, frames, data = [], [], []
        idle_after = {}
        for i in range(1, a.cycles + 1):
            e = dict(env)
            e["TUNLION_POPOVER_T0_NS"] = str(time.time_ns())
            argv = [a.direct, "--window", "--me", "bench"] if a.window else [a.direct, "--ask", a.ask, "--at", a.at, "--me", "bench"]
            pop = subprocess.Popen(argv, env=e,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            t = wait_timing(timing, i)
            if t is None:
                res.setdefault("errors", []).append(f"open {i}: no first frame within 20 s")
                terminate(pop)
                break
            frames.append(t.get("first_frame_ms"))
            if t.get("data_ms") is not None:
                data.append(t["data_ms"])
            if i in (1, 2, a.cycles):
                time.sleep(a.settle)
                pp = [pop.pid] + children(pop.pid)
                pm = mb(pp)
                tm = mb([tray.pid]) if tray else None
                rss = round(sum(rss_bytes(p) or 0 for p in pp) / MB, 2)
                opens.append({"cycle": i, "popover_mb": pm, "rss_mb": rss, "tray_mb": tm, "total_mb": round(pm + (tm or 0), 2)})
            if i == 1 and a.keep_open:
                time.sleep(a.keep_open)
            terminate(pop)
            if tray and i in (1, a.cycles):
                time.sleep(a.idle_settle)
                idle_after[i] = mb([tray.pid])
        res["open"] = opens
        res["idle_after_mb"] = idle_after
        res["first_frame_ms"] = {"cold": frames[0] if frames else None,
                                 "warm_median": round(statistics.median(frames[1:]), 1) if len(frames) > 1 else None,
                                 "warm_max": round(max(frames[1:]), 1) if len(frames) > 1 else None,
                                 "all": frames}
        if data:
            res["data_ms"] = {"cold": data[0], "warm_median": round(statistics.median(data[1:]), 1) if len(data) > 1 else None}
    finally:
        if tray:
            open(os.path.join(state, "quit.request"), "w").write("quit")
            try:
                tray.wait(timeout=5)
            except Exception:
                terminate(tray)
        shutil.rmtree(work, ignore_errors=True)
    fails = []
    if a.budget:
        b = json.load(open(a.budget)).get(SYS, {})
        limit = b.get("open_popover_private_mb")
        worst = max((o["popover_mb"] for o in res.get("open", [])), default=None)
        res["open_popover_mb"] = worst
        res["budget_mb"] = limit
        if res.get("errors") or worst is None:
            fails.append(f"the popover did not open every time: {res.get('errors')}")
        elif limit is not None and worst > limit:
            fails.append(f"open_popover {worst} MB > {limit} MB ({res['metric']})")
        idle_limit = b.get("default_private_mb")
        idles = [res.get("idle_before_mb")] + list(res.get("idle_after_mb", {}).values())
        for v in idles:
            if v is not None and idle_limit is not None and v > idle_limit:
                fails.append(f"idle tray {v} MB > {idle_limit} MB (default-state gate)")
        after = res.get("idle_after_mb", {})
        if res.get("idle_before_mb") is not None and after:
            last = after[max(after)]
            if last > res["idle_before_mb"] + 1:
                fails.append(f"idle tray grew from {res['idle_before_mb']} to {last} MB over {a.cycles} popovers")
        res["fails"] = fails
    js = json.dumps(res, indent=1)
    if a.out:
        open(a.out, "w").write(js)
    print(js)
    for f in fails:
        print("popover_bench: REGRESSION:", f)
    if fails:
        sys.exit(1)
    if a.budget:
        print(f"popover_bench: open_popover {res['open_popover_mb']} MB within {res['budget_mb']} MB ({res['metric']})")


if __name__ == "__main__":
    main()
