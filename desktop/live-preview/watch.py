#!/usr/bin/env python3
"""Watch the access UI sources and re-render only what changed (runs on build-1).

  watch.py [--once]

Sources are read from $ACCESS_LIVE/sources.json on every pass, so an agent adds
its own worktree without a restart:
  [{"name": "branch", "dir": "/work/builder/work/access-live", "sync": "origin/feat/access-ui"},
   {"name": "desktop", "dir": "/work/builder/work/access-ui", "platforms": ["desktop"]}]

For each source and platform, what a change costs:
  .slint or desktop/common/access-contract  -> the interpreter re-renders the desktop states (about 1 s, no build)
  desktop/common/src/access.rs, desktop/live-preview/src -> rebuild access-live, then render
  android Kotlin or the contract   -> android/scripts/access-shots.sh (Robolectric, warm Gradle, about 20 s)
Renders land in $ACCESS_LIVE/out/<source>/<platform>/ (written whole, then swapped in), and one
JSON line per finished render goes to stdout: the dovm page server reads them over ssh and pulls.
"""
import fnmatch, json, os, shutil, subprocess, sys, threading, time

LIVE = os.environ.get("ACCESS_LIVE", "/var/tmp/access-live")
TARGET = os.environ.get("CARGO_TARGET_DIR", "/var/tmp/access-ui-target")
ENV_SH = ". ~/.cargo/env; . /work/builder/localdev/env.sh"
ANDROID_ENV = ". /work/builder/agents/android/tools/env.sh; export GRADLE_USER_HOME=/work/builder/agents/android/gradle-home"
DEFAULT_SOURCES = [
    {"name": "branch", "dir": "/work/builder/work/access-live", "sync": "origin/feat/access-ui"},
    {"name": "desktop", "dir": "/work/builder/work/access-ui", "platforms": ["desktop"]},
    {"name": "android", "dir": "/work/builder/work/access-ui-android", "platforms": ["android"]},
]

# What each platform watches, and which files need a build first.
WATCH = {
    "desktop": {
        "roots": ["desktop/popover/ui", "desktop/ui-slint", "desktop/common/access-contract", "docs/access-contract", "desktop/common/src", "desktop/live-preview/src", "desktop/live-preview/Cargo.toml"],
        "build": ["desktop/common/src/*", "desktop/live-preview/src/*", "desktop/live-preview/Cargo.toml"],
    },
    "android": {
        "roots": ["android/app/src/main/java/com/tunlion/android", "android/app/src/debug", "android/app/src/test/java/com/tunlion/android", "desktop/common/access-contract", "docs/access-contract", "android/app/src/main/res"],
        "build": [],
    },
}
LOCK = {"android": threading.Lock(), "desktop": threading.Lock()}


def emit(**kw):
    print(json.dumps(kw), flush=True)


def stamps(src, plat):
    out = {}
    for r in WATCH[plat]["roots"]:
        p = os.path.join(src, r)
        if os.path.isfile(p):
            out[r] = os.stat(p).st_mtime
            continue
        for dp, dn, fn in os.walk(p):
            dn[:] = [d for d in dn if d not in ("build", ".gradle", "uniffi")]
            for f in fn:
                if f.endswith((".slint", ".json", ".rs", ".kt", ".xml", ".toml")):
                    fp = os.path.join(dp, f)
                    try:
                        out[os.path.relpath(fp, src)] = os.stat(fp).st_mtime
                    except OSError:
                        pass
    return out


def sh(cmd, cwd, timeout=900):
    t = time.time()
    r = subprocess.run(["bash", "-c", cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)[-4000:], int((time.time() - t) * 1000)


def render(source, plat, changed, t_change):
    name, src = source["name"], source["dir"]
    out = os.path.join(LIVE, "out", name, plat)
    tmp = out + ".part"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)
    t0 = time.time()
    built = False
    err = ""
    with LOCK[plat]:
        if plat == "desktop":
            exe = os.path.join(LIVE, "bin", name, "access-live")
            if not os.path.exists(exe) or any(fnmatch.fnmatch(c, g) for c in changed for g in WATCH[plat]["build"]):
                code, said, _ = sh(f"{ENV_SH}; cd desktop/live-preview && CARGO_TARGET_DIR={TARGET} nice cargo build -q --release", src)
                built = True
                if code != 0:
                    err = said
                else:
                    os.makedirs(os.path.dirname(exe), exist_ok=True)
                    shutil.copy2(os.path.join(TARGET, "release", "access-live"), exe + ".new")
                    os.replace(exe + ".new", exe)
            if not err:
                code, said, _ = sh(f". /work/builder/localdev/env.sh; TZ=UTC {exe} --repo . --out {tmp}", src, 120)
                if code != 0:
                    err = open(os.path.join(tmp, "diagnostics.txt")).read() if os.path.exists(os.path.join(tmp, "diagnostics.txt")) else said
        else:
            if not os.path.exists(os.path.join(src, "android/scripts/access-shots.sh")):
                return
            only = android_states(changed) if os.path.isdir(out) else []
            if only:
                # Only the touched screens: the others keep their last pictures.
                for f in os.listdir(out):
                    shutil.copy2(os.path.join(out, f), tmp)
            code, said, _ = sh(f"{ANDROID_ENV}; ACCESS_SHOTS_DIR={tmp} android/scripts/access-shots.sh {','.join(only)}", src, 900)
            if code != 0:
                err = said
    ms = int((time.time() - t0) * 1000)
    status = {"source": name, "platform": plat, "ok": not err, "error": err[-3000:], "t_change": t_change,
              "t_done": time.time(), "render_ms": ms, "built": built, "changed": changed[:12]}
    if err:
        # Keep the last good pictures; say why the new ones are missing.
        os.makedirs(out, exist_ok=True)
        json.dump(status, open(os.path.join(out, "status.json"), "w"))
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        # A picture that did not change keeps its old file time, so the pull skips it.
        same = 0
        for f in os.listdir(tmp):
            a, b = os.path.join(tmp, f), os.path.join(out, f)
            if f.endswith(".png") and os.path.exists(b) and os.path.getsize(a) == os.path.getsize(b) and open(a, "rb").read() == open(b, "rb").read():
                st = os.stat(b)
                os.utime(a, (st.st_atime, st.st_mtime))
                same += 1
        status["unchanged"] = same
        changed_png = [f for f in os.listdir(tmp) if f.endswith(".png") and not (os.path.exists(os.path.join(out, f)) and os.stat(os.path.join(tmp, f)).st_mtime == os.stat(os.path.join(out, f)).st_mtime)]
        json.dump(status, open(os.path.join(tmp, "status.json"), "w"))
        old = out + ".old"
        shutil.rmtree(old, ignore_errors=True)
        if os.path.exists(out):
            os.rename(out, old)
        os.rename(tmp, out)
        shutil.rmtree(old, ignore_errors=True)
    if not err:
        # The changed pictures ride on the event line itself: no second connection to fetch them.
        import base64
        status["all"] = sorted(f for f in os.listdir(out) if f.endswith(".png"))
        status["files"] = {f: base64.b64encode(open(os.path.join(out, f), "rb").read()).decode() for f in changed_png} if sum(os.path.getsize(os.path.join(out, f)) for f in changed_png) < 12_000_000 else None
    emit(event="rendered", **status)


# A Kotlin file and the screens it draws; any other change renders them all.
ANDROID_SCREENS = {
    "AccessRules.kt": ["rules", "rule-open", "refused"],
    "AccessComposer.kt": ["composer", "composer-pick", "composer-clash"],
    "AccessGroups.kt": ["group", "group-default", "group-create"],
    "AccessDevice.kt": ["device"],
}


def android_states(changed):
    out = []
    for c in changed:
        hit = ANDROID_SCREENS.get(os.path.basename(c))
        if hit is None:
            return []
        out += [h for h in hit if h not in out]
    return out


def sync(source):
    ref = source.get("sync")
    if not ref:
        return
    src = source["dir"]
    remote, _, branch = ref.partition("/")
    if not os.path.isdir(src):
        subprocess.run(["git", "-C", "/work/builder/tunlion", "fetch", "-q", remote, branch], capture_output=True)
        subprocess.run(["git", "-C", "/work/builder/tunlion", "worktree", "add", "-q", "--detach", src, ref], capture_output=True)
    subprocess.run(["git", "-C", src, "fetch", "-q", remote, branch], capture_output=True)
    subprocess.run(["git", "-C", src, "checkout", "-q", "--detach", "FETCH_HEAD"], capture_output=True)
    # The Android render needs the core's Kotlin bindings and the SDK path, as the mockup lane sets them.
    a = os.path.join(src, "android")
    donor = "/work/builder/work/access-ui-android/android"
    if os.path.isdir(a) and not os.path.isdir(os.path.join(a, "app/src/main/java/uniffi")) and os.path.isdir(os.path.join(donor, "app/src/main/java/uniffi")):
        shutil.copytree(os.path.join(donor, "app/src/main/java/uniffi"), os.path.join(a, "app/src/main/java/uniffi"))
    if os.path.isdir(a) and not os.path.exists(os.path.join(a, "local.properties")) and os.path.exists(os.path.join(donor, "local.properties")):
        shutil.copy2(os.path.join(donor, "local.properties"), os.path.join(a, "local.properties"))


def sources():
    try:
        return json.load(open(os.path.join(LIVE, "sources.json")))
    except (OSError, ValueError):
        return DEFAULT_SOURCES


def single():
    """One watcher at a time: a new one (the page server restarted) ends the old, and a watcher
    ends when the ssh that started it goes (its stdin closes)."""
    import fcntl, signal
    path = os.path.join(LIVE, "watch.pid")
    try:
        old = int(open(path).read().strip())
        if old != os.getpid():
            os.kill(old, signal.SIGTERM)
            time.sleep(0.5)
    except (OSError, ValueError):
        pass
    global _LOCK_FD
    _LOCK_FD = open(path + ".lock", "w")
    fcntl.flock(_LOCK_FD, fcntl.LOCK_EX)
    open(path, "w").write(str(os.getpid()))

    def stdin_gone():
        while sys.stdin.read(4096):
            pass
        os._exit(0)

    threading.Thread(target=stdin_gone, daemon=True).start()


def main():
    os.makedirs(LIVE, exist_ok=True)
    if "--once" not in sys.argv:
        single()
    seen = {}
    busy = set()
    last_sync = 0.0
    emit(event="hello", t=time.time())
    while True:
        srcs = sources()
        if time.time() - last_sync > 15:
            last_sync = time.time()
            for s in srcs:
                if s.get("sync"):
                    threading.Thread(target=sync, args=(s,), daemon=True).start()
        for s in srcs:
            if not os.path.isdir(s["dir"]):
                continue
            for plat in s.get("platforms", ["desktop", "android"]):
                key = (s["name"], plat)
                if key in busy:
                    continue
                now = stamps(s["dir"], plat)
                before = seen.get(key)
                if before == now:
                    continue
                seen[key] = now
                changed = [f for f in now if before is None or before.get(f) != now[f]] + [f for f in (before or {}) if f not in now]
                if before is not None and not changed:
                    continue
                t_change = max((now.get(f, 0) for f in changed), default=time.time()) if before is not None else time.time()

                def job(s=s, plat=plat, changed=changed, t_change=t_change, key=key):
                    try:
                        render(s, plat, changed, t_change)
                    except Exception as e:
                        emit(event="rendered", source=s["name"], platform=plat, ok=False, error=repr(e), t_change=t_change, t_done=time.time())
                    finally:
                        busy.discard(key)

                busy.add(key)
                threading.Thread(target=job, daemon=True).start()
        if "--once" in sys.argv:
            return
        time.sleep(0.25)


if __name__ == "__main__":
    main()
