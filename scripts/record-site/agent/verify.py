#!/usr/bin/env python3
"""Verify the "agent-ready" story on throwaway devices before recording it.

  verify.py --tl PATH/tunlion --src CHECKOUT --out DIR [--py VENV_PYTHON]

Four isolated devices (own TUNLION_CONFIG_DIR and HOME each) on a signaling
backend this script starts from CHECKOUT/backend on a free 127.0.0.1 port:

  owner      the owner's laptop (setup --posture files --primary-device)
  build-box  a build server, joined with a join key (group servers); its
             daemon runs as this account, so it lends only this account
  studio     the owner's desktop, joined with a join key (group desktops);
             serves a stand-in model server on 127.0.0.1:11434
  agent      the coding agent's sandbox, joined with an expiring join key
             (group agents)

Every measurement is one line `RESULT <name> <json>` on stdout and in
DIR/results.jsonl; the full command log is DIR/verify.log. Nothing here
touches the box's own tunlion service or any live mesh.
"""
import argparse
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--tl", required=True)
ap.add_argument("--src", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--py", default=os.environ.get("TUNLION_TEST_VENV", "python3"))
ap.add_argument("--hold", action="store_true", help="bring the mesh up, then wait for OUT/stop")
args = ap.parse_args()
OUT = Path(args.out).resolve()
OUT.mkdir(parents=True, exist_ok=True)
LOG = open(OUT / "verify.log", "a", buffering=1)
RES = open(OUT / "results.jsonl", "a", buffering=1)
PROCS = []
ME = os.environ.get("USER") or subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()


def log(s):
    LOG.write(time.strftime("%H:%M:%S ") + s + "\n")


def result(name, **kv):
    line = json.dumps(kv, sort_keys=True)
    print(f"RESULT {name} {line}", flush=True)
    RES.write(json.dumps({"name": name, **kv}) + "\n")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def spawn(argv, logf, env=None, cwd=None):
    log("& " + " ".join(map(str, argv)))
    p = subprocess.Popen([str(a) for a in argv], stdout=open(logf, "ab"), stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, env=env, cwd=cwd, start_new_session=True)
    PROCS.append(p)
    return p


def wait_for(what, fn, timeout, every=1.0):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    raise SystemExit(f"FAILED waiting: {what}")


PORT = free_port()
SERVER = f"http://127.0.0.1:{PORT}"


class Dev:
    def __init__(self, name):
        self.name = name
        self.root = OUT / "dev" / name
        self.home, self.cfg, self.drop = self.root / "home", self.root / "cfg", self.root / "drop"
        for d in (self.home, self.cfg, self.drop, self.root / "xdg"):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root / "xdg", 0o700)

    def env(self, **extra):
        e = {k: v for k, v in os.environ.items() if not k.startswith("TUNLION_")}
        e.update(HOME=str(self.home), TUNLION_CONFIG_DIR=str(self.cfg), TUNLION_SERVER=SERVER,
                 TUNLION_NONINTERACTIVE="1", NO_COLOR="1", TUNLION_AUTO_PROXY="0",
                 XDG_CONFIG_HOME=str(self.home / ".config"), XDG_RUNTIME_DIR=str(self.root / "xdg"))
        e.update(extra)
        return e

    def run(self, *a, input=None, timeout=90, env=None):
        argv = [args.tl, *map(str, a)]
        log(f"[{self.name}] $ " + " ".join(shlex.quote(x) for x in argv[1:]))
        t = time.time()
        try:
            r = subprocess.run(argv, capture_output=True, text=True, input=input, timeout=timeout,
                               env=env or self.env())
        except subprocess.TimeoutExpired as e:
            log(f"  TIMEOUT after {timeout}s")
            return subprocess.CompletedProcess(argv, 124, e.stdout or "", e.stderr or ""), timeout
        dt = time.time() - t
        log(f"  exit {r.returncode} in {dt:.2f}s")
        for s, tag in ((r.stdout, ">"), (r.stderr, "!")):
            if s.strip():
                log("  " + tag + " " + s.strip()[-3000:].replace("\n", "\n  " + tag + " "))
        return r, dt

    def js(self, *a, **kw):
        r, _ = self.run(*a, "--json", **kw)
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            return {"_raw": r.stdout[-500:], "_err": r.stderr[-500:], "_exit": r.returncode}

    def up(self, join_key=None, name=None):
        env = self.env(**({"TUNLION_JOIN_KEY": join_key} if join_key else {}))
        argv = [args.tl, "up", "--dir", self.drop] + (["--name-as", name] if name else [])
        self.proc = spawn(argv, self.root / "up.log", env=env)

    def row(self, name):
        d = self.js("devices")
        d = d.get("data", d)
        for r in (d.get("devices", []) if isinstance(d, dict) else []):
            if name in (r.get("name"), r.get("commandName")):
                return r
        return None

    def online(self, name):
        r = self.row(name)
        return r if r and (r.get("online") or r.get("status") == "online") else None


def cleanup():
    for d in DEVS.values():
        try:
            d.run("down", "--yes", timeout=20)
        except Exception:
            pass
    for p in reversed(PROCS):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except OSError:
                pass
    time.sleep(1)
    for p in PROCS:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass


DEVS = {}
try:
    # ---- backend
    benv = dict(os.environ, PORT=str(PORT), FIL_ASYNC_MODE="eventlet", FIL_SELF_MONKEYPATCH="1",
                FIL_CLAIM_LIMIT="1000000", FIL_PING_TIMEOUT="120", FIL_PING_INTERVAL="25")
    spawn([args.py, "app.py"], OUT / "backend.log", env=benv, cwd=Path(args.src) / "backend")
    wait_for("backend health", lambda: subprocess.run(["curl", "-fsS", "--max-time", "2", SERVER + "/api/health"],
                                                      capture_output=True).returncode == 0, 40)

    owner = DEVS["owner"] = Dev("owner")
    owner.run("setup", "--posture", "files", "--primary-device", "--name", "owner-laptop",
              "--phrase-out", owner.root / "phrase.txt", "--yes", timeout=120)
    PHRASE = (owner.root / "phrase.txt").read_text()
    owner.up()
    wait_for("owner daemon", lambda: owner.run("status", "--json")[0].returncode == 0, 60)

    def owner_change(*a):
        """An owner change: queued without a terminal (exit 17), then confirmed with the phrase."""
        r, dt = owner.run(*a, "--json", timeout=90)
        if r.returncode == 17:
            c, dt2 = owner.run("pending", "confirm", "--phrase-file", "-", "--yes", input=PHRASE, timeout=90)
            return c, dt + dt2, r
        return r, dt, r

    def join_key(group, expires="1d"):
        """A join key: `own:NAME` for one of the owner's own devices, else a group."""
        what = ["--own-devices", "--name", group[4:]] if group.startswith("own:") else ["--group", group]
        r, _ = owner.run("join-key", "create", *what, "--expires", expires, "--phrase-file", "-",
                         "--json", input=PHRASE, timeout=90)
        return json.loads(r.stdout.strip().splitlines()[-1])["token"]

    for name, group in (("build-box", "own:build-box"), ("studio", "own:studio"), ("agent", "agents")):
        d = DEVS[name] = Dev(name)
        d.up(join_key(group), name)
    for name in ("build-box", "studio", "agent"):
        wait_for(f"owner lists {name} online", lambda n=name: owner.online(n), 120, 2)
    box, studio, agent = DEVS["build-box"], DEVS["studio"], DEVS["agent"]
    result("mesh", devices=list(DEVS), account=ME, agent_sees=[r.get("name") for r in
           (agent.js("devices").get("data", {}).get("devices", []))])

    if args.hold:
        for n, d in DEVS.items():
            (OUT / f"{n}.env").write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in d.env().items()
                                                  if k.startswith(("TUNLION_", "HOME", "XDG_", "NO_COLOR"))))
        print("HOLD", OUT, flush=True)
        while not (OUT / "stop").exists():
            time.sleep(2)
        raise SystemExit(0)
    # ---- (c) before any grant: the refusal an agent parses
    r, dt = agent.run("exec", "build-box", "--json", "--", "echo", "hello")
    result("exec-no-grant", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-1500:], secs=round(dt, 2))
    r, dt = agent.run("exec", "build-box", "--", "echo", "hello")
    result("exec-no-grant-text", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-1500:])

    # ---- (1) the owner grants the agent shell (exec) as this account for 1 hour
    r, dt, q = owner_change("grant", "agent", "shell", "--on", f"{ME}@build-box", "--until", "1h")
    result("grant-queued", exit=q.returncode, stdout=q.stdout[-800:], stderr=q.stderr[-500:])
    result("grant", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:], secs=round(dt, 2))
    t0 = time.time()
    wait_for("agent exec works after the grant", lambda: "hello-granted" in agent.run(
        "exec", "build-box", "--", "echo", "hello-granted", timeout=40)[0].stdout, 90, 1)
    result("grant-lands", secs=round(time.time() - t0, 2))

    # ---- (2) exec --json success shape, nonzero exit, stderr
    for label, cmd in (("ok", ["sh", "-c", "echo out; echo err >&2"]), ("fails", ["sh", "-c", "echo boom >&2; exit 3"]),
                       ("missing", ["no-such-program-xyz"])):
        r, dt = agent.run("exec", "build-box", "--", *cmd)
        result(f"exec-json-{label}", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:], secs=round(dt, 2))
    r, dt = agent.run("exec", "build-box", "--", "id", "-un")
    result("exec-account", exit=r.returncode, stdout=r.stdout.strip(), stderr=r.stderr[-300:])
    # root: the machine does not lend it (a non-root daemon lends only itself)
    r, dt = agent.run("exec", "root@build-box", "--", "id")
    result("exec-root-json", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:])
    r, dt = agent.run("exec", "root@build-box", "--request", "--", "id")
    result("exec-root-request", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:])

    # ---- (a) the agent asks for a second machine and waits; who can approve?
    r, _ = agent.run("exec", "studio", "--", "echo", "x")
    result("exec-studio-no-grant-json", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:])
    ask_env = agent.env(TUNLION_ASK_WAIT_SECS="90")
    log("[agent] & exec studio --request --for 1h --json -- sh -c 'echo approved-run; id -un'")
    t_ask = time.time()
    asker = subprocess.Popen([args.tl, "exec", "studio", "--request", "--for", "1h", "--", "sh", "-c",
                              "echo approved-run; id -un"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=ask_env, start_new_session=True)
    PROCS.append(asker)
    time.sleep(6)
    seen = {}
    for who in (owner, studio, box):
        seen[who.name] = who.js("requests")
    result("ask-visible", owner=seen["owner"], studio=seen["studio"])
    pend = studio.js("requests", "list")
    result("ask-list-studio", raw=pend)
    ids = [a.get("id") for a in (seen["studio"].get("asks") or [])]
    # the phone-style path: the owner approves from HIS device by a grant
    t_grant = time.time()
    r, _ = owner_change("grant", "agent", "shell", "--on", "studio", "--until", "1h")[:2]
    result("owner-grant-studio", exit=r.returncode, stdout=r.stdout[-800:], stderr=r.stderr[-500:])
    try:
        out, err = asker.communicate(timeout=100)
    except subprocess.TimeoutExpired:
        asker.kill()
        out, err = asker.communicate()
    result("ask-then-owner-grant", exit=asker.returncode, stdout=out[-1500:], stderr=err[-1500:],
           ask_to_end=round(time.time() - t_ask, 2), grant_to_end=round(time.time() - t_grant, 2), studio_ask_ids=ids)
    # the same ask answered on the target itself (what the desktop app runs)
    r, _ = owner.run("rules", "--json")
    result("rules-after", raw=r.stdout[-3000:])

    # ---- (b) history
    for who in (box, owner):
        h = who.js("history") if who is box else who.js("history", "build-box")
        result(f"history-{who.name}", raw=h)

    # ---- (d) End now and expiry cut a live exec
    def live_exec(tag):
        p = subprocess.Popen([args.tl, "exec", "build-box", "--", "sh", "-c",
                              "i=0; while [ $i -lt 600 ]; do echo tick $i; i=$((i+1)); sleep 1; done"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=agent.env(),
                             start_new_session=True)
        PROCS.append(p)
        wait_for(f"{tag}: exec started", lambda: box.run("status", "--json")[0].returncode == 0, 10)
        time.sleep(4)
        return p

    rules = owner.js("rules")
    result("rules-json", raw=rules)
    p = live_exec("end-now")
    t_end = time.time()
    # End now on the owner's device: the rule's name from `rules --json`
    names = []
    def walk(v):
        if isinstance(v, dict):
            if v.get("name") and ("shell" in json.dumps(v)) and "build-box" in json.dumps(v):
                names.append(v["name"])
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(rules)
    rule = names[0] if names else None
    r, _ = owner_change("grants", "end-rule", rule or "?")[:2]
    t_signed = time.time()
    result("end-rule", rule=rule, exit=r.returncode, stdout=r.stdout[-800:], stderr=r.stderr[-800:],
           secs=round(t_signed - t_end, 2))
    try:
        out, err = p.communicate(timeout=60)
        cut = round(time.time() - t_signed, 2)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        cut = None
    result("end-now-cuts-exec", exit=p.returncode, secs_after_end=cut, stdout_tail=out[-400:], stderr=err[-1200:])
    r, dt = agent.run("exec", "build-box", "--", "echo", "after-end-2")
    result("exec-after-end-json", exit=r.returncode, stdout=r.stdout[-1500:], stderr=r.stderr[-800:])
    r, dt = agent.run("exec", "build-box", "--", "echo", "after-end")
    result("exec-after-end-text", exit=r.returncode, stdout=r.stdout[-800:], stderr=r.stderr[-1500:])

    # expiry: a 2 minute grant, a live exec across its end
    r, _ = owner_change("grant", "agent", "shell", "--on", f"{ME}@build-box", "--until", "2m")[:2]
    t_g = time.time()
    result("grant-2m", exit=r.returncode, stdout=r.stdout[-800:], stderr=r.stderr[-300:])
    wait_for("agent exec works under the 2m grant", lambda: "ok2m" in agent.run(
        "exec", "build-box", "--", "echo", "ok2m", timeout=40)[0].stdout, 90, 1)
    p = live_exec("expiry")
    try:
        out, err = p.communicate(timeout=200)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    t_cut = time.time()
    result("expiry-cuts-exec", exit=p.returncode, secs_after_grant=round(t_cut - t_g, 2), stdout_tail=out[-200:],
           stderr=err[-1200:])

    # a live PTY shell across End now (script(1) gives it a terminal)
    r, _ = owner_change("grant", "agent", "shell", "--on", f"{ME}@build-box", "--until", "1h")[:2]
    wait_for("exec works again", lambda: "ok3" in agent.run("exec", "build-box", "--", "echo", "ok3", timeout=40)[0].stdout, 90, 1)
    inner = f"{shlex.quote(args.tl)} shell build-box -- sh -c 'i=0; while true; do echo t$i; i=$((i+1)); sleep 1; done'"
    p = subprocess.Popen(["script", "-qfec", inner, "/dev/null"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.PIPE, text=True, env=agent.env(TUNLION_NONINTERACTIVE="0"), start_new_session=True)
    PROCS.append(p)
    time.sleep(8)
    rules = owner.js("rules")
    names.clear()
    walk(rules)
    t_end = time.time()
    r, _ = owner_change("grants", "end-rule", names[0] if names else "?")[:2]
    t_signed = time.time()
    try:
        out, _ = p.communicate(timeout=60)
        cut = round(time.time() - t_signed, 2)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        cut = None
    result("end-now-cuts-shell", exit=p.returncode, secs_after_end=cut, end_rule_exit=r.returncode,
           tail=out[-600:])

    # ---- (e) forward to a loopback HTTP server on studio
    srv = studio.root / "model"
    srv.mkdir(exist_ok=True)
    (srv / "api").mkdir(exist_ok=True)
    (srv / "api" / "tags").write_text('{"models":[{"name":"demo-model"}]}\n')
    spawn(["python3", "-m", "http.server", "11434", "--bind", "127.0.0.1", "--directory", srv], OUT / "model.log")
    time.sleep(1)
    ss = subprocess.run(["ss", "-ltnH", "sport = :11434"], capture_output=True, text=True).stdout.strip()
    result("model-listen", ss=ss)
    lport = free_port()
    fw = spawn([args.tl, "forward", "studio:11434", "--lport", lport], OUT / "forward-nogrant.log", env=agent.env())
    time.sleep(4)
    c = subprocess.run(["curl", "-sS", "--max-time", "8", f"http://127.0.0.1:{lport}/api/tags"], capture_output=True, text=True)
    os.killpg(fw.pid, signal.SIGTERM)
    result("forward-before-grant", curl_exit=c.returncode, body=c.stdout[-300:], err=c.stderr[-300:],
           log=(OUT / "forward-nogrant.log").read_text(errors="replace")[-1500:])
    # the owner lets the agent reach studio's model server, and nothing else
    r, _ = owner_change("grant", "agent", "connect", "--on", "studio", "--until", "1h")[:2]
    result("grant-connect", exit=r.returncode, stdout=r.stdout[-800:], stderr=r.stderr[-800:])
    time.sleep(3)
    lport = free_port()
    fw = spawn([args.tl, "forward", "studio:11434", "--lport", lport], OUT / "forward.log", env=agent.env())
    t = time.time()
    ok = None
    while time.time() - t < 30:
        c = subprocess.run(["curl", "-sS", "--max-time", "5", f"http://127.0.0.1:{lport}/api/tags"],
                           capture_output=True, text=True)
        if "demo-model" in c.stdout:
            ok = round(time.time() - t, 2)
            break
        time.sleep(1)
    os.killpg(fw.pid, signal.SIGTERM)
    result("forward-after-connect-grant", ok_secs=ok, body=c.stdout[-300:], err=c.stderr[-300:],
           log=(OUT / "forward.log").read_text(errors="replace")[-1500:])
finally:
    cleanup()
