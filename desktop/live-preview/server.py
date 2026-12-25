#!/usr/bin/env python3
"""The access UI live page (runs on dovm): desktop and Android renders side by side, re-pulled the
moment build-1 finishes one, and comments per screen.

  server.py <port> <host> [<host>...]       every host a specific address, never a wildcard

It starts the watcher on build-1 over ssh (desktop/live-preview/watch.py) and reads its JSON lines;
on each finished render it pulls that source's pictures into shots/<source>/<platform>/ and bumps
the version a page long-polls. Timing per render: the edit's mtime (build-1 clock, corrected by the
measured offset) to the render, to the pull, to the first page that fetched the new pictures.

  GET    /api/state                      sources, renders, versions, the last timings
  GET    /api/wait?v=<n>                 returns when the version passes n (at most 25 s)
  GET    /api/comments                   every comment
  GET    /api/new?since=<seq>            comments changed after seq (agents poll this)
  POST   /api/comments                   {source, platform, state, theme, x, y, text}
  PATCH  /api/comments/<id>              {text} or {resolved}
  DELETE /api/comments/<id>
  POST   /api/comments/<id>/replies      {text}
"""
import json, os, re, subprocess, sys, threading, time, uuid
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")
SHOTS = os.path.join(ROOT, "shots")
DB = os.path.join(ROOT, "comments.json")
TIMES = os.path.join(ROOT, "timings.jsonl")
REMOTE = os.environ.get("ACCESS_LIVE_HOST", "build-1")
REMOTE_LIVE = "/var/tmp/access-live"
# One ssh connection, kept open, for the watcher and every pull: a new one costs seconds.
SSH = ["ssh", "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/access-live-%r@%h", "-o", "ControlPersist=600", "-o", "ServerAliveInterval=15"]
REMOTE_WATCH = os.environ.get("ACCESS_LIVE_WATCH", "/work/builder/work/access-ui/desktop/live-preview/watch.py")
LOCK = threading.Lock()
COND = threading.Condition()
STATE = {"v": 0, "renders": {}, "timings": [], "offset": 0.0, "watcher": "starting"}
SAFE = re.compile(r"^[0-9A-Za-z._-]{1,80}$")
os.makedirs(SHOTS, exist_ok=True)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def atomic(path, text):
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def atomic_bytes(path, data):
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    os.replace(path + ".tmp", path)


def load():
    try:
        return json.load(open(DB))
    except (OSError, ValueError):
        return {"seq": 0, "comments": [], "deleted": []}


def bump():
    with COND:
        STATE["v"] += 1
        COND.notify_all()


def clock_offset():
    """build-1's clock minus ours, from the midpoint of one round trip."""
    t0 = time.time()
    r = subprocess.run(SSH + [REMOTE, "date +%s.%N"], capture_output=True, text=True, timeout=20)
    t1 = time.time()
    return float(r.stdout.strip()) - (t0 + t1) / 2


def pull(ev):
    src, plat = ev["source"], ev["platform"]
    if not (SAFE.match(src) and SAFE.match(plat)):
        return
    dest = os.path.join(SHOTS, src, plat)
    os.makedirs(dest, exist_ok=True)
    if ev.get("ok") and isinstance(ev.get("files"), dict):
        import base64
        for f, b64 in ev["files"].items():
            if SAFE.match(f) and f.endswith(".png"):
                atomic_bytes(os.path.join(dest, f), base64.b64decode(b64))
        keep = set(ev.get("all") or [])
        for f in os.listdir(dest):
            if f.endswith(".png") and keep and f not in keep:
                os.remove(os.path.join(dest, f))
        atomic(os.path.join(dest, "status.json"), json.dumps({k: ev.get(k) for k in ("ok", "error", "render_ms", "t_done")}))
    else:
        subprocess.run(["rsync", "-a", "--delete", "-e", " ".join(SSH), f"{REMOTE}:{REMOTE_LIVE}/out/{src}/{plat}/", dest + "/"], capture_output=True, timeout=120)
    t_pulled = time.time()
    off = STATE["offset"]
    rec = {"source": src, "platform": plat, "ok": ev.get("ok"), "error": ev.get("error", ""),
           "changed": ev.get("changed", []), "built": ev.get("built"),
           "render_ms": ev.get("render_ms"),
           "t_change": ev.get("t_change", 0) - off, "t_done": ev.get("t_done", 0) - off, "t_pulled": t_pulled,
           "edit_to_pulled_ms": int((t_pulled - (ev.get("t_change", 0) - off)) * 1000)}
    with LOCK:
        STATE["renders"][f"{src}/{plat}"] = {"v": STATE["v"] + 1, **rec}
        STATE["timings"] = (STATE["timings"] + [rec])[-40:]
    bump()
    rec["v"] = STATE["v"]
    with open(TIMES, "a") as f:
        f.write(json.dumps(rec) + "\n")


def watcher():
    while True:
        try:
            STATE["offset"] = clock_offset()
            STATE["watcher"] = "running"
            p = subprocess.Popen(SSH + [REMOTE, f"python3 -u {REMOTE_WATCH}"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            for line in iter(p.stdout.readline, ""):
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event") == "rendered":
                    threading.Thread(target=pull, args=(ev,), daemon=True).start()
            STATE["watcher"] = f"stopped ({p.wait()}), restarting"
        except Exception as e:
            STATE["watcher"] = f"error: {e!r}"
        time.sleep(5)


def listing():
    out = {}
    for src in sorted(os.listdir(SHOTS)):
        for plat in ("desktop", "android"):
            d = os.path.join(SHOTS, src, plat)
            if os.path.isdir(d):
                files = sorted(f for f in os.listdir(d) if f.endswith(".png"))
                status = {}
                try:
                    status = json.load(open(os.path.join(d, "status.json")))
                except (OSError, ValueError):
                    pass
                out.setdefault(src, {})[plat] = {"files": files, "status": status}
    return out


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=WEB, **kw)

    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def send_json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200_000:
            raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/api/state":
            with LOCK:
                return self.send_json({"v": STATE["v"], "renders": STATE["renders"], "timings": STATE["timings"][-12:],
                                       "watcher": STATE["watcher"], "shots": listing()})
        if u.path == "/api/wait":
            v = int((q.get("v") or ["0"])[0] or 0)
            with COND:
                COND.wait_for(lambda: STATE["v"] > v, timeout=25)
            return self.send_json({"v": STATE["v"]})
        if u.path == "/api/comments":
            with LOCK:
                return self.send_json(load())
        if u.path == "/api/new":
            since = int((q.get("since") or ["0"])[0] or 0)
            with LOCK:
                db = load()
            return self.send_json({"seq": db["seq"], "since": since, "changed": [c for c in db["comments"] if c.get("seq", 0) > since],
                                   "deleted": [d for d in db.get("deleted", []) if d["seq"] > since]})
        if u.path.startswith("/shots/"):
            parts = u.path.split("/")[2:]
            if len(parts) != 3 or not all(SAFE.match(p) for p in parts) or not parts[2].endswith(".png"):
                return self.send_error(404)
            p = os.path.join(SHOTS, *parts)
            if not os.path.exists(p):
                return self.send_error(404)
            # The first fetch of a new render is when it became visible.
            key = f"{parts[0]}/{parts[1]}"
            with LOCK:
                r = STATE["renders"].get(key)
                if r and "t_seen" not in r:
                    r["t_seen"] = time.time()
                    r["edit_to_seen_ms"] = int((r["t_seen"] - r["t_change"]) * 1000)
                    with open(TIMES, "a") as f:
                        f.write(json.dumps({"seen": key, "v": r["v"], "edit_to_seen_ms": r["edit_to_seen_ms"], "render_ms": r.get("render_ms")}) + "\n")
            data = open(p, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        return super().do_GET()

    def do_POST(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        try:
            data = self.body()
        except Exception:
            return self.send_json({"error": "bad body"}, 400)
        with LOCK:
            db = load()
            if parts == ["api", "comments"]:
                text = (data.get("text") or "").strip()
                if not text:
                    return self.send_json({"error": "empty comment"}, 400)
                db["seq"] += 1
                c = {k: data.get(k) for k in ("source", "platform", "state", "theme", "x", "y", "text", "file")}
                same = [x.get("n", 0) for x in db["comments"] if x.get("state") == c["state"] and x.get("platform") == c["platform"]]
                c.update(id=uuid.uuid4().hex[:12], n=max(same, default=0) + 1, time=now(), updated=now(),
                         resolved=False, replies=[], seq=db["seq"])
                db["comments"].append(c)
                atomic(DB, json.dumps(db, indent=1))
                return self.send_json(c, 201)
            if len(parts) == 4 and parts[:2] == ["api", "comments"] and parts[3] == "replies":
                c = next((x for x in db["comments"] if x["id"] == parts[2]), None)
                text = (data.get("text") or "").strip()
                if not c or not text:
                    return self.send_json({"error": "no such comment or empty reply"}, 400)
                db["seq"] += 1
                c["replies"].append({"id": uuid.uuid4().hex[:8], "text": text, "time": now(), "by": data.get("by") or "owner"})
                c["seq"] = db["seq"]
                c["updated"] = now()
                atomic(DB, json.dumps(db, indent=1))
                return self.send_json(c, 201)
        return self.send_json({"error": "not found"}, 404)

    def do_PATCH(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        try:
            data = self.body()
        except Exception:
            return self.send_json({"error": "bad body"}, 400)
        with LOCK:
            db = load()
            c = next((x for x in db["comments"] if len(parts) == 3 and x["id"] == parts[2]), None)
            if not c:
                return self.send_json({"error": "not found"}, 404)
            if "text" in data and (data["text"] or "").strip():
                c["text"] = data["text"].strip()
            if "resolved" in data:
                c["resolved"] = bool(data["resolved"])
            db["seq"] += 1
            c["seq"] = db["seq"]
            c["updated"] = now()
            atomic(DB, json.dumps(db, indent=1))
            return self.send_json(c)

    def do_DELETE(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        with LOCK:
            db = load()
            c = next((x for x in db["comments"] if len(parts) == 3 and x["id"] == parts[2]), None)
            if not c:
                return self.send_json({"error": "not found"}, 404)
            db["seq"] += 1
            db["comments"].remove(c)
            db.setdefault("deleted", []).append({"id": c["id"], "seq": db["seq"]})
            atomic(DB, json.dumps(db, indent=1))
            return self.send_json({"deleted": c["id"]})


def main():
    port = int(sys.argv[1])
    hosts = sys.argv[2:]
    if not hosts or any(h in ("0.0.0.0", "::", "") for h in hosts):
        sys.exit("give specific addresses; refusing a wildcard")
    if not os.path.exists(DB):
        atomic(DB, json.dumps({"seq": 0, "comments": [], "deleted": []}))
    threading.Thread(target=watcher, daemon=True).start()
    servers = [ThreadingHTTPServer((h, port), Handler) for h in hosts]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("serving on " + ", ".join(f"http://{h}:{port}/" for h in hosts), flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
