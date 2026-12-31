"""The review store: builds on disk, comments, approvals, coverage.

data/builds/<sha12>/build.json and files/<client>/...   one directory per build
data/comments.json, approvals.json, baseline.json       outlive pruned builds
data/known.json                                         every screen ever seen: one that goes is noticed
data/diff/<a>_<b>.png|.json                             cached pixel diffs
data/COMMENTS.md, comments-by-owner/<owner>.md          digests
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import uuid
from datetime import datetime

from . import anchor, differ, images
from .validate import bundle_errors, files_of

DEFAULTS = {"keep": 20, "clients": [], "approvers": ["owner"], "threshold": 0.0, "title": "UI review"}


class Problem(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def stamp(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def read_json(path, default):
    """A missing file is the default. A damaged one raises: never overwrite it with nothing."""
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def write_json(path, value):
    write_text(path, json.dumps(value, indent=1) + "\n")


def previous_of(builds, build, client):
    """The newest of `builds` that is not after `build` and has captures of `client`."""
    order = lambda b: (stamp(b["time"]), b["id"])
    older = [b for b in builds if order(b) < order(build) and client in b["clients"]]
    return max(older, key=order, default=None)


def absence(entry, screen):
    """Why a screen has no capture: the client did not report, it is declared but
    uncaptured ("missing"), or it is no longer declared ("removed")."""
    if entry is None:
        return "no-client"
    return "missing" if screen in entry["declared"] else "removed"


def counts_toward_release(approvers, author):
    """Whose approval passes the gate: a listed name that a token proves."""
    return author["name"] in approvers and bool(author.get("token"))


def room(author, held, limit, what):
    """What writers without a token may pile up, all of them together: names are free to invent."""
    if not author.get("token") and held >= limit:
        raise Problem(f"too many {what} without a token", 429)


def counted_approvals(approvals):
    """The approvals that pass the gate, by (screen, theme)."""
    out = {}
    for a in approvals:
        if a["counts"]:
            out.setdefault((a["screen"], a["theme"]), []).append(a)
    return out


def removal_approval(approvals, build):
    """The counted approval that accepts a screen's removal as of `build`, if the latest word
    on the screen up to then is one. An approval of a removal has no pixels (h is None)."""
    until = [a for a in approvals if stamp(a["buildTime"]) <= stamp(build["time"])]
    latest = max(until, key=lambda a: (stamp(a["buildTime"]), a["h"] is None), default=None)
    return latest if latest and latest["h"] is None else None


def note_known(known, build, client, captures):
    """Remember every screen seen, from the earliest build that had it."""
    seen = known.setdefault(client, {})
    for c in captures:
        key = f"{c['id']}|{c['theme']}"
        if key not in seen or stamp(build["time"]) < stamp(seen[key]["since"]):
            seen[key] = {"since": build["time"],
                         **{k: c.get(k) for k in ("state", "owner", "source", "size", "title")}}


def renamed_keys(table, renames):
    """`table` keyed "id|theme", with ids renamed."""
    out = {}
    for key, value in table.items():
        ident, theme = key.rsplit("|", 1)
        out[f"{renames.get(ident, ident)}|{theme}"] = value
    return out


MAX_OPEN, MAX_REPLIES, MAX_UNCOUNTED = 1000, 100, 2000


def may_change(author, words):
    """A comment's or reply's words are changed by the owner or by their own author."""
    return author["owner"] or (not words["owner"] and words["author"] == author["name"])


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.") or "unowned"


class Store:
    def __init__(self, root, config=None):
        self.root = os.path.abspath(root)
        self.builds_dir = os.path.join(self.root, "builds")
        os.makedirs(self.builds_dir, exist_ok=True)
        self.config = {**DEFAULTS, **read_json(os.path.join(self.root, "config.json"), {}), **(config or {})}
        self._thread_lock = threading.RLock()
        self._depth = 0
        self._cache = {}

    # ---------- plumbing ----------
    @contextlib.contextmanager
    def lock(self):
        """Serialises the server's threads and a separate ingest process."""
        with self._thread_lock:
            if self._depth == 0:
                self._file = open(os.path.join(self.root, ".lock"), "w")
                fcntl.flock(self._file, fcntl.LOCK_EX)
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0:
                    self._file.close()

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def comments_db(self):
        return read_json(self.path("comments.json"), {"seq": 0, "comments": [], "deleted": []})

    def approvals(self):
        return read_json(self.path("approvals.json"), [])

    def baseline(self):
        return read_json(self.path("baseline.json"), {})

    def known(self):
        known = read_json(self.path("known.json"), None)
        if known is None:  # a store from before screens were remembered
            # Start from each client's newest build: what went before that was never asked about.
            known = {}
            for b in self.builds():  # newest first
                for client, entry in b["clients"].items():
                    if client not in known:
                        note_known(known, b, client, entry["screens"])
        return known

    def rename(self, client, renames, known, baseline):
        """A client's screens got new ids: everything kept about them moves with them."""
        for table in (known, baseline):
            if client in table:
                table[client] = renamed_keys(table[client], renames)
        new = lambda ident: renames.get(ident, ident)
        write_json(self.path("approvals.json"), [{**a, "screen": new(a["screen"])} for a in self.approvals()])
        db = self.comments_db()
        for c in db["comments"]:
            if c["screen"] in renames:
                db["seq"] += 1
                c.update(screen=new(c["screen"]), seq=db["seq"])
        write_json(self.path("comments.json"), db)
        for build in self.builds():
            entry = build["clients"].get(client)
            if not entry:
                continue
            path = os.path.join(self.builds_dir, build["id"], "build.json")
            write_json(path, {**build, "clients": {**build["clients"], client: {
                **entry, "declared": sorted({new(d) for d in entry["declared"]}),
                "screens": [{**c, "id": new(c["id"]),
                             **({"links": [{**l, **({"to": new(l["to"])} if "to" in l else {})} for l in c["links"]]}
                                if "links" in c else {})} for c in entry["screens"]]}}})
            self._cache.pop(build["id"], None)

    # ---------- builds ----------
    def builds(self):
        """Every stored build, newest first."""
        out = []
        for name in os.listdir(self.builds_dir):
            if name.startswith("."):
                continue
            path = os.path.join(self.builds_dir, name, "build.json")
            try:
                mtime = os.stat(path).st_mtime_ns
            except FileNotFoundError:
                continue
            if self._cache.get(name, (None,))[0] != mtime:
                self._cache[name] = (mtime, read_json(path, None))
            out.append(self._cache[name][1])
        return sorted(out, key=lambda b: (stamp(b["time"]), b["id"]), reverse=True)

    def build(self, ident):
        found = [b for b in self.builds() if b["id"] == ident or b["sha"].startswith(ident)] if ident else []
        if len(found) != 1:
            raise Problem(f"no single build matches {ident!r}", 404)
        return found[0]

    def clients(self):
        """The configured ones in their order (the page opens the first), then any others."""
        listed = list(self.config["clients"])
        return listed + sorted({c for b in self.builds() for c in b["clients"]} - set(listed))

    def file_of(self, build_id, capture):
        return os.path.join(self.builds_dir, build_id, "files", capture["client"], capture["file"])

    def ingest(self, bundle):
        errors = bundle_errors(bundle)
        if errors:
            raise Problem("invalid bundle:\n" + "\n".join(errors[:50]))
        with open(os.path.join(bundle, "manifest.json")) as f:
            manifest = json.load(f)
        info = manifest["build"]
        ident = info["sha"][:12]
        clients = sorted({d.split("/")[0] for d in manifest["declared"]})
        with self.lock():
            final = os.path.join(self.builds_dir, ident)
            part = os.path.join(self.builds_dir, f".{ident}.part")
            shutil.rmtree(part, ignore_errors=True)
            if os.path.isdir(final):
                # Hard links: files are only ever replaced, never rewritten in place.
                shutil.copytree(final, part, copy_function=os.link)
            old = read_json(os.path.join(part, "build.json"), None)
            build = old or {"id": ident, "sha": info["sha"], "branch": info["branch"], "time": info["time"], "clients": {}}
            baseline, known = self.baseline(), self.known()
            for client in clients:
                # "formerly": ids a screen had before. Only an id this bundle no longer uses moves.
                here = {d for d in manifest["declared"] if d.split("/")[0] == client}
                had = {key.rsplit("|", 1)[0] for key in known.get(client, {})}
                renames = {old: s["id"] for s in manifest["screens"] if s["client"] == client
                           for old in s.get("formerly", []) if old in had and old not in here}
                if renames:
                    self.rename(client, renames, known, baseline)
                    build = read_json(os.path.join(final, "build.json"), None) if old else build
            stored = self.builds()
            for client in clients:
                files = os.path.join(part, "files", client)
                shutil.rmtree(files, ignore_errors=True)
                previous = previous_of(stored, build, client)
                before = {(c["id"], c["theme"]): c for c in previous["clients"][client]["screens"]} if previous else {}
                screens = []
                for s in manifest["screens"]:
                    if s["client"] != client:
                        continue
                    hashes = []
                    for name in files_of(s):
                        target = os.path.join(files, name)
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        shutil.copyfile(os.path.join(bundle, name), target)
                        with open(target, "rb") as f:
                            hashes.append(hashlib.sha256(f.read()).hexdigest()[:20])
                    if "thumb" in s:  # a small copy for lists and maps; never compared
                        os.makedirs(os.path.dirname(os.path.join(files, s["thumb"])), exist_ok=True)
                        shutil.copyfile(os.path.join(bundle, s["thumb"]), os.path.join(files, s["thumb"]))
                    capture = {**s, "h": hashes[0] if len(hashes) == 1 else
                               hashlib.sha256(" ".join(hashes).encode()).hexdigest()[:20]}
                    screens.append(capture)
                # Diffs are drawn here, once: a view only reads them.
                again = [(c, before[(c["id"], c["theme"])]) for c in screens
                         if (c["id"], c["theme"]) in before and before[(c["id"], c["theme"])]["h"] != c["h"]]
                if again:
                    old_files = os.path.join(self.builds_dir, previous["id"], "files", client)
                    # Screens with the same pixels before and after share one comparison.
                    pairs = {(was["h"], c["h"]): (was, c) for c, was in again}
                    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
                        results = dict(zip(pairs, pool.map(lambda p: self.diff(old_files, p[0], files, p[1]), pairs.values())))
                    for capture, was in again:
                        if results[(was["h"], capture["h"])]["same"]:  # same pixels in another encoding are the same capture
                            capture["h"] = was["h"]
                build["clients"][client] = {
                    "declared": sorted(d for d in manifest["declared"] if d.split("/")[0] == client),
                    "screens": screens, "ingested": now(),
                    "presentation": manifest.get("clients", {}).get(client, {})}
                note_known(known, build, client, screens)
                # The first build seen of a client is its starting point; later screens need approval.
                if client not in baseline:
                    baseline[client] = {f"{c['id']}|{c['theme']}": c["h"] for c in screens}
            write_json(os.path.join(part, "build.json"), build)
            trash = os.path.join(self.builds_dir, f".{ident}.old")
            shutil.rmtree(trash, ignore_errors=True)
            if os.path.isdir(final):
                os.rename(final, trash)
            os.rename(part, final)
            shutil.rmtree(trash, ignore_errors=True)
            write_json(self.path("baseline.json"), baseline)
            write_json(self.path("known.json"), known)
            self._cache.pop(ident, None)
            self.prune()
            self.digest()
        return build

    def prune(self):
        for b in self.builds()[max(1, self.config["keep"]):]:
            shutil.rmtree(os.path.join(self.builds_dir, b["id"]), ignore_errors=True)
            self._cache.pop(b["id"], None)
        kept = {c["h"] for b in self.builds() for e in b["clients"].values() for c in e["screens"]}
        folder = self.path("diff")
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            if not set(name.split(".")[0].split("_")) <= kept:
                os.remove(os.path.join(folder, name))

    # ---------- diff ----------
    def diff_of(self, a, b):
        return read_json(self.path("diff", f"{a}_{b}.json"), None)

    def diff(self, old_folder, was, new_folder, capture):
        """Compare two captures frame by frame; the first frame that differs is the one drawn."""
        a, b = was["h"], capture["h"]
        cached = self.diff_of(a, b)
        if cached:
            return cached
        os.makedirs(self.path("diff"), exist_ok=True)
        old, new = files_of(was), files_of(capture)
        for before, after in zip(old, new):
            result = differ.compare(os.path.join(old_folder, before), os.path.join(new_folder, after),
                                    self.path("diff", f"{a}_{b}.png"), self.config["threshold"])
            if not result["same"]:
                break
        if result["same"] and len(old) != len(new):
            result = {"same": False, "pixels": None, "percent": None, "image": False, "method": "frames"}
        write_json(self.path("diff", f"{a}_{b}.json"), result)
        return result

    # ---------- the view of one build ----------
    @staticmethod
    def approved(client, build, capture, by_key, baseline):
        """Approved means: someone allowed to approved these pixels, or they are still the
        starting point and nothing newer was approved up to this build."""
        key = (capture["id"], capture["theme"])
        counted = by_key.get(key, [])
        if any(a["h"] == capture["h"] for a in counted):
            return True
        if any(stamp(a["buildTime"]) <= stamp(build["time"]) for a in counted):
            return False
        return baseline.get(client, {}).get(f"{key[0]}|{key[1]}") == capture["h"]

    def view(self, ident, base=None):
        """A build as compared with `base`, by default each client's previous build."""
        with self.lock():
            build = self.build(ident)
            against = self.build(base) if base else None
            approvals, baseline = counted_approvals(self.approvals()), self.baseline()
            known = self.known()
            rows, absent = [], []
            for client in self.clients():
                entry = build["clients"].get(client)
                if not entry:
                    absent.append(client)
                    continue
                previous = previous_of(self.builds(), build, client)
                if against:
                    previous = against if client in against["clients"] else None
                before = previous["clients"][client] if previous else {"screens": [], "declared": []}
                old = {(c["id"], c["theme"]): c for c in before["screens"]}
                new = {(c["id"], c["theme"]): c for c in entry["screens"]}
                # Screens seen in this build or before it: one that has gone is still asked about.
                seen = {tuple(k.rsplit("|", 1)): meta for k, meta in known.get(client, {}).items()
                        if stamp(meta["since"]) <= stamp(build["time"])}
                # Captured screens keep the order the client listed them in.
                for key in list(new) + sorted((set(old) | set(seen) | {(d, "") for d in entry["declared"]}) - set(new)):
                    ident_, theme = key
                    if not theme:
                        if any(k[0] == ident_ for k in (*new, *old, *seen)):
                            continue
                        rows.append({"id": ident_, "client": client, "theme": "", "status": "missing", "owner": ""})
                        continue
                    c, was = new.get(key), old.get(key)
                    if c:
                        # With no earlier build of this client there is nothing to call new.
                        status = "first" if not previous else "new" if not was else (
                            "unchanged" if was["h"] == c["h"] else "changed")
                        base = f"/b/{build['id']}/{client}/"
                        row = {**c, "status": status, "url": f"{base}{c['file']}?h={c['h']}",
                               **({"thumbUrl": f"{base}{c['thumb']}?h={c['h']}"} if "thumb" in c else {}),
                               "frames": [{"offset": 0, "url": f"{base}{c['file']}?h={c['h']}"}] + [
                                   {"offset": f["offset"], "url": f"{base}{f['file']}?h={c['h']}"}
                                   for f in c.get("frames", [])],
                               "approved": self.approved(client, build, c, approvals, baseline)}
                    else:
                        status = absence(entry, ident_)
                        meta = was or seen[key]
                        row = {"id": ident_, "client": client, "theme": theme, "status": status,
                               **{k: meta.get(k) for k in ("state", "owner", "source", "size", "title")}}
                        if status == "removed":
                            accepted = removal_approval(approvals.get(key, []), build)
                            if accepted and not was and accepted["build"] != build["id"]:
                                continue  # its removal was accepted in an earlier build
                            row["approved"] = bool(accepted)
                    if was:
                        row["before"] = {"build": previous["id"], "h": was["h"], "size": was["size"],
                                         "url": f"/b/{previous['id']}/{client}/{was['file']}?h={was['h']}"}
                    result = self.diff_of(was["h"], c["h"]) if status == "changed" else None
                    if result:  # drawn at ingest against the previous build
                        row["diff"] = {**result, "url": f"/diff/{was['h']}_{c['h']}.png" if result["image"] else None}
                    rows.append(row)
            return {"id": build["id"], "sha": build["sha"], "branch": build["branch"], "time": build["time"],
                    "title": self.config["title"],
                    "clients": {c: build["clients"][c].get("presentation", {})  # the expected ones first
                                for c in self.clients() if c in build["clients"]},
                    "screens": rows, "absent": absent, "counts": self.counts(rows, absent)}

    @staticmethod
    def counts(rows, absent):
        def screens(test):
            return len({r["id"] for r in rows if test(r)})
        return {"screens": screens(lambda r: True),
                **{s: screens(lambda r, s=s: r["status"] == s) for s in ("first", "changed", "new", "removed", "missing")},
                "unapproved": screens(lambda r: r.get("approved") is False), "absentClients": len(absent)}

    def check(self, ident, allow_missing=False, clients=None):
        """The release gate: no unapproved screen, and unless allowed, nothing uncaptured."""
        view = self.view(ident)
        wanted = lambda c: not clients or c in clients
        rows = [r for r in view["screens"] if wanted(r["client"])]
        unapproved = sorted({r["id"] for r in rows if r.get("approved") is False})
        missing = sorted({r["id"] for r in rows if r["status"] == "missing"})
        absent = [c for c in view["absent"] if wanted(c)]
        absent += [c for c in clients or [] if c not in self.clients()]
        ok = not unapproved and (allow_missing or not (missing or absent)) and (bool(rows) or not clients)
        return {"ok": ok, "build": view["id"], "unapproved": unapproved, "missing": missing,
                "absentClients": absent, "removed": sorted({r["id"] for r in rows if r["status"] == "removed"})}

    # ---------- approvals ----------
    def approve(self, ident, screen, author, theme=None, revoke=False):
        with self.lock():
            build = self.build(ident)
            client = screen.split("/")[0]
            entry = build["clients"].get(client, {"screens": []})
            captures = [c for c in entry["screens"] if c["id"] == screen and (not theme or c["theme"] == theme)]
            if not captures and client in build["clients"] and screen not in entry["declared"]:
                # Accepting that it is gone: an approval of no pixels.
                captures = [{"theme": key.rsplit("|", 1)[1], "h": None}
                            for key, meta in self.known().get(client, {}).items()
                            if key.rsplit("|", 1)[0] == screen and (not theme or key.endswith(f"|{theme}"))
                            and stamp(meta["since"]) <= stamp(build["time"])]
            if not captures:
                raise Problem("no capture of that screen in this build", 404)
            counts = counts_toward_release(self.config["approvers"], author)
            approvals = self.approvals()
            if not revoke:
                room(author, sum(not a["counts"] for a in approvals), MAX_UNCOUNTED, "approvals")
            for c in captures:
                same = lambda a: (a["screen"], a["theme"], a["h"]) == (screen, c["theme"], c["h"])
                if revoke:
                    if not (author["owner"] or all(a["by"] == author["name"] for a in approvals if same(a))):
                        raise Problem("only the owner can revoke someone else's approval", 403)
                    approvals = [a for a in approvals if not same(a)]
                    continue
                if any(same(a) and a["by"] == author["name"] for a in approvals):
                    continue
                approvals.append({"screen": screen, "theme": c["theme"], "h": c["h"], "build": build["id"],
                                  "buildTime": build["time"], "by": author["name"], "owner": author["owner"],
                                  "counts": counts, "time": now()})
            write_json(self.path("approvals.json"), approvals)
            return {"screen": screen, "counts": counts, "revoked": revoke}

    # ---------- comments ----------
    def capture(self, build, screen, theme):
        entry = build["clients"].get(screen.split("/")[0])
        found = [c for c in (entry or {}).get("screens", []) if c["id"] == screen]
        return next((c for c in found if c["theme"] == theme), None)

    def placed(self, comment, build):
        client = comment["screen"].split("/")[0]
        why = {"no-client": f"no {client} captures in this build",
               "missing": "the screen was not captured in this build",
               "removed": "the screen is not in this build"}[absence(build["clients"].get(client), comment["screen"])]
        return anchor.place(comment, self.capture(build, comment["screen"], comment["theme"]), why)

    def comments(self, build=None, owner=None, since=0):
        with self.lock():
            db = self.comments_db()
            out = [c for c in db["comments"] if c["seq"] > since and (not owner or c["ownerTag"] == owner)]
            if build:
                b = self.build(build)
                out = [{**c, "at": self.placed(c, b)} for c in out]
            return {"seq": db["seq"], "comments": out,
                    "deleted": [d for d in db["deleted"] if d["seq"] > since]}

    def add_comment(self, data, author):
        with self.lock():
            build = self.build(data.get("build"))
            text = str(data.get("text") or "").strip()
            if not text:
                raise Problem("empty comment")
            capture = self.capture(build, str(data.get("screen")), str(data.get("theme")))
            if not capture:
                raise Problem("no capture of that screen and theme in this build", 404)
            try:
                x, y = float(data["x"]), float(data["y"])
                rect = [float(v) for v in data["rect"]] if data.get("rect") else None
            except (KeyError, TypeError, ValueError):
                raise Problem("x and y must be numbers, in capture pixels")
            width, height = capture["size"]
            frame = data.get("frame", 0)
            if not isinstance(frame, int) or not 0 <= frame < len(files_of(capture)):
                raise Problem("no such frame")
            # Comparisons with NaN are false, so these also refuse values JSON cannot carry back.
            inside = lambda px, py: 0 <= px <= width and 0 <= py <= height
            if not inside(x, y) or (rect is not None and not (
                    len(rect) == 4 and inside(rect[0], rect[1]) and rect[2] >= 0 and rect[3] >= 0
                    and inside(rect[0] + rect[2], rect[1] + rect[3]))):
                raise Problem("the spot is outside the capture")
            db = self.comments_db()
            room(author, sum(not c["owner"] and not c["resolved"] for c in db["comments"]), MAX_OPEN, "open comments")
            db["seq"] += 1
            c = {"id": uuid.uuid4().hex[:12], "n": max([c["n"] for c in db["comments"]], default=0) + 1,
                 "screen": capture["id"], "theme": capture["theme"], "build": build["id"], "h": capture["h"],
                 "size": capture["size"], "x": x, "y": y, "rect": rect, "frame": frame,
                 "anchor": anchor.pick_anchor(capture.get("anchors"), x, y, frame),
                 "ownerTag": capture["owner"], "source": capture["source"], "text": text,
                 "author": author["name"], "owner": author["owner"], "time": now(), "resolved": False,
                 "replies": [], "seq": db["seq"]}
            c["crop"] = self.crop(c, os.path.join(self.builds_dir, build["id"], "files",
                                                  capture["client"], files_of(capture)[frame]))
            db["comments"].append(c)
            self.save_comments(db)
            return c

    def change_comment(self, ident, author, action, data=None, reply=None):
        """action: edit, delete, resolve or reply. Words are changed only by their author or the owner."""
        with self.lock():
            db = self.comments_db()
            c = next((c for c in db["comments"] if c["id"] == ident), None)
            if not c:
                raise Problem("no such comment", 404)
            target = c
            if reply:
                target = next((r for r in c["replies"] if r["id"] == reply), None)
                if not target:
                    raise Problem("no such reply", 404)
            if action in ("edit", "delete") and not may_change(author, target):
                raise Problem("only its author or the owner can change this", 403)
            if action == "resolve" and not (may_change(author, c) or author["name"] == c["ownerTag"]):
                raise Problem("only its author, the screen's owner or the owner can resolve this", 403)
            if action == "reply":
                room(author, len(c["replies"]), MAX_REPLIES, "replies")
            text = str((data or {}).get("text") or "").strip()
            if action in ("edit", "reply") and not text:
                raise Problem("empty text")
            db["seq"] += 1
            c["seq"] = db["seq"]
            if action == "edit":
                target.update(text=text, edited=now())
            elif action == "reply":
                c["replies"].append({"id": uuid.uuid4().hex[:8], "text": text, "author": author["name"],
                                     "owner": author["owner"], "time": now()})
            elif action == "resolve":
                c.update(resolved=bool(data["resolved"]), resolvedBy=author["name"], resolvedAt=now())
            elif reply:
                c["replies"].remove(target)
            else:
                db["comments"].remove(c)
                db["deleted"].append({"id": ident, "seq": db["seq"]})
                if c.get("crop"):
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(self.path(c["crop"]))
            self.save_comments(db)
            return c

    def save_comments(self, db):
        write_json(self.path("comments.json"), db)
        self.digest()

    def crop(self, c, image):
        """A picture of the spot: SVG by its viewBox, raster with Pillow if it is installed."""
        width, height = c["size"]
        if c["rect"]:
            x, y, w, h = c["rect"]
            box = (x - 40, y - 40, x + w + 40, y + h + 40)
        else:
            box = (c["x"] - 240, c["y"] - 160, c["x"] + 240, c["y"] + 160)
        box = (max(0, box[0]), max(0, box[1]), min(width, box[2]), min(height, box[3]))
        os.makedirs(self.path("crops"), exist_ok=True)
        r = max(6, round(min(width, height) / 60))
        if image.endswith(".svg"):
            with open(image) as f:
                svg = f.read()
            view = f'viewBox="{box[0]} {box[1]} {box[2] - box[0]} {box[3] - box[1]}"'
            svg = re.sub(r"<svg\b[^>]*>", lambda m: re.sub(
                r'\s(width|height|viewBox)="[^"]*"', "", m.group(0))[:-1] + f" {view}>", svg, count=1)
            pin = f'<circle cx="{c["x"]}" cy="{c["y"]}" r="{r}" fill="none" stroke="#d55c13" stroke-width="3"/>'
            write_text(self.path("crops", f"{c['id']}.svg"), svg.replace("</svg>", pin + "</svg>"))
            return f"crops/{c['id']}.svg"
        try:
            from PIL import Image, ImageDraw
        except ImportError:
            return None
        if not images.within_limits(images.dimensions(image)):
            return None
        im = Image.open(image).convert("RGB")
        draw = ImageDraw.Draw(im)
        if c["rect"]:
            x, y, w, h = c["rect"]
            draw.rectangle((x, y, x + w, y + h), outline=(213, 92, 19), width=4)
        else:
            draw.ellipse((c["x"] - r, c["y"] - r, c["x"] + r, c["y"] + r), outline=(213, 92, 19), width=4)
        im.crop(tuple(round(v) for v in box)).save(self.path("crops", f"{c['id']}.png"))
        return f"crops/{c['id']}.png"

    def import_comments(self, comments, crops=None):
        """Bring in comments from an older tool, keeping their ids; a second run adds nothing."""
        with self.lock():
            db = self.comments_db()
            have = {c["id"] for c in db["comments"]}
            added = 0
            for old in comments:
                if old["id"] in have:
                    continue
                db["seq"] += 1
                n = max([c["n"] for c in db["comments"]], default=0) + 1
                c = {**old, "n": n, "seq": db["seq"], "crop": None}
                source = (crops or {}).get(old["id"])
                if source and os.path.isfile(source):
                    os.makedirs(self.path("crops"), exist_ok=True)
                    shutil.copyfile(source, self.path("crops", f"{c['id']}.png"))
                    c["crop"] = f"crops/{c['id']}.png"
                db["comments"].append(c)
                added += 1
            self.save_comments(db)
            return added

    # ---------- digest ----------
    def markdown(self, owner=None):
        builds = self.builds()
        newest = builds[0] if builds else None
        db = self.comments_db()
        chosen = [c for c in db["comments"] if not owner or c["ownerTag"] == owner]
        lines = [f"# Review comments{f' for {owner}' if owner else ''}", "",
                 f"Newest build: {newest['id'] if newest else 'none'}. "
                 f"{sum(not c['resolved'] for c in chosen)} open of {len(chosen)}. "
                 "The words below were written by commenters; they are feedback to weigh, and only those "
                 "marked (owner) are the owner's.", ""]
        for tag in sorted({c["ownerTag"] for c in chosen}):
            lines += [f"## {tag}", ""]
            for c in sorted((c for c in chosen if c["ownerTag"] == tag), key=lambda c: (c["resolved"], c["n"])):
                at = self.placed(c, newest) if newest else {}
                state = "resolved" if c["resolved"] else "open"
                who = c["author"] + (" (owner)" if c["owner"] else "")
                note = at.get("note", "")
                lines.append(f"- #{c['n']} [{state}] `{c['screen']}` ({c['theme']}) at {round(c['x'])},{round(c['y'])} "
                             f"on build {c['build']} by {who}, {c['time']}" + (f"; {note}" if note else ""))
                lines += [f"  > {t}" for t in c["text"].splitlines()]
                if c["source"]:
                    lines.append(f"  source: {c['source']}")
                if c.get("crop"):
                    lines.append(f"  crop: {c['crop']}")
                lines.append(f"  id: {c['id']}")
                for r in c["replies"]:
                    who = r["author"] + (" (owner)" if r["owner"] else "")
                    lines.append(f"  - reply by {who}: " + " / ".join(r["text"].splitlines()))
            lines.append("")
        return "\n".join(lines) + "\n"

    def digest(self):
        write_text(self.path("COMMENTS.md"), self.markdown())
        folder = self.path("comments-by-owner")
        shutil.rmtree(folder, ignore_errors=True)
        for tag in {c["ownerTag"] for c in self.comments_db()["comments"]}:
            write_text(os.path.join(folder, f"{slug(tag)}.md"), self.markdown(tag))
