#!/usr/bin/env python3
"""The desktop and the tray against a fresh real mesh: same journey as the CLI.

Brings up a local mesh with the rule book's real driver (daemons on this host,
a local backend), runs the journey (add two devices, owner add, grant, send,
exec, revoke, offline, remove), and after each step reads the owner device
three ways: the CLI (`devices`, `devices --json`, `exec`, `send`), the desktop
window (tests/real_mesh.rs, the Linux Slint build) and the tray
(`tunlion-tray --print-menu`). It fails on any difference in a device's name,
state or words. The window and the tray draw the core's `view`; this proves it.

  desktop/scripts/real-mesh-proof.py --tunlion target/fuzz/tunlion \
      --window-test PATH/real_mesh-HASH --tray PATH/tunlion-tray \
      --backend-py PY --backend-dir backend [--out report.json]
"""
import argparse, json, os, re, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)
from proofs.rulebook import model as m  # noqa: E402
from proofs.rulebook.real import LocalMesh  # noqa: E402

class Mesh(LocalMesh):
    """The rule book's driver, with `send` and `remove` as this build takes
    them: `send --to NAME -- FILE`, and a remove that queues until confirmed."""

    def do_send(self, st, a, b):
        da = self.devs[a]
        src = os.path.join(da.dir, "probe.bin")
        open(src, "wb").write(os.urandom(4096))
        name = self._name_seen(da, b) or b
        rc, out = self.run(da, ["send", "--to", name, "--json", "--", src], timeout=60)
        res = {}
        for line in reversed(out.splitlines()):
            if line.startswith("{"):
                try:
                    res = json.loads(line)
                    break
                except ValueError:
                    continue
        self.last.setdefault("send", {})[f"{a}>{b}"] = {"rc": rc, "ok": res.get("ok"), "line": res.get("line"),
                                                        "error": (res.get("error") or {}).get("message")}

    def do_remove(self, st, d):
        owner = self.owner_of(st)
        name = self._name_seen(owner, d)
        self.run(owner, ["remove", name, "--yes"], stdin="")
        rc, out = self.run(owner, ["pending", "confirm", "--phrase-file", "-", "--yes"], stdin=self._phrase(st))
        assert rc == 0, out


JOURNEY = [
    ("setup", {"d": "a"}), ("code_join", {"d": "b"}), ("code_join", {"d": "c"}), ("owner_add", {"d": "b"}),
    ("exec", {"a": "a", "b": "b"}), ("send", {"a": "a", "b": "b"}), ("grant", {"a": "a", "b": "b"}),
    ("exec", {"a": "a", "b": "b"}), ("revoke", {"a": "a", "b": "b"}), ("exec", {"a": "a", "b": "b"}),
    ("offline", {"d": "b"}), ("send", {"a": "a", "b": "b"}), ("online", {"d": "b"}), ("remove", {"d": "b"}),
    ("exec", {"a": "a", "b": "b"}),
]


def strip(s):
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


def compare(i, name, rows, human, win, menu):
    """What the window and the tray show of each device against what the CLI
    says of it. Returns the differences."""
    bad = []
    labels_in_menu = [x["label"] for x in menu]
    for row in rows:
        v = row.get("view") or {}
        if not v.get("active") or v.get("section") == "key":
            continue
        n = row["name"]
        side = [x for x in win["side"] if x["kind"] == 2 and x["name"] == n]
        if not side:
            bad.append(f"step {i} {name}: {n} is in the CLI list but not in the window")
            continue
        if side[0]["right"] != v["shortStatus"]:
            bad.append(f"step {i} {name}: {n} window says {side[0]['right']!r}, the CLI says {v['shortStatus']!r}")
        pg = win["pages"].get(n, {})
        if pg.get("status") != v["statusLine"]:
            bad.append(f"step {i} {name}: {n} page says {pg.get('status')!r}, the CLI says {v['statusLine']!r}")
        if f"{n} · {v['statusLine']}" not in labels_in_menu:
            bad.append(f"step {i} {name}: the tray has no row {n!r} · {v['statusLine']!r}: {labels_in_menu}")
        word = {True: "online", False: "offline", None: "unknown"}[row.get("online")]
        if row.get("online") is not None and not re.search(rf"{re.escape(n)}.*\b{word}\b", human):
            bad.append(f"step {i} {name}: the CLI list does not say {n} is {word}: {human!r}")
    for x in win["side"]:
        if x["kind"] == 2 and x["name"] and x["name"] != "a" and not any(r["name"] == x["name"] for r in rows) \
                and not re.fullmatch(r"\d+ (runner|device)s?", x["name"]):
            bad.append(f"step {i} {name}: the window lists {x['name']!r}, the CLI does not")
    return bad


def main():
    p = argparse.ArgumentParser()
    for k in ("tunlion", "window-test", "tray", "backend-py", "backend-dir"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--port", type=int, default=18611)
    p.add_argument("--out")
    a = p.parse_args()
    mesh = Mesh(a.tunlion, a.backend_py, a.backend_dir, a.port)
    labels = ["a", "b", "c"]
    s = m.initial(labels)
    mesh.start(labels)
    report, failures = [], []
    try:
        owner = None
        for i, (name, args) in enumerate(JOURNEY):
            t = m.apply(s, name, args)
            mesh.apply(name, args, s)
            s = t
            owner = mesh.devs["a"]
            wrapper = os.path.join(mesh.root, "tunlion-a")
            with open(wrapper, "w") as f:
                f.write("#!/bin/sh\nexec env " + " ".join(f"{k}='{v}'" for k, v in mesh.env(owner).items() if k.startswith("TUNLION_") or k == "HOME")
                        + f" '{a.tunlion}' \"$@\"\n")
            os.chmod(wrapper, 0o755)
            step = {"step": i, "action": name, "args": args, "last": mesh.last}
            env = dict(os.environ, TUNLION_DESKTOP_CLI=wrapper, TUNLION_DESKTOP_STATE=os.path.join(mesh.root, "state"),
                       TUNLION_DESKTOP_NO_AUTOSTART="1", TUNLION_DESKTOP_NO_UPDATE_CHECK="1", TUNLION_DESKTOP_NO_NOTICES="1",
                       TUNLION_REAL_MESH_OUT=os.path.join(mesh.root, f"window-{i}.json"), SLINT_SCALE_FACTOR="1")
            os.makedirs(env["TUNLION_DESKTOP_STATE"], exist_ok=True)
            problems = []
            for attempt in range(4):
                # Liveness moves on its own for a few seconds after a daemon stops or
                # starts: read the CLI, the window and the tray, then the CLI again, and
                # only compare when the CLI did not change in between.
                rc, human = mesh.run(owner, ["devices"], timeout=40)
                rows = mesh.j(owner, ["devices"]).get("data", {}).get("devices", [])
                r = subprocess.run([a.window_test, "--nocapture"], env=env, capture_output=True, text=True, timeout=180)
                if r.returncode != 0:
                    problems = [f"step {i} {name}: the window test failed: {r.stdout[-400:]} {r.stderr[-400:]}"]
                    break
                win = json.load(open(env["TUNLION_REAL_MESH_OUT"]))
                tm = subprocess.run([a.tray, "--print-menu"], env=env, capture_output=True, text=True, timeout=120)
                menu = [json.loads(l) for l in tm.stdout.splitlines() if l.startswith("{")]
                again = mesh.j(owner, ["devices"]).get("data", {}).get("devices", [])
                key = lambda rs: [(x["name"], x.get("online"), (x.get("view") or {}).get("statusLine")) for x in rs]
                problems = compare(i, name, rows, strip(human), win, menu)
                if key(rows) == key(again) or not problems:
                    break
            failures.extend(problems)
            step["cli_human"] = strip(human)
            step["cli_rows"] = [{"name": x["name"], "online": x.get("online"), "view": x.get("view")} for x in rows]
            step["window"], step["tray"] = win, menu
            report.append(step)
            print(f"step {i} {name}: devices {[(r['name'], r.get('online')) for r in rows]} exec/send {mesh.last}", flush=True)
    finally:
        mesh.stop()
    out = {"failures": failures, "steps": report}
    if a.out:
        json.dump(out, open(a.out, "w"), indent=1)
    print("FAIL" if failures else "PASS", len(report), "steps")
    for f in failures:
        print(" ", f)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
