#!/usr/bin/env python3
"""The Android crawl bundle (data/app.json + caps/, from the mockup harness) as a capture bundle.

  bundle.py OUT_BUNDLE CRAWL_BUNDLE [--update-declared]

declared.txt is the list of screens the phone app should have. A screen's id comes from the
phone state, the route and the taps that reach it, so it holds from build to build.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import common  # noqa: E402

DECLARED = os.path.join(HERE, "declared.txt")


ROUTE_NAMES = {"HOME": "Home", "PAIR": "Join", "CONNECT": "Connect", "SETTINGS": "Settings", "DEVICE": "Device",
               "SEND": "Send a file", "FILES": "Files", "SETUP": "Set up this phone", "RECOVERY": "Recovery words",
               "CONSENT": "Owner question", "INVITE": "Invitation", "OWNER_KEY": "Owner key", "WHOSE": "Whose device"}
PRIMARY = ["owner", "joined", "chipkey", "fresh", "off"]
DEAD = {"none": "No visible change on this tap.",
        "external": "Leaves the app for an Android system screen.",
        "unmapped": "Past the capture run's limit: not recorded.",
        "error": "This tap failed when the screens were captured."}


def screen_name(screen):
    """The route, plus the last tap and a short hash of the way there."""
    name = screen["route"].lower().replace("_", "-")
    path = screen.get("path") or []
    entry = screen.get("entry") or "home"
    if not path and entry == "home":
        return name
    way = json.dumps([entry] + [[s.get("kind"), s.get("key"), s.get("idx"), s.get("value")] for s in path])
    tap = path[-1].get("key", "") if path else entry
    word = re.sub(r"[^a-z0-9]+", "-", tap.split(":", 1)[-1].lower()).strip("-")[:32] or "tap"
    return f"{name}.{word}-{hashlib.sha1(way.encode()).hexdigest()[:6]}"


def screen_id(state, screen):
    return f"android/{state}/{screen_name(screen)}"


def label_of(node):
    text = next((node[k] for k in ("text", "desc", "tag") if node.get(k)), "") or str(node.get("key", "")).split(":", 1)[-1]
    return re.sub(r"\s+", " ", str(text)).strip()[:90]


def key_words(step):
    return re.sub(r"\s+", " ", re.sub(r"^(text|desc|tag|role):", "", step.get("key", ""))).strip()[:90]


def top_root(nodes):
    return max((n.get("root") or 0 for n in nodes), default=0)


def title_of(screen):
    nodes = screen["frames"][0].get("nodes", [])
    title = ROUTE_NAMES.get(screen["route"], screen["route"])
    if screen.get("windows", 1) > 1:
        top = top_root(nodes)
        first = next((n for n in nodes if (n.get("root") or 0) == top and n.get("text") and not n.get("click")), None)
        title += f": {label_of(first)[:40]}" if first else " (sheet)"
    elif screen["route"] == "DEVICE":
        head = next((n for n in nodes if n.get("text") and not n.get("click") and n["b"][1] > 150), None)
        if head:
            title += ": " + label_of(head).split(" ")[0]
    return title


def sheet_of(screen, size):
    """The front window's content, and whether it is a bottom sheet or a dialog."""
    width, height = size
    nodes = screen["frames"][0].get("nodes", [])
    top = top_root(nodes)
    front = [n["b"] for n in nodes if (n.get("root") or 0) == top and n["b"][2] * n["b"][3] < width * height * 0.9]
    if not top or not front:
        return None
    x0, y0 = min(b[0] for b in front), min(b[1] for b in front)
    x1, y1 = max(b[0] + b[2] for b in front), max(b[1] + b[3] for b in front)
    if y1 > height * 0.85:
        return {"kind": "sheet", "box": [0, max(0, y0 - 70), width, height - max(0, y0 - 70)]}
    return {"kind": "dialog", "box": [x0 - 40, y0 - 50, x1 - x0 + 80, y1 - y0 + 100]}


def scroll_box(screen):
    best = None
    for n in screen["frames"][0].get("nodes", []):
        if n.get("scroll") and not n.get("root") and n["scroll"][1] > 0:
            if not best or n["b"][2] * n["b"][3] > best[2] * best[3]:
                best = n["b"]
    return best


def anchors(frames):
    out = []
    for i, frame in enumerate(frames):
        for n in frame.get("nodes", []):
            label = next((f"{k}:{n[k]}" for k in ("tag", "text", "desc") if n.get(k)), None)
            if label and n.get("b") and not n.get("scroll"):
                out.append({"key": label[:300], "box": n["b"], "frame": i})
    return out


def links(screen, edges, targets):
    """Every control of the front window, with what the crawl saw it do."""
    out = []
    for i, frame in enumerate(screen.get("frames", [])):
        nodes = frame.get("nodes", [])
        top = top_root(nodes)
        for n in nodes:
            if not (n.get("click") or n.get("edit")) or (n.get("root") or 0) != top:
                continue
            found = [e for e in edges if e["step"].get("key") == n.get("key") and e["step"].get("idx") == n.get("idx")]
            base = {"box": n["b"], "frame": i, "label": key_words(found[0]["step"]) if found else label_of(n)}
            if not found:
                out.append({**base, "kind": "none", "note": "This tap was not recorded."})
            for e in found:
                kind, target = e["kind"], targets.get(e.get("to"))
                if kind == "back":
                    out.append({**base, "kind": "back"})
                elif kind in DEAD or not target:
                    what = f" ({e['external'].replace('android.', '')})" if e.get("external") else ""
                    out.append({**base, "kind": "none", "note": DEAD.get(kind, "Not recorded.") + what})
                else:
                    link = {**base, "kind": kind, "to": target[0]}
                    if e["step"].get("kind") == "type":
                        link["value"] = str(e["step"].get("value", ""))[:200]
                    if kind in ("nav", "close") and target[1]["route"] == "DEVICE" and screen["route"] != "DEVICE":
                        link["motion"] = "grow"
                    out.append(link)
    # A link whose control the front window does not show cannot be tapped, but it is still a
    # link: keep it, without a box, for the map and the focus view.
    placed = {link.get("to") for link in out}
    for e in edges:
        target = targets.get(e.get("to"))
        if e["kind"] in ("nav", "overlay", "inplace", "close") and target and target[0] not in placed:
            out.append({"box": [0, 0, 0, 0], "kind": e["kind"], "to": target[0],
                        "label": key_words(e["step"])})
            placed.add(target[0])
    return out


def same_app(crawled, sha):
    """Whether a crawl of one commit is a crawl of the other: their android/ is the same."""
    trees = []
    for commit in (crawled, sha):
        try:
            trees.append(common.git("rev-parse", "--verify", f"{commit}:android"))
        except subprocess.CalledProcessError:
            return False  # a commit this checkout does not have
    return trees[0] == trees[1]


def find_crawl(folder, sha):
    """The newest crawl under folder that serves sha, or None."""
    for meta in sorted(glob.glob(os.path.join(folder, "2*", "meta.json")), reverse=True):
        with open(meta) as f:
            if same_app(json.load(f)["sha"], sha):
                return os.path.dirname(meta)
    return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("crawl")
    p.add_argument("--update-declared", action="store_true")
    p.add_argument("--branch")
    p.add_argument("--sha", help="publish under this commit; allowed only if its android/ is the crawled one")
    a = p.parse_args()
    with open(os.path.join(a.crawl, "data", "app.json")) as f:
        app = json.load(f)
    meta = app["build"]
    bundle = common.Bundle(a.out, "android")
    declared = []
    if os.path.exists(DECLARED):
        with open(DECLARED) as f:
            declared = f.read().split()
    sources = {}
    labels = {g["state"]: g.get("label", g["state"]) for g in app["states"]}
    bundle.presentation = {"label": "Android", "subtitle": "Android review", "frame": "phone",
                           "about": "The screens are the app's own Compose code, rendered off the phone with sample devices. Tapping follows what the app does with that tap.", "statusBar": app.get("statusDp", 32),
                           "navBar": app.get("navDp", 18), "density": app.get("density", 2.625),
                           "states": [s for s in PRIMARY if s in labels] + [s for s in labels if s not in PRIMARY]}
    for group in app["states"]:
        targets = {s["id"]: (screen_id(group["state"], s), s) for s in group["screens"]}
        outgoing = {}
        for e in group["edges"]:
            outgoing.setdefault(e["from"], []).append(e)
        for screen in group["screens"]:
            ident, route = targets[screen["id"]][0], screen["route"]
            if route not in sources:
                sources[route] = common.source_of(f"Screen.{route} ->", "android/app/src/main/java")
            bundle.declare(ident)
            found = links(screen, outgoing.get(screen["id"], []), targets)
            extra = {"links": found, "layer": screen.get("windows", 1), "start": screen.get("start"),
                     "twin": screen_name(screen), "stateLabel": labels[group["state"]], "short": screen["id"],
                     "sheet": sheet_of(screen, app["size"]), "scrollBox": scroll_box(screen)}
            for theme, series in (("light", screen.get("frames") or []), ("dark", screen.get("dark") or [])):
                files = [(os.path.join(a.crawl, f["img"]), f.get("offset", 0)) for f in series
                         if os.path.isfile(os.path.join(a.crawl, f.get("img", "-")))]
                if files:
                    thumb = os.path.join(a.crawl, series[0].get("thumb") or "-")
                    bundle.add(ident, theme, app["size"], files[0][0], state=group["state"], source=sources[route],
                               anchors=anchors(screen["frames"]), title=title_of(screen), frames=files[1:],
                               thumb=thumb if os.path.isfile(thumb) else None, **extra)
    if a.update_declared:
        with open(DECLARED, "w") as f:
            f.write("".join(f"{s}\n" for s in sorted(bundle.declared)))
    elif not declared:
        raise SystemExit("declared.txt is missing: run once with --update-declared")
    for ident in [] if a.update_declared else declared:
        bundle.declare(ident)
    # The app's own list of routes: one the crawl never reached is missing, not forgotten.
    enum = common.git("grep", "-h", "enum class Screen {", meta["sha"], "--", "android/app/src/main/java")
    seen = {s["route"] for g in app["states"] for s in g["screens"]}
    for route in re.findall(r"[A-Z][A-Z_]+", enum.split("{", 1)[1]):
        if route not in seen:
            bundle.declare(f"android/route/{route.lower().replace('_', '-')}")
    sha = a.sha or meta["sha"]
    if not same_app(meta["sha"], sha):
        raise SystemExit(f"the crawl is of {meta['sha'][:12]}, whose android/ differs from {sha[:12]}'s")
    info = common.build_info(sha, a.branch or meta.get("label") or meta.get("ref"))
    bundle.write(info)


if __name__ == "__main__":
    # bundle.py --find-crawl <crawls folder> <sha>: print the crawl to publish for a commit.
    if sys.argv[1:2] == ["--find-crawl"]:
        print(find_crawl(*sys.argv[2:4]) or "", end="")
    else:
        main()
