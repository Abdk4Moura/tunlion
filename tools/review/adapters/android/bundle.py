#!/usr/bin/env python3
"""The Android crawl bundle (data/app.json + caps/, from the mockup harness) as a capture bundle.

  bundle.py OUT_BUNDLE CRAWL_BUNDLE [--update-declared]

declared.txt is the list of screens the phone app should have. A screen's id comes from the
phone state, the route and the taps that reach it, so it holds from build to build.
"""
import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import common  # noqa: E402

DECLARED = os.path.join(HERE, "declared.txt")


def screen_id(state, screen):
    """android/<state>/<route>, plus the last tap and a short hash of the way there."""
    name = screen["route"].lower().replace("_", "-")
    path = screen.get("path") or []
    entry = screen.get("entry") or "home"
    if not path and entry == "home":
        return f"android/{state}/{name}"
    way = json.dumps([entry] + [[s.get("kind"), s.get("key"), s.get("idx"), s.get("value")] for s in path])
    tap = path[-1].get("key", "") if path else entry
    word = re.sub(r"[^a-z0-9]+", "-", tap.split(":", 1)[-1].lower()).strip("-")[:32] or "tap"
    return f"android/{state}/{name}.{word}-{hashlib.sha1(way.encode()).hexdigest()[:6]}"


def anchors(nodes):
    out = []
    for n in nodes:
        label = next((f"{k}:{n[k]}" for k in ("tag", "text", "desc") if n.get(k)), None)
        if label and n.get("b"):
            out.append({"key": label[:300], "box": n["b"]})
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("crawl")
    p.add_argument("--update-declared", action="store_true")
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
    for group in app["states"]:
        for screen in group["screens"]:
            base = screen_id(group["state"], screen)
            route = screen["route"]
            if route not in sources:
                sources[route] = common.source_of(f"Screen.{route} ->", "android/app/src/main/java")
            frames = screen.get("frames") or []
            for i, frame in enumerate(frames):
                ident = base if i == 0 else f"{base}/scroll-{i}"
                bundle.declare(ident)
                nodes = anchors(frame.get("nodes", []))
                for theme, series in (("light", frames), ("dark", screen.get("dark") or [])):
                    if i < len(series) and os.path.isfile(os.path.join(a.crawl, series[i].get("img", "-"))):
                        bundle.add(ident, theme, app["size"], os.path.join(a.crawl, series[i]["img"]),
                                   state=group.get("label", group["state"]), source=sources[route],
                                   anchors=nodes, title=route)
    if a.update_declared:
        with open(DECLARED, "w") as f:
            f.write("".join(f"{s}\n" for s in sorted(bundle.declared)))
    elif not declared:
        raise SystemExit("declared.txt is missing: run once with --update-declared")
    for ident in declared:
        bundle.declare(ident)
    # The app's own list of routes: one the crawl never reached is missing, not forgotten.
    enum = common.git("grep", "-h", "enum class Screen {", meta["sha"], "--", "android/app/src/main/java")
    seen = {s["route"] for g in app["states"] for s in g["screens"]}
    for route in re.findall(r"[A-Z][A-Z_]+", enum.split("{", 1)[1]):
        if route not in seen:
            bundle.declare(f"android/route/{route.lower().replace('_', '-')}")
    info = common.build_info(meta["sha"], meta.get("ref") or meta.get("label"))
    bundle.write(info)


if __name__ == "__main__":
    main()
