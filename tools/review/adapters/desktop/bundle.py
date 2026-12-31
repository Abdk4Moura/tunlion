#!/usr/bin/env python3
"""Desktop window and popover renders (desktop/scripts/render-all.sh) as a capture bundle.

  bundle.py OUT_BUNDLE RENDER_BINARY [--sha SHA] [--branch B] [--links LINKS_JSON]

RENDER_BINARY is tunlion-popover built with `--features renders` from the same commit.
The window's links come from desktop/popover/tests/review_links.rs, which clicks
every control of every render state; --links takes its output, else it is built
and run here (cargo, with the renderer's build environment).
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import common  # noqa: E402
from reviewcore import images  # noqa: E402


def crawl(tmp):
    """Run the link crawl with nothing it could act on: no CLI, no PATH, a scratch home."""
    build = subprocess.run(
        ["cargo", "test", "--features", "renders", "--test", "review_links", "--no-run", "--message-format=json"],
        cwd=os.path.join(common.REPO, "desktop", "popover"), capture_output=True, text=True)
    built = [m["executable"] for m in map(json.loads, build.stdout.splitlines())
             if m.get("target", {}).get("name") == "review_links" and m.get("executable")]
    if build.returncode or not built:
        print(f"the link crawl did not build; the window has no links\n{build.stderr[-2000:]}", file=sys.stderr)
        return None
    out, home = os.path.join(tmp, "links.json"), os.path.join(tmp, "home")
    os.makedirs(home)
    env = {k: os.environ[k] for k in ("LD_LIBRARY_PATH", "FONTCONFIG_FILE") if k in os.environ}
    env.update(HOME=home, PATH="/nonexistent", TZ="UTC", TUNLION_DESKTOP_CLI="/bin/false", REVIEW_LINKS_OUT=out)
    subprocess.run(built[-1:], env=env, check=False, timeout=3600)
    return out if os.path.isfile(out) else None


def title_of(state, page):
    """"A/menu" on the page "studio" -> "studio: menu": the page, and which view of it."""
    key = state.split("/")[-1]
    name = {"letin": "Let someone in", "this": "This Mac"}.get(page, page[:1].upper() + page[1:])
    return name if not name or key.lower() in (page.lower(), "pop") else f"{name}: {key}"


def window_links(found, ids):
    """One state's controls as manifest links; `ids` maps a render state to its screen id."""
    out = []
    for link in found:
        row = {"box": link["box"], "kind": link["kind"], "label": link["label"][:300]}
        if link["kind"] != "none":
            if link["to"] in ids:
                row["to"] = ids[link["to"]]
            else:
                row.update(kind="none", note="Opens a view that has no capture.")
        if link.get("note"):
            row["note"] = link["note"]
        out.append(row)
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("binary")
    p.add_argument("--sha", default="HEAD")
    p.add_argument("--branch")
    p.add_argument("--links")
    a = p.parse_args()
    bundle = common.Bundle(a.out, "desktop")
    with tempfile.TemporaryDirectory() as tmp:
        dirs = {"window": os.path.join(tmp, "window"), "popover": os.path.join(tmp, "popover")}
        script = os.path.join(common.REPO, "desktop", "scripts", "render-all.sh")
        run = subprocess.run(["bash", script, dirs["window"], a.binary, dirs["popover"]])
        if run.returncode:
            print(f"render-all exited {run.returncode}; whatever did not render is reported missing", file=sys.stderr)
        links = a.links or crawl(tmp)
        crawled = {}
        if links:
            with open(links) as f:
                crawled = json.load(f)
        bundle.presentation = {"label": "Desktop", "states": ["window", "popover"]}
        for kind, folder in dirs.items():
            listing = os.path.join(folder, "declared.txt")
            if not os.path.exists(listing):
                raise SystemExit(f"no {kind} state list: the renderer did not start")
            with open(listing) as f:
                names = f.read().split()
            screens = []
            for name in names:
                # "A-pop", "sheet-A-join", "A-jane-preview", "pop-devices" -> the state's own name.
                state = name.removeprefix("sheet-").removeprefix("pop-").removesuffix("-preview")
                screens.append((name, state.replace("-", "/", 1), f"desktop/{kind}/{name.removeprefix('pop-')}"))
            ids = {state: screen for _, state, screen in screens} if kind == "window" else {}
            for name, state, screen in screens:
                bundle.declare(screen)
                needle = f'("{state}",' if kind == "window" else f'"B/{state}"'
                source = common.source_of(needle, "desktop/popover/src")
                found = crawled.get(state, {}) if kind == "window" else {}
                anchors = [{"key": f"text:{e['label']}"[:300], "box": e["box"]} for e in found.get("anchors", [])]
                for theme in ("light", "dark"):
                    path = os.path.join(folder, f"{name}-{theme}.png")
                    if os.path.isfile(path) and os.path.getsize(path):
                        bundle.add(screen, theme, images.dimensions(path), path, state=kind, source=source,
                                   anchors=anchors, title=title_of(state, found.get("page", "")) if kind == "window" else f"Popover: {state.split('/')[-1]}",
                                   stateLabel=kind.capitalize(), links=window_links(found.get("links", []), ids),
                                   start="home" if screen == "desktop/window/A-pop" else None)
    bundle.write(common.build_info(a.sha, a.branch))


if __name__ == "__main__":
    main()
