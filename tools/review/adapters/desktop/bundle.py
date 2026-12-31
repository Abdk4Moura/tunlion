#!/usr/bin/env python3
"""Desktop window and popover renders (desktop/scripts/render-all.sh) as a capture bundle.

  bundle.py OUT_BUNDLE RENDER_BINARY [--sha SHA] [--branch B]

RENDER_BINARY is tunlion-popover built with `--features renders` from the same commit.
"""
import argparse
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import common  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("binary")
    p.add_argument("--sha", default="HEAD")
    p.add_argument("--branch")
    a = p.parse_args()
    bundle = common.Bundle(a.out, "desktop")
    with tempfile.TemporaryDirectory() as tmp:
        dirs = {"window": os.path.join(tmp, "window"), "popover": os.path.join(tmp, "popover")}
        script = os.path.join(common.REPO, "desktop", "scripts", "render-all.sh")
        run = subprocess.run(["bash", script, dirs["window"], a.binary, dirs["popover"]])
        if run.returncode:
            print(f"render-all exited {run.returncode}; whatever did not render is reported missing", file=sys.stderr)
        for kind, folder in dirs.items():
            listing = os.path.join(folder, "declared.txt")
            if not os.path.exists(listing):
                raise SystemExit(f"no {kind} state list: the renderer did not start")
            with open(listing) as f:
                names = f.read().split()
            for name in names:
                screen = f"desktop/{kind}/{name.removeprefix('pop-')}"
                bundle.declare(screen)
                # "A-pop", "sheet-A-join", "A-jane-preview", "pop-devices" -> the state's own name.
                state = name.removeprefix("sheet-").removeprefix("pop-").removesuffix("-preview")
                needle = f'("{state.replace("-", "/", 1)}",' if kind == "window" else f'"B/{state}"'
                source = common.source_of(needle, "desktop/popover/src")
                for theme in ("light", "dark"):
                    path = os.path.join(folder, f"{name}-{theme}.png")
                    if os.path.isfile(path) and os.path.getsize(path):
                        bundle.add(screen, theme, common.png_size(path), path, state=state, source=source)
    bundle.write(common.build_info(a.sha, a.branch))


if __name__ == "__main__":
    main()
