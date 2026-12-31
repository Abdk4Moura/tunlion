#!/usr/bin/env python3
"""Browser app screens (capture.cjs) as a capture bundle. Needs `npm ci` done in frontend/.

  bundle.py OUT_BUNDLE [--sha SHA] [--branch B]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import common  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--sha", default="HEAD")
    p.add_argument("--branch")
    a = p.parse_args()
    bundle = common.Bundle(a.out, "web")
    source = common.source_of("export default function Tunlion", "frontend/src/ui/Tunlion.jsx")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["node", os.path.join(HERE, "capture.cjs"), tmp], check=True)
        with open(os.path.join(tmp, "captures.json")) as f:
            found = json.load(f)
        for screen in found["declared"]:
            bundle.declare(screen)
        for c in found["captures"]:
            bundle.add(c["id"], c["theme"], c["size"], c["file"], state=c["state"], source=source, anchors=c["anchors"])
    bundle.write(common.build_info(a.sha, a.branch))


if __name__ == "__main__":
    main()
