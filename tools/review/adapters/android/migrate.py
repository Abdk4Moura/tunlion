#!/usr/bin/env python3
"""Move android-mock's comments into the review store. Safe to run again.

  migrate.py ANDROID_MOCK_DIR REVIEW_DATA [--author NAME] [--owner]

The old comments record no author. Pass --author owner --owner only if the owner says they are theirs.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import common  # noqa: E402
from bundle import screen_id  # noqa: E402
from reviewcore.store import Store  # noqa: E402


def convert(old, author, owner):
    node = old.get("node") or {}
    screen = screen_id(old.get("state"), {"route": old.get("route") or "HOME", "path": old.get("path"),
                                          "entry": old.get("entry")})
    if old.get("frame"):
        screen += f"/scroll-{old['frame']}"
    x, y = old.get("x"), old.get("y")
    if x is None and old.get("rect"):
        x, y = old["rect"][0], old["rect"][1]
    x, y = x or 0, y or 0
    key = next((f"{k}:{node[k]}" for k in ("tag", "text", "desc") if node.get(k)), None)
    box = node.get("b")
    return {
        "id": old["id"], "screen": screen, "theme": old.get("theme") or "light", "build": old.get("short") or "",
        "h": "", "size": [1078, 2399], "x": x, "y": y, "rect": old.get("rect"),
        "anchor": {"key": key[:300], "index": 0, "dx": x - box[0], "dy": y - box[1]} if key and box else None,
        "ownerTag": common.owner_of(screen), "source": "", "text": old.get("text") or "", "author": author,
        "owner": owner, "time": old.get("time") or "", "resolved": bool(old.get("resolved")),
        "replies": [{"id": r["id"], "text": r["text"], "author": author, "owner": owner, "time": r.get("time", "")}
                    for r in old.get("replies", [])]}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mock")
    p.add_argument("data")
    p.add_argument("--author", default="android-mock (unrecorded)")
    p.add_argument("--owner", action="store_true")
    a = p.parse_args()
    with open(os.path.join(a.mock, "comments.json")) as f:
        old = json.load(f)["comments"]
    crops = {c["id"]: os.path.join(a.mock, c["crop"]) for c in old if c.get("crop")}
    added = Store(a.data).import_comments([convert(c, a.author, a.owner) for c in old], crops)
    print(f"{added} of {len(old)} comments imported")


if __name__ == "__main__":
    main()
