#!/usr/bin/env python3
"""Turn the runners' desktop PNGs into the site's WebP files, on build-1.

    publish.py RAWDIR OUTDIR SHA RUN_URL

RAWDIR is OUTDIR/raw/desktop-ci, with one folder per OS (windows, macos),
each as the record-desktop artifact holds it (PNGs plus shots.json). For
every content shot (<name>-<theme>.png) it writes
OUTDIR/publish/desktop-<os>-<name>-<theme>.webp and one manifest entry in
OUTDIR/publish/manifest-desktop-ci.json. The whole-window PNGs (native
title bar) stay under raw/.

A shot whose window text held a public IP address is not published: the
IP would have to be rewritten in the pixels, which is a person's job; it is
listed in the manifest's notes instead. The throwaway mesh runs on
localhost, so none is expected.
"""
import json
import os
import sys

from PIL import Image

RAW, OUT, SHA, RUN_URL = sys.argv[1:5]
PUB = os.path.join(OUT, "publish")
os.makedirs(PUB, exist_ok=True)

# Which page of the site each shot is for.
PAGES = {
    "home": "index.html (desktop app spotlight); docs/install.html",
    "device-studio": "index.html (desktop app spotlight)",
    "rules": "docs/access-rules.html",
    "settings": "docs/install.html",
    "letin": "docs/add-a-device.html",
    "letin-code": "docs/add-a-device.html",
    "letin-qr": "docs/add-a-device.html",
}
OSNAME = {"windows": "Windows", "macos": "macOS"}

entries, missing = [], []
for osd in ("windows", "macos"):
    d = os.path.join(RAW, osd)
    meta_p = os.path.join(d, "shots.json")
    if not os.path.exists(meta_p):
        missing.append(f"{osd}: no shots.json")
        continue
    meta = json.load(open(meta_p))
    version = open(os.path.join(d, "version.txt")).read().strip() if os.path.exists(os.path.join(d, "version.txt")) else ""
    for p in meta.get("problems", []):
        missing.append(f"{osd}: {p}")
    for s in meta["shots"]:
        src = os.path.join(d, s["file"])
        name = f"desktop-{osd}-{s['name']}-{s['theme']}.webp"
        if s.get("public_ips"):
            missing.append(f"{osd}: {s['file']} not published, its text holds public IPs {s['public_ips']}")
            continue
        with Image.open(src) as im:
            im = im.convert("RGB")
            size = im.size
            im.save(os.path.join(PUB, name), "WEBP", quality=88, method=6)
        scale = meta.get("screen_scale", 1) * meta.get("slint_scale", 1)
        notes = [f"{OSNAME[osd]} runner ({RUN_URL}), the window's content at {size[0]}x{size[1]} px "
                 f"({scale:g}x: screen scale {meta.get('screen_scale')}, Slint scale {meta.get('slint_scale')})",
                 "a throwaway mesh on the runner's localhost backend: laptop (owner), studio and nas"]
        if s["name"] in ("letin-code", "letin-qr"):
            notes.append("the pairing code is the throwaway mesh's, cancelled right after the shot; it never worked anywhere else")
        entries.append({
            "file": name,
            "what": f"{OSNAME[osd]} desktop app window: {s['what']}",
            "page": PAGES.get(s["name"], "index.html (desktop app spotlight)"),
            "device": f"laptop ({OSNAME[osd]} GitHub Actions runner)",
            "commit": SHA,
            "command": f"tunlion-popover --window --me laptop ({version})",
            "redactions": [],
            "theme": s["theme"],
            "notes": "; ".join(notes),
        })

with open(os.path.join(PUB, "manifest-desktop-ci.json"), "w") as f:
    json.dump(entries, f, indent=1)
print(f"published {len(entries)} files")
for m in missing:
    print("missing:", m)
sys.exit(0 if entries and not missing else 1)
