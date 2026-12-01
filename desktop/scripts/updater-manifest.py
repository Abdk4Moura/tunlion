#!/usr/bin/env python3
"""Write the Tauri updater manifest (latest.json) for one desktop-v* release.

    updater-manifest.py --tag desktop-v0.1.0 --dir dist --out latest.json

There is one channel. Each platform points at its signed artifact on the
release, and carries the minisign signature that tauri build wrote beside it:
- linux-x86_64: the AppImage (a .deb or .rpm is updated by its package
  manager, never by the app);
- windows-x86_64: the NSIS setup.exe;
- darwin-aarch64 and darwin-x86_64: the .app.tar.gz.
"""
import argparse
import datetime
import glob
import json
import os
import sys

REPO = "Abdk4Moura/tunlion"

ap = argparse.ArgumentParser()
ap.add_argument("--tag", required=True)
ap.add_argument("--dir", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
version = a.tag.removeprefix("desktop-v")
base = f"https://github.com/{REPO}/releases/download/{a.tag}/"

want = {
    "linux-x86_64": "*.AppImage",
    "windows-x86_64": "*-setup.exe",
    "darwin-aarch64": "*_aarch64-apple-darwin.app.tar.gz",
    "darwin-x86_64": "*_x86_64-apple-darwin.app.tar.gz",
}
platforms = {}
for plat, pat in want.items():
    hits = sorted(glob.glob(os.path.join(a.dir, pat)))
    if not hits:
        print(f"updater-manifest: no {pat} for {plat}; leaving it out", file=sys.stderr)
        continue
    f = hits[0]
    sig = f + ".sig"
    if not os.path.isfile(sig):
        print(f"updater-manifest: {f} has no signature; leaving {plat} out", file=sys.stderr)
        continue
    platforms[plat] = {"signature": open(sig).read().strip(), "url": base + os.path.basename(f)}

if not platforms:
    sys.exit("updater-manifest: nothing signed to point at")
doc = {
    "version": version,
    "notes": f"tunlion desktop {version}",
    "pub_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "platforms": platforms,
}
json.dump(doc, open(a.out, "w"), indent=2)
print(json.dumps(doc, indent=2))
