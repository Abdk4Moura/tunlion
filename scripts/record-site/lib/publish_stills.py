#!/usr/bin/env python3
"""Publish a part's window captures as WebP (and AVIF), with its manifest.

  publish_stills.py PART SHA OUTDIR SNAPDIR PAGES.json

SNAPDIR holds PNGs named <state>[-light|-dark].png and, optionally, folders of
numbered frames (<loop>/01.png ...) that become one looping animated WebP.
PAGES maps a state (or loop) name to {"what", "page", "device", "command",
"notes"}; "*" is the default. Output: OUTDIR/publish/<PART>-<state>-<theme>.webp
(lossy q=88, method 6, full resolution: the captures are at 2x) and .avif, and
OUTDIR/publish/manifest-<PART>.json. A still's pixels are never edited.
"""
import glob
import json
import os
import sys

from PIL import Image

part, sha, outdir, snaps, pages_path = sys.argv[1:6]
prefix = os.environ.get("RS_PREFIX", part)
pages = json.load(open(pages_path))
pub = os.path.join(outdir, "publish")
os.makedirs(pub, exist_ok=True)
entries = []
# States that also get a lighter 2x WebP (quality 70) for the pages' weight budget.
LITE = set(filter(None, os.environ.get("RS_LITE", "letin-code,rules,device-studio").split(",")))


def meta(name):
    for k in (name, name.rsplit("-", 1)[0], "*"):
        if k in pages:
            return pages[k]
    return {}


def entry(f, state, theme, extra=""):
    m = meta(state)
    e = {"file": f, "what": m.get("what", state), "page": m.get("page", ""), "device": m.get("device", ""),
         "commit": sha, "command": m.get("command", ""), "redactions": m.get("redactions", ["none needed"]),
         "theme": theme, "notes": (m.get("notes", "") + (" " + extra if extra else "")).strip(),
         "bytes": os.path.getsize(os.path.join(pub, f))}
    entries.append(e)


for png in sorted(glob.glob(os.path.join(snaps, "*.png"))):
    base = os.path.basename(png)[:-4]
    theme = "light" if base.endswith("-light") else "dark" if base.endswith("-dark") else "light"
    state = base[: -len("-" + theme)] if base.endswith("-" + theme) else base
    im = Image.open(png).convert("RGB")
    name = f"{prefix}-{state}-{theme}"
    im.save(os.path.join(pub, name + ".webp"), "WEBP", quality=88, method=6)
    entry(name + ".webp", state, theme, f"{im.size[0]}x{im.size[1]} px (2x).")
    if state in LITE:
        im.save(os.path.join(pub, name + "-lite.webp"), "WEBP", quality=70, method=6)
        entry(name + "-lite.webp", state, theme, f"{im.size[0]}x{im.size[1]} px (2x), lighter (quality 70).")
    try:
        im.save(os.path.join(pub, name + ".avif"), "AVIF", quality=70, speed=4)
        entry(name + ".avif", state, theme, f"{im.size[0]}x{im.size[1]} px (2x).")
    except Exception as ex:  # AVIF support depends on the Pillow build
        print("no AVIF for", name, ex)

for d in sorted(p for p in glob.glob(os.path.join(snaps, "*")) if os.path.isdir(p)):
    frames = sorted(glob.glob(os.path.join(d, "*.png")))
    if len(frames) < 2:
        continue
    loop = os.path.basename(d)
    ims = [Image.open(f).convert("RGB") for f in frames]
    w, h = ims[0].size
    ims = [i if i.size == (w, h) else i.resize((w, h)) for i in ims]
    m = meta(loop)
    per = int(m.get("frame_ms", 1400))
    name = f"{prefix}-{loop}"
    ims[0].save(os.path.join(pub, name + ".webp"), "WEBP", save_all=True, append_images=ims[1:],
                duration=[per] * (len(ims) - 1) + [per * 2], loop=0, quality=80, method=6)
    entry(name + ".webp", loop, "light", f"{len(ims)} real frames, {per} ms each, loops.")
    ims[-1].save(os.path.join(pub, name + "-still.webp"), "WEBP", quality=88, method=6)
    entry(name + "-still.webp", loop, "light", "last frame, for reduced motion.")

json.dump(entries, open(os.path.join(pub, f"manifest-{part}.json"), "w"), indent=1)
print(f"{part}: {len(entries)} files")
sys.exit(0 if entries else 1)
