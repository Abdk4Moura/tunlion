"""Small real PNG bundles for the tests."""
import json
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def png(path, width=40, height=30, colour=(255, 255, 255), dot=None):
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows += bytes((0, 0, 0) if dot == (x, y) else colour)

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(bytes(rows))) + chunk(b"IEND", b""))


def bundle(directory, number, screens, declared=None, client="app"):
    """screens: {name: {colour, dot, anchors, owner, theme}}. Build `number` is newer than `number - 1`."""
    out = []
    for name, spec in screens.items():
        theme = spec.get("theme", "light")
        file = f"{name}-{theme}.png"
        png(os.path.join(directory, file), colour=spec.get("colour", (255, 255, 255)), dot=spec.get("dot"))
        frames = []
        for i, colour in enumerate(spec.get("frames", []), 1):
            png(os.path.join(directory, f"{name}-{theme}-{i}.png"), colour=colour)
            frames.append({"file": f"{name}-{theme}-{i}.png", "offset": i * 10})
        out.append({"id": f"{client}/{name}", "client": client, "state": spec.get("state", "s"), "theme": theme, "size": [40, 30],
                    "file": file, "owner": spec.get("owner", "lane-a"), "source": "src/x.py:1",
                    **({"frames": frames} if frames else {}),
                    **{k: spec[k] for k in ("anchors", "links", "layer", "formerly") if k in spec}})
    manifest = {"version": 2,
                "build": {"sha": f"{number:07x}" + "0" * 33, "branch": "main",
                          "time": f"2026-01-{number:02d}T00:00:00Z"},
                "screens": out,
                "declared": [f"{client}/{n}" for n in (declared or screens)]}
    with open(os.path.join(directory, "manifest.json"), "w") as f:
        json.dump(manifest, f)
    return directory
