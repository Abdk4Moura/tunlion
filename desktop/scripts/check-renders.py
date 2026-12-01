#!/usr/bin/env python3
"""Check the popover's headless renders (tunlion-popover --png), with no
image library: the PNGs are RGBA, 8 bits, not interlaced.

    python3 desktop/scripts/check-renders.py DIR

For every DIR/*.png whose name starts with light or dark (or has -light or
-dark before .png):
- it is the popover's width (340 logical px at scale 2) and at least the
  minimum height;
- the rounded corners are clear and the panel inside is opaque;
- the panel is the theme's surface (white in light, near black in dark);
- it has text: enough pixels far from the surface colour.
"""
import os
import struct
import sys
import zlib

SURF = {"light": (0xff, 0xff, 0xff), "dark": (0x1d, 0x1c, 0x1a)}


def read_png(path):
    data = open(path, "rb").read()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos, idat, w = 8, b"", None
    while pos < len(data):
        n, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + n]
        if kind == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
            assert depth == 8 and ctype == 6 and interlace == 0, "expected 8-bit RGBA, not interlaced"
        elif kind == b"IDAT":
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = w * 4
    rows, prev = [], bytearray(stride)
    for y in range(h):
        f = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - 4] if i >= 4 else 0
            b = prev[i]
            c = prev[i - 4] if i >= 4 else 0
            if f == 1:
                line[i] = (line[i] + a) & 0xff
            elif f == 2:
                line[i] = (line[i] + b) & 0xff
            elif f == 3:
                line[i] = (line[i] + (a + b) // 2) & 0xff
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xff
        rows.append(line)
        prev = line
    return w, h, rows


def px(rows, x, y):
    r = rows[y]
    return tuple(r[x * 4:x * 4 + 4])


def check(path, theme):
    errs = []
    w, h, rows = read_png(path)
    if w != 680 or h < 240:
        errs.append(f"size {w}x{h}, expected 680 wide and at least 240 high")
    for (x, y) in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
        if px(rows, x, y)[3] > 16:
            errs.append(f"corner {x},{y} is not clear: {px(rows, x, y)}")
    surf = SURF[theme]
    inner = px(rows, 12, h // 2)
    if inner[3] != 255 or max(abs(inner[i] - surf[i]) for i in range(3)) > 6:
        errs.append(f"panel at 12,{h // 2} is {inner}, expected the {theme} surface {surf}")
    ink = sum(1 for y in range(0, h, 2) for x in range(0, w, 2)
              if px(rows, x, y)[3] == 255 and sum(abs(px(rows, x, y)[i] - surf[i]) for i in range(3)) > 300)
    if ink < 2000:
        errs.append(f"only {ink} sampled pixels of text or controls; the render looks empty")
    return errs


def main():
    d = sys.argv[1]
    seen, bad = 0, 0
    for f in sorted(os.listdir(d)):
        if not f.endswith(".png"):
            continue
        stem = f[:-4]
        theme = next((t for t in SURF if stem == t or stem.startswith(t + "-") or stem.endswith("-" + t)), None)
        if theme is None:
            continue
        seen += 1
        errs = check(os.path.join(d, f), theme)
        for e in errs:
            print(f"check-renders: {f}: {e}")
        bad += bool(errs)
        if not errs:
            print(f"check-renders: {f}: ok ({theme})")
    if seen < 2:
        print("check-renders: expected at least a light and a dark render")
        sys.exit(1)
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()
