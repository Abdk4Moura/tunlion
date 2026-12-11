#!/usr/bin/env python3
"""Check the popover's headless renders (tunlion-popover --png), or with
--window the app window's (tunlion-popover --window --png), with no image
library: the PNGs are RGBA, 8 bits, not interlaced.

    python3 desktop/scripts/check-renders.py [--window] DIR

For every DIR/*.png whose name starts with light or dark (or has -light or
-dark before .png):
- the popover: its width (340 logical px at scale 2) and at least the
  minimum height; the rounded corners are clear and the panel inside is
  opaque;
- the window: 920 x 640 logical px at scale 2, opaque, the page colour
  around the sidebar (not under a sheet's scrim: `sheet-` renders);
- the panel is the theme's surface (white in light, near black in dark);
- it has text: enough pixels far from the surface colour;
- the dark window: no pixel in the panel is much darker than the panel (text
  left in the default near black);
- the window: the page's title text reaches the WCAG AA contrast of 4.5:1
  against the panel (relative luminance), so dimmed or faded text fails.
"""
import os
import struct
import sys
import zlib

SURF = {"light": (0xff, 0xff, 0xff), "dark": (0x1d, 0x1c, 0x1a)}
# The page behind the window's panel (tokens.slint, Theme.bg).
PAGE = {"light": (0xf7, 0xf6, 0xf2), "dark": (0x14, 0x14, 0x12)}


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


def near(p, c):
    return p[3] == 255 and max(abs(p[i] - c[i]) for i in range(3)) <= 6


def luminance(p):
    def ch(c):
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(p[0]) + 0.7152 * ch(p[1]) + 0.0722 * ch(p[2])


def contrast(a, b):
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


# The page title's region in a 2x window render (below any banner).
TITLE = (500, 40, 1500, 300)
AA = 4.5


def check(path, theme, window=False, sheet=False):
    errs = []
    w, h, rows = read_png(path)
    surf = SURF[theme]
    if window:
        if (w, h) != (1840, 1280):
            errs.append(f"size {w}x{h}, expected 1840x1280")
            return errs
        if sheet:
            # Under the scrim nothing is the page or the panel colour; the
            # sheet itself, at the top centre, is the surface.
            top = px(rows, w // 2 + 200, 30)
            if not near(top, surf):
                errs.append(f"sheet at {w // 2 + 200},30 is {top}, expected the {theme} surface {surf}")
        else:
            for (x, y) in ((0, 0), (0, h - 1), (w - 1, h - 1)):
                if not near(px(rows, x, y), PAGE[theme]):
                    errs.append(f"page at {x},{y} is {px(rows, x, y)}, expected the {theme} page {PAGE[theme]}")
            # Inside the panel, under its content and any toast (a banner
            # may fill its top).
            inner = px(rows, w - 40, h - 30)
            if not near(inner, surf):
                errs.append(f"panel at {w - 40},{h - 30} is {inner}, expected the {theme} surface {surf}")
            if theme == "dark":
                # Text with no colour of its own is drawn near black: fine
                # on the light panel, unreadable on the dark one. Nothing in
                # a dark panel is darker than the panel but such text.
                ls = luminance(surf)
                dim = sum(1 for y in range(30, h - 30, 2) for x in range(490, w - 40, 2) if px(rows, x, y)[3] == 255 and luminance(px(rows, x, y)) < ls * 0.5)
                if dim > 40:
                    errs.append(f"{dim} sampled pixels in the panel are darker than the dark surface: text with no colour of its own?")
            x0, y0, x1, y1 = TITLE
            best = max(contrast(px(rows, x, y), surf) for y in range(y0, y1, 2) for x in range(x0, x1, 2) if px(rows, x, y)[3] == 255)
            if best < AA:
                errs.append(f"the strongest text in the title region is {best:.2f}:1 against the surface, below {AA}:1")
    else:
        if w != 680 or h < 240:
            errs.append(f"size {w}x{h}, expected 680 wide and at least 240 high")
        for (x, y) in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
            if px(rows, x, y)[3] > 16:
                errs.append(f"corner {x},{y} is not clear: {px(rows, x, y)}")
        inner = px(rows, 12, h // 2)
        if not near(inner, surf):
            errs.append(f"panel at 12,{h // 2} is {inner}, expected the {theme} surface {surf}")
    ink = sum(1 for y in range(0, h, 2) for x in range(0, w, 2)
              if px(rows, x, y)[3] == 255 and sum(abs(px(rows, x, y)[i] - surf[i]) for i in range(3)) > 300)
    if ink < 2000:
        errs.append(f"only {ink} sampled pixels of text or controls; the render looks empty")
    return errs


def main():
    args = sys.argv[1:]
    window = "--window" in args
    d = [a for a in args if a != "--window"][0]
    seen, bad = 0, 0
    for f in sorted(os.listdir(d)):
        if not f.endswith(".png"):
            continue
        stem = f[:-4]
        theme = next((t for t in SURF if stem == t or stem.startswith(t + "-") or stem.endswith("-" + t)), None)
        if theme is None:
            continue
        seen += 1
        errs = check(os.path.join(d, f), theme, window, stem.startswith("sheet-"))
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
