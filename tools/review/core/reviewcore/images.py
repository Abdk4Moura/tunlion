"""An image's size, read from its header alone, and the limits every capture must fit.

Nothing that decodes pixels (odiff, Pillow) is given an image before it passes here.
"""
import os
import re
import stat
import struct

MAX_PIXELS = 25_000_000
MAX_FILE = 30 * 1024 * 1024
MAX_MANIFEST = 32 * 1024 * 1024
MAX_BUNDLE = 1024 * 1024 * 1024
MAX_ENTRIES = 20_000


def _png(head):
    if head[:8] == b"\x89PNG\r\n\x1a\n" and head[12:16] == b"IHDR" and len(head) >= 24:
        return struct.unpack(">II", head[16:24])
    return None


def _webp(data):
    """Every size the file states (canvas and frames) must agree; animation is refused."""
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    at, sizes = 12, []
    while at + 8 <= len(data):
        kind, length = data[at:at + 4], struct.unpack("<I", data[at + 4:at + 8])[0]
        body = data[at + 8:at + 8 + min(length, 16)]
        if kind == b"VP8X" and len(body) >= 10:
            if body[0] & 2:
                return None
            sizes.append((1 + int.from_bytes(body[4:7], "little"), 1 + int.from_bytes(body[7:10], "little")))
        elif kind == b"VP8 " and len(body) >= 10 and body[3:6] == b"\x9d\x01\x2a":
            w, h = struct.unpack("<HH", body[6:10])
            sizes.append((w & 0x3FFF, h & 0x3FFF))
        elif kind == b"VP8L" and len(body) >= 5 and body[0] == 0x2F:
            bits = int.from_bytes(body[1:5], "little")
            sizes.append(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        elif kind in (b"ANIM", b"ANMF"):
            return None
        at += 8 + length + (length & 1)
    return sizes[0] if sizes and len(set(sizes)) == 1 else None


def _svg(head):
    """The root element's width and height, or else its viewBox."""
    root = re.search(rb"<svg\b[^>]*>", head)
    if not root:
        return None
    text = root.group(0).decode("utf-8", "replace")
    plain = [re.search(rf'\s{name}="(\d+(?:\.\d+)?)(?:px)?"', text) for name in ("width", "height")]
    if all(plain):
        return tuple(float(m.group(1)) for m in plain)
    box = re.search(r'\sviewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)\s*"', text)
    return (float(box.group(1)), float(box.group(2))) if box else None


def dimensions(path):
    """(width, height) from the header of a regular PNG, WebP or SVG file within MAX_FILE, or None."""
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
        return None
    with open(path, "rb") as f:
        if path.endswith(".png"):
            return _png(f.read(32))
        if path.endswith(".webp"):
            return _webp(f.read())
        return _svg(f.read(8192)) if path.endswith(".svg") else None


def within_limits(size):
    return bool(size) and size[0] > 0 and size[1] > 0 and size[0] * size[1] <= MAX_PIXELS


def tree_errors(directory):
    """Anything in the folder that is not a plain folder or regular file, or is over a limit.
    Looks only at names and lstat, so a FIFO or a link to a device is never opened."""
    total, count = 0, 0
    pending = [""]
    while pending:
        folder = pending.pop()
        with os.scandir(os.path.join(directory, folder)) as entries:
            for entry in entries:
                name = f"{folder}/{entry.name}" if folder else entry.name
                info = entry.stat(follow_symlinks=False)
                count += 1
                if count > MAX_ENTRIES:
                    return [f"more than {MAX_ENTRIES} files"]
                if stat.S_ISDIR(info.st_mode):
                    pending.append(name)
                elif not stat.S_ISREG(info.st_mode):
                    return [f"{name}: not a regular file"]
                elif info.st_size > (MAX_MANIFEST if name == "manifest.json" else MAX_FILE):
                    return [f"{name}: too large"]
                else:
                    total += info.st_size
                    if total > MAX_BUNDLE:
                        return ["the bundle is too large"]
    return []
