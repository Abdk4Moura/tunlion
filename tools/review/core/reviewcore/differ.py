"""Pixel diff through odiff (https://github.com/dmtrKovalenko/odiff, MIT).

PNG and WebP go to odiff. SVG has no pixels here: it is compared by its bytes and the page
overlays the two. Without odiff the diff is by bytes too, and says so.
"""
import os
import shutil
import subprocess

from . import images

RASTER = (".png", ".webp")


def find_odiff():
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "node_modules", ".bin", "odiff")
    for candidate in (os.environ.get("REVIEW_ODIFF"), shutil.which("odiff"), here):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def compare(before, after, out=None, threshold=0.0):
    """{same, pixels, percent, image, method}. `image` is True when `out` was written."""
    with open(before, "rb") as a, open(after, "rb") as b:
        if a.read() == b.read():
            return {"same": True, "pixels": 0, "percent": 0.0, "image": False, "method": "bytes"}
    tool = find_odiff()
    raster = before.endswith(RASTER) and after.endswith(RASTER)
    # Captures taken in before the limits existed are not decoded either.
    if not (tool and raster and all(images.within_limits(images.dimensions(p)) for p in (before, after))):
        return {"same": False, "pixels": None, "percent": None, "image": False, "method": "bytes"}
    args = [tool, before, after] + ([out] if out else []) + [
        f"--threshold={threshold}", "--parsable-stdout", "--fail-on-layout"]
    run = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if run.returncode == 0:
        return {"same": True, "pixels": 0, "percent": 0.0, "image": False, "method": "odiff"}
    if run.returncode == 21:
        return {"same": False, "pixels": None, "percent": None, "image": False, "method": "odiff-layout"}
    if run.returncode == 22:
        parts = run.stdout.strip().split(";")
        pixels = int(parts[0]) if parts[0].isdigit() else None
        percent = float(parts[1]) if len(parts) > 1 else None
        return {"same": False, "pixels": pixels, "percent": percent,
                "image": bool(out and os.path.exists(out)), "method": "odiff"}
    raise RuntimeError(f"odiff failed ({run.returncode}): {run.stderr.strip() or run.stdout.strip()}")
