"""Where a comment sits in a capture other than the one it was made on."""

from .validate import files_of


def in_frame(anchors, frame):
    return [a for a in anchors or [] if a.get("frame", 0) == frame]


def pick_anchor(anchors, x, y, frame=0):
    """The smallest anchored element under (x, y), with the point's offset inside it."""
    anchors = in_frame(anchors, frame)
    under = [a for a in anchors
             if a["box"][0] <= x <= a["box"][0] + a["box"][2] and a["box"][1] <= y <= a["box"][1] + a["box"][3]]
    if not under:
        return None
    best = min(under, key=lambda a: a["box"][2] * a["box"][3])
    same = [a for a in anchors if a["key"] == best["key"]]
    return {"key": best["key"], "index": same.index(best), "dx": x - best["box"][0], "dy": y - best["box"][1]}


def orphan(why):
    return {"orphan": why, "note": f"orphaned: {why}"}


def place(comment, capture, missing_reason="the screen is not in this build"):
    """{x, y, rect, frame, by, stale} in `capture`, or {orphan: why}.

    by: exact (same pixels), element (followed its anchor) or position (scaled; stale when
    the pixels differ, so the pin may no longer point at what was meant).
    """
    if capture is None:
        return orphan(missing_reason)
    x, y, rect = comment["x"], comment["y"], comment.get("rect")
    if capture["h"] == comment["h"]:
        return {"x": x, "y": y, "rect": rect, "frame": comment.get("frame", 0), "by": "exact", "stale": False}
    want = comment.get("anchor")
    if want and capture.get("anchors"):
        # The element may have scrolled into another frame: look nearest first.
        frames = sorted({a.get("frame", 0) for a in capture["anchors"]}, key=lambda f: abs(f - comment.get("frame", 0)))
        frame = next((f for f in frames if any(a["key"] == want["key"] for a in in_frame(capture["anchors"], f))), None)
        same = [a for a in in_frame(capture["anchors"], frame) if a["key"] == want["key"]] if frame is not None else []
        if not same:
            words = " ".join(want["key"].split(":", 1)[-1].split())[:80]
            return orphan(f'the element "{words}" is not on its screen in this build')
        box = same[min(want.get("index", 0), len(same) - 1)]["box"]
        nx = box[0] + min(want["dx"], box[2])
        ny = box[1] + min(want["dy"], box[3])
        moved = [rect[0] + nx - x, rect[1] + ny - y, rect[2], rect[3]] if rect else None
        return {"x": nx, "y": ny, "rect": moved, "frame": frame, "by": "element", "stale": False}
    sx = capture["size"][0] / comment["size"][0]
    sy = capture["size"][1] / comment["size"][1]
    scaled = [rect[0] * sx, rect[1] * sy, rect[2] * sx, rect[3] * sy] if rect else None
    return {"x": x * sx, "y": y * sy, "rect": scaled, "frame": min(comment.get("frame", 0), len(files_of(capture)) - 1),
            "by": "position", "stale": True,
            "note": "the screen changed since this comment: check the spot"}
