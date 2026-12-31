"""Where a comment sits in a capture other than the one it was made on."""


def pick_anchor(anchors, x, y):
    """The smallest anchored element under (x, y), with the point's offset inside it."""
    under = [a for a in anchors or []
             if a["box"][0] <= x <= a["box"][0] + a["box"][2] and a["box"][1] <= y <= a["box"][1] + a["box"][3]]
    if not under:
        return None
    best = min(under, key=lambda a: a["box"][2] * a["box"][3])
    same = [a for a in anchors if a["key"] == best["key"]]
    return {"key": best["key"], "index": same.index(best), "dx": x - best["box"][0], "dy": y - best["box"][1]}


def orphan(why):
    return {"orphan": why, "note": f"orphaned: {why}"}


def place(comment, capture, missing_reason="the screen is not in this build"):
    """{x, y, rect, by, stale} in `capture`, or {orphan: why}.

    by: exact (same pixels), element (followed its anchor) or position (scaled; stale when
    the pixels differ, so the pin may no longer point at what was meant).
    """
    if capture is None:
        return orphan(missing_reason)
    x, y, rect = comment["x"], comment["y"], comment.get("rect")
    if capture["h"] == comment["h"]:
        return {"x": x, "y": y, "rect": rect, "by": "exact", "stale": False}
    want = comment.get("anchor")
    if want and capture.get("anchors"):
        same = [a for a in capture["anchors"] if a["key"] == want["key"]]
        if not same:
            return orphan(f"the element {want['key'][:80]!r} is no longer on the screen")
        box = same[min(want.get("index", 0), len(same) - 1)]["box"]
        nx = box[0] + min(want["dx"], box[2])
        ny = box[1] + min(want["dy"], box[3])
        moved = [rect[0] + nx - x, rect[1] + ny - y, rect[2], rect[3]] if rect else None
        return {"x": nx, "y": ny, "rect": moved, "by": "element", "stale": False}
    sx = capture["size"][0] / comment["size"][0]
    sy = capture["size"][1] / comment["size"][1]
    scaled = [rect[0] * sx, rect[1] * sy, rect[2] * sx, rect[3] * sy] if rect else None
    return {"x": x * sx, "y": y * sy, "rect": scaled, "by": "position", "stale": True,
            "note": "the screen changed since this comment: check the spot"}
