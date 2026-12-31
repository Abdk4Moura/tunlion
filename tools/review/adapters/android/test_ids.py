"""Android screen ids and the coverage list, over a made-up crawl."""
import json
import os
import struct
import sys
import tempfile
import unittest
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
import bundle  # noqa: E402
import common  # noqa: E402

SIZE = [8, 8]


def png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", *SIZE, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\x00" + b"\x7f" * SIZE[0] * 3) * SIZE[1])) + chunk(b"IEND", b""))


def crawl(folder, words, states=bundle.STATES):
    """A home with one button that opens a device page; words(text) is the app's wording."""
    os.makedirs(os.path.join(folder, "data"))
    with open(os.path.join(folder, "shot.png"), "wb") as f:
        f.write(png())
    button = {"key": "text:" + words("Open laptop"), "idx": 0, "text": words("Open laptop"), "b": [1, 1, 4, 4],
              "click": True, "root": 0}
    frames = [{"img": "shot.png", "nodes": [button]}]
    screens = [{"id": "home", "route": "HOME", "entry": "home", "path": [], "frames": frames, "dark": frames},
               {"id": "device", "route": "DEVICE", "entry": "home", "frames": frames, "dark": frames,
                "path": [{"kind": "click", "key": button["key"], "idx": 0}]}]
    edges = [{"from": "home", "to": "device", "kind": "nav", "step": screens[1]["path"][0]}]
    with open(os.path.join(folder, "data", "app.json"), "w") as f:
        json.dump({"size": SIZE, "build": {"sha": common.git("rev-parse", "HEAD"), "label": "test"},
                   "states": [{"state": s, "label": s, "screens": screens, "edges": edges} for s in states]}, f)


class Ids(unittest.TestCase):
    def manifest(self, words, **kw):
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        crawl(os.path.join(folder, "crawl"), words, **kw)
        out = os.path.join(folder, "out")
        with mock.patch.object(sys, "argv", ["bundle.py", out, os.path.join(folder, "crawl")]):
            bundle.main()
        with open(os.path.join(out, "manifest.json")) as f:
            made = json.load(f)
        ids = {s["id"] for s in made["screens"]}
        return ids, set(made["declared"]) - ids

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_rewording_the_app_makes_no_screen_missing_or_new(self):
        before, _ = self.manifest(lambda t: t)
        after, missing = self.manifest(lambda t: t.replace("Open", "Show me"))
        self.assertEqual(before, after)
        self.assertIn("android/owner/device", after)
        self.assertFalse({m for m in missing if not m.startswith("android/route/")})

    def test_a_route_or_a_state_the_crawl_never_reached_is_missing(self):
        _, missing = self.manifest(lambda t: t, states=["owner"])
        self.assertIn("android/fresh/home", missing)
        self.assertIn("android/route/settings", missing)
        self.assertNotIn("android/route/device", missing)


if __name__ == "__main__":
    unittest.main()
