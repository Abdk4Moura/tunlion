"""Android screen ids, coverage and the release check, over made-up crawls."""
import glob
import json
import os
import re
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
from reviewcore.store import Store  # noqa: E402

SIZE = [8, 8]
OWNER = {"name": "owner", "owner": True, "token": True}


def png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", *SIZE, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\x00" + b"\x7f" * SIZE[0] * 3) * SIZE[1])) + chunk(b"IEND", b""))


def screen(crawl_id, route, tag, words, root=0, sheet_of=None):
    nodes = [{"key": "text:" + words(crawl_id), "idx": 0, "text": words(crawl_id), "b": [1, 1, 4, 4],
              "click": True, "root": root}]
    if tag:
        nodes.append({"key": f"tag:screen:{tag}", "idx": -1, "tag": f"screen:{tag}", "b": [0, 0, 8, 8], "root": root})
    if root and tag:
        nodes.append({"key": "text:behind", "idx": -1, "tag": "screen:home", "b": [0, 0, 8, 8], "root": 0})
    frames = [{"img": "shot.png", "nodes": nodes}]
    path = [] if crawl_id == "home" else [{"kind": "click", "key": "text:" + words("Open " + crawl_id), "idx": 0}]
    return {"id": crawl_id, "route": route, "entry": "home", "path": path, "frames": frames, "dark": frames}


def app(words=str, tags=True, sheet=True, order=(0, 1, 2)):
    """Home, a sheet over it and the device page; `order` is the order the crawl found them in."""
    t = (lambda name: name) if tags else (lambda name: None)
    found = [("HOME", t("home"), 0), ("HOME", t("home/actions"), 1), ("DEVICE", t("device"), 0)]
    screens, count = [], {}
    for i in order:
        route, tag, root = found[i]
        if not sheet and root:
            continue
        r = route.lower()
        count[r] = count.get(r, 0) + 1
        screens.append(screen(r if count[r] == 1 else f"{r}-{count[r]}", route, tag, words, root))
    return screens


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(os.path.join(self.tmp.name, "data"))
        self.number = 0

    def make(self, screens, states=bundle.STATES, empty=()):
        self.number += 1
        folder = os.path.join(self.tmp.name, str(self.number))
        os.makedirs(os.path.join(folder, "crawl", "data"))
        with open(os.path.join(folder, "crawl", "shot.png"), "wb") as f:
            f.write(png())
        with open(os.path.join(folder, "crawl", "data", "app.json"), "w") as f:
            json.dump({"size": SIZE, "build": {"sha": common.git("rev-parse", "HEAD"), "label": "test"},
                       "states": [{"state": s, "label": s, "screens": [] if s in empty else screens, "edges": []}
                                  for s in states]}, f)
        out = os.path.join(folder, "out")
        info = {"sha": f"{self.number:07x}" + "0" * 33, "branch": "test",
                "time": f"2026-01-{self.number:02d}T00:00:00Z"}
        with mock.patch.object(sys, "argv", ["bundle.py", out, os.path.join(folder, "crawl")]), \
                mock.patch.object(common, "build_info", return_value=info):
            bundle.main()
        return out

    def manifest(self, *a, **kw):
        with open(os.path.join(self.make(*a, **kw), "manifest.json")) as f:
            made = json.load(f)
        ids = {s["id"] for s in made["screens"]}
        return ids, set(made["declared"]) - ids


class Ids(Case):
    def test_ids_come_from_the_tags_not_the_words_or_the_crawl_order(self):
        before, _ = self.manifest(app())
        after, _ = self.manifest(app(words=lambda t: "Reworded " + t, order=(2, 1, 0)))
        self.assertEqual(before, after)
        self.assertIn("android/owner/home.actions", after)

    def test_a_window_without_a_tag_in_a_tagged_app_is_refused(self):
        screens = app()
        for frame in screens[1]["frames"]:
            frame["nodes"] = [n for n in frame["nodes"] if not (n.get("tag") and n["root"] == 1)]
        with self.assertRaisesRegex(SystemExit, "home-2"):
            self.make(screens)

    def test_a_lost_sheet_inside_a_reached_route_fails_the_release_check(self):
        self.store.ingest(self.make(app()))
        build = self.store.ingest(self.make(app(sheet=False)))["id"]
        result = self.store.check(build)
        self.assertFalse(result["ok"])
        self.assertIn("android/owner/home.actions", result["removed"])
        self.assertNotIn("android/owner/device", result["removed"])

    def test_comments_follow_a_screen_to_its_tagged_name(self):
        first = self.store.ingest(self.make(app(tags=False)))["id"]
        self.store.add_comment({"build": first, "screen": "android/owner/home-2", "theme": "light",
                                "x": 1, "y": 1, "text": "t"}, OWNER)
        build = self.store.ingest(self.make(app()))["id"]
        self.assertEqual([c["screen"] for c in self.store.comments(build)["comments"]], ["android/owner/home.actions"])
        result = self.store.check(build, allow_missing=True)  # the made-up app reaches two routes only
        self.assertEqual((result["ok"], result["removed"], result["unapproved"]), (True, [], []))


class Coverage(Case):
    def test_a_route_or_a_state_the_crawl_never_reached_is_missing(self):
        _, missing = self.manifest(app(), states=["owner", "joined"], empty=["joined"])
        for gone in ("android/fresh/home", "android/joined/home", "android/route/settings"):
            self.assertIn(gone, missing)
        self.assertNotIn("android/route/device", missing)

    def test_the_route_list_is_read_however_the_enum_is_laid_out(self):
        laid_out = "private enum class Screen {\n    HOME, // the start\n    OWNER_KEY,\n}\n"
        self.assertEqual(bundle.routes_of(laid_out), ["HOME", "OWNER_KEY"])
        with self.assertRaises(SystemExit):
            bundle.routes_of("enum class Route { HOME }")


class AppTags(unittest.TestCase):
    def test_every_window_the_app_opens_names_itself(self):
        sources = glob.glob(os.path.join(common.REPO, "android", "app", "src", "main", "java", "**", "*.kt"), recursive=True)
        self.assertTrue(sources)
        opened = 0
        for path in sources:
            with open(path) as f:
                lines = f.read().splitlines()
            for i, line in enumerate(lines):
                if re.search(r"(?<![A-Za-z])Dialog\(onDismissRequest", line):
                    opened += 1
                    self.assertIn("screenTag(", "\n".join(lines[max(0, i - 2):i + 16]), f"{path}:{i + 1}")
        self.assertGreater(opened, 4)


if __name__ == "__main__":
    unittest.main()
