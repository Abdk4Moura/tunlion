import json
import os
import pathlib
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

import support
from reviewcore import differ, images, store as storage
from reviewcore.server import make_server
from reviewcore.store import Problem, Store
from reviewcore.validate import bundle_errors

OWNER = {"name": "owner", "owner": True, "token": True}
AGENT = {"name": "agent-1", "owner": False}
RED, BLUE = (200, 0, 0), (0, 0, 200)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.store = Store(os.path.join(self.tmp, "data"))

    def make(self, number, screens, **kw):
        return support.bundle(os.path.join(self.tmp, f"bundle{number}{kw.get('client', '')}"), number, screens, **kw)

    def ingest(self, number, screens, **kw):
        return self.store.ingest(self.make(number, screens, **kw))["id"]

    def rows(self, build):
        return {r["id"]: r for r in self.store.view(build)["screens"]}


class Validator(Case):
    def edit(self, change):
        directory = self.make(1, {"home": {}})
        path = os.path.join(directory, "manifest.json")
        with open(path) as f:
            manifest = json.load(f)
        change(manifest)
        with open(path, "w") as f:
            json.dump(manifest, f)
        return "\n".join(bundle_errors(directory))

    def test_a_good_bundle_passes(self):
        self.assertEqual(bundle_errors(self.make(1, {"home": {}})), [])

    def test_each_fault_is_named(self):
        cases = {
            "missing owner": lambda m: m["screens"][0].pop("owner"),
            "unknown field": lambda m: m["screens"][0].update(extra=1),
            "must be 2": lambda m: m.update(version=1),
            "leads to undeclared": lambda m: m["screens"][0].update(
                links=[{"box": [0, 0, 1, 1], "kind": "nav", "label": "go", "to": "app/nowhere"}]),
            "does not match ^(nav": lambda m: m["screens"][0].update(links=[{"box": [0, 0, 1, 1], "kind": "jump", "label": "x"}]),
            "does not match": lambda m: m["build"].update(sha="HEAD"),
            "not declared": lambda m: m.update(declared=["app/other"]),
            "captured twice": lambda m: m["screens"].append(dict(m["screens"][0])),
            "leaves the bundle": lambda m: m["screens"][0].update(file="../x.png"),
            "missing or empty": lambda m: m["screens"][0].update(file="nope.png"),
            "id must start": lambda m: m["screens"][0].update(client="web"),
            "bad path segment": lambda m: m["declared"].append("app/../etc"),
        }
        for words, change in cases.items():
            with self.subTest(words):
                self.assertIn(words, self.edit(change))

    def test_an_invalid_bundle_is_not_ingested(self):
        directory = self.make(1, {"home": {}})
        os.remove(os.path.join(directory, "home-light.png"))
        with self.assertRaises(Problem):
            self.store.ingest(directory)
        self.assertEqual(self.store.builds(), [])


class Limits(Case):
    """Finding 1 and 2: only regular files, within size and pixel limits, are ever opened."""

    def errors(self, change):
        directory = self.make(1, {"home": {}})
        change(directory)
        return "\n".join(bundle_errors(directory))

    def replace(self, name, make):
        def change(directory):
            path = os.path.join(directory, name)
            if os.path.lexists(path):
                os.remove(path)
            make(path)
        return change

    def test_links_and_fifos_are_refused_without_being_opened(self):
        outside = os.path.join(self.tmp, "outside.png")
        support.png(outside)
        cases = {
            "manifest linked to a device": self.replace("manifest.json", lambda p: os.symlink("/dev/null", p)),
            "manifest is a fifo": self.replace("manifest.json", os.mkfifo),
            "capture linked outside": self.replace("home-light.png", lambda p: os.symlink(outside, p)),
            "capture is a fifo": self.replace("home-light.png", os.mkfifo),
            "a stray link": self.replace("extra", lambda p: os.symlink(outside, p)),
        }
        for name, change in cases.items():
            with self.subTest(name):
                found = []
                # A check that opened a FIFO would block for ever: give it a moment only.
                thread = threading.Thread(target=lambda: found.append(self.errors(change)), daemon=True)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive(), "blocked opening it")
                self.assertIn("not a regular file", found[0])
                shutil.rmtree(os.path.join(self.tmp, "bundle1"))

    def test_a_link_inside_the_bundle_is_refused_too(self):
        def change(directory):
            os.rename(os.path.join(directory, "home-light.png"), os.path.join(directory, "real.png"))
            os.symlink("real.png", os.path.join(directory, "home-light.png"))
        self.assertIn("not a regular file", self.errors(change))

    def test_sizes_are_capped(self):
        with mock.patch.object(images, "MAX_FILE", 50):
            self.assertIn("too large", self.errors(lambda d: None))
        with mock.patch.object(images, "MAX_BUNDLE", 300):
            self.assertIn("bundle is too large", self.errors(lambda d: None))
        with mock.patch.object(images, "MAX_MANIFEST", 50):
            self.assertIn("manifest.json: too large", self.errors(lambda d: None))

    def test_the_header_must_match_the_manifest_and_the_pixel_cap(self):
        huge = self.replace("home-light.png", lambda p: pathlib.Path(p).write_bytes(
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + (60000).to_bytes(4, "big") * 2 + b"\x08\x02\0\0\0"))
        self.assertIn("is not an image within", self.errors(huge))
        shutil.rmtree(os.path.join(self.tmp, "bundle1"))
        self.assertIn("the manifest says", self.errors(
            self.replace("home-light.png", lambda p: support.png(p, width=41))))

    def test_headers_of_every_capture_format(self):
        def size(name, data):
            path = os.path.join(self.tmp, name)
            with open(path, "wb") as f:
                f.write(data)
            return images.dimensions(path)
        riff = lambda *chunks: b"RIFF" + (4 + sum(map(len, chunks))).to_bytes(4, "little") + b"WEBP" + b"".join(chunks)
        chunk = lambda kind, body: kind + len(body).to_bytes(4, "little") + body + b"\0" * (len(body) & 1)
        lossless = lambda w, h: chunk(b"VP8L", b"\x2f" + ((w - 1) | (h - 1) << 14).to_bytes(4, "little"))
        canvas = lambda w, h, flags=0: chunk(b"VP8X", bytes([flags, 0, 0, 0]) + (w - 1).to_bytes(3, "little")
                                             + (h - 1).to_bytes(3, "little"))
        self.assertEqual(size("a.webp", riff(lossless(40, 30))), (40, 30))
        self.assertEqual(size("b.webp", riff(canvas(40, 30), lossless(40, 30))), (40, 30))
        self.assertIsNone(size("c.webp", riff(canvas(4, 3), lossless(9000, 9000))))  # a small canvas over a big image
        self.assertIsNone(size("d.webp", riff(canvas(40, 30, flags=2), lossless(40, 30))))
        self.assertEqual(size("a.svg", b'<?xml version="1.0"?><svg xmlns="x" width="40" height="30">'), (40, 30))
        self.assertEqual(size("b.svg", b'<svg viewBox="0 0 40 30">'), (40, 30))
        self.assertIsNone(size("e.png", b"GIF89a"))

    def test_nothing_over_the_cap_is_decoded(self):
        first = self.ingest(1, {"home": {}})
        with mock.patch.object(images, "MAX_PIXELS", 100), mock.patch.object(differ.subprocess, "run") as run:
            old = os.path.join(self.tmp, "bundle1", "home-light.png")
            new = os.path.join(self.tmp, "other.png")
            support.png(new, colour=RED)
            self.assertEqual(differ.compare(old, new)["method"], "bytes")
            run.assert_not_called()
            pillow = mock.MagicMock()  # stands in whether or not Pillow is installed here
            with mock.patch.dict(sys.modules, {"PIL": pillow}):
                made = self.store.add_comment({"build": first, "screen": "app/home", "theme": "light",
                                               "x": 1, "y": 1, "text": "t"}, OWNER)
            self.assertIsNone(made["crop"])
            pillow.Image.open.assert_not_called()


class Diff(Case):
    def test_statuses_against_the_previous_build(self):
        self.ingest(1, {"same": {}, "edit": {}, "gone": {}, "lost": {}})
        build = self.ingest(2, {"same": {}, "edit": {"dot": (3, 3)}, "added": {}},
                            declared=["same", "edit", "added", "lost"])
        rows = self.rows(build)
        self.assertEqual({k: v["status"] for k, v in rows.items()},
                         {"app/same": "unchanged", "app/edit": "changed", "app/added": "new",
                          "app/gone": "removed", "app/lost": "missing"})

    @unittest.skipUnless(differ.find_odiff(), "odiff not installed: run bin/get-differ.sh")
    def test_odiff_counts_one_pixel_and_draws_it(self):
        self.ingest(1, {"edit": {}})
        diff = self.rows(self.ingest(2, {"edit": {"dot": (3, 3)}}))["app/edit"]["diff"]
        self.assertEqual((diff["method"], diff["pixels"]), ("odiff", 1))
        self.assertTrue(os.path.isfile(self.store.path(diff["url"].lstrip("/"))))

    @unittest.skipUnless(differ.find_odiff(), "odiff not installed: run bin/get-differ.sh")
    def test_a_faint_change_is_a_change(self):
        self.ingest(1, {"edit": {}})
        rows = self.rows(self.ingest(2, {"edit": {"colour": (254, 254, 254)}}))
        self.assertEqual(rows["app/edit"]["status"], "changed")

    def test_previous_skips_a_build_without_that_client(self):
        self.ingest(1, {"home": {}})
        self.ingest(2, {"page": {}}, client="web")
        build = self.ingest(3, {"home": {}})
        self.assertEqual(self.rows(build)["app/home"]["status"], "unchanged")


class Flow(Case):
    def test_links_and_scroll_frames_reach_the_view(self):
        link = [{"box": [0, 0, 5, 5], "kind": "nav", "label": "Open", "to": "app/next"}]
        build = self.ingest(1, {"home": {"links": link, "frames": [RED]}, "next": {}})
        row = self.rows(build)["app/home"]
        self.assertEqual((row["links"], [f["offset"] for f in row["frames"]]), (link, [0, 10]))

    def test_a_change_in_a_scrolled_frame_is_a_change(self):
        self.ingest(1, {"home": {"frames": [RED]}})
        self.assertEqual(self.rows(self.ingest(2, {"home": {"frames": [BLUE]}}))["app/home"]["status"], "changed")

    def test_screens_that_change_alike_are_compared_once(self):
        screens = {f"s{i}": {} for i in range(12)}
        self.ingest(1, screens)
        rows = self.rows(self.ingest(2, {name: {"colour": RED} for name in screens}))
        self.assertEqual({r["status"] for r in rows.values()}, {"changed"})
        self.assertEqual(len([n for n in os.listdir(self.store.path("diff")) if n.endswith(".json")]), 1)

    def test_the_first_build_is_not_all_new(self):
        counts = self.store.view(self.ingest(1, {"home": {}}))["counts"]
        self.assertEqual((counts["new"], counts["first"]), (0, 1))


class Anchoring(Case):
    def button(self, x, y):
        return [{"key": "text:Send", "box": [x, y, 10, 6]}]

    def comment(self, build, x, y, author=OWNER):
        return self.store.add_comment({"build": build, "screen": "app/home", "theme": "light",
                                       "x": x, "y": y, "text": "move this"}, author)

    def at(self, build):
        return self.store.comments(build)["comments"][0]["at"]

    def test_same_pixels_keep_the_spot(self):
        first = self.ingest(1, {"home": {}})
        self.comment(first, 7, 8)
        at = self.at(self.ingest(2, {"home": {}}))
        self.assertEqual((at["x"], at["y"], at["by"]), (7, 8, "exact"))

    def test_the_pin_follows_its_element(self):
        first = self.ingest(1, {"home": {"anchors": self.button(5, 5)}})
        self.comment(first, 8, 7)
        at = self.at(self.ingest(2, {"home": {"anchors": self.button(20, 15), "colour": RED}}))
        self.assertEqual((at["x"], at["y"], at["by"], at["stale"]), (23, 17, "element", False))

    def test_a_vanished_element_orphans_it(self):
        first = self.ingest(1, {"home": {"anchors": self.button(5, 5)}})
        self.comment(first, 8, 7)
        at = self.at(self.ingest(2, {"home": {"anchors": [], "colour": RED}}))
        # No anchors at all on the new capture: keep the position, say it may be wrong.
        self.assertTrue(at["stale"])
        at = self.at(self.ingest(3, {"home": {"anchors": [{"key": "text:Other", "box": [0, 0, 4, 4]}],
                                              "colour": BLUE}}))
        self.assertIn("is not on its screen", at["orphan"])

    def test_without_anchors_a_changed_screen_is_stale(self):
        first = self.ingest(1, {"home": {}})
        self.comment(first, 7, 8)
        self.assertTrue(self.at(self.ingest(2, {"home": {"colour": RED}}))["stale"])

    def test_a_missing_and_a_removed_screen_say_which(self):
        first = self.ingest(1, {"home": {}})
        self.comment(first, 7, 8)
        self.assertIn("not captured", self.at(self.ingest(2, {"other": {}}, declared=["home", "other"]))["orphan"])
        self.assertIn("not in this build", self.at(self.ingest(3, {"other": {}}))["orphan"])

    def test_comments_route_to_the_screens_owner(self):
        first = self.ingest(1, {"home": {"owner": "lane-a"}, "far": {"owner": "lane-b"}})
        self.comment(first, 7, 8)
        self.assertEqual(len(self.store.comments(owner="lane-a")["comments"]), 1)
        self.assertEqual(self.store.comments(owner="lane-b")["comments"], [])
        with open(self.store.path("comments-by-owner", "lane-a.md")) as f:
            text = f.read()
        self.assertIn("by owner (owner)", text)
        self.assertIn("app/home", text)

    def test_only_the_author_or_owner_rewrites(self):
        first = self.ingest(1, {"home": {}})
        mine = self.comment(first, 7, 8, AGENT)
        theirs = self.comment(first, 7, 8, OWNER)
        with self.assertRaises(Problem):
            self.store.change_comment(theirs["id"], AGENT, "edit", {"text": "no"})
        with self.assertRaises(Problem):
            self.store.change_comment(theirs["id"], AGENT, "delete")
        self.store.change_comment(mine["id"], AGENT, "edit", {"text": "yes"})
        self.store.change_comment(mine["id"], OWNER, "delete")

    def test_a_box_outside_the_capture_or_not_a_number_is_refused(self):
        first = self.ingest(1, {"home": {}})
        nan = float("nan")
        for rect in ([nan, 0, 1, 1], [0, 0, nan, 1], [0, 0, 99, 1], [-1, 0, 2, 2], [1, 1, -1, 1], [1, 1]):
            with self.subTest(rect=rect), self.assertRaises(Problem):
                self.store.add_comment({"build": first, "screen": "app/home", "theme": "light", "x": 1, "y": 1,
                                        "rect": rect, "text": "t"}, OWNER)
        self.assertEqual(self.store.comments()["comments"], [])

    def test_comments_outlive_pruned_builds(self):
        self.store.config["keep"] = 1
        first = self.ingest(1, {"home": {}})
        self.comment(first, 7, 8)
        second = self.ingest(2, {"home": {}})
        self.assertEqual([b["id"] for b in self.store.builds()], [second])
        self.assertEqual(self.at(second)["by"], "exact")


class Retention(Case):
    def test_reingest_adds_a_client_and_pruning_drops_stale_diffs(self):
        self.ingest(1, {"home": {}})
        build = self.ingest(2, {"home": {"colour": RED}})
        self.ingest(2, {"page": {}}, client="web")
        self.assertEqual(sorted(self.rows(build)), ["app/home", "web/page"])
        self.assertTrue(os.listdir(self.store.path("diff")))
        self.store.config["keep"] = 1
        self.ingest(3, {"home": {"colour": RED}})
        self.assertEqual(os.listdir(self.store.path("diff")), [])

    def test_imported_comments_arrive_once_and_are_placed(self):
        build = self.ingest(1, {"home": {"anchors": [{"key": "text:Send", "box": [20, 15, 10, 6]}]}})
        old = {"id": "abc", "screen": "app/home", "theme": "light", "build": "old", "h": "", "size": [40, 30],
               "x": 3, "y": 3, "rect": None, "anchor": {"key": "text:Send", "index": 0, "dx": 1, "dy": 2},
               "ownerTag": "lane-a", "source": "", "text": "t", "author": "old-tool", "owner": False,
               "time": "2026-01-01T00:00:00", "resolved": False, "replies": []}
        self.assertEqual((self.store.import_comments([old]), self.store.import_comments([old])), (1, 0))
        at = self.store.comments(build)["comments"][0]["at"]
        self.assertEqual((at["x"], at["y"], at["by"]), (21, 17, "element"))


class Approvals(Case):
    def test_an_unapproved_change_stays_until_approved(self):
        first = self.ingest(1, {"home": {}})
        self.assertTrue(self.store.check(first)["ok"])
        second = self.ingest(2, {"home": {"colour": RED}})
        third = self.ingest(3, {"home": {"colour": RED}})
        self.assertEqual(self.rows(third)["app/home"]["status"], "unchanged")
        self.assertEqual(self.store.check(third)["unapproved"], ["app/home"])
        self.store.approve(second, "app/home", OWNER)
        self.assertTrue(self.store.check(third)["ok"])
        self.assertTrue(self.store.check(second)["ok"])

    def test_going_back_to_the_start_after_an_approval_is_a_change(self):
        self.ingest(1, {"home": {}})
        second = self.ingest(2, {"home": {"colour": RED}})
        self.store.approve(second, "app/home", OWNER)
        self.assertFalse(self.store.check(self.ingest(3, {"home": {}}))["ok"])

    def test_a_new_screen_needs_approval(self):
        self.ingest(1, {"home": {}})
        second = self.ingest(2, {"home": {}, "added": {}})
        self.assertEqual(self.store.check(second)["unapproved"], ["app/added"])

    def test_an_agents_approval_is_recorded_but_does_not_pass_the_gate(self):
        self.ingest(1, {"home": {}})
        second = self.ingest(2, {"home": {"colour": RED}})
        self.assertFalse(self.store.approve(second, "app/home", AGENT)["counts"])
        self.assertFalse(self.store.approve(second, "app/home", {"name": "owner", "owner": False})["counts"])
        self.assertFalse(self.store.check(second)["ok"])

    def test_revoke(self):
        self.ingest(1, {"home": {}})
        second = self.ingest(2, {"home": {"colour": RED}})
        self.store.approve(second, "app/home", OWNER)
        with self.assertRaises(Problem):
            self.store.approve(second, "app/home", AGENT, revoke=True)
        self.store.approve(second, "app/home", OWNER, revoke=True)
        self.assertFalse(self.store.check(second)["ok"])


class Removal(Case):
    """Finding 3: a screen that goes is a failure until someone accepts that it went."""

    def test_a_removed_screen_fails_the_gate_in_every_later_build_until_accepted(self):
        self.ingest(1, {"home": {}, "sheet": {}})
        second = self.ingest(2, {"home": {}})
        third = self.ingest(3, {"home": {}})  # the build before this one does not have it either
        for build in (second, third):
            result = self.store.check(build)
            self.assertEqual((result["ok"], result["removed"], result["unapproved"]),
                             (False, ["app/sheet"], ["app/sheet"]))
        self.assertFalse(self.store.check(third, allow_missing=True)["ok"])
        self.assertFalse(self.store.approve(second, "app/sheet", AGENT)["counts"])
        self.assertFalse(self.store.check(third)["ok"])
        self.store.approve(second, "app/sheet", OWNER)
        self.assertTrue(self.store.check(second)["ok"])
        self.assertTrue(self.store.check(third)["ok"])
        self.assertNotIn("app/sheet", self.rows(third))

    def test_a_screen_that_returns_after_its_removal_was_accepted_needs_approval(self):
        self.ingest(1, {"home": {}, "sheet": {}})
        self.store.approve(self.ingest(2, {"home": {}}), "app/sheet", OWNER)
        self.assertEqual(self.store.check(self.ingest(3, {"home": {}, "sheet": {}}))["unapproved"], ["app/sheet"])

    def test_a_screen_added_later_does_not_haunt_earlier_builds(self):
        first = self.ingest(1, {"home": {}})
        self.ingest(2, {"home": {}, "added": {}})
        self.assertEqual(sorted(self.rows(first)), ["app/home"])

    def test_a_store_from_before_screens_were_remembered_starts_at_its_newest_build(self):
        self.ingest(1, {"home": {}, "long-gone": {}})
        self.ingest(2, {"home": {}, "sheet": {}})
        os.remove(self.store.path("known.json"))
        self.assertEqual(self.store.check(self.ingest(3, {"home": {}}))["removed"], ["app/sheet"])

    def test_a_renamed_screen_keeps_its_history(self):
        first = self.ingest(1, {"home": {}, "old-name": {}})
        self.store.add_comment({"build": first, "screen": "app/old-name", "theme": "light",
                                "x": 1, "y": 1, "text": "t"}, OWNER)
        second = self.ingest(2, {"home": {}, "old-name": {"colour": RED}})
        self.store.approve(second, "app/old-name", OWNER)
        third = self.ingest(3, {"home": {}, "new-name": {"colour": RED, "formerly": ["app/old-name"]}})
        self.assertEqual({k: v["status"] for k, v in self.rows(third).items()},
                         {"app/home": "unchanged", "app/new-name": "unchanged"})
        self.assertTrue(self.store.check(third)["ok"])
        self.assertTrue(self.store.check(first)["ok"])
        self.assertEqual([c["screen"] for c in self.store.comments(third)["comments"]], ["app/new-name"])
        self.assertIn("at", self.store.comments(third)["comments"][0])


class Markup(Case):
    """Finding 7: the manifest's state goes into the page, so it is a name and nothing else."""

    def test_a_state_that_is_markup_is_refused(self):
        with self.assertRaises(Problem):
            self.ingest(1, {"home": {"state": '"><form action=//evil>'}})

    def test_the_page_escapes_it_all_the_same(self):
        for name in ("app.js", "extra.js"):
            with open(os.path.join(os.path.dirname(__file__), "..", "web", name)) as f:
                self.assertNotRegex(f.read(), r'(data-st(ate)?|value)="\$\{(S\.state|[gs]\.state|st)\}')


class Order(Case):
    def test_the_configured_order_is_the_pages_order(self):
        self.store.config["clients"] = ["zulu", "app"]
        build = self.ingest(1, {"home": {}})
        self.ingest(1, {"home": {}}, client="alpha")
        self.assertEqual(self.store.clients(), ["zulu", "app", "alpha"])
        self.assertEqual(list(self.store.view(build)["clients"]), ["app", "alpha"])


class Coverage(Case):
    def test_missing_captures_and_absent_clients_fail_the_gate(self):
        self.ingest(1, {"home": {}}, declared=["home", "settings"])
        self.ingest(2, {"page": {}}, client="web")
        build = self.store.build("0000001")["id"]
        result = self.store.check(build)
        self.assertEqual((result["ok"], result["missing"], result["absentClients"]),
                         (False, ["app/settings"], ["web"]))
        self.assertTrue(self.store.check(build, allow_missing=True)["ok"])

    def test_an_expected_client_that_never_reported_shows(self):
        self.store.config["clients"] = ["app", "cli"]
        build = self.ingest(1, {"home": {}})
        self.assertEqual(self.store.view(build)["absent"], ["cli"])
        self.assertFalse(self.store.check(build)["ok"])
        self.assertFalse(self.store.check(build, clients=["nosuch"])["ok"])


class Http(Case):
    def setUp(self):
        super().setUp()
        self.build = self.ingest(1, {"home": {}})
        with open(self.store.path("auth.json"), "w") as f:
            json.dump({"secret": {"name": "owner", "owner": True}, "s2": {"name": "teammate"}}, f)
        self.server = make_server(self.store, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def call(self, path, body=None, headers=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.url + path, data, method=method,
                                         headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=10) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def post(self, author=None, token=None, **headers):
        body = {"build": self.build, "screen": "app/home", "theme": "light", "x": 1, "y": 1, "text": "t"}
        if author:
            body["author"] = author
        if token:
            headers["Authorization"] = f"Bearer {token}"
        code, raw = self.call("/api/comments", body, headers)
        return code, json.loads(raw)

    def test_every_comment_has_an_author_and_only_the_token_makes_an_owner(self):
        self.assertEqual(self.post()[0], 401)
        self.assertEqual(self.post(author="owner")[0], 401)
        self.assertEqual(self.post(author="teammate")[0], 401)
        self.assertEqual(self.post(token="wrong")[0], 401)
        self.assertEqual([self.post(author="agent-1")[1][k] for k in ("author", "owner")], ["agent-1", False])
        self.assertEqual(self.post(token="s2")[1]["author"], "teammate")
        self.assertTrue(self.post(token="secret")[1]["owner"])

    def test_other_sites_cannot_write_or_rebind(self):
        self.assertEqual(self.call("/api/builds", headers={"Host": "evil.example"})[0], 421)
        self.assertEqual(self.post(author="a", **{"Content-Type": "text/plain"})[0], 415)

    def test_files_stay_inside_their_folders(self):
        self.assertEqual(self.call(f"/b/{self.build}/app/home-light.png")[0], 200)
        for path in ("/b/../../auth.json", f"/b/{self.build}/../../../auth.json", "/b/%2e%2e/%2e%2e/auth.json", f"/b/{self.build}/app/%2e%2e/%2e%2e/%2e%2e/auth.json",
                     f"/b/{self.build}/app/%2e%2e/%2e%2e/%2e%2e/%2e%2e/auth.json", "/diff/%2e%2e%2fauth.json",
                     "/crops/..%2fauth.json", "/..%2fdata%2fauth.json", "/auth.json"):
            with self.subTest(path):
                self.assertEqual(self.call(path)[0], 404)

    def test_an_approval_covers_the_theme_it_names(self):
        url = f"/api/builds/{self.build}/approvals"
        header = {"Authorization": "Bearer secret"}
        self.assertEqual(self.call(url, {"screen": "app/home"}, header)[0], 400)
        self.assertEqual(self.call(url, {"screen": "app/home", "theme": "light"}, header)[0], 200)
        self.assertEqual({a["theme"] for a in self.store.approvals()}, {"light"})

    def test_only_those_concerned_resolve_a_comment(self):
        comment = self.post(token="secret")[1]
        def resolve(author):
            return self.call(f"/api/comments/{comment['id']}", {"resolved": True, "author": author}, method="PATCH")[0]
        self.assertEqual(resolve("passer-by"), 403)
        self.assertEqual(resolve(comment["ownerTag"]), 200)

    def test_writers_without_a_token_share_a_limit(self):
        with mock.patch.object(storage, "MAX_OPEN", 2), mock.patch.object(storage, "MAX_REPLIES", 1), \
                mock.patch.object(storage, "MAX_UNCOUNTED", 1):
            first = self.post(author="a")[1]
            self.assertEqual([self.post(author=n)[0] for n in ("b", "c")], [201, 429])
            self.assertEqual(self.post(token="secret")[0], 201)
            reply = lambda n: self.call(f"/api/comments/{first['id']}/replies", {"text": "t", "author": n})[0]
            self.assertEqual([reply("a"), reply("d")], [201, 429])
            approve = lambda n: self.call(f"/api/builds/{self.build}/approvals",
                                          {"screen": "app/home", "theme": "light", "author": n})[0]
            self.assertEqual([approve("a"), approve("e")], [200, 429])

    def test_a_listed_approver_counts_only_with_its_token(self):
        self.store.config["approvers"].append("alice")
        url = f"/api/builds/{self.build}/approvals"
        code, raw = self.call(url, {"screen": "app/home", "theme": "light", "author": "alice"})
        self.assertEqual((code, json.loads(raw)["counts"]), (200, False))

    def test_a_silent_sender_is_dropped(self):
        self.assertEqual(self.server.RequestHandlerClass.timeout, 30)

    def test_the_gate_and_the_export_over_http(self):
        self.assertTrue(json.loads(self.call(f"/api/builds/{self.build}/check")[1])["ok"])
        self.assertIn(b"# Review comments for lane-a", self.call("/api/export?owner=lane-a")[1])

    def test_a_wildcard_address_is_refused(self):
        with self.assertRaises(SystemExit):
            make_server(self.store, "0.0.0.0", 0)


if __name__ == "__main__":
    unittest.main()
