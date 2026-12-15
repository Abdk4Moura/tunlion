import importlib.util
import os
import unittest

spec = importlib.util.spec_from_file_location("guard", os.path.join(os.path.dirname(__file__), "check-one-interface.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def hits(src, rel="popover/src/x.rs"):
    lines = guard.strip_gated(src)
    out = set()
    for l in lines:
        for name, rx in guard.PATTERNS:
            if guard.re.search(rx, l):
                out.add(name)
    return out


class Guard(unittest.TestCase):
    def test_each_second_source_pattern_is_caught(self):
        self.assertIn("liveness-from-time", hits("let t = d.last_seen;"))
        self.assertIn("status-words", hits('format!("online · {}", r)'))
        self.assertIn("status-words", hits('format!("offline · last seen {}", a)'))
        self.assertIn("tier-logic", hits('match d.tier.as_str() { "FLEET" => 1, _ => 0 }'))
        self.assertIn("key-names", hits("plain_keys(&name)"))
        self.assertIn("local-permission", hits("devs.iter().filter(|d| d.caps.iter().any(|x| x == c))"))
        self.assertIn("device-list", hits("devs.sort_by(|a, b| a.name.cmp(&b.name));"))
        self.assertIn("ceremony-steps", hits("let c = pendingOwnerConsent;"))

    def test_the_cores_words_rendered_as_given_are_not_flagged(self):
        self.assertEqual(hits("ui.set_status(d.view.status_line.clone());"), set())
        self.assertEqual(hits("let mine = d.view.mine;"), set())

    def test_test_and_render_only_code_is_not_scanned(self):
        src = '#[cfg(test)]\nmod tests {\n    fn t() { let x = "online · direct"; }\n}\nfn ok() {}\n'
        self.assertEqual(hits(src), set())
        src = '#[cfg(feature = "renders")]\npub fn live() { d.tier.clone(); }\n'
        self.assertEqual(hits(src), set())

    def test_the_tree_is_within_its_allowance(self):
        self.assertEqual(guard.main(), 0)


if __name__ == "__main__":
    unittest.main()
