"""The scanner's per-function allow: `path::fn` allows the hits inside that
function of that file and nothing else in the file."""
import unittest

from . import mapping_check as mc

SRC = """
fn lifecycle(t: &T) -> bool { t.is_dead() }

fn other(t: &T) -> bool {
    let x = 1;
    t.is_dead()
}
"""


class FnAllow(unittest.TestCase):
    def pos(self, nth):
        i = -1
        for _ in range(nth):
            i = SRC.index("is_dead", i + 1)
        return i

    def test_the_enclosing_function_is_the_nearest_signature_above(self):
        self.assertEqual(mc.enclosing_fn(SRC, self.pos(1)), "lifecycle")
        self.assertEqual(mc.enclosing_fn(SRC, self.pos(2)), "other")

    def test_a_named_function_is_allowed_and_a_sibling_is_not(self):
        rule = {"allow": ["a/b.rs::lifecycle"]}
        self.assertTrue(mc._fn_allowed(rule, "a/b.rs", SRC, self.pos(1)))
        self.assertFalse(mc._fn_allowed(rule, "a/b.rs", SRC, self.pos(2)))
        self.assertFalse(mc._fn_allowed(rule, "a/c.rs", SRC, self.pos(1)), "another file is not allowed")


if __name__ == "__main__":
    unittest.main()
