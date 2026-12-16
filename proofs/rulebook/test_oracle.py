"""The rule book's own checks. Run: python3 -m unittest proofs.rulebook.test_oracle"""
import unittest

from . import model as m
from . import oracle


class Settled(unittest.TestCase):
    def test_an_observation_waits_for_a_signed_name_to_reach_a_viewer(self):
        # c was renamed; b still lists the old name. Links already agree.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("owned_join", {"d": "b"}), ("code_join", {"d": "c"}), ("rename", {"d": "c"})]:
            s = m.apply(s, name, args)
        want = m.expect(s)
        l3 = dict(want["l3"])
        stale = {"a": {"c": "dev-c-r1"}, "b": {"c": "dev-c"}}
        self.assertFalse(oracle.settled(want, l3, stale), "b still lists c by its old name")
        fresh = {"a": {"c": "dev-c-r1"}, "b": {"c": "dev-c-r1"}}
        self.assertTrue(oracle.settled(want, l3, fresh))


class EveryRuleIsDriven(unittest.TestCase):
    def test_every_model_rule_has_a_real_driver(self):
        """A rule the model has and the driver cannot do is a decision nothing
        checks against the product. (Fixed journeys cover only some rules; the
        rest run in the random sequences. See F54.)"""
        from . import real

        undriven = [r for r in m.RULES if not hasattr(real.LocalMesh, f"do_{r}")]
        self.assertEqual(undriven, [], "rules real.py never handles")


if __name__ == "__main__":
    unittest.main()
