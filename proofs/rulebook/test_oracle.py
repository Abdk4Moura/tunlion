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


class LoginAccounts(unittest.TestCase):
    """The journeys of the login-account design, on the model. The real
    two-account run needs a root daemon (the CI gate `login-accounts-gates.sh`
    runs it); build-1 has no root, so the real mesh driver cannot."""

    LEND = ["builder", "root"]

    def ask(self, covers, owner_device, requested=None, lent=None):
        return m.login_account("root", True, lent or self.LEND, covers, owner_device, requested)

    def test_the_owners_device_shells_in_as_the_lent_non_default_account(self):
        # The default is builder (never implicit root); the owner's device
        # holding a named grant lands as root only by naming it.
        self.assertEqual(self.ask([["builder"]], True), ("ok", "builder"))
        self.assertEqual(self.ask([["builder", "root"]], True, "root"), ("ok", "root"))
        self.assertEqual(self.ask(["*"], True, "builder"), ("ok", "builder"))

    def test_a_grantee_is_refused_root_with_the_lock_named(self):
        self.assertEqual(self.ask([None], False, "root"), ("not-covered", "root"))
        self.assertEqual(self.ask([["builder"]], False, "root"), ("not-covered", "root"))
        self.assertEqual(self.ask([["builder"]], False, "alice", ["builder"]), ("not-lent", "alice"))

    def test_a_wildcard_never_matches_root_and_is_only_for_owner_devices(self):
        self.assertEqual(self.ask(["*"], True, "root"), ("not-covered", "root"))
        self.assertEqual(self.ask(["*"], False, "builder"), ("not-covered", "builder"))

    def test_a_non_root_daemon_lends_only_itself(self):
        self.assertEqual(m.login_account("builder", False, ["builder", "root"], [None], False, "root"), ("not-lent", "root"))
        self.assertEqual(m.login_account("builder", False, [], [None], False), ("ok", "builder"))

    def test_an_option_shaped_name_is_not_a_name(self):
        self.assertEqual(self.ask([["builder"]], True, "-p")[0], "not-a-name")


if __name__ == "__main__":
    unittest.main()
