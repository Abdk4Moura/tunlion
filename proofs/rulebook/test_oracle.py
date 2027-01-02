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


class CutOff(unittest.TestCase):
    """A partition cuts a device off from every other; only the signaling
    server stays reachable, and it carries no access objects."""

    def joined_while_c_was_cut_off(self):
        # mesh-matrix fuzz (root, 1) seq 4, as shrunk.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "c"}), ("partition", {"d": "c"}),
                           ("offline", {"d": "a"}), ("online", {"d": "a"}), ("owned_join", {"d": "b"})]:
            s = m.apply(s, name, args)
        return s

    def test_a_device_refuses_a_grant_to_one_it_has_never_heard_of(self):
        # mesh-matrix fuzz (user, 1) seed 1159, as shrunk: c, cut off before b
        # joined, is asked to grant b a shell. c's store holds no enrolment of
        # b, so c refuses: "neither a member of your mesh nor paired with this
        # device". Once they have met it may.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("owned_join", {"d": "c"}), ("partition", {"d": "c"}),
                           ("owned_join", {"d": "b"})]:
            s = m.apply(s, name, args)
        self.assertNotIn(("grant", {"a": "b", "b": "c"}), m.enabled(s))
        with self.assertRaises(m.Refused):
            m.apply(s, "grant", {"a": "b", "b": "c"})
        self.assertIn(("grant", {"a": "b", "b": "c"}), m.enabled(m.apply(s, "heal", {})))

    def test_a_device_cut_off_while_another_joined_neither_lists_nor_names_it(self):
        want = m.expect(self.joined_while_c_was_cut_off())
        self.assertFalse(want["listing"]["c>b"], "b's enrolment has no live link to reach c by")
        self.assertTrue(want["listing"]["b>c"], "b's store came from a, which holds c's enrolment")
        self.assertFalse(want["dns"]["b>c"], "b has never had a link to c, so it remembers no name for it")
        self.assertFalse(want["dns"]["c>b"])
        self.assertTrue(want["dns"]["a>c"], "a remembers c from before the partition")

    def test_the_heal_carries_the_enrolment_and_the_names(self):
        want = m.expect(m.apply(self.joined_while_c_was_cut_off(), "heal", {}))
        self.assertTrue(want["listing"]["c>b"])
        self.assertTrue(want["dns"]["b>c"])
        self.assertTrue(want["dns"]["c>b"])

    def test_a_reset_device_is_known_to_no_one_and_has_met_no_one(self):
        s = self.joined_while_c_was_cut_off()
        s = m.apply(m.apply(s, "heal", {}), "reset_device", {"d": "c"})
        self.assertFalse(any("c" in k for k in s.knows))
        self.assertFalse(any("c" in p for p in s.met))


class RemovedWhileCutOff(unittest.TestCase):
    """mesh-matrix fuzz (root, 1), seed 1275: the only other owner-key device
    removes a while it is cut off. The removal is its own until a live link
    carries it; the netns run showed exactly this, and the heal converging."""

    def removed(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "c"}), ("group_join", {"d": "b"}), ("owned_join", {"d": "a"}),
                           ("partition", {"d": "c"}), ("remove", {"d": "a"})]:
            s = m.apply(s, name, args)
        return s

    def test_the_removal_stays_with_the_remover_while_it_is_cut_off(self):
        want = m.expect(self.removed())
        self.assertTrue(want["listing"]["b>a"], "b has not heard")
        self.assertFalse(want["listing"]["c>a"], "the remover has")
        self.assertTrue(want["dns"]["a>c"], "a has not heard either: it still serves the names it remembers")
        self.assertEqual(want["members"], ["a", "b", "c"], "b's listing still counts a")

    def test_the_heal_carries_the_removal_and_tells_the_removed_device(self):
        s = m.apply(self.removed(), "heal", {})
        want = m.expect(s)
        self.assertFalse(want["listing"]["b>a"])
        self.assertEqual(want["members"], ["b", "c"])
        self.assertIn(("a", ("out", "a")), s.knows, "a is told when c refuses its link")
        self.assertFalse(any(k.startswith("a>") for k in want["dns"] if want["dns"][k]), "a serves no name")


class RenamedWhileCutOff(unittest.TestCase):
    def test_a_name_signed_while_cut_off_reaches_a_viewer_only_over_a_link(self):
        # mesh-matrix fuzz (user, 1): the only owner-key device renames itself
        # while it is cut off; c keeps the name it holds until the heal.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "b"}), ("owned_join", {"d": "c"}), ("grant", {"a": "c", "b": "b"}),
                           ("partition", {"d": "b"}), ("rename", {"d": "b"})]:
            s = m.apply(s, name, args)
        self.assertEqual(m.expect(s)["names"]["c"]["b"], "dev-b")
        self.assertEqual(m.expect(m.apply(s, "heal", {}))["names"]["c"]["b"], "dev-b-r1")

    def test_a_reset_device_leaves_no_fact_about_it(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "b"}), ("code_join", {"d": "c"}),
                           ("remove", {"d": "c"}), ("reset_device", {"d": "c"}), ("code_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertTrue(m.expect(s)["listing"]["a>c"], "the new c is listed: the old removal was about the old key")


class SeedsOfPr1336(unittest.TestCase):
    def run_(self, seq):
        s = m.initial(["a", "b", "c"])
        for name, args in seq:
            s = m.apply(s, name, args)
        return m.expect(s)

    def test_a_removed_group_member_that_has_not_heard_still_has_no_names(self):
        # fuzz (root, 1) seed 1110: a group member serves no names, removed or not.
        want = self.run_([("setup", {"d": "b"}), ("group_join", {"d": "a"}), ("partition", {"d": "b"}), ("remove", {"d": "a"})])
        self.assertFalse(want["dns"]["a>b"])

    def test_a_send_to_a_reset_devices_name_finds_its_earlier_self_offline(self):
        # fuzz (root, 1) seed 1110: the name still names the earlier member.
        want = self.run_([("setup", {"d": "c"}), ("code_join", {"d": "b"}), ("reset_device", {"d": "b"})])
        self.assertEqual(want["send"]["c>b"], "offline")


class GroupViewerOfOwnerDevices(unittest.TestCase):
    def test_a_group_member_lists_an_owner_device_once_it_has_had_a_link_to_it(self):
        # fuzz (root, 2) seed 2844: c joined by group key while b was cut off.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "b"}), ("partition", {"d": "b"}), ("group_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertFalse(m.expect(s)["listing"]["c>b"])
        self.assertTrue(m.expect(s)["listing"]["c>a"])
        self.assertTrue(m.expect(m.apply(s, "heal", {}))["listing"]["c>b"])


class HeldNames(unittest.TestCase):
    """The names earlier incarnations hold (fresh-mesh ebfc61f0 fuzz)."""

    def run_(self, seq):
        s = m.initial(["a", "b", "c"])
        for name, args in seq:
            s = m.apply(s, name, args)
        return m.expect(s)

    def test_a_later_reset_of_a_group_member_does_not_release_an_earlier_held_name(self):
        # (root, 1): the first c, an owner-key device never removed, still holds dev-c.
        want = self.run_([("setup", {"d": "c"}), ("code_join", {"d": "a"}), ("owner_add", {"d": "a"}),
                          ("reset_device", {"d": "c"}), ("group_join", {"d": "c"}), ("reset_device", {"d": "c"}),
                          ("owned_join", {"d": "c"})])
        self.assertEqual(want["names"]["a"]["c"], "dev-c" + m.NAME_SUFFIX)

    def test_an_earlier_self_holds_the_name_it_was_renamed_to(self):
        # (user, 2): the earlier b holds dev-b-r1, so the new dev-b clashes with nothing.
        want = self.run_([("setup", {"d": "c"}), ("code_join", {"d": "b"}), ("partition", {"d": "c"}),
                          ("rename", {"d": "b"}), ("heal", {}), ("reset_device", {"d": "b"}),
                          ("owned_join", {"d": "b"})])
        self.assertEqual(want["names"]["c"]["b"], "dev-b")


class JoinSettle(unittest.TestCase):
    def test_a_join_listed_later_than_the_bound_is_a_divergence(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "b"}), ("group_join", {"d": "a"}), ("group_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        bad = oracle.compare(s, {"join_listing_after": 21.3})
        self.assertEqual([b["what"] for b in bad], ["settle join listing"])
        self.assertEqual(bad[0]["decision"], "link_sync")
        self.assertEqual(oracle.compare(s, {"join_listing_after": 0.4}), [])


class Histories(unittest.TestCase):
    """Starting states the fresh-mesh journeys do not make: a delegated record."""

    def delegated(self):
        # The record a legacy invitation file left: no rule of the build under
        # test makes it, so the state starts from it.
        from dataclasses import replace
        s = m.apply(m.initial(["a", "b", "c"]), "setup", {"d": "a"})
        return m.spread(s.with_dev("b", replace(s.d("b"), hist=m.DELEGATED, name=m.host_name("b"), inviter="a")))

    def test_a_delegated_device_is_no_member_and_keeps_only_its_own_grant(self):
        want = m.expect(self.delegated())
        self.assertEqual(want["members"], ["a"], "not a member, not one of the owner's devices")
        self.assertFalse(want["listing"]["a>b"])
        self.assertFalse(want["l3"]["a>b"], "no overlay route for a non-member")
        self.assertEqual(want["send"]["a>b"], "ok", "its transfer grant still works")
        self.assertEqual(want["exec"]["a>b"], "not-granted", "transfer only: no exec, refused with its reason")
        self.assertEqual(want["exec"]["b>a"], "not-granted")

    def test_the_owner_is_offered_what_the_core_offers_and_no_more(self):
        s = self.delegated()
        self.assertEqual(m.expect(s)["owner_actions"], {"b": ["remove"]})
        self.assertIn(("remove", {"d": "b"}), m.enabled(s))
        for action in ("rename", "owner_add"):
            if action in m.RULES:
                with self.assertRaises(m.Refused):
                    m.apply(s, action, {"d": "b"})
        with self.assertRaises(m.Refused):
            m.apply(s, "grant", {"a": "a", "b": "b"})
        self.assertEqual(m.expect(m.apply(s, "remove", {"d": "b"}))["exec"]["a>b"], "revoked")

    def test_a_device_outside_the_mesh_does_not_know_a_removed_peer(self):
        # mesh-matrix fuzz (root, 1) seq 4 step 5: setup b, code_join c, remove c,
        # exec a>c. `a` never joined: it holds no record of c, so its exec says
        # "not-member", not "revoked".
        s = m.apply(m.apply(m.initial(["a", "b", "c"]), "setup", {"d": "b"}), "code_join", {"d": "c"})
        s = m.apply(s, "remove", {"d": "c"})
        self.assertEqual(m.expect(s)["exec"]["a>c"], "not-member")
        self.assertEqual(m.expect(s)["exec"]["b>c"], "revoked", "the owner that cut it knows it is removed")

    def test_a_reset_group_member_leaves_no_name_behind(self):
        # mesh-matrix fuzz (root, 1) step 5: setup a, group_join c, reset_device c,
        # owned_join c. The group member's earlier self never held a signed name,
        # so the replacement is listed by its plain name, not `name-<key>`.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("group_join", {"d": "c"}), ("reset_device", {"d": "c"}), ("owned_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertEqual(m.expect(s)["names"]["a"]["c"], "dev-c")

    def test_a_removed_then_reset_member_leaves_no_name_behind(self):
        # mesh-matrix fuzz (user, 1) on c2d75906: the owner removed b before it
        # was reset, so its earlier self holds no name (a removed device's name
        # is released) and the rejoined b is listed by its plain name.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("group_join", {"d": "b"}), ("remove", {"d": "b"}),
                           ("reset_device", {"d": "b"}), ("code_join", {"d": "b"})]:
            s = m.apply(s, name, args)
        self.assertEqual(m.expect(s)["names"]["a"]["b"], "dev-b")

    def test_a_reset_named_member_still_leaves_its_name_behind(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "c"}), ("reset_device", {"d": "c"}), ("owned_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertEqual(m.expect(s)["names"]["a"]["c"], "dev-c" + m.NAME_SUFFIX)

    def test_the_oracle_flags_an_owner_action_the_core_does_not_offer(self):
        bad = oracle.compare(self.delegated(), {"owner_actions": {"b": ["remove", "rename"]}})
        self.assertEqual([b["what"] for b in bad], ["owner_actions b"])


class OneMembership(unittest.TestCase):
    """Two membership answers in one daemon: the listing says member, the daemon
    meets the same device as another owner's and ignores its l3-announce."""

    def setUp(self):
        s = m.initial(["a", "b"])
        self.s = m.apply(m.apply(s, "setup", {"d": "a"}), "owned_join", {"d": "b"})

    def test_agreement_is_silent(self):
        want = m.expect(self.s)
        obs = {"listing": dict(want["listing"]), "notice": {"a>b": False}, "ignored": {"a>b": False}}
        self.assertEqual(oracle.compare(self.s, obs), [])

    def test_a_listed_member_met_as_another_owners_device_is_a_divergence(self):
        bad = oracle.compare(self.s, {"listing": {"a>b": True}, "notice": {"a>b": True}})
        self.assertEqual([b["what"] for b in bad], ["notice a>b"])
        self.assertEqual(bad[0]["decision"], "membership")

    def test_an_ignored_announce_from_a_member_is_a_divergence(self):
        bad = oracle.compare(self.s, {"ignored": {"b>a": True}})
        self.assertEqual([b["what"] for b in bad], ["ignored b>a"])

    def test_a_member_the_listing_leaves_out_is_a_divergence(self):
        bad = oracle.compare(self.s, {"listing": {"a>b": False}})
        self.assertEqual([b["what"] for b in bad], ["listing a>b"])


class NoStaleUpNoStaleDown(unittest.TestCase):
    """devices, reach and a real exec are three views of one link."""

    def test_three_agreeing_views_are_silent(self):
        self.assertEqual(oracle.views_disagree({"a>b": {"devices": True, "reach": True, "exec": True},
                                                "b>a": {"devices": False, "reach": False, "exec": False}}), [])

    def test_exec_works_while_devices_says_offline(self):
        bad = oracle.views_disagree({"a>b": {"devices": False, "reach": False, "exec": True}})
        self.assertEqual([b["what"] for b in bad], ["views a>b"])

    def test_devices_says_up_while_nothing_reaches(self):
        bad = oracle.views_disagree({"a>b": {"devices": True, "reach": False, "exec": False}})
        self.assertEqual(len(bad), 1)

    def test_compare_carries_the_views(self):
        s = m.apply(m.initial(["a", "b"]), "setup", {"d": "a"})
        bad = oracle.compare(s, {"views": {"a>b": {"devices": False, "reach": False, "exec": True}}})
        self.assertEqual(bad[0]["decision"], "link_online")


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


class EveryActionIsDrivable(unittest.TestCase):
    """The real drivers take the arguments the journeys give them. A fixed
    journey that the real mesh cannot even start (a `do_<action>(label)` for
    an action `{"d": "b"}`) is a harness defect, found only in CI otherwise."""

    def test_each_journey_step_binds_to_its_real_driver(self):
        import inspect
        from proofs.rulebook import journeys, real
        steps = []
        for name, (labels, actions) in journeys.JOURNEYS.items():
            steps += [(name, a) for a in actions]
        bad = []
        for name, (act, args) in steps:
            fn = getattr(real.LocalMesh, "do_" + act, None)
            if fn is None:
                bad.append(f"{name}: no do_{act}")
                continue
            try:
                inspect.signature(fn).bind(None, {}, **args)
            except TypeError as e:
                bad.append(f"{name}: do_{act}{args}: {e}")
        self.assertEqual(sorted(set(bad)), [])


if __name__ == "__main__":
    unittest.main()


class ToldOfRemoval(unittest.TestCase):
    def test_a_member_cut_off_from_the_remover_is_told_when_it_returns(self):
        # The fuzz minimal (user, 1, seq 9): setup c, group_join a,
        # partition c, remove a. c removes a while cut off from it: a is
        # online but no link from c reaches it, so it cannot hear now.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "c"}), ("group_join", {"d": "a"})]:
            s = m.apply(s, name, args)
        self.assertTrue(m.told_of_removal(s, "c", "a"), "online and linked: told now")
        cut = m.apply(s, "partition", {"d": "c"})
        self.assertFalse(m.told_of_removal(cut, "c", "a"), "cut off from c: told when it returns")
        offline = m.apply(s, "offline", {"d": "a"})
        self.assertFalse(m.told_of_removal(offline, "c", "a"), "offline: told when it returns")


class OwnerCredentials(unittest.TestCase):
    """`owner list` shows `credentials: N/M live`. The model had no credential
    state, so "a removed or reset device's credential stays listed" could be
    neither confirmed nor refuted: a real run showed `remove` cuts the
    credential held on the device, and a `reset` leaves it live until that
    removal (the reset says so on its own screen)."""

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    BASE = [("setup", {"d": "c"}), ("code_join", {"d": "a"}), ("owner_add", {"d": "a"})]

    def test_every_owner_key_device_and_the_phrase_is_a_live_credential(self):
        want = m.expect(self.run_(*self.BASE))
        self.assertEqual(want["creds"], {"a": "3/3", "c": "3/3"}, "the phrase, c's and a's")

    def test_a_code_joined_device_holds_no_credential(self):
        want = m.expect(self.run_(("setup", {"d": "c"}), ("code_join", {"d": "a"})))
        self.assertEqual(want["creds"], {"c": "2/2"})

    def test_removing_the_device_cuts_its_credential_and_the_total_keeps_it(self):
        want = m.expect(self.run_(*self.BASE, ("remove", {"d": "a"})))
        self.assertEqual(want["creds"], {"c": "2/3"})

    def test_a_reset_owner_device_leaves_its_credential_live_until_it_is_removed(self):
        s = self.run_(*self.BASE, ("reset_device", {"d": "a"}))
        self.assertEqual(m.expect(s)["creds"], {"c": "3/3"}, "reset is not a removal")
        self.assertIn(("remove_ghost", {"d": "a"}), m.enabled(s))
        after = m.apply(s, "remove_ghost", {"d": "a"})
        self.assertEqual(m.expect(after)["creds"], {"c": "2/3"})
        self.assertNotIn(("remove_ghost", {"d": "a"}), m.enabled(after), "nothing left to remove")

    def test_a_reset_device_that_held_no_credential_leaves_nothing_to_remove(self):
        s = self.run_(("setup", {"d": "c"}), ("code_join", {"d": "a"}), ("reset_device", {"d": "a"}))
        self.assertNotIn(("remove_ghost", {"d": "a"}), m.enabled(s))
        self.assertEqual(m.expect(s)["creds"], {"c": "2/2"})

    def test_a_partition_or_an_offline_member_leaves_the_count_unobservable(self):
        self.assertEqual(m.expect(self.run_(*self.BASE, ("partition", {"d": "a"})))["creds"], {})
        self.assertEqual(m.expect(self.run_(*self.BASE, ("offline", {"d": "a"})))["creds"], {})

    def test_the_count_is_compared_per_viewer(self):
        s = self.run_(*self.BASE)
        bad = oracle.compare(s, {"creds": {"a": "3/3", "c": "2/3"}})
        self.assertEqual([b["what"] for b in bad], ["creds c"])

    def test_a_reset_says_the_credential_stays_listed_only_when_it_held_one(self):
        owner = self.run_(*self.BASE, ("reset_device", {"d": "a"}))
        self.assertTrue(m.expect(owner)["reset_says"]["a"])
        member = self.run_(("setup", {"d": "c"}), ("code_join", {"d": "a"}), ("reset_device", {"d": "a"}))
        self.assertFalse(m.expect(member)["reset_says"]["a"])
        bad = oracle.compare(owner, {"reset_says": {"a": False}})
        self.assertEqual([b["what"] for b in bad], ["reset_says a"])


class CredentialNoOtherStoreHolds(unittest.TestCase):
    """mesh-matrix fuzz, user lane, seed 2180 (8859366a), minimal: setup b,
    owned_join a, partition a, owner_add a, reset_device a, heal. The model
    expected b's `owner list` to say 3/3 live (the phrase, b's, and a's left
    live by the reset); the real mesh said 2/2. The model was wrong: a signed
    its cred_add while cut off, so a's store was the only one that held it,
    and the reset wiped that store (key and record both). `owner list` counts
    the credentials its own store holds (collect_credentials: every Genesis
    and CredAdd in it), and no link can ever carry a's: b never lists it,
    live or cut, and the owner has nothing to remove. The same holds for a
    removal: a credential only the removed device holds never reaches a
    store that refuses that device's links, so nothing lists it as cut."""

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    CUT = [("setup", {"d": "b"}), ("owned_join", {"d": "a"}), ("partition", {"d": "a"}), ("owner_add", {"d": "a"})]

    def test_a_reset_wipes_a_credential_no_other_store_holds(self):
        s = self.run_(*self.CUT, ("reset_device", {"d": "a"}), ("heal", {}))
        self.assertEqual(m.expect(s)["creds"], {"b": "2/2"}, "the phrase and b's")
        self.assertNotIn(("remove_ghost", {"d": "a"}), m.enabled(s), "no store lists a credential to remove")
        bad = oracle.compare(s, {"creds": {"b": "2/2"}})
        self.assertEqual(bad, [])

    def test_a_reset_leaves_a_credential_another_store_holds(self):
        s = self.run_(*self.CUT, ("heal", {}), ("reset_device", {"d": "a"}))
        self.assertEqual(m.expect(s)["creds"], {"b": "3/3"}, "b heard a's cred_add before the reset")
        self.assertIn(("remove_ghost", {"d": "a"}), m.enabled(s))

    def test_a_removal_cuts_no_credential_only_the_removed_device_holds(self):
        s = self.run_(*self.CUT, ("remove", {"d": "a"}), ("heal", {}))
        self.assertEqual(m.expect(s)["creds"], {"b": "2/2"}, "b never holds a's cred_add")
        heard = self.run_(*self.CUT, ("heal", {}), ("remove", {"d": "a"}))
        self.assertEqual(m.expect(heard)["creds"], {"b": "2/3"}, "b held it, so the removal cuts it")


class RenameUnderPartition(unittest.TestCase):
    """fuzz minimal: setup b, group_join c, partition c, rename b. The model
    said c shows b as dev-b-r1 at once; c is cut off from b, which signed the
    rename, so it cannot know until the heal. A viewer cut off from the signer
    keeps the old name, and the new one arrives with the heal."""

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    CUT = [("setup", {"d": "b"}), ("group_join", {"d": "c"}), ("partition", {"d": "c"}), ("rename", {"d": "b"})]

    def test_a_viewer_cut_off_from_the_signer_keeps_the_old_name(self):
        want = m.expect(self.run_(*self.CUT))
        self.assertEqual(want["names"]["c"]["b"], "dev-b")
        self.assertEqual(oracle.compare(self.run_(*self.CUT), {"names": {"c": {"b": "dev-b"}}}), [])

    def test_the_new_name_arrives_with_the_heal(self):
        healed = self.run_(*self.CUT, ("heal", {}))
        self.assertEqual(m.expect(healed)["names"]["c"]["b"], "dev-b-r1")
        bad = oracle.compare(healed, {"names": {"c": {"b": "dev-b"}}})
        self.assertEqual([b["what"] for b in bad], ["name c sees b"])

    def test_a_viewer_on_the_signers_side_hears_at_once(self):
        s = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "a"}), ("group_join", {"d": "c"}),
                      ("partition", {"d": "c"}), ("rename", {"d": "a"}))
        want = m.expect(s)
        self.assertEqual(want["names"]["b"]["a"], "dev-a-r1")
        self.assertEqual(want["names"]["c"]["a"], "dev-a")

    def test_two_renames_under_one_partition_keep_the_name_last_heard(self):
        s = self.run_(*self.CUT, ("rename", {"d": "b"}))
        self.assertEqual(m.expect(s)["names"]["c"]["b"], "dev-b")
        self.assertEqual(m.expect(m.apply(s, "heal", {}))["names"]["c"]["b"], "dev-b-r2")

    def test_the_driver_signs_on_the_device_the_model_names(self):
        from .real import LocalMesh
        s = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "a"}), ("owner_add", {"d": "a"}))
        mesh = LocalMesh.__new__(LocalMesh)
        mesh.devs = {l: type("D", (), {"label": l})() for l in s.labels}
        self.assertEqual(mesh.owner_of(s).label, m.signer(s))


class RemoveUnderPartition(unittest.TestCase):
    """fuzz (fresh-mesh 82796bbe, run 50472048751, root, 2): setup b,
    owned_join c, owned_join a, partition b, remove a. b signed the removal
    while cut off; the real run showed only b's store holds the Remove (a and c
    list each other as active members), so a and c still dial each other. A
    device cut off from the signer cannot know until the heal: it keeps
    counting the removed device a member, and the cut reaches it with the heal."""

    CUT = [("setup", {"d": "b"}), ("owned_join", {"d": "c"}), ("owned_join", {"d": "a"}),
           ("partition", {"d": "b"}), ("remove", {"d": "a"})]

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    def test_the_far_side_keeps_dialing_the_removed_device_until_the_heal(self):
        want = m.expect(self.run_(*self.CUT))
        self.assertTrue(want["l3"]["a>c"])
        self.assertTrue(want["l3"]["c>a"])
        self.assertTrue(want["listing"]["c>a"])
        self.assertTrue(want["dns"]["a>b"], "a has not heard: it still resolves the names it holds")
        self.assertIn("a", want["members"], "c still lists it")
        self.assertEqual(want["exec"]["b>a"], "revoked", "b, the signer, knows")

    def test_the_cut_reaches_everyone_with_the_heal(self):
        want = m.expect(self.run_(*self.CUT, ("heal", {})))
        self.assertFalse(want["l3"]["a>c"])
        self.assertFalse(want["l3"]["c>a"])
        self.assertFalse(want["listing"]["c>a"])
        self.assertNotIn("a", want["members"])
        self.assertEqual(want["exec"]["c>a"], "revoked")
        self.assertEqual(want["exec"]["a>c"], "revoked")

    def test_a_grant_to_the_removed_device_holds_on_the_far_side_until_the_heal(self):
        steps = self.CUT[:3] + [("grant", {"a": "a", "b": "c"})] + self.CUT[3:]
        self.assertEqual(m.expect(self.run_(*steps))["exec"]["a>c"], "ok", "c has not heard: a's grant still holds")
        self.assertEqual(m.expect(self.run_(*steps, ("heal", {})))["exec"]["a>c"], "revoked")

    def test_a_removal_on_the_signers_side_is_heard_at_once(self):
        s = self.run_(("setup", {"d": "b"}), ("owned_join", {"d": "c"}), ("owned_join", {"d": "a"}),
                      ("partition", {"d": "c"}), ("remove", {"d": "a"}))
        want = m.expect(s)
        self.assertEqual(want["exec"]["b>a"], "revoked")
        self.assertFalse(want["listing"]["b>a"])
        self.assertTrue(want["listing"]["c>a"], "c, cut off from b, has not heard")
        self.assertEqual(want["exec"]["a>b"], "revoked", "a was told: it is linked to b")


class RemovedViewerListing(unittest.TestCase):
    def test_every_removed_device_that_knows_it_reports_an_empty_listing(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "c"}), ("group_join", {"d": "a"}), ("group_join", {"d": "b"}),
                           ("remove", {"d": "b"}), ("remove", {"d": "a"})]:
            s = m.apply(s, name, args)
        want = m.expect(s)
        self.assertEqual(want["empty_listing"], {"a": True, "b": True})
        self.assertEqual(want["members"], ["c"])
        self.assertNotIn("a", want["listing"])
        self.assertNotIn("b", want["listing"])
        bad = oracle.compare(s, {"empty_listing": {"a": True, "b": False}})
        self.assertEqual([b["what"] for b in bad], ["empty_listing b"])

    def test_a_removed_device_that_has_not_heard_is_still_a_viewer_not_empty(self):
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "b"}), ("owned_join", {"d": "c"}), ("owned_join", {"d": "a"}),
                           ("partition", {"d": "b"}), ("remove", {"d": "a"})]:
            s = m.apply(s, name, args)
        want = m.expect(s)
        self.assertNotIn("a", want["empty_listing"], "cut off from the signer: it has not heard")
        self.assertTrue(want["listing"]["a>c"], "still answers as a viewer until it hears")


class RemovedGroupMemberUnderPartition(unittest.TestCase):
    def test_a_group_member_removed_unheard_still_has_no_l3(self):
        # sim fuzz (dst_rulebook): setup a, group_join b, code_join c, partition a,
        # remove b. c has not heard; b is still a group member to it, and a
        # group member has no L3 reach and no signed name.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("group_join", {"d": "b"}), ("code_join", {"d": "c"}),
                           ("partition", {"d": "a"}), ("remove", {"d": "b"})]:
            s = m.apply(s, name, args)
        want = m.expect(s)
        self.assertFalse(want["l3"]["b>c"])
        self.assertFalse(want["l3"]["c>b"])
        self.assertNotIn("b", want["names"]["c"])
        self.assertTrue(want["listing"]["c>b"], "still listed: it has not heard")


class ResetSaysWhatTheDeviceKnows(unittest.TestCase):
    """mesh-matrix fuzz minimal: setup b, code_join c, offline b, owner_add c,
    remove b, reset_device b. The model said b's reset does not say its owner
    credential stays listed, because c removed b. b was offline from before
    that removal to its reset (a reset runs with the daemon stopped, and the
    signaling server carries no access objects), so nothing carried the
    removal to it: its config dir is the one it would hold had c not removed
    it, and a reset's line is made from that dir alone. A device's own screen
    is made from what its store holds; the removal reaches it when it returns
    (`told_of_removal`), and from then on its reset says nothing."""

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    CUT = [("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("offline", {"d": "b"}), ("owner_add", {"d": "c"})]

    def test_a_removal_the_device_has_not_heard_leaves_its_reset_line(self):
        removed = self.run_(*self.CUT, ("remove", {"d": "b"}), ("reset_device", {"d": "b"}))
        kept = self.run_(*self.CUT, ("reset_device", {"d": "b"}))
        self.assertTrue(m.expect(kept)["reset_says"]["b"])
        self.assertTrue(m.expect(removed)["reset_says"]["b"], "b never heard of its removal")
        # The mesh cut the credential all the same: the phrase and c's are live,
        # b's counts in the total, and there is nothing left for c to remove.
        self.assertEqual(m.expect(removed)["creds"], {"c": "2/3"})
        self.assertNotIn(("remove_ghost", {"d": "b"}), m.enabled(removed))

    def test_a_removal_the_device_heard_leaves_no_reset_line(self):
        told = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("owner_add", {"d": "c"}),
                         ("remove", {"d": "b"}), ("reset_device", {"d": "b"}))
        self.assertFalse(m.expect(told)["reset_says"]["b"])
        # Told when it returned: c's credential was one b held before it left,
        # so b takes the cut it signed (NoticeTakenOnlyAgainstHeldCredentials).
        back = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("owner_add", {"d": "c"}),
                         ("offline", {"d": "b"}), ("remove", {"d": "b"}), ("online", {"d": "b"}),
                         ("reset_device", {"d": "b"}))
        self.assertFalse(m.expect(back)["reset_says"]["b"], "told when it returned")
        # A cut signed by a credential made while b was away is not taken, so
        # b's store, and its reset line, stay as they were.
        away = self.run_(*self.CUT, ("remove", {"d": "b"}), ("online", {"d": "b"}), ("reset_device", {"d": "b"}))
        self.assertTrue(m.expect(away)["reset_says"]["b"], "b never took a cut it could not check")

    def test_the_reset_line_is_made_from_the_device_own_view(self):
        """Every sequence of six steps over three devices ending in a reset:
        two in which the reset device holds the same view (the history it has
        as far as its store knows, and the facts its store holds) give the
        same line, whatever the others did that it has not heard."""
        lines, frontier, seen = {}, [(m.initial(["a", "b", "c"]), ())], set()
        for _ in range(6):
            nxt = []
            for s, path in frontier:
                for name, args in m.enabled(s):
                    t = m.apply(s, name, args)
                    if name == "reset_device":
                        d = args["d"]
                        x = s.d(d)
                        view = (d, x.was if x.hist == m.REVOKED else x.hist, frozenset(f for v, f in s.knows if v == d))
                        said = m.expect(t)["reset_says"][d]
                        first = lines.setdefault(view, (said, path + ((name, args),)))
                        self.assertEqual(first[0], said, f"{d} holds one view after {first[1]} and {path + ((name, args),)}")
                    if t not in seen:
                        seen.add(t)
                        nxt.append((t, path + ((name, args),)))
            frontier = nxt
        self.assertTrue(lines)


class NoticeTakenOnlyAgainstHeldCredentials(unittest.TestCase):
    """mesh-matrix fuzz: setup b, code_join c, offline b, owner_add c, remove
    b, online b. c became an owner-key device while b was away and removed b
    with that credential. The refusal c sends carries the Remove; b takes a
    cut from a notice only when it holds the credential that signed it
    (`access_store::cut_notice_takes`), since a carrier can leave out a later
    removal of that credential, which voids the cut. So b, which never heard
    of c's credential, is not told by the notice; a removal signed by a
    credential it holds is."""

    def run_(self, *steps):
        s = m.initial(["a", "b", "c"])
        for name, args in steps:
            s = m.apply(s, name, args)
        return s

    def test_a_removal_by_a_credential_made_while_away_is_not_taken(self):
        s = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("offline", {"d": "b"}),
                      ("owner_add", {"d": "c"}), ("remove", {"d": "b"}), ("online", {"d": "b"}))
        self.assertFalse(m.knows_own_removal(s, "b"))
        self.assertNotIn("b", m.expect(s)["empty_listing"])
        # c refuses b's link all the same: b reaches c by no name.
        self.assertFalse(m.expect(s)["dns"]["b>c"])

    def test_a_removal_by_a_credential_the_device_holds_is_taken(self):
        s = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("owned_join", {"d": "a"}),
                      ("offline", {"d": "a"}), ("remove", {"d": "a"}), ("online", {"d": "a"}))
        self.assertTrue(m.knows_own_removal(s, "a"))
        self.assertTrue(m.expect(s)["empty_listing"]["a"])

    def test_a_credential_heard_before_leaving_counts(self):
        s = self.run_(("setup", {"d": "b"}), ("code_join", {"d": "c"}), ("owner_add", {"d": "c"}),
                      ("offline", {"d": "b"}), ("remove", {"d": "b"}), ("online", {"d": "b"}))
        self.assertTrue(m.knows_own_removal(s, "b"))


class ClassIsTheChoiceNotTheJoinMethod(unittest.TestCase):
    """Owner rule (2027-01-02): a device's class is the choice made at its
    join (one of the owner's own devices, or temporary), never how it joined.
    Guard: only the join rules name the histories a join method reaches, so no
    other rule tells two own devices apart by the way they joined."""

    JOIN_RULES = {"r_code_join", "r_group_join", "r_owned_join"}

    def test_only_the_join_rules_name_a_join_method_history(self):
        import ast
        import inspect
        tree = ast.parse(inspect.getsource(m))
        by_method = {"CODE", "OWNEDKEY"}
        offenders = []
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.ClassDef)) or node.name in self.JOIN_RULES:
                continue
            used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            if used & by_method:
                offenders.append((node.name, sorted(used & by_method)))
        self.assertEqual(offenders, [], "a rule tells own devices apart by how they joined; ask is_own instead")

    def test_two_own_devices_that_joined_differently_are_expected_alike(self):
        # b by a code, c by an owned key: both the owner's own. Every
        # expectation about them is the same, by symmetry of the class.
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "a"}), ("code_join", {"d": "b"}), ("owned_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertTrue(m.is_own(s, "b") and m.is_own(s, "c"))
        want = m.expect(s)
        for k in ("l3", "links"):
            self.assertEqual(want[k]["a>b"], want[k]["a>c"], k)
            self.assertEqual(want[k]["b>a"], want[k]["c>a"], k)
            self.assertEqual(want[k]["b>c"], want[k]["c>b"], k)

    def test_a_temporary_member_gets_no_overlay_reach_from_mine(self):
        # The mesh-matrix group_join lane: c joins with a group key, nobody at
        # it (Temporary). `expose --peer mine` on a and on c grants the
        # owner's own devices only, so a and c do not reach each other.
        s = m.initial(["a", "c"])
        for name, args in [("setup", {"d": "a"}), ("group_join", {"d": "c"})]:
            s = m.apply(s, name, args)
        self.assertTrue(m.is_temporary(s, "c") and not m.is_own(s, "c"))
        want = m.expect(s)
        self.assertFalse(want["l3"]["c>a"])
        self.assertFalse(want["l3"]["a>c"])
