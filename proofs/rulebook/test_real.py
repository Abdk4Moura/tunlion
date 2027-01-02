"""The real driver's own checks. Run: python3 -m unittest proofs.rulebook.test_real"""
import os
import pty
import time
import unittest

from .real import LocalMesh


class TerminalCommandEnds(unittest.TestCase):
    def test_a_command_that_closed_its_terminal_and_then_exited_ended(self):
        # A process's terminal reads end when it closes the terminal, a moment
        # before it is reapable (exit tears down the rest). The oracle took that
        # moment for a command that never finished: `remove` printed its result,
        # exited, and was reported as hanging (2 of 8 local runs). Here the gap
        # is made wide: the child closes the terminal, then exits 0.3 s later.
        pid, fd = pty.fork()
        if pid == 0:
            os.write(1, b"ok removed\n")
            for f in (0, 1, 2):
                os.close(f)
            time.sleep(0.3)
            os._exit(0)
        try:
            self.assertTrue(LocalMesh._ended(pid, fd, 5), "it exited 0.3 s after its terminal closed")
        finally:
            os.close(fd)

    def test_a_command_still_running_at_the_bound_did_not_end(self):
        pid, fd = pty.fork()
        if pid == 0:
            time.sleep(30)
            os._exit(0)
        try:
            started = time.time()
            self.assertFalse(LocalMesh._ended(pid, fd, 1))
            self.assertLess(time.time() - started, 5, "it is stopped at the bound")
        finally:
            os.close(fd)



class Stop(unittest.TestCase):
    """reset_legacy step 2 (root lane): a non-interactive `down` without --yes
    refuses, so the stop fell through to a SIGKILL and returned while the
    killed daemon still held up.lock; the `reset` after it refused."""

    def mesh(self, rc, out):
        mesh = LocalMesh.__new__(LocalMesh)
        mesh.calls = []
        mesh.run = lambda d, args, timeout=None: (mesh.calls.append(args), (rc, out))[1]
        mesh.j = lambda d, args: {}
        return mesh

    def dev(self):
        class Dev:
            label, dir, proc = "b", "/nonexistent", object()
        return Dev()

    def test_a_stop_asks_down_with_yes(self):
        mesh, d = self.mesh(0, "stopped (pid 7)"), self.dev()
        mesh._kill(d)
        self.assertEqual(mesh.calls, [["down", "--yes"]])
        self.assertIsNone(d.proc)

    def test_a_down_that_did_not_stop_the_daemon_is_the_oracles_failure(self):
        mesh = self.mesh(2, "Error: refusing to shut down the daemon without --yes (non-interactive)")
        with self.assertRaisesRegex(AssertionError, "down did not stop b"):
            mesh._kill(self.dev())


class TimedOutCommand(unittest.TestCase):
    def test_a_command_past_its_bound_keeps_what_it_printed(self):
        # fuzz (root): the grant b>c ran past 60 s and the red read only
        # "AssertionError: timeout": its words were dropped.
        import subprocess, sys
        with self.assertRaises(subprocess.TimeoutExpired) as c:
            subprocess.run([sys.executable, "-c", "import sys,time; print('waiting for b', flush=True); time.sleep(5)"],
                           text=True, capture_output=True, timeout=1)
        out = LocalMesh._timed_out(c.exception, 1)
        self.assertIn("no exit after 1 s", out)
        self.assertIn("waiting for b", out)


class CeremonyExit(unittest.TestCase):
    """fuzz seq 8 (bf64641c): a `rename` ceremony asked its question, got its
    yes, ended, and no Rename existed in any device's store. The driver took
    "it ended" for "it signed": the command's exit status and its words were
    thrown away, so the red could not say whether the product refused or the
    model was wrong."""

    def _run(self, code, text):
        pid, fd = pty.fork()
        if pid == 0:
            os.write(1, text.encode())
            os._exit(code)
        try:
            return LocalMesh._finish(pid, fd, 5)
        finally:
            os.close(fd)

    def test_the_exit_status_and_the_words_of_a_finished_command_are_kept(self):
        ended, status, text = self._run(3, "Error: this device has not heard from your other devices\n")
        self.assertTrue(ended)
        self.assertEqual(status, 3)
        self.assertIn("has not heard from your other devices", text)

    def test_a_ceremony_that_ended_without_signing_is_reported_with_the_products_words(self):
        ended, status, text = self._run(1, "Error: nothing was signed\n")
        with self.assertRaises(AssertionError) as c:
            LocalMesh._check_ceremony("rename", ended, status, text)
        self.assertIn("exit 1", str(c.exception))
        self.assertIn("nothing was signed", str(c.exception))

    def test_a_ceremony_that_exited_zero_passes(self):
        ended, status, text = self._run(0, "ok renamed\n")
        LocalMesh._check_ceremony("rename", ended, status, text)


class OwnerScreenQuestions(unittest.TestCase):
    """`remove` asks the owner `keep? [y/N]` once per item the removed device
    added that can be kept, then `Remove X now? [y/N]` (cli/src/freeze_cmd.rs,
    Ceremony::ask). The driver answers the item questions with their default
    and the one yes at the end. mesh-matrix fuzz (root, 2) seq 0 step 5 waited
    for `now?` only and reported "remove never asked" while the screen sat at
    a `keep?` (a rename the removed device had signed with its owner key)."""

    def _screen(self, items, choice="y/N"):
        pid, fd = pty.fork()
        if pid == 0:
            import sys
            for i in range(items):
                sys.stdout.write("    15e90dd375f%d  rename a to b  keep? [%s]: " % (i, choice))
                sys.stdout.flush()
                sys.stdin.readline()
            sys.stdout.write("  Remove c now? [y/N]: ")
            sys.stdout.flush()
            line = sys.stdin.readline().strip()
            sys.stdout.write("\nasked-yes\n" if line == "y" else "\nasked-other:%s\n" % line)
            sys.stdout.flush()
            os._exit(0)
        return pid, fd

    def test_the_item_questions_are_answered_and_the_one_yes_is_given(self):
        # A pre-ticked item (another device's enrolment or name) asks [Y/n].
        for items, choice in ((0, "y/N"), (1, "y/N"), (3, "y/N"), (2, "Y/n")):
            pid, fd = self._screen(items, choice)
            try:
                got, buf = LocalMesh._drive_owner_screen(fd, r"now\? \[y/N\]", 10)
                self.assertTrue(got, f"{items} item question(s): never reached the final question: {buf[-200:]}")
                LocalMesh._answer(fd, "y")
                again, out = LocalMesh._read_until(fd, "asked-yes", 5)
                self.assertTrue(again, f"the one yes was not what the screen got: {out[-200:]}")
                self.assertTrue(LocalMesh._ended(pid, fd, 5))
            finally:
                os.close(fd)

    def test_a_screen_that_never_asks_is_still_reported(self):
        pid, fd = pty.fork()
        if pid == 0:
            os.write(1, b"It added (with its owner key):\n")
            time.sleep(30)
            os._exit(0)
        try:
            got, buf = LocalMesh._drive_owner_screen(fd, r"now\? \[y/N\]", 1)
            self.assertFalse(got)
            self.assertIn("It added", buf)
        finally:
            os.kill(pid, 15)
            os.close(fd)


class Classify(unittest.TestCase):
    def test_a_primary_refusing_a_shell_it_did_not_grant_is_not_granted(self):
        # mesh-matrix fleet_mixed step 6, exec b>a: the model says not-granted
        # and the product refused with its owner-shell refusal (no shell
        # grant on the primary a), which the driver left unnamed.
        out = ("Error: 'dev-a' is a primary device: it opens a shell only to a device granted one on "
               "'dev-a' itself. Its owner can grant 'dev-b' a shell there; nothing on this device needs to change.")
        self.assertEqual(LocalMesh._classify(None, 3, out), "not-granted")

    def test_an_exec_after_its_grant_was_revoked_is_not_granted(self):
        # mesh-matrix exec_reasons step 6, exec a>b after the revoke: since
        # a1677c9c3 the product says the access ended (refusal::ended_text)
        # instead of "not granted"; the model's word for it is not-granted.
        out = ("Error: 'b' refused exec: your shell access on 'b' was ended by its owner\n"
               "  To ask for it again, run the same exec again with --request after the device name, "
               "or: tunlion shell b --request")
        self.assertEqual(LocalMesh._classify(None, 4, out), "not-granted")

class OwnPort(unittest.TestCase):
    """fuzz (root,2) seq 8: the shrink started a backend on the port the failed
    sequence's backend was still closing, and died with "port is already
    served". Each backend gets a port of its own: nothing waits on a socket."""

    def test_each_start_takes_a_port_nobody_serves(self):
        import socket
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        try:
            mesh = LocalMesh("x")
            mesh._take_port()
            self.assertNotEqual(mesh.port, held.getsockname()[1])
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", mesh.port))
        finally:
            held.close()

    def test_the_server_address_follows_the_port(self):
        mesh = LocalMesh("x")
        mesh._take_port()
        self.assertEqual(mesh.server, f"http://127.0.0.1:{mesh.port}")
        first = mesh.port
        mesh._take_port()
        self.assertEqual(mesh.server, f"http://127.0.0.1:{mesh.port}")
        self.assertNotEqual(first, 0)


class JoinKeyToken(unittest.TestCase):
    def test_a_refused_join_key_is_reported_with_the_products_words(self):
        # fuzz seed 1839 [setup c, code_join b, owner_add b, reset_device c,
        # owned_join c] died as "KeyError: 'token'": the create answered with
        # no token and the driver read past it. The product's words are the finding.
        out = '{"ok": false, "error": "refused: this device holds no owner key"}'
        with self.assertRaises(AssertionError) as cm:
            LocalMesh._token_of(1, out)
        self.assertIn("holds no owner key", str(cm.exception))

    def test_a_created_join_key_gives_its_token(self):
        self.assertEqual(LocalMesh._token_of(0, 'noise {"ok": true, "token": "tlk-1"}'), "tlk-1")


if __name__ == "__main__":
    unittest.main()


class OwnerListCredentials(unittest.TestCase):
    def test_the_live_and_total_counts_are_read_from_the_owner_list_screen(self):
        out = "Owner keys (mesh 1a613b3eed7e)\n  [rank 3] phrase   recovery-phrase    c3a30dfab04108a3 (live)\n  objects:      10\n  credentials:  2/3 live\n"
        self.assertEqual(LocalMesh._creds(out), "2/3")
        self.assertIsNone(LocalMesh._creds("Error: no store\n"))


class RemoveOwner(unittest.TestCase):
    """A device with an owner key is removed by ANOTHER owner device: the model
    needs one (`r_remove`: others online), so the driver must not pick the
    target as the signer. With setup c, code_join a, owner_add a, remove a the
    first owner by label is a: the driver asked a to remove a, got no name for
    it, and the failure showed up as a TypeError inside a forked terminal child
    that went on running the oracle."""

    def mesh(self):
        mesh = LocalMesh.__new__(LocalMesh)
        mesh.devs = {l: type("Dev", (), {"label": l})() for l in "abc"}
        return mesh

    def state(self):
        from . import model as m
        s = m.initial(["a", "b", "c"])
        for name, args in [("setup", {"d": "c"}), ("code_join", {"d": "a"}), ("owner_add", {"d": "a"})]:
            s = m.apply(s, name, args)
        return s

    def test_the_owner_that_removes_a_device_is_another_one(self):
        from . import model as m
        s = self.state()
        self.assertEqual(m.signer(s), "a", "the first owner device by label")
        self.assertEqual(m.remover(s, "a"), "c", "not the one being removed")
        mesh = self.mesh()
        asked = []
        mesh._ceremony = lambda owner, argv, q, what: asked.append(owner)
        mesh._name_seen = lambda owner, d: "dev-a"
        mesh.do_remove(m.apply(s, "partition", {"d": "a"}), "a")
        self.assertEqual(asked, [mesh.devs["c"]], "the driver removes from the model's remover")

    def test_no_other_owner_refuses_the_removal_in_the_model(self):
        from . import model as m
        s = m.apply(m.initial(["a", "b", "c"]), "setup", {"d": "c"})
        self.assertIsNone(m.remover(s, "c"))
        with self.assertRaises(m.Refused):
            m.apply(s, "remove", {"d": "c"})


class ChildThatCannotExec(unittest.TestCase):
    def test_a_terminal_child_that_cannot_start_the_command_exits_it_does_not_run_the_oracle(self):
        mesh = LocalMesh.__new__(LocalMesh)
        mesh.env = lambda d: {}
        mesh.prefix = lambda d: []
        mesh.bin_of = lambda d: "/nonexistent/tunlion"
        pid, fd = mesh._pty(object(), ["x"])
        try:
            ended, status, text = LocalMesh._finish(pid, fd, 5)
        finally:
            os.close(fd)
        self.assertTrue(ended)
        self.assertEqual(status, 127, text)


class OnePollCostsOneProbe(unittest.TestCase):
    """The settle after a heal read 60 to 77 s. Part of it was the instrument:
    each poll probed the six ordered pairs one after another, and a pair that
    is cut waits out its 8 s probe, so one poll took about 35 s and a settle
    could only be read in steps of that size. A poll costs one probe's time,
    however many pairs are cut."""

    def test_the_pairs_of_one_poll_are_probed_together(self):
        mesh = LocalMesh.__new__(LocalMesh)
        mesh._l3 = mesh._dns = lambda a, b, names: (time.sleep(0.5), True)[1]
        started = time.time()
        l3, dns = mesh._probe_pairs(["a", "b", "c"], {})
        took = time.time() - started
        self.assertEqual(len(l3), 6)
        self.assertEqual(len(dns), 6)
        self.assertLess(took, 1.5, f"12 probes of 0.5 s took {took:.1f} s: they ran one after another")


class HealCut(unittest.TestCase):
    """After a heal, the cut of a removed device is read from the daemon log of
    a device that had not heard of it: when the link that carried the removal
    came Up, when it closed its link to the removed device. Lines from the
    heal replay on build-1 (2026-12-19, run 1)."""

    BEFORE = [
        '2026-12-19T12:35:30Z link verdict Proving -> Up (heartbeat): pid=CPZ60w name="build-1" verified=Some("dev-a") key=5621 route=direct-quic',
    ]
    AFTER = [
        '2026-12-19T12:35:57Z link opened (built): pid=nP6G name="dev-b" verified=None key=none route=direct-quic direct=false gen=4 age=0s',
        '2026-12-19T12:36:08Z link verdict Proving -> Up (heartbeat): pid=nP6G name="dev-b" verified=Some("dev-b") key=9efa route=direct-quic',
        '2026-12-19T12:36:09Z gossip trace recv objs n=1 link=nP6G ms=44419',
        '2026-12-19T12:36:09Z closed the link to \'dev-a\': frozen or removed in access store (device revoked)',
    ]

    def test_the_link_back_and_the_cut_are_read(self):
        from .real import heal_cut
        up, cut = heal_cut(self.BEFORE, self.AFTER, "dev-a")
        self.assertEqual(cut - up, 1)

    def test_a_cut_named_by_link_id_is_the_cut_of_that_device(self):
        from .real import heal_cut
        after = self.AFTER[:2] + ["2026-12-19T12:36:10Z closed the link to 'CPZ60w': frozen or removed in access store (device revoked)"]
        up, cut = heal_cut(self.BEFORE, after, "dev-a")
        self.assertEqual(cut - up, 2)

    def test_no_cut_is_none(self):
        from .real import heal_cut
        self.assertEqual(heal_cut(self.BEFORE, self.AFTER[:2], "dev-a"), (None, None))

    def test_the_oracle_holds_the_cut_to_one_exchange(self):
        from . import model as m, oracle
        s = m.initial(["a", "b"])
        late = {"a>b": {"link_up_after_heal_s": 20, "cut_after_link_up_s": 40, "within_one_exchange": False}}
        self.assertEqual([b["what"] for b in oracle.compare(s, {"heal_cut": late})], ["heal_cut a>b"])
        ok = {"a>b": {"link_up_after_heal_s": 20, "cut_after_link_up_s": 1, "within_one_exchange": True}}
        self.assertEqual(oracle.compare(s, {"heal_cut": ok}), [])
