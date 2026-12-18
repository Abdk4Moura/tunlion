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



class OwnerScreenQuestions(unittest.TestCase):
    """`remove` asks the owner `keep? [y/N]` once per item the removed device
    added that can be kept, then `Remove X now? [y/N]` (cli/src/freeze_cmd.rs,
    Ceremony::ask). The driver answers the item questions with their default
    and the one yes at the end. mesh-matrix fuzz (root, 2) seq 0 step 5 waited
    for `now?` only and reported "remove never asked" while the screen sat at
    a `keep?` (a rename the removed device had signed with its owner key)."""

    def _screen(self, items):
        pid, fd = pty.fork()
        if pid == 0:
            import sys
            for i in range(items):
                sys.stdout.write("    15e90dd375f%d  rename a to b  keep? [y/N]: " % i)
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
        for items in (0, 1, 3):
            pid, fd = self._screen(items)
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

class PortFree(unittest.TestCase):
    def _listener(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        return s, s.getsockname()[1]

    def test_a_port_the_last_backend_is_still_letting_go_of_is_waited_for(self):
        # fuzz (root,2) seq 8: the shrink started a backend while the failed
        # sequence's one was still closing its socket, and died with "port is
        # already served". A backend that is going away is not a leaked one.
        import threading
        s, port = self._listener()
        threading.Timer(0.5, s.close).start()
        LocalMesh("x", port=port)._wait_port_free(10)

    def test_a_port_that_stays_served_is_a_leaked_backend(self):
        s, port = self._listener()
        try:
            with self.assertRaises(RuntimeError) as cm:
                LocalMesh("x", port=port)._wait_port_free(0.5)
            self.assertIn("leaked backend", str(cm.exception))
        finally:
            s.close()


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
