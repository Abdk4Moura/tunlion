"""The real-mesh consumer: real daemons, the real signaling server, the real
CLI. `LocalMesh` runs N devices on this host (userspace L3); `NetnsMesh`
(mesh_netns.py, used by the mesh-matrix workflow) runs them in network
namespaces with kernel L3. Both implement the Backend protocol the oracle
drives:  start(labels), apply(name, args, before), observe(state), stop().

Everything the CLI reads or does is a real command; nothing here talks to a
daemon any other way. Waits are bounded polls with a stated bound (BOUND);
an oracle may wait, a product fix may not.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.request

from . import model as m
from . import oracle

SLOW_SETTLE = float(os.environ.get("RULEBOOK_SLOW_SETTLE", "2"))   # seconds after which a settle explains itself
BOUND = int(os.environ.get("RULEBOOK_BOUND", "75"))   # seconds an observation may take to settle
CMD_TIMEOUT = 60
HUMAN_SECS = 3.0                                      # the time a person takes to read out and type a code


class Unsupported(Exception):
    pass


class Dev:
    def __init__(self, label, root, idx):
        self.label = label
        self.dir = os.path.join(root, label)
        self.inbox = os.path.join(root, label + "-inbox")
        self.web = os.path.join(root, label + "-web")
        self.port = 9000 + idx
        self.proc = None
        self.web_proc = None
        self.key = None
        self.current_name = m.host_name(label)
        self.phrase = None
        self.version = m.HEAD       # which build this device's commands and daemon run
        self.addr = None
        self.notes = []     # what the commands that start the device said

    def addr_known(self):
        return bool(self.addr)


# After a heal, a device that had not heard a removal hears it over the first
# link that comes back, in one exchange, and closes its link to the removed
# device: the cut is bounded by that link coming up plus one exchange, not by
# any period. Seconds, at the daemon log's resolution (one second).
EXCHANGE_BOUND_S = 2
_TS = r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) "
_UP = re.compile(_TS + r"link verdict \S+ -> Up ")
_PID_NAME = re.compile(r"pid=(\S+) name=\"([^\"]*)\"(?: verified=Some\(\"([^\"]*)\"\))?")
_CLOSED = re.compile(_TS + r".*closed the link to '([^']+)'")


def _epoch(ts):
    import calendar
    return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))


def heal_cut(before, after, cut_name):
    """From one device's daemon log, the lines `before` and `after` a heal:
    (link_up, cut) in epoch seconds. `cut` is the first line after the heal
    closing the link to `cut_name` (named, or by a link id the log tied to
    that name); `link_up` the last link verdict to Up at or before it (the
    link that carried the removal). Either is None when it is not in the log.
    Pure."""
    pids = set()
    for line in before + after:
        for pid, name, verified in _PID_NAME.findall(line):
            if cut_name in (name, verified):
                pids.add(pid)
    up = cut = None
    for line in after:
        um = _UP.match(line)
        if um and cut is None:
            up = _epoch(um.group(1))
        cm = _CLOSED.match(line)
        if cut is None and cm and (cut_name in cm.group(2) or cm.group(2) in pids):
            cut = _epoch(cm.group(1))
    return (up if cut is not None else None), cut


class LocalMesh:
    mode = "userspace"

    def __init__(self, tunlion, backend_python=None, backend_dir=None):
        self.bin = tunlion
        # The previous build (the last release, or the parent commit): a device
        # starts on it when the journey says so, and `upgrade` moves it to `bin`.
        self.prev_bin = os.environ.get("RULEBOOK_PREVIOUS_BIN")
        self.py = backend_python or os.environ.get("RULEBOOK_BACKEND_PY")
        self.backend_dir = backend_dir or os.environ.get("RULEBOOK_BACKEND_DIR")
        self.port = None        # taken at each start: a backend of its own, never a port another one is closing
        self.root = None
        self.devs = {}
        self.backend = None
        self.last = {}          # probe results of the latest action
        self.log_from = {}      # byte offset in each daemon log where the latest step began
        self.iter_prev, self.iter_cur = {}, {}   # the same for the previous and the current poll
        self.state = None

    # ----------------------------------------------------------------- plumbing
    def env(self, d):
        e = dict(os.environ)
        e.update(TUNLION_SERVER=self.server, TUNLION_CONFIG_DIR=d.dir, HOME=self.root + "/home",
                 TUNLION_NONINTERACTIVE="1", NO_COLOR="1")
        e.pop("TUNLION_REMOTE_SESSION", None)
        return e

    def daemon_env(self, d):
        """The daemon logs at debug, so a slow settle can explain itself."""
        e = self.env(d)
        e["TUNLION_LOG"] = "debug"
        return e

    def prefix(self, d):
        return []

    def bin_of(self, d):
        """The binary this device runs now."""
        if d.version == m.PREVIOUS:
            if not self.prev_bin:
                raise Unsupported("a device on the previous build needs RULEBOOK_PREVIOUS_BIN")
            return self.prev_bin
        return self.bin

    def up_flags(self, d):
        """The flags `up` takes for this device's service mode (and the place a
        mode prepares the device's config before it starts)."""
        return ["--userspace"]

    def web_bind(self, d):
        return "127.0.0.1"

    def _serve_web(self, d):
        """The probe's HTTP service, in the device's own network namespace."""
        if self.mode == "userspace":   # every device shares this host's ports
            import socket
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", d.port)) == 0:
                    raise RuntimeError(f"port {d.port} is already served: the probe would read another program")
        d.web_proc = subprocess.Popen(self.prefix(d) + ["python3", "-m", "http.server", str(d.port), "--bind", self.web_bind(d)],
                                      cwd=d.web, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run(self, d, args, stdin=None, timeout=CMD_TIMEOUT, daemon=False):
        # A step that could not name what it acts on is a divergence with its
        # reason, never a TypeError out of subprocess (fuzz user seed 1159:
        # "expected str, bytes or os.PathLike object, not NoneType").
        missing = [i for i, a in enumerate(args) if a is None]
        if missing:
            cmd = " ".join(str(a) for a in args)
            raise AssertionError(f"harness: argument {missing[0]} of `tunlion {cmd}` on {d.label} names nothing")
        try:
            r = subprocess.run(self.prefix(d) + [self.bin_of(d), *args], env=self.daemon_env(d) if daemon else self.env(d),
                               input=stdin, text=True, capture_output=True, timeout=timeout)
            return r.returncode, r.stdout + r.stderr
        except subprocess.TimeoutExpired as e:
            return 124, self._timed_out(e, timeout)

    @staticmethod
    def _timed_out(e, timeout):
        """What a command that ran past its bound printed, kept: the words say
        where it stopped (a grant that never returned read only "timeout").
        TimeoutExpired carries bytes even for a text run."""
        text = lambda b: b.decode(errors="replace") if isinstance(b, bytes) else (b or "")
        return f"no exit after {timeout} s; it printed: " + (text(e.stdout) + text(e.stderr) or "nothing")

    def popen(self, d, args):
        return subprocess.Popen(self.prefix(d) + [self.bin_of(d), *args], env=self.env(d), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)

    def j(self, d, args):
        rc, out = self.run(d, [*args, "--json"], timeout=30)
        try:
            return json.JSONDecoder().raw_decode(out[out.index("{"):])[0]
        except ValueError:
            return {}

    # ---------------------------------------------------------------- lifecycle
    host = "127.0.0.1"

    @property
    def server(self):
        return f"http://{self.host}:{self.port}"

    def _take_port(self):
        """A port nobody serves, asked of the kernel: each backend has its own,
        so a start never waits on the socket a stopped backend is closing."""
        import socket
        with socket.socket() as s:
            s.bind(("0.0.0.0", 0))
            self.port = s.getsockname()[1]

    def start(self, labels, previous=()):
        self._take_port()
        self.root = tempfile.mkdtemp(prefix="rulebook.")
        os.makedirs(self.root + "/home")
        for i, l in enumerate(sorted(labels)):
            d = Dev(l, self.root, i)
            d.version = m.PREVIOUS if l in previous else m.HEAD
            for p in (d.dir, d.inbox, d.web):
                os.makedirs(p)
            with open(os.path.join(d.web, "index.html"), "w") as f:
                f.write(l)
            self.devs[l] = d
        env = dict(os.environ, PORT=str(self.port), FIL_ASYNC_MODE="eventlet", FIL_SELF_MONKEYPATCH="1",
                   FIL_CLAIM_LIMIT="1000000")
        self.backend = subprocess.Popen([self.py, "app.py"], cwd=self.backend_dir, env=env, start_new_session=True,
                                        stdout=open(self.root + "/backend.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                urllib.request.urlopen(self.server + "/health", timeout=1)
                break
            except Exception:
                try:
                    urllib.request.urlopen(self.server + "/", timeout=1)
                    break
                except Exception:
                    time.sleep(0.5)

    def stop(self):
        for d in self.devs.values():
            self._kill(d)
            if d.web_proc:
                self._killp(d.web_proc)
        if self.backend:
            self._killp(self.backend)
        if self.root and os.environ.get("RULEBOOK_KEEP"):
            import sys; print(f"kept {self.root}", file=sys.stderr)
        elif self.root:
            shutil.rmtree(self.root, ignore_errors=True)
        self.devs, self.root, self.backend = {}, None, None

    @staticmethod
    def _killp(p):
        try:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait(timeout=10)
        except Exception:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                pass

    def _kill(self, d):
        """Stop the device's daemon: `down --yes`, which returns once the
        process is gone (the CLI waits for the exit, and kills, itself).

        Without --yes a non-interactive `down` refuses (exit 2), so this stop
        used to fall through to a SIGKILL ten seconds later and return while
        the killed daemon was still exiting with its config's up.lock held:
        the `reset` right after it refused ("the tunlion daemon is running")
        and left the whole config dir (reset_legacy step 2, the root lane).
        A `down` that does not stop the daemon is this oracle's own failure,
        so it is said as one; the daemon is killed by its pid first, so a
        failed run does not leak it into the next."""
        rc, out = self.run(d, ["down", "--yes"], timeout=30)
        if rc != 0:
            pid = (self.j(d, ["status"]).get("daemon") or {}).get("pid")
            try:
                pid = pid or int(open(os.path.join(d.dir, "up.pid")).read().split()[0])
                os.kill(pid, signal.SIGKILL)
            except (OSError, ValueError, IndexError, TypeError):
                pass
            raise AssertionError(f"down did not stop {d.label}'s daemon (rc {rc}): {out.strip()[-400:]}")
        d.proc = None

    def _up(self, d):
        flags = os.environ.get("RULEBOOK_UP_FLAGS", "").split()
        rc, out = self.run(d, [*flags, "up", "--detach", *self.up_flags(d), "--dir", d.inbox], timeout=60, daemon=True)
        d.notes.append(f"up rc={rc}: {out.strip()[-600:]}")
        if d.web_proc is None:
            self._serve_web(d)
        self.run(d, ["expose", str(d.port), "--peer", "mine"], timeout=30)
        return rc

    # --------------------------------------------------------------------- rules
    def owner_of(self, state):
        """The owner-key device an owner action is taken on: the model's signer."""
        by = m.signer(state)
        if by is None:
            raise Unsupported("no online owner-key device")
        return self.devs[by]

    def apply(self, name, args, before):
        self.last = {}
        self.action = name
        self._mark_logs()
        self.iter_prev, self.iter_cur = {}, {}
        getattr(self, "do_" + name)(before, **args)

    def do_setup(self, st, d):
        online = st.d(d).online
        d = self.devs[d]
        rc, out = self.run(d, ["setup", "--posture", "files", "--primary-device", "--name", m.host_name(d.label),
                                "--phrase-out", self.root + f"/{d.label}-phrase.txt", "--yes"], daemon=True)
        assert rc == 0, out
        d.phrase = open(self.root + f"/{d.label}-phrase.txt").read()
        if online:      # a device the model has offline keeps no daemon
            self._up(d)

    # A person at both ends is a terminal: the oracle is that person, on a
    # pseudo-terminal, answering the prompts the product shows.
    def _pty(self, d, args):
        import pty
        pid, fd = pty.fork()
        if pid == 0:
            # A child that cannot start the command ends here: falling out of
            # this branch would run the rest of the oracle in the child.
            try:
                os.environ.update(self.env(d))
                os.environ.pop("TUNLION_NONINTERACTIVE", None)
                argv = self.prefix(d) + [self.bin_of(d), *args]
                os.execvp(argv[0], argv)
            except BaseException as e:
                os.write(2, f"cannot start: {e}\n".encode())
            os._exit(127)
        return pid, fd

    @staticmethod
    def _read_until(fd, pattern, bound):
        import select
        buf, end = "", time.time() + bound
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.3)
            if r:
                try:
                    x = os.read(fd, 4096)
                except OSError:
                    break
                if not x:
                    break
                buf += x.decode("utf8", "replace")
                m_ = re.search(pattern, buf)
                if m_:
                    return m_, buf
        return None, buf

    @classmethod
    def _finish(cls, pid, fd, bound):
        """Read `pid`'s terminal to its end and return (ended, status, text):
        whether the process ended within `bound` seconds, its exit status
        (None when it did not end or was killed by a signal) and everything it
        printed. One that did not end is stopped.

        The end of the terminal is not the end of the process: its reads end
        when it closes the terminal, a moment before it is reapable. So the
        exit is waited for, within what is left of the same bound; one look
        right after the read took a command that had printed its result and
        exited for one that never finished."""
        end = time.time() + bound
        _, text = cls._read_until(fd, r"\Z\A", bound)
        try:
            while True:
                done, st = os.waitpid(pid, os.WNOHANG)
                if done:
                    return True, (os.WEXITSTATUS(st) if os.WIFEXITED(st) else None), text
                if time.time() >= end:
                    break
                time.sleep(0.05)
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
            return False, None, text
        except (ChildProcessError, ProcessLookupError):
            return True, None, text

    @classmethod
    def _ended(cls, pid, fd, bound):
        return cls._finish(pid, fd, bound)[0]

    @staticmethod
    def _check_ceremony(what, ended, status, text):
        """A ceremony is done when the command ended AND exited 0: ending
        after the yes is not signing (a refusal ends too). The product's words
        are in the failure, so a red says what it refused."""
        assert ended, f"{what} did not finish: " + text[-300:]
        assert status == 0, f"{what} ended with exit {status}: " + text[-400:]

    @staticmethod
    def _answer(fd, text):
        """Type the answer and its Enter at once, as a person types ahead."""
        os.write(fd, (text + "\r").encode())

    def _code_join(self, st, label):
        """The spoken-code ceremony: the owner's `add --for device --via code`
        and the joiner's `join CODE`, a person's Enter and `y` on the owner."""
        owner, j = self.owner_of(st), self.devs[label]
        self.run(j, ["set", "name", m.host_name(label)])
        pa, fa = self._pty(owner, ["add", "--for", "device", "--via", "code"])
        got, buf = self._read_until(fa, r"press Enter for a generated pair", 20)
        assert got, "add did not ask for words: " + buf[-300:]
        self._answer(fa, "")
        got, buf = self._read_until(fa, r"or open https://tunlion\.net/j#(\S+)", 20)
        assert got, "add showed no code: " + buf[-300:]
        code = got.group(1)
        time.sleep(HUMAN_SECS)    # a person reads a code out and types it: seconds, not milliseconds
        pj, fj = self._pty(j, ["join", code])
        got, buf = self._read_until(fa, r"Add it\? \[y/N\]", 60)
        if not got:
            _, jbuf = self._read_until(fj, r"\Z\A", 3)
            raise AssertionError("owner was not asked: owner=" + buf[-400:] + " joiner=" + jbuf[-600:])
        self._answer(fa, "y")
        # Builds before the one-consent ceremony (RULEBOOK_LEGACY=1, used to run a
        # journey against an old commit): the joiner is asked a second question
        # and the owner says "Certified" instead of "done".
        done_pattern = r"done: .* is one of your devices"
        if os.environ.get("RULEBOOK_LEGACY"):
            got, buf = self._read_until(fj, r"Continue\? \[y/N\]", 60)
            assert got, "legacy joiner was not asked: " + buf[-300:]
            self._answer(fj, "y")
            done_pattern = r"Certified with your owner key"
        got, buf = self._read_until(fa, done_pattern, 60)
        if not got:
            _, jbuf = self._read_until(fj, r"\Z\A", 3)
            raise AssertionError("the owner never said done: owner=" + buf[-400:] + " joiner=" + jbuf[-500:])
        for pid, fd in ((pj, fj), (pa, fa)):
            if not self._ended(pid, fd, 20):              # to the end of its output
                self.last.setdefault("did_not_exit", []).append(pid)
            os.close(fd)
        self._up(j)

    do_code_join = lambda self, st, d: self._code_join(st, d)

    def do_cross_join(self, st, d):
        """The spoken-code ceremony with a joiner on another build than the
        owner: no question is ever asked; the owner's `add` ends, and its
        words are the outcome (`join`)."""
        owner, j = self.owner_of(st), self.devs[d]
        self.run(j, ["set", "name", m.host_name(d)])
        pa, fa = self._pty(owner, ["add", "--for", "device", "--via", "code"])
        got, buf = self._read_until(fa, r"press Enter for a generated pair", 20)
        assert got, "add did not ask for words: " + buf[-300:]
        self._answer(fa, "")
        got, buf = self._read_until(fa, r"or open https://tunlion\.net/j#(\S+)", 20)
        assert got, "add showed no code: " + buf[-300:]
        time.sleep(HUMAN_SECS)
        pj, fj = self._pty(j, ["join", got.group(1)])
        ended, status, text = self._finish(pa, fa, 180)
        self._finish(pj, fj, 20)
        for fd in (fa, fj):
            os.close(fd)
        self.last.setdefault("join", {})[d] = self._classify(status if ended else 124, buf + text)

    def _key_join(self, st, label, extra):
        owner, j = self.owner_of(st), self.devs[label]
        rc, out = self.run(owner, ["join-key", "create", *extra, "--phrase-file", "-", "--json"], stdin=self._phrase(st))
        tok = self._token_of(rc, out)
        env = self.daemon_env(j)
        env["TUNLION_JOIN_KEY"] = tok
        r = subprocess.run(self.prefix(j) + [self.bin_of(j), "up", "--detach", *self.up_flags(j), "--dir", j.inbox], env=env,
                           text=True, capture_output=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
        self.run(j, ["expose", str(j.port), "--peer", "mine"], timeout=30)
        self._serve_web(j)

    @staticmethod
    def _token_of(rc, out):
        """The token `join-key create --json` printed. A create that made none
        is the product's answer: report its words, never a missing key."""
        try:
            tok = json.JSONDecoder().raw_decode(out[out.index("{"):])[0].get("token")
        except ValueError:
            tok = None
        assert tok, f"join-key create made no token (exit {rc}): {out[-400:]}"
        return tok

    def _phrase(self, st):
        for l in st.labels:
            if self.devs[l].phrase:
                return self.devs[l].phrase
        raise Unsupported("no phrase")

    def do_group_join(self, st, d):
        self._key_join(st, d, ["--group", "ci"])

    def do_owned_join(self, st, d):
        self._key_join(st, d, ["--own-devices", "--name", m.host_name(d)])

    def do_legacy_join(self, st, d):
        """The legacy invitation file, by the PREVIOUS build's own flow: the
        owner mints it (`add --for device --out FILE`), the joiner claims it
        (`join FILE`). The record it leaves is the one the owner's fleet has."""
        owner, j = self.owner_of(st), self.devs[d]
        assert owner.version == m.PREVIOUS and j.version == m.PREVIOUS, "the invitation file is the previous build's flow"
        self.run(j, ["set", "name", m.host_name(d)])
        f = os.path.join(self.root, f"{d}-invite.txt")
        rc, out = self.run(owner, ["add", "--for", "device", "--out", f, "--yes"], timeout=60)
        assert rc == 0 and os.path.exists(f), "add --for device --out failed: " + out[-400:]
        rc, out = self.run(j, ["join", f, "--yes"], timeout=120, daemon=True)
        assert rc == 0, "join <invitation file> failed: " + out[-400:]
        self._up(j)

    def do_upgrade(self, st, d):
        """Stop the daemon, run the build under test on the same config
        directory, start it again. Nothing else is touched."""
        dev = self.devs[d]
        assert dev.version == m.PREVIOUS, f"{d} is already on the build under test"
        self._kill(dev)
        dev.version = m.HEAD
        self._up(dev)

    def do_owner_add(self, st, d):
        dev = self.devs[d]
        rc, out = self.run(dev, ["owner", "add", "--phrase-file", "-", "--yes"], stdin=self._phrase(st))
        assert rc == 0, out
        dev.phrase = self._phrase(st)

    def _name_of(self, viewer, d):
        """How `viewer` names device `d` on the command line: the name its
        devices list shows, or, for the viewer itself (never in its own list),
        the name it answers as."""
        if self.devs[d] is (self.devs[viewer] if isinstance(viewer, str) else viewer):
            return self.devs[d].current_name
        return self._name_seen(viewer, d)

    @classmethod
    def _drive_owner_screen(cls, fd, final, bound):
        """Read an owner screen to its one final question. A screen that lists
        items the removed device added asks `keep?` for each keepable one
        first, `[Y/n]` for a pre-ticked one (owner_plan::default_keep: another
        device's enrolment or name) and `[y/N]` otherwise; a person takes the
        default (Enter), and so does this. Returns (match of `final` or None,
        everything read)."""
        end, seen = time.time() + bound, ""
        item = r"keep\? \[(?:y/N|Y/n)\]"
        while time.time() < end:
            got, buf = cls._read_until(fd, rf"{final}|{item}", max(0.3, end - time.time()))
            seen += buf
            if not got:
                return None, seen
            if re.search(final, got.group(0)):
                return got, seen
            cls._answer(fd, "")
        return None, seen

    def _ceremony(self, owner, argv, question, what):
        """An owner action as a person does it on a primary: at a terminal,
        the screen, `y` to the ONE question, and the owner key signs (no
        phrase). Without a terminal the command only queues for `pending
        confirm` (F35), so the oracle drives the terminal ceremony the product
        has, and asserts it asks nothing else."""
        pid, fd = self._pty(owner, argv)
        got, buf = self._drive_owner_screen(fd, question, 60)
        assert got, f"{what} never asked: " + buf[-300:]
        self._answer(fd, "y")
        got, buf = self._read_until(fd, r"Sign with", 6)
        assert not got, f"{what} asked again after the owner's yes: " + buf[-300:]
        ended, status, text = self._finish(pid, fd, 20)
        os.close(fd)
        self._check_ceremony(what, ended, status, buf + text)

    def do_rename(self, st, d):
        owner = self.owner_of(st)
        new = f"{m.host_name(d)}-r{st.d(d).renames + 1}"
        self._ceremony(owner, ["devices", "rename", self._name_of(owner, d), new], r"Rename it\? \[y/N\]", "rename")
        self.devs[d].current_name = new

    def do_remove(self, st, d):
        # The owner-key device the model removes from: the removal is its own
        # until a live link carries it.
        owner = self.devs[m.remover(st, d)]
        self._ceremony(owner, ["remove", self._address(owner, d)], r"now\? \[y/N\]", "remove")
        # A device that was online at its removal is told, as signed state, so
        # its own status states its standing (not null: that is also a device
        # that never joined). One that was offline is told when it returns.
        if m.told_of_removal(st, owner.label, d):
            dev = self.devs[d]
            deadline = time.time() + 20
            while True:
                rc, out = self.run(dev, ["status", "--json"], timeout=30)
                try:
                    standing = json.loads(out).get("standing")
                except ValueError:
                    standing = None
                if (standing or {}).get("state") == "removed" or time.time() > deadline:
                    break
                time.sleep(0.5)
            assert (standing or {}).get("state") == "removed", f"{d} was never told it was removed: status standing={standing}"

    def do_grant(self, st, a, b):
        tgt = self.devs[b]
        rc, out = self.run(tgt, ["grant", self._address(tgt, a), "shell"])
        assert rc == 0, out

    def do_revoke(self, st, a, b):
        tgt = self.devs[b]
        g = self.j(tgt, ["grants"]).get("grants", [])
        key = self._key(a)
        for row in g:
            if "open a shell" in row.get("summary", ""):
                self.run(tgt, ["revoke", row["name"][:12]])
                return
        raise AssertionError("no shell grant to revoke")

    def do_restart(self, st, d):
        dev = self.devs[d]
        self._kill(dev)
        self._up(dev)

    def do_offline(self, st, d):
        self._kill(self.devs[d])

    def do_online(self, st, d):
        self._up(self.devs[d])

    def do_partition(self, st, d):
        raise Unsupported("partition needs namespaces (NetnsMesh)")

    def do_heal(self, st):
        raise Unsupported("partition needs namespaces (NetnsMesh)")

    def do_reset_device(self, st, d):
        dev = self.devs[d]
        self._kill(dev)
        rc, out = self.run(dev, ["reset", "--yes"])
        left = [f for f in os.listdir(dev.dir)]
        # The device that held an owner credential says, on its own screen, that
        # the credential stays listed until another owner device removes it.
        self.last["reset_says"] = {d: "owner credential stays listed" in out}
        dev.phrase = None
        dev.addr = None    # a reset device has a new key, so a new address
        self.last["reset_empty"] = {d: not left}
        # A fresh device again: its leftovers are gone.

    def do_remove_ghost(self, st, d):
        """The owner removes the OLD device a reset left behind, by the name it
        was listed under."""
        owner = self.owner_of(st)
        self._ceremony(owner, ["remove", min(st.d(d).held_creds)], r"now\? \[y/N\]", "remove of the reset device's old self")

    @staticmethod
    def _creds(out):
        """`credentials:  N/M live` of `owner list`, as "N/M" (None when the screen has none)."""
        got = re.search(r"credentials:\s+(\d+)/(\d+) live", out)
        return f"{got.group(1)}/{got.group(2)}" if got else None

    # probes
    def do_exec(self, st, a, b):
        self.last.setdefault("exec", {})[f"{a}>{b}"] = self._probe_exec(a, b)

    def do_send(self, st, a, b):
        self.last.setdefault("send", {})[f"{a}>{b}"] = self._probe_send(a, b)

    def do_ping_ip(self, st, a, b):
        pass   # `l3` is observed for every pair after every step

    def do_ping_name(self, st, a, b):
        pass   # `dns` likewise

    def _classify(self, rc, out):
        o = out.lower()
        if rc == 0:
            return "ok"
        # A primary that granted no shell refuses with the owner-shell
        # refusal ("opens a shell only to a device granted one"): not granted.
        if ("not granted" in o or "no shell access" in o or "capability not granted" in o
                or "opens a shell only to a device granted one" in o):
            return "not-granted"
        if "revoked" in o or "was removed from this mesh" in o:   # the owner removed it: the product says "removed"
            return "revoked"
        if "unknown device" in o or "no device named" in o or "not a member" in o or "holds no record" in o:
            return "not-member"
        # A peer of another build, refused at the link handshake (the channel
        # key exchange's or the direct protocol's version refusal).
        if ("of the link key exchange" in o or "another version of the direct link protocol" in o
                or "without the current pairing key exchange" in o):
            return "version"
        # exit 6 is the product's own word for "unreachable"; the text varies by where the link died
        if "cannot reach" in o or "could not establish" in o or "offline" in o or rc in (6, 124):
            return "offline"
        return "unnamed: " + out.strip().splitlines()[-1][:80] if out.strip() else "unnamed: silent"

    def _probe_exec(self, a, b):
        da = self.devs[a]
        rc, out = self.run(da, ["exec", self._name_seen(da, b) or m.host_name(b), "--", "hostname"], timeout=45)
        return self._classify(rc, out)

    def _probe_send(self, a, b):
        da, db = self.devs[a], self.devs[b]
        src = os.path.join(da.dir, "probe.bin")
        with open(src, "wb") as f:
            f.write(os.urandom(4096))
        want = hashlib.sha256(open(src, "rb").read()).hexdigest()
        rc, out = self.run(da, ["send", "--to", self._name_seen(da, b) or m.host_name(b), "--", src], timeout=60)
        if rc == 0:
            got = os.path.join(db.inbox, "probe.bin")
            if not (os.path.exists(got) and hashlib.sha256(open(got, "rb").read()).hexdigest() == want):
                return "unnamed: hash mismatch"
        return self._classify(rc, out)

    # ------------------------------------------------------------------ observe
    def _rows(self, d):
        return self.j(d, ["devices"]).get("data", {}).get("devices", [])

    def _key(self, label):
        d = self.devs[label]
        if d.key is None:
            d.key = (self.j(d, ["status"]).get("device") or {}).get("key")
        return d.key

    def _addr(self, label):
        """A device's overlay address, from itself: the one identity the owner's
        list shows for every row (a fleet row carries no device key)."""
        d = self.devs[label]
        if getattr(d, "addr", None) is None:
            d.addr = self.j(d, ["addr", "self"]).get("overlayV6")
        return d.addr

    def _address(self, viewer, label):
        """How `viewer` names `label` on a command line: the name it lists it
        by, or, for a device it has never met (cut off while the other joined),
        its full device key, which every device-taking command accepts for any
        device, known here or not. A grant made so is recorded on the target
        and takes effect once the two meet (the model: exec not-member while
        apart, ok after heal)."""
        return self._name_seen(viewer, label) or self._key(label)

    def _name_seen(self, viewer, label):
        """The name `viewer` addresses `label` by on the command line: its
        listed name, or, for a member through a join key, its key name (the
        list shows such a device by the name its link says, display only;
        it is addressed by key name, devices_view::key_member_rows)."""
        a = self._addr(label)
        for r in self._rows(viewer if not isinstance(viewer, str) else self.devs[viewer]):
            if a and r.get("address") == a:
                if (r.get("membership") or {}).get("by") == "key" and r.get("keyName"):
                    return r.get("keyName")
                return r.get("name")
        # a device known only from the owner's roster lists no address
        for r in self._rows(viewer if not isinstance(viewer, str) else self.devs[viewer]):
            if not r.get("address") and r.get("name") == self.devs[label].current_name:
                return r.get("name")
        return None

    LOOKS = [["status"], ["status", "--json"], ["devices"], ["devices", "--json"], ["id"], ["id", "--json"],
             ["grants"], ["addr"], ["expose", "--list"], ["pending"], ["history"], ["set"], []]

    def _looks_leave_empty(self, st):
        """A command that only looks makes nothing: on a fresh device (no
        setup, no join, or reset) every read verb leaves its config dir as it
        was, empty. Run on a scratch copy of that state: an empty directory."""
        out = {}
        if os.environ.get("RULEBOOK_LOOKS") == "0":     # a run against a build older than the invariant
            return out
        for l in st.labels:
            # The previous build's read verbs still write (fixed since): the
            # invariant is about the build under test.
            if self.devs[l].version == m.PREVIOUS or st.d(l).hist != m.FRESH or (os.path.isdir(self.devs[l].dir) and os.listdir(self.devs[l].dir)):
                continue
            scratch = tempfile.mkdtemp(prefix="look-", dir=os.path.dirname(self.devs[l].dir))
            env = dict(self.env(self.devs[l]), TUNLION_CONFIG_DIR=scratch)
            try:
                for args in self.LOOKS:
                    subprocess.run([self.bin_of(self.devs[l]), *args], env=env, text=True, capture_output=True,
                                   stdin=subprocess.DEVNULL, timeout=30)
                out[l] = not os.listdir(scratch)
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
        return out

    def observe(self, st):
        obs = {"names": {}, "l3": {}, "dns": {}, "members": [], "exec": {}, "send": {}}
        obs["looks_empty"] = self._looks_leave_empty(st)
        obs["join"] = dict(self.last.get("join", {}))
        up = [l for l in st.labels if st.d(l).online and st.d(l).hist != m.FRESH]
        key_label = {self._addr(l): l for l in up}
        deadline = time.time() + BOUND
        want = m.expect(st)
        if getattr(self, "action", None) in m.JOINS:
            obs["join_listing_after"] = self._join_listing_after(st, up, key_label, want)
        # Poll until the settled claims stop changing or the bound ends: an
        # observation after the bound is what the invariant is about.
        while True:
            self._mark_iter()
            # The probe's own service: `expose --peer mine` is a snapshot (F30
            # OPEN), so the oracle re-grants it to the members it lists now.
            self._expose_to_peers(up)
            names, members, listed = {}, set(), {}
            for v in up:
                if not m.believes_member(st, v):
                    continue
                rows = self._rows(self.devs[v])
                seen = {}
                # Listed as one of the owner's devices or a key member: the tiers
                # the member answer reads (a legacy delegated record is a row of
                # another tier and is not that).
                listed[v] = {key_label[r.get("address")] for r in rows
                             if r.get("address") in key_label and r.get("tier") in ("FLEET", "KEY")}
                for r in rows:
                    lab = key_label.get(r.get("address"))
                    if lab and r.get("tier") in ("FLEET", "KEY"):
                        seen[lab] = re.sub(r" \(key [0-9a-f ]+\)$", "", r.get("name", ""))
                        members.add(lab)
                if seen or st.d(v).hist in m.MEMBER:
                    seen[v] = st.d(v).name if st.d(v).hist in m.MEMBER else seen.get(v)
                    members.add(v) if st.d(v).hist in m.MEMBER else None
                names[v] = seen
            obs["names"], obs["members"] = names, sorted(members)
            # `owner list` on each owner-key device that is online: the
            # credentials it counts live and in all.
            if want.get("creds"):
                obs["creds"] = {v: self._creds(self.run(self.devs[v], ["owner", "list"])[1]) for v in want["creds"] if v in up}
            if any(st.d(l).hist in m.MEMBER and not st.d(l).online for l in st.labels):
                del obs["members"]      # an offline member cannot report: not observable, not compared
            l3, dns = self._probe_pairs(up, names)
            obs["l3"], obs["dns"] = l3, dns
            # One membership: what each viewer's own listing says, and what its
            # daemon said about each device on the way (the notice that a link
            # is "another owner's device", the l3-announce it ignored).
            obs["listing"] = {f"{v}>{x}": x in listed[v] for v in listed for x in up if x != v}
            obs["empty_listing"] = {v: not self._rows(self.devs[v]) for v in up if m.knows_own_removal(st, v)}
            obs["notice"], obs["ignored"] = self._daemon_verdicts(up)
            # Settled means every claim agrees, names included: a signed name
            # reaching a device is part of what the bound is about.
            obs["settled_after"] = round(time.time() - (deadline - BOUND), 1)
            # The listing is a claim the bound is about too: a joiner lists the
            # owner's devices once their Enrol has reached its store by gossip,
            # which can land after links and names agree (a group joiner has no
            # link or name to wait on at all).
            if time.time() > deadline or (oracle.settled(want, l3, names)
                                          and all(dns[k] == want["dns"][k] for k in dns if k in want["dns"])
                                          and all(want["creds"].get(v) == c for v, c in (obs.get("creds") or {}).items())
                                          and all(obs["listing"][k] == want["listing"][k]
                                                  for k in obs["listing"] if k in want.get("listing", {}))):
                break
        if obs.get("settled_after", 0) > SLOW_SETTLE:
            self._explain_slow(obs)
        if os.environ.get("RULEBOOK_TIMING"):
            import sys; print("settled_after", obs.get("settled_after"), file=sys.stderr, flush=True)
        if os.environ.get("RULEBOOK_VIEWS"):
            obs["views"] = self._views(up, names)
        obs.update({k: v for k, v in self.last.items()})
        cuts = self._heal_cuts()
        if cuts:
            obs["heal_cut"] = cuts
        return obs

    def _join_listing_after(self, st, up, key_label, want):
        """Seconds until every viewer's `devices` agrees with the model after
        a join: the admission crossing the links that already exist. Read
        back to back, listings only, until they agree or the join bound has
        passed (then the time it had reached, which the oracle refuses)."""
        t0 = time.time()
        while True:
            listing = {}
            for v in up:
                rows = self._rows(self.devs[v])
                held = {key_label[r.get("address")] for r in rows
                        if r.get("address") in key_label and r.get("tier") in ("FLEET", "KEY")}
                listing.update({f"{v}>{x}": x in held for x in up if x != v})
            took = round(time.time() - t0, 1)
            # Every row the model expects, a group viewer's row of an owner
            # device included: a member that refused a device's fleet hello
            # greets it again the moment its enrolment arrives, so no row
            # waits on a link to be rebuilt later.
            by_store = [k for k in listing if k in want.get("listing", {})]
            if all(listing[k] == want["listing"][k] for k in by_store):
                return took
            if took > m.JOIN_SETTLE_BOUND:
                return took

    def _probe_pairs(self, up, names):
        """`l3` and `dns` for every ordered pair of `up`, all at once: a poll
        costs one probe's time (a cut pair waits out its timeout), not the sum,
        so a settle is read to within one probe."""
        from concurrent.futures import ThreadPoolExecutor
        pairs = [(a, b) for a in up for b in up if a != b]
        if not pairs:
            return {}, {}
        with ThreadPoolExecutor(max_workers=2 * len(pairs)) as ex:
            l3 = {f"{a}>{b}": ex.submit(self._l3, a, b, names) for a, b in pairs}
            dns = {f"{a}>{b}": ex.submit(self._dns, a, b, names) for a, b in pairs}
            dns = {k: f.result() for k, f in dns.items()}
            # A lane that cannot observe name resolution answers None: omitted, not compared.
            return {k: f.result() for k, f in l3.items()}, {k: v for k, v in dns.items() if v is not None}

    def _watch_heal(self, st):
        """A heal is about to happen: note, for every online device that has
        not heard a removal, what its daemon logged so far, so the observation
        after the heal can read when its link came back and when it cut the
        removed device (`heal_cut`)."""
        self.heal_watch = {"at": time.time(), "pairs": []}
        removed = {f[1] for _, f in st.knows if isinstance(f, tuple) and f[0] == "out"}
        for v in st.labels:
            for d in sorted(removed):
                if v != d and st.d(v).online and m.believes_member(st, v) and not m.knows_of(st, v, ("out", d)):
                    self.heal_watch["pairs"].append((v, d, self._log_all(v)))

    def _log_all(self, label):
        try:
            with open(os.path.join(self.devs[label].dir, "daemon.log"), errors="replace") as f:
                return f.read().splitlines()
        except OSError:
            return []

    def _heal_cuts(self):
        """For each watched pair: when its link came back after the heal and how
        long after that the removed device was cut (seconds), and whether that
        is within one exchange (EXCHANGE_BOUND_S)."""
        w, out = getattr(self, "heal_watch", None), {}
        if not w:
            return out
        self.heal_watch = None
        for v, d, before in w["pairs"]:
            after = self._log_all(v)[len(before):]
            up, cut = heal_cut(before, after, m.host_name(d))
            out[f"{v}>{d}"] = {
                "link_up_after_heal_s": None if up is None else round(up - w["at"]),
                "cut_after_link_up_s": None if up is None or cut is None else cut - up,
                "within_one_exchange": up is not None and cut is not None and cut - up <= EXCHANGE_BOUND_S,
            }
        return out

    def _mark_iter(self):
        """A poll of the observation begins: what a daemon logged before the
        PREVIOUS poll is history (a joiner is not a member until the owner's
        enrolment reaches the daemon, and ignoring its announce until then is
        right), so a verdict is read from the last poll's window on."""
        self.iter_prev = dict(self.iter_cur)
        for label, d in self.devs.items():
            try:
                self.iter_cur[label] = os.path.getsize(os.path.join(d.dir, "daemon.log"))
            except OSError:
                self.iter_cur[label] = 0

    def _log_lines(self, label):
        """What this device's daemon logged since the previous poll began (the
        step's own start on the first poll)."""
        d = self.devs[label]
        try:
            with open(os.path.join(d.dir, "daemon.log"), errors="replace") as f:
                f.seek(self.iter_prev.get(label, self.log_from.get(label, 0)))
                return f.read().splitlines()
        except OSError:
            return []

    def _mark_logs(self):
        for label, d in self.devs.items():
            try:
                self.log_from[label] = os.path.getsize(os.path.join(d.dir, "daemon.log"))
            except OSError:
                self.log_from[label] = 0

    def _daemon_verdicts(self, up):
        """From each viewer's daemon log since the step began: `notice` is true
        when it met device x as "a device of another owner" (keyed by x's
        device key), `ignored` when it ignored x's l3-announce as coming from a
        non-member. A member must produce neither."""
        notice, ignored = {}, {}
        for v in up:
            lines = self._log_lines(v)
            for x in up:
                if x == v:
                    continue
                key = (self._key(x) or "").replace(" ", "")[:16]
                nm = self.devs[x].current_name
                notice[f"{v}>{x}"] = any("a device of another owner (" + key in l for l in lines) if key else False
                ignored[f"{v}>{x}"] = any("l3-announce from" in l and "not a member of the mesh" in l
                                           and ((key and key in l.replace(" ", "")) or nm in l) for l in lines)
        return notice, ignored

    def _views(self, up, names):
        """Three views of every link, each taken the way an owner takes it:
        `devices` (is the row online), `reach <device>` (is there a link) and a
        real `exec` (does it get there). No stale up, no stale down: they agree."""
        views = {}
        for a in up:
            da = self.devs[a]
            rows = {r.get("address"): r for r in self._rows(da)}
            for b in up:
                if a == b:
                    continue
                name = names.get(a, {}).get(b)
                row = rows.get(self._addr(b))
                if not name or row is None:
                    continue       # not listed: nothing to compare
                rc, out = self.run(da, ["reach", name, "--timeout", "10", "--json"], timeout=40)
                outcome = self._probe_exec(a, b)
                views[f"{a}>{b}"] = {"devices": self._row_online(row), "reach": rc == 0,
                                     "exec": outcome not in ("offline", "version")}
        return views

    @staticmethod
    def _row_online(row):
        v = row.get("online")
        if v is None:
            v = str(row.get("status", row.get("state", ""))).lower() in ("online", "up", "connected")
        return bool(v)

    def _explain_slow(self, obs):
        """A settle slower than the push bound says why: every daemon's gossip
        trace (who sent which message on which link, who received it, when),
        in the journey's output."""
        import sys
        print(f"SLOW SETTLE {obs.get('settled_after')}s: gossip trace per daemon", file=sys.stderr)
        for label, d in sorted(self.devs.items()):
            try:
                lines = [l.strip() for l in open(os.path.join(d.dir, "daemon.log")) if "gossip trace" in l]
            except OSError:
                continue
            for l in lines[-40:]:
                print(f"  {label}: {l}", file=sys.stderr)
        sys.stderr.flush()

    def _expose_to_peers(self, up):
        """Each device offers its port to the devices it lists now, by name.
        Idempotent."""
        for l in up:
            d = self.devs[l]
            peers = [self._name_seen(d, o) for o in up if o != l]
            peers = [p for p in peers if p]
            if peers:
                self.run(d, ["expose", str(d.port), "--peer", ",".join(peers)], timeout=30)

    def _l3(self, a, b, names):
        return self._by_name_over_proxy(a, b, names)

    def _dns(self, a, b, names):
        return self._by_name_over_proxy(a, b, names)

    def _by_name_over_proxy(self, a, b, names):
        da, db = self.devs[a], self.devs[b]
        target = names.get(a, {}).get(b)
        if not target:
            return False
        st = self.j(da, ["status"])
        label = (st.get("names") or {}).get("label")
        if label and "." not in target:
            target = f"{target}.{label}"    # qualified: the proxy takes it as a mesh device with no system resolver
        px = (st.get("proxy") or {})
        addr, tp = px.get("addr"), px.get("token_path")
        if not addr or not tp or not os.path.exists(tp):
            return False
        tok = open(tp).read().strip()
        try:
            r = subprocess.run(self.prefix(da) + ["curl", "-sS", "-m", "8", "-x", f"socks5h://tunlion:{tok}@{addr}",
                                f"http://{target}:{db.port}/"], capture_output=True, text=True, timeout=15)
            return r.stdout.strip() == b
        except Exception:
            return False
