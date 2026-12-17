#!/usr/bin/env python3
"""Stateful chaos fuzzer for tunlion (stage 1: real binaries, real kernel).

Three real daemons (alpha = owner, bravo and charlie = delegates enrolled with
a shell grant) each live in their own network namespace, routed through the
root namespace where the signaling backend runs. A SCHEDULE says which faults
to apply when (network impairment, partitions, signaling blackhole or reset,
SIGSTOP, SIGKILL and restart, backend restart) and which user operations to run
meanwhile (exec, send, reach, and `visit`: a transient device that enrolls,
lives briefly and vanishes). After every fault heals, ORACLES judge the run.

The fuzzer is greybox, in the AFL sense but over behaviour rather than
branches: a schedule that makes the daemons log a kind of line never seen
before is kept and mutated further. Nothing here is deterministic (real
clocks, real sockets), so every failure is replayed before it is reported, and
the reproduction rate is part of the finding.

Exit codes (same convention as scripts/flake-check.sh):
  0  clean            1  at least one hard finding
  3  refused: a precondition is unmet, so no result was produced
  4  the canary was NOT detected: the instrument is broken, every other
     result of this job is meaningless
  5  the harness itself crashed: a bug in this file, not in tunlion
  6  a REGRESSION: a finding whose signature the ledger (findings.json) marks
     fixed came back. Distinct from 1 on purpose: a fix was undone.

Every hard finding is tagged against the ledger and the shared store when it
is reported (NEW, KNOWN-OPEN, KNOWN-FLAKY, BY-DESIGN, REGRESSION; see
ledger.py). A tag never excuses a finding: a known one still exits 1.

Subcommands:
  hookcheck each test-hook "fault" alone must be clean (validates the list)
  canary    two-arm self-check: a known-broken daemon must be flagged and the
            same schedule on a healthy daemon must pass
  replay    run checked-in schedules (the PR gate)
  explore   mutate and run schedules until the time budget runs out (nightly)
  selftest  pure unit checks of the schedule machinery; no root needed
  ledger    the known findings (findings.json) by status, and what the shared
            store observed that the ledger does not hold yet

Run as root (network namespaces, tc, iptables). Daemons and CLI commands are
run as an unprivileged user with HOME inside the work dir, never as root: a
root daemon once rewrote sshd's trusted CA on a dev box.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def _load_sibling(name: str):
    # `python3 -I` keeps this file's directory off sys.path, so load by path.
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"chaos_{name}", HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LEDGER = _load_sibling("ledger")

DEVICES = ["alpha", "bravo", "charlie"]          # index i -> subnet 10.<net>.(i+1).0/24
OWNER = "alpha"
DELEGATES = ["bravo", "charlie"]

# Several independent WORLDS run on one machine at once (the daemons are idle
# most of a run, so one world leaves the machine mostly idle). Everything
# global to a world is derived from its slot k: namespaces chz<k>_<dev>,
# veths chz<k>r<i>/chz<k>n<i>, subnet 10.(90+k).0.0/16, backend port
# 8155+k, iptables chains CHZ<k>/CHZ<k>_IN/CHZ<k>_OUT, the slot lock
# /run/tunlion-chaos.slot<k>.lock and the work dir /tmp/chz.w<k>.*. A world
# only ever reaps and tears down its own slot. 10.89 is skipped: the
# single-world version used it, and a crashed old campaign may have left
# rules for it.
BASE_PORT = 8155
MAX_SLOTS = 16

# The CLI's own documented exit codes (cli/src/cli_def.rs, EXIT CODES). A code
# outside this set, a panic (101) or death by a signal we did not send is a
# finding in itself: the user got an answer the docs do not explain.
DOCUMENTED_RC = set(range(0, 14)) | {126, 127, 130, 141, 143}

# Per-operation wall-clock deadlines. The CLI gives up on a link after 45 s
# and says so; a command still running well past that is a hang, which is a
# finding even while faults are active.
OP_DEADLINE = {"exec": 75.0, "send": 90.0, "reach": 75.0, "status": 15.0, "doctor": 90.0}

SETTLE_SIGNALING = 90.0     # after heal: every daemon must report signaling connected
STORM_WINDOW = 30.0         # quiet window in which reconnects are counted
STORM_MAX_CONNECTS = 8      # per device per window; the 2026 storm made ~75
# The quiet window ends early when, STORM_QUIET_EXIT seconds in, no device has
# opened a single server connection. To be missed, a storm must stay silent
# for those first seconds and then fit 9+ connects into the rest: any storm
# steady enough to make 9 connects in 30 s (a gap under 3.4 s) shows up in
# the first 10 s. A device that connects at all gets the full 30 s window and
# the unchanged threshold. And a window already over the threshold is a
# finding at once (the counters only grow).
STORM_QUIET_EXIT = 10.0
LOOP_STALL_GRACE = 150.0    # a logged stall must be followed by recovery or exit
STALE_LINK_AFTER = 90.0     # O10: a peer silent this long should not still look warm

# VISITORS: transient devices that enroll with a reusable runner invitation,
# run `up` briefly and vanish with no goodbye (a lease worker whose VM is
# destroyed). The owner used to keep re-dialling every departed one forever and,
# once those dead links filled its link table, refused new enrollments
# (production, 2026-11-26; fix #735). A visitor is the op {"op": "visit",
# "src": "alpha", "dst": "vis<i>", "stay": s, "act": "none"|"send"}. Its device
# gets its own namespace at 10.<net>.(VISITOR_BASE+i).0/24 for its life only.
VISITOR_BASE = 10
MAX_VISITORS = 200
VISIT_STAY_MAX = 120.0
VISIT_JOIN_DEADLINE = 90.0  # the CLI gives up on an enrollment after 60 s itself
ENROLL_BOUND = 60.0         # O13: a visitor that enrolls slower than this is starved
VISIT_SEEN_DEADLINE = 45.0  # join done -> the owner must have answered the visitor
# O12: the stuck-retry ladder rebuilds a link at most MAX_ATTEMPTS times
# (crates/filament-peerloop/src/limits.rs) and then drops it. A departed peer
# established more often than that inside REDIAL_QUIET seconds that start
# REDIAL_GRACE after the last visitor left is being re-dialled without bound.
# A zombie was rebuilt about every 16 s, so the window holds 9 of them.
REDIAL_MAX = 5
REDIAL_GRACE = 5.0
REDIAL_QUIET = 150.0
# A whole visitor's life: join, being seen, one send, its stay, its removal.
OP_DEADLINE["visit"] = VISIT_JOIN_DEADLINE + VISIT_SEEN_DEADLINE + OP_DEADLINE["send"] + VISIT_STAY_MAX + 30.0

# O16: after heal, a daemon that says its signaling is connected must be
# HEARD on it. TCP doubles its retransmit timeout from at least 200 ms on every
# expiry, so a server socket in retransmit backoff UNHEARD_BACKOFF has had
# data unacknowledged for at least 0.2 * (2^7 - 1) = 25.4 s, and it is
# sampled again UNHEARD_RECHECK later, with every fault healed, to show the
# path is open and it still delivers nothing. Every write the daemon makes
# (an exec answer, a heartbeat, a pong) queues behind the lost one until a
# retransmit timer that, after a minute's outage, is a minute away: #761, a
# daemon resumed after the network healed whose answers waited 37 s while
# `status` said connected. The exec after heal only fails when its 15 s and
# its retry's fall inside that window; the socket says it directly.
UNHEARD_BACKOFF = 7
UNHEARD_RECHECK = 3.0

# CHAOS: device to device (FORWARD). CHAOS_IN: device to the backend (INPUT).
# CHAOS_OUT: the backend's replies to a device (OUTPUT), needed to isolate it.
# These are ROLE names; World.chain() maps a role to the world's own chain.
CHAINS = [("CHAOS", "FORWARD"), ("CHAOS_IN", "INPUT"), ("CHAOS_OUT", "OUTPUT")]

FAULTS = ["net.impair", "net.partition", "net.isolate", "sig.blackhole", "sig.reset",
          "proc.freeze", "proc.kill", "server.down", "disk.slow",
          "host.lockchurn"]
OPS = ["exec", "send", "reach", "status", "doctor"]

# Env hooks (test-hooks builds) that add INTERNAL faults with a designed
# recovery. Every entry must pass `chaos.py hookcheck` (the hook alone, no
# network fault, must be clean). TUNLION_TEST_DROP_FILE_END was here and
# produced a false finding: its recovery (the completion sweep) only runs once
# the sender's link is gone, and a confirmed send keeps the link up, so with
# the hook on every send fails by construction. The fuzzer may switch them on per daemon. Hooks that disable a
# recovery (NO_SIGNALING_RECONNECT, NO_DIRECT...) are not here: those are
# canaries, not faults.
RECOVERABLE_HOOKS = {
    "TUNLION_TEST_DIRECT_FLAKY": ["1"],
    # 1500 ms is the delay gate T3b uses to make a code transfer start on the
    # relay and switch to a direct path mid-stream (the #746 corruption).
    "TUNLION_TEST_DIRECT_DELAY_MS": ["500", "1500", "3000"],
    "TUNLION_TEST_ESTABLISH_DELAY_MS": ["500", "4000"],
    "TUNLION_TEST_DROP_PEER_LEFT": ["1"],
    "TUNLION_TEST_CORRUPT_ONCE": ["1"],
    # Not a test hook: the documented knob for the signaling silence watchdog
    # (default 15 s), as a device tuned to wake its radio less often would
    # run it. A slower watchdog is no fault in itself; what it takes away is
    # the watchdog hiding a transport that has no bound of its own. With 60 s
    # the watchdog probes after 60 s of silence and gives the link up after
    # 120 s, so a signaling write lost in an outage of a minute or more is
    # still queued behind its retransmit timer when the network comes back
    # (#761, O16). The kernel bound (TCP_USER_TIMEOUT) does not depend on it.
    "TUNLION_SIGNALING_SILENCE_MS": ["60000"],
}

# The same, for the COMMANDS a device runs (a schedule's `op_env`), for faults
# that live in the CLI rather than the daemon. `chaos.py hookcheck` validates
# them too. Only the owner sends, so they are drawn for the owner.
RECOVERABLE_OP_HOOKS = {
    # The warm link a send rides dies between the send adopting it and its
    # first write (#773: a LAN link reset in the same second), once per
    # command. A window of microseconds, so no network fault can aim at it.
    "TUNLION_TEST_WARM_LINK_DIES_AT_FIRST_WRITE": ["1"],
}


# Files a daemon creates while it runs. They are state of THAT process, not of
# the enrolled device, and a socket cannot be copied at all.
RUNTIME_FILES = shutil.ignore_patterns("*.sock", "up.pid", "up.exe", "up.ready", "up.inbox", "up.lock", "*.lock")


_ctx = threading.local()
_print_lock = threading.Lock()


def log(msg: str) -> None:
    w = getattr(_ctx, "world", None)
    tag = f" w{w}" if w is not None else ""
    with _print_lock:
        print(f"[chaos {time.strftime('%H:%M:%S')}{tag}] {msg}", flush=True)


class Aborted(Exception):
    """Another world stopped the campaign (canary failed, harness error)."""


# iptables from several worlds at once: -w waits for the xtables lock, and
# one in-process lock keeps nft transactions from racing each other.
_ipt_lock = threading.Lock()


def ipt(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    with _ipt_lock:
        return sh(["iptables", "-w", "10", *args], check=check, timeout=60)


class Refused(Exception):
    """A precondition is unmet; no result may be reported (exit 3)."""


def sh(cmd: list[str], check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> rc={r.returncode}: {r.stderr.strip()[:300]}")
    return r


def visitor_no(name: str) -> int | None:
    m = re.fullmatch(r"vis(\d{1,3})", name)
    return int(m.group(1)) if m and 1 <= int(m.group(1)) <= MAX_VISITORS else None


def dev_index(name: str) -> int:
    if name in DEVICES:
        return DEVICES.index(name) + 1
    i = visitor_no(name)
    if i is None:
        raise ValueError(f"not a device or visitor name: {name}")
    return VISITOR_BASE + i


# ----------------------------------------------------------------- schedule --
#
# A schedule is plain JSON so a finding can be checked in and replayed:
#   {"version": 1, "seed": 7, "hooks": {"bravo": {"ENV": "v"}},
#    "steps": [{"at": 4.0, "fault": "proc.freeze", "target": "bravo", "dur": 80},
#              {"at": 6.0, "op": "exec", "src": "bravo", "dst": "alpha"}]}
# A fault step is applied at `at` and healed at `at + dur`. An op step starts
# at `at` and runs concurrently with everything else.

def random_fault(rng: random.Random) -> dict:
    kind = rng.choice(FAULTS)
    step: dict = {"fault": kind, "at": round(rng.uniform(0, 20), 1),
                  "dur": round(rng.choice([3, 8, 15, 30, 60, 90]) * rng.uniform(0.7, 1.3), 1)}
    if kind == "net.partition":
        a, b = rng.sample(DEVICES, 2)
        step.update(a=a, b=b, proto=rng.choice(["all", "udp"]))
    elif kind == "server.down":
        step["dur"] = min(step["dur"], 40.0)
    elif kind == "host.lockchurn":
        pass                      # the machine's, no target
    else:
        step["target"] = rng.choice(DEVICES)
    if kind == "net.impair":
        step["args"] = {"loss": rng.choice([0, 5, 20, 50]), "delay_ms": rng.choice([0, 80, 400, 1500]),
                        "jitter_ms": rng.choice([0, 50, 300]), "dup": rng.choice([0, 0, 5]),
                        "reorder": rng.choice([0, 0, 25])}
    return step


def random_op(rng: random.Random) -> dict:
    kind = rng.choice(OPS)
    at = round(rng.uniform(0, 40), 1)
    if kind == "exec":
        src = rng.choice(DELEGATES)
        # The delegates grant each other shell (World.setup), so an exec may go
        # to the owner (a paired device) or to the other delegate (a fleet
        # sibling, dialled on the fleet secret when no daemon brokers it).
        op = {"op": "exec", "at": at, "src": src,
              "dst": OWNER if rng.random() < 0.6 else next(d for d in DELEGATES if d != src)}
        if rng.random() < 0.3:
            # A one-shot dialer: no local daemon to ride or broker through
            # (a machine with no `up`, as on Windows). See World.oneshot_env.
            op["oneshot"] = True
        if rng.random() < 0.2:
            # Bulk output to a slow reader: the stream must arrive whole.
            op["out_mib"] = rng.choice([8, 40])
            op["stall_s"] = rng.choice([0.0, 15.0])
        elif rng.random() < 0.15:
            # A command that stays connected: its own link to dst proves the
            # same identity as src's daemon and sits beside the daemon's
            # link for the whole hold (a `shell` left open).
            op["hold_s"] = rng.choice([30.0, 90.0])
        return op
    if kind == "send":
        op = {"op": "send", "at": at, "src": OWNER, "dst": rng.choice(DELEGATES),
              "kib": rng.choice([4, 256, 4096])}
        if rng.random() < 0.3:
            op["via"] = "stdout"
        elif rng.random() < 0.3:
            # A send that builds its own link instead of riding its daemon's
            # warm one (TUNLION_NO_WARM_REUSE=1): every send did before #754,
            # and the paths it takes (its own signaling client, its own dials
            # and re-dials) are unreachable from a warm send.
            op["cold"] = True
        return op
    if kind == "status":
        # Asking your own machine must answer fast, even with its daemon frozen.
        d = rng.choice(DEVICES)
        return {"op": "status", "at": at, "src": d, "dst": d}
    if kind == "doctor":
        src = rng.choice(DEVICES)
        return {"op": "doctor", "at": at, "src": src, "dst": rng.choice([x for x in DEVICES if x != src])}
    return {"op": "reach", "at": at, "src": OWNER, "dst": rng.choice(DELEGATES)}


def random_suspend(rng: random.Random) -> list[dict]:
    """A machine that drops off the network and is then suspended while
    offline (the lid closes: Wi-Fi goes, then the machine sleeps), and wakes
    after the network is back. Drawn as one pair, since two independent draws
    almost never line up so. The original #761 finding had this shape: a
    write the daemon made in its last seconds offline was still unacknowledged
    when it stopped, and the wake found a socket a minute deep in retransmit
    backoff (O16 judges that socket)."""
    d = rng.choice(DEVICES)
    at = round(rng.uniform(0, 10), 1)
    dur = round(rng.uniform(35, 85), 1)
    freeze_at = round(at + rng.uniform(5, 20), 1)
    wake = at + dur + rng.uniform(1, 10)
    return [{"fault": "net.isolate", "target": d, "at": at, "dur": dur},
            {"fault": "proc.freeze", "target": d, "at": freeze_at, "dur": round(wake - freeze_at, 1)}]


def random_schedule(rng: random.Random) -> dict:
    hooks: dict = {}
    if rng.random() < 0.3:
        d = rng.choice(DEVICES)
        k = rng.choice(sorted(RECOVERABLE_HOOKS))
        hooks[d] = {k: rng.choice(RECOVERABLE_HOOKS[k])}
    steps = [random_fault(rng) for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.1:
        steps += random_suspend(rng)
    steps += [random_op(rng) for _ in range(rng.randint(1, 4))]
    s = {"version": 1, "seed": rng.randrange(1 << 30), "hooks": hooks, "steps": steps}
    if rng.random() < 0.15:
        k = rng.choice(sorted(RECOVERABLE_OP_HOOKS))
        s["op_env"] = {OWNER: {k: rng.choice(RECOVERABLE_OP_HOOKS[k])}}
    return normalize(s)


def normalize(s: dict) -> dict:
    s["steps"].sort(key=lambda st: (st["at"], json.dumps(st, sort_keys=True)))
    return s


def mutate(parent: dict, rng: random.Random) -> dict:
    s = copy.deepcopy(parent)
    s["seed"] = rng.randrange(1 << 30)
    for _ in range(rng.randint(1, 3)):
        faults = [st for st in s["steps"] if "fault" in st]
        r = rng.random()
        if r < 0.22:
            s["steps"].append(random_fault(rng))
        elif r < 0.25:
            s["steps"].extend(random_suspend(rng))
        elif r < 0.40:
            s["steps"].append(random_op(rng))
        elif r < 0.55 and len(faults) > 1:
            s["steps"].remove(rng.choice(faults))
        elif r < 0.75 and s["steps"]:
            st = rng.choice(s["steps"])
            st["at"] = round(max(0.0, st["at"] + rng.uniform(-8, 8)), 1)
        elif r < 0.90 and faults:
            st = rng.choice(faults)
            st["dur"] = round(max(1.0, st["dur"] * rng.choice([0.25, 0.5, 2, 3])), 1)
        elif r < 0.95:
            k = rng.choice(sorted(RECOVERABLE_OP_HOOKS))
            env = s.setdefault("op_env", {}).setdefault(OWNER, {})
            if k in env:
                del env[k]
            else:
                env[k] = rng.choice(RECOVERABLE_OP_HOOKS[k])
        else:
            d = rng.choice(DEVICES)
            k = rng.choice(sorted(RECOVERABLE_HOOKS))
            s.setdefault("hooks", {}).setdefault(d, {})
            if k in s["hooks"][d]:
                del s["hooks"][d][k]
            else:
                s["hooks"][d][k] = rng.choice(RECOVERABLE_HOOKS[k])
    if not any("fault" in st for st in s["steps"]):
        s["steps"].append(random_fault(rng))
    return normalize(s)


def check_visits(s: dict) -> None:
    """A visit step names a visitor slot of its own: two steps sharing a name
    would share one namespace and one config."""
    names = [st["dst"] for st in s["steps"] if st.get("op") == "visit"]
    for st in s["steps"]:
        if st.get("op") == "send" and st.get("src") != OWNER:
            # World.setup invites the delegates with `--allow shell`, which is
            # their whole invitation ceiling: no transfer. A file from one is
            # refused by design ("outside the device's invitation ceiling"),
            # so such a step would only report the fixture as a bug.
            raise ValueError(f"send must be from {OWNER}: the delegates' ceiling has no transfer: {st}")
        if st.get("op") == "visit":
            if st.get("src") != OWNER or visitor_no(st["dst"]) is None:
                raise ValueError(f"visit must be from {OWNER} to vis<1..{MAX_VISITORS}>: {st}")
            if not 0 <= float(st.get("stay", 5.0)) <= VISIT_STAY_MAX or st.get("act", "none") not in ("none", "send"):
                raise ValueError(f"visit stay must be 0..{VISIT_STAY_MAX:.0f}s and act none|send: {st}")
    if len(names) != len(set(names)):
        raise ValueError(f"visitor names repeat in one schedule: {names}")
    if names and max(visitor_no(n) for n in names) >= MAX_VISITORS:
        raise ValueError(f"vis{MAX_VISITORS} is reserved for the final probe visitor")


def schedule_problem(s) -> str | None:
    """Why today's chaos.py would not run this schedule (None: it would).
    selftest holds every checked-in schedule to it; explore and
    `absorb.py --sync-repo` skip a grown schedule it refuses."""
    try:
        if not isinstance(s, dict) or s.get("version") != 1 or not s.get("steps"):
            return "not a version-1 schedule with steps"
        check_visits(s)
        for st in s["steps"]:
            if ("fault" in st) == ("op" in st):
                return f"a step must be a fault or an op: {st}"
            if "fault" in st and st["fault"] not in FAULTS:
                return f"unknown fault {st['fault']}"
            if "op" in st and st["op"] not in OPS + ["visit"]:
                return f"unknown op {st['op']}"
    except (ValueError, KeyError, TypeError) as e:
        return str(e)
    return None


def window_end(s: dict) -> float:
    ends = [st["at"] + st.get("dur", 0.0) for st in s["steps"] if "fault" in st]
    ends += [st["at"] for st in s["steps"] if "op" in st]
    return max(ends or [0.0])


# ---------------------------------------------------------- log signatures --
#
# The feedback signal. A daemon log line is reduced to its "kind": the
# timestamp is cut and every number, hex run, address, path and quoted value is
# replaced, then the first eight words are kept. A schedule is interesting
# when the union of kinds across all daemons contains one never seen before.

_TS = re.compile(r"^\S*\d{4}-\d\d-\d\dT[\d:.]+Z?\s*")
_SUBS = [
    (re.compile(r"'[^']*'|\"[^\"]*\"|`[^`]*`"), "Q"),
    # Signaling session ids (20 chars of base64url, e.g. zbpsKxXrSCsLQ9b-AAAX,
    # OuHC_pnAKaTFeDkwAAAN) are fresh every run and not hex, so they survived
    # every rule below: 652 of 712 kinds across 12 runs occurred in exactly
    # one run, every run looked "new", and the feedback steered nothing.
    # A run of 16+ id characters with a digit or an inner capital is an id;
    # words and snake_case names never are.
    (re.compile(r"(?<![\w-])(?=[\w-]{16,}(?![\w-]))(?=[\w-]*(?:\d|[a-z][A-Z]))[\w-]+"), "I"),
    (re.compile(r"(/[\w.\-]+)+"), "P"),
    (re.compile(r"\b[\da-f]{8,}\b", re.I), "H"),
    (re.compile(r"\b[\da-f]*:[\da-f:]{4,}\b", re.I), "H"),
    (re.compile(r"\d+(?:[.:]\d+)*"), "N"),
]


# Task and thread dump lines (the tree a stalled daemon prints) describe
# where it was parked, not what it did: each dump is a fresh set of lines,
# so counting them made any run with a dump look like new ground.
_DUMP = re.compile(r"^\s*(?:[\u2500-\u257f]|#\d+\s+0x|Thread \d+ )")


def line_kind(line: str) -> str | None:
    line = _TS.sub("", line.strip())
    if not line or _DUMP.match(line):
        return None
    for rx, rep in _SUBS:
        line = rx.sub(rep, line)
    words = line.split()[:8]
    return " ".join(words) if words else None


def kinds_of(text: str) -> set[str]:
    out = set()
    for ln in text.splitlines():
        k = line_kind(ln)
        if k:
            out.add(k)
    return out


# ------------------------------------------------------------------ world --

class World:
    """The fixture: namespaces, firewall chains, backend, three daemons."""

    def __init__(self, binary: Path, work: Path, py: str, slot: int = 0, lock=None):
        self.bin = binary
        self.work = work
        self.py = py
        self.k = slot
        self._lock = lock            # the slot lock, held for the world's life
        self.port = BASE_PORT + slot
        self.net = 90 + slot
        self.subnet = f"10.{self.net}.0.0/16"
        self.stop: threading.Event = threading.Event()
        self.uid, self.gid = self._pick_user()
        self.backend: subprocess.Popen | None = None
        self.server_down = 0          # overlapping server.down faults now active
        self.daemons: dict[str, subprocess.Popen | None] = {d: None for d in DEVICES}
        self.hooks: dict[str, dict] = {}
        self.op_env: dict[str, dict] = {}
        self.incarnation: dict[str, int] = {d: 0 for d in DEVICES}
        self.bin_sha = self._sha(binary)
        self.can_netem = False
        self.can_disk_load = False                       # disk.slow: set in net_up
        self.host_loads: list[subprocess.Popen] = []     # disk.slow / host.lockchurn loads now running
        self.snapshot = work / "snapshot"
        self.visitors: dict[str, subprocess.Popen] = {}   # visitor name -> its `up`
        self.visit_inv: Path | None = None               # this run's reusable invitation
        self.visitor_logs: dict[str, str] = {}           # this run's departed visitors' logs

    # -- preconditions ------------------------------------------------------
    @staticmethod
    def _pick_user() -> tuple[int, int]:
        uid = int(os.environ.get("SUDO_UID", "65534"))
        gid = int(os.environ.get("SUDO_GID", "65534"))
        if uid == 0:
            uid, gid = 65534, 65534
        return uid, gid

    @staticmethod
    def _sha(p: Path) -> str:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    # -- names of this world's slot ----------------------------------------
    def dev_ip(self, d: str) -> str:
        return f"10.{self.net}.{dev_index(d)}.1"

    def gw_ip(self, d: str) -> str:
        return f"10.{self.net}.{dev_index(d)}.254"

    def ns(self, d: str) -> str:
        return f"chz{self.k}_{d}"

    def veth_root(self, d: str) -> str:
        return f"chz{self.k}r{dev_index(d)}"

    def veth_dev(self, d: str) -> str:
        return f"chz{self.k}n{dev_index(d)}"

    def chain(self, role: str) -> str:
        return {"CHAOS": f"CHZ{self.k}", "CHAOS_IN": f"CHZ{self.k}_IN", "CHAOS_OUT": f"CHZ{self.k}_OUT"}[role]

    def preconditions(self) -> None:
        if os.geteuid() != 0:
            raise Refused("must run as root (network namespaces, tc, iptables)")
        if self._lock is None:
            raise Refused("world started without its slot lock")
        # The world's /16 must not be in use on this machine.
        r = sh(["ip", "-4", "-o", "addr", "show"], check=False)
        for ln in r.stdout.splitlines():
            if f" 10.{self.net}." in ln and "chz" not in ln:
                raise Refused(f"10.{self.net}.0.0/16 already in use here: {ln.strip()[:120]}")
        for tool in ["ip", "iptables", "tc", "setpriv", "ss"]:
            if not shutil.which(tool):
                raise Refused(f"missing tool: {tool}")
        if not os.access(self.bin, os.X_OK):
            raise Refused(f"binary not executable: {self.bin}")
        free = shutil.disk_usage(self.work).free
        if free < 2 << 30:
            raise Refused(f"less than 2 GiB free under {self.work} ({free >> 20} MiB)")
        if not (REPO / "backend" / "app.py").exists():
            raise Refused("backend/app.py not found")
        r = sh([self.py, "-c", "import flask, flask_socketio, eventlet"], check=False)
        if r.returncode != 0:
            raise Refused(f"backend python ({self.py}) lacks flask/flask_socketio/eventlet")

    def assert_binary_unchanged(self) -> None:
        now = self._sha(self.bin)
        if now != self.bin_sha:
            raise Refused(f"binary changed under the run: {self.bin_sha[:12]} -> {now[:12]}")

    # -- network ------------------------------------------------------------
    def reap_stale(self) -> None:
        """Kill what a previous campaign left behind IN THIS SLOT (we hold its
        lock, so whatever uses it is dead weight): processes inside the
        slot's namespaces, processes naming an older /tmp/chz.w<k>.* work dir
        or this slot's server URL, and anything on the slot's port (a stale
        backend would answer health checks with another campaign's state).
        Other slots are never touched: another campaign may own them."""
        mine = str(self.work)
        victims = set()
        for d in DEVICES + self.visitor_names_present():
            r = sh(["ip", "netns", "pids", self.ns(d)], check=False)
            victims |= {int(x) for x in r.stdout.split() if x.isdigit()}
        marks = [f"/tmp/chz.w{self.k}.", f"http://10.{self.net}."]
        for p in Path("/proc").iterdir():
            if not p.name.isdigit() or int(p.name) == os.getpid():
                continue
            try:
                cmd = (p / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                continue
            if any(m in cmd for m in marks) and mine not in cmd and "chaos.py" not in cmd:
                victims.add(int(p.name))
        victims.discard(os.getpid())
        r = sh(["ss", "-ltnpH", f"sport = :{self.port}"], check=False)
        victims |= {int(x) for x in re.findall(r"pid=(\d+)", r.stdout)}
        for pid in victims:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if victims:
            log(f"reaped {len(victims)} process(es) left by an earlier campaign")
            time.sleep(1)

    def net_up(self) -> None:
        self.reap_stale()
        self.net_down()
        sh(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
        for d in DEVICES:
            n, r, v = self.ns(d), self.veth_root(d), self.veth_dev(d)
            sh(["ip", "netns", "add", n])
            sh(["ip", "-n", n, "link", "set", "lo", "up"])
            sh(["ip", "link", "add", r, "type", "veth", "peer", "name", v])
            sh(["ip", "link", "set", v, "netns", n])
            sh(["ip", "addr", "add", f"{self.gw_ip(d)}/24", "dev", r])
            sh(["ip", "link", "set", r, "up"])
            sh(["ip", "-n", n, "addr", "add", f"{self.dev_ip(d)}/24", "dev", v])
            sh(["ip", "-n", n, "link", "set", v, "up"])
            sh(["ip", "-n", n, "route", "add", "default", "via", self.gw_ip(d)])
            # DNS inside a world fails at once, as on a machine with no
            # network. Without this the host's resolv.conf applies, and on
            # runners that list a forwarded resolver (Azure's 168.63.129.16)
            # every lookup is silently dropped: each daemon start then blocked
            # 24 s (measured), every run paid it, and a daemon restarted by
            # proc.kill came back 24 s late, so the same schedule meant a
            # different thing on different machines. `ip netns exec` binds
            # this file over /etc/resolv.conf.
            etc = Path("/etc/netns") / n
            etc.mkdir(parents=True, exist_ok=True)
            (etc / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        # CHAOS: device-to-device forwarding (partitions go first, then accept;
        # runners with docker default FORWARD to DROP). CHAOS_IN: device to
        # backend; a counting rule per device (SYNs = connection attempts,
        # measured OUTSIDE the daemon) precedes the fault rules.
        for role, hook in CHAINS:
            ipt(["-N", self.chain(role)])
            ipt(["-I", hook, "1", "-j", self.chain(role)])
        ipt(["-A", self.chain("CHAOS"), "-s", self.subnet, "-d", self.subnet, "-j", "ACCEPT"])
        for d in DEVICES:
            ipt(["-A", self.chain("CHAOS_IN"), "-s", self.dev_ip(d), "-p", "tcp", "--dport", str(self.port),
                 "--syn", "-m", "comment", "--comment", f"syn-{d}"])
        # Prove netem exists before any schedule relies on it.
        probe = self.veth_root(DEVICES[0])
        r = sh(["tc", "qdisc", "add", "dev", probe, "root", "netem", "delay", "1ms"], check=False)
        self.can_netem = r.returncode == 0
        if self.can_netem:
            sh(["tc", "qdisc", "del", "dev", probe, "root"], check=False)
        else:
            log(f"netem unavailable ({r.stderr.strip()[:120]}); net.impair is DISABLED for this run")
        # disk.slow loads the filesystem the daemons write to. On tmpfs an
        # fsync costs nothing, so the fault would be a no-op that reads as
        # applied: disable it instead.
        fs = sh(["stat", "-f", "-c", "%T", str(self.work)], check=False).stdout.strip()
        self.can_disk_load = fs not in ("tmpfs", "ramfs", "")
        if not self.can_disk_load:
            log(f"{self.work} is on {fs or 'an unknown filesystem'}; disk.slow is DISABLED for this run")

    def net_down(self) -> None:
        for role, hook in CHAINS:
            c = self.chain(role)
            while ipt(["-D", hook, "-j", c], check=False).returncode == 0:
                pass
            ipt(["-F", c], check=False)
            ipt(["-X", c], check=False)
        for d in DEVICES:
            sh(["ip", "netns", "del", self.ns(d)], check=False)
            sh(["ip", "link", "del", self.veth_root(d)], check=False)
            shutil.rmtree(Path("/etc/netns") / self.ns(d), ignore_errors=True)
        for v in self.visitor_names_present():
            self.visitor_remove(v)
        # Stray visitor veths and the blackholes left where visitors were.
        r = sh(["ip", "-o", "link", "show"], check=False)
        for m in re.finditer(rf"^\d+: (chz{self.k}r(\d+))[@:]", r.stdout, re.M):
            if int(m.group(2)) > VISITOR_BASE:
                sh(["ip", "link", "del", m.group(1)], check=False)
        r = sh(["ip", "route", "show", "type", "blackhole"], check=False)
        for m in re.finditer(rf"^blackhole (10\.{self.net}\.\d+\.0/24)", r.stdout, re.M):
            sh(["ip", "route", "del", "blackhole", m.group(1)], check=False)

    def syn_counts(self) -> dict[str, int]:
        """Every device's SYN counter, from one listing."""
        out = ipt(["-nvxL", self.chain("CHAOS_IN")]).stdout
        got = {}
        for d in DEVICES:
            for ln in out.splitlines():
                if f"syn-{d} " in ln + " ":
                    got[d] = int(ln.split()[0])
                    break
            else:
                raise RuntimeError(f"counting rule for {d} missing")
        return got

    # -- backend ------------------------------------------------------------
    def backend_start(self) -> None:
        if self.backend and self.backend.poll() is None:
            raise RuntimeError("backend_start with a backend already running (it would be orphaned)")
        env = dict(os.environ, PORT=str(self.port), FIL_ASYNC_MODE="eventlet", FIL_SELF_MONKEYPATCH="1",
                   FIL_CLAIM_LIMIT="1000000", FIL_PING_TIMEOUT="120", FIL_PING_INTERVAL="25")
        f = open(self.work / "backend.log", "ab")
        self.backend = subprocess.Popen([self.py, "app.py"], cwd=REPO / "backend", env=env,
                                        stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(60):
            if self.backend_healthy():
                return
            time.sleep(0.5)
        raise Refused("backend never became healthy (see backend.log)")

    def backend_healthy(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1) as s:
                s.sendall(b"GET /api/health HTTP/1.0\r\nHost: x\r\n\r\n")
                return b" 200 " in s.recv(200)
        except OSError:
            return False

    def backend_stop(self) -> None:
        if self.backend and self.backend.poll() is None:
            self.backend.terminate()
            try:
                self.backend.wait(5)
            except subprocess.TimeoutExpired:
                self.backend.kill()
                self.backend.wait()
        self.backend = None

    # -- devices ------------------------------------------------------------
    def cfg(self, d: str) -> Path:
        return self.work / "dev" / d

    def server(self, d: str) -> str:
        return f"http://{self.gw_ip(d)}:{self.port}"

    def env_for(self, d: str, extra: dict | None = None) -> dict:
        c = self.cfg(d)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(c / "home"),
               "XDG_CONFIG_HOME": str(c / "home" / ".config"), "XDG_RUNTIME_DIR": str(c / "run"),
               "TUNLION_CONFIG_DIR": str(c / "cfg"), "TUNLION_L2": "1", "TUNLION_NO_UPDATE_CHECK": "1",
               "LANG": "C.UTF-8", "NO_COLOR": "1"}
        env.update(extra or {})
        return env

    def as_dev(self, d: str, args: list[str]) -> list[str]:
        return ["ip", "netns", "exec", self.ns(d), "setpriv", f"--reuid={self.uid}", f"--regid={self.gid}",
                "--clear-groups", "--", str(self.bin), "--server", self.server(d)] + args

    def cli(self, d: str, args: list[str], timeout: float,
            extra_env: dict | None = None) -> tuple[int | None, str, str, float]:
        """Run one CLI command as device d. rc None means it overran `timeout`."""
        t0 = time.monotonic()
        # A schedule's `op_env` (diagnosis variants such as TUNLION_LOG, and
        # RECOVERABLE_OP_HOOKS)
        # reaches the commands a device runs; `hooks` reach only its daemon.
        env = {**getattr(self, "op_env", {}).get(d, {}), **(extra_env or {})}
        p = subprocess.Popen(self.as_dev(d, args), env=self.env_for(d, env), stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True,
                             start_new_session=True)
        try:
            out, err = p.communicate(timeout=timeout)
            return p.returncode, out, err, time.monotonic() - t0
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, err = p.communicate()
            return None, out, err, time.monotonic() - t0

    def oneshot_env(self, d: str) -> tuple[dict, Path]:
        """The env of a ONE-SHOT dialer on device d: the device's identity and
        state, but no local daemon to ride or to broker through (a machine
        that runs no `up`, as on Windows). Its config dir is a copy without the
        daemon's runtime files, so there is no control socket to find, and
        warm reuse is off. Returns (env, dir to remove afterwards)."""
        tmp = self.cfg(d) / f"oneshot-{random.randrange(1 << 40):x}"
        for attempt in range(5):
            try:
                shutil.copytree(self.cfg(d) / "cfg", tmp, symlinks=True, ignore=RUNTIME_FILES)
                break
            except (shutil.Error, OSError):
                # The daemon replaced a file while it was copied (tmp + rename).
                shutil.rmtree(tmp, ignore_errors=True)
                if attempt == 4:
                    raise
                time.sleep(0.2)
        subprocess.run(["chown", "-R", f"{self.uid}:{self.gid}", str(tmp)], check=True)
        return {"TUNLION_CONFIG_DIR": str(tmp), "TUNLION_NO_WARM_REUSE": "1"}, tmp

    def fresh_dirs(self) -> None:
        for d in DEVICES:
            c = self.cfg(d)
            for sub in ["cfg", "home/.config", "run", "drop", "files"]:
                (c / sub).mkdir(parents=True, exist_ok=True)
            os.chmod(c / "run", 0o700)
        os.chmod(self.work, 0o755)
        subprocess.run(["chown", "-R", f"{self.uid}:{self.gid}", str(self.work / "dev")], check=True)

    def daemon_start(self, d: str) -> None:
        self.incarnation[d] += 1
        logf = open(self.cfg(d) / f"daemon.{self.incarnation[d]}.log", "ab")
        env = self.env_for(d, self.hooks.get(d, {}))
        self.daemons[d] = subprocess.Popen(self.as_dev(d, ["up", "--dir", str(self.cfg(d) / "drop")]),
                                           env=env, stdout=logf, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL, start_new_session=True)

    def daemon_stop(self, d: str, sig: int = signal.SIGTERM) -> None:
        p = self.daemons.get(d)
        if not p or p.poll() is not None:
            return
        try:
            os.kill(p.pid, signal.SIGCONT)
            os.kill(p.pid, sig)
            p.wait(10)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.kill(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()

    # -- visitors -----------------------------------------------------------
    def visitor_names_present(self) -> list[str]:
        """Visitor namespaces of THIS slot that exist now."""
        r = sh(["ip", "netns", "list"], check=False)
        pre = f"chz{self.k}_"
        out = []
        for ln in r.stdout.splitlines():
            n = (ln.split() or [""])[0]
            if n.startswith(pre) and visitor_no(n[len(pre):]) is not None:
                out.append(n[len(pre):])
        return out

    def visitor_subnet(self, v: str) -> str:
        return f"10.{self.net}.{dev_index(v)}.0/24"

    def visitor_up(self, v: str) -> None:
        """A fresh machine: its own namespace, address and config, nothing
        left from a visitor of the same name in an earlier run."""
        self.visitor_remove(v)
        sh(["ip", "route", "del", "blackhole", self.visitor_subnet(v)], check=False)
        n, r, dv = self.ns(v), self.veth_root(v), self.veth_dev(v)
        sh(["ip", "netns", "add", n])
        sh(["ip", "-n", n, "link", "set", "lo", "up"])
        sh(["ip", "link", "add", r, "type", "veth", "peer", "name", dv])
        sh(["ip", "link", "set", dv, "netns", n])
        sh(["ip", "addr", "add", f"{self.gw_ip(v)}/24", "dev", r])
        sh(["ip", "link", "set", r, "up"])
        sh(["ip", "-n", n, "addr", "add", f"{self.dev_ip(v)}/24", "dev", dv])
        sh(["ip", "-n", n, "link", "set", dv, "up"])
        sh(["ip", "-n", n, "route", "add", "default", "via", self.gw_ip(v)])
        etc = Path("/etc/netns") / n
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        c = self.cfg(v)
        shutil.rmtree(c, ignore_errors=True)
        for sub in ["cfg", "home/.config", "run", "drop", "files"]:
            (c / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(c / "run", 0o700)
        subprocess.run(["chown", "-R", f"{self.uid}:{self.gid}", str(c)], check=True)

    def visitor_daemon_start(self, v: str) -> None:
        logf = open(self.cfg(v) / "daemon.1.log", "ab")
        self.visitors[v] = subprocess.Popen(self.as_dev(v, ["up", "--dir", str(self.cfg(v) / "drop")]),
                                            env=self.env_for(v), stdout=logf, stderr=subprocess.STDOUT,
                                            stdin=subprocess.DEVNULL, start_new_session=True)

    def visitor_vanish(self, v: str) -> None:
        """The machine is destroyed with no goodbye. Its traffic is dropped
        FIRST, so not even the FIN of a killed socket leaves (killing a
        process closes its sockets gracefully; a destroyed VM sends nothing),
        then every process in it dies and its namespace goes. Its subnet is
        blackholed so packets to it vanish silently, as they do towards a
        destroyed machine, instead of following the default route out."""
        ip = self.dev_ip(v)
        tag = f"chz-gone-{v}"
        C, C_IN, C_OUT = self.chain("CHAOS"), self.chain("CHAOS_IN"), self.chain("CHAOS_OUT")
        rules = [(C, ["-s", ip]), (C, ["-d", ip]), (C_IN, ["-s", ip]), (C_OUT, ["-d", ip])]
        for chain, r in rules:
            ipt(["-I", chain, "1", *r, "-m", "comment", "--comment", tag, "-j", "DROP"])
        try:
            self.visitor_remove(v)
            sh(["ip", "route", "replace", "blackhole", self.visitor_subnet(v)])
        finally:
            for chain, r in rules:
                ipt(["-D", chain, *r, "-m", "comment", "--comment", tag, "-j", "DROP"], check=False)

    def visitor_remove(self, v: str) -> None:
        p = self.visitors.pop(v, None)
        r = sh(["ip", "netns", "pids", self.ns(v)], check=False)
        for pid in {int(x) for x in r.stdout.split() if x.isdigit()} | ({p.pid} if p else set()):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if p:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                pass
        sh(["ip", "link", "del", self.veth_root(v)], check=False)
        sh(["ip", "netns", "del", self.ns(v)], check=False)
        shutil.rmtree(Path("/etc/netns") / self.ns(v), ignore_errors=True)

    def mint_visitor_invitation(self, uses: int) -> None:
        """One reusable runner invitation per run, as a lease pool uses one
        for every worker it brings up (`add --for runner --reuse N`)."""
        inv = self.cfg(OWNER) / "files" / f"visitors-{time.time_ns()}.inv"
        rc, out, err, _ = self.cli(OWNER, ["add", "--for", "runner", "--name", "visitor", "--reuse", str(uses),
                                           "--out", str(inv), "--yes", "--no-interactive"], 60)
        if rc != 0 or not inv.exists():
            raise Refused(f"instrument: visitor invitation not minted rc={rc}: {err.strip()[-300:]}")
        self.visit_inv = inv

    def list_warm(self, d: str, timeout: float = 3.0) -> list[dict] | None:
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(timeout)
            s.connect(str(self.cfg(d) / "cfg" / "control.sock"))
            s.sendall(b'{"op":"list-warm"}\n')
            buf = b""
            while not buf.endswith(b"\n"):
                c = s.recv(65536)
                if not c:
                    break
                buf += c
            s.close()
            return json.loads(buf).get("links") or []
        except (OSError, ValueError, AttributeError):
            return None

    def all_daemon_logs(self) -> dict[str, str]:
        out = {}
        for d in DEVICES:
            parts = []
            for f in sorted(self.cfg(d).glob("daemon.*.log")):
                parts.append(f.read_text(errors="replace"))
            out[d] = "\n".join(parts)
        return out

    def cap_status(self, d: str, timeout: float = 3.0) -> dict | None:
        for path in [self.cfg(d) / "cfg" / "control.sock"]:
            try:
                s = socket.socket(socket.AF_UNIX)
                s.settimeout(timeout)
                s.connect(str(path))
                s.sendall(b'{"op":"cap-status"}\n')
                buf = b""
                while not buf.endswith(b"\n"):
                    c = s.recv(65536)
                    if not c:
                        break
                    buf += c
                s.close()
                return json.loads(buf)
            except (OSError, ValueError):
                continue
        return None

    # -- one-time setup, then snapshot --------------------------------------
    def setup(self) -> None:
        self.fresh_dirs()
        self.backend_start()
        rc, out, err, _ = self.cli(OWNER, ["setup", "--posture", "files", "--primary-device", "--name", OWNER, "--phrase-out",
                                           str(self.cfg(OWNER) / "rec.txt"), "--yes"], 60)
        if rc != 0:
            raise Refused(f"setup failed rc={rc}: {err.strip()[-300:]}")
        self.daemon_start(OWNER)
        time.sleep(3)
        for d in DELEGATES:
            inv = self.cfg(OWNER) / "files" / f"{d}-inv.txt"
            rc, out, err, _ = self.cli(OWNER, ["add", "--for", d, "--allow", "shell", "--out", str(inv), "--yes"], 60)
            if rc != 0:
                raise Refused(f"add --for {d} failed rc={rc}: {err.strip()[-300:]}")
            dst = self.cfg(d) / "files" / "inv.txt"
            shutil.copy(inv, dst)
            os.chown(dst, self.uid, self.gid)
            rc, out, err, _ = self.cli(d, ["join", "--invite-file", str(dst), "--name", d, "--no-interactive"], 60)
            if rc != 0:
                raise Refused(f"join {d} failed rc={rc}: {err.strip()[-300:]}")
        # Let the fleet roster reach every device before the snapshot: a
        # delegate that never ran a daemon knows only the owner, so every run
        # would start with bravo not knowing charlie until the roster arrived
        # and an op in the first second failed with "no device named
        # 'charlie'" (O14, 2026-11-26), a world that had not settled.
        for d in DELEGATES:
            self.daemon_start(d)
        deadline = time.monotonic() + 90
        missing: dict = {}
        while time.monotonic() < deadline:
            missing = {}
            for d in DEVICES:
                _, out, err, _ = self.cli(d, ["devices"], 20)
                lack = [o for o in DEVICES if o != d and o not in out]
                if lack:
                    missing[d] = lack
            if not missing:
                break
            time.sleep(2)
        # The delegates grant each other shell, so an exec between fleet
        # siblings is a positive path (it must run), judged like one to the
        # owner. A sibling dial with no daemon goes over the fleet secret.
        granted = {}
        if not missing:
            for d in DELEGATES:
                other = next(x for x in DELEGATES if x != d)
                rc, out, err, _ = self.cli(d, ["grant", other, "shell"], 30)
                if rc != 0:
                    granted[d] = f"rc={rc}: {(err or out).strip()[-200:]}"
        for d in DEVICES:
            self.daemon_stop(d)
        if missing:
            raise Refused(f"setup: fleet roster did not reach every device in 90s: {missing}")
        if granted:
            raise Refused(f"setup: sibling shell grant failed: {granted}")
        if self.snapshot.exists():
            shutil.rmtree(self.snapshot)
        for d in DEVICES:
            shutil.copytree(self.cfg(d) / "cfg", self.snapshot / d, symlinks=True, ignore=RUNTIME_FILES)

    def stop_host_loads(self) -> None:
        for p in self.host_loads:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        self.host_loads = []
        for d in DEVICES:
            for f in self.cfg(d).glob("diskload-*.bin"):
                f.unlink(missing_ok=True)
        for f in list(self.work.glob("lockchurn-*")):
            f.unlink(missing_ok=True)

    def reset_for_run(self, hooks: dict) -> None:
        """Every run starts from the same enrolled state with fresh daemons."""
        self.stop_host_loads()
        for d in DEVICES:
            self.daemon_stop(d, signal.SIGKILL)
        for v in self.visitor_names_present():
            self.visitor_remove(v)
        self.visit_inv = None
        self.server_down = 0
        if not self.backend_healthy():
            self.backend_stop()
            self.backend_start()
        # Exactly one server per world: an extra listener on the port (the
        # backend uses SO_REUSEPORT) would take part of the connections.
        r = sh(["ss", "-ltnpH", f"sport = :{self.port}"], check=False)
        extra = {int(x) for x in re.findall(r"pid=(\d+)", r.stdout)} - {self.backend.pid}
        if extra:
            raise Refused(f"instrument: {len(extra)} extra server(s) on port {self.port}: {sorted(extra)}")
        for d in DEVICES:
            c = self.cfg(d)
            shutil.rmtree(c / "cfg", ignore_errors=True)
            shutil.copytree(self.snapshot / d, c / "cfg", symlinks=True)
            for f in c.glob("daemon.*.log"):
                f.unlink()
            # The previous run's side logs and send payloads: what is left in
            # a world's dir is then this run's alone (last-run-dev). Every
            # daemon was killed above, so none is still reading a payload.
            for pat in ("stdout-*.log", "bulk-exec-*.stderr", "files/chz-*.bin", "files/bulk-*.bin"):
                for f in c.glob(pat):
                    f.unlink(missing_ok=True)
            shutil.rmtree(c / "drop", ignore_errors=True)
            (c / "drop").mkdir()
        subprocess.run(["chown", "-R", f"{self.uid}:{self.gid}", str(self.work / "dev")], check=True)
        self.hooks = hooks
        self.incarnation = {d: 0 for d in DEVICES}
        for d in DEVICES:
            self.daemon_start(d)

    def teardown(self) -> None:
        self.stop_host_loads()
        for d in DEVICES:
            self.daemon_stop(d, signal.SIGKILL)
        self.backend_stop()
        self.net_down()


# ----------------------------------------------------------------- faults --
#
# Every fault returns an Applied record whose `engaged` callable is evaluated
# at heal time. A fault whose MECHANISM is absent at heal time (rule missing,
# qdisc missing, process not stopped) fails the run as an instrument error,
# never as a pass. Whether it BIT (counters moved) is recorded per fault and
# required in aggregate per campaign.

class Applied:
    def __init__(self, step: dict, heal, present, bit):
        self.step, self.heal, self.present, self.bit = step, heal, present, bit


def _ipt_counter(chain: str, comment: str) -> int:
    out = ipt(["-nvxL", chain]).stdout
    total = 0
    found = False
    for ln in out.splitlines():
        if f"/* {comment} */" in ln:
            total += int(ln.split()[0])
            found = True
    return total if found else -1


def apply_fault(w: World, st: dict, uid: str) -> Applied | None:
    k = st["fault"]
    tag = f"chz-{uid}"
    C, C_IN, C_OUT = w.chain("CHAOS"), w.chain("CHAOS_IN"), w.chain("CHAOS_OUT")
    if k == "net.impair":
        if not w.can_netem:
            return None
        a = st.get("args", {})
        spec = []
        if a.get("delay_ms"):
            spec += ["delay", f"{a['delay_ms']}ms"] + ([f"{a['jitter_ms']}ms"] if a.get("jitter_ms") else [])
        if a.get("loss"):
            spec += ["loss", f"{a['loss']}%"]
        if a.get("dup"):
            spec += ["duplicate", f"{a['dup']}%"]
        if a.get("reorder") and a.get("delay_ms"):
            spec += ["reorder", f"{a['reorder']}%"]
        if not spec:
            spec = ["loss", "10%"]
        devs = [(None, w.veth_root(st["target"])), (w.ns(st["target"]), w.veth_dev(st["target"]))]

        def tc(n, *args):
            return sh((["ip", "netns", "exec", n] if n else []) + ["tc", *args], check=False)
        # One netem qdisc per device, but impairments on the same device can
        # overlap. Each holds a place on a per-device stack: the newest active
        # spec is installed, and healing one re-installs what is still active
        # (or removes the qdisc when nothing is). Without this, the first heal
        # deleted the qdisc the other still relied on, and the second then
        # refused the whole campaign as "fault mechanism absent" (2026-11-26,
        # after 270 runs).
        stacks = w.__dict__.setdefault("netem_stacks", {})
        stack = stacks.setdefault(st["target"], [])
        token = object()
        stack.append((token, spec))

        def install(top):
            for n, dv in devs:
                tc(n, "qdisc", "replace", "dev", dv, "root", "netem", *top)
        install(spec)

        def heal():
            stack[:] = [(t, sp) for t, sp in stack if t is not token]
            if stack:
                install(stack[-1][1])
            else:
                for n, dv in devs:
                    tc(n, "qdisc", "del", "dev", dv, "root")

        def present():
            mine = any(t is token for t, _ in stack)
            return mine and all("netem" in tc(n, "qdisc", "show", "dev", dv).stdout for n, dv in devs)

        def bit():
            s = "".join(tc(n, "-s", "qdisc", "show", "dev", dv).stdout for n, dv in devs)
            sent = sum(int(x) for x in re.findall(r"Sent \d+ bytes (\d+) pkt", s))
            return sent > 0
        return Applied(st, heal, present, bit)

    if k == "net.partition":
        a, b = st["a"], st["b"]
        proto = [] if st.get("proto") == "all" else ["-p", "udp"]
        rules = [["-s", w.dev_ip(a), "-d", w.dev_ip(b)] + proto, ["-s", w.dev_ip(b), "-d", w.dev_ip(a)] + proto]
        for r in rules:
            ipt(["-I", C, "1", *r, "-m", "comment", "--comment", tag, "-j", "DROP"])

        def heal():
            for r in rules:
                ipt(["-D", C, *r, "-m", "comment", "--comment", tag, "-j", "DROP"], check=False)
        return Applied(st, heal, lambda: _ipt_counter(C, tag) >= 0,
                       lambda: _ipt_counter(C, tag) > 0)

    if k == "net.isolate":
        # The machine drops off every network at once (lid closed, Wi-Fi
        # gone): nothing in or out, to peers or to the server, no close sent.
        ip = w.dev_ip(st["target"])
        rules = [(C, ["-s", ip]), (C, ["-d", ip]), (C_IN, ["-s", ip]), (C_OUT, ["-d", ip])]
        for chain, r in rules:
            ipt(["-I", chain, "1", *r, "-m", "comment", "--comment", tag, "-j", "DROP"])

        def heal():
            for chain, r in rules:
                ipt(["-D", chain, *r, "-m", "comment", "--comment", tag, "-j", "DROP"], check=False)

        def present():
            return all(_ipt_counter(c, tag) >= 0 for c in (C, C_IN, C_OUT))
        return Applied(st, heal, present,
                       lambda: sum(max(0, _ipt_counter(c, tag)) for c in (C, C_IN, C_OUT)) > 0)

    if k in ("sig.blackhole", "sig.reset"):
        d = st["target"]
        target = ["-j", "DROP"] if k == "sig.blackhole" else ["-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]
        rule = ["-s", w.dev_ip(d), "-p", "tcp", "--dport", str(w.port), "-m", "comment", "--comment", tag]
        full = rule + (target[2:] if k == "sig.reset" else target)
        # Insert after the counting rules (1..3), so attempts are still counted.
        ipt(["-I", C_IN, str(len(DEVICES) + 1), *full])
        killed = 0
        if k == "sig.reset":
            # A rule only bites when a packet crosses it, and an idle signaling
            # socket can be silent for a whole ping interval (25 s). Abort the
            # live connections from the server side too (tcp_abort sends RST),
            # so the reset happens now and is provable.
            r = sh(["ss", "-K", "-tn", "dst", w.dev_ip(d), "sport", "=", f":{w.port}"], check=False)
            killed = max(0, len([ln for ln in r.stdout.splitlines() if "ESTAB" in ln or w.dev_ip(d) in ln]))

        def heal():
            ipt(["-D", C_IN, *full], check=False)
        return Applied(st, heal, lambda: _ipt_counter(C_IN, tag) >= 0,
                       lambda: killed > 0 or _ipt_counter(C_IN, tag) > 0)

    if k == "proc.freeze":
        d = st["target"]
        p = w.daemons.get(d)
        if not p or p.poll() is not None:
            return None
        os.kill(p.pid, signal.SIGSTOP)
        pid = p.pid

        def state():
            try:
                return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except OSError:
                return "?"
        # SIGSTOP is delivered asynchronously: read right after kill(), the
        # state is often still R/S. Wait (bounded) for the kernel to stop it,
        # so the mechanism is proven at apply time. Sampling only once here
        # and again at heal refused a whole campaign when a proc.kill inside
        # the freeze window had reaped the pid by heal time (2026-11-26).
        t_end = time.monotonic() + 2.0
        while state() != "T" and time.monotonic() < t_end:
            time.sleep(0.01)
        seen = {"T": state() == "T"}

        def heal():
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass

        def present():
            seen["T"] = seen["T"] or state() == "T"
            return seen["T"]
        return Applied(st, heal, present, present)

    if k == "proc.kill":
        d = st["target"]
        p = w.daemons.get(d)
        if not p or p.poll() is not None:
            return None
        os.kill(p.pid, signal.SIGKILL)
        p.wait()

        def heal():
            w.daemon_start(d)
        return Applied(st, heal, lambda: True, lambda: True)

    if k == "server.down":
        # Overlapping server.down steps: the server stays down until the LAST
        # one heals. Starting one backend per heal used to orphan the first
        # (the attribute was overwritten); the backend binds with
        # SO_REUSEPORT, so the orphan kept serving half the connections and
        # the world's daemons split across two servers that never see each
        # other (false refusals, and false findings of any kind).
        w.server_down += 1
        w.backend_stop()

        def heal():
            w.server_down -= 1
            if w.server_down == 0:
                w.backend_start()
        return Applied(st, heal, lambda: not w.backend_healthy() or True, lambda: True)

    if k == "host.lockchurn":
        # Other programs on the machine take and release file locks all the
        # time (package managers, editors, other daemons). Four threads that
        # flock and unlock their own files, about 7000 times a second in all at
        # 0.07 of a core (measured; with no pause it was 150000 at 1.8 cores,
        # and 12 worlds of that starved every daemon of CPU, which O11 then
        # reported as event-loop stalls on main): /proc/locks, which
        # every process on the machine shares, changes under any reader of it.
        # Bites a daemon that STARTS (or a command that looks for one) while it
        # runs, e.g. after a proc.kill heal.
        cnt = w.work / f"lockchurn-{uid}.count"
        code = ("import fcntl,os,sys,threading,time\n"
                "d,cnt=sys.argv[1],sys.argv[2]\n"
                "n=[0]\n"
                "def churn(i):\n"
                "    f=open(os.path.join(d,'lockchurn-%d-%d.lock'%(os.getpid(),i)),'w')\n"
                "    while True:\n"
                "        fcntl.flock(f,fcntl.LOCK_EX); fcntl.flock(f,fcntl.LOCK_UN); n[0]+=1\n"
                "        time.sleep(0.0005)\n"
                "for i in range(4): threading.Thread(target=churn,args=(i,),daemon=True).start()\n"
                "while True:\n"
                "    time.sleep(0.5); open(cnt,'w').write(str(n[0]))\n")
        p = subprocess.Popen([sys.executable, "-I", "-c", code, str(w.work), str(cnt)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        w.host_loads.append(p)

        def churned() -> int:
            try:
                return int(cnt.read_text() or 0)
            except (OSError, ValueError):
                return 0

        def heal():
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            if p in w.host_loads:
                w.host_loads.remove(p)
            cnt.unlink(missing_ok=True)
            for f in w.work.glob(f"lockchurn-{p.pid}-*.lock"):
                f.unlink(missing_ok=True)
        return Applied(st, heal, lambda: p.poll() is None, lambda: churned() > 0)

    if k == "disk.slow":
        # The disk is busy (a backup, an indexer, another tenant): a loop that
        # writes 128 MiB, fsyncs it and pauses 0.5 s, on the filesystem that
        # holds the target's config dir, for the fault's window. Each fsync a
        # daemon does then waits for that dirty data (ext4 commits its journal
        # in order). Measured on a lease: a 4 KiB fsync took 0.8 ms idle, 38 ms
        # on average and up to 290 ms under this loop. A loop of small dsync
        # writes barely loads it (the disk's write cache absorbs them); 512 MiB
        # with no pause loaded it so hard, with 12 worlds at once, that
        # baselines failed before any fault. The disk is the machine's, so
        # every device of the world, and other worlds, feel it: `target` only
        # picks where the load is written. Nothing knows a code site: an fsync
        # anywhere on an event loop is what it makes slow.
        if not w.can_disk_load:
            return None
        d = st["target"]
        f = w.cfg(d) / f"diskload-{uid}.bin"
        p = subprocess.Popen(["ip", "netns", "exec", w.ns(d), "sh", "-c",
                              f"while :; do dd if=/dev/zero of={f} bs=1M count=128 conv=fsync,notrunc "
                              f"status=none || exit 1; sleep 0.5; done"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        w.host_loads.append(p)
        wrote = {"max": 0}

        def size() -> int:
            try:
                n = f.stat().st_size
            except OSError:
                n = 0
            wrote["max"] = max(wrote["max"], n)
            return wrote["max"]

        def heal():
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            if p in w.host_loads:
                w.host_loads.remove(p)
            f.unlink(missing_ok=True)

        def present():
            size()
            return p.poll() is None
        return Applied(st, heal, present, lambda: size() > 0)
    raise ValueError(k)


# -------------------------------------------------------------------- ops --

def run_visit(w: World, st: dict, phase: str) -> dict:
    """One visitor's life: a fresh machine joins with the run's reusable
    runner invitation, runs `up`, proves the owner answers it (`reach` the
    owner until it does), optionally sends one file, stays `stay` seconds and
    vanishes with no goodbye. Never raises: a broken mechanism is recorded as
    `mech_error` and judged (refused) with the other visitors."""
    v = st["dst"]
    res = {"op": "visit", "src": st["src"], "dst": v, "phase": phase, "at": st.get("at"),
           "deadline": OP_DEADLINE["visit"], "rc": None, "ok": False, "lie": False, "joined": False,
           "seen": False, "m_start": time.monotonic(), "m_engaged": None, "m_gone": None,
           "stderr_tail": "", "stdout_tail": "", "mech_error": None}
    try:
        w.visitor_up(v)
        if w.visit_inv is None:
            raise RuntimeError("no visitor invitation was minted for this run")
        inv = w.cfg(v) / "files" / "inv.txt"
        shutil.copy(w.visit_inv, inv)
        os.chown(inv, w.uid, w.gid)
    except Exception as e:
        res["mech_error"] = f"visitor {v} could not be set up: {e}"
        w.visitor_remove(v)
        res["m_gone"] = time.monotonic()
        return res
    try:
        rc, out, err, el = w.cli(v, ["join", "--invite-file", str(inv), "--name", v, "--no-interactive"],
                                 VISIT_JOIN_DEADLINE)
        res.update(rc=rc, join_s=round(el, 2), joined=rc == 0)
        res["stderr_tail"] = (err or "").strip()[-400:]
        res["stderr_full"] = (err or "").strip()[-20000:]
        res["stdout_tail"] = (out or "").strip()[-200:]
        if rc != 0:
            return res
        w.visitor_daemon_start(v)
        t_seen = time.monotonic() + VISIT_SEEN_DEADLINE
        tries = []
        while time.monotonic() < t_seen:
            r_rc, _, r_err, r_el = w.cli(v, ["reach", OWNER], min(20.0, max(1.0, t_seen - time.monotonic())))
            tries.append({"rc": r_rc, "elapsed": round(r_el, 2), "stderr_tail": (r_err or "").strip()[-200:]})
            if r_rc == 0:
                res["seen"] = True
                res["m_engaged"] = time.monotonic()
                break
            p = w.visitors.get(v)
            if p is None or p.poll() is not None:
                break
            time.sleep(1.0)
        res["reach"] = tries[-6:]
        res["ok"] = res["seen"]
        if not res["seen"]:
            res["stderr_tail"] = "visitor joined but the owner never answered it: " + \
                (tries[-1]["stderr_tail"] if tries else "no reach attempt")
            return res
        if st.get("act") == "send":
            a = run_op(w, {"op": "send", "src": v, "dst": OWNER, "kib": 16}, phase)
            res["act"] = {k: a.get(k) for k in ("rc", "ok", "lie", "elapsed", "stderr_tail")}
        time.sleep(max(0.0, min(float(st.get("stay", 5.0)), VISIT_STAY_MAX)))
        return res
    finally:
        p = w.visitors.get(v)
        res["daemon_rc_before_vanish"] = None if p is None else p.poll()
        logf = w.cfg(v) / "daemon.1.log"
        try:
            w.visitor_vanish(v)
        except Exception as e:
            res["mech_error"] = f"visitor {v} could not be removed: {e}"
        res["m_gone"] = time.monotonic()
        res["gone_wall"] = time.time()
        if logf.exists():
            res["daemon_log"] = logf.read_text(errors="replace")[-200000:]


# A send whose receiver writes to stdout: `send --word` on src, a one-shot
# `receive <code> -y -o -` on dst, its stdout read slowly so the pipe fills (the
# shape of gate T3). Stdout cannot be rewound, so the oracle is about what the
# reader got: either end exiting 0 while those bytes are not the source is O7.
STDOUT_WORD = "gigantic-element"
STDOUT_CODE = re.compile(rb"gigantic-element-[0-9]{3,5}", re.I)


def stdout_send_verdict(src: bytes, got: bytes, send_rc: int | None, recv_rc: int | None) -> tuple[bool, bool]:
    """(ok, lie) for a send to stdout. Pure."""
    intact = hashlib.sha256(got).digest() == hashlib.sha256(src).digest()
    ok = send_rc == 0 and recv_rc == 0 and intact
    return ok, (send_rc == 0 or recv_rc == 0) and not intact


def send_to_stdout(w: World, st: dict, res: dict, deadline: float) -> None:
    src, dst = st["src"], st["dst"]
    t0 = time.monotonic()
    tag = f"{random.randrange(1 << 40):x}"
    f = w.cfg(src) / "files" / f"chz-{tag}.bin"
    data = os.urandom(st.get("kib", 4) * 1024)
    f.write_bytes(data)
    os.chown(f, w.uid, w.gid)
    slog = w.cfg(src) / f"stdout-send-{tag}.log"
    rlog = w.cfg(dst) / f"stdout-recv-{tag}.log"
    with open(slog, "wb") as so:
        # A code send and its receive are one-shot processes with their own
        # transport, not the daemon's, so the device's hooks must reach them
        # too or the paths those hooks open (a mid-transfer upgrade to direct)
        # are unreachable: replaying the pre-#746 tree found 0/24 corruptions
        # without this, while gate T3b finds it with the hook on both ends.
        sp = subprocess.Popen(w.as_dev(src, ["send", str(f), "--word", STDOUT_WORD]),
                              env=w.env_for(src, w.hooks.get(src, {})),
                              stdout=so, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                              start_new_session=True)
    code = None
    while time.monotonic() - t0 < deadline and sp.poll() is None:
        m = STDOUT_CODE.search(slog.read_bytes())
        if m:
            code = m.group(0).decode()
            break
        time.sleep(0.3)
    got = bytearray()
    recv_rc = None
    rerr = b""
    if code:
        with open(rlog, "wb") as re_:
            rp = subprocess.Popen(w.as_dev(dst, ["receive", code, "-y", "-o", "-", "--timeout", "60"]),
                                  env=w.env_for(dst, w.hooks.get(dst, {})), stdout=subprocess.PIPE, stderr=re_,
                                  stdin=subprocess.DEVNULL, start_new_session=True)

        def drain() -> None:
            while True:
                b = rp.stdout.read(65536)
                if not b:
                    return
                got.extend(b)
                time.sleep(0.05)

        th = threading.Thread(target=drain, daemon=True)
        th.start()
        try:
            recv_rc = rp.wait(max(1.0, deadline - (time.monotonic() - t0)))
        except subprocess.TimeoutExpired:
            os.killpg(rp.pid, signal.SIGKILL)
            rp.wait()
        th.join(10)
        rerr = rlog.read_bytes()
    # A code send waits for its code to be claimed (it advertises minutes).
    # When the receiver ended without getting a byte, a sender still waiting
    # is doing what it says, not hanging: stop it after a grace and judge the
    # receiver's own exit. A sender that outlives a receiver that DID get data
    # (or succeeded) is still a hang. (False O2 on 2026-11-26: receiver hit
    # "Can't reach the tunlion server" under 50% loss, sender kept waiting.)
    unclaimed = code is not None and recv_rc not in (None, 0) and not got
    wait_for = 30.0 if unclaimed else max(1.0, deadline - (time.monotonic() - t0))
    stopped_waiting = False
    try:
        send_rc = sp.wait(wait_for)
    except subprocess.TimeoutExpired:
        os.killpg(sp.pid, signal.SIGKILL)
        sp.wait()
        send_rc = None
        stopped_waiting = unclaimed
    ok, lie = stdout_send_verdict(data, bytes(got), send_rc, recv_rc)
    # The op's rc is the first end that did not succeed (None: a hang), so the
    # rc and silence oracles judge whichever end failed. A sender we stopped
    # while it waited for a claim is judged by the receiver's exit instead.
    if stopped_waiting:
        rc = recv_rc
    else:
        rc = send_rc if send_rc != 0 or not code else recv_rc
    err = (b"send: " + slog.read_bytes()[-10000:] + b"\nreceive: " + rerr[-10000:]).decode(errors="replace")
    res.update(rc=rc, elapsed=round(time.monotonic() - t0, 2), ok=ok, lie=lie, via="stdout",
               send_rc=send_rc, recv_rc=recv_rc, got_bytes=len(got), want_bytes=len(data),
               want_sha256=hashlib.sha256(data).hexdigest(), got_sha256=hashlib.sha256(got).hexdigest(),
               sender_stopped_waiting_for_claim=stopped_waiting)
    res["stderr_tail"] = err.strip()[-400:]
    res["stderr_full"] = err.strip()[-20000:]
    res["stdout_tail"] = ""


# Bulk exec output (`"out_mib"` on an exec op): the command on dst cats a file
# of that many MiB of random bytes; the CLI's stdout on src is read by a SLOW
# reader (paced to BULK_READ_BPS, and with `stall_s`, stopped that long after
# the first BULK_STALL_AFTER bytes), the shape of fetching results with
# `exec <worker> -- base64 ...` into a pipe. The output must arrive whole and
# byte-exact with the command's rc. A stream moves for as long as it takes, so
# the hang rule here is NO PROGRESS for the op's deadline (counted from the
# last byte read, or the end of the reader's own stall), with BULK_CAP as an
# overall bound.
BULK_READ_BPS = 8 << 20
BULK_STALL_AFTER = 4 << 20
BULK_CAP = 600.0


def exec_bulk(w: World, st: dict, res: dict, idle_deadline: float, extra: dict | None) -> None:
    src, dst = st["src"], st["dst"]
    tag = f"{random.randrange(1 << 40):x}"
    f = w.cfg(dst) / "files" / f"bulk-{tag}.bin"
    want = hashlib.sha256()
    size = int(st["out_mib"]) << 20
    with open(f, "wb") as fh:
        left = size
        while left:
            b = os.urandom(min(left, 1 << 20))
            want.update(b)
            fh.write(b)
            left -= len(b)
    os.chown(f, w.uid, w.gid)
    elog = w.cfg(src) / f"bulk-exec-{tag}.stderr"
    env = {**getattr(w, "op_env", {}).get(src, {}), **(extra or {})}
    t0 = time.monotonic()
    got = hashlib.sha256()
    prog = {"n": 0, "last": t0, "stall_end": t0}
    stall = float(st.get("stall_s", 0.0))
    try:
        with open(elog, "wb") as ef:
            p = subprocess.Popen(w.as_dev(src, ["exec", dst, "--", "/bin/cat", str(f)]), env=w.env_for(src, env),
                                 stdout=subprocess.PIPE, stderr=ef, stdin=subprocess.DEVNULL, start_new_session=True)

        def drain() -> None:
            stalled = stall <= 0
            while True:
                b = p.stdout.read(65536)
                if not b:
                    return
                got.update(b)
                prog["n"] += len(b)
                prog["last"] = time.monotonic()
                if not stalled and prog["n"] >= BULK_STALL_AFTER:
                    stalled = True
                    time.sleep(stall)
                    prog["stall_end"] = time.monotonic()
                time.sleep(len(b) / BULK_READ_BPS)
        th = threading.Thread(target=drain, daemon=True)
        th.start()
        rc = None
        why = ""
        while True:
            try:
                rc = p.wait(1.0)
                break
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            idle = now - max(prog["last"], prog["stall_end"])
            if idle > idle_deadline or now - t0 > BULK_CAP:
                why = (f"no output for {idle:.0f}s" if idle > idle_deadline else f"over the {BULK_CAP:.0f}s cap") + \
                      f" after {prog['n']} of {size} bytes"
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                break
        th.join(30)
        intact = prog["n"] == size and got.digest() == want.digest()
        res.update(want_sha256=want.hexdigest(), got_sha256=got.hexdigest())
        err = elog.read_bytes()[-20000:].decode(errors="replace").strip()
        res.update(rc=rc, elapsed=round(time.monotonic() - t0, 2), ok=(rc == 0 and intact), lie=(rc == 0 and not intact),
                   got_bytes=prog["n"], want_bytes=size, out_mib=st["out_mib"], stall_s=stall)
        if why:
            res["hang_why"] = why
        res["stderr_tail"] = err[-400:]
        res["stderr_full"] = err
        res["stdout_tail"] = ""
    finally:
        f.unlink(missing_ok=True)
        elog.unlink(missing_ok=True)


def run_op(w: World, st: dict, phase: str) -> dict:
    kind = st["op"]
    if kind == "visit":
        return run_visit(w, st, phase)
    src, dst = st["src"], st["dst"]
    # A held exec (`hold_s`) runs that long by design; its bound starts after.
    deadline = st.get("deadline", OP_DEADLINE[kind] + float(st.get("hold_s") or 0))
    res = {"op": kind, "src": src, "dst": dst, "phase": phase, "at": st.get("at"),
           "deadline": deadline}
    if kind == "exec":
        extra, tmp = None, None
        if st.get("oneshot"):
            try:
                extra, tmp = w.oneshot_env(src)
            except (shutil.Error, OSError, subprocess.CalledProcessError) as e:
                res.update(rc=None, ok=False, lie=False, stderr_tail="", stdout_tail="",
                           mech_error=f"one-shot config copy for {src} failed: {e}")
                return res
            res["oneshot"] = True
        try:
            if st.get("out_mib"):
                exec_bulk(w, st, res, deadline, extra)
                return res
            token = f"CHZ{random.randrange(1 << 40):x}"
            cmd = st.get("cmd") or ["/bin/echo", token]
            if st.get("hold_s"):
                # Stay connected for hold_s, then prove the command ran.
                cmd = ["/bin/sh", "-c", f"sleep {float(st['hold_s'])}; echo {token}"]
                res["hold_s"] = float(st["hold_s"])
            rc, out, err, el = w.cli(src, ["exec", dst, "--", *cmd], deadline, extra)
        finally:
            if tmp is not None:
                shutil.rmtree(tmp, ignore_errors=True)
        res.update(rc=rc, elapsed=round(el, 2), ok=(rc == 0 and token in out))
        res["lie"] = rc == 0 and token not in out
    elif kind == "send" and st.get("via") == "stdout":
        send_to_stdout(w, st, res, deadline)
        return res
    elif kind == "send":
        name = f"chz-{random.randrange(1 << 40):x}.bin"
        f = w.cfg(src) / "files" / name
        data = os.urandom(st.get("kib", 4) * 1024)
        f.write_bytes(data)
        os.chown(f, w.uid, w.gid)
        # `cold`: the send builds its own link instead of riding its daemon's
        # warm one, so it needs the server and the receiver's signaling.
        cold = {"TUNLION_NO_WARM_REUSE": "1"} if st.get("cold") else None
        rc, out, err, el = w.cli(src, ["send", str(f), "--to", dst], deadline, cold)
        got = None
        if rc == 0:
            for _ in range(20):
                hits = list((w.cfg(dst) / "drop").rglob(name))
                if hits and hits[0].stat().st_size == len(data):
                    got = hits[0].read_bytes()
                    break
                time.sleep(0.5)
        intact = got is not None and hashlib.sha256(got).digest() == hashlib.sha256(data).digest()
        res.update(rc=rc, elapsed=round(el, 2), ok=(rc == 0 and intact))
        # The payload is never kept (retention): its digest is, so an O7
        # verdict says which bytes were wanted and which arrived.
        res.update(file=name, want_bytes=len(data), want_sha256=hashlib.sha256(data).hexdigest(),
                   got_bytes=None if got is None else len(got),
                   got_sha256=None if got is None else hashlib.sha256(got).hexdigest())
        if st.get("cold"):
            res["cold"] = True
        # rc 0 with the file absent or different is the worst UX outcome there is.
        res["lie"] = rc == 0 and not intact
    elif kind == "status":
        rc, out, err, el = w.cli(src, ["status"], deadline)
        res.update(rc=rc, elapsed=round(el, 2), ok=rc == 0, lie=False)
    elif kind == "doctor":
        rc, out, err, el = w.cli(src, ["doctor", dst], deadline)
        res.update(rc=rc, elapsed=round(el, 2), ok=rc == 0, lie=False)
    else:
        rc, out, err, el = w.cli(src, ["reach", dst], deadline)
        res.update(rc=rc, elapsed=round(el, 2), ok=rc == 0, lie=False)
    res["stderr_tail"] = (err or "").strip()[-400:]
    res["stderr_full"] = (err or "").strip()[-20000:]
    res["stdout_tail"] = (out or "").strip()[-200:]
    return res


def op_label(r: dict) -> str:
    """The op's kind with its variants, e.g. `exec (one-shot)`."""
    tags = []
    if r.get("oneshot"):
        tags.append("one-shot")
    if r.get("cold"):
        tags.append("cold")
    if r.get("out_mib"):
        tags.append(f"{r['out_mib']} MiB")
    if r.get("hold_s"):
        tags.append(f"held {r['hold_s']:g}s")
    return r["op"] + (f" ({', '.join(tags)})" if tags else "")


def judge_op(r: dict) -> list[dict]:
    """UX oracles that hold for every operation, faults or not."""
    f = []
    who = f"{op_label(r)} {r['src']}->{r['dst']}"
    if r["rc"] is None:
        what = f"{who} still running after {r.get('deadline', OP_DEADLINE[r['op']]):.0f}s ({r['phase']})"
        if r.get("hang_why"):
            what = f"{who} stuck: {r['hang_why']} ({r['phase']})"
        f.append({"oracle": "O2-hang", "hard": True, "what": what})
        return f
    if r["rc"] == 101:
        f.append({"oracle": "O4-panic", "hard": True, "what": f"{who} panicked: {r['stderr_tail'][-200:]}"})
    elif r["rc"] < 0:
        f.append({"oracle": "O4-signal", "hard": True, "what": f"{who} died by signal {-r['rc']}"})
    elif r["rc"] not in DOCUMENTED_RC:
        f.append({"oracle": "O6-undocumented-rc", "hard": True, "what": f"{who} exited {r['rc']}"})
    if r.get("lie"):
        what = f"{who} exited 0 but the result was missing or wrong"
        if r.get("out_mib"):
            what = (f"{who} exited 0 but its stdout held {r.get('got_bytes')} bytes that are not the command's "
                    f"{r.get('want_bytes')}-byte output")
        if r.get("via") == "stdout":
            what = (f"{who} via stdout: send rc {r.get('send_rc')}, receive rc {r.get('recv_rc')}, "
                    f"but stdout held {r.get('got_bytes')} bytes that are not the {r.get('want_bytes')}-byte source")
        f.append({"oracle": "O7-false-success", "hard": True, "what": what})
    if r["rc"] not in (0, None) and not r["stderr_tail"]:
        f.append({"oracle": "O8-silent-failure", "hard": True,
                  "what": f"{who} failed (rc {r['rc']}) with nothing on stderr"})
    return f


# A failure message that tells the user the PEER is the problem: offline, not
# running `tunlion up`, never appeared. Matched loosely on purpose; the other
# conditions in judge_diagnosis carry the precision.
_BLAMES_PEER = re.compile(r"\boffline\b|is '?[\w-]+'? online|`tunlion up` (is not )?running|"
                          r"did not appear on the tunlion server|did not answer within|"
                          r"may be unresponsive|running a build without", re.I)
# A hint that names the path between the machines as a possible cause is not
# a misdiagnosis, even when it also allows that the peer went away.
_NAMES_PATH = re.compile(r"firewall|\bpath\b|relay|\bUDP\b|network between", re.I)
# Faults that really can make the peer look offline. A partition between two
# devices or a degraded link cannot: the peer is still up and announced.
_PEER_DOWN_FAULTS = {"proc.freeze", "proc.kill", "sig.blackhole", "sig.reset", "net.isolate"}
# A message that blames the RECEIVER'S STORAGE (a full disk, a name its
# filesystem refuses). The fuzzer never faults a disk, so on a schedule whose
# network fault touched the link this is the wrong cause (finding 83e2d5588e:
# a 4 KiB send whose link was down said bravo might be unable to save it).
_BLAMES_STORAGE = re.compile(r"full disk|name its filesystem refuses|unable to save", re.I)
# Faults that can cut or starve the data link between src and dst.
_LINK_FAULTS = {"net.impair", "net.isolate"}
# A message that says the problem is on this machine's side (#732, #736).
_BLAMES_SELF = re.compile(r"this machine's own connection|can't reach the tunlion server from this machine", re.I)
# Faults on a device's own network path that make such a message true.
_SELF_NET_FAULTS = {"net.impair", "net.isolate", "sig.blackhole", "sig.reset"}


def judge_local_status(r: dict, fault_windows: list[dict]) -> list[dict]:
    """O3b: a daemon keeps answering its OWN machine while only its network is
    faulted. `status` on a device whose daemon was not frozen or killed must
    not say "not responding": that is the event loop parked on network I/O,
    and the advice it prints (restart it) is wrong."""
    if r.get("op") != "status" or r.get("rc") != 6 or "t_start" not in r:
        return []
    if "not responding" not in (r.get("stderr_tail") or ""):
        return []
    lo, hi = r["t_start"], r["t_end"]
    for f in fault_windows:
        st = f["step"]
        end = f["end"] if f["end"] is not None else float("inf")
        if st["fault"] in ("proc.freeze", "proc.kill") and st.get("target") == r["src"] and f["start"] < hi and end > lo - 5:
            return []
    faults = sorted({f["step"]["fault"] for f in fault_windows})
    return [{"oracle": "O3b-unresponsive-during-network-fault", "hard": True,
             "what": f"status on {r['src']} said its daemon was not responding while no fault had frozen or "
                     f"killed it ({', '.join(faults)} active): {r['stderr_tail'][:200]}"}]


# O14: how long after a fault heals an op may still fail for that fault's
# sake (presence, ICE and the retry ladder settle; the post-heal probes judge
# recovery itself).
UNFAULTED_SETTLE = 30.0


def judge_unfaulted(r: dict, fault_windows: list[dict]) -> list[dict]:
    """O14: an op that failed while nothing was injected. Hooks in a schedule
    are RECOVERABLE by definition (hookcheck proves each one), so with no
    fault overlapping the op, nor ending within UNFAULTED_SETTLE before it,
    the op must succeed. Without this rule a schedule of hooks alone judged
    nothing about its ops: 24/24 code receives to stdout failed with
    "Permission denied" and every run was called clean (2026-11-26)."""
    if r.get("ok") or "t_start" not in r or r.get("op") == "visit":
        return []
    # t_start/t_end are rounded to 0.1 s and a fault applied in the same tick
    # can land while the op runs (a status at 2.2 next to a kill at 2.21 said
    # "not running"), so a fault starting up to 2 s after the op counts.
    lo, hi = r["t_start"] - UNFAULTED_SETTLE, r["t_end"] + 2.0
    for f in fault_windows:
        end = f["end"] if f["end"] is not None else float("inf")
        if f["start"] <= hi and end >= lo:
            return []
    rc = "hung" if r.get("rc") is None else f"rc {r.get('rc')}"
    tail = (r.get("stderr_tail") or "").strip().splitlines()[-1:] or [""]
    return [{"oracle": "O14-failed-unfaulted", "hard": True,
             "what": f"{op_label(r)} {r['src']}->{r['dst']} failed ({rc}) with no fault active or healed within "
                     f"{UNFAULTED_SETTLE:.0f}s: {tail[0][:200]}"}]


def judge_recovered(r: dict, fault_windows: list[dict]) -> list[dict]:
    """O15: an op that was still running UNFAULTED_SETTLE after every fault
    that overlapped it had healed, and then failed. O14 excuses an op any
    fault touched, so a command that lost its path during a fault and never
    found it again once the world was whole (a send that does not re-dial
    after a server outage) failed honestly by every other rule. The world was
    whole for as long as O14 gives anything to settle; the op had that time to
    recover in, as the post-heal probes (O1) do. A hang is O2's."""
    if r.get("ok") or r.get("rc") is None or "t_start" not in r or r.get("op") == "visit":
        return []
    lo, hi = r["t_start"], r["t_end"]
    touching = [f for f in fault_windows if _overlaps(f, lo, hi + 2.0)]
    if not touching or any(f["end"] is None for f in touching):
        return []
    healed = max(f["end"] for f in touching)
    # Every fault, not only those that touched the op: one still active or
    # just healed when it failed excuses it.
    if any(_overlaps(f, hi - UNFAULTED_SETTLE, hi + 2.0) for f in fault_windows):
        return []
    tail = (r.get("stderr_tail") or "").strip().splitlines()[-1:] or [""]
    return [{"oracle": "O15-no-recovery-in-op", "hard": True,
             "what": f"{op_label(r)} {r['src']}->{r['dst']} failed (rc {r['rc']}) {hi - healed:.0f}s after the "
                     f"last fault it overlapped had healed: {tail[0][:200]}"}]


def judge_diagnosis(r: dict, fault_windows: list[dict]) -> list[dict]:
    """O9: the command blamed the peer (offline, not running) while the peer
    was up: no fault that could take it offline overlapped the command (15 s
    of slack before it, for presence to settle), and the peer's daemon said it
    was connected to the server right after the failure."""
    if r.get("ok") or r.get("rc") in (None, 0) or "t_start" not in r:
        return []
    err = r.get("stderr_tail") or ""
    dst = r["dst"]
    lo, hi = r["t_start"] - 15.0, r["t_end"]
    # A message that puts the cause on THIS machine's own connection is a
    # claim we can check: it is right only if a fault on the source's own
    # network overlapped the command. Blaming a healthy own link is just as
    # wrong as blaming a healthy peer.
    if _BLAMES_SELF.search(err):
        src = r["src"]
        for f in fault_windows:
            st = f["step"]
            if not _overlaps(f, lo, hi):
                continue
            if st["fault"] == "server.down" or (st["fault"] in _SELF_NET_FAULTS and st.get("target") == src):
                return []
        return [{"oracle": "O9-misdiagnosis", "hard": True,
                 "what": f"{op_label(r)} {src}->{dst} blamed this machine's own connection (rc {r['rc']}), but no "
                         f"fault touched {src}'s network: {err[-180:]}"}]
    if _BLAMES_STORAGE.search(err):
        src = r["src"]
        for f in fault_windows:
            st = f["step"]
            if not _overlaps(f, lo, hi):
                continue
            on_link = (st["fault"] in _LINK_FAULTS and st.get("target") in (src, dst)) or \
                (st["fault"] == "net.partition" and {st.get("a"), st.get("b")} == {src, dst})
            if on_link:
                return [{"oracle": "O9-misdiagnosis", "hard": True,
                         "what": f"{op_label(r)} {src}->{dst} blamed {dst}'s storage (rc {r['rc']}) while a "
                                 f"{st['fault']} fault was on the link between them: {err[-180:]}"}]
    if not _BLAMES_PEER.search(err) or _NAMES_PATH.search(err):
        return []
    for f in fault_windows:
        st = f["step"]
        end = f["end"] if f["end"] is not None else float("inf")
        if not (f["start"] < hi and end > lo):
            continue
        if st["fault"] == "server.down":
            return []
        if st["fault"] in _PEER_DOWN_FAULTS and st.get("target") == dst:
            return []
    if r.get("dst_signaling_after") != "connected":
        return []
    return [{"oracle": "O9-misdiagnosis", "hard": True,
             "what": f"{op_label(r)} {r['src']}->{dst} told the user the peer was offline or not running "
                     f"(rc {r['rc']}), but {dst} was up and connected; real cause was elsewhere: "
                     f"{r['stderr_tail'][-180:]}"}]


def _overlaps(f: dict, lo: float, hi: float) -> bool:
    end = f["end"] if f["end"] is not None else float("inf")
    return f["start"] < hi and end > lo


def judge_visits(visits: list[dict], fault_windows: list[dict]) -> list[dict]:
    """Every visitor must ENGAGE (join, then be answered by the owner) or the
    run proves nothing about it, like a fault whose mechanism is absent. A
    broken mechanism, or a visitor that fails before any other visitor proved
    the path, refuses the run. A visitor that fails AFTER another one engaged
    is O13: the owner stopped admitting newcomers (the 2026-11-26 link-table
    starvation), unless a fault of the schedule overlapped it."""
    vs = sorted(visits, key=lambda r: r["t_start"])
    for r in vs:
        if r.get("mech_error"):
            raise Refused("instrument: " + r["mech_error"])
    engaged = [r["t_engaged"] for r in vs if r.get("t_engaged") is not None]
    if not engaged:
        r = vs[0]
        raise Refused(f"no visitor engaged; first, {r['dst']}: joined={r.get('joined')} rc={r.get('rc')}: "
                      f"{(r.get('stderr_tail') or '')[-240:]}")
    out = []
    for r in vs:
        lo, hi = r["t_start"], r["t_gone"]
        if r.get("t_engaged") is not None:
            if r.get("join_s", 0) > ENROLL_BOUND:
                out.append({"oracle": "O13-enrollment-starved", "hard": True,
                            "what": f"visitor {r['dst']} took {r['join_s']:.0f}s to enroll (bound {ENROLL_BOUND:.0f}s)"})
            continue
        if any(_overlaps(f, lo, hi) for f in fault_windows):
            r["excused"] = "a fault of the schedule overlapped this visitor"
            continue
        if not any(e < lo for e in engaged):
            raise Refused(f"visitor {r['dst']} did not engage and no visitor before it had proved the path "
                          f"(rc {r.get('rc')}): {(r.get('stderr_tail') or '')[-240:]}")
        what = ("could not enroll" if not r.get("joined") else "enrolled but the owner never answered it")
        out.append({"oracle": "O13-enrollment-starved", "hard": True,
                    "what": f"visitor {r['dst']} {what} after an earlier visitor had engaged "
                            f"(rc {r.get('rc')}): {(r.get('stderr_tail') or '')[-200:]}"})
    return out


def judge_probe(r: dict, departed: int) -> list[dict]:
    """O13, final arm: after every visitor left, one more must still enroll
    within ENROLL_BOUND and be answered by the owner."""
    if r.get("mech_error"):
        raise Refused("instrument: " + r["mech_error"])
    if r.get("joined") and r.get("join_s", 0) <= ENROLL_BOUND and r.get("seen"):
        return []
    if not r.get("joined"):
        what = f"could not enroll (rc {r.get('rc')}, {r.get('join_s', 0):.0f}s)"
    elif r.get("join_s", 0) > ENROLL_BOUND:
        what = f"took {r['join_s']:.0f}s to enroll (bound {ENROLL_BOUND:.0f}s)"
    else:
        what = "enrolled but the owner never answered it"
    return [{"oracle": "O13-enrollment-starved", "hard": True,
             "what": f"a new visitor {what} after {departed} visitor(s) had left: "
                     f"{(r.get('stderr_tail') or '')[-200:]}"}]


_ESTABLISH = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\s.*?\bESTABLISH peer=(\S+)", re.M)


def establish_events(text: str) -> list[tuple[int, str]]:
    """(epoch second, peer id) of every link the daemon (re)established."""
    import calendar
    return [(calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ")), m.group(2))
            for m in _ESTABLISH.finditer(text)]


def judge_redial(text: str, lo: float, hi: float, live: set[str], k: int = REDIAL_MAX) -> tuple[list[dict], dict]:
    """O12: in [lo, hi] every visitor is gone. A peer id, other than a live
    device's, that the owner established more than `k` times in that window is
    being re-dialled past the designed ladder (MAX_ATTEMPTS rebuilds, then
    drop). No ESTABLISH line in the whole log means debug logging is not
    reaching the file, so the rule could not see a storm: refused, never
    passed."""
    ev = establish_events(text)
    if not ev:
        raise Refused("instrument: the owner's log has no timestamped ESTABLISH line; O12 is blind")
    counts: dict[str, int] = {}
    for t, sid in ev:
        if int(lo) <= t <= hi and sid not in live:
            counts[sid] = counts.get(sid, 0) + 1
    out = [{"oracle": "O12-redial-departed", "hard": True,
            "what": f"alpha re-established departed peer {sid[:12]} {c} times in {hi - lo:.0f}s after every "
                    f"visitor had left (ladder bound {k})"}
           for sid, c in sorted(counts.items(), key=lambda x: -x[1]) if c > k]
    return out, counts


def visitor_oracles(w: World, visits: list[dict], t0: float, fault_windows: list[dict], verdict: dict) -> list[dict]:
    for r in visits:
        r["t_start"] = round(r.pop("m_start") - t0, 1)
        e = r.pop("m_engaged")
        r["t_engaged"] = None if e is None else round(e - t0, 1)
        r["t_gone"] = round(r.pop("m_gone") - t0, 1)
        log_text = r.pop("daemon_log", None)
        if log_text:
            w.visitor_logs[f"{r['dst']}-daemon.log"] = log_text
    found = judge_visits(visits, fault_windows)
    info: dict = {"visitors": len(visits), "engaged": sum(1 for r in visits if r.get("t_engaged") is not None)}
    verdict["visitors"] = info
    alpha = w.daemons.get(OWNER)
    if not alpha or alpha.poll() is not None:
        info["skipped"] = "the owner's daemon is not running"
        return found
    gone = max(r.get("gone_wall", 0.0) for r in visits)
    lo, hi = gone + REDIAL_GRACE, gone + REDIAL_GRACE + REDIAL_QUIET
    while time.time() < hi:
        if w.stop.is_set():
            raise Aborted()
        time.sleep(min(2.0, max(0.05, hi - time.time())))
    live = {l.get("pid") for l in (w.list_warm(OWNER) or []) if l.get("name") in DEVICES}
    f12, counts = judge_redial(w.all_daemon_logs()[OWNER], lo, hi, live)
    found += f12
    info["redial_window_s"] = round(hi - lo, 1)
    info["redial_counts"] = dict(sorted(counts.items(), key=lambda x: -x[1])[:20])
    used = max(visitor_no(r["dst"]) or 0 for r in visits)    # < MAX_VISITORS: check_visits
    pr = run_visit(w, {"op": "visit", "src": OWNER, "dst": f"vis{used + 1}", "stay": 0.0}, "probe")
    for k in ("m_start", "m_engaged", "m_gone"):
        pr.pop(k, None)
    if pr.get("daemon_log"):
        w.visitor_logs[f"vis{used + 1}-probe-daemon.log"] = pr.pop("daemon_log")
    info["probe"] = {k: pr.get(k) for k in ("dst", "rc", "joined", "join_s", "seen", "stderr_tail")}
    found += judge_probe(pr, len(visits))
    return found


# ------------------------------------------------------------- one run ---

def run_schedule(w: World, sched: dict, label: str) -> dict:
    """Execute one schedule end to end. Returns the verdict (never raises for
    product misbehaviour; raises Refused for fixture problems)."""
    t_wall = time.monotonic()
    w.assert_binary_unchanged()
    try:
        check_visits(sched)
    except ValueError as e:
        raise Refused(f"instrument: bad schedule: {e}")
    n_visits = sum(1 for st in sched["steps"] if st.get("op") == "visit")
    hooks = copy.deepcopy(sched.get("hooks", {}))
    if n_visits:
        # O12 reads the owner's ESTABLISH lines, which are debug level.
        hooks.setdefault(OWNER, {}).setdefault("TUNLION_LOG", "debug")
    w.visitor_logs = {}
    # Unfinished (None) until the verdict: a run that raised keeps full logs.
    w.last_run = {"label": label, "hard": None}
    w.reset_for_run(hooks)
    w.op_env = copy.deepcopy(sched.get("op_env", {}))
    verdict: dict = {"label": label, "schedule": sched, "findings": [], "ops": [], "faults": []}

    # Baseline: the fixture must work before any fault, or the run proves nothing.
    # No `dumps` here: every daemon is briefly 'noanswer' right after start.
    seen = wait_signaling(w, DEVICES, BASELINE_WAIT, allow_unreported=True)
    alive = {d: bool(w.daemons[d] and w.daemons[d].poll() is None) for d in DEVICES}
    dumps = verdict.setdefault("thread_dumps", {})
    for d, (st, _) in seen.items():
        if st == "noanswer" and alive[d]:
            dumps[d] = thread_dump(w.daemons[d].pid)
    rcs = {d: (w.daemons[d].returncode if w.daemons[d] else None) for d in DEVICES}
    sock = {d: (w.cfg(d) / "cfg" / "control.sock").exists() for d in DEVICES}
    start_findings, refusal = judge_baseline(seen, alive, rcs, sock, BASELINE_WAIT)
    if refusal:
        raise Refused(refusal)
    if start_findings:
        # A daemon that is up and does not answer is the product's fault, not
        # the fixture's: no fault was injected yet. A finding, never a refusal
        # (a refusal ends the campaign and blames the instrument).
        verdict["findings"].extend(start_findings)
        logs = w.all_daemon_logs()
        verdict["kinds"] = sorted(set().union(*(kinds_of(t) for t in logs.values())))
        verdict["hard"] = [f for f in verdict["findings"] if f["hard"]]
        verdict["wall_s"] = round(time.monotonic() - t_wall, 1)
        verdict["evidence_logs"] = {f"{d}-daemon.log": t for d, t in logs.items()}
        for d, dump in dumps.items():
            verdict["evidence_logs"][f"{d}-threads.txt"] = dump
        w.last_run = {"label": label, "hard": [f["oracle"] for f in verdict["hard"]]}
        record_run(w, verdict)
        return verdict
    verdict["unreported_signaling"] = sorted(d for d, v in seen.items() if v[0] == "unreported")
    base = run_op(w, {"op": "exec", "src": "bravo", "dst": OWNER}, "baseline")
    if not base["ok"]:
        raise Refused(f"baseline exec bravo->alpha failed rc={base['rc']}: {base['stderr_tail'][-200:]}")
    if n_visits:
        w.mint_visitor_invitation(n_visits + 1)     # +1: the final probe visitor

    t0 = time.monotonic()
    active: list[tuple[float, Applied]] = []
    timeline: list[dict] = []
    threads: list[threading.Thread] = []
    results: list[dict] = []
    lock = threading.Lock()
    pending = list(sched["steps"])
    n = 0
    while pending or active:
        now = time.monotonic() - t0
        while pending and pending[0]["at"] <= now:
            st = pending.pop(0)
            if "fault" in st:
                n += 1
                ap = apply_fault(w, st, f"{os.getpid()}-{n}")
                if ap:
                    active.append((st["at"] + st["dur"], ap))
                    timeline.append({"step": st, "start": now, "end": None, "ap": ap})
                    log(f"  t={now:5.1f} apply {json.dumps(st, sort_keys=True)}")
                else:
                    verdict["faults"].append({"step": st, "skipped": True})
            else:
                def go(st=st):
                    t_s = time.monotonic() - t0
                    r = run_op(w, st, "fault-window")
                    r["t_start"], r["t_end"] = round(t_s, 1), round(time.monotonic() - t0, 1)
                    if not r["ok"]:
                        r["dst_signaling_after"] = sig_state(w, st["dst"])[0]
                    with lock:
                        results.append(r)
                th = threading.Thread(target=go, daemon=True)
                th.start()
                threads.append(th)
        for item in list(active):
            end, ap = item
            if end <= now:
                present = ap.present()
                bit = ap.bit()
                if ap.step["fault"] == "net.isolate" and ap.step["dur"] >= STALE_LINK_AFTER:
                    verdict["findings"].extend(stale_links(w, ap.step["target"], ap.step["dur"]))
                ap.heal()
                active.remove(item)
                for tl in timeline:
                    if tl["ap"] is ap:
                        tl["end"] = now
                verdict["faults"].append({"step": ap.step, "present": present, "bit": bit})
                log(f"  t={now:5.1f} heal  {ap.step['fault']} present={present} bit={bit}")
                if not present:
                    raise Refused(f"instrument: fault mechanism absent at heal time: {ap.step}")
        if w.stop.is_set():
            raise Aborted()
        time.sleep(0.2)
    for th in threads:
        th.join(max(OP_DEADLINE.values()) + 30)
    verdict["ops"].extend(results)
    fault_windows = [{"step": tl["step"], "start": tl["start"], "end": tl["end"]} for tl in timeline]
    verdict["fault_windows"] = [{"fault": f["step"]["fault"], "start": round(f["start"], 1),
                                 "end": None if f["end"] is None else round(f["end"], 1)} for f in fault_windows]
    for r in results:
        if r.get("mech_error") and r["op"] != "visit":
            raise Refused("instrument: " + r["mech_error"])
    for r in results:
        if r["op"] == "visit":
            if not r.get("mech_error"):
                verdict["findings"].extend(judge_op(r))
            continue
        verdict["findings"].extend(judge_op(r))
        verdict["findings"].extend(judge_diagnosis(r, fault_windows))
        verdict["findings"].extend(judge_local_status(r, fault_windows))
        verdict["findings"].extend(judge_unfaulted(r, fault_windows))
        verdict["findings"].extend(judge_recovered(r, fault_windows))

    # After heal: every daemon reconnects, every path works, nobody storms.
    alive = [d for d in DEVICES if w.daemons[d] and w.daemons[d].poll() is None]
    for d in DEVICES:
        if d not in alive:
            rc = w.daemons[d].returncode if w.daemons[d] else None
            verdict["findings"].append({"oracle": "O3-daemon-died", "hard": True,
                                        "what": f"{d} daemon exited (rc {rc}) without being killed by the schedule"})
    seen = wait_signaling(w, alive, SETTLE_SIGNALING, allow_unreported=True,
                          dumps=verdict.setdefault("thread_dumps", {}))
    for d, (st, raw) in seen.items():
        if st == "down":
            verdict["findings"].append({"oracle": "O1-no-recovery", "hard": True,
                                        "what": f"{d} signaling not connected {SETTLE_SIGNALING:.0f}s after heal: {raw}"})
    for d in alive:
        if w.cap_status(d) is None:
            verdict["findings"].append({"oracle": "O3-unresponsive", "hard": True,
                                        "what": f"{d} daemon does not answer its control socket after heal"})
            if d not in verdict["thread_dumps"]:
                verdict["thread_dumps"][d] = thread_dump(w.daemons[d].pid)
    # O16: connected, but heard? Before the checks below, so only the daemons'
    # own sockets are there to sample.
    verdict["findings"].extend(unheard_signaling(w, [d for d, (st, _) in seen.items() if st == "connected"]))
    post = []
    # A send to a paired device rides its daemon's warm link, which a
    # signaling outage does not touch, so it says nothing about whether the
    # receiver can be reached on the server again. The cold sends do: each
    # builds a fresh link through the server and the receiver's signaling.
    # Without them a daemon that never reconnects its signaling passes every
    # check here (the canary's broken arm went unflagged on the warm build).
    for st in [{"op": "exec", "src": "bravo", "dst": OWNER}, {"op": "exec", "src": "charlie", "dst": OWNER},
               {"op": "send", "src": OWNER, "dst": "bravo", "kib": 64},
               {"op": "send", "src": OWNER, "dst": "charlie", "kib": 64},
               {"op": "send", "src": OWNER, "dst": "bravo", "kib": 64, "cold": True},
               {"op": "send", "src": OWNER, "dst": "charlie", "kib": 64, "cold": True}]:
        r = run_op(w, st, "after-heal")
        if not r["ok"] and r["rc"] is not None:
            r2 = run_op(w, st, "after-heal-retry")
            post.append(r2)
            verdict["findings"].append({"oracle": "O1-first-try-after-heal", "hard": not r2["ok"],
                                        "what": f"{st['op']}{' (cold)' if st.get('cold') else ''} "
                                                f"{st['src']}->{st['dst']} failed after heal "
                                                f"(rc {r['rc']}: {r['stderr_tail'][-160:]}); retry ok={r2['ok']}"})
        post.append(r)
    verdict["ops"].extend(post)
    for r in post:
        verdict["findings"].extend(judge_op(r))
    # Quiet window, started AFTER the checks above so the CLI's own server
    # connections are not counted: only the daemons talk to the server now.
    verdict["storm"] = storm_window(w)
    for d, c in verdict["storm"]["syns"].items():
        if c > STORM_MAX_CONNECTS:
            verdict["findings"].append({"oracle": "O5-reconnect-storm", "hard": True,
                                        "what": f"{d} opened {c} server connections in the post-heal window"})

    # Visitors: every one engaged, the owner lets go of the departed ones,
    # and a newcomer is still admitted (O12, O13). After the storm window, so
    # the checks above keep their meaning.
    visits = [r for r in results if r["op"] == "visit"]
    if visits:
        verdict["findings"].extend(visitor_oracles(w, visits, t0, fault_windows, verdict))

    logs = w.all_daemon_logs()
    for d, text in logs.items():
        if "panicked at" in text:
            line = next(ln for ln in text.splitlines() if "panicked at" in ln)
            verdict["findings"].append({"oracle": "O4-daemon-panic", "hard": True, "what": f"{d}: {line[-240:]}"})
        # O11: the daemon's own per-iteration budget (PR #731, test-hooks
        # builds). One busy pass over 1 s is an await parked on the event
        # loop: the #729 bug class, caught even when it recovers.
        for m in re.finditer(r"LOOP-BUDGET-EXCEEDED (\d+) (\S+)", text):
            verdict["findings"].append({"oracle": "O11-loop-budget", "hard": True,
                                        "what": f"{d} event loop busy {m.group(1)} ms in one pass ({m.group(2)})"})
        stalls = [m.start() for m in re.finditer(r"event loop stalled", text)]
        if stalls and "event loop recovered" not in text[stalls[-1]:] and d in alive:
            verdict["findings"].append({"oracle": "O3-stalled-loop", "hard": True,
                                        "what": f"{d} logged an event-loop stall and never recovered or exited"})
    verdict["kinds"] = sorted(set().union(*(kinds_of(t) for t in logs.values())))
    verdict["hard"] = [f for f in verdict["findings"] if f["hard"]]
    verdict["elapsed_s"] = round(time.monotonic() - t0, 1)
    verdict["wall_s"] = round(time.monotonic() - t_wall, 1)
    if verdict["hard"]:
        # Confirm and minimize replay the schedule and overwrite the daemon
        # logs. Keep the logs of THIS run, the one that failed.
        verdict["evidence_logs"] = {f"{d}-daemon.log": t for d, t in logs.items()}
        verdict["evidence_logs"].update(getattr(w, "visitor_logs", {}))
        for d, dump in (verdict.get("thread_dumps") or {}).items():
            verdict["evidence_logs"][f"{d}-threads.txt"] = dump
        bl = w.work / "backend.log"
        if bl.exists():
            verdict["evidence_logs"]["backend.log"] = bl.read_text(errors="replace")[-400000:]
    w.last_run = {"label": label, "hard": [f["oracle"] for f in verdict["hard"]]}
    record_run(w, verdict)
    return verdict


def storm_window(w: World, window: float = STORM_WINDOW, quiet_exit: float = STORM_QUIET_EXIT,
                 poll: float = 1.0, clock=time.monotonic, sleep=time.sleep, counts=None) -> dict:
    """Count each device's server connection attempts for up to `window`
    seconds. Ends early on a device over STORM_MAX_CONNECTS (counters only
    grow: the full window could not clear it) or, after `quiet_exit`
    seconds, when NO device has made a single attempt (see STORM_QUIET_EXIT
    for what that can miss). Returns the counts and the time it watched."""
    counts = counts or w.syn_counts
    base = counts()
    t0 = clock()
    c = {d: 0 for d in base}
    while True:
        sleep(poll)
        el = clock() - t0
        now = counts()
        c = {d: now[d] - base[d] for d in base}
        if any(v > STORM_MAX_CONNECTS for v in c.values()):
            why = "over"
            break
        if el >= window:
            why = "full"
            break
        if el >= quiet_exit and not any(c.values()):
            why = "quiet"
            break
    return {"syns": c, "watched_s": round(clock() - t0, 1), "ended": why}


def record_run(w: "World", verdict: dict) -> None:
    """Every run leaves a record, clean or not: what was applied, whether it
    bit, every operation's exit code and latency, which rules fired. A clean
    record is the evidence of what was exercised."""
    if not getattr(w, "out", None):
        return
    runs = w.out / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    with _out_lock:
        _run_seq[0] += 1
        n = _run_seq[0] - 1
    rec = {k: verdict.get(k) for k in ("label", "schedule", "faults", "fault_windows", "ops", "findings", "elapsed_s",
                                       "unreported_signaling", "storm", "wall_s", "visitors")}
    rec["world"] = w.k
    rec["kinds_count"] = len(verdict.get("kinds", []))
    if not verdict.get("hard"):
        rec["ops"] = [slim_op(o) for o in rec.get("ops") or []]
    safe = re.sub(r"[^\w.-]", "_", re.sub(r"\.json$", "", verdict["label"]))[:60]
    (runs / f"{n:04d}-w{w.k}-{safe}.json").write_text(json.dumps(rec, indent=1, sort_keys=True))


BASELINE_WAIT = 60.0


def judge_baseline(seen: dict, alive: dict, rcs: dict, sock: dict, limit: float) -> tuple[list[dict], str | None]:
    """The baseline, before any fault: (findings, refusal). Pure.

    'noanswer' used to refuse the run whatever its cause, so a daemon that was
    RUNNING but never served its control socket (a product bug: the elected
    daemon misread /proc/locks and judged itself not the daemon) was reported
    as an unready fixture, and it ended whole campaigns. Now: a running daemon
    that does not answer is a hard finding; one that exited, or a signaling
    link that is down, is still a refusal, and says which."""
    findings: list[dict] = []
    refused: list[str] = []
    for d, (st, raw) in sorted(seen.items()):
        if st in ("connected", "unreported"):
            continue
        if st == "noanswer" and alive.get(d):
            findings.append({"oracle": "O3-unresponsive-at-start", "hard": True,
                             "what": f"{d} daemon is running but does not answer its control socket "
                                     f"{limit:.0f}s after start, before any fault (socket file "
                                     f"{'present' if sock.get(d) else 'absent'})"})
        elif st == "noanswer":
            refused.append(f"{d} daemon exited (rc {rcs.get(d)}) before answering its control socket")
        else:
            refused.append(f"{d} signaling {st}: {raw}")
    if refused:
        return findings, f"baseline: not ready after {limit:.0f}s: " + "; ".join(refused)
    return findings, None


def sig_state(w: World, d: str) -> tuple[str, object]:
    """('connected' | 'down' | 'unreported' | 'noanswer', raw signaling object).

    'unreported' means the daemon answered cap-status without a signaling
    object (some code paths, such as the no-self-heal baseline a canary
    selects, do not track it). It is never counted as recovered."""
    rep = w.cap_status(d)
    if rep is None:
        return "noanswer", None
    sig = rep.get("signaling")
    # The test-hooks no-self-heal path answers {"connected": false,
    # "state": "unknown"} while connected: it does not track the link.
    if not sig or sig.get("state") in (None, "unknown"):
        return "unreported", sig
    return ("connected" if sig.get("state") == "connected" else "down"), sig


def thread_dump(pid: int) -> str:
    """Where every thread of a wedged process is. Kernel wait channels and
    stacks tell a thread blocked in a syscall from an idle runtime whose task
    awaits a future that never resolves; gdb (if present, and if the binary
    has symbols: CHAOS_SYMBOLS=1 in run-on-lease.sh) names the functions."""
    parts = []
    for t in sorted(Path(f"/proc/{pid}/task").glob("*"), key=lambda x: int(x.name)):
        def rd(name):
            try:
                return (t / name).read_text(errors="replace").strip()
            except OSError:
                return "?"
        parts.append(f"--- tid {t.name} comm={rd('comm')} wchan={rd('wchan')}\n{rd('stack')}")
    if shutil.which("gdb"):
        r = sh(["gdb", "-p", str(pid), "-batch", "-nx", "-ex", "set pagination off",
                "-ex", "thread apply all bt 40"], check=False, timeout=60)
        parts.append("=== gdb thread apply all bt\n" + r.stdout[-60000:])
    return "\n".join(parts)


def stale_links(w: World, gone: str, secs: float) -> list[dict]:
    """O10 (soft until tunlion documents a detection bound): after `gone` has
    been silent on every network for `secs`, a peer that still reports a warm
    link to it routes commands into a dead link (seen in production on
    2026-11-25: 'link still live; deferring drop' for 90 minutes)."""
    out = []
    for d in DEVICES:
        if d == gone:
            continue
        rep = w.cap_status(d) or {}
        for l in rep.get("links") or []:
            if l.get("name") == gone and l.get("warm"):
                out.append({"oracle": "O10-stale-link", "hard": False,
                            "what": f"{d} still reports a warm link to {gone} after {secs:.0f}s of total silence: {l}"})
    return out


def server_sockets(ss_out: str) -> dict[str, dict]:
    """`ss -tinH` output (one socket line, then its indented info line) to
    {local:port: {"backoff": n, "unacked": n, "send_q": n}}."""
    out: dict[str, dict] = {}
    cur = None
    for ln in ss_out.splitlines():
        if not ln.strip():
            continue
        if not ln[0].isspace():
            f = ln.split()
            # State Recv-Q Send-Q Local Peer (with or without the state column).
            if f and not f[0].isdigit():
                f = f[1:]
            if len(f) >= 4:
                cur = f[2]
                out[cur] = {"backoff": 0, "unacked": 0, "send_q": int(f[1]) if f[1].isdigit() else 0}
            continue
        if cur is None:
            continue
        for key in ("backoff", "unacked"):
            m = re.search(rf"\b{key}:(\d+)", ln)
            if m:
                out[cur][key] = int(m.group(1))
    return out


def judge_unheard(first: dict[str, dict], second: dict[str, dict], d: str) -> list[dict]:
    """O16 on two samples of device d's server sockets taken UNHEARD_RECHECK
    apart after heal: the same connection, deep in retransmit backoff both
    times, still holding unacknowledged data."""
    out = []
    for local, a in sorted(first.items()):
        b = second.get(local)
        if not b:
            continue
        if min(a["backoff"], b["backoff"]) >= UNHEARD_BACKOFF and b["unacked"] > 0:
            out.append({"oracle": "O16-signaling-unheard", "hard": True,
                        "what": f"{d} reports signaling connected but its server connection ({local}) has "
                                f"had data unacknowledged for at least 25 s after heal (retransmit backoff "
                                f"{b['backoff']}, {b['send_q']} bytes queued): the server cannot hear it"})
    return out


def unheard_signaling(w: World, devs: list[str]) -> list[dict]:
    """O16 (see UNHEARD_BACKOFF): sample every connected daemon's sockets to
    the server, twice."""
    def sample() -> dict[str, dict[str, dict]]:
        got = {}
        for d in devs:
            r = sh(["ip", "netns", "exec", w.ns(d), "ss", "-tinH", "state", "established",
                    f"( dport = :{w.port} )"], check=False)
            got[d] = server_sockets(r.stdout)
        return got
    first = sample()
    if not any(s["backoff"] >= UNHEARD_BACKOFF for socks in first.values() for s in socks.values()):
        return []
    time.sleep(UNHEARD_RECHECK)
    second = sample()
    out = []
    for d in devs:
        out.extend(judge_unheard(first[d], second[d], d))
    return out


def wait_signaling(w: World, devs: list[str], limit: float, allow_unreported: bool = False,
                   dumps: dict | None = None) -> dict:
    """Wait until every device is connected (or unreported, when allowed).
    Returns {device: (state, raw)} as last seen, for the caller to judge.
    With `dumps`, a daemon seen not answering has its threads captured the
    first time, while it is still stuck (it may exit later)."""
    ok = {"connected", "unreported"} if allow_unreported else {"connected"}
    t0 = time.monotonic()
    seen = {}
    while True:
        seen = {d: sig_state(w, d) for d in devs}
        if dumps is not None:
            for d, (st, _) in seen.items():
                p = w.daemons.get(d)
                if st == "noanswer" and d not in dumps and p and p.poll() is None:
                    dumps[d] = thread_dump(p.pid)
                    log(f"  {d} is not answering: captured its threads")
        if all(st in ok for st, _ in seen.values()) or time.monotonic() - t0 >= limit:
            return seen
        time.sleep(1)


_out_lock = threading.Lock()
_run_seq = [0]


def finding_key(f: dict) -> str:
    """One bug, one report: oracle plus the device and op words, no numbers."""
    return f["oracle"] + "|" + re.sub(r"[\d.]+", "N", f["what"])[:80]


# The ledger and the store, read once per job (main() fills them; selftest
# and a job with no store leave them empty). Every tag given is kept for the
# exit code and out/ledger.json.
_ledger: dict = {"entries": {}, "observed": {}, "store": None, "job": None, "tags": []}


def tag_findings(hard: list[dict]) -> list[dict]:
    """Each hard finding's signature and its tag against the ledger and the
    store (ledger.py). The tag is information; it never drops a finding."""
    out = []
    for sig in sorted({LEDGER.signature(f) for f in hard}):
        tag, why = LEDGER.classify(sig, _ledger["entries"], _ledger["observed"], _ledger["job"])
        out.append({"signature": sig, "tag": tag, "why": why})
    return out


def save_finding(out: Path, verdict: dict, w: World, repro: str) -> Path:
    with _out_lock:
        d = _save_finding(out, verdict, w, repro)
        for t in json.loads((d / "verdict.json").read_text()).get("ledger") or []:
            _ledger["tags"].append(dict(t, finding=d.name))
            if t["tag"] == "REGRESSION":
                log(f"  !!!!!!!! REGRESSION {t['signature']}: {t['why']}")
            else:
                log(f"  {t['tag']} {t['signature']} ({t['why']})")
        return d


def _save_finding(out: Path, verdict: dict, w: World, repro: str) -> Path:
    key = hashlib.sha1("\n".join(sorted(finding_key(f) for f in verdict["hard"])).encode()).hexdigest()[:10]
    d = out / "findings" / key
    d.mkdir(parents=True, exist_ok=True)
    # schedule.json is what to replay: the minimized schedule when there is
    # one. The logs, ops and faults below are from the run that FAILED, whose
    # schedule may hold faults minimization dropped, so that one is saved as
    # run-schedule.json and verdict.json names it. (Finding 5335b79ffb,
    # 2026-11-26: charlie's 39 s signaling outage looked unexplained because
    # schedule.json no longer had the sig.reset on charlie that caused it.)
    run_sched = verdict["schedule"]
    replay = verdict.get("minimized") or run_sched
    for stale in ("schedule.json", "run-schedule.json"):
        (d / stale).unlink(missing_ok=True)
    (d / "schedule.json").write_text(json.dumps(replay, indent=2, sort_keys=True))
    logs_from = "schedule.json"
    if replay != run_sched:
        logs_from = "run-schedule.json"
        (d / logs_from).write_text(json.dumps(run_sched, indent=2, sort_keys=True))
    v = {k: verdict[k] for k in ("label", "findings", "ops", "faults")}
    v["fault_windows"] = verdict.get("fault_windows")
    v["schedule_of_this_run"] = logs_from
    v["visitors"] = verdict.get("visitors")
    v["reproduced"] = repro
    v["ledger"] = tag_findings(verdict["hard"])
    (d / "verdict.json").write_text(json.dumps(v, indent=2, sort_keys=True))
    logs = d / "logs"
    logs.mkdir(exist_ok=True)
    # The failing run's own logs, captured when it was judged (confirm and
    # minimize runs since then have replaced the files on disk). Gzipped
    # (retention): read them with zless, or fuzz/chaos/explain.py.
    for name, text in (verdict.get("evidence_logs") or {}).items():
        write_gz(logs / name, text)
    for i, o in enumerate(verdict.get("ops", [])):
        if not o.get("ok") and o.get("stderr_full"):
            write_gz(logs / f"op{i:02d}-{o['op']}-{o['src']}-{o['dst']}.stderr", o["stderr_full"])
    return d


# -------------------------------------------------------------- retention --
#
# What a job brings back. (2026-11-29: one explore job was 520 MB, almost all
# of it the transfer payloads of every world's last run, kept even when the
# run passed; dvps's disk filled twice.) The rules:
#   - transfer payloads (each device's files/ and drop/) are NEVER kept: a
#     manifest (path, size, sha256) replaces them. Every integrity oracle
#     judged the bytes when its op ran, and the op record carries
#     want_sha256 / got_sha256.
#   - a world whose last run had a finding, or did not finish (refused,
#     crashed), keeps its full logs and state; a clean one keeps only
#     summary.json (the run's label, each log's size and its last lines).
#   - logs are gzipped where they are written (findings) or copied
#     (last-run-dev); readers take either form (read_log, explain.py).
#   - out/ over --max-out-mib collapses full worlds to summaries, largest
#     first, and says so loudly; findings are never trimmed.
LOG_SUFFIXES = (".log", ".stderr", ".txt")
PAYLOAD_DIRS = ("files", "drop")
TAIL_LINES = 40


def write_gz(path: Path, data: str | bytes) -> Path:
    """Write `path`.gz (deterministic: no name, mtime 0); drop a plain `path`."""
    if isinstance(data, str):
        data = data.encode()
    gz = path.with_name(path.name + ".gz")
    with open(gz, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as f:
        f.write(data)
    path.unlink(missing_ok=True)
    return gz


def read_log(path: Path) -> str:
    """A log written plain or gzipped: `path` itself, `path`.gz, or a .gz path."""
    if path.name.endswith(".gz"):
        return gzip.decompress(path.read_bytes()).decode(errors="replace")
    if path.exists():
        return path.read_text(errors="replace")
    return gzip.decompress(path.with_name(path.name + ".gz").read_bytes()).decode(errors="replace")


def slim_op(o: dict) -> dict:
    """A clean run's op record: the tails stay, the full stderr and a
    visitor's daemon log (up to 200 kB each) go."""
    o = {k: v for k, v in o.items() if k not in ("stderr_full", "daemon_log")}
    if isinstance(o.get("act"), dict):
        o["act"] = {k: v for k, v in o["act"].items() if k != "stderr_full"}
    return o


def du_bytes(p: Path) -> int:
    if p.is_file():
        return p.stat().st_size
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())


def _sha256_file(f: Path) -> str:
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _is_payload(rel: Path) -> bool:
    """<device>/files/... or <device>/drop/..."""
    return len(rel.parts) >= 2 and rel.parts[1] in PAYLOAD_DIRS


def payload_manifest(dev: Path) -> list[dict]:
    """Every file under <device>/files and <device>/drop: path, size, sha256."""
    rows = []
    devices = sorted(x for x in dev.iterdir() if x.is_dir()) if dev.is_dir() else []
    for d in devices:
        for sub in PAYLOAD_DIRS:
            for f in sorted((d / sub).rglob("*")):
                if f.is_file() and not f.is_symlink():
                    rows.append({"path": str(f.relative_to(dev)), "size": f.stat().st_size,
                                 "sha256": _sha256_file(f)})
    return rows


def _log_summary(root: Path) -> dict:
    """Each log under root (plain or gzipped, payload dirs aside): its size
    and last lines."""
    out = {}
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        name = f.name[:-3] if f.name.endswith(".gz") else f.name
        if f.is_file() and name.endswith(LOG_SUFFIXES) and not _is_payload(rel) \
                and not any(x in ("home", "snapshot", "cfg") for x in rel.parts[:2]):
            text = read_log(f)
            out[str(rel)] = {"bytes": len(text.encode()), "tail": text.splitlines()[-TAIL_LINES:]}
    return out


def save_last_run(dev: Path, dest: Path, last_run: dict | None, backend_log: Path | None = None) -> str:
    """Copy one world's dev dir to `dest` under the retention rules.
    Returns "full" or "summary"."""
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "payload-manifest.json").write_text(json.dumps(payload_manifest(dev), indent=1))
    full = not last_run or last_run.get("hard") is None or bool(last_run.get("hard"))
    if not full:
        (dest / "summary.json").write_text(json.dumps(
            {"last_run": last_run, "kept": "summary (clean run)", "logs": _log_summary(dev)}, indent=1))
        return "summary"
    for top, dirs, files in os.walk(dev):
        rel = Path(top).relative_to(dev)
        dirs[:] = [x for x in dirs if not x.startswith("oneshot-") and not _is_payload(rel / x)
                   and not (len(rel.parts) <= 1 and x in ("home", "snapshot"))]
        for name in files:
            src = Path(top) / name
            if name.endswith(".sock") or name.startswith("diskload-") or src.is_symlink() or not src.is_file():
                continue
            to = dest / rel / name
            to.parent.mkdir(parents=True, exist_ok=True)
            try:
                # A device's state (cfg/) is copied as it is; its logs are gzipped.
                if name.endswith(LOG_SUFFIXES) and "cfg" not in rel.parts:
                    write_gz(to, src.read_bytes())
                else:
                    shutil.copyfile(src, to)
            except OSError:
                pass
    if backend_log is not None and backend_log.is_file():
        write_gz(dest / "backend.log", backend_log.read_bytes()[-4000000:])
    (dest / "last-run.json").write_text(json.dumps({"last_run": last_run, "kept": "full"}, indent=1))
    return "full"


def collapse_to_summary(wdir: Path) -> None:
    """Turn a full last-run-dev world into a summary-only one."""
    try:
        last_run = json.loads((wdir / "last-run.json").read_text()).get("last_run")
    except (OSError, ValueError):
        last_run = None
    summary = {"last_run": last_run, "kept": "summary (trimmed: the job was over its size cap)",
               "logs": _log_summary(wdir)}
    for x in wdir.iterdir():
        if x.name == "payload-manifest.json":
            continue
        if x.is_dir() and not x.is_symlink():
            shutil.rmtree(x)
        else:
            x.unlink()
    (wdir / "summary.json").write_text(json.dumps(summary, indent=1))


def enforce_cap(out: Path, cap_mib: float) -> dict:
    """Keep out/ under cap_mib by collapsing full last-run-dev worlds (largest
    first). Findings, run records and coverage are never trimmed. Writes and
    returns out/retention.json."""
    cap = int(cap_mib * (1 << 20))
    size0 = du_bytes(out)
    trimmed = []
    if size0 > cap:
        lrd = out / "last-run-dev"
        full = [x for x in lrd.iterdir() if (x / "last-run.json").exists()] if lrd.is_dir() else []
        for wdir in sorted(full, key=du_bytes, reverse=True):
            if du_bytes(out) <= cap:
                break
            collapse_to_summary(wdir)
            trimmed.append(f"last-run-dev/{wdir.name}")
    size = du_bytes(out)
    rec = {"cap_mib": cap_mib, "size_mib_before_trim": round(size0 / (1 << 20), 2),
           "size_mib": round(size / (1 << 20), 2), "over_cap": size0 > cap, "trimmed": trimmed,
           "still_over_cap": size > cap}
    if size0 > cap:
        log(f"RETENTION WARNING: out/ was {rec['size_mib_before_trim']} MiB, over the {cap_mib:g} MiB cap; "
            f"collapsed to summaries: {trimmed or 'nothing left to trim'}; now {rec['size_mib']} MiB")
        if size > cap:
            biggest = sorted(((du_bytes(x), x.name) for x in out.iterdir()), reverse=True)[:3]
            log(f"RETENTION WARNING: still over the cap after trimming (findings are never trimmed); "
                f"largest: {[(n, round(b / (1 << 20), 1)) for b, n in biggest]}")
    (out / "retention.json").write_text(json.dumps(rec, indent=1))
    return rec


def confirm(w: World, sched: dict, first: dict, tries: int = 2) -> str:
    want = {f["oracle"] for f in first["hard"]}
    hits = 1
    for i in range(tries):
        v = run_schedule(w, sched, f"confirm-{i}")
        if want & {f["oracle"] for f in v["hard"]}:
            hits += 1
    return f"{hits}/{tries + 1}"


def minimize(w: World, sched: dict, oracle_set: set, budget: int = 6) -> dict:
    """Drop fault steps one at a time while the same oracle still fires."""
    best = copy.deepcopy(sched)
    for st in [s for s in sched["steps"] if "fault" in s]:
        if budget <= 0:
            break
        cand = copy.deepcopy(best)
        cand["steps"] = [s for s in cand["steps"] if s != st]
        if not any("fault" in s for s in cand["steps"]):
            continue
        budget -= 1
        v = run_schedule(w, cand, "minimize")
        if oracle_set & {f["oracle"] for f in v["hard"]}:
            best = cand
    return best


# -------------------------------------------------------------- commands --

CANARY_SCHEDULE = {"version": 1, "seed": 0, "hooks": {},
                   "steps": [{"at": 2.0, "fault": "sig.reset", "target": "bravo", "dur": 10.0}]}


def run_worlds(worlds: list[World], job, first=None) -> None:
    """Run job(w) in one thread per world. `first`, if given, runs on world 0
    before its job (the canary: once per machine, while the other worlds
    already work; a failed canary stops them and voids the campaign). The
    first exception in any world stops every world and is re-raised here."""
    errors: list[tuple[int, BaseException, str]] = []

    def body(w: World) -> None:
        _ctx.world = w.k
        try:
            if first is not None and w is worlds[0]:
                first(w)
            if not w.stop.is_set():
                job(w)
        except Aborted:
            pass
        except BaseException as e:
            import traceback
            errors.append((w.k, e, traceback.format_exc()))
            for x in worlds:
                x.stop.set()
    threads = [threading.Thread(target=body, args=(w,), name=f"world{w.k}", daemon=True) for w in worlds]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        k, e, tb = errors[0]
        if not isinstance(e, Refused):
            log(f"world {k} crashed:\n{tb}")
        else:
            log(f"world {k} refused (its daemon logs, gzipped: last-run-dev/w{k})")
        raise e


def cmd_canary(w: World, out: Path) -> int:
    """Arm A (healthy): must produce no hard finding. Arm B (self-heal
    disabled with TUNLION_TEST_NO_SIGNALING_RECONNECT on bravo): must produce
    O1-no-recovery for bravo. Either arm wrong means the instrument is."""
    a = run_schedule(w, copy.deepcopy(CANARY_SCHEDULE), "canary-healthy")
    sb = copy.deepcopy(CANARY_SCHEDULE)
    sb["hooks"] = {"bravo": {"TUNLION_TEST_NO_SIGNALING_RECONNECT": "1"}}
    b = run_schedule(w, sb, "canary-broken")
    (out / "canary.json").write_text(json.dumps(
        {arm: {k: v[k] for k in ("findings", "ops", "faults", "storm")} for arm, v in (("healthy", a), ("broken", b))},
        indent=2))
    caught = any(f["oracle"].startswith("O1") and "bravo" in f["what"] for f in b["hard"])
    bit = all(x.get("bit") for x in b["faults"])
    if a["hard"]:
        log(f"CANARY: healthy arm produced findings, the oracles are not trustworthy: {a['hard']}")
        save_finding(out, a, w, "canary-healthy-arm")
        return 4
    if not bit:
        log("CANARY: the signaling reset never bit (rule counter 0); the fault layer is broken")
        return 4
    if not caught:
        log(f"CANARY MISSED: a daemon with signaling self-heal disabled was not flagged: {b['findings']}")
        return 4
    # Hang arm: a command that really outlives its deadline must be killed and
    # classified as O2-hang. Proves deadline, kill and judgement end to end.
    hung = run_op(w, {"op": "exec", "src": "bravo", "dst": OWNER, "cmd": ["/bin/sleep", "20"], "deadline": 5.0},
                  "canary-hang")
    hang_found = [f["oracle"] for f in judge_op(hung)]
    if hung["rc"] is not None or "O2-hang" not in hang_found or hung["elapsed"] > 15:
        log(f"CANARY MISSED: the hang rule did not fire on a 20 s command with a 5 s deadline: {hung}")
        return 4
    log("canary: healthy arm clean, broken arm flagged, hang arm flagged. The instrument works.")
    return 0


def cmd_replay(worlds: list[World], out: Path, files: list[Path], repeat: int = 1, first=None) -> int:
    """Run each schedule `repeat` times, spread over the worlds. With repeat
    1 a failure is confirmed once more (on the same world); with repeat > 1
    the failure RATE is the result (an intermittent bug and its fix are both
    measured as rates), and every failing repetition keeps its own evidence."""
    lock = threading.Lock()
    scheds = {f: json.loads(f.read_text()) for f in files}
    items = [(f, i) for f in files for i in range(repeat)]
    fails = {f.name: 0 for f in files}

    def job(w: World) -> None:
        while not w.stop.is_set():
            with lock:
                if not items:
                    return
                f, i = items.pop(0)
            sched = scheds[f]
            log(f"replay {f.name}" + (f" ({i + 1}/{repeat})" if repeat > 1 else ""))
            v = run_schedule(w, sched, f.stem + (f"-r{i + 1}" if repeat > 1 else ""))
            if not v["hard"]:
                log(f"  clean ({f.name})")
                continue
            with lock:
                fails[f.name] += 1
            repro = confirm(w, sched, v, tries=1) if repeat == 1 else f"repetition {i + 1}/{repeat}"
            d = save_finding(out, v, w, repro)
            log(f"  FINDING {f.name} ({repro}) -> {d}: {[x['what'][:200] for x in v['hard']]}")
    run_worlds(worlds, job, first)
    rates = {name: f"{n}/{repeat}" for name, n in fails.items()}
    if repeat > 1:
        for name, r in rates.items():
            log(f"  {name}: failed {r}")
    (out / "replay-rates.json").write_text(json.dumps(rates, indent=2))
    return 1 if any(fails.values()) else 0


SEEN = HERE / "seen.json"


def load_seen(path: Path = SEEN) -> set[str]:
    """The behaviours earlier campaigns reached (empty when none recorded)."""
    try:
        return set(json.loads(path.read_text()))
    except FileNotFoundError:
        return set()


def covered(store: Path | None, repo_seen: Path = SEEN) -> tuple[set[str], int, int]:
    """What explore treats as covered: the repo's seen.json UNION the shared
    store's (every job any agent absorbed). Returns (union, repo, store)."""
    repo = load_seen(repo_seen)
    shared = load_seen(store / "seen.json") if store is not None else set()
    return repo | shared, len(repo), len(shared)


def store_seeds(store: Path | None, have: list[dict]) -> list[dict]:
    """The store's grown schedules that are not already seeds and that this
    chaos.py accepts (an old one may hold a step since refused)."""
    if store is None or not (store / "corpus-grown").is_dir():
        return []
    known = {LEDGER.schedule_hash(s) for s in have}
    out = []
    for p in sorted((store / "corpus-grown").glob("*.json")):
        try:
            s = json.loads(p.read_text())
        except ValueError:
            continue
        h = LEDGER.schedule_hash(s)
        if h in known or schedule_problem(s):
            continue
        known.add(h)
        out.append(s)
    return out


def cmd_explore(worlds: list[World], out: Path, budget_s: float, seed: int, corpus: list[Path], first=None,
                store: Path | None = None) -> int:
    """Every world mutates from ONE shared queue and feeds ONE shared set of
    seen behaviours, so a schedule kept by one world is mutated by all."""
    lock = threading.Lock()
    queue = [json.loads(p.read_text()) for p in corpus]
    # The shared store's grown schedules go first, so the repo's own tail
    # (parents are drawn from the last 16) is unchanged.
    from_store = store_seeds(store, queue)
    queue = from_store + queue
    # Coverage carried over from earlier campaigns (fuzz/chaos/seen.json,
    # refreshed by absorb.py): a behaviour any campaign already reached is not
    # new, so its schedules are not kept again and the queue stays on ground
    # nobody has covered. Starting from an empty set made every campaign
    # re-keep and re-mutate the same few hundred schedules.
    seen, n_repo, n_store = covered(store)
    known_at_start = len(seen)
    # Behaviours only the store had: what another agent's job covered and
    # this repo's seen.json does not hold. A run that reaches some of them
    # and nothing new is a schedule NOT kept because of the store.
    store_only = seen - load_seen()
    log(f"explore: {len(queue)} seed schedules ({len(from_store)} from the shared store), {len(seen)} behaviours "
        f"already covered (repo {n_repo}, store {n_store}{f' at {store}' if store else ': no store'})")
    found: dict[str, Path | None] = {}
    tally = {"runs": 0, "bites": 0, "store_skips": 0}
    per_world = {w.k: 0 for w in worlds}
    t_end = time.monotonic() + budget_s
    grown = out / "corpus-grown"

    def job(w: World) -> None:
        rng = random.Random(seed + 7919 * w.k)
        refusals = 0
        while time.monotonic() < t_end and not w.stop.is_set():
            with lock:
                parent = rng.choice(queue[-16:]) if queue and rng.random() < 0.8 else None
            sched = mutate(parent, rng) if parent is not None else random_schedule(rng)
            if window_end(sched) + 200 > t_end - time.monotonic():
                return
            with lock:
                tally["runs"] += 1
                n = tally["runs"]
            per_world[w.k] += 1
            try:
                v = run_schedule(w, sched, f"explore-{n}")
                refusals = 0
            except Refused as e:
                # A baseline that fails proves nothing about the schedule; skip
                # it, but three in a row means the fixture itself is broken.
                if str(e).startswith("instrument"):
                    raise
                refusals += 1
                log(f"  run {n} refused: {e}")
                if refusals >= 3:
                    raise
                continue
            key = None
            with lock:
                tally["bites"] += sum(1 for x in v["faults"] if x.get("bit"))
                new = set(v["kinds"]) - seen
                via_store = set(v["kinds"]) & store_only
                if via_store and not new:
                    tally["store_skips"] += 1
                    log(f"  run {n}: reached {len(via_store)} behaviour(s) only the shared store had covered, "
                        f"nothing new: not kept")
                if new:
                    seen.update(new)
                    queue.append(sched)
                    # Saved as it grows: a campaign stopped early keeps what it learned.
                    grown.mkdir(exist_ok=True)
                    (grown / f"q{len(queue) - 1:03d}.json").write_text(json.dumps(sched, indent=2, sort_keys=True))
                    (out / "seen.json").write_text(json.dumps(sorted(seen)))
                    log(f"  run {n}: +{len(new)} new behaviours (total {len(seen)}), kept")
                if v["hard"]:
                    key = "|".join(sorted({finding_key(f) for f in v["hard"]}))
                    if key in found:
                        key = None
                    else:
                        found[key] = None      # claimed: no other world confirms it too
            if key is None:
                continue
            # A refused baseline inside confirm or minimize says nothing about
            # the finding: keep it, marked unconfirmed, instead of ending the
            # campaign (an instrument refusal still ends it).
            try:
                repro = confirm(w, sched, v)
                # Kept beside, never over, v["schedule"]: the logs, ops and
                # faults in this verdict all come from the run of v["schedule"].
                v["minimized"] = minimize(w, sched, {f["oracle"] for f in v["hard"]})
            except Refused as e:
                if str(e).startswith("instrument"):
                    raise
                repro = f"unconfirmed (a confirm or minimize run was refused: {e})"
                log(f"  {repro}")
            d = save_finding(out, v, w, repro)
            with lock:
                found[key] = d
            log(f"  FINDING ({repro}) -> {d}")
    run_worlds(worlds, job, first)
    (out / "seen.json").write_text(json.dumps(sorted(seen)))
    summary = {"runs": tally["runs"], "runs_per_world": per_world, "behaviours": len(seen),
               "new_behaviours": len(seen) - known_at_start, "covered_at_start": known_at_start,
               "covered_repo": n_repo, "covered_store": n_store, "seeds_from_store": len(from_store),
               "behaviours_only_in_store": len(store_only), "runs_not_kept_because_of_store": tally["store_skips"],
               "faults_bit": tally["bites"], "findings": [str(p) for p in found.values() if p], "seed": seed}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    if tally["runs"] and tally["bites"] == 0:
        log("no fault bit in the whole campaign: the fault layer is not reaching the daemons")
        return 4
    return 1 if found else 0


def cmd_hookcheck(worlds: list[World], out: Path, repeat: int = 3, first=None) -> int:
    """Validate RECOVERABLE_HOOKS empirically: each hook alone, on the daemon
    that receives and serves, with a send and an exec and a negligible fault
    (a schedule needs one), must be clean every time. A hook that fails here
    is not a recoverable fault and would make the fuzzer report false bugs."""
    lock = threading.Lock()
    items = [(hook, val, i) for hook, values in sorted(RECOVERABLE_HOOKS.items()) for val in values
             for i in range(repeat)]
    items += [(hook, val, i) for hook, values in sorted(RECOVERABLE_OP_HOOKS.items()) for val in values
              for i in range(repeat)]
    fails: dict[str, int] = {}

    def job(w: World) -> None:
        while not w.stop.is_set():
            with lock:
                if not items:
                    return
                hook, val, i = items.pop(0)
            # A daemon hook on the receiver; an op hook on the commands of the
            # owner, who sends.
            on_op = hook in RECOVERABLE_OP_HOOKS
            sched = {"version": 1, "seed": 0, "hooks": {} if on_op else {"bravo": {hook: val}},
                     **({"op_env": {OWNER: {hook: val}}} if on_op else {}),
                     "steps": [{"at": 1.0, "fault": "net.impair", "target": "charlie", "dur": 2.0,
                                "args": {"delay_ms": 10, "dup": 0, "jitter_ms": 0, "loss": 0, "reorder": 0}},
                               {"at": 3.0, "op": "send", "src": OWNER, "dst": "bravo", "kib": 256},
                               {"at": 20.0, "op": "exec", "src": "bravo", "dst": OWNER}]}
            v = run_schedule(w, sched, f"hookcheck-{hook}={val}-{i + 1}")
            with lock:
                fails[f"{hook}={val}"] = fails.get(f"{hook}={val}", 0) + (1 if v["hard"] else 0)
    run_worlds(worlds, job, first)
    for k, n in sorted(fails.items()):
        log(f"hookcheck {k}: {n}/{repeat} failed")
    bad = {k: f"{n}/{repeat}" for k, n in fails.items() if n}
    (out / "hookcheck.json").write_text(json.dumps(bad, indent=2))
    if bad:
        log(f"HOOKS MISCLASSIFIED (remove them from RECOVERABLE_HOOKS): {bad}")
        return 4
    return 0


def selftest_visitors() -> None:
    """O12 and O13 judged on fixed inputs: the production log shape of the
    2026-11-26 zombie (one departed sid rebuilt every ~16 s), the designed
    ladder (at most MAX_ATTEMPTS rebuilds, then drop) and the engagement rules."""
    import calendar

    def stamp(t: int) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    base = calendar.timegm((2026, 11, 26, 0, 0, 0, 0, 0, 0))
    lo, hi = base + 10, base + 10 + REDIAL_QUIET

    def est(t: int, sid: str) -> str:
        return f"{stamp(t)} tunlion: ESTABLISH peer={sid} caller=cli/src/conn.rs:7181 early=0 signals=0"
    zombie = [est(base + i * 16, "ZOMBIEsid1") for i in range(15)]           # forever, 2/5 again and again
    ladder = [est(base + 12 + i * 16, "LADDERsid2") for i in range(REDIAL_MAX)]  # gives up as designed
    live = [est(base + 20 + i * 5, "BRAVOsid") for i in range(20)]            # a live device's own sid
    noise = [f"{stamp(base + 30)} tunlion: peer 'bravo' reconnected", "not a stamped line ESTABLISH peer=X"]
    text = "\n".join(sorted(zombie + ladder + live + noise))
    f, counts = judge_redial(text, lo, hi, {"BRAVOsid"})
    assert [x["oracle"] for x in f] == ["O12-redial-departed"] and "ZOMBIEsid1"[:12] in f[0]["what"], f
    assert counts["ZOMBIEsid1"] > REDIAL_MAX and counts["LADDERsid2"] == REDIAL_MAX and "BRAVOsid" not in counts, counts
    f, _ = judge_redial(text, lo, hi, set())
    assert {x["what"].split()[4] for x in f} == {"ZOMBIEsid1", "BRAVOsid"}, "without the live set a busy sid counts"
    before = "\n".join(est(base - 200 + i * 16, "OLDsid") for i in range(10)) + "\n" + est(base + 20, "x")
    assert judge_redial(before, lo, hi, set())[0] == [], "dials before the window are not counted"
    try:
        judge_redial(f"{stamp(base)} tunlion: peer joined\n", lo, hi, set())
        raise AssertionError("an owner log without ESTABLISH lines must refuse, not pass")
    except Refused as e:
        assert str(e).startswith("instrument"), e
    # Engagement: refuse when nothing engaged or a failure has no earlier proof;
    # a failure after a proof is O13; a fault overlapping excuses it.
    ok = lambda name, t, j=2.0: {"dst": name, "t_start": t, "t_engaged": t + 5, "t_gone": t + 10,  # noqa: E731
                                 "joined": True, "join_s": j, "seen": True}
    bad = {"dst": "vis3", "t_start": 40.0, "t_engaged": None, "t_gone": 100.0, "joined": False, "rc": 1,
           "stderr_tail": "enrollment timed out after 60s (no response from peer)"}
    assert judge_visits([ok("vis1", 1.0), ok("vis2", 20.0)], []) == []
    f = judge_visits([ok("vis1", 1.0), ok("vis2", 20.0), bad], [])
    assert len(f) == 1 and f[0]["oracle"] == "O13-enrollment-starved" and "could not enroll" in f[0]["what"], f
    iso = [{"step": {"fault": "net.isolate", "target": OWNER}, "start": 30.0, "end": 60.0}]
    assert judge_visits([ok("vis1", 1.0), dict(bad)], iso) == [], "a fault of the schedule excuses it"
    for vs in ([dict(bad, t_start=0.0)], [dict(bad, t_start=0.0), ok("vis2", 20.0)]):
        try:
            judge_visits(vs, [])
            raise AssertionError(f"must refuse: {vs}")
        except Refused:
            pass
    try:
        judge_visits([dict(ok("vis1", 1.0), mech_error="visitor vis1 could not be set up: x")], [])
        raise AssertionError("a broken visitor mechanism must refuse")
    except Refused as e:
        assert str(e).startswith("instrument"), e
    assert judge_visits([ok("vis1", 1.0, j=75.0)], [])[0]["oracle"] == "O13-enrollment-starved"
    assert judge_probe(ok("vis15", 400.0), 14) == []
    assert judge_probe(dict(bad, dst="vis15"), 14)[0]["oracle"] == "O13-enrollment-starved"
    assert judge_probe(dict(ok("vis15", 400.0), seen=False), 14)[0]["oracle"] == "O13-enrollment-starved"
    # Visitor names map into the world's /16 without touching the devices.
    assert dev_index("vis1") == VISITOR_BASE + 1 and dev_index("alpha") == 1 and visitor_no("vis0") is None
    vw = World.__new__(World)
    vw.k, vw.net = 15, 105
    assert len(vw.veth_root(f"vis{MAX_VISITORS}")) <= 15 and vw.dev_ip(f"vis{MAX_VISITORS}").split(".")[2] == "210"
    for bad_s in ([{"op": "visit", "at": 1, "src": OWNER, "dst": "vis1"}] * 2,
                  [{"op": "visit", "at": 1, "src": "bravo", "dst": "vis1"}],
                  [{"op": "visit", "at": 1, "src": OWNER, "dst": f"vis{MAX_VISITORS}"}]):
        try:
            check_visits({"steps": bad_s})
            raise AssertionError(bad_s)
        except ValueError:
            pass


def selftest_kinds_and_coverage() -> None:
    # The feedback signal must not see a run's own ids or dumps as behaviour.
    a = line_kind("2026-11-27T22:12:12Z reach-pong sent pid=OuHC_pnAKaTFeDkwAAAN result=Ok(())")
    b = line_kind("2026-11-28T01:00:00Z reach-pong sent pid=zbpsKxXrSCsLQ9b-AAAX result=Ok(())")
    assert a == b == "reach-pong sent pid=I result=Ok(())", (a, b)
    assert line_kind("connection_established_successfully ok") == "connection_established_successfully ok"
    assert line_kind("authentication succeeded for bravo") == "authentication succeeded for bravo"
    assert line_kind("  \u2514\u257c poll_read at /x/y.rs:3:9") is None, "a task dump line is not behaviour"
    assert line_kind("#3  0x000055d1 in foo ()") is None, "a thread dump frame is not behaviour"
    # Coverage carries over: a missing seen.json is empty, a present one loads.
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        assert load_seen(Path(t) / "seen.json") == set()
        (Path(t) / "seen.json").write_text(json.dumps(["x", "y"]))
        assert load_seen(Path(t) / "seen.json") == {"x", "y"}
        # absorb folds a campaign in once: the union, and each schedule once.
        import importlib.util
        spec = importlib.util.spec_from_file_location("absorb", HERE / "absorb.py")
        ab = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ab)
        here, out = Path(t) / "repo", Path(t) / "out"
        (out / "corpus-grown").mkdir(parents=True)
        here.mkdir()
        (out / "seen.json").write_text(json.dumps(["y", "z"]))
        (here / "seen.json").write_text(json.dumps(["x"]))
        sched = {"version": 1, "steps": [{"at": 1.0, "fault": "proc.kill", "target": "bravo", "dur": 2}]}
        (out / "corpus-grown" / "q000.json").write_text(json.dumps(sched))
        assert ab.absorb(out, here) == (1, 3, 1)
        assert ab.absorb(out, here) == (3, 3, 0), "absorbing the same campaign again adds nothing"
        assert set(json.loads((here / "seen.json").read_text())) == {"x", "y", "z"}


def selftest_save_finding() -> None:
    """A minimized finding keeps the schedule its logs came from."""
    import tempfile
    reset = {"at": 1.1, "dur": 25.8, "fault": "sig.reset", "target": "charlie"}
    impair = {"at": 15.8, "dur": 195.9, "fault": "net.impair", "target": "bravo", "args": {"loss": 50}}
    full = {"version": 1, "seed": 0, "hooks": {}, "steps": [reset, impair]}
    small = {"version": 1, "seed": 0, "hooks": {}, "steps": [impair]}
    hard = [{"oracle": "O2-hang", "hard": True, "what": "send alpha->bravo still running"}]
    base = {"label": "explore-1", "findings": hard, "hard": hard, "ops": [], "faults": [],
            "fault_windows": [{"fault": "sig.reset", "start": 1.2, "end": 27.0}]}
    with tempfile.TemporaryDirectory() as tmp:
        d = _save_finding(Path(tmp), dict(base, schedule=full, minimized=small), None, "3/3")
        assert json.loads((d / "schedule.json").read_text()) == small, "replay the minimized schedule"
        assert json.loads((d / "run-schedule.json").read_text()) == full, "the logs' own schedule is kept"
        v = json.loads((d / "verdict.json").read_text())
        assert v["schedule_of_this_run"] == "run-schedule.json" and v["fault_windows"][0]["fault"] == "sig.reset"
        # Nothing dropped (or no minimize ran): one schedule, no stale second file.
        d = _save_finding(Path(tmp), dict(base, schedule=full, evidence_logs={"alpha-daemon.log": "boom\n"},
                                          ops=[{"op": "send", "src": "alpha", "dst": "bravo", "ok": False,
                                                "stderr_full": "refused"}]), None, "3/3")
        assert read_log(d / "logs" / "alpha-daemon.log") == "boom\n"
        assert not (d / "logs" / "alpha-daemon.log").exists(), "evidence logs are gzipped"
        assert read_log(d / "logs" / "op00-send-alpha-bravo.stderr.gz") == "refused"
        assert json.loads((d / "schedule.json").read_text()) == full
        assert not (d / "run-schedule.json").exists(), "a stale run-schedule.json would mislead"
        assert json.loads((d / "verdict.json").read_text())["schedule_of_this_run"] == "schedule.json"


def selftest_retention() -> None:
    """Payloads become a manifest; a clean world keeps a summary, a world
    with a finding its full (gzipped) logs; the cap collapses and warns."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        dev = t / "dev"
        payload = os.urandom(1 << 20)
        for sub in ("files", "drop/inbox", "cfg", "home/.config", "run"):
            (dev / "alpha" / sub).mkdir(parents=True)
        (dev / "alpha" / "files" / "chz-1.bin").write_bytes(payload)
        (dev / "alpha" / "drop" / "inbox" / "chz-1.bin").write_bytes(payload)
        (dev / "alpha" / "daemon.1.log").write_text("".join(f"line {i}\n" for i in range(500)))
        (dev / "alpha" / "stdout-send-1.log").write_text("code gigantic-element-123\n")
        (dev / "alpha" / "cfg" / "state.json").write_text("{}")
        (dev / "alpha" / "cfg" / "rec.txt").write_text("recovery")
        (dev / "alpha" / "home" / ".config" / "big").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        want = [{"path": "alpha/files/chz-1.bin", "size": len(payload), "sha256": digest},
                {"path": "alpha/drop/inbox/chz-1.bin", "size": len(payload), "sha256": digest}]
        assert payload_manifest(dev) == want, payload_manifest(dev)

        clean = t / "out" / "last-run-dev" / "w0"
        assert save_last_run(dev, clean, {"label": "x", "hard": []}) == "summary"
        assert sorted(x.name for x in clean.iterdir()) == ["payload-manifest.json", "summary.json"]
        sm = json.loads((clean / "summary.json").read_text())
        assert sm["logs"]["alpha/daemon.1.log"]["tail"][-1] == "line 499" and len(sm["logs"]) == 2, sm["logs"].keys()
        assert json.loads((clean / "payload-manifest.json").read_text()) == want

        for i, last in enumerate(({"label": "y", "hard": ["O1-no-recovery"]}, {"label": "z", "hard": None}, None)):
            full = t / "out" / "last-run-dev" / f"w{i + 1}"
            (t / "backend.log").write_text("backend up\n")
            assert save_last_run(dev, full, last, t / "backend.log") == "full", last
            names = {str(x.relative_to(full)) for x in full.rglob("*") if x.is_file()}
            assert names == {"payload-manifest.json", "last-run.json", "backend.log.gz", "alpha/daemon.1.log.gz",
                             "alpha/stdout-send-1.log.gz", "alpha/cfg/state.json", "alpha/cfg/rec.txt"}, names
            assert read_log(full / "alpha" / "daemon.1.log").splitlines()[-1] == "line 499"
            assert read_log(full / "backend.log.gz") == "backend up\n"
        assert du_bytes(t / "out") < 64 << 10, du_bytes(t / "out")

        rec = enforce_cap(t / "out", 64.0)
        assert not rec["over_cap"] and not rec["trimmed"], rec
        (t / "out" / "findings" / "abc").mkdir(parents=True)
        (t / "out" / "findings" / "abc" / "pad.bin").write_bytes(payload)
        rec = enforce_cap(t / "out", 0.5)
        assert rec["over_cap"] and rec["still_over_cap"] and len(rec["trimmed"]) == 3, rec
        assert (t / "out" / "findings" / "abc" / "pad.bin").exists(), "findings are never trimmed"
        for i in (1, 2, 3):
            w = t / "out" / "last-run-dev" / f"w{i}"
            assert sorted(x.name for x in w.iterdir()) == ["payload-manifest.json", "summary.json"]
            assert json.loads((w / "summary.json").read_text())["logs"]["alpha/daemon.1.log.gz"]["tail"]
        assert json.loads((t / "out" / "retention.json").read_text())["trimmed"] == rec["trimmed"]

    o = {"op": "send", "ok": True, "stderr_tail": "t", "stderr_full": "x" * 20000, "daemon_log": "y",
         "act": {"ok": True, "stderr_full": "z"}}
    assert slim_op(o) == {"op": "send", "ok": True, "stderr_tail": "t", "act": {"ok": True}}
    assert "stderr_full" in o, "slim_op copies"


def selftest_exec_variants() -> None:
    """Explore draws one-shot execs and execs to a fleet sibling blindly, and
    their judgement uses the common oracles."""
    rng = random.Random(3)
    ex = [o for o in (random_op(rng) for _ in range(3000)) if o["op"] == "exec"]
    assert any(o.get("oneshot") for o in ex), "one-shot never drawn"
    assert any(o["dst"] in DELEGATES for o in ex) and any(o["dst"] == OWNER for o in ex), "exec targets"
    assert all(o["src"] in DELEGATES and o["dst"] != o["src"] for o in ex), ex[:3]
    held = [o for o in ex if o.get("hold_s")]
    assert held and any(o.get("oneshot") for o in held), "held exec never drawn"
    assert not any(o.get("hold_s") and o.get("out_mib") for o in ex), "a held exec is not a bulk one"
    r = {"op": "exec", "src": "bravo", "dst": "charlie", "phase": "x", "rc": 6, "ok": False, "lie": False,
         "oneshot": True, "t_start": 50.0, "t_end": 60.0, "stderr_tail": "connect timeout: couldn't reach 'charlie'"}
    unf = judge_unfaulted(r, [])
    assert unf and unf[0]["oracle"] == "O14-failed-unfaulted" and unf[0]["what"].startswith("exec (one-shot) bravo"), unf
    assert op_label(dict(r, hold_s=90.0)) == "exec (one-shot, held 90s)"


def selftest_exec_bulk() -> None:
    """Bulk-output execs are drawn blindly; a wrong stream with rc 0 is O7, a
    stream that stops moving is O2."""
    rng = random.Random(4)
    ex = [o for o in (random_op(rng) for _ in range(3000)) if o["op"] == "exec"]
    assert any(o.get("out_mib") for o in ex), "bulk output never drawn"
    r = {"op": "exec", "src": "bravo", "dst": "charlie", "phase": "x", "rc": 0, "lie": True, "stderr_tail": "",
         "oneshot": True, "out_mib": 40, "got_bytes": 1 << 20, "want_bytes": 40 << 20}
    f = judge_op(r)
    assert f[0]["oracle"] == "O7-false-success" and "exec (one-shot, 40 MiB) bravo->charlie" in f[0]["what"], f
    f = judge_op(dict(r, rc=None, hang_why="no output for 80s after 5 of 40 bytes"))
    assert f[0]["oracle"] == "O2-hang" and "no output for 80s" in f[0]["what"], f


def selftest_cold_and_recovery() -> None:
    """Cold sends are drawn blindly (never for a code send to stdout), and O15
    judges an op that failed after the world had been whole for the settle."""
    rng = random.Random(5)
    sends = [o for o in (random_op(rng) for _ in range(3000)) if o["op"] == "send"]
    assert any(o.get("cold") for o in sends) and not any(o.get("cold") and o.get("via") for o in sends)
    # Failed 29 s after the last overlapping heal is within the settle; 38 s
    # is a missed recovery; a fault still active, or never healed, excuses.
    rr = {"op": "send", "src": "alpha", "dst": "charlie", "ok": False, "rc": 6, "t_start": 17.2, "t_end": 77.6,
          "cold": True, "stderr_tail": "Error: the receiver is unreachable"}
    out = [{"step": {"fault": "server.down"}, "start": 16.0, "end": 48.5}]
    assert judge_recovered(rr, out) == []
    early = [{"step": {"fault": "server.down"}, "start": 16.0, "end": 40.0}]
    f = judge_recovered(rr, early)
    assert f and f[0]["oracle"] == "O15-no-recovery-in-op" and "38s after" in f[0]["what"], f
    assert f[0]["what"].startswith("send (cold) alpha->charlie"), f
    assert judge_recovered(rr, early + [{"step": {}, "start": 60.0, "end": 70.0}]) == []
    assert judge_recovered(rr, [{"step": {}, "start": 16.0, "end": None}]) == []
    assert judge_recovered(rr, []) == [], "unfaulted is O14's"
    assert judge_recovered(dict(rr, rc=None), early) == [] and judge_recovered(dict(rr, ok=True), early) == []


def selftest_disk_slow() -> None:
    """disk.slow is drawn blindly, and skipped (never applied as a no-op)
    where there is no disk to load."""
    rng = random.Random(6)
    faults = [random_fault(rng) for _ in range(3000)]
    assert any(f["fault"] == "disk.slow" and f["target"] in DEVICES for f in faults), "disk.slow never drawn"
    fw = World.__new__(World)
    fw.k, fw.can_disk_load = 0, False
    assert apply_fault(fw, {"fault": "disk.slow", "target": "bravo", "at": 0, "dur": 5}, "t") is None


def selftest_lockchurn() -> None:
    rng = random.Random(7)
    faults = [random_fault(rng) for _ in range(3000)]
    assert any(f["fault"] == "host.lockchurn" and "target" not in f for f in faults), "host.lockchurn never drawn"


def selftest_ledger() -> None:
    """Signatures are stable across runs, the ledger tags a fixed finding
    REGRESSION (exit 6), concurrent absorbs into one store lose nothing under
    the flock, and explore reads the union of the repo's and the store's
    coverage."""
    import tarfile
    import tempfile
    sig = LEDGER.signature
    # Signature stability: the same finding from two runs (other device of the
    # same role, other timings, ports, pids, paths, files) signs the same...
    same = [
        ({"oracle": "O11-loop-budget", "what": "bravo event loop busy 1030 ms in one pass (lan-dial/BuildWake)"},
         {"oracle": "O11-loop-budget", "what": "charlie event loop busy 2210 ms in one pass (lan-dial/Signal)"}),
        ({"oracle": "O11-loop-budget", "what": "bravo event loop busy 1271 ms in one pass (handler/Control:file-offer)"},
         {"oracle": "O11-loop-budget", "what": "alpha event loop busy 3001 ms in one pass (handler/Control:file-offer)"}),
        ({"oracle": "O2-hang", "what": "send alpha->bravo still running after 90s (fault-window)"},
         {"oracle": "O2-hang", "what": "send alpha->charlie still running after 91s (fault-window)"}),
        ({"oracle": "O14-failed-unfaulted", "what": "send alpha->bravo failed (rc 6) with no fault active or healed "
          "within 30s: Error: the receiver is unreachable: it disconnected and did not come back within 45s. Run"},
         {"oracle": "O14-failed-unfaulted", "what": "send alpha->charlie failed (rc 6) with no fault active or healed "
          "within 30s: Error: the receiver is unreachable: it disconnected and did not come back within 60s."}),
        ({"oracle": "O14-failed-unfaulted", "what": "exec (one-shot, 40 MiB) bravo->alpha failed (rc 1) with no fault "
          "active or healed within 30s: Error: link to 'alpha' died during exec (the warm link died)"},
         {"oracle": "O14-failed-unfaulted", "what": "exec (one-shot, 8 MiB) charlie->alpha failed (rc 1) with no fault "
          "active or healed within 30s: Error: link to 'ci-worker-dvps-9' died during exec (the warm link died)"}),
        ({"oracle": "O16-signaling-unheard", "what": "alpha reports signaling connected but its server connection "
          "(10.92.1.1:60126) has had data unacknowledged for at least 25 s after heal (retransmit backoff 8, 2919 bytes"},
         {"oracle": "O16-signaling-unheard", "what": "bravo reports signaling connected but its server connection "
          "(10.97.2.1:41002) has had data unacknowledged for at least 51 s after heal (retransmit backoff 9, 77 bytes"}),
        ({"oracle": "O12-redial-departed", "what": "alpha re-established departed peer 9dJnisqS5XIc 10 times in 150s"},
         {"oracle": "O12-redial-departed", "what": "alpha re-established departed peer -xJrfsnMsEsy 7 times in 150s"}),
        ({"oracle": "O9-misdiagnosis", "what": "reach alpha->bravo told the user the peer was offline or not running "
          "(rc 6), but bravo was up and connected; real cause was elsewhere: this machine's own connection is slow"},
         {"oracle": "O9-misdiagnosis", "what": "reach alpha->charlie told the user the peer was offline or not running "
          "(rc 7), but charlie was up and connected; real cause was elsewhere: gave up at presence (~30.0s)"}),
        ({"oracle": "O1-first-try-after-heal", "what": "send alpha->bravo failed after heal (rc 6: send: chz-1a2b.bin "
          "(4096 KiB) waiting for known device bravo); retry ok=False"},
         {"oracle": "O1-first-try-after-heal", "what": "send alpha->charlie failed after heal (rc 6: d device charlie "
          "/tmp/chz.w3.x/dev/charlie); retry ok=True"}),
    ]
    for a, b in same:
        assert sig(a) == sig(b), (sig(a), sig(b))
        for s_ in (sig(a),):
            assert not re.search(r"\d{2,}|alpha|bravo|charlie|/tmp|:\d", s_.split(":", 1)[1] if ":" in s_ else ""), s_
    assert sig(same[0][0]) == "O11-loop-budget:lan-dial"
    assert sig(same[1][0]) == "O11-loop-budget:handler/Control:file-offer"
    assert sig(same[2][0]) == "O2-hang:send:owner->delegate:fault-window"
    # ...and different bugs do not.
    diff = [sig(same[0][0]), sig(same[1][0]), sig(same[2][0]), sig(same[3][0]),
            sig({"oracle": "O2-hang", "what": "send (cold) alpha->bravo still running after 90s (fault-window)"}),
            sig({"oracle": "O2-hang", "what": "exec bravo->alpha still running after 75s (fault-window)"}),
            sig({"oracle": "O14-failed-unfaulted", "what": "send alpha->bravo failed (rc 1) with no fault active or "
                 "healed within 30s: Error: the warm link to the daemon is closed"}),
            sig({"oracle": "O9-misdiagnosis", "what": "send alpha->bravo blamed bravo's storage (rc 6) while a "
                 "net.impair fault was on the link between them: offline"})]
    assert len(set(diff)) == len(diff), diff
    # The signature of a real saved finding, computed twice from its verdict.
    v = {"findings": [same[0][0], same[2][0], {"oracle": "O10-stale-link", "hard": False, "what": "x"}]}
    for f in v["findings"][:2]:
        f["hard"] = True
    assert LEDGER.signatures_of_verdict(v) == LEDGER.signatures_of_verdict(json.loads(json.dumps(v))) == \
        sorted([sig(same[0][0]), sig(same[2][0])]), "soft findings carry no signature"

    # The checked-in ledger is well formed and names schedules that exist.
    entries = LEDGER.load_ledger()
    assert entries and LEDGER.validate_ledger(entries) == [], LEDGER.validate_ledger(entries)
    for e in entries:
        for c in e.get("corpus") or []:
            assert (HERE / "corpus" / c).is_file(), (e["signature"], c)
    assert LEDGER.validate_ledger([{"signature": "x", "status": "fixed", "description": "d"}]), "fixed needs a PR"

    # Tagging: fixed -> REGRESSION (and exit 6), open -> KNOWN-OPEN, a hit
    # another job left in the store -> KNOWN-OPEN, nothing -> NEW.
    led = LEDGER.by_signature([
        {"signature": sig(same[2][0]), "status": "fixed", "pr": 827, "merge_commit": "eafad4aa7", "description": "d",
         "corpus": ["send-warm-link-heard-no-progress.json"]},
        {"signature": sig(same[1][0]), "status": "open", "pr": 900, "owner": "agent-x", "description": "d"},
        {"signature": sig(same[0][0]), "status": "fixed", "pr": 829, "merge_commit": "63534bca", "description": "d"},
        {"signature": sig(same[0][0]), "status": "known-flaky", "pr": 901, "description": "d"},
    ])
    obs = {sig(same[3][0]): {"count": 2, "jobs": [{"job": "chaos-aaa-explore-1", "worktree": "/root/Projects/w1"}]}}
    assert LEDGER.classify(sig(same[2][0]), led, obs)[0] == "REGRESSION"
    assert "#827" in LEDGER.classify(sig(same[2][0]), led, obs)[1]
    assert LEDGER.classify(sig(same[1][0]), led, obs) == ("KNOWN-OPEN", "#900/agent-x")
    assert LEDGER.classify(sig(same[0][0]), led, obs)[0] == "KNOWN-FLAKY", "a fixed entry beside a flaky one is flaky"
    t, why = LEDGER.classify(sig(same[3][0]), led, obs, job="chaos-bbb-replay-2")
    assert t == "KNOWN-OPEN" and "chaos-aaa-explore-1" in why and "/root/Projects/w1" in why, why
    assert LEDGER.classify(sig(same[3][0]), led, obs, job="chaos-aaa-explore-1")[0] == "NEW", "its own hit is not prior"
    assert LEDGER.classify("O99-nothing", led, obs)[0] == "NEW"
    saved = dict(_ledger)
    try:
        _ledger.update(entries=led, observed=obs, tags=[], job="chaos-bbb-replay-2")
        hard = [dict(same[2][1], hard=True)]
        with tempfile.TemporaryDirectory() as tmp:
            d = save_finding(Path(tmp), {"label": "r", "findings": hard, "hard": hard, "ops": [], "faults": [],
                                          "schedule": {"version": 1, "steps": []}}, None, "1/2")
            tags = json.loads((d / "verdict.json").read_text())["ledger"]
            assert [x["tag"] for x in tags] == ["REGRESSION"], tags
        assert regression_rc(1) == 6 and regression_rc(0) == 6, "a regression is its own exit code"
        assert regression_rc(4) == 4 and regression_rc(5) == 5 and regression_rc(3) == 3, "the instrument comes first"
        _ledger["tags"] = [{"signature": "x", "tag": "KNOWN-OPEN"}]
        assert regression_rc(1) == 1 and regression_rc(0) == 0, "a known finding is still a finding (exit 1)"
    finally:
        _ledger.clear()
        _ledger.update(saved)

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        store = t / "store"
        absorb_py = HERE / "absorb.py"

        def job(name: str, kinds: list[str], sched: dict | None = None, finding: dict | None = None,
                gz: bool = False) -> Path:
            j = t / "wt" / name.split("-")[1] / "chaos-results" / name
            out = j / "out"
            out.mkdir(parents=True)
            data = json.dumps(kinds).encode()
            if gz:
                (out / "seen.json.gz").write_bytes(gzip.compress(data))
            else:
                (out / "seen.json").write_bytes(data)
            if sched is not None:
                (out / "corpus-grown").mkdir()
                (out / "corpus-grown" / "q000.json").write_text(json.dumps(sched))
            if finding is not None:
                (out / "findings" / "abc").mkdir(parents=True)
                (out / "findings" / "abc" / "verdict.json").write_text(json.dumps({"findings": [finding]}))
            return j

        # Concurrent absorb: 8 processes into one store at once, each with its
        # own behaviours, schedule and finding. Nothing may be lost.
        jobs = [job(f"chaos-{i:03d}aa-explore-{i}", [f"k{i}", "shared"],
                    {"version": 1, "steps": [{"at": float(i), "fault": "proc.kill", "target": "bravo", "dur": 2.0}]},
                    dict(same[2][0], hard=True), gz=bool(i % 2)) for i in range(8)]
        # A held lock blocks an absorb (the flock is real), and it then runs.
        with LEDGER.locked(store):
            p0 = subprocess.Popen([sys.executable, "-I", str(absorb_py), "--store", str(store), str(jobs[0])],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(0.6)
            assert p0.poll() is None, "absorb ran while another writer held the store lock"
        procs = [subprocess.Popen([sys.executable, "-I", str(absorb_py), "--store", str(store), str(j)],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for j in jobs[1:]]
        for p in [p0] + procs:
            outp, _ = p.communicate(timeout=60)
            assert p.returncode == 0, outp
        recs = [json.loads(ln) for ln in (store / "jobs.jsonl").read_text().splitlines()]
        assert sorted(r["job"] for r in recs) == sorted(j.name for j in jobs), recs
        assert set(json.loads((store / "seen.json").read_text())) == {f"k{i}" for i in range(8)} | {"shared"}
        assert len(list((store / "corpus-grown").glob("*.json"))) == 8
        o = json.loads((store / "findings.json").read_text())[sig(same[2][0])]
        assert o["count"] == 8 and len(o["jobs"]) == 8, o
        # The same job again adds nothing.
        r = subprocess.run([sys.executable, "-I", str(absorb_py), "--store", str(store), str(jobs[3])],
                           capture_output=True, text=True)
        assert "already in" in r.stdout and len((store / "jobs.jsonl").read_text().splitlines()) == 8, r.stdout
        # An old layout (only out.tgz came back) and a replay with no seen.json.
        old = t / "old" / "chaos-results" / "chaos-0ldold-replay-9"
        (old / "x" / "out" / "findings" / "f1").mkdir(parents=True)
        (old / "x" / "out" / "findings" / "f1" / "verdict.json").write_text(json.dumps(
            {"findings": [dict(same[0][0], hard=True)]}))
        with tarfile.open(old / "out.tgz", "w:gz") as tf:
            tf.add(old / "x" / "out", arcname="out")
        shutil.rmtree(old / "x")
        ab = _load_sibling("absorb")
        recs = ab.scan([old.parent], store)
        assert [r["signatures"] for r in recs] == [{sig(same[0][0]): 1}], recs

        # Union read: explore treats the store's behaviours as covered, and
        # seeds from the store's schedules it accepts (not a refused one).
        repo_seen = t / "repo-seen.json"
        repo_seen.write_text(json.dumps(["k0", "repo-only"]))
        union, n_repo, n_store = covered(store, repo_seen)
        assert union == {f"k{i}" for i in range(8)} | {"shared", "repo-only"} and (n_repo, n_store) == (2, 9)
        assert covered(None, repo_seen) == ({"k0", "repo-only"}, 2, 0)
        # A run reaching only behaviours another worktree's job covered keeps nothing.
        assert {"k5", "shared"} - union == set()
        bad = {"version": 1, "steps": [{"at": 1.0, "op": "send", "src": "bravo", "dst": "alpha"}]}
        (store / "corpus-grown" / "g-bad.json").write_text(json.dumps(bad))
        have = [json.loads(p.read_text()) for p in sorted((store / "corpus-grown").glob("g-*.json"))[:3]]
        seeds = store_seeds(store, have)
        assert len(seeds) == 5 and bad not in seeds, len(seeds)

        # --sync-repo: the store's delta into the repo files, refused ones out.
        here = t / "repo"
        (here / "corpus-grown").mkdir(parents=True)
        (here / "seen.json").write_text(json.dumps(["repo-only"]))
        (here / "findings.json").write_text(json.dumps({"findings": []}))
        r = ab.sync_repo(store, here)
        assert r["grown_added"] == 8 and r["grown_rejected"] == 1, r
        assert set(json.loads((here / "seen.json").read_text())) == union
        assert {s_ for _, s_ in r["unledgered"]} == {sig(same[2][0]), sig(same[0][0])}, r["unledgered"]
        assert ab.sync_repo(store, here)["grown_added"] == 0, "a second sync adds nothing"
        # The snapshot shipped to the worker reads like the store.
        snap = t / "snap"
        meta = ab.snapshot(store, snap)
        assert meta["jobs"] == 9 and covered(snap, repo_seen)[0] == union, meta


def selftest_unheard() -> None:
    """O16 on `ss -tinH state established` output: the #761 socket (backoff 8,
    data queued, measured on a lease) is a finding when it is still so at the
    recheck; a healthy socket, a socket whose retransmit got through, and a
    connection replaced by a new one are not."""
    stuck = ("0      13758  10.91.1.1:41234  10.91.1.254:8156\n"
             "\t cubic wscale:7,7 rto:51968 backoff:8 rtt:0.3/0.1 mss:1448 cwnd:1 unacked:12"
             " lastsnd:2000 lastack:62000\n")
    healthy = ("0      0      10.91.1.1:41240  10.91.1.254:8156\n"
               "\t cubic wscale:7,7 rto:204 rtt:0.3/0.1 mss:1448 cwnd:10 lastsnd:900 lastack:900\n")
    a, h = server_sockets(stuck), server_sockets(healthy)
    assert a == {"10.91.1.1:41234": {"backoff": 8, "unacked": 12, "send_q": 13758}}, a
    assert h["10.91.1.1:41240"]["backoff"] == 0, h
    f = judge_unheard(a, a, "alpha")
    assert [x["oracle"] for x in f] == ["O16-signaling-unheard"] and f[0]["hard"] and "alpha" in f[0]["what"], f
    assert judge_unheard(h, h, "alpha") == []
    acked = server_sockets(healthy.replace("41240", "41234"))
    assert judge_unheard(a, acked, "alpha") == [], "the retransmit got through"
    assert judge_unheard(a, h, "alpha") == [], "a new connection is not the stuck one"
    rng = random.Random(3)
    for _ in range(200):
        iso, frz = random_suspend(rng)
        assert iso["target"] == frz["target"] and iso["at"] < frz["at"] < iso["at"] + iso["dur"]
        assert frz["at"] + frz["dur"] > iso["at"] + iso["dur"], "wakes after the network is back"
    bad = {"steps": [{"at": 1.0, "op": "send", "src": "charlie", "dst": OWNER, "kib": 4, "via": "stdout"}]}
    try:
        check_visits(bad)
        raise AssertionError("a send from a delegate (no transfer in its ceiling) was accepted")
    except ValueError:
        pass
    drew = [random_schedule(rng) for _ in range(400)]
    assert any(s.get("op_env", {}).get(OWNER) for s in drew), "op hooks never drawn"


def cmd_selftest() -> int:
    rng = random.Random(1)
    for _ in range(500):
        s = random_schedule(rng)
        for _ in range(5):
            s = mutate(s, rng)
        assert any("fault" in st for st in s["steps"]), s
        assert s["steps"] == sorted(s["steps"], key=lambda st: (st["at"], json.dumps(st, sort_keys=True)))
        for st in s["steps"]:
            if "fault" in st:
                assert st["fault"] in FAULTS and st["dur"] > 0
                if st["fault"] == "net.partition":
                    assert st["a"] != st["b"]
        json.loads(json.dumps(s))
    assert line_kind("2026-11-25T14:56:11Z tunlion: control socket at /tmp/x/a/control.sock") == \
        line_kind("2026-11-26T01:02:03Z tunlion: control socket at /tmp/y/b/control.sock")
    # Baseline: a RUNNING daemon that never answers is a product finding; an
    # exited daemon or a down link is still a refusal (and names itself).
    ok = {"alpha": ("connected", {}), "bravo": ("unreported", None)}
    assert judge_baseline(ok, {"alpha": True, "bravo": True}, {}, {}, 60) == ([], None)
    fs, why = judge_baseline({**ok, "charlie": ("noanswer", None)}, {"alpha": True, "bravo": True, "charlie": True},
                             {}, {"charlie": False}, 60)
    assert why is None and [f["oracle"] for f in fs] == ["O3-unresponsive-at-start"] and fs[0]["hard"], fs
    assert "charlie" in fs[0]["what"] and "absent" in fs[0]["what"], fs
    fs, why = judge_baseline({**ok, "charlie": ("noanswer", None)}, {"charlie": False}, {"charlie": 101}, {}, 60)
    assert fs == [] and why and "exited (rc 101)" in why, why
    fs, why = judge_baseline({**ok, "bravo": ("down", {"state": "down"})}, {"bravo": True}, {}, {}, 60)
    assert fs == [] and why and "bravo signaling down" in why, why
    assert line_kind("peer 'bravo' reconnected after 3.2s") == line_kind("peer 'charlie' reconnected after 12s")
    assert line_kind("signaling reconnected") != line_kind("signaling link closed, reconnecting")
    assert judge_op({"op": "exec", "src": "b", "dst": "a", "phase": "x", "rc": None, "stderr_tail": ""})[0]["oracle"] == "O2-hang"
    assert judge_op({"op": "send", "src": "a", "dst": "b", "phase": "x", "rc": 0, "lie": True, "stderr_tail": ""})[0]["oracle"] == "O7-false-success"
    # T3's false success: both ends exit 0, stdout holds the file plus 60 KiB.
    src = os.urandom(4096)
    assert stdout_send_verdict(src, src, 0, 0) == (True, False)
    assert stdout_send_verdict(src, src[:1024] + src, 0, 0) == (False, True)
    assert stdout_send_verdict(src, src[:1024], 2, 0) == (False, True), "the receiver's rc 0 is a claim too"
    assert stdout_send_verdict(src, src[:1024], 2, 4) == (False, False), "an honest failure is not a lie"
    assert judge_op({"op": "exec", "src": "b", "dst": "a", "phase": "x", "rc": 6, "stderr_tail": ""})[0]["oracle"] == "O8-silent-failure"
    assert judge_op({"op": "exec", "src": "b", "dst": "a", "phase": "x", "rc": 6, "stderr_tail": "offline"}) == []
    blamed = {"op": "send", "src": "alpha", "dst": "bravo", "ok": False, "rc": 6, "t_start": 3.0, "t_end": 63.0,
              "dst_signaling_after": "connected",
              "stderr_tail": "Error: no peer connected within 60s: is 'bravo' online, with `tunlion up` running there?"}
    part = [{"step": {"fault": "net.partition", "a": "alpha", "b": "bravo"}, "start": 0.0, "end": 60.0}]
    assert judge_diagnosis(blamed, part)[0]["oracle"] == "O9-misdiagnosis"
    frozen = [{"step": {"fault": "proc.freeze", "target": "bravo"}, "start": 0.0, "end": 60.0}]
    assert judge_diagnosis(blamed, frozen) == []
    failed = {"op": "send", "src": "alpha", "dst": "bravo", "ok": False, "rc": 6, "t_start": 50.0, "t_end": 60.0,
              "stderr_tail": "Error: Permission denied (os error 13)"}
    assert judge_unfaulted(failed, [])[0]["oracle"] == "O14-failed-unfaulted"
    assert judge_unfaulted(dict(failed, rc=None), [])[0]["what"].startswith("send alpha->bravo failed (hung)")
    assert judge_unfaulted(dict(failed, ok=True), []) == []
    assert judge_unfaulted(failed, [{"step": {}, "start": 55.0, "end": 70.0}]) == [], "overlapping fault"
    assert judge_unfaulted(failed, [{"step": {}, "start": 5.0, "end": 25.0}]) == [], "healed within the settle"
    assert judge_unfaulted(failed, [{"step": {}, "start": 5.0, "end": None}]) == [], "never healed"
    assert judge_unfaulted(failed, [{"step": {}, "start": 1.0, "end": 10.0}])[0]["oracle"] == "O14-failed-unfaulted"
    assert judge_unfaulted(dict(failed, t_start=2.2, t_end=2.2), [{"step": {}, "start": 2.21, "end": 7.2}]) == [], \
        "a fault applied in the same tick as the op"
    assert judge_diagnosis(dict(blamed, dst_signaling_after="down"), part) == []
    assert judge_diagnosis(dict(blamed, stderr_tail="connect timeout: couldn't reach 'bravo' in 45s"), part) == []
    old = [{"step": {"fault": "proc.kill", "target": "bravo"}, "start": 0.0, "end": 1.0}]
    assert judge_diagnosis(dict(blamed, t_start=10.0, t_end=40.0), old) == [], "slack: presence may lag a heal"
    assert judge_diagnosis(dict(blamed, t_start=70.0, t_end=80.0), old)[0]["oracle"] == "O9-misdiagnosis"
    fixed = dict(blamed, stderr_tail="no peer connected within 60s: 'bravo' is listed on the tunlion server, but no "
                 "connection to it came up: a firewall may block every path between you (direct UDP, and the relay), "
                 "or it went offline just now.")
    assert judge_diagnosis(fixed, part) == [], "naming the path is the correct diagnosis"
    st_r = {"op": "status", "src": "charlie", "dst": "charlie", "rc": 6, "t_start": 39.2, "t_end": 40.8,
            "stderr_tail": "x running but not responding (pid 1): it did not answer on its control socket"}
    bh = [{"step": {"fault": "sig.blackhole", "target": "charlie"}, "start": 4.9, "end": 54.6}]
    assert judge_local_status(st_r, bh)[0]["oracle"] == "O3b-unresponsive-during-network-fault"
    fr = bh + [{"step": {"fault": "proc.freeze", "target": "charlie"}, "start": 10.7, "end": 72.9}]
    assert judge_local_status(st_r, fr) == [], "a frozen daemon is allowed to not respond"
    ex = dict(blamed, op="exec", src="bravo", dst="alpha", stderr_tail="Error: no answer from 'alpha' - it may be "
              "unresponsive or running a build without exec", dst_signaling_after="connected")
    assert judge_diagnosis(dict(ex, dst="bravo"), part)[0]["oracle"] == "O9-misdiagnosis"
    # Finding 83e2d5588e: a send whose link was down blamed the receiver's disk.
    disk = dict(blamed, t_start=11.6, t_end=73.7, stderr_tail="the receiver neither accepted nor refused x.bin in "
                "60s; it may be unable to save it (a full disk, a name its filesystem refuses)")
    lossy = [{"step": {"fault": "net.impair", "target": "bravo"}, "start": 8.2, "end": 116.1}]
    assert judge_diagnosis(disk, lossy)[0]["oracle"] == "O9-misdiagnosis", "a link fault is not a full disk"
    assert judge_diagnosis(disk, part)[0]["oracle"] == "O9-misdiagnosis"
    assert judge_diagnosis(disk, [{"step": {"fault": "net.impair", "target": "charlie"}, "start": 0.0,
                                   "end": 80.0}]) == [], "a fault off the link says nothing about it"
    assert judge_diagnosis(disk, []) == []
    linkmsg = dict(disk, stderr_tail="'bravo' neither accepted nor refused x.bin in 60s: the link to it was down "
                   "for 52s of that wait")
    assert judge_diagnosis(linkmsg, lossy) == [], "naming the link is the right diagnosis"
    # The adaptive quiet window, on a fake clock and fake counters.
    def storm(series: list[dict]) -> dict:
        t = [0.0]
        it = iter(series)
        last = [None]

        def counts():
            try:
                last[0] = next(it)
            except StopIteration:
                pass
            return last[0]
        return storm_window(None, poll=1.0, clock=lambda: t[0],
                           sleep=lambda s: t.__setitem__(0, t[0] + s), counts=counts)
    z = {"alpha": 0, "bravo": 0, "charlie": 0}
    r = storm([z] * 40)
    assert r["ended"] == "quiet" and r["watched_s"] == STORM_QUIET_EXIT, r
    one = [z] * 5 + [dict(z, bravo=1)] * 40          # any attempt: the full window
    r = storm(one)
    assert r["ended"] == "full" and r["watched_s"] == STORM_WINDOW and r["syns"]["bravo"] == 1, r
    steady = [dict(z, charlie=i) for i in range(40)]  # 1 per second: over the line at 9
    r = storm(steady)
    assert r["ended"] == "over" and r["syns"]["charlie"] == STORM_MAX_CONNECTS + 1, r
    late = [z] * 12 + [dict(z, alpha=20)] * 30       # silent 10 s, then a burst: the documented blind spot
    assert storm(late)["ended"] == "quiet"
    # Overlapping server.down: one stop, ONE start, after the last heal.
    calls = []
    fw = World.__new__(World)
    fw.server_down, fw.k = 0, 0
    fw.backend_stop = lambda: calls.append("stop")
    fw.backend_start = lambda: calls.append("start")
    fw.backend_healthy = lambda: False
    a1 = apply_fault(fw, {"fault": "server.down", "at": 0, "dur": 9}, "t1")
    a2 = apply_fault(fw, {"fault": "server.down", "at": 1, "dur": 2}, "t2")
    a2.heal()
    assert calls.count("start") == 0, calls
    a1.heal()
    assert calls.count("start") == 1 and fw.server_down == 0, calls
    # Worlds never share a name, address, port or chain.
    ws = [World.__new__(World) for _ in range(3)]
    for k, x in enumerate(ws):
        x.k, x.net, x.port = k, 90 + k, BASE_PORT + k
    names = [(x.ns(d), x.veth_root(d), x.veth_dev(d), x.dev_ip(d), x.gw_ip(d)) for x in ws for d in DEVICES]
    flat = [n for t in names for n in t]
    assert len(flat) == len(set(flat)) and all(len(n) <= 15 for t in names for n in t[:3]), names
    assert len({x.chain(r) for x in ws for r, _ in CHAINS}) == 3 * len(CHAINS)
    assert re.search(r"LOOP-BUDGET-EXCEEDED (\d+) (\S+)",
                     "2026-11-25T23:01:02Z LOOP-BUDGET-EXCEEDED 2007 handler/Control:file-end slowest_ms=2007 budget_ms=1000").groups() == ("2007", "handler/Control:file-end")
    selftest_visitors()
    selfmsg = dict(blamed, src="alpha", dst="charlie", stderr_tail="charlie did not appear on the tunlion server "
                   "in time, but this machine's own connection to the server is slow (connecting took 23.1 s), "
                   "so charlie may be fine")
    own = [{"step": {"fault": "net.impair", "target": "alpha"}, "start": 0.0, "end": 80.0}]
    assert judge_diagnosis(selfmsg, own) == [], "a true self-blame is the right diagnosis"
    other = [{"step": {"fault": "net.impair", "target": "bravo"}, "start": 0.0, "end": 80.0}]
    assert judge_diagnosis(selfmsg, other)[0]["oracle"] == "O9-misdiagnosis", "blaming a healthy own link is wrong"
    # Overlapping impairments on one device: the stack logic, without tc.
    class _W:
        pass
    _w = _W()
    stacks = _w.__dict__.setdefault("netem_stacks", {})
    st_ = stacks.setdefault("charlie", [])
    t1, t2 = object(), object()
    st_ += [(t1, ["loss", "20%"]), (t2, ["duplicate", "5%"])]
    st_[:] = [(t, sp) for t, sp in st_ if t is not t1]
    assert st_ and st_[-1][1] == ["duplicate", "5%"] and not any(t is t1 for t, _ in st_), "first heal leaves the second"
    for p in sorted((HERE / "corpus").glob("*.json")) + sorted((HERE / "corpus-grown").glob("*.json")):
        s = json.loads(p.read_text())
        assert schedule_problem(s) is None, (p, schedule_problem(s))
    assert schedule_problem({"version": 1, "steps": [{"at": 1.0, "op": "send", "src": "bravo", "dst": "alpha"}]})
    assert schedule_problem({"version": 1, "steps": [{"at": 1.0, "fault": "net.melt", "target": "bravo", "dur": 1}]})
    selftest_save_finding()
    selftest_retention()
    selftest_kinds_and_coverage()
    selftest_exec_variants()
    selftest_exec_bulk()
    selftest_cold_and_recovery()
    selftest_disk_slow()
    selftest_lockchurn()
    selftest_unheard()
    selftest_ledger()
    print("selftest ok")
    return 0


def regression_rc(rc: int) -> int:
    """6 instead of 0 or 1 when a finding the ledger marks fixed came back."""
    regs = sorted({t["signature"] for t in _ledger["tags"] if t["tag"] == "REGRESSION"})
    if regs and rc in (0, 1):
        log(f"REGRESSION: {len(regs)} signature(s) the ledger marks fixed came back: {regs}")
        return 6
    return rc


def mem_available_mib() -> int:
    for ln in Path("/proc/meminfo").read_text().splitlines():
        if ln.startswith("MemAvailable:"):
            return int(ln.split()[1]) // 1024
    return 0


def default_worlds() -> int:
    """Measured on the 4-core / 16 GB lease runner (see the throughput
    commit): about 2 worlds per core keeps the machine far from saturated,
    and a world needs well under 1 GiB."""
    cpus = os.cpu_count() or 1
    return max(1, min(MAX_SLOTS, 2 * cpus, mem_available_mib() // 1024))


class Sampler:
    """Machine load while the campaign runs: the evidence for the world
    count, and a warning sign if timing oracles start firing under load."""

    def __init__(self, every: float = 5.0):
        self.every, self.samples = every, []
        self.done = threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)

    @staticmethod
    def _cpu() -> tuple[int, int]:
        f = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        idle = f[3] + (f[4] if len(f) > 4 else 0)
        return sum(f), idle

    def _run(self) -> None:
        last = self._cpu()
        while not self.done.wait(self.every):
            now = self._cpu()
            tot, idle = now[0] - last[0], now[1] - last[1]
            last = now
            self.samples.append({"busy": round(100 * (1 - idle / tot), 1) if tot else 0.0,
                                 "load1": float(Path("/proc/loadavg").read_text().split()[0]),
                                 "mem_avail_mib": mem_available_mib()})

    def summary(self) -> dict:
        s = self.samples
        if not s:
            return {}
        busy = sorted(x["busy"] for x in s)
        return {"samples": len(s), "cpu_busy_mean": round(sum(busy) / len(busy), 1),
                "cpu_busy_p95": busy[int(0.95 * (len(busy) - 1))], "cpu_busy_max": busy[-1],
                "load1_max": max(x["load1"] for x in s), "mem_avail_min_mib": min(x["mem_avail_mib"] for x in s),
                "cpus": os.cpu_count()}


def acquire_slots(n: int) -> list[tuple[int, object]]:
    """Up to n free world slots. Holds the old single-world lock SHARED, so a
    campaign of the old version (which took it exclusively and reaped every
    /tmp/chz.* daemon) cannot run beside this one."""
    import fcntl
    legacy = open("/run/tunlion-chaos.lock", "w")
    try:
        fcntl.flock(legacy, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Refused("a single-world chaos campaign holds /run/tunlion-chaos.lock")
    got = [(-1, legacy)]
    for k in range(MAX_SLOTS):
        if len(got) > n:
            break
        f = open(f"/run/tunlion-chaos.slot{k}.lock", "w")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            got.append((k, f))
        except BlockingIOError:
            f.close()
    return got


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["canary", "replay", "explore", "hookcheck", "selftest", "ledger"])
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--bin", type=Path, default=REPO / "target" / "release" / "tunlion")
    ap.add_argument("--out", type=Path, default=Path("chaos-out"))
    ap.add_argument("--python", default=os.environ.get("TUNLION_TEST_VENV", sys.executable))
    ap.add_argument("--budget-min", type=float, default=30.0)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--repeat", type=int, default=1, help="replay: run each schedule N times and report the rate")
    ap.add_argument("--worlds", type=int, default=0,
                    help="independent worlds run at once (0: by machine size, see default_worlds)")
    ap.add_argument("--skip-canary", action="store_true", help="local debugging only; CI never passes this")
    ap.add_argument("--max-out-mib", type=float, default=64.0,
                    help="cap on the results dir; over it, full last-run-dev worlds collapse to summaries")
    ap.add_argument("--store", type=Path, default=None,
                    help="the shared chaos store to read (default: CHAOS_STORE, the snapshot run-on-lease.sh "
                         "ships as fuzz/chaos/store, or ~/chaos-store)")
    ap.add_argument("--status", choices=LEDGER.STATUSES, help="ledger: list only the entries with this status")
    a = ap.parse_args()
    if a.command == "selftest":
        return cmd_selftest()
    store = LEDGER.store_dir(a.store)
    if a.command == "ledger":
        entries = LEDGER.load_ledger()
        bad = LEDGER.validate_ledger(entries)
        LEDGER.print_ledger(entries, store, a.status)
        for b in bad:
            print(f"LEDGER ERROR: {b}")
        return 2 if bad else 0
    _ledger.update(entries=LEDGER.by_signature(LEDGER.load_ledger()), observed=LEDGER.load_observed(store),
                   store=str(store) if store else None, job=a.out.resolve().parent.name)

    a.out.mkdir(parents=True, exist_ok=True)
    worlds: list[World] = []
    sampler = Sampler()
    t_start = time.monotonic()
    canary_rc = [0]
    try:
        if os.geteuid() != 0:
            raise Refused("must run as root (network namespaces, tc, iptables)")
        want = 1 if a.command == "canary" else (a.worlds or default_worlds())
        slots = acquire_slots(want)
        if len(slots) == 1:
            raise Refused(f"no free world slot (all {MAX_SLOTS} /run/tunlion-chaos.slot*.lock held)")
        if len(slots) - 1 < want:
            log(f"only {len(slots) - 1} of {want} world slots free; running with those")
        bin_path = a.bin.resolve()
        for k, lockf in slots[1:]:
            work = Path(tempfile.mkdtemp(prefix=f"chz.w{k}.", dir="/tmp"))
            w = World(bin_path, work, a.python, k, lockf)
            w.out = a.out
            worlds.append(w)
        w0 = worlds[0]
        log(f"binary {w0.bin} sha256 {w0.bin_sha[:16]} (asserted unchanged before every run); "
            f"{len(worlds)} world(s): slots {[w.k for w in worlds]}; {os.cpu_count()} cpus, "
            f"{mem_available_mib()} MiB available")
        sampler.t.start()

        def bring_up(w: World) -> None:
            w.preconditions()
            w.net_up()
            w.setup()
        run_worlds(worlds, bring_up)
        if a.command == "canary":
            return cmd_canary(w0, a.out)

        def canary(w: World) -> None:
            rc = cmd_canary(w, a.out)
            if rc:
                canary_rc[0] = rc
                for x in worlds:
                    x.stop.set()
        first = None if a.skip_canary else canary
        corpus = []
        # replay: the curated regression set. explore: also the queue grown by
        # earlier campaigns, so each campaign starts where the last one stopped.
        default = [HERE / "corpus"] + ([HERE / "corpus-grown"] if a.command == "explore" else [])
        for f in a.files or default:
            corpus += sorted(f.glob("*.json")) if f.is_dir() else [f]
        if not corpus:
            raise Refused("no schedules to run")
        if a.command == "replay":
            rc = cmd_replay(worlds, a.out, corpus, a.repeat, first)
        elif a.command == "hookcheck":
            rc = cmd_hookcheck(worlds, a.out, a.repeat if a.repeat > 1 else 3, first)
        else:
            rc = cmd_explore(worlds, a.out, a.budget_min * 60, a.seed, corpus, first, store)
        # The canary ran beside the work: a broken instrument voids it all.
        if canary_rc[0]:
            return canary_rc[0]
        return regression_rc(rc)
    except Refused as e:
        log(f"REFUSED: {e}")
        return canary_rc[0] or 3
    except Exception:
        # Exit 1 means "tunlion has a bug". A crash in this file must never
        # be read that way.
        import traceback
        traceback.print_exc()
        log("HARNESS ERROR: chaos.py itself failed; this is not a tunlion finding")
        return 5
    finally:
        sampler.done.set()
        wall = time.monotonic() - t_start
        try:
            (a.out / "ledger.json").write_text(json.dumps({
                "store": _ledger["store"], "ledger_entries": sum(len(v) for v in _ledger["entries"].values()),
                "observed_signatures": len(_ledger["observed"]), "tags": _ledger["tags"]}, indent=1))
        except Exception:
            pass
        try:
            (a.out / "throughput.json").write_text(json.dumps({
                "command": a.command, "worlds": len(worlds), "slots": [w.k for w in worlds],
                "wall_s": round(wall, 1), "schedule_runs": _run_seq[0],
                "runs_per_hour": round(3600 * _run_seq[0] / wall, 1) if wall > 0 else None,
                "resources": sampler.summary()}, indent=2))
        except Exception:
            pass
        for w in worlds:
            try:
                w.stop_host_loads()
                kept = save_last_run(w.work / "dev", a.out / "last-run-dev" / f"w{w.k}",
                                     getattr(w, "last_run", None), w.work / "backend.log")
                log(f"world {w.k}: last run kept as {kept}")
            except Exception as e:
                log(f"world {w.k}: could not save its last run: {e}")
            w.teardown()
        try:
            enforce_cap(a.out, a.max_out_mib)
        except Exception as e:
            log(f"RETENTION WARNING: could not measure or cap the results dir: {e}")


if __name__ == "__main__":
    sys.exit(main())
