#!/usr/bin/env python3
"""Finding signatures, the findings ledger and the shared chaos store.

A SIGNATURE names one finding the same way every time it happens, so a
finding can be looked up before anyone investigates it:

    O11-loop-budget:lan-dial
    O11-loop-budget:handler/Control:file-offer
    O2-hang:send:owner->delegate:fault-window
    O14-failed-unfaulted:send:owner->delegate:the-warm-link-to-the-daemon-is-closed

It is built from the finding's oracle and its `what` text only, field by
field per oracle (`signature()`), and it never holds a timing, a count, a
pid, a session or peer id, a path, a file name, a port or a device NAME:

- devices become their ROLE: alpha is `owner`, bravo and charlie are
  `delegate`, vis<N> is `visitor`. Daemon-level oracles (O1-no-recovery, O3*,
  O4-daemon-panic, O5, O16) carry no device at all: which daemon tripped is
  luck of the schedule.
- an op is its kind plus its variants, sorted: `exec[bulk,one-shot]`,
  `send[cold]`, `send[stdout]` (a bulk exec's size is dropped).
- O11: the loop phase, and for the phases that name a handler (`handler`,
  `ctl`, `ctl-ready`) also its event and detail. In every other phase the
  event is only whatever woke that pass (`lan-dial/BuildWake` and
  `lan-dial/Signal` are the same stretch of code), so it is dropped.
- O2: op, roles, the phase the op ran in, and `stuck` for a stream that
  stopped moving.
- O14, O15: op, roles and the ERROR CLASS: the last `Error:` line (or the
  last line), lower-cased, with device names, quoted values, numbers, paths
  and hex ids replaced, cut to its first eight words.
- O1-first-try-after-heal: op, roles and the exit code (its stderr is a
  tail cut at a fixed length, so its first words are not stable).
- O9: op, roles and what it blamed: `peer`, `storage` or `self`.
- O13: which arm: `slow-enroll`, `refused-after-engaged`,
  `unanswered-after-engaged`, `probe-refused`.
- O12: the oracle alone (the departed peer's id is per run).
- any other oracle: op and roles when the text starts with one, else the
  text normalized like the error class.

So the same bug hit in two runs, on two worlds, by two agents, signs the
same. A finding dir holds several findings, so it has several signatures.

THE LEDGER is fuzz/chaos/findings.json (reviewed via PRs; the source of
truth). Each entry: signature, status (open, fixed, known-flaky, by-design),
pr (the fixing PR for fixed; an issue or open PR for open), merge_commit
(fixed), corpus (schedules that reproduce it), description, and for open an
`owner` (the agent or worktree on it). One signature may have several entries
(several PRs fixed one shape over time).

THE STORE (default ~/chaos-store, i.e. /root/chaos-store on do-vm; env
CHAOS_STORE) is what every agent's jobs fed it, under one flock:
    seen.json        the union of every behaviour any absorbed explore reached
    corpus-grown/    every schedule an explore kept, by content hash
    findings.json    observed hits: signature -> count, first/last job, PRs
    jobs.jsonl       one line per absorbed job
run-on-lease.sh absorbs every fetched job into it and ships a snapshot of it
to the worker, so explore skips what any agent covered, and every finding is
tagged against the ledger and the store when it is reported:
    NEW          no ledger entry, never observed in the store
    KNOWN-OPEN   an open ledger entry, or observed in the store by an earlier
                 job (named) and not yet in the ledger
    KNOWN-FLAKY  a known-flaky ledger entry
    BY-DESIGN    a by-design ledger entry
    REGRESSION   every entry for it is FIXED: loud, and chaos.py exits 6
"""
from __future__ import annotations

import contextlib
import fcntl
import gzip
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LEDGER = HERE / "findings.json"
STATUSES = ("open", "fixed", "known-flaky", "by-design")
TAGS = ("NEW", "KNOWN-OPEN", "KNOWN-FLAKY", "BY-DESIGN", "REGRESSION")

ROLES = {"alpha": "owner", "bravo": "delegate", "charlie": "delegate"}
_DEV = r"alpha|bravo|charlie|vis\d+"
# Oracles about one daemon, not an op: no device in the signature.
_DAEMON_ORACLES = ("O1-no-recovery", "O3-daemon-died", "O3-unresponsive", "O3-unresponsive-at-start",
                   "O3-stalled-loop", "O3b-unresponsive-during-network-fault", "O5-reconnect-storm",
                   "O10-stale-link", "O16-signaling-unheard")
# O11 phases whose event names the handler that was busy.
_HANDLER_PHASES = ("handler", "ctl", "ctl-ready")

_WHO = re.compile(r"^(?P<op>[a-z]+)(?: \((?P<tags>[^)]*)\))? (?P<src>[\w-]+)->(?P<dst>[\w-]+)")


def role(name: str) -> str:
    if name in ROLES:
        return ROLES[name]
    if re.fullmatch(r"vis\d+", name):
        return "visitor"
    return name


def _op(m: re.Match) -> str:
    tags = []
    for t in (m.group("tags") or "").split(","):
        t = t.strip()
        if not t:
            continue
        if t.endswith("MiB"):
            t = "bulk"
        elif t.startswith("held"):
            t = "held"
        tags.append(t)
    return m.group("op") + (f"[{','.join(sorted(set(tags)))}]" if tags else "")


def _who(what: str) -> tuple[str, str] | None:
    """(op, roles) of a what that starts with `<op> (<tags>) src->dst`."""
    m = _WHO.match(what)
    if not m:
        return None
    op = _op(m)
    if " via stdout" in what[m.end():m.end() + 12]:
        op = op[:-1] + ",stdout]" if op.endswith("]") else op + "[stdout]"
    return op, f"{role(m.group('src'))}->{role(m.group('dst'))}"


def error_class(text: str, words: int = 8) -> str:
    """The stable head of an error message (see the module docstring)."""
    t = (text or "").strip()
    errs = re.findall(r"Error: (.*)", t)
    if errs:
        t = errs[-1]
    elif t:
        t = t.splitlines()[-1]
    t = t.lower()
    t = re.sub(r"`[^`]*`", " cmd ", t)
    t = re.sub(r"(?<!\w)'[^']*'(?!\w)|\"[^\"]*\"", " q ", t)
    t = re.sub(r"(?<![\w-])(?:/[\w.@+-]+)+", " path ", t)
    t = re.sub(rf"\b(?:{_DEV})\b", " dev ", t)
    t = re.sub(r"\b[0-9a-f]{8,}\b", " h ", t)
    t = re.sub(r"\d+(?:\.\d+)?", "n", t)
    t = re.sub(r"[^a-z]+", " ", t)
    return "-".join(t.split()[:words]) or "-"


def signature(f: dict) -> str:
    """One finding's signature (module docstring). Pure: oracle and `what`."""
    o = f.get("oracle", "?")
    what = f.get("what") or ""
    if o == "O11-loop-budget":
        m = re.search(r"\((\S+)\)\s*$", what)
        label = m.group(1) if m else "?"
        phase, _, ev = label.partition("/")
        return f"{o}:{label}" if phase in _HANDLER_PHASES else f"{o}:{phase}"
    if o in ("O12-redial-departed",):
        return o
    if o == "O13-enrollment-starved":
        if "took" in what and "to enroll" in what:
            arm = "slow-enroll"
        elif "a new visitor" in what:
            arm = "probe-refused"
        elif "never answered" in what:
            arm = "unanswered-after-engaged"
        else:
            arm = "refused-after-engaged"
        return f"{o}:{arm}"
    if o in _DAEMON_ORACLES:
        return o
    if o == "O4-daemon-panic":
        m = re.search(r"panicked at ([^:\s]+)", what)
        return f"{o}:{m.group(1) if m else '?'}"
    who = _who(what)
    if who is None:
        return f"{o}:{error_class(what)}"
    op, roles = who
    base = f"{o}:{op}:{roles}"
    if o == "O2-hang":
        m = re.search(r"\(([\w-]+)\)\s*$", what)
        return base + (":stuck" if " stuck: " in what else "") + f":{m.group(1) if m else '?'}"
    if o == "O1-first-try-after-heal":
        m = re.search(r"\(rc (-?\d+)", what)
        return f"{base}:rc{m.group(1) if m else '?'}"
    if o in ("O14-failed-unfaulted", "O15-no-recovery-in-op"):
        m = re.search(r"(?:healed within \d+s|had healed): (.*)", what, re.S)
        return f"{base}:{error_class(m.group(1) if m else '')}"
    if o == "O9-misdiagnosis":
        head = what.split(": ", 1)[0]
        blamed = "storage" if "storage (rc" in head else "self" if "own connection (rc" in head else "peer"
        return f"{base}:blamed-{blamed}"
    if o == "O6-undocumented-rc":
        m = re.search(r"exited (-?\d+)", what)
        return f"{base}:rc{m.group(1) if m else '?'}"
    if o == "O4-signal":
        m = re.search(r"signal (\d+)", what)
        return f"{base}:sig{m.group(1) if m else '?'}"
    return base


def signatures_of_verdict(v: dict) -> list[str]:
    return sorted({signature(f) for f in v.get("findings") or [] if f.get("hard")})


# ------------------------------------------------------------- the ledger --

def load_ledger(path: Path = LEDGER) -> list[dict]:
    try:
        d = json.loads(path.read_text())
    except FileNotFoundError:
        return []
    return d["findings"] if isinstance(d, dict) else d


def validate_ledger(entries: list[dict]) -> list[str]:
    """Problems in the ledger (empty when it is well formed)."""
    bad = []
    for i, e in enumerate(entries):
        where = f"entry {i} ({e.get('signature')})"
        for k in ("signature", "status", "description"):
            if not e.get(k):
                bad.append(f"{where}: no {k}")
        if e.get("status") not in STATUSES:
            bad.append(f"{where}: status {e.get('status')!r} not one of {STATUSES}")
        if e.get("status") == "fixed" and not (e.get("pr") and e.get("merge_commit")):
            bad.append(f"{where}: fixed needs pr and merge_commit")
        if not isinstance(e.get("corpus", []), list):
            bad.append(f"{where}: corpus must be a list")
    return bad


def by_signature(entries: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for e in entries:
        out.setdefault(e["signature"], []).append(e)
    return out


def _ref(e: dict) -> str:
    bits = []
    if e.get("pr"):
        bits.append(f"#{e['pr']}")
    if e.get("owner"):
        bits.append(e["owner"])
    return "/".join(bits) or "no PR"


def classify(sig: str, ledger: dict[str, list[dict]], observed: dict | None = None,
             job: str | None = None) -> tuple[str, str]:
    """(tag, why) for one signature. A signature with an entry that is not
    fixed is known; one whose every entry is fixed is a REGRESSION. With no
    entry, a hit the store recorded from ANOTHER job makes it KNOWN-OPEN."""
    es = ledger.get(sig) or []
    for status, tag in (("open", "KNOWN-OPEN"), ("known-flaky", "KNOWN-FLAKY"), ("by-design", "BY-DESIGN")):
        hit = [e for e in es if e["status"] == status]
        if hit:
            return tag, ", ".join(_ref(e) for e in hit)
    if es:
        return "REGRESSION", "fixed by " + ", ".join(f"#{e['pr']} ({str(e.get('merge_commit'))[:9]})" for e in es) + \
            "; reproduce with " + ", ".join(sorted({c for e in es for c in e.get("corpus") or []}) or ["(no corpus)"])
    o = (observed or {}).get(sig)
    if o:
        jobs = [j for j in o.get("jobs") or [] if j.get("job") != job]
        if jobs:
            first = jobs[0]
            return "KNOWN-OPEN", (f"not in the ledger; observed {o.get('count')} time(s) by other jobs, first "
                                  f"{first.get('job')} ({first.get('worktree')})")
    return "NEW", "no ledger entry, not observed by any absorbed job"


# -------------------------------------------------------------- the store --

def store_dir(explicit: str | Path | None = None) -> Path | None:
    """The shared store to READ: --store / CHAOS_STORE, else the snapshot
    run-on-lease.sh shipped (fuzz/chaos/store), else ~/chaos-store. None when
    none of them exists or CHAOS_STORE=off."""
    env = os.environ.get("CHAOS_STORE")
    if env == "off":
        return None
    for c in ([Path(explicit)] if explicit else []) + ([Path(env)] if env else []) + \
            [HERE / "store", Path.home() / "chaos-store"]:
        if c.is_dir():
            return c
    return None


def default_store() -> Path:
    """The store to WRITE when none is named."""
    env = os.environ.get("CHAOS_STORE")
    return Path(env) if env and env != "off" else Path.home() / "chaos-store"


@contextlib.contextmanager
def locked(store: Path, exclusive: bool = True):
    """flock on <store>/.lock: every writer takes it exclusive, a reader shared."""
    store.mkdir(parents=True, exist_ok=True)
    with open(store / ".lock", "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def write_atomic(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + ".")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data.encode() if isinstance(data, str) else data)
    os.replace(tmp, path)


def read_json(p: Path, default=None):
    try:
        if p.name.endswith(".gz"):
            return json.loads(gzip.decompress(p.read_bytes()))
        return json.loads(p.read_text())
    except FileNotFoundError:
        return default


def load_observed(store: Path | None) -> dict:
    if store is None:
        return {}
    return read_json(store / "findings.json", {}) or {}


def norm_schedule(sched) -> bytes:
    return (json.dumps(sched, indent=2, sort_keys=True) + "\n").encode()


def schedule_hash(sched) -> str:
    return hashlib.sha256(norm_schedule(sched)).hexdigest()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ------------------------------------------------------------- reporting --

def report_counts(entries: list[dict]) -> dict[str, int]:
    c = {s: 0 for s in STATUSES}
    for e in entries:
        c[e["status"]] = c.get(e["status"], 0) + 1
    return c


def print_ledger(entries: list[dict], store: Path | None, status: str | None = None) -> None:
    c = report_counts(entries)
    sigs = by_signature(entries)
    print(f"ledger {LEDGER}: {len(entries)} entries, {len(sigs)} signatures: "
          + ", ".join(f"{k} {v}" for k, v in c.items()))
    for e in sorted(entries, key=lambda e: (STATUSES.index(e["status"]), e["signature"])):
        if status and e["status"] != status:
            continue
        corpus = ",".join(e.get("corpus") or []) or "-"
        print(f"  {e['status']:<11} {e['signature']}  {_ref(e)}  corpus={corpus}")
        print(f"              {e['description'][:160]}")
    obs = load_observed(store)
    if store is None:
        print("store: none (CHAOS_STORE, fuzz/chaos/store or ~/chaos-store)")
        return
    jobs = 0
    try:
        jobs = sum(1 for _ in open(store / "jobs.jsonl"))
    except FileNotFoundError:
        pass
    seen = read_json(store / "seen.json", []) or []
    grown = len(list((store / "corpus-grown").glob("*.json"))) if (store / "corpus-grown").is_dir() else 0
    print(f"store {store}: {jobs} jobs absorbed, {len(seen)} behaviours, {grown} grown schedules, "
          f"{len(obs)} signatures observed")
    unledgered = sorted(((o.get("count", 0), s) for s, o in obs.items() if s not in sigs), reverse=True)
    if unledgered:
        print(f"  observed but not in the ledger ({len(unledgered)}), most hit first:")
        for n, s in unledgered[:25]:
            last = (obs[s].get("jobs") or [{}])[-1]
            print(f"    {n:>5}  {s}   last {last.get('job')} ({last.get('worktree')})")
