#!/usr/bin/env python3
"""Fold chaos jobs back in, so no campaign re-covers what another one covered.

Into the REPO (then commit; what a PR carries):

    python3 -I fuzz/chaos/absorb.py chaos-results/<job>/out   (or chaos-results/<job>)

Into the SHARED STORE (run-on-lease.sh does this after every fetched job;
default ~/chaos-store, i.e. /root/chaos-store on do-vm, or CHAOS_STORE):

    python3 -I fuzz/chaos/absorb.py --store [DIR] chaos-results/<job> [...]
    python3 -I fuzz/chaos/absorb.py --store [DIR] --scan /root/Projects/*/chaos-results ...
    python3 -I fuzz/chaos/absorb.py --sync-repo [--store DIR]
    python3 -I fuzz/chaos/absorb.py --snapshot DEST [--store DIR]

- seen.json: the union of every behaviour any absorbed campaign reached.
  explore loads the repo's AND the store's, so a schedule is kept only for a
  behaviour no campaign of any agent has seen before.
- corpus-grown/: each kept schedule, named by a hash of its content, so the
  same schedule absorbed twice is one file. explore seeds from these.
- (store only) findings.json: every hard finding's signature (ledger.py)
  with how often and by which jobs it was hit; jobs.jsonl: one line per
  absorbed job. A job already in jobs.jsonl is skipped (--force re-reads it).
  The schedules of a campaign from before seen.json (#775) are not taken:
  they were kept against that campaign's own empty coverage.

--store takes an flock on <store>/.lock, so agents absorbing at once are
safe. Source job dirs are only read. Either form a job may hold is read:
plain JSON or gzipped (`.json.gz`), out/ or only out.tgz / out-essential.tgz,
and the layouts from before seen.json (#775) and before retention (#838).

--sync-repo writes the store's delta into the repo files (seen.json and
corpus-grown/, schedules that today's chaos.py accepts) for a PR, and lists
signatures the store observed that the ledger (findings.json) does not hold.
--snapshot copies a consistent read of the store to DEST (what
run-on-lease.sh ships to the worker as fuzz/chaos/store/).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load("ledger")
_norm = L.norm_schedule
_read_json = L.read_json


def _find(p: Path) -> Path | None:
    """p, or p.gz: the first that is a file."""
    for c in (p, p.with_name(p.name + ".gz")):
        if c.is_file():
            return c
    return None


def _grown(out: Path) -> list[Path]:
    d = out / "corpus-grown"
    return sorted(d.glob("*.json")) + sorted(d.glob("*.json.gz")) if d.is_dir() else []


def absorb(out: Path, here: Path = HERE) -> tuple[int, int, int]:
    """Into the repo files under `here` (seen.json, corpus-grown/)."""
    if not _find(out / "seen.json") and _find(out / "out" / "seen.json"):
        out = out / "out"   # the job dir was given
    seen_path = here / "seen.json"
    seen = set(_read_json(seen_path, []) or [])
    before = len(seen)
    camp = _find(out / "seen.json")
    if camp is None:
        raise SystemExit(f"{out / 'seen.json'}: missing (not an explore campaign, or one from before seen.json)")
    seen |= set(_read_json(camp))
    seen_path.write_text(json.dumps(sorted(seen), indent=0) + "\n")
    added = _add_grown([_read_json(p) for p in _grown(out)], here / "corpus-grown")
    return before, len(seen), added


def _add_grown(scheds: list, dest: Path, reject=None) -> int:
    """Each schedule not already in `dest` (by content), unless `reject`
    names a problem with it."""
    dest.mkdir(parents=True, exist_ok=True)
    have = {L.schedule_hash(json.loads(p.read_text())) for p in dest.glob("*.json")}
    added = 0
    for sched in scheds:
        if reject is not None and reject(sched):
            continue
        h = L.schedule_hash(sched)
        if h in have:
            continue
        L.write_atomic(dest / f"g-{h[:12]}.json", _norm(sched))
        have.add(h)
        added += 1
    return added


# ------------------------------------------------------------ job reading --

def job_mode(name: str, out: Path) -> str:
    for m in ("explore", "replay", "canary", "hookcheck", "selftest"):
        if f"-{m}-" in name:
            return m
    if (out / "summary.json").is_file():
        return "explore"
    if (out / "replay-rates.json").is_file() or (out / "findings").is_dir():
        return "replay"
    return "other"


def job_sha(name: str) -> str | None:
    parts = name.split("-")
    return parts[1] if len(parts) > 2 and parts[0] in ("chaos", "fixarm", "baseline") else None


class JobView:
    """A job's results as read-only paths: its out/ dir, or a temporary
    extraction of out.tgz / out-essential.tgz when only a tarball came back."""

    def __init__(self, job: Path):
        self.job = job
        self.tmp: tempfile.TemporaryDirectory | None = None
        if (job / "out").is_dir():
            self.out = job / "out"
        elif (job / "seen.json").exists() or (job / "findings").is_dir() or (job / "corpus-grown").is_dir():
            self.out = job
        else:
            tgz = next((t for t in (job / "out.tgz", job / "out-essential.tgz") if t.is_file()), None)
            self.out = job / "out"
            if tgz is not None:
                self.tmp = tempfile.TemporaryDirectory(prefix="absorb.")
                with tarfile.open(tgz) as tf:
                    members = [m for m in tf.getmembers()
                               if m.isfile() and m.name.startswith("out/") and ".." not in m.name
                               and (("/findings/" in m.name and m.name.endswith("/verdict.json"))
                                    or "/corpus-grown/" in m.name or m.name in ("out/seen.json", "out/seen.json.gz"))]
                    for m in members:
                        dst = Path(self.tmp.name) / m.name
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes(tf.extractfile(m).read())
                self.out = Path(self.tmp.name) / "out"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        if self.tmp is not None:
            self.tmp.cleanup()

    def seen(self) -> set[str] | None:
        p = _find(self.out / "seen.json")
        return set(_read_json(p)) if p else None

    def grown(self) -> list:
        out = []
        for p in _grown(self.out):
            try:
                out.append(_read_json(p))
            except (ValueError, OSError):
                pass
        return out

    def verdicts(self) -> list[tuple[Path, dict]]:
        out = []
        for p in sorted((self.out / "findings").glob("*/verdict.json")) if (self.out / "findings").is_dir() else []:
            try:
                out.append((p.parent, json.loads(p.read_text())))
            except (ValueError, OSError):
                pass
        return out


def is_job_dir(p: Path) -> bool:
    if not p.is_dir():
        return False
    return any((p / x).exists() for x in ("out", "out.tgz", "out-essential.tgz", "findings", "seen.json", "corpus-grown"))


# ------------------------------------------------------------ the store --

KEEP_FIRST, KEEP_LAST = 5, 15


def _absorbed(store: Path) -> set[str]:
    try:
        return {json.loads(ln)["job"] for ln in open(store / "jobs.jsonl") if ln.strip()}
    except FileNotFoundError:
        return set()


def absorb_store(job: Path, store: Path, worktree: str | None = None, force: bool = False,
                 _held: bool = False) -> dict | None:
    """One job into the shared store. Returns its jobs.jsonl record, or None
    when it was already absorbed (or holds nothing to absorb)."""
    job = job.resolve()
    if job.name == "out" and not (job / "out").exists():
        job = job.parent
    name = job.name
    if worktree is None:
        worktree = str(job.parent.parent) if job.parent.name == "chaos-results" else str(job.parent)
    if not _held:
        with L.locked(store):
            return absorb_store(job, store, worktree, force, _held=True)
    if not force and name in _absorbed(store):
        return None
    with JobView(job) as jv:
        mode = job_mode(name, jv.out)
        rec = {"job": name, "mode": mode, "sha": job_sha(name), "worktree": worktree, "path": str(job),
               "absorbed_at": L.now(), "behaviours_added": 0, "grown_added": 0, "findings": 0, "signatures": {}}
        js = jv.seen()
        if js:
            seen = set(_read_json(store / "seen.json", []) or [])
            before = len(seen)
            seen |= js
            if len(seen) != before:
                L.write_atomic(store / "seen.json", json.dumps(sorted(seen), indent=0) + "\n")
            rec["behaviours_added"] = len(seen) - before
        grown = jv.grown()
        if grown and js is not None:
            rec["grown_added"] = _add_grown(grown, store / "corpus-grown")
        elif grown:
            # A campaign from before seen.json (#775) kept every schedule
            # against its OWN empty coverage, so its schedules mark no new
            # behaviour (and ran a fault and op pool since changed). Its
            # findings count; its schedules are not seeds.
            rec["grown_skipped"] = len(grown)
        vs = jv.verdicts()
        if vs:
            obs = L.load_observed(store)
            for d, v in vs:
                rec["findings"] += 1
                for sig in L.signatures_of_verdict(v):
                    rec["signatures"][sig] = rec["signatures"].get(sig, 0) + 1
                    o = obs.setdefault(sig, {"count": 0, "first_seen": rec["absorbed_at"], "jobs": []})
                    o["count"] += 1
                    o["last_seen"] = rec["absorbed_at"]
                    hit = {"job": name, "worktree": worktree, "finding": str(d.relative_to(jv.out.parent))
                           if jv.tmp is None else f"{name}/out/findings/{d.name}", "sha": rec["sha"], "mode": mode}
                    jobs = o["jobs"]
                    if not any(j["job"] == name and j["finding"] == hit["finding"] for j in jobs):
                        jobs.append(hit)
                        if len(jobs) > KEEP_FIRST + KEEP_LAST:
                            del jobs[KEEP_FIRST:len(jobs) - KEEP_LAST]
            L.write_atomic(store / "findings.json", json.dumps(obs, indent=1, sort_keys=True) + "\n")
    with open(store / "jobs.jsonl", "a") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def scan(roots: list[Path], store: Path, force: bool = False) -> list[dict]:
    """Every job dir under the given chaos-results dirs (or job dirs)."""
    jobs = []
    for r in roots:
        if is_job_dir(r) and r.parent.name == "chaos-results":
            jobs.append(r)
        elif r.is_dir():
            jobs += [j for j in sorted(r.iterdir()) if is_job_dir(j)]
    recs = []
    with L.locked(store):
        for j in jobs:
            try:
                r = absorb_store(j, store, force=force, _held=True)
            except Exception as e:   # one unreadable job must not stop a backfill
                print(f"  skip {j}: {type(e).__name__}: {e}", file=sys.stderr)
                continue
            if r:
                recs.append(r)
    return recs


def _schedule_check():
    """chaos.py's own check of a schedule (None when it is acceptable)."""
    chaos = _load("chaos")
    return chaos.schedule_problem


def sync_repo(store: Path, here: Path = HERE) -> dict:
    """The store's delta into the repo's seen.json and corpus-grown/."""
    check = _schedule_check()
    with L.locked(store, exclusive=False):
        sseen = set(_read_json(store / "seen.json", []) or [])
        scheds = [json.loads(p.read_text()) for p in sorted((store / "corpus-grown").glob("*.json"))] \
            if (store / "corpus-grown").is_dir() else []
        obs = L.load_observed(store)
    seen_path = here / "seen.json"
    seen = set(_read_json(seen_path, []) or [])
    before = len(seen)
    seen |= sseen
    if len(seen) != before:
        seen_path.write_text(json.dumps(sorted(seen), indent=0) + "\n")
    rejected = sum(1 for s in scheds if check(s))
    added = _add_grown(scheds, here / "corpus-grown", reject=check)
    ledger = L.by_signature(L.load_ledger(here / "findings.json"))
    unledgered = sorted(((o.get("count", 0), s) for s, o in obs.items() if s not in ledger), reverse=True)
    return {"behaviours_before": before, "behaviours_after": len(seen), "grown_added": added,
            "grown_rejected": rejected, "unledgered": unledgered}


def snapshot(store: Path, dest: Path) -> dict:
    """A consistent copy of what explore and tagging read, for the worker."""
    dest.mkdir(parents=True, exist_ok=True)
    with L.locked(store, exclusive=False):
        for name in ("seen.json", "findings.json"):
            if (store / name).is_file():
                shutil.copyfile(store / name, dest / name)
        if (store / "corpus-grown").is_dir():
            shutil.copytree(store / "corpus-grown", dest / "corpus-grown", dirs_exist_ok=True)
        jobs = len(_absorbed(store))
    meta = {"store": str(store), "jobs": jobs, "taken_at": L.now(),
            "behaviours": len(_read_json(dest / "seen.json", []) or []),
            "grown": len(list((dest / "corpus-grown").glob("*.json"))) if (dest / "corpus-grown").is_dir() else 0}
    (dest / "snapshot.json").write_text(json.dumps(meta, indent=1) + "\n")
    return meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", type=Path)
    ap.add_argument("--store", nargs="?", const="", default=None,
                    help="absorb into the shared store (default ~/chaos-store or CHAOS_STORE)")
    ap.add_argument("--scan", action="store_true", help="paths are chaos-results dirs: absorb every job in them")
    ap.add_argument("--sync-repo", action="store_true", help="write the store's delta into the repo files")
    ap.add_argument("--snapshot", type=Path, help="copy a consistent read of the store to this dir")
    ap.add_argument("--worktree", help="the worktree the job came from (recorded in the store)")
    ap.add_argument("--force", action="store_true", help="re-absorb jobs already in jobs.jsonl")
    a = ap.parse_args()
    store = Path(a.store) if a.store else L.default_store()
    if a.sync_repo:
        r = sync_repo(store)
        print(f"repo seen.json: {r['behaviours_before']} -> {r['behaviours_after']} behaviours; "
              f"corpus-grown: +{r['grown_added']} schedules ({r['grown_rejected']} in the store that today's "
              f"chaos.py would refuse, not copied)")
        if r["unledgered"]:
            print(f"signatures observed in {store} with no ledger entry ({len(r['unledgered'])}); "
                  f"add them to fuzz/chaos/findings.json:")
            for n, s in r["unledgered"]:
                print(f"  {n:>5}  {s}")
        print("then: git add fuzz/chaos/seen.json fuzz/chaos/corpus-grown && git commit")
        return 0
    if a.snapshot:
        if not (store / "seen.json").exists() and not (store / "findings.json").exists():
            print(f"no store at {store}: nothing to snapshot")
            return 0
        print(json.dumps(snapshot(store, a.snapshot)))
        return 0
    if a.store is not None or a.scan:
        if a.scan:
            recs = scan(a.paths, store, a.force)
        else:
            recs = []
            for p in a.paths:
                r = absorb_store(p, store, a.worktree, a.force)
                if r is None:
                    print(f"{p}: already in {store / 'jobs.jsonl'} (--force to re-read)")
                else:
                    recs.append(r)
        for r in recs:
            print(f"absorbed {r['job']} ({r['mode']}): +{r['behaviours_added']} behaviours, "
                  f"+{r['grown_added']} grown, {r['findings']} finding dir(s), "
                  f"{len(r['signatures'])} signature(s)")
        print(f"store {store}: {len(_absorbed(store))} jobs, "
              f"{len(_read_json(store / 'seen.json', []) or [])} behaviours, "
              f"{len(L.load_observed(store))} signatures observed")
        return 0
    if len(a.paths) != 1:
        raise SystemExit(__doc__)
    before, after, added = absorb(a.paths[0])
    print(f"behaviours: {before} -> {after} (+{after - before}); schedules added to corpus-grown: {added}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
