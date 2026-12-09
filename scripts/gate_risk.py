#!/usr/bin/env python3
"""Predict which gates a change is likely to fail, from this repo's CI history.

An explainable predictive-test-selection model (after Meta's "Predictive Test
Selection"), used ONLY to ORDER work, never to skip it: every gate still runs
on every push of a ready pull request, and main always runs the full set.

Model. For each CI job (a gate or test shard) and each feature of a change,
count how often the job failed on pushes that had the feature:

    P(job fails | feature) = (fails + A * base) / (runs + A)

where `base` is the job's own smoothed failure rate and A = 2 pulls rare
features toward it. A change's risk for a job is the largest of its features'
rates, and the feature that produced it is the explanation ("lan-discovery:
88% on changes to cli/src/sshd vs 5% base"). Features are the changed paths'
top directory, crate (crates/X), CLI module (cli/src/X), test script, and
workflow file.

Subcommands:

  collect --out DIR [--since YYYY-MM-DD]
      fetch PR runs (success and failure) and the failed runs' job lists with
      `gh api`, and each head commit's changed paths with git (needs the
      commits locally: `git fetch origin <sha>...`). Writes DIR/*.json.
  train --data DIR --out MODEL.json
  replay --data DIR [--split 0.7]
      train on the oldest part of the history, replay the rest: where the first
      failing job ranks, time to first failure, job-minutes left unspent when
      the push's other runs are cancelled at its first failure.
  order --paths PATHS.txt GATE...
      print GATE... in the order to run them (most likely to fail first). The
      output is always a permutation of the input: same gates, same count.
  explain --model MODEL.json --paths PATHS.txt
      print each job's risk for the change and the feature behind it.

stdlib only.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import random
import re
import statistics
import subprocess
import sys
from datetime import datetime
from pathlib import Path

A = 2.0
REPO = os.environ.get("GITHUB_REPOSITORY", "Abdk4Moura/tunlion")
# Jobs that only aggregate or classify: they fail exactly when another job
# does, so they carry no signal of their own.
AGGREGATES = {"cargo test (linux)", "cargo test (windows)", "changes / classify", "android paths", "graph"}
WORKFLOWS = ["test.yml", "gate-suite.yml", "revoke-gates.yml", "gates-core.yml", "proof.yml",
             "capability-ci.yml", "mount-ci.yml", "peerloop-mesh.yml", "android.yml",
             "chunk-attribution-ci.yml", "warning-ratchet.yml", "artifact-registry.yml"]


def features(paths: list[str]) -> set[str]:
    out: set[str] = set()
    for p in paths:
        parts = p.split("/")
        out.add("top:" + parts[0])
        if parts[0] == "crates" and len(parts) > 1:
            out.add("crate:" + parts[1])
        if parts[0] == "cli" and len(parts) > 2:
            out.add("cli:" + parts[1] + "/" + re.sub(r"\.rs$", "", parts[2]))
        if parts[0] == ".github":
            out.add("gh:" + parts[-1])
        if p.endswith(".sh"):
            out.add("script:" + parts[-1])
    return out


# ------------------------------------------------------------------ collect --

def _api(path: str):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def collect(out: Path, since: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    runs = []
    for wf in WORKFLOWS:
        for status in ("success", "failure"):
            for page in range(1, 11):
                try:
                    d = _api(f"repos/{REPO}/actions/workflows/{wf}/runs?event=pull_request"
                             f"&status={status}&created=>={since}&per_page=100&page={page}")
                except subprocess.CalledProcessError:
                    break
                rs = d.get("workflow_runs", [])
                runs += [{k: r[k] for k in ("id", "name", "head_sha", "conclusion", "created_at")} for r in rs]
                if len(rs) < 100:
                    break
    (out / "runs.json").write_text(json.dumps(runs))
    failed = {}
    for r in runs:
        if r["conclusion"] == "failure":
            jobs = _api(f"repos/{REPO}/actions/runs/{r['id']}/jobs?per_page=100")["jobs"]
            failed[str(r["id"])] = [{"name": j["name"], "conclusion": j["conclusion"],
                                     "started_at": j["started_at"], "completed_at": j["completed_at"]} for j in jobs]
    (out / "failed_jobs.json").write_text(json.dumps(failed))
    first: dict[str, str] = {}
    for r in runs:
        first[r["head_sha"]] = min(first.get(r["head_sha"], "9"), r["created_at"])
    changed = {}
    for sha, t in first.items():
        try:
            base = subprocess.check_output(["git", "rev-list", "-1", "--first-parent", f"--before={t}", "origin/main"], text=True).strip()
            mb = subprocess.check_output(["git", "merge-base", base, sha], text=True).strip()
            changed[sha] = subprocess.check_output(["git", "diff", "--name-only", "--no-renames", mb, sha], text=True).split()
        except subprocess.CalledProcessError:
            continue
    (out / "changed.json").write_text(json.dumps(changed))
    print(f"collected {len(runs)} runs, {len(failed)} failed, {len(changed)} commits with paths")


# ------------------------------------------------------------- the dataset --

def events(data: Path) -> list[tuple[str, str, str, int]]:
    """(time, sha, job, failed) for every job outcome we can attribute."""
    runs = json.loads((data / "runs.json").read_text())
    failed = json.loads((data / "failed_jobs.json").read_text())
    changed = json.loads((data / "changed.json").read_text())
    jobs_of: dict[str, set[str]] = collections.defaultdict(set)
    for r in runs:
        for j in failed.get(str(r["id"]), []):
            if j["name"] not in AGGREGATES and j["conclusion"] in ("success", "failure"):
                jobs_of[r["name"]].add(j["name"])
    ev = []
    for r in runs:
        if not changed.get(r["head_sha"]):
            continue
        if r["conclusion"] == "success":
            ev += [(r["created_at"], r["head_sha"], u, 0) for u in jobs_of.get(r["name"], ())]
        else:
            for j in failed.get(str(r["id"]), []):
                if j["name"] in jobs_of.get(r["name"], ()) and j["conclusion"] in ("success", "failure"):
                    ev.append((r["created_at"], r["head_sha"], j["name"], int(j["conclusion"] == "failure")))
    ev.sort()
    return ev


def durations(data: Path) -> dict[str, float]:
    failed = json.loads((data / "failed_jobs.json").read_text())
    d: dict[str, list[float]] = collections.defaultdict(list)
    P = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()  # noqa: E731
    for jobs in failed.values():
        for j in jobs:
            if j["conclusion"] == "success" and j["started_at"] and j["completed_at"]:
                d[j["name"]].append((P(j["completed_at"]) - P(j["started_at"])) / 60)
    return {k: statistics.median(v) for k, v in d.items()}


# -------------------------------------------------------------------- model --

def train(ev) -> dict:
    m: dict = {}
    for _, sha, u, y, *rest in ev:
        paths = rest[0] if rest else None
        e = m.setdefault(u, {"base": [0, 0], "features": {}})
        e["base"][0] += y
        e["base"][1] += 1
        for f in paths or ():
            c = e["features"].setdefault(f, [0, 0])
            c[0] += y
            c[1] += 1
    return m


def risk(model: dict, job: str, feats: set[str]) -> tuple[float, str]:
    e = model.get(job)
    if not e:
        return 0.0, "no history"
    fails, n = e["base"]
    base = (fails + 0.5) / (n + 10)
    best = (base, f"base rate {fails}/{n}")
    for f in feats:
        c = e["features"].get(f)
        if c:
            p = (c[0] + A * base) / (c[1] + A)
            if p > best[0]:
                best = (p, f"{f}: failed {c[0]} of {c[1]}")
    return best


def with_paths(ev, data: Path):
    changed = json.loads((data / "changed.json").read_text())
    return [(t, s, u, y, sorted(features(changed[s]))) for t, s, u, y in ev]


# ------------------------------------------------------------------- replay --

def replay(data: Path, split: float, slots: int = 4, seed: int = 1) -> None:
    rnd = random.Random(seed)
    ev = with_paths(events(data), data)
    cut = ev[int(len(ev) * split)][0]
    model = train([e for e in ev if e[0] < cut])
    dur = durations(data)
    pushes: dict[str, dict[str, int]] = collections.defaultdict(dict)
    feats: dict[str, set[str]] = {}
    for t, s, u, y, f in ev:
        if t >= cut:
            pushes[s][u] = max(pushes[s].get(u, 0), y)
            feats[s] = set(f)

    def sim(order, fails):
        busy = [0.0] * slots
        spent = 0.0
        first = None
        total = sum(dur.get(u, 5) for u in order)
        for u in order:
            i = min(range(slots), key=lambda k: busy[k])
            if first is not None and busy[i] >= first:
                break
            busy[i] += dur.get(u, 5)
            spent += dur.get(u, 5)
            if u in fails and (first is None or busy[i] < first):
                first = busy[i]
        return first, total - spent, total

    res = collections.defaultdict(list)
    ranks = collections.defaultdict(list)
    for s, m in pushes.items():
        fails = {u for u, y in m.items() if y}
        if not fails:
            continue
        us = sorted(m)
        by_risk = sorted(us, key=lambda u: -risk(model, u, feats[s])[0])
        by_rate = sorted(us, key=lambda u: -risk(model, u, feats[s])[0] / max(dur.get(u, 5), 0.3))
        rs = [sim(rnd.sample(us, len(us)), fails) for _ in range(100)]
        res["random"].append(tuple(statistics.mean(x[i] for x in rs) for i in range(3)))
        res["risk"].append(sim(by_risk, fails))
        res["risk per minute"].append(sim(by_rate, fails))
        ranks["risk"].append(min(by_risk.index(u) for u in fails) + 1)
        ranks["random"].append(statistics.mean(min(rnd.sample(us, len(us)).index(u) for u in fails) + 1 for _ in range(100)))
    n = len(res["risk"])
    print(f"history: {len(ev)} job outcomes; replayed {len(pushes)} pushes after {cut[:10]}, {n} with a failure")
    for k in ("random", "risk"):
        r = ranks[k]
        print(f"  first failing job's rank, {k:>6}: mean {statistics.mean(r):.2f}; ranked 1st {100 * sum(x <= 1 for x in r) / n:.0f}%, top 3 {100 * sum(x <= 3 for x in r) / n:.0f}%")
    for k, v in res.items():
        print(f"  {k:>15}: time to first failure mean {statistics.mean(x[0] for x in v):.1f} min (on {slots} slots);"
              f" job-min left unspent when the rest is cancelled: {statistics.mean(x[1] for x in v):.0f} of {statistics.mean(x[2] for x in v):.0f}")


# -------------------------------------------------------------------- order --

def order(paths: list[str], gates: list[str]) -> list[str]:
    """Most likely to fail first; a stable permutation of `gates`.

    Within one job every gate shares the job's history, so the per-gate signal
    is the change itself: a gate whose own script changed runs first, then a
    gate whose name shares a word with a changed CLI module or crate (a change
    to cli/src/lan.rs moves lan-discovery-gates.sh up), then the rest in the
    order the suite lists them.
    """
    changed = set(paths)
    words = set()
    for p in paths:
        stem = re.sub(r"\.(rs|sh|py)$", "", p.split("/")[-1])
        words |= {w for w in re.split(r"[_\-/.]", stem) if len(w) >= 3}
        if p.startswith("crates/"):
            words |= {w for w in re.split(r"[_\-]", p.split("/")[1]) if len(w) >= 3}
    words -= {"gates", "tests", "test", "mod", "lib", "main", "tunlion", "filament", "src"}

    def key(ix_g):
        ix, g = ix_g
        if g in changed:
            return (0, ix)
        gw = set(re.split(r"[_\-/.]", Path(g).name.replace("-gates.sh", "")))
        if gw & words:
            return (1, ix)
        return (2, ix)

    out = [g for _, g in sorted(enumerate(gates), key=key)]
    assert sorted(out) == sorted(gates)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect"); c.add_argument("--out", required=True); c.add_argument("--since", default="2026-11-25")
    t = sub.add_parser("train"); t.add_argument("--data", required=True); t.add_argument("--out", required=True)
    r = sub.add_parser("replay"); r.add_argument("--data", required=True); r.add_argument("--split", type=float, default=0.7)
    o = sub.add_parser("order"); o.add_argument("--paths", required=True); o.add_argument("gates", nargs="+")
    e = sub.add_parser("explain"); e.add_argument("--model", required=True); e.add_argument("--paths", required=True)
    a = ap.parse_args()
    if a.cmd == "collect":
        collect(Path(a.out), a.since)
    elif a.cmd == "train":
        data = Path(a.data)
        m = train(with_paths(events(data), data))
        # Keep only features seen at least 3 times: the rest only echo the base.
        for e_ in m.values():
            e_["features"] = {k: v for k, v in e_["features"].items() if v[1] >= 3}
        Path(a.out).write_text(json.dumps(m, sort_keys=True, separators=(",", ":")) + "\n")
        print(f"trained on {sum(v['base'][1] for v in m.values())} job outcomes, {len(m)} jobs")
    elif a.cmd == "replay":
        replay(Path(a.data), a.split)
    elif a.cmd == "order":
        try:
            paths = [p.strip() for p in open(a.paths) if p.strip()]
        except OSError:
            paths = []
        for g in order(paths, a.gates):
            print(g)
    elif a.cmd == "explain":
        model = json.loads(Path(a.model).read_text())
        paths = [p.strip() for p in open(a.paths) if p.strip()]
        f = features(paths)
        for job in sorted(model, key=lambda j: -risk(model, j, f)[0]):
            p, why = risk(model, job, f)
            print(f"{100 * p:5.1f}%  {job}  ({why})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
