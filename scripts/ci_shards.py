#!/usr/bin/env python3
"""Split a suite's cells into CI shards, and prove the shards cover the suite.

Long CI jobs are split into shards so they run side by side. A split must
never drop a cell: every cell of the suite has to run exactly once per commit.
This file is the one place the split is computed and checked.

  ci_shards.py plan --shards N [--names-file F | --names a,b,c] --out plan.json
      Assign every name to one shard, round robin over the suite's own order,
      and write {"shards": N, "names": [...], "plan": {"1": [...], ...}}.
      Fails when the list is empty or has duplicates.

  ci_shards.py check-plan plan.json [--names-file F]
      The plan's shards are pairwise disjoint and their union is exactly the
      plan's name list (and, with --names-file, exactly that list too).

  ci_shards.py names plan.json K
      Print shard K's names, one per line (fails when K has none).

  ci_shards.py libtest-list FILE
      Read `<test-exe> --list --format terse` output; print the test names.

  ci_shards.py check-libtest-result LOG COUNT
      The libtest summary line in LOG accounts for exactly COUNT tests
      (passed + failed + ignored), so every name the shard was given matched
      exactly one test and none was silently filtered out.

  ci_shards.py journeys --shards N --out plan.json
      plan over proofs.rulebook's fixed journeys (JOURNEYS then FLEET_JOURNEYS).

  ci_shards.py merge-journeys OUT LANE PART.json...
      Merge per-journey `proofs.rulebook.run --out` files of one lane into one
      file of the same shape.

  ci_shards.py check-journeys REPORT_DIR --lanes root,user,userspace
      Every lane ran every fixed journey exactly once.

  ci_shards.py check-fuzz REPORT_DIR --shards N --seqs S --lanes root,user
      Every (lane, shard) wrote one report of S sequences.

Exit status 0 is a proof, anything else names what is missing.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def plan(names: list[str], shards: int) -> dict:
    if shards < 1:
        raise SystemExit("shards must be at least 1")
    if not names:
        raise SystemExit("no names to shard: refusing to plan an empty suite")
    dups = sorted({n for n in names if names.count(n) > 1})
    if dups:
        raise SystemExit(f"duplicate names: {dups}")
    out = {str(k): [] for k in range(1, shards + 1)}
    for i, n in enumerate(names):
        out[str(i % shards + 1)].append(n)
    return {"shards": shards, "names": list(names), "plan": out}


def check_plan(p: dict, expected: list[str] | None = None) -> list[str]:
    bad = []
    seen: dict[str, str] = {}
    for k, ns in p["plan"].items():
        for n in ns:
            if n in seen:
                bad.append(f"{n} is in shard {seen[n]} and shard {k}")
            seen[n] = k
    want = set(p["names"])
    if expected is not None and set(expected) != want:
        bad.append(f"plan names differ from the suite: missing {sorted(set(expected) - want)}, extra {sorted(want - set(expected))}")
        want = set(expected)
    missing = sorted(want - set(seen))
    extra = sorted(set(seen) - want)
    if missing:
        bad.append(f"cells in no shard: {missing}")
    if extra:
        bad.append(f"shards name cells the suite does not have: {extra}")
    if len(p["plan"]) != p["shards"]:
        bad.append(f"plan has {len(p['plan'])} shards, says {p['shards']}")
    return bad


def libtest_names(text: str) -> list[str]:
    return [line[: -len(": test")] for line in text.splitlines() if line.endswith(": test")]


RESULT = re.compile(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out")


def libtest_count(text: str) -> int | None:
    ms = RESULT.findall(text)
    if not ms:
        return None
    p, f, i, _m, _flt = map(int, ms[-1])
    return p + f + i


def journey_names() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from proofs.rulebook import journeys  # noqa: PLC0415

    return list(journeys.JOURNEYS) + list(journeys.FLEET_JOURNEYS)


def _load(dirpath: str, pattern: str) -> list[tuple[str, dict]]:
    out = []
    for f in sorted(glob.glob(os.path.join(dirpath, "**", pattern), recursive=True)):
        with open(f) as fh:
            out.append((f, json.load(fh)))
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("plan")
    a.add_argument("--shards", type=int, required=True)
    a.add_argument("--names-file")
    a.add_argument("--names")
    a.add_argument("--out", required=True)
    a = sub.add_parser("check-plan")
    a.add_argument("plan")
    a.add_argument("--names-file")
    a = sub.add_parser("names")
    a.add_argument("plan")
    a.add_argument("shard")
    a = sub.add_parser("libtest-list")
    a.add_argument("file")
    a = sub.add_parser("check-libtest-result")
    a.add_argument("log")
    a.add_argument("count", type=int)
    a = sub.add_parser("journeys")
    a.add_argument("--shards", type=int, required=True)
    a.add_argument("--out", required=True)
    a = sub.add_parser("merge-journeys")
    a.add_argument("out")
    a.add_argument("lane")
    a.add_argument("parts", nargs="*")
    a = sub.add_parser("check-journeys")
    a.add_argument("dir")
    a.add_argument("--lanes", default="root,user,userspace")
    a = sub.add_parser("check-fuzz")
    a.add_argument("dir")
    a.add_argument("--shards", type=int, required=True)
    a.add_argument("--seqs", type=int, required=True)
    a.add_argument("--lanes", default="root,user")
    a = sub.add_parser("self-test")
    args = ap.parse_args(argv)

    if args.cmd == "plan":
        if args.names_file:
            names = [n.strip() for n in Path(args.names_file).read_text().splitlines() if n.strip()]
        else:
            names = [n.strip() for n in (args.names or "").split(",") if n.strip()]
        p = plan(names, args.shards)
        bad = check_plan(p, names)
        if bad:
            print("\n".join(bad))
            return 1
        Path(args.out).write_text(json.dumps(p, indent=1))
        for k, ns in p["plan"].items():
            print(f"shard {k}: {len(ns)}: {' '.join(ns)}")
        print(f"{len(names)} cells in {args.shards} shards, each exactly once")
        return 0
    if args.cmd == "check-plan":
        p = json.loads(Path(args.plan).read_text())
        exp = None
        if args.names_file:
            exp = [n.strip() for n in Path(args.names_file).read_text().splitlines() if n.strip()]
        bad = check_plan(p, exp)
        if bad:
            print("SHARD PLAN DOES NOT COVER THE SUITE:\n  " + "\n  ".join(bad))
            return 1
        print(f"shard plan ok: {len(p['names'])} cells in {p['shards']} shards, each exactly once")
        return 0
    if args.cmd == "names":
        p = json.loads(Path(args.plan).read_text())
        ns = p["plan"].get(str(args.shard))
        if not ns:
            print(f"shard {args.shard} has no cells in {args.plan}", file=sys.stderr)
            return 1
        print("\n".join(ns))
        return 0
    if args.cmd == "libtest-list":
        names = libtest_names(Path(args.file).read_text())
        if not names:
            print("no tests listed", file=sys.stderr)
            return 1
        print("\n".join(names))
        return 0
    if args.cmd == "check-libtest-result":
        got = libtest_count(Path(args.log).read_text(errors="replace"))
        if got is None:
            print("::error::no libtest summary line: the shard did not finish its run")
            return 1
        if got != args.count:
            print(f"::error::the shard was given {args.count} cells but libtest accounted for {got}")
            return 1
        print(f"all {got} cells of this shard ran")
        return 0
    if args.cmd == "journeys":
        names = journey_names()
        p = plan(names, args.shards)
        Path(args.out).write_text(json.dumps(p, indent=1))
        for k, ns in p["plan"].items():
            print(f"shard {k}: {' '.join(ns)}")
        return 0
    if args.cmd == "merge-journeys":
        merged = None
        for f in args.parts:
            d = json.loads(Path(f).read_text())
            if merged is None:
                merged = {k: v for k, v in d.items() if k != "journeys"}
                merged["journeys"] = []
            merged["journeys"] += d["journeys"]
        if merged is None:
            print("no journey results to merge", file=sys.stderr)
            return 1
        merged["lane"] = args.lane
        Path(args.out).write_text(json.dumps(merged, default=str))
        return 0
    if args.cmd == "check-journeys":
        want = journey_names()
        bad = []
        recs = _load(args.dir, "journeys-*.json")
        for lane in args.lanes.split(","):
            ran = [j["journey"] for _f, r in recs if r.get("lane") == lane for j in r["journeys"]]
            missing = sorted(set(want) - set(ran))
            twice = sorted({n for n in ran if ran.count(n) > 1})
            if missing:
                bad.append(f"lane {lane}: journeys that ran in no shard: {missing}")
            if twice:
                bad.append(f"lane {lane}: journeys that ran more than once: {twice}")
            print(f"lane {lane}: {len(set(ran))} of {len(want)} journeys ran")
        if bad:
            print("JOURNEY SHARDS DO NOT COVER THE SUITE:\n  " + "\n  ".join(bad))
            return 1
        return 0
    if args.cmd == "check-fuzz":
        bad = []
        recs = _load(args.dir, "fuzz-*.json")
        for lane in args.lanes.split(","):
            mine = [r for _f, r in recs if r.get("lane") == lane]
            if len(mine) != args.shards:
                bad.append(f"lane {lane}: {len(mine)} shard reports, expected {args.shards}")
            short = [r["seed"] for r in mine if r.get("sequences") != args.seqs]
            if short:
                bad.append(f"lane {lane}: seeds {short} did not run {args.seqs} sequences")
            seeds = [r["seed"] for r in mine]
            if len(set(seeds)) != len(seeds):
                bad.append(f"lane {lane}: a seed ran twice: {seeds}")
            print(f"lane {lane}: {len(mine)} shards, {sum(r.get('sequences', 0) for r in mine)} sequences, seeds {sorted(seeds)}")
        if bad:
            print("FUZZ SHARDS DO NOT COVER THE BUDGET:\n  " + "\n  ".join(bad))
            return 1
        return 0
    if args.cmd == "self-test":
        return self_test()
    return 2


def self_test() -> int:
    names = [f"t{i}" for i in range(10)]
    for n in (1, 2, 3, 7, 10, 12):
        p = plan(names, n)
        assert check_plan(p, names) == [], (n, check_plan(p, names))
        assert sorted(sum(p["plan"].values(), [])) == sorted(names)
    p = plan(names, 3)
    p["plan"]["2"].remove("t1")
    assert any("t1" in b for b in check_plan(p, names)), "a dropped cell must fail the check"
    p = plan(names, 3)
    p["plan"]["1"].append("t1")
    assert any("t1" in b for b in check_plan(p, names)), "a duplicated cell must fail the check"
    p = plan(names, 3)
    assert check_plan(p, names + ["t_new"]), "a cell the plan does not know must fail the check"
    assert libtest_names("a::b: test\nc: test\nd: bench\n") == ["a::b", "c"]
    log = "test result: FAILED. 3 passed; 1 failed; 1 ignored; 0 measured; 20 filtered out; finished in 1s"
    assert libtest_count(log) == 5
    assert libtest_count("nothing") is None
    try:
        plan([], 2)
        raise AssertionError("empty suite must refuse")
    except SystemExit:
        pass
    print("ci_shards self-test: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
