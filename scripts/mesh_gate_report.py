#!/usr/bin/env python3
"""The deploy gate's report: what ran on this commit, and whether it is enough.

  mesh_gate_report.py DIR [--min-real-seqs 200] [--min-sim-seqs 10000]

DIR holds the artifacts of the mesh-matrix workflow:
  journeys-<lane>.json      proofs.rulebook.run --lane --out
  fuzz-<lane>-<n>.json      proofs.rulebook.fuzz --lane --out
  sim-fuzz.log              the dst_rulebook test's output
  dst-link-fuzz.log         the dst_link_fuzz test's output
Prints counts and "N of M transitions" per consumer; exits 1 if a journey or a
sequence failed, a lane has no results, or a budget is not met.
"""
import argparse
import glob
import json
import os
import re
import sys


def main():
    p = argparse.ArgumentParser()
    p.add_argument("dir")
    p.add_argument("--min-real-seqs", type=int, default=200)
    p.add_argument("--min-sim-seqs", type=int, default=10000)
    p.add_argument("--journey-lanes", default="root,user,userspace")
    p.add_argument("--fuzz-lanes", default="root,user")
    a = p.parse_args()
    bad = []

    def load(pattern):
        out = []
        for f in sorted(glob.glob(os.path.join(a.dir, "**", pattern), recursive=True)):
            with open(f) as fh:
                out.append(json.load(fh))
        return out

    print("== real mesh (network namespaces, kernel L3, real signaling server)")
    journeys = load("journeys-*.json")
    for svc in a.journey_lanes.split(","):
        js = [j for r in journeys if r["lane"] == svc for j in r["journeys"]]
        if not js:
            bad.append(f"no journeys ran in lane {svc}")
            continue
        ok = [j for j in js if j["pass"]]
        print(f"  journeys, lane={svc}: {len(ok)} of {len(js)} pass ({', '.join(j['journey'] for j in js)})")
        bad += [f"journey {j['journey']} failed in lane {svc}"
                + (f" ({j['detail']['known_red']})" if isinstance(j.get("detail"), dict) and j["detail"].get("known_red") else "")
                for j in js if not j["pass"]]
    fuzz = load("fuzz-*.json")
    seqs = sum(r["sequences"] for r in fuzz)
    steps = sum(r["steps"] for r in fuzz)
    failed = sum(r["failed"] for r in fuzz)
    edges = {tuple(map(str, e)) for r in fuzz for e in r["edges"]}
    total = max([r["total"] for r in fuzz] or [0])
    paths = sorted({h for r in fuzz for h in r["histories"]})
    for svc in a.fuzz_lanes.split(","):
        s = [r for r in fuzz if r["lane"] == svc]
        print(f"  random sequences, lane={svc}: {sum(r['sequences'] for r in s)} sequences in {len(s)} shards (seeds {sorted(r['seed'] for r in s)}), {sum(r['steps'] for r in s)} steps, {sum(r['failed'] for r in s)} failed")
        if not s:
            bad.append(f"no random sequences ran in lane {svc}")
    print(f"  total: {seqs} sequences, {steps} steps, {failed} failed; {len(edges)} of {total} transitions walked (union of shards)")
    print(f"  device history paths: {len(paths)}: " + "; ".join(paths))
    if seqs < a.min_real_seqs:
        bad.append(f"real mesh ran {seqs} sequences, the budget is {a.min_real_seqs}")
    # Failures, by what diverged: which decision, and how many sequences hit it.
    kinds, shortest = {}, []
    for r in fuzz:
        for f in r["failures"]:
            ds = f["failure"].get("divergences") or [{"what": "refused", "decision": "?"}]
            for k in {(d.get("decision", "?"), d["what"].split(" ")[0]) for d in ds}:
                kinds[k] = kinds.get(k, 0) + 1
            shortest.append((len(f["minimal"]), r["lane"], r["seed"], f["minimal"], ds))
    if kinds:
        print("  failing sequences by (decision, what): " + "; ".join(f"{d}/{w} x{n}" for (d, w), n in sorted(kinds.items(), key=lambda x: -x[1])))
    for n, lane, seed, seq, ds in sorted(shortest, key=lambda x: x[0])[:10]:
        bad.append(f"{lane} seed {seed}: {seq} => {[d['what'] + ' (model ' + str(d.get('model')) + ', real ' + str(d.get('real')) + ')' for d in ds][:4]}")
    if len(shortest) > 10:
        bad.append(f"... and {len(shortest) - 10} more failing sequences (the per-shard JSON in the artifacts has them all)")

    print("== simulator (deterministic, tests/dst_rulebook.rs)")
    logs = glob.glob(os.path.join(a.dir, "**", "sim-fuzz.log"), recursive=True)
    if not logs:
        bad.append("no simulator log")
    else:
        text = open(logs[0]).read()
        m = re.search(r"rulebook fuzz: (\d+) sequences, (\d+) steps, (\d+) distinct worlds run, (\d+) of (\d+) transitions covered, (\d+) failing", text)
        if not m:
            bad.append("the simulator log has no summary line")
        else:
            n, st, worlds, cov, tot, fail = map(int, m.groups())
            print(f"  {n} sequences, {st} steps, {worlds} distinct worlds, {cov} of {tot} transitions covered, {fail} failing")
            if n < a.min_sim_seqs:
                bad.append(f"the simulator ran {n} sequences, the budget is {a.min_sim_seqs}")
            if fail:
                bad.append(f"the simulator found {fail} failing sequences")

    print("== link fuzz (deterministic, in-process, tests/dst_link_fuzz.rs)")
    logs = glob.glob(os.path.join(a.dir, "**", "dst-link-fuzz.log"), recursive=True)
    if not logs:
        bad.append("no link fuzz log")
    else:
        text = open(logs[0]).read()
        m = re.search(r"^link fuzz: (\d+) seeds checked$", text, re.MULTILINE)
        if not m:
            bad.append("the link fuzz log has no complete 'link fuzz: N seeds checked' summary (missing, truncated or empty)")
        else:
            n = int(m.group(1))
            print(f"  {n} seeds checked")
            if n <= 0:
                bad.append("the link fuzz checked 0 seeds")
    print()
    if bad:
        print("GATE: RED")
        for b in bad:
            print("  -", b)
        return 1
    print("GATE: GREEN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
