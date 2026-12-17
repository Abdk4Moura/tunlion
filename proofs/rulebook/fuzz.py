"""Random sequences from the rule book on a real mesh.

  python3 -m proofs.rulebook.fuzz --mesh netns --service root --tunlion BIN \
      --backend-py PY --backend-dir backend --seqs 20 --len 8 --seed 1 --out report.json

Each sequence is a seeded walk over `model.enabled`, biased toward (state, action)
edges no sequence in this process has run. It runs on a fresh mesh, checked by the
oracle after every step. A failing sequence is shrunk (RULEBOOK_SHRINK=0 skips it)
and printed as a replayable list. The report lists what ran: sequences, steps, the
edges covered and the device history paths, so a gate can merge shards and say
"N of M".
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time

from . import model as m
from . import oracle, previous
from .coverage import Coverage
from .netns import build


PROBES = {"exec", "send", "ping_ip", "ping_name"}


def walk(labels, rng, length, cov: Coverage):
    """One valid action list; records the edges it walks into `cov`."""
    s, seq = m.initial(labels), []
    for _ in range(length):
        k = m.state_key(s)
        acts = m.enabled(s)
        if not acts:
            break
        fresh = [a for a in acts if (k, a[0]) not in cov.edges]
        pool = fresh or acts
        # Probes read state; the other actions make it. Mostly make it.
        moves = [x for x in pool if x[0] not in PROBES]
        name, args = rng.choice(moves if moves and rng.random() < 0.8 else pool)
        t = m.apply(s, name, args)
        cov.record(s, name, t)
        seq.append((name, args))
        s = t
    return seq


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mesh", choices=["local", "netns"], default="netns")
    p.add_argument("--service", choices=["root", "user"], default="root")
    p.add_argument("--lane", help="the name this run's results are reported under (default: the service)")
    p.add_argument("--tunlion", required=True)
    p.add_argument("--backend-py", required=True)
    p.add_argument("--backend-dir", required=True)
    p.add_argument("--port", type=int, default=18590)
    p.add_argument("--devices", default="a,b,c")
    p.add_argument("--seqs", type=int, default=20)
    p.add_argument("--len", type=int, default=8)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", default="fuzz-report.json")
    a = p.parse_args()
    labels = a.devices.split(",")
    rng = random.Random(a.seed)
    cov = Coverage(labels)
    mk = lambda: build(a.mesh, a.tunlion, a.backend_py, a.backend_dir, a.port, a.service)
    failures, steps, t0 = [], 0, time.time()
    for i in range(a.seqs):
        seq = walk(labels, rng, a.len, cov)
        r = oracle.run_sequence(mk(), labels, seq)
        steps += len(seq)
        print(json.dumps({"seq": i, "steps": len(seq), "result": "PASS" if r is None else "FAIL"}), flush=True)
        if r is not None:
            # Each shrink step starts a whole mesh: shrink the first RULEBOOK_SHRINK_MAX
            # failures of a shard (default 2); the rest are reported as run.
            budget = int(os.environ.get("RULEBOOK_SHRINK_MAX", "2"))
            minimal = oracle.shrink(mk, labels, seq) if r.get("divergences") and len(failures) < budget else seq
            failures.append({"seq": i, "failure": r, "sequence": seq, "minimal": minimal})
            print(json.dumps({"failure": r, "minimal": minimal}, default=str), flush=True)
    rep = cov.report()
    report = {"mesh": a.mesh, "service": a.service, "lane": a.lane or a.service, "seed": a.seed, "previous": previous.commit(), "devices": labels, "sequences": a.seqs,
              "steps": steps, "failed": len(failures), "seconds": round(time.time() - t0),
              "covered": rep["covered"], "total": rep["total"], "edges": rep["edges"], "histories": rep["histories"],
              "failures": failures}
    with open(a.out, "w") as f:
        json.dump(report, f, default=str)
    print(f"{a.mesh}/{a.service} seed {a.seed}: {a.seqs} sequences, {steps} steps, {len(failures)} failed, "
          f"{rep['covered']} of {rep['total']} transitions walked")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
