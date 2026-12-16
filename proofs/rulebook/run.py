"""Run a fixed journey (or a random sequence) on a real mesh and report.

  python3 -m proofs.rulebook.run --journey code_join_then_owner_add \
      --tunlion target/fuzz/tunlion --backend-py PY --backend-dir backend
"""
from __future__ import annotations

import argparse
import json
import sys

from . import journeys, oracle
from .netns import build


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--journey", required=True, help="name, or 'all'")
    p.add_argument("--tunlion", required=True)
    p.add_argument("--backend-py", required=True)
    p.add_argument("--backend-dir", required=True)
    p.add_argument("--port", type=int, default=18590)
    p.add_argument("--mesh", choices=["local", "netns"], default="local")
    p.add_argument("--service", choices=["root", "user"], default="root")
    p.add_argument("--lane", help="the name this run's results are reported under (default: the service)")
    p.add_argument("--out", help="write the results as JSON")
    a = p.parse_args()
    names = list(journeys.JOURNEYS) if a.journey == "all" else [a.journey]
    rc, results = 0, []
    for n in names:
        labels, actions = journeys.JOURNEYS[n]
        mk = lambda: build(a.mesh, a.tunlion, a.backend_py, a.backend_dir, a.port, a.service)
        r = oracle.run_sequence(mk(), labels, actions)
        print(json.dumps({"journey": n, "result": "PASS" if r is None else "FAIL", "detail": r}, default=str))
        results.append({"journey": n, "steps": len(actions), "pass": r is None, "detail": r})
        rc |= r is not None
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"mesh": a.mesh, "service": a.service, "lane": a.lane or a.service, "journeys": results}, f, default=str)
    sys.exit(rc)


if __name__ == "__main__":
    main()
