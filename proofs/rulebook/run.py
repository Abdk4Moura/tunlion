"""Run a fixed journey (or a random sequence) on a real mesh and report.

  python3 -m proofs.rulebook.run --journey code_join_then_owner_add \
      --tunlion target/fuzz/tunlion --backend-py PY --backend-dir backend
"""
from __future__ import annotations

import argparse
import json
import sys

from . import journeys, oracle
from .real import LocalMesh


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--journey", required=True, help="name, or 'all'")
    p.add_argument("--tunlion", required=True)
    p.add_argument("--backend-py", required=True)
    p.add_argument("--backend-dir", required=True)
    p.add_argument("--port", type=int, default=18590)
    a = p.parse_args()
    names = list(journeys.JOURNEYS) if a.journey == "all" else [a.journey]
    rc = 0
    for n in names:
        labels, actions = journeys.JOURNEYS[n]
        mk = lambda: LocalMesh(a.tunlion, a.backend_py, a.backend_dir, a.port)
        r = oracle.run_sequence(mk(), labels, actions)
        print(json.dumps({"journey": n, "result": "PASS" if r is None else "FAIL", "detail": r}, default=str))
        rc |= r is not None
    sys.exit(rc)


if __name__ == "__main__":
    main()
