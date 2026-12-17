"""Run a fixed journey (or a random sequence) on a real mesh and report.

  python3 -m proofs.rulebook.run --journey code_join_then_owner_add \
      --tunlion target/fuzz/tunlion --backend-py PY --backend-dir backend
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import journeys, oracle
from . import previous as previous_build
from .netns import build


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--journey", required=True, help="name, or 'all'")
    p.add_argument("--tunlion", required=True)
    p.add_argument("--backend-py", required=True)
    p.add_argument("--backend-dir", required=True)
    p.add_argument("--previous-tunlion", help="the previous build (last release or parent commit) for journeys that start a device on it")
    p.add_argument("--require-previous", action="store_true", help="a journey that needs the previous build and has none fails instead of skipping")
    p.add_argument("--port", type=int, default=18590)
    p.add_argument("--mesh", choices=["local", "netns"], default="local")
    p.add_argument("--service", choices=["root", "user"], default="root")
    p.add_argument("--lane", help="the name this run's results are reported under (default: the service)")
    p.add_argument("--out", help="write the results as JSON")
    a = p.parse_args()
    every = {**{k: (v[0], (), v[1]) for k, v in journeys.JOURNEYS.items()}, **journeys.FLEET_JOURNEYS}
    names = list(every) if a.journey == "all" else [a.journey]
    if a.previous_tunlion:
        why = previous_build.check_binary(a.previous_tunlion)
        if why:
            sys.exit(why)
        os.environ["RULEBOOK_PREVIOUS_BIN"] = a.previous_tunlion
    rc, results = 0, []
    for n in names:
        labels, previous, actions = every[n]
        if n in journeys.FLEET_JOURNEYS:
            os.environ["RULEBOOK_VIEWS"] = "1"
        else:
            os.environ.pop("RULEBOOK_VIEWS", None)
        if previous and not os.environ.get("RULEBOOK_PREVIOUS_BIN"):
            print(json.dumps({"journey": n, "result": "SKIP", "detail": "needs --previous-tunlion"}))
            rc |= a.require_previous
            results.append({"journey": n, "steps": len(actions), "pass": None, "detail": "needs --previous-tunlion"})
            continue
        mk = lambda: build(a.mesh, a.tunlion, a.backend_py, a.backend_dir, a.port, a.service)
        r = oracle.run_sequence(mk(), labels, actions, previous)
        if r is not None and previous and n in previous_build.known_red():
            # Not a new failure: the one this previous build is known to give.
            r = {"known_red": f"KNOWN RED against previous build {previous_build.commit()[:8]}: {previous_build.known_red()[n]}", **r}
        print(json.dumps({"journey": n, "result": "PASS" if r is None else "FAIL", "detail": r}, default=str))
        results.append({"journey": n, "steps": len(actions), "pass": r is None, "detail": r})
        rc |= r is not None
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"mesh": a.mesh, "service": a.service, "lane": a.lane or a.service, "previous": previous_build.commit(),
                       "journeys": results}, f, default=str)
    sys.exit(rc)


if __name__ == "__main__":
    main()
