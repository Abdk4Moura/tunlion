"""`python3 -m proofs.rulebook serve --devices a,b,c,d`: the rule book as one
JSON-lines process, shared by every consumer (see README.md)."""
from __future__ import annotations

import argparse
import json
import sys

from . import model as m
from . import oracle
from .coverage import Coverage


def serve(labels):
    cov = Coverage(labels)
    s = m.initial(labels)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        op = req.get("op")
        if op == "reset":
            s = m.initial(labels)
            out = {"ok": True, "state": snapshot(s)}
        elif op == "enabled":
            k = m.state_key(s)
            out = {"actions": [{"name": n, "args": a, "covered": (k, n) in cov.edges} for n, a in m.enabled(s)]}
        elif op == "step":
            a = req["action"]
            try:
                t = m.apply(s, a["name"], a.get("args", {}))
            except m.Refused as e:
                out = {"ok": False, "refused": str(e)}
            else:
                cov.record(s, a["name"], t)
                s = t
                out = {"ok": True, "state": snapshot(s), "expect": m.expect(s)}
        elif op == "check":
            bad = oracle.compare(s, req["observed"])
            out = {"ok": not bad, "divergences": bad}
        elif op == "coverage":
            out = cov.report()
        else:
            out = {"ok": False, "error": f"unknown op {op!r}"}
        print(json.dumps(out, sort_keys=True), flush=True)


def snapshot(s: m.State):
    return {
        "devices": {l: {"hist": d.hist, "was": d.was, "name": d.name, "online": d.online} for l, d in s.devs},
        "grants": sorted(map(list, s.grants)),
        "partition": sorted(s.partition),
        # A signed change some online member has not heard yet (made across a
        # partition): the devices' stores differ until a link carries it.
        "unheard": not m.heard_alike(s),
        # The removals the running stores hold: a device removed on a device
        # that is now cut off or offline is, in every store that has not heard
        # of it, what it was before (with "unheard" false the online members'
        # stores agree).
        "removed_heard": m.removals_heard(s),
    }


def main():
    p = argparse.ArgumentParser(prog="proofs.rulebook")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--devices", default="a,b,c")
    gp = sub.add_parser("graph")
    gp.add_argument("--devices", type=int, default=3)
    sub.add_parser("mapping", help="check MAPPING.json against the tree")
    sub.add_parser("discover", help="rewrite DISCOVERY.md from MAPPING.json")
    args = p.parse_args()
    if args.cmd in ("mapping", "discover"):
        from . import mapping_check
        sys.exit(mapping_check.main([args.cmd] if args.cmd == "discover" else []))
    if args.cmd == "serve":
        serve(args.devices.split(","))
    else:
        seen, edges = m.enumerate_graph(args.devices)
        print(json.dumps({"devices": args.devices, "abstract_states": len(seen), "transitions": len(edges)}))


if __name__ == "__main__":
    main()
