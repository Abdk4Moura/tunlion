#!/usr/bin/env python3
"""Measure push-to-verdict on the warm pool, end to end, from the outside.

    bench.py KIND RUNS [--out FILE]
      KIND: cli | peerloop | docs

Each run makes one commit on a throwaway branch `bench/fast-lane-<kind>-<n>`
through the GitHub contents API (a real ref update, the same thing a push is),
then polls the commit's `fast-lane` status until it is final. The clock starts
just before the commit request and stops when the final status is readable,
so it includes the pool's branch-poll delay, queueing, the runner's work and
the status round trip. Commits carry [skip ci] so the bench does not start the
final-boss workflows; the branches are deleted afterwards.

The change is one line of real code, not a comment:
  cli       cli/src/main.rs                    #[allow(dead_code)] const ...
  peerloop  crates/filament-peerloop/src/lib.rs
  docs      docs/contributing/ci-fast-lane.md             one line of prose
"""
from __future__ import annotations

import argparse
import base64
import json
import statistics
import subprocess
import sys
import time

REPO = "Abdk4Moura/tunlion"
FILES = {
    "cli": "cli/src/main.rs",
    "peerloop": "crates/filament-peerloop/src/lib.rs",
    "docs": "docs/contributing/ci-fast-lane.md",
}


def gh(path, method="GET", body=None):
    argv = ["gh", "api", "-X", method, f"repos/{REPO}/{path}"]
    if body is not None:
        argv += ["--input", "-"]
    r = subprocess.run(argv, input=json.dumps(body) if body is not None else None,
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"gh api {method} {path}: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout) if r.stdout.strip() else {}


def line(kind, n):
    if kind == "docs":
        return f"\n<!-- fast-lane bench {n} -->\n"
    return f"\n#[allow(dead_code)]\nconst FAST_LANE_BENCH_{n}: u32 = {n};\n"


def one(kind, n, base_sha):
    path = FILES[kind]
    branch = f"bench/fast-lane-{kind}-{n}"
    gh("git/refs", "POST", {"ref": f"refs/heads/{branch}", "sha": base_sha})
    cur = gh(f"contents/{path}?ref={branch}")
    text = base64.b64decode(cur["content"]).decode()
    new = text + line(kind, n)
    t0 = time.time()
    res = gh(f"contents/{path}", "PUT", {
        "message": f"bench: fast-lane {kind} {n} [skip ci]",
        "content": base64.b64encode(new.encode()).decode(),
        "sha": cur["sha"], "branch": branch})
    sha = res["commit"]["sha"]
    t_commit = time.time()
    final = None
    while time.time() - t0 < 1800:
        st = gh(f"commits/{sha}/statuses?per_page=20")
        mine = [s for s in st if s["context"] == "fast-lane"]
        if mine and mine[0]["state"] in ("success", "failure", "error"):
            final = mine[0]
            break
        time.sleep(0.5)
    t1 = time.time()
    try:
        gh(f"git/refs/heads/{branch}", "DELETE")
    except RuntimeError:
        pass
    return {"kind": kind, "n": n, "sha": sha, "push_to_verdict_s": round(t1 - t0, 2),
            "commit_api_s": round(t_commit - t0, 2),
            "state": final and final["state"], "description": final and final["description"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=sorted(FILES))
    ap.add_argument("runs", type=int)
    ap.add_argument("--out", default="/root/warm-pool/bench.jsonl")
    ap.add_argument("--gap-s", type=float, default=5.0)
    a = ap.parse_args()
    base = gh("git/ref/heads/main")["object"]["sha"]
    results = []
    stamp = int(time.time()) % 100000
    for i in range(a.runs):
        r = one(a.kind, stamp * 100 + i, base)
        results.append(r)
        with open(a.out, "a") as f:
            f.write(json.dumps(r) + "\n")
        print(json.dumps(r), flush=True)
        time.sleep(a.gap_s)
    xs = [r["push_to_verdict_s"] for r in results if r["state"]]
    if xs:
        print(json.dumps({"kind": a.kind, "runs": len(xs), "median_s": statistics.median(xs),
                          "min_s": min(xs), "max_s": max(xs)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
