#!/usr/bin/env python3
"""Run a fast-lane plan on a warm runner (called by runner.sh; stdlib only).

    fast_lane_exec.py --plan plan.json --src DIR --target-base DIR --out DIR

For each test set in the plan (scripts/fast_lane_plan.py):
  build   cargo nextest list --list-type binaries-only  (compiles the tests)
  run     cargo nextest run --binaries-metadata ...     (runs them; no cargo)

Builds that share a target dir run one after another (cargo locks the dir);
sets with their own target dir build in parallel. A set's tests start as soon
as its build is done and run while the next set builds, because running from
the binaries-metadata never takes cargo's lock. Every set runs to the end
(--no-fail-fast) and one failure never hides another.

A hung test is killed after WARM_POOL_TEST_TIMEOUT_S (default 120 s) and
reported as TIMEOUT with its name, so the job ends in a fail verdict that names
the test instead of running out the pool's job clock. The limit lives in a
nextest tool config written to OUT, so the repo's own nextest profiles (used by
CI) are untouched.

With --build-only (a prewarm, runner.sh prewarm) the sets are built exactly as
a job builds them and nothing is run: the verdict is the builds' verdict.

Writes OUT/exec.json: {"verdict": pass|fail, "failed": [...], "timings": {...},
"counts": {...}} and per-set build-NAME.log / test-NAME.log.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

PROFILE = "fast-test"
NEXTEST_PROFILE = "warm-pool"


def write_tool_config(out: Path) -> Path:
    """A nextest profile that kills one hung test, not the whole job."""
    limit = max(2, int(os.environ.get("WARM_POOL_TEST_TIMEOUT_S", "120")))
    period = limit // 2
    path = out / "nextest-warm-pool.toml"
    path.write_text(f'[profile.{NEXTEST_PROFILE}]\n'
                    f'slow-timeout = {{ period = "{period}s", terminate-after = 2 }}\n')
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--target-base", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--build-only", action="store_true", help="build the test sets, run nothing")
    ap.add_argument("--test-threads", default=os.environ.get("WARM_POOL_TEST_THREADS", "num-cpus"))
    a = ap.parse_args()
    plan = json.load(open(a.plan))
    out = Path(a.out)
    lock = threading.Lock()
    timings: dict[str, float] = {}
    failed: list[str] = []
    counts: dict[str, str] = {}
    tests: list[tuple[str, threading.Thread]] = []
    rcs: dict[str, int] = {}
    t_begin = time.monotonic()
    tool_config = write_tool_config(out)

    def target_dir(key: str) -> str:
        return a.target_base if key == "main" else f"{a.target_base}-{key}"

    def env_for(key: str) -> dict:
        e = dict(os.environ)
        e["CARGO_TARGET_DIR"] = target_dir(key)
        return e

    def group(key: str, cmds: list[dict]) -> None:
        env = env_for(key)
        meta = out / f"cargo-metadata-{key}.json"
        with open(meta, "w") as f:
            r = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"],
                               cwd=a.src, env=env, stdout=f, stderr=subprocess.DEVNULL)
        for c in cmds:
            name = c["name"]
            bins = out / f"binaries-{name}.json"
            t0 = time.monotonic()
            with open(bins, "w") as bo, open(out / f"build-{name}.log", "w") as be:
                r = subprocess.run(["cargo", "nextest", "list", "--cargo-profile", PROFILE, "--locked",
                                    *c["cargo"], "--list-type", "binaries-only", "--message-format", "json"],
                                   cwd=a.src, env=env, stdout=bo, stderr=be)
            with lock:
                timings[f"build_{name}"] = round(time.monotonic() - t0, 2)
                timings[f"build_{name}_end"] = round(time.monotonic() - t_begin, 2)
            if r.returncode != 0:
                with lock:
                    failed.append(f"{name}(build)")
                continue
            if a.build_only:
                continue
            log = open(out / f"test-{name}.log", "w")
            p = subprocess.Popen(["cargo", "nextest", "run", "--binaries-metadata", str(bins),
                                  "--cargo-metadata", str(meta), *c["filter"], "--no-fail-fast", "--no-tests", "warn",
                                  "--tool-config-file", f"warm-pool:{tool_config}", "--profile", NEXTEST_PROFILE,
                                  "--test-threads", str(a.test_threads)],
                                 cwd=a.src, env=env, stdout=log, stderr=subprocess.STDOUT)
            started = time.monotonic()

            def reap(name=name, p=p, started=started, log=log):
                rc = p.wait()
                log.close()
                with lock:
                    timings[f"test_{name}"] = round(time.monotonic() - started, 2)
                    timings[f"test_{name}_end"] = round(time.monotonic() - t_begin, 2)
                    rcs[name] = rc

            t = threading.Thread(target=reap)
            t.start()
            with lock:
                tests.append((name, t))

    by_name = {c["name"]: c for c in plan.get("commands", [])}
    groups: dict[str, list[dict]] = {}
    for c in plan.get("commands", []):
        groups.setdefault(c.get("target", "main"), []).append(c)
    threads = [threading.Thread(target=group, args=(k, v)) for k, v in groups.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for name, t in tests:
        t.join()
        rc = rcs[name]
        text = (out / f"test-{name}.log").read_text(errors="replace")
        m = re.findall(r"Summary \[[^\]]*\] (.*)", text)
        counts[name] = m[-1].strip() if m else "no summary"
        # A set marked require_tests that selected nothing is a planning bug
        # (a renamed module, a filter that no longer matches), not a pass.
        empty = bool(m) and re.search(r"(^|\D)0 tests run", m[-1])
        if rc != 0 or not m or (empty and by_name[name].get("require_tests")):
            failed.append(name)
    timings["exec_total"] = round(time.monotonic() - t_begin, 2)
    res = {"verdict": "fail" if failed else "pass", "failed": failed, "timings": timings, "counts": counts}
    (out / "exec.json").write_text(json.dumps(res))
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
