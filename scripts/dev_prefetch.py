#!/usr/bin/env python3
"""Warm the build for what a change is likely to need next.

    scripts/dev_prefetch.py [BASE]        print the plan for BASE..working tree
    scripts/dev_prefetch.py --run [BASE]  ...and build it in the background
    scripts/dev_prefetch.py --install-hooks   run it after checkout and merge

BASE defaults to the merge base with origin/main. The plan:

  1. Map every changed path to the workspace package that owns it (longest
     manifest-directory prefix). A change outside any package that cargo
     reads (the root Cargo.toml, Cargo.lock, .cargo/) widens the plan.
  2. Cargo.lock: diff the old and new lock, and add every workspace package
     that depends (transitively) on a third-party crate whose version moved.
  3. Add everything downstream of those packages in the workspace graph,
     because cargo rebuilds every dependent of a changed crate.
  4. With --run, in the background and at low priority: `cargo check --tests`
     for the plan (what bacon and editors use, profile dev) and then
     `scripts/dev.sh build` for it (the fast-dev artefacts the edit loop runs).

With sccache configured (RUSTC_WRAPPER=sccache, see docs/dev-fast-loop.md),
third-party crates come from the shared R2 cache instead of being compiled.
sccache does not cache workspace crates (they are incremental) or anything
that links, so those are compiled locally; doing it before you ask is the
point of the prefetch.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "dev-prefetch"

# Root files that change how every package builds.
GLOBAL_INPUTS = ("Cargo.toml", "rust-toolchain", "rust-toolchain.toml")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout


def default_base() -> str:
    for ref in ("origin/main", "main"):
        try:
            return git("merge-base", "HEAD", ref).strip()
        except subprocess.CalledProcessError:
            continue
    return "HEAD"


def changed_paths(base: str, head: str | None) -> list[str]:
    if head:
        out = git("diff", "--name-only", base, head)
    else:
        # Committed since base, plus staged, unstaged and untracked files.
        out = git("diff", "--name-only", base)
        out += git("ls-files", "--others", "--exclude-standard")
    return sorted({p for p in out.splitlines() if p})


def metadata() -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def lock_versions(text: str) -> dict[str, set[str]]:
    """name -> versions in a Cargo.lock."""
    found: dict[str, set[str]] = {}
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        ver = re.search(r'^version = "([^"]+)"', block, re.M)
        if name and ver:
            found.setdefault(name.group(1), set()).add(ver.group(1))
    return found


def lock_changes(base: str, head: str | None) -> set[str]:
    try:
        old = git("show", f"{base}:Cargo.lock")
    except subprocess.CalledProcessError:
        return set()
    new = git("show", f"{head}:Cargo.lock") if head else (ROOT / "Cargo.lock").read_text()
    a, b = lock_versions(old), lock_versions(new)
    return {n for n in set(a) | set(b) if a.get(n) != b.get(n)}


def plan(base: str, head: str | None) -> tuple[list[str], list[str]]:
    paths = changed_paths(base, head)
    meta = metadata()
    members = set(meta["workspace_members"])
    by_id = {p["id"]: p for p in meta["packages"]}
    dirs = sorted(
        ((str(Path(by_id[m]["manifest_path"]).parent.relative_to(ROOT)), by_id[m]["name"])
         for m in members),
        key=lambda d: -len(d[0]))
    deps = {n["id"]: [d["pkg"] for d in n["deps"]] for n in meta["resolve"]["nodes"]}

    reasons: list[str] = []
    seeds: set[str] = set()
    for p in paths:
        if p in GLOBAL_INPUTS or p.startswith(".cargo/"):
            reasons.append(f"{p}: affects every package")
            seeds |= {by_id[m]["name"] for m in members}
            continue
        for d, name in dirs:
            if p == d or p.startswith(d + "/"):
                seeds.add(name)
                break

    moved = lock_changes(base, head) if "Cargo.lock" in paths else set()
    if moved:
        reasons.append(f"Cargo.lock: {len(moved)} crates moved ({', '.join(sorted(moved)[:8])}"
                       + (", ..." if len(moved) > 8 else "") + ")")
        # Workspace members that reach a moved crate.
        memo: dict[str, bool] = {}

        def reaches(pid: str) -> bool:
            if pid in memo:
                return memo[pid]
            memo[pid] = False
            hit = by_id[pid]["name"] in moved or any(reaches(d) for d in deps.get(pid, []))
            memo[pid] = hit
            return hit
        seeds |= {by_id[m]["name"] for m in members if reaches(m)}

    # Downstream closure inside the workspace.
    name_of = {m: by_id[m]["name"] for m in members}
    rdeps: dict[str, set[str]] = {}
    for m in members:
        for d in deps.get(m, []):
            if d in members:
                rdeps.setdefault(name_of[d], set()).add(name_of[m])
    todo, out = list(seeds), set(seeds)
    while todo:
        for r in rdeps.get(todo.pop(), ()):
            if r not in out:
                out.add(r)
                todo.append(r)
    for s in sorted(seeds):
        down = sorted(rdeps.get(s, ()))
        reasons.append(f"{s}: changed" + (f"; dependents {', '.join(down)}" if down else ""))
    return sorted(out), reasons


def run_background(pkgs: list[str], cranelift: bool, fuzz: bool = False, jobs: int = 4) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    pidf = STATE / "pid"
    if pidf.exists():  # a newer state supersedes a running prefetch
        try:
            os.killpg(int(pidf.read_text()), signal.SIGTERM)
        except (OSError, ValueError):
            pass
    sel = " ".join(f"-p {p}" for p in pkgs)
    flag = "--cranelift " if cranelift else ""
    fuzz_cmd = f"scripts/tl-build --jobs {jobs} {sel} >/dev/null 2>&1; " if fuzz and (ROOT / "scripts/tl-build").exists() else ""
    script = (
        f"cd {ROOT} && export CARGO_BUILD_JOBS=${{CARGO_BUILD_JOBS:-{jobs}}} && "
        f"echo \"prefetch $(date +%T): {' '.join(pkgs)}\" && "
        f"cargo check --tests {sel} --message-format short -q; "
        f"scripts/dev.sh {flag}build {' '.join(pkgs)} -q; "
        f"{fuzz_cmd}"
        f"echo \"prefetch done $(date +%T)\"")
    log = open(STATE / "log", "a")
    nice = ["nice", "-n", "10"] if os.name == "posix" else []
    p = subprocess.Popen(nice + ["sh", "-c", script], stdout=log, stderr=log,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    pidf.write_text(str(p.pid))
    print(f"dev_prefetch: warming {len(pkgs)} packages in the background "
          f"(log: {os.path.relpath(STATE / 'log', ROOT)})", file=sys.stderr)


HOOK = """#!/bin/sh
# Installed by scripts/dev_prefetch.py --install-hooks. Remove to disable.
case "$(basename "$0")" in
  post-checkout) [ "$3" = 1 ] && [ "$1" != "$2" ] && \
      python3 scripts/dev_prefetch.py --run --quiet "$1" "$2" ;;
  post-merge) python3 scripts/dev_prefetch.py --run --quiet ORIG_HEAD HEAD ;;
esac
exit 0
"""


def install_hooks() -> int:
    hooks = ROOT / git("rev-parse", "--git-path", "hooks").strip()
    hooks.mkdir(parents=True, exist_ok=True)
    for name in ("post-checkout", "post-merge"):
        h = hooks / name
        if h.exists() and "dev_prefetch" not in h.read_text():
            print(f"dev_prefetch: {h} exists and is not ours; left alone", file=sys.stderr)
            continue
        h.write_text(HOOK)
        h.chmod(0o755)
        print(f"dev_prefetch: installed {h}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("base", nargs="?")
    ap.add_argument("head", nargs="?", help="default: the working tree")
    ap.add_argument("--run", action="store_true", help="build the plan in the background")
    ap.add_argument("--cranelift", action="store_true", help="pass --cranelift to dev.sh")
    ap.add_argument("--fuzz", action="store_true", help="also warm fuzz profile via scripts/tl-build")
    ap.add_argument("--jobs", type=int, default=4, help="CARGO_BUILD_JOBS cap (default: 4)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--install-hooks", action="store_true")
    a = ap.parse_args()
    if a.install_hooks:
        return install_hooks()
    base = a.base or default_base()
    pkgs, reasons = plan(base, a.head)
    if a.json:
        print(json.dumps({"base": base, "packages": pkgs, "reasons": reasons}, indent=1))
    elif not a.quiet:
        for r in reasons:
            print(f"  {r}")
        print(" ".join(pkgs) if pkgs else "(nothing to warm)")
    if a.run and pkgs:
        run_background(pkgs, a.cranelift, a.fuzz, a.jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
