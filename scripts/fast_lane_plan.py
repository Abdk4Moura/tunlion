#!/usr/bin/env python3
"""Plan the fast-lane run for one commit: which crates to build and test.

The fast lane (docs/contributing/ci-fast-lane.md) gates every push on a warm runner. It
builds the crates a change can affect and runs their unit tests and the
simulated-time tests; the real-kernel, real-network and real-platform suites
stay in the "final boss" lane that gates merge.

Impact is computed on the workspace's own crate graph and FAILS OPEN, like
scripts/ci_changes.py, whose browser-only rule it reuses:

- a path inside a workspace member selects that member and every member that
  depends on it (normal, dev or build dependency, transitively);
- a browser-only or docs path (ci_changes.is_browser_only) selects nothing;
- anything else (Cargo.lock, the root Cargo.toml, scripts/, .github/,
  backend/, an unknown tree), an empty or unreadable path list, or a crate
  graph that cannot be read selects every member.

- a path OUTSIDE a crate that the crate's code names with a relative `../`
  path that exists in the checkout is an input of that crate too: peerloop
  include_str!s cli/src/cli_def.rs, so a change to that CLI file tests
  peerloop. Every `"...../..."` string literal in every .rs file is resolved
  against its file's directory and the crate root; strings that resolve to
  nothing (the many "../escape" traversal fixtures) are not inputs;
- an OPEN crate is selected by every Rust change: one whose code can reach
  files without spelling the path (CARGO_MANIFEST_DIR, CARGO_WORKSPACE_DIR,
  GITHUB_WORKSPACE, env::current_dir, .ancestors(), a non-literal include!).
  Today that is the CLI, whose tests scan other crates' sources.

When the commit under test carries scripts/ci_impact.py (Project 1, #817),
that file decides the two rules above, per crate: a crate is tested when
`ci_impact.shard_needed([its dir], changed)` says so, which covers its path
dependencies, every `../` input it names, and its reviewed list of open
constructs. The scan in this file is the fallback for commits that predate it.

A wrong "skip" here would turn the fast lane green on a broken crate, so every
doubt runs more. The final-boss lane never reads this plan.

Usage:
  fast_lane_plan.py --metadata META.json --paths PATHS.txt [--src DIR] [--all]

META.json is `cargo metadata --no-deps --format-version 1` output; PATHS.txt
holds one changed path per line. Prints the plan as JSON on stdout.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_changes import is_browser_only  # noqa: E402

# The CLI package. Its integration tests (cli/tests/*.rs) spawn real daemons on
# real sockets with wall-clock timeouts; they belong to the final boss, so the
# fast lane runs only its unit tests (the bin target).
CLI_PACKAGE = "tunlion"
# The package that carries the deterministic simulation (feature `sim`).
SIM_PACKAGE = "tunlion-peerloop"

PROFILE = "fast-test"


def members(metadata: dict) -> dict[str, dict]:
    """name -> {"dir": workspace-relative dir, "deps": set of member names}."""
    root = Path(metadata["workspace_root"])
    ws = set(metadata.get("workspace_members") or [])
    pkgs = [p for p in metadata["packages"] if not ws or p["id"] in ws]
    names = {p["name"] for p in pkgs}
    out: dict[str, dict] = {}
    for p in pkgs:
        d = Path(p["manifest_path"]).parent
        rel = os.path.relpath(d, root)
        deps = {x["name"] for x in p.get("dependencies", []) if x.get("path") and x["name"] in names}
        # A renamed dependency still names its package in "name".
        out[p["name"]] = {"dir": "" if rel == "." else rel.replace(os.sep, "/") + "/", "deps": deps}
    return out


# Constructs that let code reach a file without spelling its path.
OPEN = re.compile(
    r"CARGO_MANIFEST_DIR|CARGO_WORKSPACE_DIR|GITHUB_WORKSPACE|env::current_dir|\.ancestors\s*\("
    r"|include(_str|_bytes)?!\s*\(\s*[^\s\"r]"
)
DOTDOT = re.compile(r'"([^"\n]*\.\./[^"\n]*)"')


def _norm(rel: str) -> str | None:
    parts: list[str] = []
    for seg in rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def scan(graph: dict[str, dict], src: Path) -> dict:
    """{"open": {crate: file}, "inputs": {crate: sorted repo paths outside the
    crate that its code names}}. Raises on an unreadable tree (the caller
    fails open)."""
    opened: dict[str, str] = {}
    inputs: dict[str, set[str]] = {}
    for n, info in graph.items():
        d = src / info["dir"]
        if not d.is_dir():
            raise FileNotFoundError(str(d))
        for f in sorted(d.rglob("*.rs")):
            rel = f.relative_to(src).as_posix()
            if "/target/" in "/" + rel:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            if n not in opened and OPEN.search(text):
                opened[n] = rel
            for m in DOTDOT.finditer(text):
                lit = m.group(1)
                for base in (rel.rsplit("/", 1)[0], info["dir"].rstrip("/")):
                    t = _norm(f"{base}/{lit}")
                    if t and not t.startswith(info["dir"]) and (src / t).exists():
                        inputs.setdefault(n, set()).add(t)
    return {"open": opened, "inputs": {k: sorted(v) for k, v in inputs.items()}}


def reads(reach: dict, path: str) -> set[str]:
    """Crates whose code names `path` (or a directory holding it)."""
    return {n for n, ins in reach.get("inputs", {}).items()
            if any(path == i or path.startswith(i.rstrip("/") + "/") for i in ins)}


def reverse_closure(graph: dict[str, dict], seeds: set[str]) -> set[str]:
    rdeps: dict[str, set[str]] = {n: set() for n in graph}
    for n, info in graph.items():
        for d in info["deps"]:
            rdeps.setdefault(d, set()).add(n)
    seen = set(seeds)
    todo = list(seeds)
    while todo:
        n = todo.pop()
        for r in rdeps.get(n, ()):
            if r not in seen:
                seen.add(r)
                todo.append(r)
    return seen


def owner(graph: dict[str, dict], path: str) -> str | None:
    """The member whose directory holds `path` (longest prefix), if any."""
    best = None
    for n, info in graph.items():
        d = info["dir"]
        if d and path.startswith(d) and (best is None or len(d) > len(graph[best]["dir"])):
            best = n
    return best


def impact(graph: dict[str, dict] | None, paths: list[str], reach: dict | None = None) -> dict:
    paths = [p.strip().removeprefix("./") for p in paths if p.strip()]
    if graph is None:
        return {"scope": "all", "why": "the crate graph could not be read; testing every crate"}
    if not paths:
        return {"scope": "all", "why": "no changed paths could be listed; testing every crate"}
    if reach is None:
        return {"scope": "all", "why": "could not tell which crates read outside themselves; testing every crate"}
    seeds: set[str] = set()
    named: set[str] = set()
    unknown: list[str] = []
    for p in paths:
        r = reads(reach, p)
        named |= r
        if is_browser_only(p) and not r:
            continue
        n = owner(graph, p)
        if n is not None:
            seeds.add(n)
        elif not r:
            unknown.append(p)
    seeds |= named
    if unknown:
        shown = ", ".join(unknown[:3]) + (" ..." if len(unknown) > 3 else "")
        return {"scope": "all", "why": f"{len(unknown)} changed path(s) outside every crate: {shown}; testing every crate"}
    if not seeds:
        return {"scope": "none", "why": f"all {len(paths)} changed paths are browser-only or docs"}
    extra = set(reach.get("open", {})) - seeds
    hit = reverse_closure(graph, seeds | extra)
    why = f"changed: {', '.join(sorted(seeds))}"
    if extra:
        why += f"; open crates: {', '.join(sorted(extra))}"
    return {
        "scope": "crates",
        "why": why + f"; with dependents: {len(hit)} of {len(graph)} crates",
        "packages": sorted(hit),
    }


def load_ci_impact(src: Path):
    """scripts/ci_impact.py from the checkout under test (its ROOT is then that
    checkout), or None when the commit predates it."""
    f = src / "scripts" / "ci_impact.py"
    if not f.is_file():
        return None
    import functools
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_impact_under_test", f)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # shard_needed walks each crate's closure; cache the per-crate reads so
    # asking once per member stays linear.
    mod.crate_inputs = functools.lru_cache(maxsize=None)(mod.crate_inputs)
    mod._path_deps = functools.lru_cache(maxsize=None)(mod._path_deps)
    return mod


def impact_ci(mod, graph: dict[str, dict], paths: list[str]) -> dict:
    """Per-crate impact decided by ci_impact.shard_needed (fails open)."""
    paths = [p.strip().removeprefix("./") for p in paths if p.strip()]
    if not paths:
        return {"scope": "all", "why": "no changed paths could be listed; testing every crate"}
    rust = [p for p in paths if not is_browser_only(p)]
    outside = [p for p in rust if not mod._confined(p)]
    if outside:
        shown = ", ".join(outside[:3]) + (" ..." if len(outside) > 3 else "")
        return {"scope": "all", "why": f"{len(outside)} changed path(s) outside every crate: {shown}; testing every crate"}
    hit, open_ = [], []
    if not rust:
        # Docs and browser paths only. An open crate runs on every RUST change
        # (ci_impact's rule); here a crate runs only when it names one of these
        # paths as an input (the CLI names README.md).
        for n, info in graph.items():
            ins: set[str] = set()
            for c in mod.closure([info["dir"].rstrip("/")]):
                ins |= mod.crate_inputs(c)[0]
            if any(mod._under(p, i) for p in paths for i in ins):
                hit.append(n)
        if not hit:
            return {"scope": "none", "why": f"all {len(paths)} changed paths are browser-only or docs"}
        return {"scope": "crates", "why": f"ci_impact: {len(hit)} crates name a changed doc path",
                "packages": sorted(hit)}
    for n, info in graph.items():
        # Browser-only paths go in too: a crate can name one (the CLI names
        # README.md), and then it is an input of that crate.
        needed, why = mod.shard_needed([info["dir"].rstrip("/")], paths)
        if needed:
            hit.append(n)
            if " is open " in why:
                open_.append(n)
    if not hit:
        if rust:
            return {"scope": "all", "why": "ci_impact selected no crate for a Rust change; testing every crate"}
        return {"scope": "none", "why": f"all {len(paths)} changed paths are browser-only or docs"}
    why = f"ci_impact: {len(hit)} of {len(graph)} crates"
    if open_:
        why += f" (open: {', '.join(sorted(open_))})"
    return {"scope": "crates", "why": why, "packages": sorted(hit)}


def commands(plan: dict, graph: dict[str, dict] | None) -> list[dict]:
    """The test sets for a plan, in the order they should start.

    Each entry is {"name", "cargo": cargo selection args, "filter": nextest
    filter args, "target": target-dir key}. The runner builds each set with
    `cargo nextest list` and runs it with `cargo nextest run` on the built
    binaries; sets with different target keys build in parallel.
    """
    if plan["scope"] == "none":
        return []
    pkgs = sorted(graph) if plan["scope"] == "all" else plan["packages"]
    out = []
    libs = [p for p in pkgs if p != CLI_PACKAGE]
    if libs:
        # Default targets: lib, bins and the crate's own tests/ (pure,
        # in-process). Examples and benches: none in the workspace today.
        cargo = []
        for p in libs:
            cargo += ["-p", p]
        out.append({"name": "crates", "cargo": cargo, "filter": [], "target": "main"})
    if CLI_PACKAGE in pkgs:
        out.append({"name": "cli-unit", "cargo": ["-p", CLI_PACKAGE, "--bins"], "filter": [], "target": "cli",
                    "require_tests": True})
    if SIM_PACKAGE in pkgs:
        # The deterministic simulation: dst_sim plus the src/sim unit tests,
        # which only compile under the feature. The rest of the lib already ran
        # with default features above, so only the sim tests are selected. Its
        # own target dir: a different feature set of the same crates, built in
        # parallel with the default set instead of after it.
        out.append({
            "name": "sim",
            "cargo": ["-p", SIM_PACKAGE, "--features", "sim", "--lib", "--test", "dst_sim",
                      "--test", "dst_l3", "--test", "dst_rulebook"],
            "filter": ["-E", "kind(test) | test(/^sim::/)"],
            "target": "sim",
            "require_tests": True,
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--metadata", required=True)
    ap.add_argument("--paths", required=True)
    ap.add_argument("--all", action="store_true", help="ignore the paths and test every crate")
    ap.add_argument("--src", help="the checkout, scanned for open crates (without it, every crate is tested)")
    a = ap.parse_args()
    try:
        graph = members(json.load(open(a.metadata)))
    except Exception as e:  # fail open
        graph = None
        err = repr(e)
    else:
        err = ""
    try:
        paths = Path(a.paths).read_text().splitlines()
    except OSError:
        paths = []
    if a.all:
        plan = {"scope": "all", "why": "full run requested"}
    else:
        try:
            mod = load_ci_impact(Path(a.src)) if (a.src and graph is not None) else None
            if mod is not None:
                plan = impact_ci(mod, graph, paths)
            else:
                reach = scan(graph, Path(a.src)) if (a.src and graph is not None) else None
                plan = impact(graph, paths, reach)
        except Exception as e:  # fail open: an error must never skip tests
            plan = {"scope": "all", "why": f"could not classify the change ({e!r}); testing every crate"}
    if graph is None:
        # Without a graph there is no package list to expand "all" into: the
        # runner must fall back to the whole workspace.
        plan["why"] += f" ({err})"
        plan["commands"] = [{"name": "workspace", "cargo": ["--workspace"], "filter": [], "target": "main"}]
    else:
        plan["commands"] = commands(plan, graph)
    print(json.dumps(plan))
    return 0


if __name__ == "__main__":
    sys.exit(main())
