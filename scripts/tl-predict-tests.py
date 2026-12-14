#!/usr/bin/env python3
"""Predictive test selection: run tests most likely to fail first.

Ranks tests by:
  1. Historical failures in local tl-loop logs (/tmp/opencode/tl-loop/)
     or a JSON history file (count of recent FAILs).
  2. Direct module-level match from changed Rust source files
     (e.g. crates/filament-peerloop/src/refusal.rs -> `refusal::`).
  3. Touched workspace crates and their downstream dependents.

The full test suite still always runs before a merge.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG_ROOT = Path("/tmp/opencode/tl-loop")


def git_changed_paths(root: Path, base: str) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", f"{base}...HEAD"],
        capture_output=True, text=True, check=False,
    ).stdout
    out += subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only"],
        capture_output=True, text=True, check=False,
    ).stdout
    out += subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
        capture_output=True, text=True, check=False,
    ).stdout
    return sorted({p.strip() for p in out.splitlines() if p.strip()})


def load_metadata(root: Path) -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    return json.loads(out)


def workspace_graph(meta: dict, root: Path) -> tuple[dict[str, dict], dict[str, set[str]]]:
    ws = set(meta.get("workspace_members") or [])
    pkgs = [p for p in meta["packages"] if not ws or p["id"] in ws]
    names = {p["name"] for p in pkgs}
    graph: dict[str, dict] = {}
    rev_deps: dict[str, set[str]] = {n: set() for n in names}
    for p in pkgs:
        rel = os.path.relpath(Path(p["manifest_path"]).parent, root).replace(os.sep, "/")
        if rel == ".":
            rel = ""
        else:
            rel += "/"
        deps = {d["name"] for d in p.get("dependencies", []) if d.get("path") and d["name"] in names}
        graph[p["name"]] = {"dir": rel, "deps": deps}
        for dep in deps:
            rev_deps.setdefault(dep, set()).add(p["name"])
    return graph, rev_deps


def scan_historical_failures(log_root: Path) -> dict[str, int]:
    """Scan recent tl-loop logs for FAIL verdicts and test failure names."""
    counts: dict[str, int] = {}
    if not log_root.is_dir():
        return counts
    fail_re = re.compile(r"^tl-loop:\s+(\S+)\s+FAIL\b", re.M)
    rust_fail_re = re.compile(r"^test\s+([A-Za-z0-9_:]+)\s+\.\.\.\s+FAILED", re.M)
    for log_file in sorted(log_root.rglob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)[:200]:
        try:
            text = log_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in fail_re.finditer(text):
            scen = m.group(1)
            counts[scen] = counts.get(scen, 0) + 1
        for m in rust_fail_re.finditer(text):
            tname = m.group(1)
            counts[f"test:{tname}"] = counts.get(f"test:{tname}", 0) + 1
    return counts


def module_filter_for_path(rel_path: str, crate_dir: str) -> str | None:
    if not rel_path.endswith(".rs") or not rel_path.startswith(crate_dir + "src/"):
        return None
    sub = rel_path[len(crate_dir + "src/"):]
    if sub in ("lib.rs", "main.rs"):
        return None
    mod = sub[:-3]
    if mod.endswith("/mod"):
        mod = mod[:-4]
    parts = [p for p in mod.split("/") if p]
    if not parts:
        return None
    return "::".join(parts) + "::"


def predict(
    paths: list[str],
    graph: dict[str, dict],
    rev_deps: dict[str, set[str]],
    history: dict[str, int],
) -> list[dict]:
    """Return prioritized test targets as [{"priority", "pkg", "filter", "reason", "tl_loop"}]."""
    dirs = sorted(((info["dir"], name) for name, info in graph.items()), key=lambda x: -len(x[0]))
    direct_crates: set[str] = set()
    mod_filters: list[tuple[str, str, str]] = []  # (pkg, filter, path)

    for p in paths:
        if p in ("Cargo.toml", "Cargo.lock"):
            direct_crates = set(graph.keys())
            break
        for d, name in dirs:
            if p.startswith(d):
                direct_crates.add(name)
                flt = module_filter_for_path(p, d)
                if flt:
                    mod_filters.append((name, flt, p))
                break

    # Transitive downstream closure
    impacted: set[str] = set(direct_crates)
    stack = list(direct_crates)
    while stack:
        cur = stack.pop()
        for dep_on_cur in rev_deps.get(cur, ()):
            if dep_on_cur not in impacted:
                impacted.add(dep_on_cur)
                stack.append(dep_on_cur)

    candidates: list[dict] = []
    seen: set[tuple[str, str]] = set()

    # 1. Historical failures in impacted crates or matching scenarios
    for key, fails in sorted(history.items(), key=lambda kv: -kv[1]):
        if key.startswith("unit:"):
            scen = key
            rest = key[len("unit:"):]
            if ":" in rest:
                pkg, flt = rest.split(":", 1)
            else:
                pkg, flt = "tunlion-peerloop", rest
            if not impacted or pkg in impacted:
                if (pkg, flt) not in seen:
                    seen.add((pkg, flt))
                    candidates.append({
                        "score": 1000 + fails * 10,
                        "pkg": pkg,
                        "filter": flt,
                        "reason": f"historical_failures={fails}",
                        "tl_loop": scen,
                    })
        elif key.startswith("dst:") and (not impacted or "tunlion-peerloop" in impacted):
            if ("tunlion-peerloop", key) not in seen:
                seen.add(("tunlion-peerloop", key))
                candidates.append({
                    "score": 950 + fails * 10,
                    "pkg": "tunlion-peerloop",
                    "filter": key[len("dst:"):],
                    "reason": f"historical_dst_failures={fails}",
                    "tl_loop": key,
                })

    # 2. Direct module filters from changed .rs files
    for pkg, flt, p in mod_filters:
        if (pkg, flt) not in seen:
            seen.add((pkg, flt))
            tl = f"unit:{flt}" if pkg == "tunlion-peerloop" else f"unit:{pkg}:{flt}"
            candidates.append({
                "score": 500,
                "pkg": pkg,
                "filter": flt,
                "reason": f"changed_module={p}",
                "tl_loop": tl,
            })

    # 3. Direct crates, then downstream impacted crates
    for pkg in sorted(direct_crates):
        if (pkg, "") not in seen:
            seen.add((pkg, ""))
            candidates.append({
                "score": 200,
                "pkg": pkg,
                "filter": "",
                "reason": "directly_touched_crate",
                "tl_loop": f"unit:{pkg}:" if pkg != "tunlion-peerloop" else "unit:",
            })

    for pkg in sorted(impacted - direct_crates):
        if (pkg, "") not in seen:
            seen.add((pkg, ""))
            candidates.append({
                "score": 100,
                "pkg": pkg,
                "filter": "",
                "reason": "downstream_dependent",
                "tl_loop": f"unit:{pkg}:" if pkg != "tunlion-peerloop" else "unit:",
            })

    candidates.sort(key=lambda c: (-c["score"], c["pkg"], c["filter"]))
    return candidates


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default="origin/main", help="git base ref (default: origin/main)")
    ap.add_argument("--paths", nargs="*", help="explicit changed paths (default: git diff vs base)")
    ap.add_argument("--history", type=Path, help="optional JSON history file {scenario: fail_count}")
    ap.add_argument("--log-root", type=Path, default=DEFAULT_LOG_ROOT, help="tl-loop log dir")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--limit", type=int, default=10, help="max predictions to show/run")
    ap.add_argument("--run", action="store_true", help="execute predicted tl-loop scenarios in order")
    args = ap.parse_args()

    paths = args.paths if args.paths is not None else git_changed_paths(ROOT, args.base)
    meta = load_metadata(ROOT)
    graph, rev_deps = workspace_graph(meta, ROOT)

    history = scan_historical_failures(args.log_root)
    if args.history and args.history.is_file():
        extra = json.loads(args.history.read_text(encoding="utf-8"))
        for k, v in extra.items():
            history[k] = history.get(k, 0) + int(v)

    preds = predict(paths, graph, rev_deps, history)[: args.limit]
    if args.json:
        print(json.dumps({"paths": paths, "predictions": preds}, indent=2))
    else:
        for i, c in enumerate(preds, 1):
            print(f"{i}. [{c['score']}] {c['tl_loop']} ({c['reason']})")

    if args.run:
        for c in preds:
            if not c["filter"]:
                continue
            rc = subprocess.run(["tl-loop", c["tl_loop"]], cwd=ROOT).returncode
            if rc != 0:
                return rc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
