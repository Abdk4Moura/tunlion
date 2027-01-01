"""The checks on MAPPING.json and the discovery scan (`python3 -m proofs.rulebook
mapping` and `... discover`).

check(): the mapping and the tree agree. Every code function and guard it names
exists; every decision the model makes is mapped to code and every mapped
decision with no model function says why (`model_gap`); a planned decision has
no code yet and says so. A failure is a list of sentences, empty when it holds.

discover(): for every language the repo has (Rust, Kotlin, JavaScript, Python),
count where a decision is made a second time (each `second_sources` pattern) and
write DISCOVERY.md: counts per decision and surface, and the OPEN violations
with the surface's owner.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAPPING = Path(__file__).with_name("MAPPING.json")
DISCOVERY = Path(__file__).with_name("DISCOVERY.md")
MODEL = Path(__file__).with_name("model.py")

# DISCOVERY.md is public: an owner label names a surface or a branch, never an
# agent session.
AGENT_LABEL = re.compile(r"\b(claude|opencode|codex|gemini|agy)\b|-[0-9a-f]{8}\b", re.I)


def owner_problems(owners: dict) -> list[str]:
    return [
        f"owner of {surface} names an agent session ({label}); name the surface or branch"
        for surface, label in owners.items()
        if AGENT_LABEL.search(label)
    ]


# Model functions that are plumbing, not decisions.
PLUMBING = {"_need", "_joinable", "host_name"}

SURFACES = {
    "cli": ["cli/src"],
    "crates": ["crates"],
    "android": ["android/app/src/main"],
    "desktop": ["desktop/src-tauri/src", "desktop/common", "desktop/ui", "desktop/popover", "desktop/tray"],
    "frontend": ["frontend/src"],
    "backend": ["backend"],
}
EXT = {".rs", ".kt", ".js", ".jsx", ".ts", ".tsx", ".py"}
SKIP_PARTS = {"target", "node_modules", "tests", "test", "__pycache__", "conformance", "debug"}


def load():
    return json.loads(MAPPING.read_text())


def _fn_defined(path: Path, name: str) -> bool:
    src = path.read_text(errors="replace")
    return re.search(rf"\b(fn|def|fun)\s+{re.escape(name)}\b", src) is not None


def _ref(ref: str):
    """'path::name' -> (Path, name | None)."""
    path, _, name = ref.partition("::")
    return ROOT / path, (name or None)


def check() -> list[str]:
    m = load()
    problems: list[str] = owner_problems(m.get("owners", {}))
    model_defs = set(re.findall(r"^def (\w+)\(", MODEL.read_text(), re.M))
    claimed: set[str] = set()
    for name, e in m["decisions"].items():
        planned = e.get("status") == "PLANNED"
        if not e.get("says"):
            problems.append(f"{name}: says nothing")
        for fn in e.get("model") or []:
            claimed.add(fn)
            if fn not in model_defs:
                problems.append(f"{name}: the model has no function {fn}")
        if not e.get("model") and not e.get("model_gap"):
            problems.append(f"{name}: no model function and no model_gap saying why")
        if not e.get("code") and not planned:
            problems.append(f"{name}: no code function (and it is not PLANNED)")
        if e.get("code") and planned:
            problems.append(f"{name}: PLANNED but already names code")
        for ref in e.get("code") or []:
            path, fn = _ref(ref)
            if not path.exists():
                problems.append(f"{name}: code file missing: {ref}")
            elif fn and not _fn_defined(path, fn):
                problems.append(f"{name}: {path.name} has no function {fn}")
        g = e.get("guard")
        if g:
            path, fn = _ref(g)
            if not path.exists():
                problems.append(f"{name}: guard file missing: {g}")
            elif fn and not _fn_defined(path, fn):
                problems.append(f"{name}: guard {fn} not found in {path.name}")
        elif not planned and not e.get("guard_gap"):
            problems.append(f"{name}: no guard (a decision with no test that fails when it is made twice)")
    for key, dec in m.get("observations", {}).items():
        if dec not in m["decisions"]:
            problems.append(f"observation {key} names the unknown decision {dec}")
    for fn in sorted(model_defs - claimed - PLUMBING):
        problems.append(f"model decision {fn} is mapped to no code")
    return problems


def _files(surface: str):
    for base in SURFACES[surface]:
        root = ROOT / base
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if p.suffix not in EXT or not p.is_file():
                continue
            rel = p.relative_to(ROOT)
            parts = set(rel.parts[:-1])
            if parts & SKIP_PARTS or rel.name in ("tests.rs",) or rel.name.endswith("_tests.rs") or rel.name.endswith("_test.rs"):
                continue
            yield p, str(rel)


def _production(src: str, path: str) -> str:
    """The source without its test-only items. A Rust file is NOT cut at its
    first `#[cfg(test)]`: a test-only `use` near the top used to hide the whole
    file from every scan. Each `#[cfg(test)]` item is removed on its own (to its
    `;` or its matching `}`)."""
    if not path.endswith(".rs"):
        return src
    out, i, tag = [], 0, "#[cfg(test)]"
    while True:
        j = src.find(tag, i)
        if j < 0:
            out.append(src[i:])
            return "".join(out)
        out.append(src[i:j])
        k, depth = j + len(tag), 0
        while k < len(src):
            c = src[k]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth <= 0:
                    k += 1
                    break
            elif c == ";" and depth == 0:
                k += 1
                break
            k += 1
        # keep line numbers: the removed item leaves its newlines behind
        out.append("\n" * src.count("\n", j, k))
        i = k


_FN = re.compile(r"\bfn\s+(\w+)")


def enclosing_fn(src: str, pos: int):
    """The name of the last `fn` declared before `pos` (a hit sits in the
    function whose signature is the nearest one above it; a nested fn inside
    the body is not told apart, which only matters to a rule that allows its
    outer function by name)."""
    last = None
    for m in _FN.finditer(src, 0, pos):
        last = m.group(1)
    return last


def _fn_allowed(rule, rel: str, src: str, pos: int) -> bool:
    """An `allow` entry `path::name` allows the hits inside that function of
    that file only: a second rule added to the same file elsewhere is still
    reported."""
    fns = {a.split("::", 1)[1] for a in rule.get("allow", []) if a.startswith(rel + "::")}
    return bool(fns) and enclosing_fn(src, pos) in fns


def scan():
    """[(decision, surface, why, [(file, line)], allowed_hits)]"""
    m = load()
    out = []
    for name, e in m["decisions"].items():
        for rule in e.get("second_sources", []):
            rx = re.compile(rule["pattern"])
            hits, allowed = [], 0
            for p, rel in _files(rule["surface"]):
                src = _production(p.read_text(errors="replace"), rel)
                for mt in rx.finditer(src):
                    if rel in rule.get("allow", []) or _fn_allowed(rule, rel, src, mt.start()):
                        allowed += 1
                    else:
                        hits.append((rel, src.count("\n", 0, mt.start()) + 1))
            out.append((name, rule["surface"], rule["why"], hits, allowed))
    return out


SCRIPT_EXT = {".sh", ".ps1", ".yml", ".yaml", ".spec", ".service", ".plist"}
SCRIPT_DIRS = ["scripts", "packaging", "desktop/packaging", "desktop/scripts", ".github"]


def _all_sources() -> tuple[dict[str, str], dict[str, str]]:
    """(production code of every surface, scripts and packaging), by relative path."""
    code: dict[str, str] = {}
    for s in SURFACES:
        for p, rel in _files(s):
            code[rel] = _production(p.read_text(errors="replace"), rel)
    scripts: dict[str, str] = {}
    for d in SCRIPT_DIRS:
        base = ROOT / d
        for p in sorted(base.rglob("*")) if base.exists() else []:
            rel = str(p.relative_to(ROOT))
            if p.suffix in SCRIPT_EXT and p.is_file() and "node_modules" not in rel and "target" not in p.parts:
                scripts[rel] = p.read_text(errors="replace")
    return code, scripts


def generic_section() -> list[str]:
    """The generic forms (generic_scan.py): candidates for a human, not violations."""
    from . import generic_scan as g

    code, scripts = _all_sources()
    out = ["## Generic forms (candidates: review each, then map the real ones)", ""]
    lits = g.same_literal(code)
    out += [f"### same sentence in 2+ files: {len(lits)}", ""]
    for lit, ps in lits[:25]:
        out.append(f"- `{lit[:90]}` in {', '.join(f'`{p}`' for p in ps[:4])}{' ...' if len(ps) > 4 else ''}")
    twins = g.twin_function(code)
    out += ["", f"### twin functions (same body, different files): {len(twins)}", ""]
    for grp in twins[:25]:
        out.append("- " + ", ".join(f"`{p}::{n}`" for p, n in grp[:5]))
    near = g.near_twin_function(code)
    out += ["", f"### near twins (same identifiers, different control flow): {len(near)}", ""]
    for j, a, b in near[:25]:
        out.append(f"- {j}: `{a[0]}::{a[1]}` ~ `{b[0]}::{b[1]}`")
    readers = g.leaf_reader(code)
    out += ["", f"### one reader called from 5+ files (each caller decides what the answer means): {len(readers)}", ""]
    for name, ps in readers[:25]:
        out.append(f"- `{name}(` from {len(ps)} files")
    sl = g.script_literal(code, scripts)
    out += ["", f"### a literal in a script or packaging file and in code: {len(sl)}", ""]
    for lit, sp, cp in sl[:25]:
        out.append(f"- `{lit[:80]}` in {', '.join(f'`{p}`' for p in sp[:3])} and {', '.join(f'`{p}`' for p in cp[:3])}")
    out.append("")
    return out


def discover() -> str:
    m = load()
    counts = {s: 0 for s in SURFACES}
    langs: dict[str, int] = {}
    for s in SURFACES:
        for p, _ in _files(s):
            counts[s] += 1
            langs[p.suffix] = langs.get(p.suffix, 0) + 1
    rows = scan()
    lines = [
        "# Discovery: where a decision is made a second time",
        "",
        "Generated by `python3 -m proofs.rulebook discover` from MAPPING.json; do not edit.",
        "",
        "## What was scanned",
        "",
        "| surface | owner | production files |",
        "|---|---|---|",
    ]
    for s in SURFACES:
        lines.append(f"| {s} | {m['owners'].get(s, '?')} | {counts[s]} |")
    lines += ["", "Languages scanned: " + ", ".join(f"{k} ({v} files)" for k, v in sorted(langs.items())), ""]
    lines += ["## Decisions", "", "| decision | status | model | code | guard | second makers (OPEN) |", "|---|---|---|---|---|---|"]
    open_by = {}
    for name, e in m["decisions"].items():
        mine = [r for r in rows if r[0] == name]
        n_open = sum(len(r[3]) for r in mine)
        status = e.get("status", "mapped")
        lines.append(
            f"| {name} | {status} | {len(e.get('model') or [])} | {len(e.get('code') or [])} | {'yes' if e.get('guard') else ('gap: ' + e['guard_gap'][:40] if e.get('guard_gap') else 'NO')} | {n_open} |"
        )
    total_open = 0
    for name, surface, why, hits, allowed in rows:
        if hits:
            open_by.setdefault(surface, []).append((name, why, hits))
            total_open += len(hits)
    lines += ["", f"## OPEN violations: {total_open}", ""]
    if not open_by:
        lines.append("None.")
    for surface, items in sorted(open_by.items()):
        lines += [f"### {surface} (owner: {m['owners'].get(surface, '?')})", ""]
        for name, why, hits in items:
            lines.append(f"- **{name}**: {why}: {len(hits)} site(s)")
            for f, ln in hits[:12]:
                lines.append(f"  - `{f}:{ln}`")
            if len(hits) > 12:
                lines.append(f"  - ... and {len(hits) - 12} more")
        lines.append("")
    lines += generic_section()
    lines += ["## Rules with no second maker found", ""]
    clean = [(n, s, w) for n, s, w, h, a in rows if not h]
    for n, s, w in clean:
        lines.append(f"- {n} / {s}: {w}: 0 sites")
    lines.append("")
    return "\n".join(lines)


def main(argv):
    if argv and argv[0] == "discover":
        DISCOVERY.write_text(discover())
        print(f"wrote {DISCOVERY.relative_to(ROOT)}")
        return 0
    problems = check()
    for p in problems:
        print("MAPPING:", p)
    print(f"mapping: {len(load()['decisions'])} decisions, {len(problems)} problem(s)")
    return 1 if problems else 0
