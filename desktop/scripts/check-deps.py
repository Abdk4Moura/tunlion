#!/usr/bin/env python3
"""Guard the desktop app's boundary with the rest of the repo.

The rules:
1. No crate path dependency leaves desktop/. Every path package in the
   desktop workspace's `cargo metadata` lives under desktop/.
2. The only source files shared with the repo are the ones listed in SHARED
   below, each brought in by a `#[path]` include in
   desktop/common/src/lib.rs. No other `#[path]`, `include!`, `include_str!`
   or `include_bytes!` reaches outside desktop/.
3. Each listed file stands alone: outside its test module it may `use` only
   the roots listed for it, and never `crate::` or `super::`.
4. Slint stays in the desktop popover. Its crates (slint, slint-build,
   i-slint-*) appear in desktop/Cargo.lock only, never in the repo's
   Cargo.lock, so the CLI gains no dependency from it. Inside the desktop
   workspace only tunlion-popover links Slint: the tray, the shared crate
   and the Tauri process never do (an idle tray stays small), and nothing
   depends on tunlion-popover.

    python3 desktop/scripts/check-deps.py            # runs cargo metadata
    python3 desktop/scripts/check-deps.py --no-cargo # only rules 2 and 3
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DESKTOP = os.path.join(ROOT, "desktop")
# Each shared file, and the roots it may `use`.
SHARED = {
    os.path.join(ROOT, "cli", "src", "api_types.rs"): ("serde", "std", "core"),
    os.path.join(ROOT, "cli", "src", "let_in.rs"): ("std", "core"),
    os.path.join(ROOT, "cli", "src", "request_words.rs"): ("std", "core"),
    os.path.join(ROOT, "crates", "tunlion-client", "src", "reply.rs"): ("std", "core"),
    os.path.join(ROOT, "cli", "src", "device_section.rs"): ("std", "core"),
    os.path.join(ROOT, "crates", "filament-peerloop", "src", "own_confirm.rs"): ("std", "core"),
}
SLINT_ONLY_IN = "tunlion-popover"
INCLUDER = os.path.join(DESKTOP, "common", "src", "lib.rs")

errors = []


def inside(path, root):
    return os.path.commonpath([os.path.abspath(path), root]) == root


def rule1():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--manifest-path", os.path.join(DESKTOP, "Cargo.toml")],
        capture_output=True, text=True, check=True,
    ).stdout
    meta = json.loads(out)
    for p in meta["packages"]:
        if p.get("source") is None and not inside(p["manifest_path"], DESKTOP):
            errors.append(f"path dependency outside desktop/: {p['name']} at {p['manifest_path']}")


def rule2():
    found = []
    for d, dirs, files in os.walk(DESKTOP):
        dirs[:] = [x for x in dirs if x not in ("target", "node_modules", "gen", "dist")]
        for f in files:
            if not f.endswith(".rs"):
                continue
            p = os.path.join(d, f)
            src = open(p, encoding="utf-8").read()
            for m in re.finditer(r'#\[path\s*=\s*"([^"]+)"\]', src):
                found.append((p, os.path.normpath(os.path.join(os.path.dirname(p), m.group(1)))))
            for m in re.finditer(r'include(?:_str|_bytes)?!\s*\(\s*"([^"]+)"', src):
                tgt = os.path.normpath(os.path.join(os.path.dirname(p), m.group(1)))
                if not inside(tgt, DESKTOP):
                    errors.append(f"{p}: include reaches outside desktop/: {m.group(1)}")
    outside = [(p, t) for p, t in found if not inside(t, DESKTOP)]
    for p, t in outside:
        if p != INCLUDER or t not in SHARED:
            errors.append(f"{p}: #[path] reaches outside desktop/ to {t}; only {INCLUDER} may, and only to a file listed in SHARED")
    if len(set(outside)) != len(outside):
        errors.append(f"a shared file is included twice: {outside}")


def rule3():
    for path, allowed in SHARED.items():
        name = os.path.basename(path)
        if not os.path.isfile(path):
            errors.append(f"{path} is missing")
            continue
        src = open(path, encoding="utf-8").read()
        body = re.split(r"#\[cfg\(test\)\]\s*mod tests", src)[0]
        # Comments may mention what the file must not do; only code counts.
        body = "\n".join(line.split("//", 1)[0] for line in body.splitlines())
        for m in re.finditer(r"^\s*(?:pub\s+)?use\s+([\w:]+)", body, re.M):
            if m.group(1).split("::")[0] not in allowed:
                errors.append(f"{name} uses `{m.group(1)}`; only {', '.join(allowed)} are allowed")
        for bad in ("crate::", "super::"):
            if bad in body:
                errors.append(f"{name} refers to `{bad}`; it must stand alone")
        if re.search(r"\b(mod|extern crate)\s+\w+\s*;", body):
            errors.append(f"{name} declares a module or crate; it must stand alone")


def is_slint(name):
    return name in ("slint", "slint-build", "slint-macros") or name.startswith("i-slint-")


def lock_names(path):
    return set(re.findall(r'^name = "([^"]+)"', open(path, encoding="utf-8").read(), re.M))


def rule4_locks():
    root_lock = os.path.join(ROOT, "Cargo.lock")
    if os.path.isfile(root_lock):
        bad = sorted(n for n in lock_names(root_lock) if is_slint(n))
        if bad:
            errors.append(f"Slint crates in the repo's Cargo.lock (the CLI's): {bad}; Slint belongs to the desktop popover only")


def rule4_graph():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--manifest-path", os.path.join(DESKTOP, "Cargo.toml")],
        capture_output=True, text=True, check=True,
    ).stdout
    meta = json.loads(out)
    by_id = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    for member in meta["workspace_members"]:
        name = by_id[member]["name"]
        # What the member's binaries link: normal dependencies, transitively.
        # Build scripts may use anything.
        seen, todo = set(), [member]
        while todo:
            cur = todo.pop()
            for d in nodes[cur]["deps"]:
                if not any(k.get("kind") is None for k in d.get("dep_kinds", [])):
                    continue
                if d["pkg"] not in seen:
                    seen.add(d["pkg"])
                    todo.append(d["pkg"])
        names = {by_id[i]["name"] for i in seen}
        if name != SLINT_ONLY_IN and any(is_slint(n) for n in names):
            errors.append(f"{name} links Slint; only {SLINT_ONLY_IN} may")
        if SLINT_ONLY_IN in names:
            errors.append(f"{name} depends on {SLINT_ONLY_IN}; the popover must stay its own process")
        if name == SLINT_ONLY_IN and "slint" not in names:
            errors.append(f"{SLINT_ONLY_IN} no longer links slint: update rule 4")


if "--no-cargo" not in sys.argv:
    rule1()
    rule4_graph()
rule2()
rule3()
rule4_locks()
for e in errors:
    print("check-deps:", e)
if errors:
    sys.exit(1)
print("check-deps: ok (no path dependency leaves desktop/; only the listed shared files, each standing alone; Slint only in the popover)")
