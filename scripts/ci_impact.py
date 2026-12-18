#!/usr/bin/env python3
"""Which test shards can a change reach? Per-crate impact for test.yml.

scripts/ci_changes.py answers one question (does the change touch the CLI's
inputs at all?). This answers the next one for the shards in test.yml: given
that Rust work is needed, which shards' crates could the change affect?

It FAILS OPEN at every step. A shard is skipped only when ALL of these hold:

  1. Every changed path that is not browser-only lies under `cli/` or under a
     directory `crates/<name>/` that holds a Cargo.toml. Anything else
     (Cargo.lock, the root Cargo.toml with its profiles, .github/, scripts/,
     backend/, proofs/, a deleted crate, ...) runs every shard.
  2. No changed path lies under any crate in the shard's closure: the shard's
     crates plus every crate reachable through a `path =` entry in any table
     of any Cargo.toml in the closure (normal, dev, build and target-specific
     dependencies alike, optional or not).
  3. No changed path lies under a location that a closure crate names by a
     relative path that leaves its own directory. Every `../` sequence in every
     file of the closure (code, comments, strings, build.rs, Cargo.toml) is
     resolved against both the file's directory and the crate root, and each
     result inside the repository becomes an input of the shard. This is how
     peerloop's `include_str!("../../../../cli/src/cli_def.rs")` makes that one
     CLI file an input of the peerloop shards.
  4. No closure crate is OPEN. A crate is open when any of its files contains a
     construct that can reach outside the crate without spelling a `../`
     path: CARGO_MANIFEST_DIR, CARGO_WORKSPACE_DIR, GITHUB_WORKSPACE,
     env::current_dir, .ancestors(), current_exe() followed by .parent() in
     one statement, a ".." path component given to Path::new / PathBuf::from /
     join / push, or include!/include_str!/include_bytes! of anything but a
     plain string literal or OUT_DIR. An open crate makes its shard run on
     every Rust change. Sites reviewed as harmless are listed in REVIEWED
     with the reason; the match is on the exact line text, so editing the
     line makes the crate open again until someone reviews it.

Any exception, unreadable or unparsable manifest, or unknown shard means
"run". The CLI shards always run: the CLI tests drive the binary against
backend/, scripts and the whole tree.
"""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent

# The test.yml shards this decides, and the crate directories whose tests each
# one runs. `crates_rest` is every crate in test.yml's loop but peerloop; it is
# computed from that loop so the two can never disagree.
FIXED_SHARDS: dict[str, list[str]] = {
    "peerloop": ["crates/filament-peerloop"],
    "windows_crates": ["crates/filament-transfer", "crates/filament-peerloop", "crates/filament-signal", "crates/tunlion-client", "crates/filament-transport"],
}

OPEN_PATTERNS = [
    re.compile(r"CARGO_MANIFEST_DIR"),
    re.compile(r"CARGO_WORKSPACE_DIR"),
    re.compile(r"GITHUB_WORKSPACE"),
    re.compile(r"env::current_dir"),
    re.compile(r"\.ancestors\s*\("),
    re.compile(r"current_exe\s*\(\s*\)[^;]*\.parent\s*\("),
    re.compile(r"(Path::new|PathBuf::from|\.join|\.push)\s*\(\s*\"\.\.\""),
    re.compile(r"include(_str|_bytes)?!\s*\(\s*(?!\"|r#*\"|concat!\s*\(\s*env!\s*\(\s*\"OUT_DIR\")"),
]

# (path relative to the repo, exact stripped line): why it cannot reach the repo.
REVIEWED: dict[tuple[str, str], str] = {
    ("crates/tunlion-source-scan/src/lib.rs",
     'let dir = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from).unwrap_or_else(|| std::env::current_dir().expect("a current directory"));'):
        "the one place that locates the repository for source scans; callers name literal scopes, which are inputs",
    ("crates/tunlion-source-scan/src/lib.rs", "dir.ancestors()"):
        "the walk up from the crate under test to the workspace root, in the same helper",
    ("crates/tunlion-source-scan/src/lib.rs", '$crate::lf(include_str!($path))'):
        "source!(\"x.rs\") embeds a file named by a literal at the call site; a `../` literal is an input",
    ("crates/tunlion-source-scan/src/lib.rs", 'TEXT.get_or_init(|| $crate::lf(include_str!($path))).as_str()'):
        "source_static!(\"x.rs\"): as source!",
    ("crates/tunlion-source-guards/tests/scan_extra_guard.rs", 'let src = tunlion_source_scan::workspace_read(f);'):
        "f walks the literal path array a few lines above, which is an input",
    ("crates/tunlion-source-guards/tests/link_verdict_guard.rs", 'let source = tunlion_source_scan::workspace_read(c.file);'):
        "c.file is a path literal in the CONSUMERS table of the same file, which is an input",
    ("crates/filament-peerloop/src/mount/mod.rs",
     'let roots = [Path::new("/"), Path::new(".."), Path::new("escape")];'):
        "a list of share roots the mount admission must refuse; nothing is read through it",
}

# The one reviewed way a test reads source outside its crate: the helper crate
# `tunlion-source-scan`. A call names its scopes as string literals; every
# repository path literal in a file that calls it is an INPUT of the crate, and
# the call is not an open construct. The helper's own few lines that locate the
# repository are reviewed below.
SCAN_CALL = re.compile(r"tunlion_source_scan::workspace_\w+\s*\(")
SCAN_CALL_LITERAL = re.compile(r"tunlion_source_scan::(workspace_\w+\s*\(\s*&?\[?\s*\"|workspace_root\s*\(\s*\))")
REPO_LITERAL = re.compile(r'"((?:cli|crates|desktop|pake|android|scripts|backend)(?:/[A-Za-z0-9_.\-]+)*/?)"')

DOTDOT = re.compile(r"[A-Za-z0-9_.\-/]*\.\./[A-Za-z0-9_.\-/]*")
TEXT_SUFFIXES = {".rs", ".toml", ".txt", ".json", ".md", ".py", ".sh", ".in", ".udl", ".proto"}


def _rel(p: Path) -> str:
    return p.resolve().relative_to(ROOT.resolve()).as_posix()


def _norm(posix: str) -> str | None:
    """Normalize a repo-relative path with `..`; None when it leaves the repo."""
    parts: list[str] = []
    for seg in PurePosixPath(posix).parts:
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _path_deps(crate_dir: str) -> list[str]:
    """Every `path =` entry anywhere in the crate's Cargo.toml, as repo-relative dirs."""
    manifest = ROOT / crate_dir / "Cargo.toml"
    doc = tomllib.loads(manifest.read_text(encoding="utf-8"))
    found: list[str] = []

    def walk(node, key_path: tuple[str, ...]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "path" and isinstance(v, str) and any("dependencies" in kp for kp in key_path):
                    d = _norm(f"{crate_dir}/{v}")
                    if d is None:
                        raise ValueError(f"{crate_dir}: path dependency {v!r} leaves the repo")
                    found.append(d)
                else:
                    walk(v, key_path + (k,))
        elif isinstance(node, list):
            for v in node:
                walk(v, key_path)

    walk(doc, ())
    for d in found:
        if not (ROOT / d / "Cargo.toml").is_file():
            raise ValueError(f"{crate_dir}: path dependency {d} has no Cargo.toml")
    return found


def closure(crate_dirs: list[str]) -> list[str]:
    seen: list[str] = []
    todo = list(crate_dirs)
    while todo:
        c = todo.pop()
        if c in seen:
            continue
        if not (ROOT / c / "Cargo.toml").is_file():
            raise ValueError(f"{c} has no Cargo.toml")
        seen.append(c)
        todo.extend(_path_deps(c))
    return sorted(seen)


def _files(crate_dir: str):
    for dirpath, dirnames, filenames in os.walk(ROOT / crate_dir):
        dirnames[:] = [d for d in dirnames if d not in ("target", ".git")]
        for f in filenames:
            p = Path(dirpath) / f
            if p.is_symlink():
                raise ValueError(f"{_rel(p)} is a symlink; its target is not followed")
            if p.suffix in TEXT_SUFFIXES or f == "build.rs":
                yield p


def crate_inputs(crate_dir: str) -> tuple[set[str], list[str]]:
    """(input path prefixes, reasons the crate is open)."""
    inputs = {crate_dir}
    open_reasons: list[str] = []
    for p in _files(crate_dir):
        rel = _rel(p)
        text = p.read_text(encoding="utf-8", errors="replace")
        file_dir = PurePosixPath(rel).parent.as_posix()
        if p.suffix == ".rs" and SCAN_CALL.search(text):
            for m in REPO_LITERAL.finditer(text):
                inputs.add(m.group(1).rstrip("/"))
        for m in DOTDOT.finditer(text):
            frag = m.group(0)
            for base in (file_dir, crate_dir):
                target = _norm(f"{base}/{frag}")
                if target is None:
                    continue  # above the repo root: not a repo file
                if target != crate_dir and not target.startswith(crate_dir + "/"):
                    inputs.add(target.rstrip("/"))
        if p.suffix == ".rs":
            for line in text.splitlines():
                s = line.strip()
                if s.startswith("//"):
                    continue
                bad_scan = SCAN_CALL.search(s) and not SCAN_CALL_LITERAL.search(s)
                if (any(pat.search(s) for pat in OPEN_PATTERNS) or bad_scan) and (rel, s) not in REVIEWED:
                    open_reasons.append(f"{rel}: {s[:120]}")
    return inputs, open_reasons


def _under(path: str, prefix: str) -> bool:
    # An input that resolves to the repository root (a `../..` that climbs out
    # of the crates, e.g. a test that walks the whole tree) covers every path.
    if prefix.strip("/") == "":
        return True
    return path == prefix or path.startswith(prefix.rstrip("/") + "/") or prefix.startswith(path.rstrip("/") + "/")


def shard_needed(crate_dirs: list[str], changed: list[str]) -> tuple[bool, str]:
    """(run this shard?, why) for changed paths that are all under cli/ or crates/<x>/."""
    inputs: set[str] = set()
    for c in closure(crate_dirs):
        ins, open_reasons = crate_inputs(c)
        if open_reasons:
            return True, f"{c} is open ({open_reasons[0]})"
        inputs |= ins
    hits = [p for p in changed if any(_under(p, i) for i in inputs)]
    if hits:
        return True, f"{len(hits)} changed path(s) are inputs: {', '.join(hits[:3])}"
    return False, f"no changed path is an input of {', '.join(crate_dirs)} or its {len(inputs)} input prefix(es)"


def _confined(p: str) -> bool:
    """True when `p` is under cli/ or under an existing crates/<name>/ package."""
    parts = PurePosixPath(p).parts
    if len(parts) >= 2 and parts[0] == "cli":
        return True
    if len(parts) >= 3 and parts[0] == "crates" and (ROOT / "crates" / parts[1] / "Cargo.toml").is_file():
        return True
    return False


def shards(rust_paths: list[str] | None, loop: list[str]) -> dict[str, tuple[bool, str]]:
    """{shard: (run?, why)}. `rust_paths` are the changed paths that are not
    browser-only, or None when they are unknown. `loop` is test.yml's crate list."""
    all_shards = dict(FIXED_SHARDS)
    all_shards["crates_rest"] = [f"crates/{c}" for c in loop if c != "filament-peerloop"]
    if not rust_paths:
        return {s: (True, "changed paths unknown or empty") for s in all_shards}
    if not loop or "filament-peerloop" not in loop:
        return {s: (True, "test.yml's crate loop could not be read") for s in all_shards}
    outside = [p for p in rust_paths if not _confined(p)]
    if outside:
        why = f"{len(outside)} changed path(s) outside cli/ and crates/<pkg>/: {', '.join(outside[:3])}"
        return {s: (True, why) for s in all_shards}
    out = {}
    for s, dirs in all_shards.items():
        try:
            out[s] = shard_needed(dirs, rust_paths)
        except Exception as e:  # fail open
            out[s] = (True, f"could not compute impact ({e!r})")
    return out
