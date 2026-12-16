"""Generic forms of "a decision is made a second time", for the places MAPPING.json
has no pattern for yet. `discover` runs them over the same surfaces and prints
CANDIDATES (a human reviews each; a candidate is not yet a violation). Four forms:

  same_literal   a user-visible sentence (a string literal of 40+ characters with
                 spaces) typed in two or more files: the same fact worded twice.
  twin_function  two functions with the same normalised body in different files:
                 `supervisor()` and `supervisor_of()` were the same twelve lines.
  leaf_reader    one low-level reader (`owner_pub(`, `daemon_alive(`,
                 `local_device_cert(`...) called from many files: every caller
                 decides what the answer means, so the decision is made N times.
  script_literal the same literal in a .sh/.ps1/.yml file and in code: the
                 scripts and packaging were invisible to the scanner.

Each form takes a mapping of {relative path: source} so a test can plant twins.
"""
from __future__ import annotations

import re
from collections import defaultdict

LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){40,})"')
FN = re.compile(r"^[ \t]*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:fn|fun|def|function)\s+(\w+)\s*\(", re.M)
CALL = re.compile(r"\b((?:[a-z_][a-z0-9_]*::)+[a-z_][a-z0-9_]*)\s*\(")
DECISION_NAME = re.compile(r"(?:^|_)(?:is|has|owner|joined|revoked|frozen|standing|alive|exists|role|supervisor|version|running|member)(?:_|$)")


def _words(s: str) -> bool:
    return s.count(" ") >= 4 and not s.startswith(("http", "/")) and "{" not in s[:2]


def same_literal(files: dict[str, str], min_files: int = 2, allow: frozenset[str] = frozenset()):
    seen: dict[str, set[str]] = defaultdict(set)
    for path, src in files.items():
        for m in LITERAL.finditer(src):
            lit = m.group(1)
            if _words(lit) and lit not in allow:
                seen[lit].add(path)
    return sorted(
        ((lit, sorted(ps)) for lit, ps in seen.items() if len(ps) >= min_files),
        key=lambda t: (-len(t[1]), t[0]),
    )


def _body(src: str, start: int) -> str:
    """The text from the first `{` after `start` to its matching `}` (brace count)."""
    i = src.find("{", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, len(src)):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[i : j + 1]
    return ""


def _norm(body: str, own_name: str) -> str:
    body = re.sub(r"//[^\n]*", "", body)
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    body = body.replace(own_name, "SELF")
    # Qualifiers and `use` lines differ between copies in different modules.
    body = re.sub(r"\buse [^;]*;", "", body)
    body = re.sub(r"\b(?:[A-Za-z_][A-Za-z0-9_]*::)+(?=[A-Za-z_])", "", body)
    body = re.sub(r"\breturn\b\s*([^;]*);", r"\1;", body)
    return re.sub(r"\s+", " ", body).strip()


def twin_function(files: dict[str, str], min_len: int = 120):
    groups: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for path, src in files.items():
        for m in FN.finditer(src):
            body = _norm(_body(src, m.end()), m.group(1))
            if len(body) >= min_len:
                groups[body].append((path, m.group(1)))
    return sorted(
        (sorted(g) for g in groups.values() if len({p for p, _ in g}) >= 2),
        key=lambda g: (-len(g), g[0]),
    )


KEYWORDS = frozenset("self Some None Ok Err true false let mut match return else for while loop impl where async await move crate super pub struct enum type const static".split())


def near_twin_function(files: dict[str, str], min_tokens: int = 8, threshold: float = 0.8):
    """Functions in different files whose bodies use nearly the same identifiers:
    the same behaviour written with different control flow (`supervisor()` returns
    early in a match, `supervisor_of()` in an `if let`)."""
    fns = []
    for path, src in files.items():
        for m in FN.finditer(src):
            body = _body(src, m.end())
            toks = {t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", re.sub(r"//[^\n]*", "", body)) if t not in KEYWORDS}
            if len(toks) >= min_tokens:
                fns.append((path, m.group(1), toks))
    df: dict[str, int] = defaultdict(int)
    for _, _, toks in fns:
        for t in toks:
            df[t] += 1
    index: dict[str, list[int]] = defaultdict(list)
    for i, (_, _, toks) in enumerate(fns):
        for t in sorted(toks, key=lambda t: (df[t], t))[:4]:
            index[t].append(i)
    pairs = set()
    for ids in index.values():
        if len(ids) > 40:
            continue
        for a in ids:
            for b in ids:
                if a < b and fns[a][0] != fns[b][0]:
                    pairs.add((a, b))
    out = []
    for a, b in sorted(pairs):
        ta, tb = fns[a][2], fns[b][2]
        j = len(ta & tb) / len(ta | tb)
        if j >= threshold:
            out.append((round(j, 2), (fns[a][0], fns[a][1]), (fns[b][0], fns[b][1])))
    return sorted(out, key=lambda t: (-t[0], t[1]))


def leaf_reader(files: dict[str, str], min_files: int = 5):
    callers: dict[str, set[str]] = defaultdict(set)
    for path, src in files.items():
        if not path.endswith(".rs"):
            continue
        for m in CALL.finditer(src):
            name = m.group(1)
            leaf = name.rsplit("::", 1)[1]
            if DECISION_NAME.search(leaf):
                callers[name].add(path)
    return sorted(
        ((n, sorted(ps)) for n, ps in callers.items() if len(ps) >= min_files),
        key=lambda t: (-len(t[1]), t[0]),
    )


def script_literal(code: dict[str, str], scripts: dict[str, str], allow: frozenset[str] = frozenset()):
    in_scripts: dict[str, set[str]] = defaultdict(set)
    for path, src in scripts.items():
        for m in re.finditer(r"""["']([^"'\n]{30,})["']""", src):
            lit = m.group(1)
            if _words(lit) and lit not in allow:
                in_scripts[lit].add(path)
    out = []
    for lit, ps in in_scripts.items():
        where = sorted(p for p, s in code.items() if lit in s)
        if where:
            out.append((lit, sorted(ps), where))
    return sorted(out)
