"""The recorded previous build (PREVIOUS_BUILD): one value for the workflow,
the journeys and the fuzz."""
from __future__ import annotations

import os
import re
import subprocess

FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "PREVIOUS_BUILD")


def commit(path: str = FILE) -> str:
    """The full commit the file records (the one `commit <sha>` line)."""
    with open(path) as f:
        found = [l.split()[1] for l in f if l.startswith("commit ")]
    if len(found) != 1 or not re.fullmatch(r"[0-9a-f]{40}", found[0]):
        raise ValueError(f"{path} must record exactly one full commit: commit <40 hex>")
    return found[0]


def known_red(path: str = FILE) -> dict:
    """journey -> why it cannot pass against the recorded previous build
    (the file's `known-red <journey> <why>` lines)."""
    out = {}
    with open(path) as f:
        for l in f:
            if l.startswith("known-red "):
                _, journey, why = l.rstrip("\n").split(" ", 2)
                out[journey] = why
    return out


def known_red_at(path: str = FILE) -> list:
    """The scoped known reds: (journey, lane, step, previous, why) from the
    file's `known-red-at <journey> <lane> <step> <previous> <why>` lines. An
    entry names the previous build it holds for, so it stops matching once
    `commit` moves past it, and the journey must pass then."""
    out = []
    with open(path) as f:
        for l in f:
            if l.startswith("known-red-at "):
                _, journey, lane, step, prev, why = l.rstrip("\n").split(" ", 5)
                out.append((journey, lane, int(step), prev, why))
    return out


def known_red_for(journey: str, lane: str, failure, path: str = FILE) -> str | None:
    """Why `failure` (run_sequence's result) of `journey` in `lane` is known
    red against the recorded previous build, or None when it is not: a
    journey-wide `known-red`, or a `known-red-at` entry for exactly this lane
    and step whose previous build is the recorded one. Pure over the file."""
    whole = known_red(path)
    if journey in whole:
        return whole[journey]
    step = failure.get("step") if isinstance(failure, dict) else None
    now = commit(path)
    for j, l, s, prev, why in known_red_at(path):
        if j == journey and l == lane and s == step and now.startswith(prev):
            return why
    return None


def binary_commit(binary: str) -> str | None:
    """The short commit a tunlion binary says it was built from (`--version`)."""
    out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30).stdout
    m = re.search(r"\(([0-9a-f]{7,40}) ", out)
    return m.group(1) if m else None


def check_binary(binary: str) -> str | None:
    """None when `binary` is the recorded previous build, else why not."""
    want, got = commit(), binary_commit(binary)
    if not got or not want.startswith(got):
        return f"--previous-tunlion is built from {got or 'an unknown commit'}, not the recorded previous build {want[:8]} ({FILE})"
    return None
