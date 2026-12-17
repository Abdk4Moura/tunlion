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
