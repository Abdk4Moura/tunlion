#!/usr/bin/env python3
"""Collect the logs of the gate work directories a CI job left behind, into
one compressed archive under a size cap, for upload on failure.

A gate keeps its `mktemp -d` work directory when it fails (cli/tests/lib/
fixture.sh removes it only after a pass), so what is left in the temp roots at
the end of a failed job is the failing gates' evidence: their daemon logs.
Only logs are taken (`*.log`, `*.txt`, `*.out`, `*.err`, `*.windows`), never config dirs, keys or
binaries. A log longer than the per-file cap keeps its head and its tail; if
the archive is still over the cap, the per-file cap halves until it fits.

    collect_gate_logs.py --out gate-work.tar.gz [--max-bytes N] [ROOT ...]

Roots default to $TMPDIR, $RUNNER_TEMP, /tmp and /var/tmp. `--self-test`
checks the collector against a planted tree.
"""
from __future__ import annotations

import io
import os
import re
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

# The work directories the gates make: `mktemp -d <prefix>.XXXXXX`.
WORK_DIR = re.compile(r"^(wt-|filament-|turn-stream\.|live-wire\.|enrol-matrix\.|core-)[A-Za-z0-9_.-]*\.[A-Za-z0-9]{6}$")
# `.err`: a gate's per-call stderr (the link-latency gate's exec.N.err holds
# each warm exec's own error and marks); `.windows`: its call windows.
LOG_SUFFIXES = (".log", ".txt", ".out", ".err", ".windows")
DEFAULT_MAX = 50 * 1024 * 1024
FIRST_PER_FILE = 8 * 1024 * 1024
HEAD = 64 * 1024


def work_dirs(roots: list[Path]) -> list[Path]:
    """The gate work dirs in each root, and in each directory directly under
    a root: a job that runs a gate with `TMPDIR=$RUNNER_TEMP/<name>` keeps
    its work dir one level down (the link-latency, direct-flap and idle jobs
    do), and only looking in the roots themselves uploaded nothing for them."""
    seen, out = set(), []

    def dirs_in(root: Path) -> list[tuple[Path, bool]]:
        try:
            entries = list(root.iterdir())
        except OSError:
            return []
        found = []
        for d in entries:
            try:
                st = d.lstat()
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                found.append((d, bool(WORK_DIR.match(d.name))))
        return found

    for root in roots:
        for d, is_work in dirs_in(root):
            for w, w_is_work in [(d, is_work)] if is_work else dirs_in(d):
                if not w_is_work:
                    continue
                real = w.resolve()
                if real not in seen:
                    seen.add(real)
                    out.append(w)
    return sorted(out)


def logs_in(d: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(d, followlinks=False):
        for f in filenames:
            p = Path(dirpath) / f
            try:
                st = p.lstat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and p.name.endswith(LOG_SUFFIXES):
                out.append(p)
    return sorted(out)


def clipped(p: Path, cap: int) -> bytes:
    size = p.stat().st_size
    with open(p, "rb") as f:
        if size <= cap:
            return f.read()
        head = f.read(min(HEAD, cap // 4))
        tail_len = cap - len(head)
        f.seek(size - tail_len)
        tail = f.read()
    note = f"\n... [{size - len(head) - len(tail)} bytes cut by collect_gate_logs] ...\n".encode()
    return head + note + tail


def build(dirs: list[Path], cap: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tar:
        for d in dirs:
            for p in logs_in(d):
                try:
                    data = clipped(p, cap)
                except OSError:
                    continue
                info = tarfile.TarInfo(name=f"{d.name}/{p.relative_to(d)}")
                info.size = len(data)
                info.mtime = int(p.stat().st_mtime)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def collect(roots: list[Path], out: Path, max_bytes: int) -> tuple[int, int]:
    """Write the archive; return (work dirs found, archive bytes). Nothing is
    written when no work dir was left."""
    dirs = work_dirs(roots)
    if not dirs:
        return 0, 0
    cap = FIRST_PER_FILE
    data = build(dirs, cap)
    while len(data) > max_bytes and cap > 4 * 1024:
        cap //= 2
        data = build(dirs, cap)
    out.write_bytes(data)
    return len(dirs), len(data)


def self_test() -> None:
    with tempfile.TemporaryDirectory() as t:
        root = Path(t)
        kept = root / "wt-ldremote.Ab3dE9"
        (kept / "bravo").mkdir(parents=True)
        (kept / "up-bravo.log").write_text("link opened\n" * 10)
        (kept / "bravo" / "daemon.log").write_bytes(os.urandom(3 * 1024 * 1024))
        (kept / "bravo" / "overlay.ed25519").write_text("SECRET")
        (kept / "tunlion").write_bytes(b"\x7fELF" + b"0" * 100)
        (root / "unrelated").mkdir()
        (root / "unrelated" / "x.log").write_text("not a gate")
        # A job that set TMPDIR to a directory under the root.
        nested = root / "latency" / "wt-link-latency.Qx7Lp2"
        nested.mkdir(parents=True)
        (nested / "up-m1.log").write_text("LATMARK 1 2 exec loop-woke\n")
        (nested / "exec.3.err").write_text("Error: 'm2' closed the exec stream\n")
        (nested / "exec.windows").write_text("1 10 20\n")
        (root / "latency" / "other.log").write_text("not a gate")
        out = root / "a.tar.gz"
        n, size = collect([root], out, 1024 * 1024)
        assert n == 2, n
        assert 0 < size <= 1024 * 1024, size
        names = tarfile.open(out).getnames()
        assert "wt-ldremote.Ab3dE9/up-bravo.log" in names, names
        assert "wt-ldremote.Ab3dE9/bravo/daemon.log" in names, names
        assert "wt-link-latency.Qx7Lp2/up-m1.log" in names, names
        assert "wt-link-latency.Qx7Lp2/exec.3.err" in names, names
        assert "wt-link-latency.Qx7Lp2/exec.windows" in names, names
        assert not any("other.log" in n for n in names), names
        assert not any("ed25519" in n or n.endswith("/tunlion") or "unrelated" in n for n in names), names
        empty = Path(t) / "empty"
        empty.mkdir()
        assert collect([empty], root / "b.tar.gz", DEFAULT_MAX) == (0, 0)
        assert not (root / "b.tar.gz").exists()
    print("collect_gate_logs self-test: ok")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        self_test()
        return 0
    out, max_bytes, roots = None, DEFAULT_MAX, []
    it = iter(argv)
    for a in it:
        if a == "--out":
            out = Path(next(it))
        elif a == "--max-bytes":
            max_bytes = int(next(it))
        else:
            roots.append(Path(a))
    if out is None:
        print("usage: collect_gate_logs.py --out FILE [--max-bytes N] [ROOT ...]", file=sys.stderr)
        return 2
    if not roots:
        roots = [Path(p) for p in {os.environ.get("TMPDIR"), os.environ.get("RUNNER_TEMP"), "/tmp", "/var/tmp"} if p]
    n, size = collect(roots, out, max_bytes)
    print(f"collect_gate_logs: {n} kept work dir(s), archive {size} bytes" + ("" if n else " (nothing to upload)"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
