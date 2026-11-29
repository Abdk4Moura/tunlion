#!/usr/bin/env python3
"""Prune old package versions from one suite. Owner-run only.

This is the ONLY code that deletes from the package bucket, and it runs only
from the pkg-prune workflow (workflow_dispatch). The publish job never calls
it.

  prune.py SUITE KEEP [--apply]

Keeps the KEEP newest versions per format and architecture, and lists the
rest. Without --apply it changes nothing. With --apply it deletes each listed
package file; objects still inside the bucket lock's retention window are
refused by R2 (HTTP 409 ObjectLockedByBucketPolicy) and are reported and
kept. Afterwards the workflow rebuilds the suite's metadata from what is
actually left in the pool (publish.sh SUITE --reindex).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r2guard  # noqa: E402

DEB = re.compile(r"^apt/pool/(?P<suite>[a-z]+)/t/tunlion/tunlion_(?P<ver>.+)-(?P<rel>[0-9]+)_(?P<arch>[a-z0-9]+)\.deb$")
RPM = re.compile(r"^rpm/(?P<suite>[a-z]+)/Packages/tunlion-(?P<ver>.+)-(?P<rel>[0-9]+)\.(?P<arch>[a-z0-9_]+)\.rpm$")


def version_key(ver: str, rel: str) -> tuple:
    """Order the versions this repo produces: X.Y.Z, X.Y.Z.edge.<ts>.g<sha>,
    X.Y.Z.ci.N (file names spell '+' as '.'). Numeric parts compare as
    numbers; the sha never decides because the timestamp precedes it."""
    parts = []
    for p in re.split(r"[.]", ver):
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return (tuple(parts), int(rel))


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] not in ("stable", "edge") or not argv[2].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    suite, keep, apply = argv[1], int(argv[2]), "--apply" in argv[3:]
    if keep < 1:
        print("prune: KEEP must be at least 1", file=sys.stderr)
        return 2
    groups: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
    for prefix, pat, fmt in ((f"apt/pool/{suite}/", DEB, "deb"), (f"rpm/{suite}/Packages/", RPM, "rpm")):
        for key in r2guard.list_keys(prefix):
            m = pat.match(key)
            if not m:
                print(f"prune: ignoring {key}", file=sys.stderr)
                continue
            groups.setdefault((fmt, m["arch"]), []).append((version_key(m["ver"], m["rel"]), key))
    doomed = []
    for (fmt, arch), items in sorted(groups.items()):
        items.sort()
        old, kept = items[:-keep], items[-keep:]
        print(f"prune: {suite} {fmt} {arch}: keeping {[k for _, k in kept]}")
        doomed += [k for _, k in old]
    if not doomed:
        print("prune: nothing to prune")
        return 0
    for key in doomed:
        print(f"prune: {'deleting' if apply else 'would delete'} {key}")
    if not apply:
        print("prune: dry run; re-run with apply to delete")
        return 0
    locked = 0
    for key in doomed:
        r = r2guard.aws("s3api", "delete-object", "--bucket", r2guard.env("R2_PKG_BUCKET"), "--key", key, check=False)
        if r.returncode == 0:
            print(f"prune: deleted {key}")
        elif "ObjectLockedByBucketPolicy" in r.stderr or "409" in r.stderr:
            locked += 1
            print(f"prune: kept {key}: still inside the bucket lock retention window")
        else:
            print(f"prune: could not delete {key}: {r.stderr.strip()}", file=sys.stderr)
            return 1
    if locked:
        print(f"prune: {locked} file(s) are still locked; run again after their retention ends")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
