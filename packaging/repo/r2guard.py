#!/usr/bin/env python3
"""The only way the publish job writes to the package bucket.

Rules, enforced here before any request is sent:

  * Package files (apt/pool/..., rpm/<suite>/Packages/...) are ADD-ONLY. A key
    that already exists is never written again: if the existing object came
    from the same binary and version (its x-amz-meta-tunlion-src digest
    matches) the upload is skipped as already published, otherwise the
    publish fails loudly. New keys are written with If-None-Match: * so a
    racing writer cannot overwrite either. A bad package is superseded by a
    new version, never replaced.
  * Metadata (InRelease, Release, Release.gpg, Packages*, repodata/*, the .repo
    file) is rewritable, and only those exact shapes count as metadata.
  * Nothing is ever deleted. There is no delete code path; the `delete`
    subcommand exists only to refuse, so the refusal is testable.
  * Any other key is refused.

The bucket's R2 lock rules (90-day retention on the package prefixes) enforce
the same add-only rule server side, independent of this script.

Talks to the bucket with the AWS CLI (`aws s3api`), from these environment
variables: R2_PKG_ENDPOINT, R2_PKG_BUCKET, AWS_ACCESS_KEY_ID,
AWS_SECRET_ACCESS_KEY.

  r2guard.py classify KEY
  r2guard.py pull PREFIX DESTDIR            download every object under PREFIX
  r2guard.py put-package KEY FILE DIGEST    add a package file (add-only)
  r2guard.py check-package KEY DIGEST       exit 0 new, 10 identical, 3 conflict
  r2guard.py put-meta KEY FILE              write a metadata file
  r2guard.py delete KEY                     always refuses
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

SUITE = r"(?:stable|edge)"
VER = r"[0-9][0-9A-Za-z.~]*"
PACKAGE_KEYS = [
    re.compile(rf"^apt/pool/{SUITE}/t/tunlion/tunlion_{VER}-[0-9]+_(?:amd64|arm64)\.deb$"),
    re.compile(rf"^rpm/{SUITE}/Packages/tunlion-{VER}-[0-9]+\.(?:x86_64|aarch64)\.rpm$"),
]
METADATA_KEYS = [
    re.compile(rf"^apt/dists/{SUITE}/(?:InRelease|Release|Release\.gpg)$"),
    re.compile(rf"^apt/dists/{SUITE}/main/binary-(?:amd64|arm64)/Packages(?:\.gz|\.xz)?$"),
    re.compile(rf"^rpm/{SUITE}/repodata/[A-Za-z0-9._-]+$"),
    re.compile(r"^rpm/tunlion\.repo$"),
]
# What `pull` may read: package pools and published metadata.
PULL_PREFIXES = re.compile(rf"^(?:apt/pool/{SUITE}/|rpm/{SUITE}/Packages/|apt/dists/{SUITE}/|rpm/{SUITE}/repodata/)$")

DIGEST_META = "tunlion-src"


class Refused(Exception):
    pass


def classify(key: str) -> str:
    if ".." in key.split("/") or key.startswith("/") or "//" in key:
        return "refused"
    if any(p.match(key) for p in PACKAGE_KEYS):
        return "package"
    if any(p.match(key) for p in METADATA_KEYS):
        return "metadata"
    return "refused"


def env(name: str) -> str:
    v = os.environ.get(name, "")
    if not v:
        raise Refused(f"{name} is not set")
    return v


def aws(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["aws", "--endpoint-url", env("R2_PKG_ENDPOINT"), "--output", "json", *args]
    env_vars = dict(os.environ)
    # R2 uses region "auto"; the CLI needs a value of some kind.
    env_vars.setdefault("AWS_DEFAULT_REGION", "auto")
    # R2 rejects the CRC checksum headers newer CLIs add by default.
    env_vars.setdefault("AWS_REQUEST_CHECKSUM_CALCULATION", "when_required")
    env_vars.setdefault("AWS_RESPONSE_CHECKSUM_VALIDATION", "when_required")
    return subprocess.run(cmd, capture_output=True, text=True, check=check, env=env_vars)


def head(key: str) -> dict | None:
    r = aws("s3api", "head-object", "--bucket", env("R2_PKG_BUCKET"), "--key", key, check=False)
    if r.returncode == 0:
        return json.loads(r.stdout or "{}")
    if "404" in r.stderr or "Not Found" in r.stderr or "NoSuchKey" in r.stderr:
        return None
    raise Refused(f"cannot tell whether {key} exists (head-object failed): {r.stderr.strip()}")


def check_package(key: str, digest: str) -> int:
    """0 = new key, 10 = already published from the same source, 3 = conflict."""
    if classify(key) != "package":
        raise Refused(f"{key} is not a package path")
    existing = head(key)
    if existing is None:
        return 0
    have = (existing.get("Metadata") or {}).get(DIGEST_META, "")
    if have and have == digest:
        return 10
    print(
        f"r2guard: REFUSED: {key} already exists (source digest {have or 'none'}, this build {digest}). "
        "Published package files are never overwritten. Publish a new version instead.",
        file=sys.stderr,
    )
    return 3


def put_package(key: str, path: str, digest: str) -> None:
    state = check_package(key, digest)
    if state == 10:
        print(f"r2guard: {key} already published from this build, not uploading again")
        return
    if state != 0:
        raise Refused(f"{key} exists with different contents")
    r = aws(
        "s3api", "put-object",
        "--bucket", env("R2_PKG_BUCKET"),
        "--key", key,
        "--body", path,
        "--if-none-match", "*",
        "--metadata", f"{DIGEST_META}={digest}",
        "--cache-control", "public, max-age=31536000, immutable",
        check=False,
    )
    if r.returncode != 0:
        raise Refused(f"upload of {key} failed (a concurrent writer, or the bucket lock): {r.stderr.strip()}")
    print(f"r2guard: added {key}")


def put_meta(key: str, path: str) -> None:
    kind = classify(key)
    if kind != "metadata":
        raise Refused(f"{key} is not a metadata path ({kind}); metadata writes may not touch it")
    r = aws(
        "s3api", "put-object",
        "--bucket", env("R2_PKG_BUCKET"),
        "--key", key,
        "--body", path,
        "--cache-control", "public, max-age=60",
        check=False,
    )
    if r.returncode != 0:
        raise Refused(f"upload of {key} failed: {r.stderr.strip()}")
    print(f"r2guard: wrote {key}")


def list_keys(prefix: str) -> list[str]:
    keys: list[str] = []
    token = None
    while True:
        args = ["s3api", "list-objects-v2", "--bucket", env("R2_PKG_BUCKET"), "--prefix", prefix]
        if token:
            args += ["--continuation-token", token]
        r = aws(*args, check=False)
        if r.returncode != 0:
            raise Refused(f"cannot list {prefix}: {r.stderr.strip()}")
        page = json.loads(r.stdout or "{}")
        keys += [o["Key"] for o in page.get("Contents", [])]
        token = page.get("NextContinuationToken")
        if not token:
            return keys


def pull(prefix: str, dest: str) -> None:
    if not PULL_PREFIXES.match(prefix):
        raise Refused(f"pull prefix {prefix!r} is not a pool or metadata prefix")
    n = 0
    for key in list_keys(prefix):
        if classify(key) == "refused":
            print(f"r2guard: ignoring unexpected object {key}", file=sys.stderr)
            continue
        out = Path(dest) / key
        out.parent.mkdir(parents=True, exist_ok=True)
        r = aws("s3api", "get-object", "--bucket", env("R2_PKG_BUCKET"), "--key", key, str(out), check=False)
        if r.returncode != 0:
            raise Refused(f"cannot download {key}: {r.stderr.strip()}")
        n += 1
    print(f"r2guard: pulled {n} objects under {prefix}")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[1], argv[2:]
    try:
        if cmd == "classify" and len(args) == 1:
            print(classify(args[0]))
            return 0
        if cmd == "check-package" and len(args) == 2:
            return check_package(*args)
        if cmd == "put-package" and len(args) == 3:
            put_package(*args)
            return 0
        if cmd == "put-meta" and len(args) == 2:
            put_meta(*args)
            return 0
        if cmd == "pull" and len(args) == 2:
            pull(*args)
            return 0
        if cmd == "delete":
            raise Refused("the publish job never deletes; pruning is the separate pkg-prune workflow")
    except Refused as e:
        print(f"r2guard: REFUSED: {e}", file=sys.stderr)
        return 4
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
