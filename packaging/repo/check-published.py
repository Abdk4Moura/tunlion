#!/usr/bin/env python3
"""Check that a suite's metadata describes its package pool exactly.

  check-published.py local ROOT SUITE [--keyring FILE]
      ROOT is a repo tree (apt/, rpm/) as build-metadata.sh leaves it. Checks
      that the apt Packages index and the rpm primary list name exactly the
      pool's files with the right sizes and sha256, that Release hashes the
      Packages files it lists and repomd.xml checksums its data files, and,
      with --keyring, that InRelease, Release.gpg and repomd.xml.asc verify
      against that public key.

  check-published.py remote SUITE [--keyring FILE]
      Pulls the published pool AND the published metadata from the bucket
      (r2guard.py pull, read-only), regenerates the metadata from the pulled
      pool with build-metadata.sh, and diffs: the regenerated apt Packages
      must be byte-identical to the published one and the rpm package lists
      must match. Then runs every `local` check on the published tree.

Exits 1 with a list of differences on any mismatch.
"""
from __future__ import annotations

import gzip
import hashlib
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_NS = {"r": "http://linux.duke.edu/metadata/repo", "c": "http://linux.duke.edu/metadata/common"}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stanzas(text: str) -> list[dict[str, str]]:
    out = []
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if not line:
                continue
            if line[0] in " \t" and key:
                fields[key] += "\n" + line
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if fields:
            out.append(fields)
    return out


def release_sha256(release: str) -> dict[str, tuple[str, int]]:
    """SHA256 section of a Release file: path -> (digest, size)."""
    out: dict[str, tuple[str, int]] = {}
    in_section = False
    for line in release.splitlines():
        if line.startswith("SHA256:"):
            in_section = True
            continue
        if in_section:
            if not line.startswith(" "):
                break
            digest, size, path = line.split()
            out[path] = (digest, int(size))
    return out


def verify_sig(keyring: Path, args: list[str], what: str, problems: list[str]) -> None:
    r = subprocess.run(
        ["gpgv", "--keyring", str(keyring), *args], capture_output=True, text=True
    )
    if r.returncode != 0:
        problems.append(f"{what}: signature does not verify against {keyring}: {r.stderr.strip()}")


def check_apt(root: Path, suite: str, keyring: Path | None, problems: list[str]) -> None:
    apt = root / "apt"
    pool = apt / "pool" / suite
    files = {
        str(p.relative_to(apt)): p for p in sorted(pool.rglob("*.deb"))
    } if pool.exists() else {}
    dists = apt / "dists" / suite
    release_p = dists / "Release"
    if not release_p.exists():
        problems.append(f"apt {suite}: no Release")
        return
    release = release_p.read_text()
    hashes = release_sha256(release)
    indexed: dict[str, dict[str, str]] = {}
    for pk in sorted(dists.glob("main/binary-*/Packages")):
        rel = str(pk.relative_to(dists))
        for p in (pk, pk.with_name("Packages.gz")):
            r = str(p.relative_to(dists))
            if r not in hashes:
                problems.append(f"apt {suite}: Release does not list {r}")
            elif hashes[r] != (sha256(p), p.stat().st_size):
                problems.append(f"apt {suite}: Release hash for {r} does not match the file")
        gz = pk.with_name("Packages.gz")
        if gz.exists() and gzip.decompress(gz.read_bytes()) != pk.read_bytes():
            problems.append(f"apt {suite}: {rel}.gz differs from {rel}")
        for st in stanzas(pk.read_text()):
            indexed[st.get("Filename", "")] = st
    for name, p in files.items():
        st = indexed.get(name)
        if st is None:
            problems.append(f"apt {suite}: pool file {name} is not in any Packages index")
            continue
        if st.get("SHA256") != sha256(p) or st.get("Size") != str(p.stat().st_size):
            problems.append(f"apt {suite}: Packages entry for {name} has the wrong size or sha256")
    for name in indexed:
        if name not in files:
            problems.append(f"apt {suite}: Packages names {name}, which is not in the pool")
    if keyring:
        verify_sig(keyring, [str(dists / "InRelease")], f"apt {suite} InRelease", problems)
        verify_sig(keyring, [str(dists / "Release.gpg"), str(release_p)], f"apt {suite} Release.gpg", problems)
        inrel = (dists / "InRelease").read_text() if (dists / "InRelease").exists() else ""
        if release.strip() not in inrel:
            problems.append(f"apt {suite}: InRelease does not carry the same Release text")


def rpm_primary(repo: Path, problems: list[str], label: str) -> dict[str, str]:
    """location href -> sha256, from the primary metadata repomd.xml names."""
    repomd_p = repo / "repodata" / "repomd.xml"
    if not repomd_p.exists():
        problems.append(f"{label}: no repodata/repomd.xml")
        return {}
    repomd = ET.parse(repomd_p).getroot()
    primary = None
    for data in repomd.findall("r:data", REPO_NS):
        href = data.find("r:location", REPO_NS).get("href")
        f = repo / href
        want = data.find("r:checksum", REPO_NS)
        if not f.exists():
            problems.append(f"{label}: repomd.xml names {href}, which is missing")
            continue
        if want is not None and want.get("type") == "sha256" and want.text != sha256(f):
            problems.append(f"{label}: checksum of {href} does not match repomd.xml")
        if data.get("type") == "primary":
            primary = f
    if primary is None:
        problems.append(f"{label}: repomd.xml has no primary data")
        return {}
    root = ET.fromstring(gzip.decompress(primary.read_bytes()))
    out = {}
    for pkg in root.findall("c:package", REPO_NS):
        href = pkg.find("c:location", REPO_NS).get("href")
        out[href] = pkg.find("c:checksum", REPO_NS).text
    return out


def check_rpm(root: Path, suite: str, keyring: Path | None, problems: list[str]) -> dict[str, str]:
    repo = root / "rpm" / suite
    label = f"rpm {suite}"
    pkgs = repo / "Packages"
    files = {
        str(p.relative_to(repo)): sha256(p) for p in sorted(pkgs.glob("*.rpm"))
    } if pkgs.exists() else {}
    listed = rpm_primary(repo, problems, label)
    for name, digest in files.items():
        if name not in listed:
            problems.append(f"{label}: pool file {name} is not in primary")
        elif listed[name] != digest:
            problems.append(f"{label}: primary checksum for {name} is wrong")
    for name in listed:
        if name not in files:
            problems.append(f"{label}: primary names {name}, which is not in the pool")
    if keyring:
        verify_sig(
            keyring,
            [str(repo / "repodata" / "repomd.xml.asc"), str(repo / "repodata" / "repomd.xml")],
            f"{label} repomd.xml.asc",
            problems,
        )
    return listed


def dearmor(keyring: Path, tmp: Path) -> Path:
    """gpgv wants a binary keyring; accept an armored .asc too."""
    if keyring.read_bytes()[:5] != b"-----":
        return keyring
    out = tmp / "keyring.gpg"
    subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(out), str(keyring)], check=True)
    return out


def main(argv: list[str]) -> int:
    args = argv[1:]
    keyring = None
    if "--keyring" in args:
        i = args.index("--keyring")
        keyring = Path(args[i + 1]).resolve()
        del args[i : i + 2]
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        if keyring:
            keyring = dearmor(keyring, tmp)
        if len(args) == 3 and args[0] == "local":
            root, suite = Path(args[1]), args[2]
            check_apt(root, suite, keyring, problems)
            check_rpm(root, suite, keyring, problems)
        elif len(args) == 2 and args[0] == "remote":
            suite = args[1]
            published = tmp / "published"
            guard = [sys.executable, str(HERE / "r2guard.py"), "pull"]
            for prefix in (f"apt/pool/{suite}/", f"rpm/{suite}/Packages/", f"apt/dists/{suite}/", f"rpm/{suite}/repodata/"):
                subprocess.run([*guard, prefix, str(published)], check=True)
            if not published.exists() or not any(published.rglob("*")):
                print(f"check-published: remote {suite}: nothing is published in this suite yet")
                return 0
            regen = tmp / "regen"
            (regen / "apt").mkdir(parents=True)
            (regen / "rpm" / suite).mkdir(parents=True)
            if (published / "apt" / "pool").exists():
                shutil.copytree(published / "apt" / "pool", regen / "apt" / "pool")
            if (published / "rpm" / suite / "Packages").exists():
                shutil.copytree(published / "rpm" / suite / "Packages", regen / "rpm" / suite / "Packages")
            env = {k: v for k, v in __import__("os").environ.items() if k != "PKG_GPG_KEYID"}
            subprocess.run(["bash", str(HERE / "build-metadata.sh"), str(regen), suite], check=True, env=env)
            for pk in sorted((regen / "apt" / "dists" / suite).glob("main/binary-*/Packages")):
                rel = pk.relative_to(regen)
                pub = published / rel
                if not pub.exists():
                    problems.append(f"apt {suite}: {rel} is not published")
                elif pub.read_bytes() != pk.read_bytes():
                    problems.append(f"apt {suite}: published {rel} differs from the one regenerated from the pool")
            want = rpm_primary(regen / "rpm" / suite, problems, f"rpm {suite} (regenerated)")
            have = check_rpm(published, suite, keyring, problems)
            if want != have:
                problems.append(f"rpm {suite}: published primary lists {sorted(have)}, the pool gives {sorted(want)}")
            check_apt(published, suite, keyring, problems)
        else:
            print(__doc__, file=sys.stderr)
            return 2
    if problems:
        print("check-published: MISMATCH", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(f"check-published: {args[0]} {args[-1]}: metadata matches the pool")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
