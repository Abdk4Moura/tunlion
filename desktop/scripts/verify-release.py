#!/usr/bin/env python3
"""Verify one assembled tunlion desktop release before it is published.

    verify-release.py --tag desktop-v0.1.0 --dir dist --latest latest.json --readme desktop/README.md

Checks the exact asset set for all four builds, SHA256SUMS, the generated AUR
PKGBUILD, every platform in latest.json with its signature, and that the
release notes tell macOS and Windows users how to open the unsigned app.
"""
import argparse
import hashlib
import json
import os
import re
import sys

REPO = "Abdk4Moura/tunlion"
ap = argparse.ArgumentParser()
ap.add_argument("--tag", required=True)
ap.add_argument("--dir", required=True)
ap.add_argument("--latest", required=True)
ap.add_argument("--readme", required=True)
a = ap.parse_args()

if not a.tag.startswith("desktop-v"):
    sys.exit(f"verify-release: tag {a.tag} is not desktop-v*")
version = a.tag.removeprefix("desktop-v")
base = f"https://github.com/{REPO}/releases/download/{a.tag}/"
dist = a.dir


def fail(msg):
    sys.exit(f"verify-release: FAIL: {msg}")


def hits(pattern):
    return sorted(f for f in os.listdir(dist) if re.fullmatch(pattern, f))


def one(pattern, label):
    found = hits(pattern)
    if len(found) != 1:
        fail(f"expected one {label} matching {pattern}, found {len(found)}: {found}")
    return found[0]


deb = one(r".+\.deb", "Linux deb")
rpm = one(r".+\.rpm", "Linux rpm")
appimage = one(r".+\.AppImage", "Linux AppImage")
image_sig = one(r".+\.AppImage\.sig", "AppImage signature")
setup = one(r".+-setup\.exe", "Windows NSIS installer")
setup_sig = one(r".+-setup\.exe\.sig", "NSIS signature")
arm_tar = one(r".+_aarch64-apple-darwin\.app\.tar\.gz", "macOS arm64 updater archive")
arm_sig = one(r".+_aarch64-apple-darwin\.app\.tar\.gz\.sig", "macOS arm64 updater signature")
x64_tar = one(r".+_x86_64-apple-darwin\.app\.tar\.gz", "macOS x64 updater archive")
x64_sig = one(r".+_x86_64-apple-darwin\.app\.tar\.gz\.sig", "macOS x64 updater signature")
dmgs = hits(r".+\.dmg")
if len(dmgs) != 2 or not any("aarch64" in d for d in dmgs) or not any("x64" in d for d in dmgs):
    fail(f"expected macOS arm64 and x64 dmgs, found {dmgs}")

artifacts = sorted([
    deb, rpm, appimage, image_sig, setup, setup_sig,
    arm_tar, arm_sig, x64_tar, x64_sig, *dmgs,
])
if len(set(artifacts)) != 12:
    fail(f"expected 12 build artifacts, found {len(set(artifacts))}")
expected_all = set(artifacts) | {"SHA256SUMS", "PKGBUILD"}
present = set(os.listdir(dist))
if present != expected_all:
    fail(f"asset set mismatch: extra={sorted(present - expected_all)} missing={sorted(expected_all - present)}")


def sha256(name):
    h = hashlib.sha256()
    with open(os.path.join(dist, name), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


sums = {}
with open(os.path.join(dist, "SHA256SUMS")) as f:
    for line in f:
        parts = line.split()
        if len(parts) != 2:
            fail(f"malformed SHA256SUMS line: {line!r}")
        sums[parts[1]] = parts[0]
if set(sums) != set(artifacts):
    fail(f"SHA256SUMS covers {sorted(sums)}, expected {artifacts}")
for name in artifacts:
    got = sha256(name)
    if sums[name] != got:
        fail(f"checksum mismatch for {name}: manifest {sums[name]} != {got}")

pkgbuild = open(os.path.join(dist, "PKGBUILD")).read()
pkgver = version.replace("-", "_")
for needle in (
    "pkgname=tunlion-desktop-bin",
    f"pkgver={pkgver}",
    f'source=("{deb}::{base}{deb}")',
    f"sha256sums=('{sums[deb]}')",
    "provides=('tunlion-cli' 'tunlion-desktop')",
):
    if needle not in pkgbuild:
        fail(f"PKGBUILD missing {needle}")

doc = json.load(open(a.latest))
if doc.get("version") != version:
    fail(f"latest.json version {doc.get('version')} != {version}")
want = {
    "linux-x86_64": (appimage, image_sig),
    "windows-x86_64": (setup, setup_sig),
    "darwin-aarch64": (arm_tar, arm_sig),
    "darwin-x86_64": (x64_tar, x64_sig),
}
platforms = doc.get("platforms", {})
if set(platforms) != set(want):
    fail(f"latest.json platforms {sorted(platforms)} != {sorted(want)}")
for plat, (asset, sigfile) in want.items():
    sig = open(os.path.join(dist, sigfile)).read().strip()
    entry = platforms[plat]
    if entry.get("signature") != sig:
        fail(f"latest.json {plat} signature does not match {sigfile}")
    if entry.get("url") != base + asset:
        fail(f"latest.json {plat} url {entry.get('url')} != {base + asset}")

notes = open(a.readme).read().partition("## Install")[2]
for needle in ("SmartScreen", "More info", "Run anyway", "Open Anyway"):
    if needle not in notes:
        fail(f"desktop/README.md Install notes missing opening instruction {needle!r}")

print(f"verify-release: PASS: {len(artifacts)} assets, checksums, AUR PKGBUILD, latest.json for {len(want)} platforms, opening notes")
