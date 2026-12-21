#!/usr/bin/env python3
"""Check selected-root UniFFI graphs without compiling or generating bindings.

Do not use a workspace-wide graph: other roots can unify tooling features into
the library. The lockfile records available packages, not compile exclusion.
Normal + build edges deliberately retain legitimate proc-macro dependencies.
"""

from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
ANDROID_TARGETS = ("aarch64-linux-android", "x86_64-linux-android")
TOOLING_PACKAGES = {"cargo_metadata", "uniffi_bindgen", "clap"}
TOOLING_FEATURES = {"bindgen", "cli", "cargo-metadata"}
# The shipped Core is a receive/transfer/shell-client engine plus the Android
# VPN's L3 overlay. Desktop server sectors must not be selected by this library
# root, even when another workspace member or a host tooling build enables them.
# The overlay (mesh) and its platform TUN (l3) ARE the VPN; the userspace
# netstack backend (smoltcp) and fd/kernel TUN are part of that profile.
REDUCED_PEERLOOP_FEATURES = {"dispatch", "fleet", "mesh", "l3"}
FORBIDDEN_PEERLOOP_FEATURES = {
    "mount-server",
    "mount-daemon",
    "forward-server",
    "exec-server",
    "pty-server",
    "ssh-bootstrap",
}
FORBIDDEN_REDUCED_PACKAGES = {"tunlion"}
# tunlion-fleet (needed for `fleet` admission) depends on tunlion-overlay for its
# announce type and DTLS channel binding only; it comes in as a library, inert:
# the L3/TUN sector it serves (`mesh`) stays forbidden above.
INERT_REDUCED_PACKAGES = {"tunlion-overlay", "tunlion-fleet"}
# tunlion-overlay stays a pure library in the Android graph: its own dependencies
# are exactly these, so a TUN, socket or other data-plane dependency added to it
# later fails here instead of riding into the shipped Core.
OVERLAY_ALLOWED_DEPS = {"anyhow", "ring", "sha2", "base64", "serde_json"}
# tunlion-fleet (the fleet hello and rendezvous) likewise: exactly these.
FLEET_ALLOWED_DEPS = {"anyhow", "serde_json", "filament-id", "tunlion-overlay"}
# Data-plane crates that must never appear in the shipped Core's graph. The
# VPN's userspace fallback is the in-tree smoltcp backend (allowed); external
# TUN/netlink crates are not part of the shipped profile.
DATA_PLANE_PACKAGES = {
    "tun", "tun-rs", "tun2", "tokio-tun", "tun-tap", "wintun",
    "rtnetlink", "netlink-sys", "netlink-packet-route", "pnet",
}


def check_pinned_deps(package, allowed, target):
    """A library the Android Core takes under `fleet` keeps exactly its pure dependencies."""
    command = [
        "cargo", "tree", "--locked", "--color", "never",
        "-p", package, "--edges", "normal",
        "--prefix", "none", "--format", "{p}", "--depth", "1",
        "--target", target,
    ]
    graph = subprocess.check_output(command, cwd=ROOT, text=True)
    deps = set()
    for line in graph.splitlines():
        name = line.split()[0] if line.strip() else ""
        if name and name != package:
            deps.add(name)
    extra = deps - allowed
    if extra:
        raise RuntimeError(
            f"{target}: {package} gained dependencies {sorted(extra)}; it rides into the "
            "Android Core under `fleet` only as a pure library"
        )
    print(f"PASS: {target}: {package} depends only on {sorted(deps)}")


def check_overlay_inert(target):
    """tunlion-overlay and tunlion-fleet come in under `fleet` as pure libraries, never a data plane."""
    check_pinned_deps("tunlion-overlay", OVERLAY_ALLOWED_DEPS, target)
    check_pinned_deps("tunlion-fleet", FLEET_ALLOWED_DEPS, target)


def check_fleet_graph():
    """The optional desktop fleet composition is reachable, not selected by Android."""
    command = [
        "cargo", "tree", "--locked", "--color", "never",
        "-p", "tunlion-core", "--edges", "normal,build",
        "--prefix", "none", "--format", "{p} [{f}]",
        "--features", "tunlion-core/mesh",
    ]
    graph = subprocess.check_output(command, cwd=ROOT, text=True)
    packages = set()
    peerloop_features = set()
    for line in graph.splitlines():
        match = re.fullmatch(r"(\S+) v.+ \[([^\]]*)\](?: \(\*\))?", line)
        if not match:
            raise RuntimeError(f"Unexpected cargo tree output: {line}")
        name, features = match.groups()
        packages.add(name)
        if name == "tunlion-peerloop":
            peerloop_features.update(filter(None, features.split(",")))
    required_features = {"dispatch", "mesh", "fleet"}
    required_packages = {"tunlion-overlay", "tunlion-fleet"}
    if not required_features <= peerloop_features:
        raise RuntimeError(
            "host fleet: missing peerloop features: "
            f"{required_features - peerloop_features}"
        )
    if not required_packages <= packages:
        raise RuntimeError(
            f"host fleet: missing packages: {required_packages - packages}"
        )
    print(
        f"PASS: host fleet: {len(packages)} packages; "
        f"peerloop features {sorted(peerloop_features)}"
    )


def check_graph(target, cli):
    command = [
        "cargo", "tree", "--locked", "--color", "never",
        "-p", "tunlion-core", "--edges", "normal,build",
        "--prefix", "none", "--format", "{p} [{f}]",
    ]
    if target:
        command += ["--target", target]
    if cli:
        command += ["--features", "tunlion-core/cli"]
    graph = subprocess.check_output(command, cwd=ROOT, text=True)
    packages = set()
    uniffi_features = set()
    peerloop_features = set()
    for line in graph.splitlines():
        match = re.fullmatch(r"(\S+) v.+ \[([^\]]*)\](?: \(\*\))?", line)
        if not match:
            raise RuntimeError(f"Unexpected cargo tree output: {line}")
        name, features = match.groups()
        packages.add(name)
        if name == "uniffi":
            uniffi_features.update(filter(None, features.split(",")))
        if name == "tunlion-peerloop":
            peerloop_features.update(filter(None, features.split(",")))
    label = f"{target or 'host'} {'cli' if cli else 'library'}"
    required = {"tunlion-core", "uniffi", "uniffi_core", "uniffi_macros"}
    if not required <= packages:
        raise RuntimeError(f"{label}: missing scaffolding packages: {required - packages}")
    if not REDUCED_PEERLOOP_FEATURES <= peerloop_features:
        raise RuntimeError(
            f"{label}: the Core must select the real receive dispatch; "
            f"peerloop features are {sorted(peerloop_features)}"
        )
    leaked_features = FORBIDDEN_PEERLOOP_FEATURES & peerloop_features
    leaked_packages = (FORBIDDEN_REDUCED_PACKAGES | DATA_PLANE_PACKAGES) & packages
    if leaked_features or leaked_packages:
        raise RuntimeError(
            f"{label}: reduced Core selected desktop/mesh sectors: "
            f"features {sorted(leaked_features)}, packages {sorted(leaked_packages)}"
        )
    if INERT_REDUCED_PACKAGES - packages:
        raise RuntimeError(
            f"{label}: expected inert packages are absent; update the allow-list: "
            f"{INERT_REDUCED_PACKAGES - packages}"
        )
    if cli:
        if not TOOLING_PACKAGES <= packages or not TOOLING_FEATURES <= uniffi_features:
            raise RuntimeError(f"{label}: missing bindgen tooling or metadata discovery")
    elif TOOLING_PACKAGES & packages or TOOLING_FEATURES & uniffi_features:
        raise RuntimeError(
            f"{label}: leaked tooling: {TOOLING_PACKAGES & packages}, "
            f"features: {TOOLING_FEATURES & uniffi_features}"
        )
    print(
        f"PASS: {label}: {len(packages)} packages; "
        f"UniFFI features {sorted(uniffi_features)}; "
        f"peerloop features {sorted(peerloop_features)}; "
        f"inert {sorted(INERT_REDUCED_PACKAGES & packages)}"
    )


if __name__ == "__main__":
    for android_target in ANDROID_TARGETS:
        check_graph(android_target, cli=False)
        check_graph(android_target, cli=True)
        check_overlay_inert(android_target)
    # Match the existing Kotlin generator's host build as well.
    check_graph(None, cli=True)
    check_fleet_graph()
