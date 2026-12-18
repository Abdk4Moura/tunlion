#!/usr/bin/env python3
"""Decide whether a CI run needs the Rust/CLI jobs.

A browser-only change (the web app, docs, prose) cannot change what the CLI
builds or how it behaves, so the cargo tests, cross-builds and gate suites have
nothing to say about it. Running them anyway costs about an hour of runner time
per push and delays the browser checks that do matter.

The rule is deliberately narrow, and FAILS OPEN: the Rust jobs are skipped only
when every changed path is provably outside the CLI's inputs. Any doubt (an
unknown event, a missing commit, a git error, an empty diff, a path this file
does not recognise) means "run everything". A skipped required check counts as
passed on GitHub, so a wrong "skip" would wave a broken CLI through; a wrong
"run" only costs minutes.

Writes `rust=true|false` to $GITHUB_OUTPUT and prints the reasoning.

When rust=true it also writes one `true|false` per test.yml crate shard
(`peerloop`, `crates_rest`, `windows_crates`), from scripts/ci_impact.py: a
shard is `false` only when the change provably cannot reach its crates. Every
doubt, error or unknown writes `true`, and the callers test `!= 'false'`, so a
missing output also runs the shard.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

# frontend/src/pake/** is the wasm build of crates/filament-pair: it is the
# CLI's handshake compiled for the browser, so a change there must run the CLI
# side too (pake-wasm.yml checks it matches its source).
_RUST_INSIDE_FRONTEND = ("frontend/src/pake/",)

# Markdown inside these trees can be compiled in (cli/skills/tunlion/SKILL.md is
# include_str!'d and packaged), so prose there is not "just docs".
_CODE_TREES = ("cli/", "crates/", "pake/", "backend/", "proofs/", "scripts/", ".github/")


def _strip_dot_slash(path: str) -> str:
    # Drop a leading "./" only. lstrip("./") strips a character SET, so it
    # turned ".github/x.md" into "github/x.md", which then missed the
    # ".github/" code tree and read as docs-only.
    p = path.strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def is_browser_only(path: str) -> bool:
    """True when `path` cannot affect the CLI build, its tests or its gates."""
    p = _strip_dot_slash(path)
    if not p:
        return False
    if p.startswith(_RUST_INSIDE_FRONTEND):
        return False
    if p.startswith("frontend/"):
        return True
    if p.startswith("docs/"):
        return True
    if p.endswith(".md") and not p.startswith(_CODE_TREES):
        return True
    return False


def needs_rust(paths: list[str]) -> tuple[bool, str]:
    """(run the Rust jobs?, why). An empty list is treated as unknown: run."""
    paths = [p for p in (x.strip() for x in paths) if p]
    if not paths:
        return True, "no changed paths could be listed; running everything"
    rust = [p for p in paths if not is_browser_only(p)]
    if rust:
        shown = ", ".join(rust[:5]) + (" ..." if len(rust) > 5 else "")
        return True, f"{len(rust)} of {len(paths)} changed paths touch the CLI's inputs: {shown}"
    return False, f"all {len(paths)} changed paths are browser-only or docs"


def needs_core_web(paths: list[str]) -> tuple[bool, str]:
    """(run the core-web gate shard?, why). Fails open on empty/unknown diffs."""
    rust, why = needs_rust(paths)
    if rust:
        return True, why
    frontend = [p for p in (x.strip() for x in paths) if p and _strip_dot_slash(p).startswith("frontend/")]
    if frontend:
        shown = ", ".join(frontend[:5]) + (" ..." if len(frontend) > 5 else "")
        return True, f"{len(frontend)} of {len(paths)} changed paths touch frontend/: {shown}"
    return False, "all changed paths are docs-only"


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def _has_commit(sha: str) -> bool:
    if not sha or set(sha) == {"0"}:
        return False
    try:
        _git("cat-file", "-e", f"{sha}^{{commit}}")
        return True
    except subprocess.CalledProcessError:
        return False


def changed_paths() -> tuple[list[str] | None, str]:
    """The paths this run is about, or (None, why) when that cannot be known."""
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    payload_path = os.environ.get("GITHUB_EVENT_PATH", "")
    try:
        payload = json.load(open(payload_path)) if payload_path else {}
    except (OSError, ValueError):
        return None, "event payload unreadable"
    if event in ("pull_request", "pull_request_target"):
        pr = payload.get("pull_request") or {}
        base = (pr.get("base") or {}).get("sha", "")
        head = (pr.get("head") or {}).get("sha", "")
        if not (_has_commit(base) and _has_commit(head)):
            return None, "pull request base or head commit is not in the checkout"
        # Three dots: what the PR changes relative to where it branched, not
        # what landed on the base since. --no-renames: a moved file must list
        # its old path too, or a file moved out of a crate would hide that the
        # crate changed.
        return _git("diff", "--name-only", "--no-renames", f"{base}...{head}").splitlines(), f"{event} {base[:8]}...{head[:8]}"
    if event == "push":
        after = payload.get("after", "")
        # Diff against the LAST FULLY-TESTED commit, not `before`: on main the
        # next merge cancels a push run, so `before` is often a commit no run
        # finished on, and a diff from it would let its untested changes skip.
        # The base is the head of the newest SUCCESSFUL run of this same
        # workflow on this branch that is an ancestor of `after`. No such run
        # (or any API doubt) runs everything.
        base, why = last_fully_tested(after)
        if not base:
            return None, f"push: {why}"
        return _git("diff", "--name-only", "--no-renames", base, after).splitlines(), f"push {base[:8]}..{after[:8]} ({why})"
    return None, f"event '{event or 'unknown'}' always runs everything"


def last_fully_tested(after: str) -> tuple[str, str]:
    """(sha, why): the newest commit this workflow passed on this branch, an ancestor of `after`."""
    import urllib.parse  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415

    if not _has_commit(after):
        return "", "the pushed commit is not in the checkout"
    ref = os.environ.get("GITHUB_WORKFLOW_REF", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    branch = os.environ.get("GITHUB_REF_NAME", "")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not (ref and repo and branch and token):
        return "", "cannot look up the last fully-tested commit (no workflow ref, branch or token)"
    wf = ref.split("@", 1)[0].rsplit("/", 1)[-1]
    q = urllib.parse.urlencode({"branch": branch, "status": "success", "per_page": 20})
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(f"{api}/repos/{repo}/actions/workflows/{wf}/runs?{q}", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "ci-changes"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            runs = json.load(r).get("workflow_runs", [])
    except Exception as e:  # noqa: BLE001 - fail open
        return "", f"run lookup failed ({e!r})"
    for run in runs:
        sha = run.get("head_sha", "")
        if run.get("event") not in ("push", "schedule", "workflow_dispatch") or not _has_commit(sha):
            continue
        if subprocess.run(["git", "merge-base", "--is-ancestor", sha, after]).returncode == 0:
            return sha, f"last fully-tested commit: {wf} run {run.get('id')} passed on {sha[:8]}"
    return "", f"no successful {wf} run on {branch} is an ancestor of {after[:8]}"


def shard_outputs(paths: list[str] | None) -> dict[str, str]:
    """{shard: 'true'|'false'} for test.yml's crate shards. Fails open."""
    from ci_impact import shards  # noqa: PLC0415 (keeps the classifier importable alone)
    from check_crate_test_loop import loop_crates  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    root = Path(__file__).resolve().parent.parent
    rust_paths = None if paths is None else [p for p in paths if p.strip() and not is_browser_only(p)]
    decided = shards(rust_paths, loop_crates(root))
    out = {}
    for name, (run, why) in sorted(decided.items()):
        out[name] = "true" if run else "false"
        print(f"{name}={out[name]}: {why}")
    return out


def main() -> int:
    paths = None
    core_web = True
    try:
        paths, source = changed_paths()
        if paths is None:
            rust, why = True, source
            core_web, cw_why = True, source
        else:
            rust, why = needs_rust(paths)
            core_web, cw_why = needs_core_web(paths)
            why = f"{source}: {why}"
            for p in paths:
                print(f"  {'browser' if is_browser_only(p) else 'cli    '}  {p}")
    except Exception as e:  # fail open: an error must never skip tests
        rust, why = True, f"could not classify the change ({e!r}); running everything"
        core_web, cw_why = True, why
    print(f"rust={'true' if rust else 'false'}: {why}")
    print(f"core_web={'true' if core_web else 'false'}: {cw_why}")
    lines = [
        f"rust={'true' if rust else 'false'}",
        f"core_web={'true' if core_web else 'false'}",
    ]
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write("".join(line + "\n" for line in lines))
    # Per-suite skips: only a suite that already PASSED on the same input
    # fingerprint is skipped (scripts/ci_suite_reuse.py). A path diff no
    # longer skips a crate shard: its base may hold changes no run tested.
    # Fail open: no output means the suite runs.
    try:
        from ci_suite_reuse import cmd_decide  # noqa: PLC0415
        cmd_decide()
    except Exception as e:  # noqa: BLE001
        print(f"suite reuse: could not decide ({e!r}); every suite runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
