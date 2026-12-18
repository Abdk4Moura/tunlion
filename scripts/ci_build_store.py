#!/usr/bin/env python3
"""Build a binary once per commit and hand it to every workflow that needs it.

Several workflows build the very same binary for the same commit (same target,
profile, features, flags and toolchain). GitHub has no `needs:` across
workflows, so each built its own. This keys a build by its INPUTS, never by the
workflow that runs it, and stores it as an artifact named by that key:

  key = sha256( the commit being built (GITHUB_SHA: a pull request's merge
                commit, a push's head), runner OS and arch, target, profile,
                normalised feature list, the exact build command, RUSTFLAGS,
                `rustc -vV`, `cargo -V`, sha256(Cargo.lock) )

Identical key: identical binary, reuse it. Any difference: a different binary,
build it. A missing artifact, an API error, a manifest that does not match, a
digest that does not match: build it. Nothing here can turn a build into a pass
it did not earn; the worst a wrong answer can do is build twice.

  ci_build_store.py key --variant V --target T --profile P [--features F] --cmd "..."
      Write `name=<artifact name>` and `key=<hex>` to $GITHUB_OUTPUT and the
      inputs to $RUNNER_TEMP/build-store-<V>.json.

  ci_build_store.py seal --variant V --dir D
      Write D/build-store-manifest.json: the key inputs and the sha256 of every
      file in D. The producer uploads D under the key's name.

  ci_build_store.py find --variant V --name N --producer-workflow W --producer-job J --wait-minutes M
      Look for an artifact N from a run of this repository (never a fork) for
      the same head commit. While none exists and the producer job J of
      workflow W for this commit is queued or running, wait (at most M
      minutes, one API request per 30 s). Writes `run_id=` (empty: build it
      yourself) to $GITHUB_OUTPUT. Uses GH_TOKEN; the job needs actions: read.

  ci_build_store.py verify --variant V --dir D
      D's manifest has exactly this job's key inputs and every digest matches.
      Exit 1 otherwise (the caller then builds).

  ci_build_store.py self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# The tree whose Cargo.lock is keyed: this checkout, or CI_BUILD_STORE_ROOT
# when the script runs from a copy (the mesh-matrix previous build).
ROOT = Path(os.environ.get("CI_BUILD_STORE_ROOT") or Path(__file__).resolve().parent.parent)
MANIFEST = "build-store-manifest.json"


def _out(**kv: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{k}={v}\n" for k, v in kv.items())
    print(lines, end="")
    if path:
        with open(path, "a") as f:
            f.write(lines)


def _cmd(*args: str) -> str:
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as e:
        raise SystemExit(f"cannot run {' '.join(args)}: {e}")


def normalise_features(features: str) -> list[str]:
    return sorted({f.strip() for f in features.replace(",", " ").split() if f.strip()})


def inputs(variant: str, target: str, profile: str, features: str, cmd: str, commit: str | None = None) -> dict:
    lock = (ROOT / "Cargo.lock").read_bytes()
    return {
        "variant": variant,
        # The commit whose tree is built: this run's (GITHUB_SHA) unless the
        # job builds another commit (the mesh-matrix previous build).
        "commit": commit or os.environ.get("GITHUB_SHA") or _cmd("git", "-C", str(ROOT), "rev-parse", "HEAD"),
        "runner": f"{os.environ.get('RUNNER_OS', '?')}-{os.environ.get('RUNNER_ARCH', '?')}",
        "target": target,
        "profile": profile,
        "features": normalise_features(features),
        "cmd": " ".join(cmd.split()),
        "rustflags": os.environ.get("RUSTFLAGS", ""),
        "rustc": _cmd("rustc", "-vV"),
        "cargo": _cmd("cargo", "-V"),
        "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(),
    }


def key_of(inp: dict) -> str:
    return hashlib.sha256(json.dumps(inp, sort_keys=True).encode()).hexdigest()


def artifact_name(variant: str, key: str) -> str:
    return f"build-{variant}-{key[:32]}"


def _inputs_file(variant: str) -> Path:
    return Path(os.environ.get("RUNNER_TEMP", "/tmp")) / f"build-store-{variant}.json"


def _digests(d: Path) -> dict[str, str]:
    out = {}
    for p in sorted(d.rglob("*")):
        if p.is_file() and p.name != MANIFEST:
            out[p.relative_to(d).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# ------------------------------------------------------------------ GitHub API

def _api(path: str) -> dict:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("no GH_TOKEN")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(f"{api}{path}", headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ci-build-store",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def head_sha() -> str:
    """The head commit of this run: the PR head for pull requests, else GITHUB_SHA."""
    try:
        ev = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
        h = ((ev.get("pull_request") or {}).get("head") or {}).get("sha")
        if h:
            return h
    except (KeyError, OSError, ValueError):
        pass
    return os.environ.get("GITHUB_SHA", "")


def usable_artifact(art: dict, repo_id: int, sha: str) -> bool:
    run = art.get("workflow_run") or {}
    return (not art.get("expired")
            and run.get("repository_id") == repo_id
            and run.get("head_repository_id") == repo_id
            and run.get("head_sha") == sha)


def find_artifact(repo: str, name: str, repo_id: int, sha: str | None) -> dict | None:
    """sha None: any head of this repository (the key names the built commit)."""
    q = urllib.parse.urlencode({"name": name, "per_page": 20})
    arts = _api(f"/repos/{repo}/actions/artifacts?{q}").get("artifacts", [])
    for a in arts:
        run = a.get("workflow_run") or {}
        if usable_artifact(a, repo_id, sha if sha is not None else run.get("head_sha")):
            return a
    return None


def producer_pending(repo: str, sha: str, workflow: str, job: str, event: str) -> tuple[bool, str]:
    """(is the producer job for this commit queued or running?, why)."""
    q = urllib.parse.urlencode({"head_sha": sha, "per_page": 50})
    runs = _api(f"/repos/{repo}/actions/runs?{q}").get("workflow_runs", [])
    runs = [r for r in runs if r.get("path", "").split("@")[0] == f".github/workflows/{workflow}" and r.get("event") == event]
    if not runs:
        return False, f"no {workflow} run for {sha[:8]} ({event})"
    run = max(runs, key=lambda r: r.get("run_attempt", 1) * 10**12 + r["id"])
    if run.get("status") == "completed":
        return False, f"{workflow} run {run['id']} completed ({run.get('conclusion')})"
    jobs = _api(f"/repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100").get("jobs", [])
    mine = [j for j in jobs if j.get("name") == job]
    if not mine:
        # Jobs that wait on `needs` are listed only once they are created.
        return True, f"{workflow} run {run['id']} in progress, job '{job}' not created yet"
    j = mine[-1]
    if j.get("status") in ("queued", "in_progress", "waiting", "pending", "requested"):
        return True, f"job '{job}' of run {run['id']} is {j.get('status')}"
    return False, f"job '{job}' of run {run['id']} is {j.get('status')} ({j.get('conclusion')})"


def cmd_find(a) -> int:
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    sha = head_sha()
    try:
        ev = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
        repo_id = int((ev.get("repository") or {})["id"])
    except (KeyError, OSError, ValueError, TypeError):
        print("no repository id in the event payload: building here")
        _out(run_id="")
        return 0
    # Only a same-repository pull request or a push reuses: a fork's run never
    # hands a binary to anything.
    try:
        pr = ev.get("pull_request")
        if pr and (pr.get("head", {}).get("repo") or {}).get("id") != repo_id:
            print("fork pull request: building here")
            _out(run_id="")
            return 0
    except AttributeError:
        pass
    deadline = time.time() + 60 * a.wait_minutes
    polls = 0
    try:
        while True:
            art = find_artifact(repo, a.name, repo_id, None if a.any_head else sha)
            if art:
                run_id = art["workflow_run"]["id"]
                print(f"REUSED: {a.name} from run {run_id} (artifact {art['id']}, {art.get('size_in_bytes', 0)} bytes)")
                _out(run_id=str(run_id))
                return 0
            if a.wait_minutes <= 0:
                print(f"no {a.name}: building here")
                _out(run_id="")
                return 0
            if polls % 2 == 0:
                pending, why = producer_pending(repo, sha, a.producer_workflow, a.producer_job, event)
                print(f"no {a.name} yet; producer: {why}")
                if not pending:
                    print("the producer will not produce it: building here")
                    _out(run_id="")
                    return 0
            if time.time() >= deadline:
                print(f"waited {a.wait_minutes} min for {a.name}: building here")
                _out(run_id="")
                return 0
            polls += 1
            time.sleep(30)
    except (urllib.error.URLError, RuntimeError, KeyError, ValueError, OSError) as e:
        print(f"::warning::build store lookup failed ({e!r}): building here")
        _out(run_id="")
        return 0


def cmd_verify(a) -> int:
    d = Path(a.dir)
    try:
        m = json.loads((d / MANIFEST).read_text())
        mine = json.loads(_inputs_file(a.variant).read_text())
    except (OSError, ValueError) as e:
        print(f"::warning::cannot read the manifest ({e!r})")
        return 1
    if m.get("inputs") != mine:
        diff = sorted(k for k in set(mine) | set(m.get("inputs", {})) if mine.get(k) != m.get("inputs", {}).get(k))
        print(f"::warning::the stored build's inputs differ from this job's in {diff}")
        return 1
    if m.get("files") != _digests(d):
        print("::warning::the stored files do not match their digests")
        return 1
    print(f"verified {len(m['files'])} file(s) against key {key_of(mine)[:16]}:")
    for f, h in m["files"].items():
        print(f"  {h}  {f}")
    return 0


def self_test() -> int:
    import tempfile
    base = {"variant": "v", "commit": "a" * 40, "runner": "Linux-X64", "target": "x86_64-unknown-linux-gnu",
            "profile": "ci-test", "features": [], "cmd": "cargo build", "rustflags": "", "rustc": "rustc 1.0",
            "cargo": "cargo 1.0", "cargo_lock_sha256": "0"}
    k = key_of(base)
    for field, other in [("commit", "b" * 40), ("profile", "release"), ("features", ["test-hooks"]),
                         ("rustflags", "-Clinker=clang"), ("rustc", "rustc 1.1"), ("cargo_lock_sha256", "1"),
                         ("target", "x86_64-unknown-linux-musl"), ("cmd", "cargo build -p x"), ("runner", "macOS-ARM64")]:
        assert key_of({**base, field: other}) != k, f"{field} must change the key"
    assert normalise_features("b,a  a") == ["a", "b"]
    assert key_of({**base, "features": normalise_features("x,y")}) == key_of({**base, "features": normalise_features("y x")})
    rid = 7
    good = {"expired": False, "workflow_run": {"repository_id": rid, "head_repository_id": rid, "head_sha": "s"}}
    assert usable_artifact(good, rid, "s")
    assert not usable_artifact({**good, "expired": True}, rid, "s")
    assert not usable_artifact({**good, "workflow_run": {**good["workflow_run"], "head_repository_id": 8}}, rid, "s"), "fork"
    assert not usable_artifact({**good, "workflow_run": {**good["workflow_run"], "head_sha": "t"}}, rid, "s"), "other commit"
    with tempfile.TemporaryDirectory() as t:
        os.environ["RUNNER_TEMP"] = t
        d = Path(t) / "d"
        d.mkdir()
        (d / "bin").write_bytes(b"x")
        _inputs_file("v").write_text(json.dumps(base))
        (d / MANIFEST).write_text(json.dumps({"inputs": base, "files": _digests(d)}))
        assert cmd_verify(argparse.Namespace(variant="v", dir=str(d))) == 0
        (d / "bin").write_bytes(b"y")
        assert cmd_verify(argparse.Namespace(variant="v", dir=str(d))) == 1, "a changed file must not verify"
        (d / MANIFEST).write_text(json.dumps({"inputs": {**base, "rustc": "rustc 9"}, "files": _digests(d)}))
        assert cmd_verify(argparse.Namespace(variant="v", dir=str(d))) == 1, "other inputs must not verify"
    print("ci_build_store self-test: ok")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="action", required=True)
    k = sub.add_parser("key")
    k.add_argument("--variant", required=True)
    k.add_argument("--target", required=True)
    k.add_argument("--profile", required=True)
    k.add_argument("--features", default="")
    k.add_argument("--cmd", dest="build_cmd", required=True)
    k.add_argument("--commit", help="the commit built, when it is not this run's")
    s = sub.add_parser("seal")
    s.add_argument("--variant", required=True)
    s.add_argument("--dir", required=True)
    f = sub.add_parser("find")
    f.add_argument("--variant", required=True)
    f.add_argument("--name", required=True)
    f.add_argument("--producer-workflow", default="")
    f.add_argument("--producer-job", default="")
    f.add_argument("--any-head", action="store_true", help="accept a build from any head of this repository (the key names a fixed commit)")
    f.add_argument("--wait-minutes", type=float, default=20)
    v = sub.add_parser("verify")
    v.add_argument("--variant", required=True)
    v.add_argument("--dir", required=True)
    sub.add_parser("self-test")
    a = ap.parse_args(argv)
    if a.action == "key":
        inp = inputs(a.variant, a.target, a.profile, a.features, a.build_cmd, a.commit)
        _inputs_file(a.variant).write_text(json.dumps(inp, sort_keys=True))
        print(json.dumps(inp, indent=1, sort_keys=True))
        key = key_of(inp)
        _out(key=key, name=artifact_name(a.variant, key))
        return 0
    if a.action == "seal":
        d = Path(a.dir)
        inp = json.loads(_inputs_file(a.variant).read_text())
        (d / MANIFEST).write_text(json.dumps({"inputs": inp, "files": _digests(d)}, indent=1, sort_keys=True))
        print(f"sealed {d} under key {key_of(inp)[:16]}")
        return 0
    if a.action == "find":
        return cmd_find(a)
    if a.action == "verify":
        return cmd_verify(a)
    if a.action == "self-test":
        return self_test()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
