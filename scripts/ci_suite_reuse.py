#!/usr/bin/env python3
"""Skip a suite only when it already PASSED on exactly the same inputs.

A path-diff skip ("the change does not touch this suite") trusts that the diff
base was tested. It often was not: a pull request's base can hold merges no
suite ran on, and a push's `before` can be a commit whose run was cancelled.
This replaces that trust with a record.

Each suite in .github/ci-suites.json declares its INPUTS. Its fingerprint is a
sha256 over the suite's declaration and the git blob id of every tracked file
under those inputs at the commit being tested (so it is a property of the
content, never of a diff, and a merge commit is judged by what it contains),
plus Cargo.lock, the root Cargo.toml, .cargo/, rust-toolchain files, the suite
file and these scripts. When a suite PASSES, its job uploads a record artifact
named

    suite-pass-<suite>-<fingerprint[:40]>-<toolchain>

where <toolchain> is `rustc <version>` as the job ran it (or `none` for a suite
whose tools are pinned in its workflow). A later run skips the suite only when
a record with its current fingerprint exists, from a run of this repository
(never a fork), and for a rust suite only when the recorded rustc is the
current stable release, so a new toolchain always runs the suite again.

Any doubt runs the suite: a missing record, an API error, an unknown suite, an
open crate (scripts/ci_impact.py), a toolchain that cannot be determined. The
self-test proves that a change in any declared input changes the fingerprint
and so forces a run.

  ci_suite_reuse.py decide            (in the changes job; writes outputs)
  ci_suite_reuse.py fingerprint SUITE (print it)
  ci_suite_reuse.py record-name SUITE FP  (in a passing job; prints the name)
  ci_suite_reuse.py self-test
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITES_FILE = ".github/ci-suites.json"
ALWAYS = ["Cargo.lock", "Cargo.toml", ".cargo", "rust-toolchain", "rust-toolchain.toml", SUITES_FILE,
          "scripts/ci_suite_reuse.py", "scripts/ci_impact.py"]
STABLE_MANIFEST = "https://static.rust-lang.org/dist/channel-rust-stable.toml"


def _git(*args: str, root: Path = ROOT) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout


def load_suites(root: Path = ROOT) -> dict:
    return json.loads((root / SUITES_FILE).read_text())["suites"]


def _crates(decl, root: Path) -> list[str]:
    c = decl.get("crates", [])
    if c == "@crate-loop-minus-peerloop":
        sys.path.insert(0, str(root / "scripts"))
        from check_crate_test_loop import loop_crates  # noqa: PLC0415
        loop = loop_crates(root)
        if not loop or "filament-peerloop" not in loop:
            raise ValueError("test.yml's crate loop could not be read")
        return [f"crates/{x}" for x in loop if x != "filament-peerloop"]
    if not isinstance(c, list):
        raise ValueError(f"bad crates declaration {c!r}")
    return c


def input_prefixes(name: str, root: Path = ROOT) -> list[str]:
    decl = load_suites(root)[name]
    prefixes = set(ALWAYS) | set(decl.get("paths", []))
    crates = _crates(decl, root)
    if crates:
        sys.path.insert(0, str(root / "scripts"))
        import ci_impact  # noqa: PLC0415
        ci_impact.ROOT = root
        for c in ci_impact.closure(crates):
            # The suite's own crates: every file (their tests run). A crate it
            # only depends on: every file but its test-only ones, which the
            # suite never compiles (see test_only_files).
            skip = set() if c in crates else test_only_files(root, c)
            ins, open_reasons = crate_inputs_except(ci_impact, c, skip)
            if open_reasons:
                raise ValueError(f"{c} is open ({open_reasons[0]})")
            prefixes |= ins
    out = sorted(p.rstrip("/") for p in prefixes)
    if "" in out:
        # A path that resolves to the repository root: everything is an input.
        return [""]
    return out


_CFG_TEST_MOD = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[path\s*=\s*\"([^\"]+)\"\]\s*)?(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")


def test_only_files(root: Path, crate: str) -> set[str]:
    """Repo-relative files of `crate` that only its own tests compile.

    tests/, benches/ and examples/ at the crate root, and any module file
    declared `#[cfg(test)] mod name;` (optionally with #[path]) plus every file
    under that module's directory. Anything this cannot place is NOT returned,
    so it stays an input.
    """
    base = root / crate
    out: set[str] = set()
    for d in ("tests", "benches", "examples"):
        for p in (base / d).rglob("*") if (base / d).is_dir() else []:
            if p.is_file():
                out.add(p.relative_to(root).as_posix())
    src = base / "src"
    if not src.is_dir():
        return out
    for f in src.rglob("*.rs"):
        text = f.read_text(encoding="utf-8", errors="replace")
        for m in _CFG_TEST_MOD.finditer(text):
            path_attr, name = m.group(1), m.group(2)
            if f.name in ("lib.rs", "main.rs", "mod.rs"):
                mod_dir = f.parent
            else:
                mod_dir = f.parent / f.stem
            if path_attr:
                cands = [f.parent / path_attr]
                sub = None
            else:
                cands = [mod_dir / f"{name}.rs", mod_dir / name / "mod.rs"]
                sub = mod_dir / name
            for c in cands:
                if c.is_file():
                    out.add(c.resolve().relative_to(root.resolve()).as_posix())
            if sub is not None and sub.is_dir():
                for p in sub.rglob("*"):
                    if p.is_file():
                        out.add(p.resolve().relative_to(root.resolve()).as_posix())
    return out


def crate_inputs_except(ci_impact, crate: str, skip: set[str]):
    """ci_impact.crate_inputs, minus the files in `skip`."""
    if not skip:
        return ci_impact.crate_inputs(crate)
    real_files = ci_impact._files

    def files(c):
        for p in real_files(c):
            if ci_impact._rel(p) not in skip:
                yield p

    ci_impact._files = files
    try:
        return ci_impact.crate_inputs(crate)
    finally:
        ci_impact._files = real_files


def fingerprint(name: str, root: Path = ROOT, rev: str = "HEAD") -> str:
    decl = load_suites(root)[name]
    prefixes = input_prefixes(name, root)
    h = hashlib.sha256()
    h.update(json.dumps({"suite": name, "decl": decl, "inputs": prefixes}, sort_keys=True).encode())
    # One ls-tree of the commit, filtered here: the blob id is the content.
    listing = _git("ls-tree", "-r", "--full-tree", rev, root=root)
    n = 0
    for line in listing.splitlines():
        meta, path = line.split("\t", 1)
        if prefixes == [""] or any(path == p or path.startswith(p + "/") for p in prefixes):
            h.update(f"{meta}\t{path}\n".encode())
            n += 1
    if n == 0:
        raise ValueError(f"suite {name} has no input files at {rev}")
    return h.hexdigest()


def toolchain_tag(kind: str, rustc_version: str | None) -> str:
    if kind == "none":
        return "none"
    if not rustc_version:
        raise ValueError("no rustc version")
    return "rustc-" + rustc_version


def record_name(suite: str, fp: str, tag: str) -> str:
    return f"suite-pass-{suite}-{fp[:40]}-{tag}"


def current_stable() -> str:
    with urllib.request.urlopen(STABLE_MANIFEST, timeout=20) as r:
        text = r.read().decode()
    m = re.search(r'\[pkg\.rustc\]\s*\nversion = "(\d+\.\d+\.\d+)', text)
    if not m:
        raise ValueError("no rustc version in the stable manifest")
    return m.group(1)


def rustc_version_of(text: str) -> str | None:
    m = re.match(r"rustc (\d+\.\d+\.\d+)", text.strip())
    return m.group(1) if m else None


def _api(path: str) -> dict:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("no GH_TOKEN")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(f"{api}{path}", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ci-suite-reuse"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def find_record(repo: str, repo_id: int, name: str) -> dict | None:
    q = urllib.parse.urlencode({"name": name, "per_page": 10})
    for a in _api(f"/repos/{repo}/actions/artifacts?{q}").get("artifacts", []):
        run = a.get("workflow_run") or {}
        if not a.get("expired") and run.get("repository_id") == repo_id and run.get("head_repository_id") == repo_id:
            return a
    return None


def decide(lookup, stable: str | None, root: Path = ROOT, rev: str = "HEAD") -> dict[str, dict]:
    """{suite: {run: bool, fp: str, why: str, reused_from: run id or ''}}. Fails open per suite."""
    out = {}
    for name, decl in load_suites(root).items():
        try:
            fp = fingerprint(name, root, rev)
        except Exception as e:  # noqa: BLE001 - fail open
            out[name] = {"run": True, "fp": "", "why": f"no fingerprint ({e})", "reused_from": ""}
            continue
        try:
            tag = toolchain_tag(decl.get("toolchain", "rust"), stable)
            rec = lookup(record_name(name, fp, tag))
        except Exception as e:  # noqa: BLE001 - fail open
            out[name] = {"run": True, "fp": fp, "why": f"no record lookup ({e})", "reused_from": ""}
            continue
        if rec:
            rid = str((rec.get("workflow_run") or {}).get("id", ""))
            out[name] = {"run": False, "fp": fp, "why": f"reused from run {rid}: passed on fingerprint {fp[:16]} with {tag}", "reused_from": rid}
        else:
            out[name] = {"run": True, "fp": fp, "why": f"no passing record for fingerprint {fp[:16]} with {tag}", "reused_from": ""}
    return out


# The changes.yml outputs each suite decides ('false' only on reuse).
OUTPUTS = {
    "test-crates-peerloop": "peerloop",
    "test-crates-rest": "crates_rest",
    "test-windows-crates": "windows_crates",
    "test-l3": "l3",
    "peerloop-mesh": "peerloop_mesh",
}


def cmd_decide() -> int:
    lines = []
    fps = {}
    try:
        st = self_test(quiet=True)
    except Exception as e:  # noqa: BLE001
        st = 1
        print(f"suite reuse self-test raised {e!r}")
    if st != 0:
        print("::warning::suite reuse self-test failed: every suite runs")
        decided = None
    else:
        try:
            stable = current_stable()
        except Exception as e:  # noqa: BLE001
            print(f"cannot read the current stable rustc ({e!r}): rust suites run")
            stable = None
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        try:
            ev = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
            repo_id = int(ev["repository"]["id"])
            pr = ev.get("pull_request")
            fork = bool(pr) and (pr.get("head", {}).get("repo") or {}).get("id") != repo_id
        except Exception as e:  # noqa: BLE001
            print(f"no event payload ({e!r}): every suite runs")
            repo_id, fork = None, True
        event = os.environ.get("GITHUB_EVENT_NAME", "")
        # main's own push and schedule runs never reuse: they are the full
        # record of main. Forks never reuse (nor write records).
        if fork or repo_id is None or (event in ("push", "schedule") and os.environ.get("GITHUB_REF") == "refs/heads/main"):
            lookup = lambda _n: None  # noqa: E731
            if not fork and repo_id is not None:
                print("main push/schedule: no reuse, every suite runs")
        else:
            lookup = lambda n: find_record(repo, repo_id, n)  # noqa: E731
        decided = decide(lookup, stable)
    summary = []
    for suite, out_name in OUTPUTS.items():
        d = (decided or {}).get(suite) or {"run": True, "fp": "", "why": "undecided", "reused_from": ""}
        lines.append(f"{out_name}={'true' if d['run'] else 'false'}")
        fps[suite] = d["fp"] if d["run"] else ""
        print(f"{suite} ({out_name}): {'RUN' if d['run'] else 'SKIP'}: {d['why']}")
        if not d["run"]:
            summary.append(f"- {suite}: {d['why']}")
    for suite, d in (decided or {}).items():
        if suite not in OUTPUTS:
            fps[suite] = d["fp"] if d["run"] else ""
            print(f"{suite}: {'RUN' if d['run'] else 'SKIP'}: {d['why']}")
    lines.append("fingerprints=" + json.dumps(fps, separators=(",", ":")))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("".join(x + "\n" for x in lines))
    if summary and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("Suites reused (same inputs already passed):\n" + "\n".join(summary) + "\n")
    return 0


def cmd_decide_one(suite: str) -> int:
    """In-job form for a workflow without a changes job: writes reused_from=
    (empty: run the suite) and fingerprints= to $GITHUB_OUTPUT."""
    reused, fp = "", ""
    try:
        if self_test(quiet=True) != 0:
            raise RuntimeError("self-test failed")
        decl = load_suites()[suite]
        stable = current_stable() if decl.get("toolchain", "rust") != "none" else None
        ev = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
        repo_id = int(ev["repository"]["id"])
        pr = ev.get("pull_request")
        fork = bool(pr) and (pr.get("head", {}).get("repo") or {}).get("id") != repo_id
        main_full = os.environ.get("GITHUB_EVENT_NAME") in ("push", "schedule") and os.environ.get("GITHUB_REF") == "refs/heads/main"
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        lookup = (lambda _n: None) if (fork or main_full) else (lambda n: find_record(repo, repo_id, n))
        d = decide(lookup, stable)[suite]
        print(f"{suite}: {'RUN' if d['run'] else 'SKIP'}: {d['why']}")
        fp = d["fp"]
        if not d["run"]:
            reused = d["reused_from"]
            if os.environ.get("GITHUB_STEP_SUMMARY"):
                with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                    f.write(f"{suite}: {d['why']}\n")
    except Exception as e:  # noqa: BLE001 - fail open
        print(f"{suite}: RUN: could not decide reuse ({e!r})")
        reused = ""
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"reused_from={reused}\nfingerprints={json.dumps({suite: fp if not reused else ''}, separators=(',', ':'))}\n")
    return 0


def self_test(quiet: bool = False) -> int:
    """A change in a suite's input forces it to run; a change outside does not."""
    import shutil
    import tempfile

    def log(*a):
        if not quiet:
            print(*a)

    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / ".github" / "workflows").mkdir(parents=True)
        (r / "scripts").mkdir()
        for s in ("ci_suite_reuse.py", "ci_impact.py"):
            shutil.copy(ROOT / "scripts" / s, r / "scripts" / s)
        (r / "crates" / "a" / "src").mkdir(parents=True)
        (r / "crates" / "b" / "src").mkdir(parents=True)
        (r / "crates" / "a" / "Cargo.toml").write_text('[package]\nname="a"\n[dependencies]\nb = { path = "../b" }\n')
        (r / "crates" / "b" / "Cargo.toml").write_text('[package]\nname="b"\n')
        (r / "crates" / "a" / "src" / "lib.rs").write_text("pub fn a() {}\n")
        (r / "crates" / "b" / "src" / "lib.rs").write_text("pub fn b() {}\n")
        (r / "other.txt").write_text("x\n")
        (r / "Cargo.lock").write_text("lock\n")
        (r / ".github" / "workflows" / "t.yml").write_text("on: push\n")
        (r / ".github" / "workflows" / "u.yml").write_text("on: push\n")
        (r / SUITES_FILE).write_text(json.dumps({"suites": {
            "s": {"crates": ["crates/a"], "paths": [".github/workflows/t.yml"], "toolchain": "rust"},
            "p": {"crates": [], "paths": ["other.txt"], "toolchain": "none"}}}))
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}

        def commit(msg):
            subprocess.run(["git", "-C", t, "add", "-A"], check=True, env=env)
            subprocess.run(["git", "-C", t, "commit", "-qm", msg], check=True, env=env)

        subprocess.run(["git", "-C", t, "init", "-q"], check=True, env=env)
        commit("base")
        records: set[str] = set()

        def lookup(n):
            return {"workflow_run": {"id": 1}} if n in records else None

        d = decide(lookup, "1.90.0", r)
        assert d["s"]["run"] and d["p"]["run"], "no record: must run"
        records.add(record_name("s", d["s"]["fp"], "rustc-1.90.0"))
        records.add(record_name("p", d["p"]["fp"], "none"))
        d = decide(lookup, "1.90.0", r)
        assert not d["s"]["run"] and not d["p"]["run"], "same inputs, passing record: reuse"
        assert decide(lookup, "1.91.0", r)["s"]["run"], "a new stable rustc must run a rust suite"
        assert not decide(lookup, None, r)["p"]["run"], "a toolchain-free suite needs no rustc"
        assert decide(lookup, None, r)["s"]["run"], "an unknown rustc must run a rust suite"
        # Every kind of input change forces a run.
        cases = [
            ("crates/a/src/lib.rs", "pub fn a() { let _ = 1; }\n", "s"),     # the crate itself
            ("crates/b/src/lib.rs", "pub fn b() { let _ = 2; }\n", "s"),     # a path dependency
            (".github/workflows/t.yml", "on: [push]\n", "s"),                # the suite's workflow
            ("Cargo.lock", "lock2\n", "s"),                                  # the lockfile
            ("other.txt", "y\n", "p"),                                       # a declared path
            ("scripts/ci_suite_reuse.py", None, "s"),                        # the reuse logic
        ]
        for path, text, suite in cases:
            before = (r / path).read_bytes()
            if text is None:
                (r / path).write_bytes(before + b"\n# changed\n")
            else:
                (r / path).write_text(text)
            commit(f"change {path}")
            d = decide(lookup, "1.90.0", r)
            assert d[suite]["run"], f"a change in {path} must force {suite} to run"
            log(f"ok: a change in {path} forces {suite} to run")
            (r / path).write_bytes(before)
            commit(f"revert {path}")
            assert not decide(lookup, "1.90.0", r)[suite]["run"], f"reverting {path} restores the passing fingerprint"
        # A change outside the inputs does not.
        (r / ".github" / "workflows" / "u.yml").write_text("on: [push]\n")
        commit("outside")
        d = decide(lookup, "1.90.0", r)
        assert not d["s"]["run"], "a change outside the inputs keeps the record"
        # An open crate never reuses.
        (r / "crates" / "a" / "src" / "lib.rs").write_text('pub fn a() { let _ = env!("CARGO_MANIFEST_DIR"); }\n')
        commit("open")
        assert decide(lambda n: {"workflow_run": {"id": 1}}, "1.90.0", r)["s"]["run"], "an open crate must run"
        assert rustc_version_of("rustc 1.92.0 (ded5c06cf 2025-12-08)") == "1.92.0"
        assert rustc_version_of("nonsense") is None
    log("ci_suite_reuse self-test: ok")
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "decide":
        return cmd_decide()
    if argv[0] == "decide-one":
        return cmd_decide_one(argv[1])
    if argv[0] == "fingerprint":
        print(fingerprint(argv[1]))
        return 0
    if argv[0] == "record-name":
        decl = load_suites()[argv[1]]
        rv = None
        if decl.get("toolchain", "rust") != "none":
            v = os.environ.get("RUSTC_V") or subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout
            rv = rustc_version_of(v)
        print(record_name(argv[1], argv[2], toolchain_tag(decl.get("toolchain", "rust"), rv)))
        return 0
    if argv[0] == "self-test":
        return self_test()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
