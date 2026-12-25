#!/usr/bin/env python3
"""Enforce the CI path policy: a browser-only change never runs the Rust jobs,
a CLI change always does, and no required check is left pending.

Run with no arguments to check .github/workflows; `--self-test` checks the
checker and the classifier in scripts/ci_changes.py against fixed examples.

Policy:
  (a) Every job that runs cargo or rustup, in a workflow that a browser-only
      change would start, is gated by the shared `changes` job in the fail-open
      shape (`!cancelled()` and `needs.changes.outputs.rust != 'false'`), or is
      dispatch-only. A workflow whose trigger path filter already excludes a
      browser-only change needs no gate. The browser gates' known-device job
      is the exception: it builds the CLI it tests against from the same
      commit as the browser, so it must run on a browser-only change too.
  (b) A workflow that provides a required check has no trigger path filter (a
      workflow that never starts leaves its required check pending forever),
      and a required check that comes from a matrix job is gated per STEP: a
      matrix job skipped at job level reports one check under its literal,
      unexpanded name, so the required names would never report.
  (c) browser-gates.yml still runs for frontend changes and not for CLI-only
      ones; pake-wasm.yml still runs for the browser's copy of the handshake
      and for every crate the module compiles (pake_module_crates).
  (d) No required check carries a draft-fail guard step under its own name:
      every required job except "not a draft" skips on drafts at job level,
      and only "not a draft" fails on drafts. A same-named guard run can
      start after the real ready run and shadow its result.
  (f) No registry publish job (npm/cargo publish and the like) starts on a
      push of a tag that cli-release.yml builds a release for. The npm
      package downloads that release's binaries, which exist only once
      cli-release has finished, so an npm publish job runs only on a
      workflow_run of cli-release with conclusion success (or a manual
      dispatch); see publish-registries.yml.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
sys.path.insert(0, str(ROOT / "scripts"))
from ci_changes import is_browser_only, needs_core_web, needs_rust  # noqa: E402

# Branch protection on main (gh api repos/Abdk4Moura/tunlion/branches/main/protection).
# Keep in sync when protection changes; a name here with no job behind it fails.
REQUIRED_CHECKS = [
    "not a draft",
    "cargo test (linux)",
    "cargo test (windows)",
    "build (x86_64-unknown-linux-musl)",
    "build (aarch64-apple-darwin)",
    "build (x86_64-pc-windows-msvc)",
    "establishment-proof",
]

BROWSER_DIFF = ["frontend/src/ui/Tunlion.jsx", "frontend/src/lib/wire.js", "docs/design-ux-from-jobs.md"]
CLI_DIFF = ["cli/src/main.rs"]
PAKE_DIFF = ["frontend/src/pake/filament_pake_bg.wasm"]


def pake_module_crates(root: Path = ROOT) -> list[str]:
    """The crate directories the browser PAKE module compiles: pake/ and its
    path dependencies, transitively, for every target (the wasm32-only ones
    included), never dev-dependencies. A change under any of them changes the
    module, so pake-wasm.yml must run for it."""
    import tomllib

    seen: list[str] = []
    todo = ["pake"]
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.append(rel)
        doc = tomllib.loads((root / rel / "Cargo.toml").read_text())
        tables = [doc.get("dependencies", {})]
        tables += [t.get("dependencies", {}) for t in doc.get("target", {}).values()]
        for deps in tables:
            for spec in deps.values():
                if isinstance(spec, dict) and "path" in spec:
                    dep = (root / rel / spec["path"]).resolve().relative_to(root.resolve())
                    todo.append(dep.as_posix())
    return sorted(seen)

GATE_OUTPUT = "needs.changes.outputs.rust != 'false'"
RUST_STEP = re.compile(r"(^|[\s;|&(])(cargo|rustup)\s")


def _glob_re(pat: str) -> re.Pattern:
    out, i = "", 0
    while i < len(pat):
        if pat.startswith("**", i):
            out += ".*"
            i += 2
            if i < len(pat) and pat[i] == "/":
                i += 1
        elif pat[i] == "*":
            out += "[^/]*"
            i += 1
        elif pat[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pat[i])
            i += 1
    return re.compile(out + r"\Z")


def _match(pat: str, path: str) -> bool:
    return bool(_glob_re(pat).match(path))


def triggers(on, event: str, diff: list[str]) -> bool:
    """Would a `push` (to a branch) or `pull_request` with `diff` start this workflow?"""
    if isinstance(on, str):
        on = {on: None}
    elif isinstance(on, list):
        on = {e: None for e in on}
    if event not in on:
        return False
    cfg = on[event] or {}
    if event == "push" and "tags" in cfg and "branches" not in cfg:
        return False  # tag pushes only: not a code change
    if "paths" in cfg:
        return any(_match(p, f) for p in cfg["paths"] for f in diff)
    if "paths-ignore" in cfg:
        return not all(any(_match(p, f) for p in cfg["paths-ignore"]) for f in diff)
    return True


def _on(doc: dict):
    # PyYAML reads the bare key `on` as boolean True.
    return doc.get("on", doc.get(True))


def _is_rust_job(job: dict) -> bool:
    for st in job.get("steps") or []:
        if RUST_STEP.search(str(st.get("run", ""))) or "rust-toolchain" in str(st.get("uses", "")):
            return True
    return False


def _needs(job: dict) -> list[str]:
    n = job.get("needs") or []
    return [n] if isinstance(n, str) else list(n)


def _job_gated(job: dict) -> bool:
    cond = str(job.get("if", ""))
    return "changes" in _needs(job) and "!cancelled()" in cond and GATE_OUTPUT in cond


def _steps_gated(job: dict) -> bool:
    if "changes" not in _needs(job) or "!cancelled()" not in str(job.get("if", "")):
        return False
    for st in job.get("steps") or []:
        cond = str(st.get("if", ""))
        if "needs.changes.outputs.rust == 'false'" in cond:
            continue  # the "skipped" note step
        if GATE_OUTPUT not in cond:
            return False
    return True


def _dispatch_only(job: dict) -> bool:
    return str(job.get("if", "")).strip() in (
        "github.event_name == 'workflow_dispatch'",
        "${{ github.event_name == 'workflow_dispatch' }}",
    )


# A step that publishes to a package registry. A release-asset consumer among
# them (npm: postinstall downloads the GitHub release) must wait for the release.
REGISTRY_PUBLISH = re.compile(r"\b(?:npm|pnpm|yarn)\s+publish\b|\bcargo\s+publish\b|\btwine\s+upload\b|\bgem\s+push\b")
ASSET_CONSUMER_PUBLISH = re.compile(r"\b(?:npm|pnpm|yarn)\s+publish\b")
RELEASE_WORKFLOW = "cli-release.yml"


def _publishes(job: dict, pattern: re.Pattern = REGISTRY_PUBLISH) -> bool:
    return any(pattern.search(str(st.get("run", ""))) for st in job.get("steps") or [] if isinstance(st, dict))


def _starts_on_tag(on, tag: str) -> bool:
    """Would pushing `tag` start a workflow with this `on`?"""
    if isinstance(on, str):
        on = {on: None}
    elif isinstance(on, list):
        on = {e: None for e in on}
    if not isinstance(on, dict) or "push" not in on:
        return False
    cfg = on["push"] or {}
    if "tags" in cfg:
        return any(_match(p, tag) for p in cfg["tags"] or [])
    if "tags-ignore" in cfg:
        return not any(_match(p, tag) for p in cfg["tags-ignore"] or [])
    # A branch filter alone never matches a tag push; no filter matches every tag.
    return not ("branches" in cfg or "branches-ignore" in cfg)


def _release_tags(workflows: dict[str, dict]) -> list[str]:
    """A sample tag for each tag pattern cli-release.yml builds a release for."""
    on = _on(workflows.get(RELEASE_WORKFLOW) or {}) or {}
    push = on.get("push") if isinstance(on, dict) else None
    pats = (push or {}).get("tags") or [] if isinstance(push, dict) else []
    return [p.replace("**", "*").replace("*", "0.0.0") for p in pats]


def check_release_order(workflows: dict[str, dict]) -> list[str]:
    """(f) Registry publishes never race the release they depend on."""
    errors: list[str] = []
    tags = _release_tags(workflows)
    if not tags:
        errors.append(f"{RELEASE_WORKFLOW} has no push tag trigger to order registry publishes after")
    for fname, doc in sorted(workflows.items()):
        if fname == RELEASE_WORKFLOW:
            continue
        on = _on(doc) or {}
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict) or not _publishes(job):
                continue
            for tag in tags:
                if _starts_on_tag(on, tag):
                    errors.append(
                        f"{fname}:{jid}: publishes to a registry and starts on the release tag push ({tag}), "
                        f"in parallel with {RELEASE_WORKFLOW}; trigger it on workflow_run of cli-release instead"
                    )
            if not _publishes(job, ASSET_CONSUMER_PUBLISH):
                continue
            run = on.get("workflow_run") if isinstance(on, dict) else None
            chained = isinstance(run, dict) and "cli-release" in (run.get("workflows") or [])
            cond = str(job.get("if", ""))
            if not chained or "workflow_run.conclusion == 'success'" not in cond:
                errors.append(
                    f"{fname}:{jid}: npm publish must run only after a successful cli-release "
                    "(workflow_run on cli-release, job `if` on workflow_run.conclusion == 'success')"
                )
    return errors


def _name_re(name: str) -> re.Pattern:
    parts = re.split(r"\$\{\{[^}]*\}\}", name)
    return re.compile(".+?".join(re.escape(p) for p in parts) + r"\Z")


def check(workflows: dict[str, dict]) -> list[str]:
    errors: list[str] = []
    found_required = {c: False for c in REQUIRED_CHECKS}
    for fname, doc in sorted(workflows.items()):
        on = _on(doc) or {}
        jobs = doc.get("jobs") or {}
        # (d) A draft-guard run must never cancel the ready-for-review run:
        # when a PR is marked ready in the same second as a push, both runs
        # start in one concurrency group and cancel-in-progress kills the
        # ready one, leaving no full run. The group must therefore separate
        # draft runs (keyed on pull_request.draft) from live runs.
        conc = doc.get("concurrency")
        if isinstance(on, dict) and "pull_request" in on and isinstance(conc, dict):
            cancel = conc.get("cancel-in-progress", False)
            if cancel not in (False, "false") and "pull_request.draft" not in str(conc.get("group", "")):
                errors.append(
                    f"{fname}: concurrency group does not separate draft from ready runs; "
                    "a draft-guard run can cancel the ready-for-review run "
                    "(key the group on pull_request.draft)"
                )
        # (e) A path-filtered pull_request workflow must also run on main:
        # on push to main or on a schedule. Without either, a regression
        # merged to main is never exercised there (turn-stream.yml ran on
        # PRs only, and main never ran it at all).
        pr_cfg = on.get("pull_request") if isinstance(on, dict) else None
        if isinstance(pr_cfg, dict) and "paths" in pr_cfg:
            push_cfg = on.get("push") if isinstance(on, dict) else None
            branches = (push_cfg or {}).get("branches") or [] if isinstance(push_cfg, dict) else []
            if "main" not in branches and "schedule" not in on:
                errors.append(
                    f"{fname}: pull_request is path-filtered but the workflow never runs on main "
                    "(add a push trigger for main or a schedule)"
                )
        browser_starts = [e for e in ("push", "pull_request") if triggers(on, e, BROWSER_DIFF)]
        for jid, job in jobs.items():
            if not isinstance(job, dict) or "uses" in job:
                continue
            name = str(job.get("name", jid))
            required = [c for c in REQUIRED_CHECKS if _name_re(name).match(c)]
            for c in required:
                found_required[c] = True
            if required:
                for e in ("push", "pull_request"):
                    cfg = on.get(e) if isinstance(on, dict) else None
                    if isinstance(cfg, dict) and ("paths" in cfg or "paths-ignore" in cfg):
                        errors.append(f"{fname}:{jid}: provides required check(s) {required} but its {e} trigger has a path filter (the check would stay pending)")
                if _is_rust_job(job) and "matrix" in (job.get("strategy") or {}) and not _steps_gated(job) and browser_starts:
                    errors.append(f"{fname}:{jid}: required matrix job must be gated per step, not per job (a job-level skip reports the unexpanded name)")
                if isinstance(on, dict) and "pull_request" in on:
                    # A step fails on drafts when its condition selects a
                    # draft positively (not negated): `!...draft` steps are
                    # skip-on-draft steps, not guards.
                    def _on_draft(cond: str) -> bool:
                        return bool(re.search(r"(?<!\!)github\.event\.pull_request\.draft", cond))
                    if required == ["not a draft"]:
                        if not any(_on_draft(str(st.get("if", ""))) for st in job.get("steps") or []):
                            errors.append(f"{fname}:{jid}: the not-a-draft check must fail on drafts (a step gated on pull_request.draft)")
                    else:
                        if "!github.event.pull_request.draft" not in str(job.get("if", "")):
                            errors.append(f"{fname}:{jid}: required check(s) {required} must skip on drafts at job level (only not-a-draft may fail on drafts)")
                        for st in job.get("steps") or []:
                            if _on_draft(str(st.get("if", ""))):
                                errors.append(f"{fname}:{jid}: draft-guard step under required check name(s) {required} (a stale guard run can shadow the real result; let the job skip and not-a-draft fail instead)")
            if not _is_rust_job(job) or not browser_starts:
                continue
            if (fname, jid) == ("browser-gates.yml", "known-device"):
                continue
            if _dispatch_only(job) or _job_gated(job) or _steps_gated(job):
                continue
            errors.append(
                f"{fname}:{jid}: runs cargo/rustup and starts on a browser-only {'/'.join(browser_starts)}, "
                f"but is not gated by `needs: changes` with `if: ${{{{ !cancelled() && {GATE_OUTPUT} }}}}`"
            )
    for c, ok in found_required.items():
        if not ok:
            errors.append(f"required check {c!r} has no job behind it")
    if "changes.yml" not in workflows:
        errors.append("changes.yml (the shared change detection) is missing")
    bg, pw = workflows.get("browser-gates.yml"), workflows.get("pake-wasm.yml")
    if bg is None or not triggers(_on(bg), "pull_request", BROWSER_DIFF[:1]):
        errors.append("browser-gates.yml no longer runs for a frontend change")
    elif triggers(_on(bg), "pull_request", CLI_DIFF):
        errors.append("browser-gates.yml runs for a CLI-only change")
    if pw is None or not triggers(_on(pw), "pull_request", PAKE_DIFF):
        errors.append("pake-wasm.yml no longer runs for the browser handshake")
    for crate in pake_module_crates():
        if pw is not None and not triggers(_on(pw), "pull_request", [f"{crate}/src/lib.rs"]):
            errors.append(f"pake-wasm.yml does not run for {crate}/, a crate the browser PAKE module compiles")
    errors += check_release_order(workflows)
    return errors


def load() -> dict[str, dict]:
    return {p.name: yaml.safe_load(p.read_text()) for p in sorted(WORKFLOWS.glob("*.yml"))}


def self_test() -> int:
    fails = []

    def expect(cond, what):
        if not cond:
            fails.append(what)

    # Classifier.
    expect(needs_rust(BROWSER_DIFF) == (False, needs_rust(BROWSER_DIFF)[1]), "frontend+docs diff must skip Rust")
    expect(needs_rust(["frontend/src/App.jsx", "README.md"])[0] is False, "frontend + root README must skip Rust")
    expect(needs_rust(CLI_DIFF)[0] is True, "a CLI diff must run Rust")
    expect(needs_rust(PAKE_DIFF)[0] is True, "the browser's wasm handshake must run Rust")
    expect(needs_rust(["cli/skills/tunlion/SKILL.md"])[0] is True, "markdown compiled into the CLI must run Rust")
    expect(needs_rust([".github/workflows/browser-gates.yml"])[0] is True, "a workflow change must run everything")
    expect(needs_rust(["frontend/src/App.jsx", "Cargo.lock"])[0] is True, "a mixed diff must run Rust")
    expect(needs_rust([])[0] is True, "an empty or unknown diff must run Rust (fail open)")
    expect(needs_core_web(["frontend/src/ui/Tunlion.jsx"])[0] is True, "frontend UI change must run core-web")
    expect(needs_core_web(["docs/design-ux-from-jobs.md"])[0] is False, "docs-only diff must skip core-web")
    expect(needs_core_web(["README.md"])[0] is False, "root README-only diff must skip core-web")
    expect(needs_core_web([])[0] is True, "an empty diff must run core-web (fail open)")
    expect(is_browser_only("frontend/package.json"), "frontend deps are browser-only")
    expect(not is_browser_only("scripts/ci_changes.py"), "scripts are not browser-only")
    expect(not is_browser_only(".github/CODEOWNERS.md"), "markdown under .github/ is not docs-only")
    expect(not is_browser_only("./.github/x.md"), "a leading ./ is stripped, not the dot of .github")
    expect(is_browser_only("./docs/x.md"), "a leading ./ is stripped before classifying")

    # Per-crate impact (scripts/ci_impact.py): skips only what provably cannot
    # be reached, runs everything on any doubt.
    from ci_impact import shards
    from check_crate_test_loop import loop_crates

    loop = loop_crates(ROOT)

    def run(diff):
        return {k: v[0] for k, v in shards(diff, loop).items()}

    every = {"peerloop": True, "crates_rest": True, "windows_crates": True}
    expect(run(None) == every, "unknown paths run every shard")
    expect(run([]) == every, "an empty diff runs every shard")
    expect(run(["Cargo.lock"]) == every, "Cargo.lock runs every shard")
    expect(run(["Cargo.toml"]) == every, "the root manifest (profiles) runs every shard")
    expect(run(["cli/src/main.rs", ".github/workflows/test.yml"]) == every, "a workflow change runs every shard")
    expect(run(["crates/no-such-crate/src/lib.rs"]) == every, "a path under an unknown crate runs every shard")
    expect(run(["crates/filament-pair/src/lib.rs"]) == every, "a crate every shard depends on runs every shard")
    # The lifecycle guard test in peerloop (drop_link_stays_inside_the_link_
    # manager) source-scans cli/src, so CLI files are peerloop inputs; the
    # rest shard reaches them through its peerloop dependency. A CLI-only
    # change therefore runs every shard - the shards that cover it.
    expect(run(["cli/src/main.rs"]) == every,
           "a CLI-only change runs every shard (peerloop guard scans cli/src)")
    expect(run(["cli/src/cli_def.rs"])["peerloop"] is True,
           "peerloop's include_str! of cli/src/cli_def.rs makes that file a peerloop input")
    expect(run(["crates/tunlion-core/src/lib.rs"]) == {"peerloop": False, "crates_rest": True, "windows_crates": False},
           "a tunlion-core change runs only the shard that tests it")
    expect(run(["crates/filament-peerloop/src/lib.rs"])["crates_rest"] is True,
           "tunlion-core depends on peerloop, so a peerloop change runs the rest shard too")

    from ci_impact import OPEN_PATTERNS

    def opens(line):
        return any(p.search(line) for p in OPEN_PATTERNS)

    for line in ('let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("x");', 'let up = dir.join("..");',
                 'for d in here.ancestors() {', 'let r = std::env::current_exe().unwrap().parent().unwrap();',
                 'let cwd = std::env::current_dir()?;', 'include_str!(concat!(env!("SRC"), "/x"))',
                 'include!(some_macro!())'):
        expect(opens(line), f"an escape the scanner must treat as open: {line}")
    for line in ('let exe = std::env::current_exe()?;', 'cmd.current_dir(&home);',
                 'include_str!("../tests/x.txt")', 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));'):
        expect(not opens(line), f"not an escape: {line}")

    # Checker, on the real workflows.
    real = load()
    errs = check(real)
    expect(not errs, "the real workflows pass: " + "; ".join(errs))

    # Checker, on a deliberately broken copy: an ungated cargo job must be caught.
    import copy

    broken = copy.deepcopy(real)
    broken["test.yml"]["jobs"]["test"].pop("if", None)
    expect(any("test.yml:test" in e for e in check(broken)), "an ungated cargo job is reported")
    broken = copy.deepcopy(real)
    _on(broken["test.yml"])["pull_request"] = {"paths": ["cli/**"]}
    expect(any("path filter" in e for e in check(broken)), "a path filter on a required check is reported")
    broken = copy.deepcopy(real)
    broken["test.yml"]["jobs"]["cross-build"]["if"] = "${{ !cancelled() && " + GATE_OUTPUT + " }}"
    for st in broken["test.yml"]["jobs"]["cross-build"]["steps"]:
        st.pop("if", None)
    expect(any("per step" in e for e in check(broken)), "a job-level gate on a required matrix job is reported")
    broken = copy.deepcopy(real)
    _on(broken["browser-gates.yml"])["pull_request"] = {"paths": ["cli/**"]}
    expect(any("browser-gates" in e for e in check(broken)), "browser-gates losing its frontend trigger is reported")
    broken = copy.deepcopy(real)
    broken["browser-gates.yml"]["jobs"]["extra-build"] = {"steps": [{"run": "cargo build --locked"}]}
    expect(any("browser-gates.yml:extra-build" in e for e in check(broken)),
           "only the known-device browser gate may build the CLI on a browser-only change")
    broken = copy.deepcopy(real)
    broken["gates-core.yml"]["concurrency"]["group"] = "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
    expect(any("draft" in e for e in check(broken)), "a concurrency group that cannot separate draft from ready runs is reported")
    broken = copy.deepcopy(real)
    _on(broken["turn-stream.yml"]).pop("push", None)
    expect(any("never runs on main" in e for e in check(broken)), "a path-filtered workflow with no main trigger is reported")
    broken = copy.deepcopy(real)
    _on(broken["turn-stream.yml"]).pop("push", None)
    _on(broken["turn-stream.yml"])["schedule"] = [{"cron": "23 */2 * * *"}]
    expect(not any("never runs on main" in e for e in check(broken)), "a schedule alone satisfies the runs-on-main rule")
    broken = copy.deepcopy(real)
    broken["test.yml"]["jobs"]["test-linux"]["steps"].insert(
        0, {"name": "Draft guard", "if": "${{ github.event.pull_request.draft }}", "run": "exit 1"})
    expect(any("test-linux" in e and "draft-guard step" in e for e in check(broken)),
           "a draft-fail step under a required check name is reported")
    broken = copy.deepcopy(real)
    broken["proof.yml"]["jobs"]["establishment-proof"].pop("if", None)
    expect(any("establishment-proof" in e and "skip on drafts" in e for e in check(broken)),
           "a required job that does not skip on drafts is reported")
    broken = copy.deepcopy(real)
    broken["test.yml"]["jobs"].pop("not-a-draft", None)
    expect(any("not a draft" in e and "no job behind it" in e for e in check(broken)),
           "a missing not-a-draft check is reported")
    # Dedupe intact: two ready runs of one PR render the same group (the
    # draft discriminator is the only variable part), so a newer ready push
    # still cancels the older ready run.
    grp = str(broken["gates-core.yml"]["concurrency"]["group"])
    expect("pull_request.draft" in grp and grp.count("pull_request.draft") == 1,
           "the gates-core group separates only on draft, so ready runs dedupe against each other")

    # (f) Release order: npm must not publish on the tag push that starts
    # cli-release, only after cli-release succeeded for it.
    broken = copy.deepcopy(real)
    _on(broken["publish-registries.yml"])["push"]["tags"].insert(0, "cli-v*")
    expect(any("publish-registries.yml:npm" in e and "release tag push" in e for e in check(broken)),
           "an npm publish job that starts on the cli-v* tag push is reported")
    broken = copy.deepcopy(real)
    _on(broken["publish-registries.yml"])["push"] = None
    expect(any("publish-registries.yml" in e and "release tag push" in e for e in check(broken)),
           "a bare push trigger (every tag) on a publish workflow is reported")
    broken = copy.deepcopy(real)
    _on(broken["publish-registries.yml"]).pop("workflow_run", None)
    expect(any("publish-registries.yml:npm" in e and "successful cli-release" in e for e in check(broken)),
           "an npm publish job not chained on cli-release is reported")
    broken = copy.deepcopy(real)
    broken["publish-registries.yml"]["jobs"]["npm"]["if"] = "${{ github.event_name == 'workflow_run' }}"
    expect(any("publish-registries.yml:npm" in e and "successful cli-release" in e for e in check(broken)),
           "an npm publish job that runs after a failed cli-release is reported")
    broken = copy.deepcopy(real)
    broken["pkg-publish.yml"]["jobs"]["extra"] = {"steps": [{"run": "cargo publish"}]}
    expect(not any("pkg-publish.yml:extra" in e and "release tag push" in e for e in check(broken)),
           "a publish job chained on workflow_run (no tag push) is allowed")
    broken = copy.deepcopy(real)
    _on(broken["pkg-publish.yml"])["push"] = {"branches": ["main"]}
    broken["pkg-publish.yml"]["jobs"]["extra"] = {"steps": [{"run": "cargo publish"}]}
    expect(not any("pkg-publish.yml:extra" in e and "release tag push" in e for e in check(broken)),
           "a branch-only push trigger never starts on a tag push")
    expect(_starts_on_tag({"push": {"tags": ["filament-cap-v*"]}}, "cli-v0.0.0") is False,
           "a library tag pattern does not match a cli tag")

    for f in fails:
        print(f"FAIL: {f}")
    print(f"self-test: {'ok' if not fails else f'{len(fails)} failed'}")
    return 1 if fails else 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    errors = check(load())
    for e in errors:
        print(f"::error::{e}")
    print(f"CI path policy: {'ok' if not errors else f'{len(errors)} violation(s)'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
