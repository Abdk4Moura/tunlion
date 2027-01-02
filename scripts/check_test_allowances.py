#!/usr/bin/env python3
"""Reject new test allowances unless they name an open root issue.

An allowance makes a test tolerate the behaviour it should catch: a retry, a
sleep used as readiness, a tolerant assertion, an ignored test, a raised CI
timeout, or a rerun-on-fail. Root fixes remove the allowance instead (see
docs/contributing/testing/test-allowances.md for the inventory).

Modes:
  --diff BASE   inspect lines added by `git diff BASE...HEAD` in test surface
                paths (cli/tests, crate tests, workflows). A finding is
                exempt only when an `allowance: #NNNN` marker sits on the
                line or within the three lines above it, and that issue is
                open. A marker whose issue is closed fails.
                The per-file count of unmarked sleeps may only go DOWN against the
                committed baseline (scripts/test-sleep-baseline.json), and so
                may the whole-tree total; a lower count must lower the baseline
                in the same commit (`--write-baseline`).
  --existing    list every unmarked sleep-as-readiness in the tree's test
                surface, per file, with the total (does not fail).
  --markers     scan the tree's test surface for every allowance marker and
                fail if any names a closed issue.

Issue state comes from the GitHub API when GITHUB_TOKEN is set (CI provides
it); the owner/repo comes from GITHUB_REPOSITORY or the origin remote.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MARKER = re.compile(r"allowance:\s*#(\d+)")
# A sleep whose subject IS time (a TTL lapsing, an idle hold) has no event to
# wait for: `allowance: time (reason)` on or within three lines above it.
TIME_MARKER = re.compile(r"allowance:\s*time\b")
BASELINE = ROOT / "scripts" / "test-sleep-baseline.json"
IGNORE_ATTR = re.compile(r"#\[\s*ignore\b")
SLEEP_CALL = re.compile(r"\bsleep\s*\(|thread::sleep|time\.sleep\(")
SHELL_SLEEP = re.compile(r"^\s*sleep\s+[\d.]")
SLACK_ASSIGN = re.compile(r"\bslack\s*=")
CONTINUE_ON_ERROR = re.compile(r"continue-on-error:\s*true")
RERUN_CMD = re.compile(r"run\s+rerun\b|rerun\s+--failed")
TIMEOUT_LINE = re.compile(r"timeout-minutes:\s*(\d+)")
RETRY_LOOP = re.compile(r"\bseq\s+\d+\b|\bwhile\b[^\n]*\battempts?\b")


def loop_head(body: str) -> str:
    """A retry loop's head: the line up to its first `do`, or the whole line.

    A removed line and an added line with the same head in the same file are
    one loop whose body changed, not a new retry: same bound, same pause.
    """
    text = body.strip()
    m = re.search(r";\s*do\b", text)
    return text[:m.end()] if m else text

RULES = [
    ("ignored-test", IGNORE_ATTR),
    ("sleep-as-readiness", SLEEP_CALL),
    ("sleep-as-readiness", SHELL_SLEEP),
    ("tolerant-assertion", SLACK_ASSIGN),
    ("rerun-on-fail", CONTINUE_ON_ERROR),
    ("rerun-on-fail", RERUN_CMD),
]


def is_test_path(path: str) -> bool:
    if path.startswith("cli/tests/") or path.startswith(".github/workflows/"):
        return True
    if "/tests/" in path:
        return True
    return path.endswith("_tests.rs")


def marker_near(lines: list[str], idx: int) -> int | None:
    for j in range(idx, max(-1, idx - 4), -1):
        m = MARKER.search(lines[j])
        if m:
            return int(m.group(1))
    return None


def scan_diff(diff_text: str) -> list[dict]:
    """Findings for added lines. Each finding carries its marker issue or None."""
    findings: list[dict] = []
    current_file = None
    new_lineno = 0
    window: list[str] = []  # recent new-side lines of this file, for markers
    # Timeouts are keyed by (file, job, step): a raised timeout is an
    # increase over the base value for the SAME job or step. A timeout on
    # a brand-new job or step has no base value and is not a raise. When
    # a diff hunk carries no job/step header for either side, both key to
    # (file, None, None), preserving the plain file-level comparison.
    removed_timeouts: dict[tuple[str, str | None, str | None], int] = {}
    added_timeouts: list[tuple[str, str | None, str | None, int, int, int | None]] = []
    in_jobs = False
    current_job: str | None = None
    current_step: str | None = None
    # Retry-loop heads removed per file: each excuses one added loop with
    # the same head (the loop stayed, its body changed).
    removed_loops: dict[tuple[str, str], int] = {}

    def track(body: str) -> None:
        nonlocal in_jobs, current_job, current_step
        if re.match(r"^jobs:\s*$", body):
            in_jobs, current_job, current_step = True, None, None
            return
        if in_jobs and body[:1] not in ("", " ", "\t"):
            in_jobs, current_job, current_step = False, None, None
            return
        if not in_jobs:
            return
        m = re.match(r"^  ([A-Za-z0-9_-]+):(?:\s|$)", body)
        if m:
            current_job, current_step = m.group(1), None
            return
        m = re.match(r"^ {6}- name:\s*(.+?)\s*$", body)
        if m:
            current_step = m.group(1)

    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
            window = []
            in_jobs, current_job, current_step = False, None, None
            continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            new_lineno = int(m.group(1)) if m else 0
            window = []
            current_step = None
            continue
        if current_file is None or raw.startswith(("---", "diff --git", "index ", "\\")):
            continue
        body = raw[1:]
        track(body)
        indent = len(body) - len(body.lstrip())
        step_key = current_step if indent >= 8 else None
        if raw.startswith("-"):
            if is_test_path(current_file) and RETRY_LOOP.search(body):
                key = (current_file, loop_head(body))
                removed_loops[key] = removed_loops.get(key, 0) + 1
            tm = TIMEOUT_LINE.search(body)
            if tm:
                key = (current_file, current_job, step_key)
                removed_timeouts[key] = max(
                    removed_timeouts.get(key, 0), int(tm.group(1)))
            continue
        is_add = raw.startswith("+")
        if is_test_path(current_file):
            window.append(body)
            if is_add:
                idx = len(window) - 1
                tm = TIMEOUT_LINE.search(body)
                if tm:
                    added_timeouts.append(
                        (current_file, current_job, step_key,
                         new_lineno, int(tm.group(1)), marker_near(window, idx)))
                kind = next((k for k, rx in RULES if rx.search(body)), None)
                if kind is None and RETRY_LOOP.search(body):
                    kind = "retry-loop"
                if kind == "sleep-as-readiness" and time_marked(window, idx):
                    kind = None
                if kind is not None:
                    findings.append({
                        "file": current_file, "line": new_lineno, "kind": kind,
                        "text": body.strip(), "issue": marker_near(window, idx),
                    })
            window = window[-4:]
        new_lineno += 1

    kept = []
    for f in findings:
        if f["kind"] == "retry-loop":
            key = (f["file"], loop_head(f["text"]))
            if removed_loops.get(key, 0) > 0:
                removed_loops[key] -= 1
                continue
        kept.append(f)
    findings[:] = kept

    for path, job, step, lineno, minutes, issue in added_timeouts:
        was = removed_timeouts.get((path, job, step))
        if was is not None and minutes > was:
            findings.append({
                "file": path, "line": lineno, "kind": "raised-timeout",
                "text": f"timeout-minutes: {minutes} (was {was})",
                "issue": issue,
            })
    return findings


def repo_slug() -> str:
    slug = os.environ.get("GITHUB_REPOSITORY", "")
    if slug:
        return slug
    try:
        url = subprocess.run(
            ["git", "remote", "get-url", "origin"], cwd=ROOT,
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"github\.com[:/](.+?)(?:\.git)?$", url)
    return m.group(1) if m else ""


def github_issue_state(number: int) -> str | None:
    slug = repo_slug()
    if not slug:
        return None
    req = urllib.request.Request(
        f"https://api.github.com/repos/{slug}/issues/{number}",
        headers={"Accept": "application/vnd.github+json"},
    )
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - fixed host
            import json
            return json.load(resp).get("state")
    except OSError:
        return None


def evaluate(findings: list[dict], state_of) -> list[str]:
    errors = []
    for f in findings:
        where = f"{f['file']}:{f['line']}"
        if f["issue"] is None:
            errors.append(f"{where}: new {f['kind']} without an allowance marker; "
                          f"add `allowance: #NNNN` naming the open root issue, or remove it")
            continue
        state = state_of(f["issue"])
        if state != "open":
            errors.append(f"{where}: allowance marker #{f['issue']} is {state or 'unverifiable'}; "
                          f"the root fix should have removed this {f['kind']}")
    return errors


def time_marked(lines: list[str], idx: int) -> bool:
    return any(TIME_MARKER.search(lines[j]) for j in range(idx, max(-1, idx - 4), -1))


def existing_findings(path: str, text: str) -> list[dict]:
    """Every sleep-as-readiness line in `text`, marked or not (comments skipped;
    a time-is-the-subject marker exempts)."""
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        if line.lstrip().startswith(("//", "#")) and not line.lstrip().startswith("#["):
            continue
        if time_marked(lines, i):
            continue
        if SLEEP_CALL.search(line) or SHELL_SLEEP.search(line):
            out.append({"file": path, "line": i + 1, "kind": "sleep-as-readiness",
                        "text": line.strip(), "issue": marker_near(lines, i)})
    return out


def errors_for_existing(findings: list[dict], state_of) -> list[str]:
    return evaluate(findings, state_of)


def tracked_test_files() -> list[str]:
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    return [p for p in files if is_test_path(p) and p != "scripts/check_test_allowances.py"
            and not p.startswith("scripts/test_")]


def scan_existing() -> list[dict]:
    out = []
    for path in tracked_test_files():
        try:
            text = (ROOT / path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        out += [f for f in existing_findings(path, text) if f["issue"] is None]
    return out


def baseline() -> dict:
    import json
    try:
        return json.loads(BASELINE.read_text())
    except (OSError, ValueError):
        return {"total": 0, "files": {}}


def current_counts() -> dict:
    files: dict[str, int] = {}
    for f in scan_existing():
        files[f["file"]] = files.get(f["file"], 0) + 1
    return {"total": sum(files.values()), "files": dict(sorted(files.items()))}


def ratchet_errors(base: str) -> list[str]:
    """Counts of unmarked sleeps may only go down: per touched file, and in total."""
    names = set(subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout.splitlines())
    was, now = baseline(), current_counts()
    errors = []
    for path in sorted(names):
        if now["files"].get(path, 0) > was["files"].get(path, 0):
            errors.append(f"{path}: {now['files'].get(path, 0)} unmarked sleeps, baseline {was['files'].get(path, 0)}: "
                          f"the count may only go down")
    if now["total"] > was["total"]:
        errors.append(f"the tree holds {now['total']} unmarked sleeps, baseline {was['total']}: the total may only go down")
    if now["total"] < was["total"]:
        errors.append(f"the tree holds {now['total']} unmarked sleeps, baseline {was['total']}: "
                      f"run `check_test_allowances.py --write-baseline` in the commit that removes them")
    return errors


def scan_markers(state_of) -> list[str]:
    errors = []
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    for path in files:
        if not is_test_path(path) or path == "scripts/check_test_allowances.py":
            continue
        try:
            text = (ROOT / path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in MARKER.finditer(line):
                issue = int(m.group(1))
                if state_of(issue) != "open":
                    errors.append(f"{path}:{lineno}: stale allowance marker #{issue}")
    return errors


def main(argv: list[str]) -> int:
    if "--markers" in argv:
        errors = scan_markers(github_issue_state)
    elif "--write-baseline" in argv:
        import json
        BASELINE.write_text(json.dumps(current_counts(), indent=1) + "\n")
        print(f"baseline written: {current_counts()['total']}")
        return 0
    elif "--existing" in argv:
        found = scan_existing()
        by_file: dict[str, list[dict]] = {}
        for f in found:
            by_file.setdefault(f["file"], []).append(f)
        for path in sorted(by_file):
            print(f"{len(by_file[path]):4d}  {path}")
        print(f"total unmarked sleep-as-readiness: {len(found)} in {len(by_file)} files")
        return 0
    elif "--diff" in argv:
        base = argv[argv.index("--diff") + 1]
        diff = subprocess.run(
            ["git", "diff", "--unified=3", f"{base}...HEAD"], cwd=ROOT,
            capture_output=True, text=True, check=True,
        ).stdout
        errors = evaluate(scan_diff(diff), github_issue_state) + ratchet_errors(base)
    else:
        print(__doc__)
        return 2
    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    if errors:
        return 1
    print("test allowances: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
