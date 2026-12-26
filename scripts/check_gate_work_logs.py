#!/usr/bin/env python3
"""Every gate job keeps its evidence: on failure it uploads the failing gate's
kept work directory (the daemon logs) through the one shared action.

A gate keeps its work directory when it fails (cli/tests/lib/fixture.sh), but
on a CI runner that directory vanished with the runner, so a red that did not
repeat on build-1 could not be explained (U6, gateI-ctrl, R3, lockdown-remote
on 82796bbe). This check fails while any gate job lacks the upload.

A gate job is a job in one of the gate workflows below whose steps run a gate
(`cli/tests/...`) or the shared gate-suite action. It must have a step that
uses ./.github/actions/gate-work-logs and runs on failure (`if:` naming
`failure()`).

Run with no arguments to check .github/workflows; `--self-test` checks the
checker against fixed examples.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
GATE_WORKFLOWS = ("gate-suite.yml", "gates-core.yml", "turn-stream.yml")
UPLOAD_ACTION = "./.github/actions/gate-work-logs"


def is_gate_job(job: dict) -> bool:
    for step in job.get("steps") or []:
        run = str(step.get("run") or "")
        uses = str(step.get("uses") or "")
        if "cli/tests/" in run or uses == "./.github/actions/gate-suite":
            return True
    return False


def uploads_on_failure(job: dict) -> bool:
    for step in job.get("steps") or []:
        if str(step.get("uses") or "") == UPLOAD_ACTION and "failure()" in str(step.get("if") or ""):
            return True
    return False


def problems(workflows: dict[str, dict]) -> list[str]:
    out = []
    for name, doc in workflows.items():
        for job_id, job in (doc.get("jobs") or {}).items():
            if is_gate_job(job) and not uploads_on_failure(job):
                out.append(
                    f"{name}: job '{job_id}' runs gates but does not upload the failing gate's work dir "
                    f"(add a step `uses: {UPLOAD_ACTION}` with `if: failure()`)"
                )
    return out


def self_test() -> None:
    gate = {"steps": [{"run": "bash cli/tests/x-gates.sh"}]}
    suite = {"steps": [{"uses": "./.github/actions/gate-suite"}]}
    build = {"steps": [{"run": "cargo build"}]}
    up = {"uses": UPLOAD_ACTION, "if": "failure()", "with": {"name": "x"}}
    assert problems({"w": {"jobs": {"g": gate}}}), "a gate job without the upload passed"
    assert problems({"w": {"jobs": {"s": suite}}}), "a gate-suite job without the upload passed"
    assert not problems({"w": {"jobs": {"b": build}}}), "a non-gate job was required to upload"
    ok = {"steps": gate["steps"] + [up]}
    assert not problems({"w": {"jobs": {"g": ok}}}), "a gate job with the upload failed"
    always = {"steps": gate["steps"] + [{"uses": UPLOAD_ACTION}]}
    assert problems({"w": {"jobs": {"g": always}}}), "an upload that does not run on failure passed"
    print("check_gate_work_logs self-test: ok")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        self_test()
        return 0
    docs = {}
    for name in GATE_WORKFLOWS:
        docs[name] = yaml.safe_load((WORKFLOWS / name).read_text())
    found = problems(docs)
    if not (ROOT / UPLOAD_ACTION[2:] / "action.yml").is_file():
        found.insert(0, f"{UPLOAD_ACTION}/action.yml is missing")
    for p in found:
        print("FAIL: " + p)
    if found:
        return 1
    print("gate work logs: every gate job uploads its failing gate's work dir")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
