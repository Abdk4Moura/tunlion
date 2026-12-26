#!/usr/bin/env python3
"""Fixture tests for check_test_allowances.py. Run directly:
python3 scripts/test_check_test_allowances.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_test_allowances as chk  # noqa: E402

OPEN = {4242: "open"}
STATES = {**OPEN, 999: "closed"}


def state_of(n):
    return STATES.get(n)


def diff_of(path, plus_lines, minus_lines=()):
    body = [f"diff --git a/{path} b/{path}", f"+++ b/{path}", "@@ -10,3 +10,9 @@ context"]
    body += [f"-{line}" for line in minus_lines]
    body += [f"+{line}" for line in plus_lines]
    return "\n".join(body) + "\n"


def check(name, diff, expect_errors):
    errors = chk.evaluate(chk.scan_diff(diff), state_of)
    assert bool(errors) == expect_errors, f"{name}: errors={errors}"
    print(f"ok: {name}")


check("bare ignore is rejected",
      diff_of("cli/tests/cli_integration/x_tests.rs", ['#[ignore = "later"]']),
      True)
check("ignore with open marker passes",
      diff_of("cli/tests/cli_integration/x_tests.rs",
              ["// allowance: #4242 the recovery lane owns this",
               '#[ignore = "waits on #4242"]']),
      False)
check("ignore with closed marker fails",
      diff_of("cli/tests/cli_integration/x_tests.rs",
              ["// allowance: #999 already closed",
               '#[ignore = "stale"]']),
      True)
check("sleep in a shell gate is rejected",
      diff_of("cli/tests/some-gates.sh", ["sleep 2  # give it time"]),
      True)
check("unrelated product code is not scanned",
      diff_of("cli/src/prod.rs", ["    std::thread::sleep(Duration::from_millis(2));"]),
      False)
check("raised workflow timeout is rejected",
      diff_of(".github/workflows/x.yml",
              ["    timeout-minutes: 20"], ["    timeout-minutes: 10"]),
      True)
check("same workflow timeout is allowed",
      diff_of(".github/workflows/x.yml",
              ["    timeout-minutes: 10"], ["    timeout-minutes: 10"]),
      False)
check("a new job's own timeout is allowed",
      diff_of(".github/workflows/x.yml",
              ["  not-a-draft:", "    timeout-minutes: 5"]),
      False)
check("a raised timeout in the same job is rejected",
      diff_of(".github/workflows/x.yml",
              ["  existing-job:", "    timeout-minutes: 20"],
              ["  existing-job:", "    timeout-minutes: 10"]),
      True)
check("an unchanged timeout in the same job is allowed",
      diff_of(".github/workflows/x.yml",
              ["  existing-job:", "    timeout-minutes: 10"],
              ["  existing-job:", "    timeout-minutes: 10"]),
      False)
check("rerun-on-fail is rejected",
      diff_of(".github/workflows/x.yml", ["        continue-on-error: true"]),
      True)
check("seq polling loop in a gate is rejected",
      diff_of("cli/tests/some-gates.sh", ["for _ in $(seq 1 30); do curl -fsS $URL; done"]),
      True)
check("try-finally wording without a loop is allowed",
      diff_of("cli/tests/cli_integration/x_tests.rs", ["    assert!(result.is_ok());"]),
      False)

def existing(text, path="cli/tests/x.rs"):
    return chk.errors_for_existing(chk.existing_findings(path, text), state_of)


def check_existing(name, text, expect_errors, expect_count=None):
    found = chk.existing_findings("cli/tests/x.rs", text)
    errors = chk.errors_for_existing(found, state_of)
    assert bool(errors) == expect_errors, f"{name}: errors={errors}"
    if expect_count is not None:
        assert len(found) == expect_count, f"{name}: found={found}"
    print(f"ok: {name}")


check_existing("an old unmarked sleep in a touched file is found",
               "fn t() {\n    std::thread::sleep(Duration::from_secs(8));\n}\n", True, 1)
check_existing("a marked old sleep passes",
               "// allowance: #4242 no ready line yet\nstd::thread::sleep(Duration::from_secs(8));\n", False, 1)
check_existing("a sleep in a comment is not a finding",
               "// we used to sleep(8) here\nlet x = 1;\n", False, 0)
check_existing("a marker on a closed issue fails",
               "// allowance: #999 old\nstd::thread::sleep(Duration::from_secs(1));\n", True, 1)

check_existing("a time-is-the-subject marker exempts a sleep",
               "// allowance: time (the 2s TTL must lapse)\nstd::thread::sleep(Duration::from_secs(4));\n", False, 0)
check("a time-marked added sleep passes",
      diff_of("cli/tests/x.rs", ["// allowance: time (an idle hold)", "std::thread::sleep(Duration::from_secs(20));"]),
      False)

check("an existing loop whose body changed is not a new retry",
      diff_of("cli/tests/some-gates.sh",
              ['for _ in $(seq 1 40); do grep -qi x <<<"$(pane)" && break; sleep 0.5; done'],
              ["for _ in $(seq 1 40); do pane | grep -qi x && break; sleep 0.5; done"]),
      False)
check("a loop whose bound changed is a new retry",
      diff_of("cli/tests/some-gates.sh",
              ["for _ in $(seq 1 80); do pane | grep -qi x && break; sleep 0.5; done"],
              ["for _ in $(seq 1 40); do pane | grep -qi x && break; sleep 0.5; done"]),
      True)
check("one removed loop excuses one added loop, not two",
      diff_of("cli/tests/some-gates.sh",
              ["for _ in $(seq 1 40); do a && break; sleep 1; done",
               "for _ in $(seq 1 40); do b && break; sleep 1; done"],
              ["for _ in $(seq 1 40); do c && break; sleep 1; done"]),
      True)
check("a loop removed from another file excuses nothing",
      diff_of("cli/tests/b-gates.sh", ["for _ in $(seq 1 40); do a && break; sleep 1; done"])
      + diff_of("cli/tests/a-gates.sh", [], ["for _ in $(seq 1 40); do a && break; sleep 1; done"]),
      True)

print("test_check_test_allowances: all fixtures pass")
