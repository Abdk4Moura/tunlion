# Test allowances inventory

This is a working inventory, not an exemption list. An allowance substitutes
an acceptable result, a scheduling margin, or a retry for an observable
property. Fault schedules, product deadlines tested as requirements, and
special test runners for real hardware or privilege are not allowances.

| Site | What it tolerates | Root issue and retirement |
| --- | --- | --- |
| `cli/tests/cli_integration/up_already_running_tests.rs:61-75` (#1229) | Retries exit 15 up to a minute after `up --detach`. | B, readiness lane: publish a ready edge only after the control loop answers. Restore one call with exit 16. |
| `cli/src/exec_warm.rs:398-478` (#1213) | Mock daemon test requires repeated proving misses to eventually place one exec. This codifies a product retry, rather than weakening a single assertion. | B, readiness lane: observe the verified transition independent of durable writes and register one waiter. Assert only one request is sent. |
| `cli/src/platform/locks.rs:192-244` (#1214) | Eight spaced reads can hide false-free results when a live `/proc/locks` walk misses its inode under churn. This is a production allowance exercised by the lock tests. | H: track separately from graceful exit losing real `flock`. Use kernel election plus holder identity published under the lock (PID and start token), validated without repeated lossy enumeration. Preserve the existing concurrent election and copied-pidfile tests. Root issue to file or link; #1214 is the patch, not the root issue. |
| `cli/tests/direct-flap-gates.sh:293-304` (#1188, main before the lifecycle fix) | Subtracts two externally stamped log times and permits 250 ms below the verify window. | H: assert the held interval reported by the production measuring clock, not a second logging clock. No slack in the replacement assertion. |
| `cli/tests/cli_integration/proxy_http_pac_tests.rs:74` (#1183, #1201); `cli/tests/net-blockers-gates.sh` (#1202) | Longer readiness wait and retries after a guessed port is already in use. | H: fixture binds port 0 itself and reports its actual bound port; consumers wait for the fixture's readiness event, not port guessing. Includes same mechanism observed on direct-flap's fixed fixture port in build-1. |
| `.github/workflows/proof.yml:45`, `.github/workflows/capability-ci.yml:824` (#1216, #1215) | Raises proof and release-build budgets from 10 to 20 minutes on oversubscribed runners. | H: measure after per-job CPU reservation and set an evidence-based budget with a regression alarm. The number itself is an infrastructure budget, not a product requirement. |
| `desktop/weight-budget.json` (#1176, #1228) | Raises installed-size ceilings instead of fixing or accounting for growth. | H: set and track an explicit installed-size budget after attribution. An agreed product ceiling is legitimate; a retrospective increase solely for green CI is an allowance. |
| `.github/actions/gate-suite/action.yml` and `.github/workflows/gate-suite.yml` (#1195) | A floor can accept one removed gate and one unrelated addition. | H: gate runner declares stable names, and the ratchet checks the required names and rejects duplicates. Retire the floor once the exact coverage assertion runs. |
| `crates/filament-peerloop/src/recv/loop_budget.rs:459-468`; #1196 [Test run 48735221849, attempt 1](https://github.com/Abdk4Moura/tunlion/actions/runs/48735221849/attempts/1), [failed job 149815016424](https://github.com/Abdk4Moura/tunlion/actions/runs/48735221849/job/149815016424) | A manual rerun passed the sleep-based assertion that the requested 70 ms `ctl` phase must outlast the requested 40 ms `periodic` phase. Attempt 1 instead measured `periodic/Exec` as longest. | H: inject the test clock and advance to known points; retain exactly `ctl/Exec`. Not the same signal as #1221, which actually exceeded the production budget in `Control:l3-announce`. |
| `cli/tests/capability_harness.rs:2331` | Ignores a recovery test reporting ladder exhaustion after recovery attempts. | Link recovery lane: find or create an open root issue and return the strict recovery test to its normal job when recovery is fixed. The annotation's #31 is a merged PR, not open root tracking. |
| `cli/tests/pty_flows.rs:357-365` | Windows Ctrl-C prompt discriminator and its control are both ignored. | [#197](https://github.com/Abdk4Moura/tunlion/issues/197), Windows process/terminal lane: remove the ignore once the control and interrupted picker return exactly one prompt. |

Known non-allowance examples: #1182 retries a package mirror outside the
project's ownership. #1241 retains evidence, but does not reinterpret any
result. Fresh-process TLS tests launched by another test and privileged TUN
tests run by their designated job are scheduled elsewhere, not necessarily
skipped; verify the dispatcher when classifying each.
