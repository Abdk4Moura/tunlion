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
| Windows `daemon_identity_tests::daemon_is_found_by_executable_and_an_unrelated_pid_is_rejected` (#1250, passed only on rerun) | "a daemon running under a name with no 'tunlion' must still be found by status" failed with left `None`, right `Some(2556)`, then passed on rerun. #1250 did not touch it. | H: likely a process-list snapshot taken before the test daemon is fully registered, or a pid-reuse window in the executable check. Fix by waiting on the daemon's own ready signal (registration complete) instead of racing the snapshot; no rerun tolerance. |

## Sweep of the current tree (2026-12-11)

Counts below are from the tree at this writing; line numbers for named
items are in the table above unless repeated here.

### Ignored tests (`#[ignore]`)

| Site | Why ignored | Disposition |
| --- | --- | --- |
| `cli/tests/capability_harness.rs:2331` | Recovery ladder exhaustion (#31 annotation) | Allowance: link-recovery root fix; test returns when fixed |
| `cli/tests/pty_flows.rs:357,364` | #197 Windows Ctrl-C discriminator + control | Allowance: #197 root fix |
| `crates/filament-peerloop/tests/dst_fuzz_bench.rs:352,409` | Long DST campaigns run by `scripts/fast-test.sh` with `--ignored` | Legitimate: scheduled elsewhere by design, dispatcher verified |
| `crates/filament-signal/src/tls_tests.rs:75`, `tls_trust_tests.rs:240`, `crates/filament-transport/src/http_tls_tests.rs:34` | Fresh-process tests run only by their parent regression tests | Legitimate: driven by another test, verified |
| `crates/tunlion-core/src/join_mine.rs:258`, `owner_ask.rs:920` | Harnesses for phone gate scripts | Legitimate: driven by their gate scripts |
| `crates/filament-peerloop/src/l3/mod.rs:2641` | Needs root + `/dev/net/tun` + rig env | Legitimate: privileged job runs it |

### `continue-on-error` in workflows

| Site | What it tolerates | Disposition |
| --- | --- | --- |
| `.github/workflows/test.yml:1283` (job `warm-pr-build`) | PR cache-warming build failure | Legitimate: cache only, no artefact or check depends on it |
| `.github/workflows/test.yml:1394` (job-level) | Cache/other non-gating job on the release path | Legitimate if the job produces no artefact or check; re-verify when touched |
| `.github/workflows/capability-ci.yml:122,153` (steps) | Diagnostic probes (socket-buffer ceiling, UDP hairpin) | Legitimate: measurement steps, explicitly not gates |

### Timeout and size budgets

Job timeouts of 20 minutes or more are widespread (android 25-60,
mutants 350, ci-windows-worker 360, proof 20-45, several 30-45). Most are
hang guards set from observed durations, not raised caps; the known raised
ones are inventoried in the table above (#1215/#1216 proof and release
build 10 to 20 min). `desktop/weight-budget.json` installed-size limits
were raised repeatedly with owner approval (latest: 54.3/54.6/40.9 MB with
0.8 MB headroom, trim after launch): classified as a legitimate product
budget only while the post-launch trim pass is tracked; the ratchet fields
(lower when a change improves them) are the anti-regression mechanism.

### Sleep-as-readiness and retry loops in gate scripts

`sleep` in `cli/tests/*.sh` is pervasive (gates.sh 49, exec-gates.sh 39,
daemon-path-gates.sh 21, net-blockers/fleet-automesh 18 each), and
`for ... seq ...` polling loops appear in most gate files (gates.sh 19,
shell-hangup-gates.sh 10, core-key-join-gates.sh 9). Two classes:

1. **Readiness polls** (`sleep 0.5` inside a bounded `seq` loop waiting for
   a socket file, health endpoint, or log line): these tolerate the missing
   ready edge (class B/H). Retire per gate as fixtures signal readiness
   (the direct-flap sampler now waits for an actual control answer;
   the PAC test reads bound ports from the proxy banner, #1253).
2. **Scenario timing** (fixed sleeps that ARE the experiment, e.g.
   direct-flap cooldown windows, restart spacing): legitimate fault
   scheduling, not readiness. Keep.

### Retired by landed root fixes

| Item | Retired by |
| --- | --- |
| Loop-budget stretch test sleeping 70 ms vs 40 ms (#1196) | #1252 (manual clock, exact assertions) |
| PAC test `free_port()` + whole-attempt retries, 30 s readiness deadline (#1183/#1201) | #1253 (ephemeral ports from the banner) |
| Forward-gate fixed-port retry (#1202), `cli/tests/net-blockers-gates.sh:409` | Retained: still retries on a taken fixed port. Root fix is the port-0 pattern from #1253 (bind 0, read the bound port back) applied to the forward listener |
| Direct-flap log-timestamp slack (#1188) | Retained until the product logs `held_ms`; still in tree |

Known non-allowance examples: #1182 retries a package mirror outside the
project's ownership. #1241 retains evidence, but does not reinterpret any
result. Fresh-process TLS tests launched by another test and privileged TUN
tests run by their designated job are scheduled elsewhere, not necessarily
skipped; verify the dispatcher when classifying each.
