# CI speed: ranked next levers

Status: shortlist only. This document changes no workflow, test selection, or gate.

Measurement window: 2026-12-09 19:34 UTC to 2026-12-11 19:34 UTC. The cached dataset contains 6,154 run records, job endpoints for 4,563 runs, 485 fast-lane verdicts, and 30 ready warm leases. It was not refreshed after the GitHub API limit was hit.

## Headline findings

- For 186 PR commits with an observed passing required set and actual cross-builds, the required-check critical path had a median of 3,295.5 seconds and a p90 of 7,615 seconds. The last required check was `cargo test (linux)` for 74 commits, `build (aarch64-apple-darwin)` for 52, `establishment-proof` for 26, `fast-lane` for 20, `cargo test (windows)` for 10, musl for 3, and Windows MSVC for 1.
- Queueing is the dominant cost. Successful macOS builds had queue p50/p90 of 988/3,510 seconds, musl 550/1,949 seconds, Linux CLI tests 460/2,031 seconds, and direct-flap on `build-1-heavy` 480/2,794 seconds.
- Observed label saturation in the sampled endpoints:
  - `macos-latest`: peak 5 active and 45 pending; 127.1 runner-hours. Capability CI used 57.4 hours, desktop-weight 24.0, Test 19.1, Touch ID helper 11.6, and Descriptor limits 6.8.
  - `ubuntu-latest`: peak 35 active and 246 pending; 717.7 runner-hours. Gate Suite used 176.3 hours, Gates Core 137.3, Capability CI 78.7, Test 77.7, and Android 73.7.
  - `windows-latest`: peak 22 active and 47 pending; 209.8 runner-hours. Test used 109.5 hours, desktop-weight 47.4, and Capability CI 44.2.
  - `self-hosted,build-1-heavy`: peak 8 active and 76 pending; 125.2 runner-hours. Proof used 53.1 hours, Test 27.2, Gates Core 20.3, Capability CI 12.7, and Gate Suite 11.9.
  - `self-hosted,build-1`: queue p50/p90 was only 26/191 seconds in the sample, so light verdicts are not the main queue problem.
- Fast-lane verdicts overlapped build and test execution. Across 485 verdicts, queue p50/p90 was 0.5/1,457.5 seconds, build wall to last build was 32.3/129.3, trailing test tail was 27.9/51.5, and seen-to-verdict was 101.7/1,568.7. For the most recent 20 verdicts, queue was 85.5/221.7, build wall 162.1/323.6, test tail 56.5/159.5, and seen-to-verdict 360.2/616.3.
- Warm leases were expensive to admit: median boot-to-serving 67.8 seconds, median warm-up 761.35 seconds, and median request-to-ready 869.8 seconds. The same export contained 24 provisioning failures and 43 lost-job events; link-drop time is reported separately from work time.
- In logs that printed sccache statistics, there were 2,636 hits and 16 misses, a 99.4% hit rate. Cache correctness is therefore not the first lever, although link time and job setup remain.
- The slowest observed individual tests were five `dst_sim` cases at 33.4 to 51.7 seconds in fast-lane logs, followed by two `pty_flows` cases at 12.4 and 15.6 seconds in sampled GitHub logs. These maxima come from a small log sample, so they identify candidates for instrumentation rather than proving population-level rankings.

## Ranked levers

### 1. Measure the update-at-turn practice before changing dedupe logic

Evidence: 395 PR heads produced 4,616 PR runs. Of 395 heads, 94 were main-update merges and produced 951 runs. There were 611 additional runs for the same workflow, branch, and SHA; 454 followed a skipped run, and 416 arrived within 60 seconds. Only two were success-to-success. Of 486 repeated runs with job data, 407 executed jobs and used 136.0 runner-hours, but that total includes necessary ready-for-review work. Separately, 331 of 556 fetched canceled runs had executed jobs totaling 63.2 runner-hours, while only 4.1 runner-hours executed after a newer head of the same workflow appeared.

Safe next step: after the API limit clears, compare run counts per PR head, main-update heads, repeated same-SHA runs, canceled executed runner-hours, and queue time before and after the practice change. Do not remove ready, reopen, or new-base runs. This is measurement only and has no gate risk.

### 2. Finish validating and merging the Gates Core polling removal

Evidence: 161 successful polling waits occupied a hosted Ubuntu runner for 92,818 seconds in total, with median 202 seconds and p90 1,724 seconds. PR #1263 replaces polling with native dependencies and a light verdict while preserving every shard command, the ratchet name, log order, and combined artifact.

Safe next step: after 06:00 UTC, read the four validation runs. The forced-failure and deleted-log runs must make `deterministic core ratchet` red; the hosted-fallback run must pass on `ubuntu-latest`. Do not merge until those results are known. Risk is low after that evidence because the change removes waiting, not checks.

### 3. Deploy build-only warm admission only through the normal ops approval

Evidence: median request-to-ready was 869.8 seconds, of which warm-up was 761.35 seconds. The old admission path ran the full main fast lane and discarded its verdict, while main receives its own fast-lane job. The rebased admission branch requires a successful build-only prewarm matching the requested ID and SHA before marking a lease ready.

Safe next step: merge the pool-source branch first, add the required non-secret dovm environment values during deployment, and have operations restart the pool. Compare median and p90 `warm_s` and `request_to_ready_s` for comparable fresh leases, and count provisioning failures separately. Risk is operational rather than a gate change. No restart is proposed from this shortlist.

### 4. Reduce macOS demand only with coordinator-approved job design

Evidence: `macos-latest` reached the observed 5 active jobs and 45 pending. Capability CI consumed 57.4 of 127.1 sampled macOS runner-hours; desktop-weight consumed 24.0; the required macOS cross-build consumed 19.1. Each required macOS build still waits a median 988 seconds for 148 seconds of median build work in the earlier successful-job sample.

Possible coordinator-owned options: combine the macOS hangup probe with the macOS capability smoke job only if timeout, binary, and failure-isolation evidence show no loss; or path-scope non-required desktop-weight macOS work. Neither change is safe to make overnight without coordinator input because combining jobs can serialize work and blur failure ownership, while path scoping can become a gate bypass if the path proof is incomplete.

### 5. Decide heavy Linux capacity with the owner; do not reroute blindly

Evidence: `build-1-heavy` reached 8 active jobs for 4.4 sampled hours and 76 pending, with successful queue p50/p90 of 662/2,802 seconds. An idealized replay of successful heavy jobs, assuming always-online slots and ignoring canceled or in-flight work, estimated p90 queue falling from 46.8 minutes at 8 slots to 6.25 minutes at 12 slots and 1.77 minutes at 16 slots. That replay is optimistic and not a capacity guarantee.

Safe next step: owner decision only. Compare a fixed extra self-hosted Linux box with per-minute hosted larger runners using measured runner-hours, slot count, CPU per slot, memory per slot, operations burden, and expected queue reduction. Do not add musl or Linux test work to `build-1-heavy` until its current Proof, Test, Gates Core, Capability CI, and Gate Suite demand is separated by time of day.

### 6. Consider build-once sharing only after binary-flavor proof

Evidence: Gate Suite already builds once and shares binaries across shards. Test and Gates Core still perform separate job-local builds, but sampled sccache totals were 2,636 hits versus 16 misses. The remaining cost is therefore mostly queue, setup, linking, and test execution rather than cold third-party compilation.

Safe next step: coordinator-owned design only. Prove that shared artifacts preserve the exact profile, features, target, test-hooks setting, and commit for each consumer before sharing test binaries or gate binaries across jobs. Artifact size, upload/download time, and stale-artifact identity must be measured. This is not a low-risk overnight change.

### 7. Instrument, then fix the slowest tests deterministically

Evidence: the largest observed durations were `test_parked_stream_fsync_stays_off_the_loop` at 51.666 seconds, `test_peer_left_park_stays_off_the_loop` at 39.083, `test_completion_sweep_finalize_stays_off_the_loop` at 38.551, `test_receive_completion_stays_off_the_loop` at 35.339, and `test_stalled_stream_park_stays_off_the_loop` at 33.388. The sample is small and includes contended lease runs.

Safe next step: collect per-test durations sequentially after the API limit clears, then fix only proven sleep- or poll-based waits by using the existing simulation clock or explicit readiness signals. Each fix needs a failing-first test. Do not delete, skip, or loosen these tests. This belongs with the tests and CI correctness lane.

### 8. Keep impact selection fail-open

Evidence: `scripts/ci_impact.py` already narrows only closed crate inputs and fails open for open crates, deleted crates, root manifests, scripts, backend paths, and unknown inputs. Direct-flap and CLI gates also depend on shell scripts, backend services, binaries, and fixtures, so crate closure alone is not sufficient proof for those jobs.

Safe next step: no broad bypass. Any future narrowing needs a closed-input proof for every file, command, fixture, and binary the job reads, plus a failing-first selection test. Docs-only changes already avoid Rust work through the existing path filters; broadening that proof requires coordinator review.

## Conclusion

No additional code lever is safe to implement tonight without coordinator input. The next safe actions are measurement after the API limit clears, completion of the already-written Gates Core validation, and an owner-approved warm-pool deployment. Paid capacity remains an owner decision.
