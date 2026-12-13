# After 06:00 UTC runbook: Gates Core validation and pool PR order

Status: runbook only. Do not execute any step before 06:00 UTC. Do not run anything in parallel.

## Limits for the whole runbook

- At most a handful of GitHub API calls per hour. The planned budget is 4 jobs calls and at most 2 single-job log calls in the first hour, then at most 3 `gh` calls for PR creation in the next hour.
- Run commands sequentially in one shell. Sleep at least 5 seconds between calls. Never use `gh run watch`, `--paginate`, list endpoints, or background loops.
- If any call returns 403 with a secondary-limit message, stop immediately. Save what was already fetched locally, wait at least one hour, and resume only with the remaining calls below.
- Reuse the cached 48-hour dataset in `/work/builder/agents/ci-speed/` for baselines. Do not re-fetch history.
- Job logs are fetched only for the ratchet job of a run whose jobs summary is ambiguous. Never fetch all job logs.

Planned first-hour calls, in order: 4 jobs calls for runs `48862080908`, `48862087043`, `48862093002`, `48861753377`; then, only if needed, 1 log call each for the forced-failure ratchet job and the missing-log ratchet job.

## Step 1: read the four validation runs (4 calls)

Run these one at a time, saving each response locally before the next call:

```sh
mkdir -p /tmp/opencode/ci-speed-validation
for id in 48862080908 48862087043 48862093002 48861753377; do
  gh api "repos/Abdk4Moura/tunlion/actions/runs/$id/jobs?per_page=100" > "/tmp/opencode/ci-speed-validation/$id-jobs.json"
  sleep 5
done
```

For each response, extract locally (no API): job name, status, conclusion, `runner_name`, `labels`, `created_at`, `started_at`, `completed_at`, and the steps of the `deterministic core ratchet` job. The five relevant jobs are `changes / classify`, `core gates (parallel shards)`, `core gates (unit + pairing)`, `core gates (direct-flap)`, and `deterministic core ratchet`.

### Run 48862080908: forced direct-flap failure must make the ratchet red

Input on the throwaway branch: `validation=failed-shard`, which adds a failing step after the real direct-flap gate passes.

Proving pattern:

- `core gates (parallel shards)` is success.
- `core gates (unit + pairing)` is success.
- `core gates (direct-flap)` is failure from the forced step, after its gate step.
- `deterministic core ratchet` conclusion is `failure`, not `skipped` and not `success`.
- Ratchet runner is the build-1 light pool (`self-hosted, build-1`), because this is not the hosted-fallback case.

This proves fail-closed behavior: a failed upstream job cannot produce a green ratchet. If the ratchet is green, skipped, or cancelled, #1263 does not pass this test.

Only if the jobs summary does not show the reason, fetch this one ratchet log (1 call) and check locally for `gate job results: parallel=success unit=success direct-flap=failure`:

```sh
gh api --allow-escape-sequences "repos/Abdk4Moura/tunlion/actions/jobs/<ratchet-job-id>/logs" > /tmp/opencode/ci-speed-validation/48862080908-ratchet.log
```

### Run 48862087043: deleted shard log must produce NO VERDICT

Input: `validation=missing-log`, which deletes `gates-core-1.log` before the parallel-shards artifact upload. The other parallel shard logs are still uploaded.

Proving pattern:

- `core gates (parallel shards)`, `core gates (unit + pairing)`, and `core gates (direct-flap)` are all success.
- `deterministic core ratchet` conclusion is `failure`.
- Ratchet runner is the build-1 light pool.

This proves the missing-log path. If `core gates (parallel shards)` itself fails at upload instead, report that separately: the overall result is still fail-closed, but it does not prove the ratchet log-joining behavior.

Only if the jobs summary does not show the reason, fetch this one ratchet log (1 call) and check locally for `shard core-1 produced no log` and ratchet `NO VERDICT` lines:

```sh
gh api --allow-escape-sequences "repos/Abdk4Moura/tunlion/actions/jobs/<ratchet-job-id>/logs" > /tmp/opencode/ci-speed-validation/48862087043-ratchet.log
```

### Run 48862093002: hosted fallback must pass on ubuntu-latest

Input: `validation=hosted`, which overrides only this run so the ratchet job uses `ubuntu-latest` instead of the build-1 light pool. No repository variable is changed.

Proving pattern:

- All three upstream gate jobs are success.
- `deterministic core ratchet` is success.
- Ratchet `runner_name` is a GitHub Actions runner and `labels` contains `ubuntu-latest`.
- The `gates-core-log` artifact is uploaded by the ratchet job.

This proves the fallback used for forks and for deployments where the build-1 light pool is not enabled. If the ratchet runner is `self-hosted, build-1`, the override did not take effect and this run proves nothing about fallback.

### Run 48861753377: normal PR #1263 run must pass and save the waiter time

This is the ready-for-review run for PR #1263 at commit `b130b1977dc8d3080b387f08a44aa245abda69ef` (the earlier draft-triggered run `48861508259` was cancelled by concurrency and is not evidence).

Proving pattern:

- All three upstream gate jobs are success.
- `deterministic core ratchet` is success on the build-1 light pool.
- Artifacts present: `gates-log-parallel`, `gates-log-unit`, and `gates-core-log`.

Timing extraction, locally from the saved jobs JSON: ratchet queue is `started_at - created_at`; ratchet runner time is `completed_at - started_at`. Compare with the baseline polling step from the cached 48-hour sample: 161 successful waits, median 202 seconds, p90 1,724 seconds, total 92,818 seconds. Report the normal run ratchet runner time and queue separately. One run does not establish a new median; it establishes that the polling step is gone and the verdict still passes.

## Step 2: create the pool-source PR before touching #1264 (next hour, at most 3 calls)

Do this only after Step 1 is read, or after reporting a blocker from Step 1. The pool-source branch is already pushed; do not push it again unless a review fix is required.

1. Create the upstream PR first, as a draft (1 call):

   ```sh
   gh pr create --draft --head work/ci-pool-source --base main --title "Use run-scoped device identity in the warm pool" --body "<neutral body from the branch commit: worker discovery from lease-identity artifact plus join-keys, explicit WARM_POOL_HOST_NAME retained, startup hash and status drift check, tests; no deployment>"
   ```

2. Mark it ready only after confirming no further push is planned for that branch (1 call):

   ```sh
   gh pr ready <pool-source-pr-number>
   ```

3. #1264 note: PR #1264 (`work/ci-warm-build-only`) is already rebased on `work/ci-pool-source` at `4dad5ed451a64d75ad4f59ccb366cca03e070654`. Do not push to it tonight. After the pool-source PR merges, rebase #1264 onto current `main`, run `python3 scripts/test_warm_pool.py` locally, push once with `--force-with-lease`, verify with `git ls-remote origin refs/heads/work/ci-warm-build-only`, and only then confirm it is ready for review. Send the coordinator the new head so the merge queue can be re-armed. Deployment remains an operations decision after merge.

Optional single check if the PR number is uncertain: `gh pr view 1264 --json number,headRefOid,isDraft` (1 call). Skip it if the number is already known.

## Stop conditions

- Any 403 secondary-limit response: stop, preserve local files, report the run IDs already read, and wait at least one hour.
- Forced-failure ratchet green, skipped, or cancelled: #1263 fails validation. Do not merge it.
- Missing-log ratchet green: #1263 fails validation. Do not merge it.
- Hosted run ratchet not on `ubuntu-latest`: fallback unproven. Do not claim fallback works.
- Normal run ratchet red for a gate reason: report the failing upstream job from the jobs summary first; fetch at most one ratchet log only if the failing step is unclear.
