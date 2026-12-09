#!/usr/bin/env bash
# Fail fast on a pull request: once one gate or test of a push has failed,
# cancel this push's OTHER workflow runs that are still queued or running.
#
# Why: the account runs at its concurrent-job limit, so every job-minute a
# failing push keeps spending is queue time for every other PR. A push with a
# red gate cannot merge, and the next push runs every workflow again from the
# start, so cancelling here never removes a test from what gates a merge.
# Measured over 14 days of history: 28% of PR pushes fail, and cancelling the
# rest of a push at its first failure leaves about 76 of its job-minutes
# unspent (scripts/gate_order.py --replay reproduces the numbers).
#
# The run that calls this is left alone, so its own remaining jobs still
# report. Only runs for the SAME head commit are touched. A pull request
# labelled `ci-no-fail-fast` opts out (to see every failure of one push).
#
# Usage: ci_fail_fast.sh   (env: GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID,
#                           HEAD_SHA, PR_LABELS as a JSON array of names)
set -uo pipefail

[ -n "${HEAD_SHA:-}" ] || { echo "fail-fast: no head commit; nothing to do"; exit 0; }
case "${PR_LABELS:-[]}" in
  *'"ci-no-fail-fast"'*) echo "fail-fast: the pull request opts out (ci-no-fail-fast)"; exit 0 ;;
esac

# One cancel per push is enough: the first failing job does it, and a later
# one finds nothing left to cancel.
runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?head_sha=$HEAD_SHA&per_page=100" \
  --jq '.workflow_runs[]
        | select(.event == "pull_request")
        | select(.status == "queued" or .status == "in_progress" or .status == "waiting" or .status == "pending" or .status == "requested")
        | "\(.id)\t\(.name)"' 2>/dev/null) || { echo "fail-fast: could not list runs; nothing cancelled"; exit 0; }

n=0
while IFS=$'\t' read -r id name; do
  [ -n "$id" ] || continue
  [ "$id" = "${GITHUB_RUN_ID:-}" ] && continue
  if gh api -X POST "repos/$GITHUB_REPOSITORY/actions/runs/$id/cancel" >/dev/null 2>&1; then
    echo "fail-fast: cancelled '$name' (run $id) for $HEAD_SHA"
    n=$((n + 1))
  fi
done <<<"$runs"
echo "fail-fast: cancelled $n other run(s) of this push; the next push runs everything again"
exit 0
