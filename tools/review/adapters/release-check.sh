#!/usr/bin/env bash
# A release's gate: exit 0 when every screen of <sha> is captured and approved, 1 when not,
# 2 when the review server cannot say (unreachable, or no such build).
#
#   release-check.sh <sha> [server]
set -uo pipefail
sha=${1:?sha}
server=${2:-${REVIEW_SERVER:-http://198.19.146.231:5720}}
body=$(curl -fsS --max-time 30 "$server/api/builds/${sha:0:12}/check") || { echo "review: no answer for ${sha:0:12}" >&2; exit 2; }
printf '%s\n' "$body"
printf '%s' "$body" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["ok"] is True else 1)'
