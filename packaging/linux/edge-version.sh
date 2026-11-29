#!/usr/bin/env bash
# Print the edge package version for a commit:
#
#   <cli/Cargo.toml version>+edge.<commit time, UTC YYYYMMDDHHMMSS>.g<sha7>
#
# e.g. 0.9.4+edge.20261129171500.g1a2b3c4. It sorts above the stable 0.9.4 it
# was built after and below 0.9.5, in both dpkg and rpm ordering, and two
# edge builds of one Cargo version sort by commit time.
#
#   edge-version.sh [COMMIT]   (default HEAD; run inside the repo; COMMIT must be fetched)
set -euo pipefail
commit="${1:-HEAD}"
# Read the version AT that commit, not from the working tree.
ver="$(git show "$commit:cli/Cargo.toml" | sed -n 's/^version *= *"\([^"]*\)".*/\1/p' | head -n 1)"
[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "edge-version: cli/Cargo.toml version '$ver' is not X.Y.Z" >&2; exit 1; }
ts="$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S "$commit")"
sha="$(git rev-parse --short=7 "$commit")"
echo "${ver}+edge.${ts}.g${sha}"
