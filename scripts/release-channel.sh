#!/usr/bin/env bash
# The one release-channel rule: given a release tag, print its channel.
#
#   release-channel.sh cli-v0.9.5          -> stable
#   release-channel.sh cli-v0.9.5-beta.1   -> prerelease
#   release-channel.sh desktop-v1.2.3-rc.1 -> prerelease
#
# The version is the tag without its channel prefix (cli-v or desktop-v);
# a hyphen anywhere in the version marks a prerelease. Testing the whole
# tag instead would mark every release a prerelease, because the prefixes
# themselves contain a hyphen. Every release workflow calls this script
# rather than copying the rule. The standalone installers (install.sh,
# install.ps1) embed an equivalent check because they are single files
# fetched on their own; keep their outcome the same: stable is a plain
# numeric version, anything hyphenated is a prerelease.
set -euo pipefail

channel() {
  local version=$1
  version=${version#cli-v}
  version=${version#desktop-v}
  case "$version" in
    *-*) echo prerelease ;;
    *) echo stable ;;
  esac
}

if [ "${1:-}" = "--self-test" ]; then
  fail=0
  check() {
    got=$(channel "$1")
    if [ "$got" != "$2" ]; then
      echo "FAIL $1: got $got want $2" >&2
      fail=1
    fi
  }
  check "cli-v0.9.5" stable
  check "cli-v0.9.5-beta.1" prerelease
  check "desktop-v1.2.3" stable
  check "desktop-v1.2.3-rc.1" prerelease
  check "1.2.3" stable
  check "1.2.3-beta" prerelease
  [ "$fail" = 0 ] && echo "release-channel self-test: ok"
  exit "$fail"
fi

[ $# -eq 1 ] || { echo "usage: release-channel.sh TAG" >&2; exit 2; }
channel "$1"
