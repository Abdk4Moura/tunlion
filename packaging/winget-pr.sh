#!/usr/bin/env bash
# Keep exactly one open winget-pkgs submission for Abdk4Moura.Tunlion.
#
#   packaging/winget-pr.sh <version> <rendered-manifest-dir>
#
# winget-pkgs takes one package version per PR, and duplicates of a pending
# submission are not wanted (winget-pkgs README.md, doc/FirstContribution.md).
# So every release reuses ONE fork branch: the branch is rebuilt from the
# current upstream master plus only the new version folder and force-pushed,
# which replaces the previous version in the open PR. The open PR's title and
# body then name the new version; with no open PR from that branch, one opens.
#
# Sourcing this file defines the functions without running anything, which is
# what packaging/test-winget-pr.sh does with a stubbed `gh`.
set -euo pipefail

WINGET_UPSTREAM="microsoft/winget-pkgs"
WINGET_BRANCH="abdk4moura-tunlion"
WINGET_PKG_DIR="manifests/a/Abdk4Moura/Tunlion"

# The one decision: given the fork owner, print `update <number>` when an open
# winget-pkgs PR already comes from <owner>:$WINGET_BRANCH, else `create`.
# A PR from another owner's branch of the same name is not ours.
winget_pr_action() {
  local owner="$1" number
  case "$owner" in
    ""|*[!A-Za-z0-9-]*) echo "winget_pr_action: bad owner '$owner'" >&2; return 2 ;;
  esac
  number=$(gh pr list --repo "$WINGET_UPSTREAM" --state open --head "$WINGET_BRANCH" \
    --json number,headRepositoryOwner \
    --jq "[.[] | select(.headRepositoryOwner.login == \"$owner\")] | .[0].number // empty")
  if [ -n "$number" ]; then echo "update $number"; else echo create; fi
}

# Title per winget-pkgs convention: "New package" until upstream master has the
# package folder, "New version" after that.
winget_pr_title() {
  local version="$1" upstream_checkout="$2"
  if [ -d "$upstream_checkout/$WINGET_PKG_DIR" ]; then
    echo "New version: Abdk4Moura.Tunlion version $version"
  else
    echo "New package: Abdk4Moura.Tunlion version $version"
  fi
}

winget_pr_submit() {
  local version="$1" manifests="$2" me fork_url work title body action
  [ -f "$manifests/Abdk4Moura.Tunlion.yaml" ] || { echo "no manifests in $manifests" >&2; return 1; }
  gh repo fork "$WINGET_UPSTREAM" --clone=false >/dev/null 2>&1 || true
  me=$(gh api user --jq .login)
  # Base the branch on current upstream master, so the PR diff is only the
  # version folder this release adds.
  gh repo sync "$me/winget-pkgs" --source "$WINGET_UPSTREAM" --branch master
  fork_url="${WINGET_FORK_GIT:-https://github.com/$me/winget-pkgs}"
  work=$(mktemp -d)
  git clone -q --depth 1 --branch master "$fork_url" "$work"
  title=$(winget_pr_title "$version" "$work")
  git -C "$work" checkout -q -B "$WINGET_BRANCH"
  mkdir -p "$work/$WINGET_PKG_DIR/$version"
  cp "$manifests"/*.yaml "$work/$WINGET_PKG_DIR/$version/"
  git -C "$work" add "$WINGET_PKG_DIR/$version"
  git -C "$work" commit -q -m "$title"
  git -C "$work" push -q --force origin "HEAD:refs/heads/$WINGET_BRANCH"
  body="Adds Abdk4Moura.Tunlion $version (portable zip, x64). P2P file transfer CLI; binaries built and attested by GitHub Actions in https://github.com/Abdk4Moura/tunlion. Privacy statement: https://github.com/Abdk4Moura/tunlion/blob/main/PRIVACY.md (PrivacyUrl in the default locale manifest). This PR carries only the latest version; each new release replaces it here instead of opening another PR."
  action=$(winget_pr_action "$me")
  case "$action" in
    update\ *)
      gh pr edit "${action#update }" --repo "$WINGET_UPSTREAM" --title "$title" --body "$body"
      echo "updated winget-pkgs PR #${action#update } to $version" ;;
    create)
      gh pr create --repo "$WINGET_UPSTREAM" --base master --head "$me:$WINGET_BRANCH" \
        --title "$title" --body "$body" ;;
  esac
  rm -rf "$work"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  winget_pr_submit "${1:?usage: winget-pr.sh <version> <manifest-dir>}" "${2:?usage: winget-pr.sh <version> <manifest-dir>}"
fi
