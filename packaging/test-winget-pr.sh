#!/usr/bin/env bash
# Tests packaging/winget-pr.sh against a stubbed `gh` and a local bare repo
# standing in for the winget-pkgs fork. Nothing here talks to GitHub.
#
#   bash packaging/test-winget-pr.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2] got [$3]"; fails=$((fails + 1)); fi
}

# ------------------------------------------------------------- stubbed gh
# Answers only the calls winget-pr.sh makes; any other call fails the test.
# `pr list` serves $T/prs.json through the caller's --jq filter.
mkdir -p "$T/bin"
cat > "$T/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "$STUB_LOG"
case "$1 $2" in
  "repo fork"|"repo sync") exit 0 ;;
  "api user") echo Abdk4Moura ;;
  "pr list")
    jq_expr=""
    while [ $# -gt 0 ]; do [ "$1" = --jq ] && jq_expr="$2"; shift; done
    jq -r "$jq_expr" "$STUB_PRS" ;;
  "pr create"|"pr edit") exit 0 ;;
  *) echo "unexpected gh call: $*" >&2; exit 97 ;;
esac
STUB
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH" STUB_LOG="$T/gh.log" STUB_PRS="$T/prs.json"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

# shellcheck source=packaging/winget-pr.sh
. "$HERE/winget-pr.sh"
set +e

# ------------------------------------------------------- winget_pr_action
pr() { printf '{"number":%s,"headRepositoryOwner":{"login":"%s"}}' "$1" "$2"; }
echo '[]' > "$STUB_PRS"
check "no open PR -> create" "create" "$(winget_pr_action Abdk4Moura)"
echo "[$(pr 519707 Abdk4Moura)]" > "$STUB_PRS"
check "our open PR -> update it" "update 519707" "$(winget_pr_action Abdk4Moura)"
echo "[$(pr 600001 someone-else)]" > "$STUB_PRS"
check "same branch name, other owner -> create" "create" "$(winget_pr_action Abdk4Moura)"
echo "[$(pr 600001 someone-else),$(pr 519707 Abdk4Moura)]" > "$STUB_PRS"
check "ours among others -> update ours" "update 519707" "$(winget_pr_action Abdk4Moura)"
: > "$STUB_LOG"
winget_pr_action 'x" or true' >/dev/null 2>&1
check "malformed owner refused before any gh call" "2 0" "$? $(wc -l < "$STUB_LOG")"
echo '[]' > "$STUB_PRS"; : > "$STUB_LOG"; winget_pr_action Abdk4Moura >/dev/null
check "queries open PRs from the fixed branch" "1" "$(grep -c -- 'pr list --repo microsoft/winget-pkgs --state open --head abdk4moura-tunlion' "$STUB_LOG")"

# -------------------------------------------------------- winget_pr_title
mkdir -p "$T/up-new" "$T/up-known/manifests/a/Abdk4Moura/Tunlion/0.9.10"
check "title before acceptance" "New package: Abdk4Moura.Tunlion version 0.9.10" "$(winget_pr_title 0.9.10 "$T/up-new")"
check "title after acceptance" "New version: Abdk4Moura.Tunlion version 0.9.11" "$(winget_pr_title 0.9.11 "$T/up-known")"

# ------------------------------------------------ winget_pr_submit, end to end
git init -q --bare -b master "$T/fork.git"
git clone -q "file://$T/fork.git" "$T/seed" 2>/dev/null
echo upstream > "$T/seed/README.md"
git -C "$T/seed" add README.md && git -C "$T/seed" commit -q -m upstream && git -C "$T/seed" push -q origin master
export WINGET_FORK_GIT="file://$T/fork.git"
manifests() { # manifests <version> -> dir with the three files
  local d="$T/m-$1"; mkdir -p "$d"
  for f in Abdk4Moura.Tunlion.yaml Abdk4Moura.Tunlion.installer.yaml Abdk4Moura.Tunlion.locale.en-US.yaml; do
    echo "PackageVersion: \"$1\"" > "$d/$f"
  done
  echo "$d"
}
tree() { git -C "$T/fork.git" ls-tree -r --name-only abdk4moura-tunlion | grep '^manifests/' | sed 's#/[^/]*$##' | sort -u | tr '\n' ' '; }

# First release: no open PR, so one opens from the fixed branch.
echo '[]' > "$STUB_PRS"; : > "$STUB_LOG"
winget_pr_submit 0.9.9 "$(manifests 0.9.9)" >/dev/null
check "first release: branch holds only 0.9.9" "manifests/a/Abdk4Moura/Tunlion/0.9.9 " "$(tree)"
check "first release: one PR created from the fixed branch" "1" "$(grep -c -- 'pr create --repo microsoft/winget-pkgs --base master --head Abdk4Moura:abdk4moura-tunlion --title New package: Abdk4Moura.Tunlion version 0.9.9' "$STUB_LOG")"
check "first release: no edit" "0" "$(grep -c 'pr edit' "$STUB_LOG")"
check "first release: fork synced to upstream first" "1" "$(grep -c 'repo sync Abdk4Moura/winget-pkgs --source microsoft/winget-pkgs --branch master' "$STUB_LOG")"

# Next release: the PR is open, so it is updated and no second PR opens.
echo "[$(pr 600123 Abdk4Moura)]" > "$STUB_PRS"; : > "$STUB_LOG"
winget_pr_submit 0.9.10 "$(manifests 0.9.10)" >/dev/null
check "next release: 0.9.9 folder replaced by 0.9.10" "manifests/a/Abdk4Moura/Tunlion/0.9.10 " "$(tree)"
check "next release: branch is upstream plus one commit" "2" "$(git -C "$T/fork.git" rev-list --count abdk4moura-tunlion)"
check "next release: open PR retitled" "1" "$(grep -c -- 'pr edit 600123 --repo microsoft/winget-pkgs --title New package: Abdk4Moura.Tunlion version 0.9.10' "$STUB_LOG")"
check "next release: no new PR" "0" "$(grep -c 'pr create' "$STUB_LOG")"

# Missing manifests: stops before touching gh.
: > "$STUB_LOG"
winget_pr_submit 0.9.11 "$T/nowhere" >/dev/null 2>&1
check "missing manifests refused before any gh call" "1 0" "$? $(wc -l < "$STUB_LOG")"

if [ "$fails" -ne 0 ]; then echo "test-winget-pr: $fails FAILED"; exit 1; fi
echo "test-winget-pr: PASS"
