#!/usr/bin/env bash
# Add packages to one suite of the apt + rpm repository on R2, then rewrite
# that suite's signed metadata. Never deletes, never overwrites a package.
#
#   publish.sh SUITE PKGDIR SRC_DIGEST     add every .deb/.rpm in PKGDIR
#   publish.sh SUITE --reindex             rebuild metadata from the pool only
#
#   SUITE       stable | edge
#   PKGDIR      output of packaging/linux/build-packages.sh
#   SRC_DIGEST  sha256 of the tunlion binary the packages were built from;
#               stored on each package object so a re-run of the same build
#               is recognised as already published instead of a conflict
#
# Environment: R2_PKG_ENDPOINT, R2_PKG_BUCKET, AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY (bucket access, see r2guard.py), PKG_GPG_KEYID and
# PKG_GPG_PASSFILE with the signing key in GNUPGHOME, and optionally
# PKG_BASE_URL (https://pkg.example.com) to publish rpm/tunlion.repo.
#
# Order of work: check every new package path FIRST and stop before any
# upload if one conflicts; sign the rpms; pull the suite's pool; rebuild the
# metadata from pool + new packages; upload new packages; upload metadata
# with the signed entry points (InRelease, repomd.xml) last.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
guard() { python3 "$here/r2guard.py" "$@"; }
die() { echo "::error::publish: $*" >&2; exit 1; }

[ "$#" -ge 2 ] || die "usage: publish.sh SUITE PKGDIR SRC_DIGEST | publish.sh SUITE --reindex"
suite="$1"
case "$suite" in stable|edge) ;; *) die "suite must be stable or edge, got $suite" ;; esac
reindex=no
if [ "$2" = --reindex ]; then
  reindex=yes
else
  [ "$#" -eq 3 ] || die "usage: publish.sh SUITE PKGDIR SRC_DIGEST"
  pkgdir="$(cd "$2" && pwd)"; digest="$3"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "SRC_DIGEST must be a sha256 hex digest"
fi
: "${PKG_GPG_KEYID:?PKG_GPG_KEYID is required}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# --------------------------------------------- 1. plan and check new paths
declare -a new_keys=() new_files=()
if [ "$reindex" = no ]; then
  shopt -s nullglob
  for f in "$pkgdir"/*.deb; do
    new_keys+=("apt/pool/$suite/t/tunlion/$(basename "$f")"); new_files+=("$f")
  done
  for f in "$pkgdir"/*.rpm; do
    new_keys+=("rpm/$suite/Packages/$(basename "$f")"); new_files+=("$f")
  done
  shopt -u nullglob
  [ "${#new_keys[@]}" -gt 0 ] || die "no .deb or .rpm files in $pkgdir"
  conflicts=0
  declare -a skip=()
  for i in "${!new_keys[@]}"; do
    key="${new_keys[$i]}"
    [ "$(guard classify "$key")" = package ] || die "$key is not a valid package path"
    set +e; guard check-package "$key" "$digest"; rc=$?; set -e
    case "$rc" in
      0) skip[$i]=no ;;
      10) skip[$i]=yes; echo "publish: $key is already published from this build" ;;
      3) conflicts=$((conflicts + 1)) ;;
      *) die "could not check $key (exit $rc)" ;;
    esac
  done
  [ "$conflicts" -eq 0 ] || die "$conflicts package path(s) already exist with different contents; nothing was uploaded. Bump the version and publish again."
fi

# ----------------------------------------------------------- 2. sign rpms
if [ "$reindex" = no ]; then
  for i in "${!new_keys[@]}"; do
    f="${new_files[$i]}"
    [[ "$f" == *.rpm ]] || continue
    [ "${skip[$i]}" = yes ] && continue
    bash "$here/sign-rpm.sh" "$f"
  done
fi

# ------------------------------------------- 3. pull the pool, add the new
guard pull "apt/pool/$suite/" "$work"
guard pull "rpm/$suite/Packages/" "$work"
if [ "$reindex" = no ]; then
  for i in "${!new_keys[@]}"; do
    [ "${skip[$i]}" = yes ] && continue
    mkdir -p "$work/$(dirname "${new_keys[$i]}")"
    cp "${new_files[$i]}" "$work/${new_keys[$i]}"
  done
fi

# ------------------------------------------------------ 4. metadata rebuild
bash "$here/build-metadata.sh" "$work" "$suite"
# The rebuilt metadata must describe the pool exactly before anything goes up.
python3 "$here/check-published.py" local "$work" "$suite"

# ------------------------------------------------------ 5. upload packages
if [ "$reindex" = no ]; then
  for i in "${!new_keys[@]}"; do
    [ "${skip[$i]}" = yes ] && continue
    guard put-package "${new_keys[$i]}" "$work/${new_keys[$i]}" "$digest"
  done
fi

# ------------------------------------------------------ 6. upload metadata
# Indexes first, signed entry points last, so a client never reads an
# InRelease or repomd.xml that names an index not yet uploaded.
dists="apt/dists/$suite"
for f in $(cd "$work" && find "$dists/main" -type f | sort); do
  guard put-meta "$f" "$work/$f"
done
guard put-meta "$dists/Release" "$work/$dists/Release"
guard put-meta "$dists/Release.gpg" "$work/$dists/Release.gpg"
guard put-meta "$dists/InRelease" "$work/$dists/InRelease"
repodata="rpm/$suite/repodata"
for f in $(cd "$work" && find "$repodata" -type f ! -name 'repomd.xml*' | sort); do
  guard put-meta "$f" "$work/$f"
done
guard put-meta "$repodata/repomd.xml.asc" "$work/$repodata/repomd.xml.asc"
guard put-meta "$repodata/repomd.xml" "$work/$repodata/repomd.xml"

if [ -n "${PKG_BASE_URL:-}" ]; then
  sed "s#@BASE_URL@#${PKG_BASE_URL%/}#g" "$here/tunlion.repo.in" > "$work/tunlion.repo"
  guard put-meta "rpm/tunlion.repo" "$work/tunlion.repo"
fi

echo "publish: $suite published"
