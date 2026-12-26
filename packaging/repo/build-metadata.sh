#!/usr/bin/env bash
# Regenerate one suite's apt and rpm metadata from its package pool.
#
#   build-metadata.sh ROOT SUITE
#
# The pool is the only source of truth: every run rebuilds the metadata from
# the package files under ROOT, so the same pool always gives the same package
# indexes (that is what check-published.py relies on).
#
#   ROOT/apt/pool/SUITE/t/tunlion/*.deb   ->  ROOT/apt/dists/SUITE/...
#   ROOT/rpm/SUITE/Packages/*.rpm         ->  ROOT/rpm/SUITE/repodata/...
#
# Signing: when PKG_GPG_KEYID is set, Release is signed (InRelease and
# Release.gpg) and repomd.xml gets repomd.xml.asc, with the key in the current
# GNUPGHOME; PKG_GPG_PASSFILE holds its passphrase (may be empty). Without
# PKG_GPG_KEYID nothing is signed (check-published.py compares indexes only).
#
# Needs apt-ftparchive (apt-utils), createrepo_c, gpg and python3.
set -euo pipefail

die() { echo "build-metadata: $*" >&2; exit 1; }
[ "$#" -eq 2 ] || die "usage: build-metadata.sh ROOT SUITE"
root="$(cd "$1" && pwd)"; suite="$2"
case "$suite" in stable|edge) ;; *) die "suite must be stable or edge, got $suite" ;; esac
here="$(cd "$(dirname "$0")" && pwd)"

gpg_sign() { # MODE IN OUT ; MODE = clearsign | detach
  local mode="$1" in="$2" out="$3"
  local args=(--batch --yes --pinentry-mode loopback --local-user "$PKG_GPG_KEYID" --digest-algo SHA512)
  if [ -n "${PKG_GPG_PASSFILE:-}" ]; then args+=(--passphrase-file "$PKG_GPG_PASSFILE"); fi
  case "$mode" in
    clearsign) gpg "${args[@]}" --clearsign --output "$out" "$in" ;;
    detach) gpg "${args[@]}" --armor --detach-sign --output "$out" "$in" ;;
  esac
}

# ------------------------------------------------------------------- apt --
apt_root="$root/apt"
pool="pool/$suite"
mkdir -p "$apt_root/$pool"
dists="$apt_root/dists/$suite"
rm -rf "$dists"
archs="amd64"
if grep -q . <<<"$(find "$apt_root/$pool" -name '*_arm64.deb')"; then archs="amd64 arm64"; fi
for arch in $archs; do
  out="$dists/main/binary-$arch"
  mkdir -p "$out"
  # Run from the apt root so Filename: is pool/<suite>/..., relative to it.
  (cd "$apt_root" && apt-ftparchive --arch "$arch" packages "$pool") \
    | python3 "$here/sort-packages.py" > "$out/Packages"
  gzip -9n < "$out/Packages" > "$out/Packages.gz"
done
cat > "$apt_root/.release.conf" <<EOF
APT::FTPArchive::Release::Origin "Tunlion";
APT::FTPArchive::Release::Label "Tunlion";
APT::FTPArchive::Release::Suite "$suite";
APT::FTPArchive::Release::Codename "$suite";
APT::FTPArchive::Release::Architectures "$archs";
APT::FTPArchive::Release::Components "main";
APT::FTPArchive::Release::Description "Tunlion CLI packages ($suite)";
EOF
(cd "$dists" && apt-ftparchive -c "$apt_root/.release.conf" release . > "$apt_root/.Release.tmp")
rm -f "$apt_root/.release.conf"
mv "$apt_root/.Release.tmp" "$dists/Release"
if [ -n "${PKG_GPG_KEYID:-}" ]; then
  gpg_sign clearsign "$dists/Release" "$dists/InRelease"
  gpg_sign detach "$dists/Release" "$dists/Release.gpg"
fi

# ------------------------------------------------------------------- rpm --
rpm_root="$root/rpm/$suite"
mkdir -p "$rpm_root/Packages"
rm -rf "$rpm_root/repodata"
# gzip, not the zstd default of newer createrepo_c: older dnf and yum read it,
# and check-published.py parses it with the standard library.
createrepo_c --quiet --general-compress-type=gz --no-database "$rpm_root" >/dev/null
if [ -n "${PKG_GPG_KEYID:-}" ]; then
  gpg_sign detach "$rpm_root/repodata/repomd.xml" "$rpm_root/repodata/repomd.xml.asc"
fi

echo "build-metadata: $suite rebuilt from $(find "$apt_root/$pool" -name '*.deb' | wc -l) deb and $(find "$rpm_root/Packages" -name '*.rpm' | wc -l) rpm files" >&2
