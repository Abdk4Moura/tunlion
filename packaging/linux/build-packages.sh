#!/usr/bin/env bash
# Build the tunlion CLI .deb and .rpm from an EXISTING release binary.
#
#   build-packages.sh BINARY VERSION CHANNEL OUTDIR [ARCH]
#
#   BINARY   the static musl tunlion binary (from cli-release.yml or
#            publish-edge.yml; this script never compiles anything)
#   VERSION  package version: 0.9.4 for stable, or the edge form
#            0.9.4+edge.<YYYYMMDDHHMMSS>.g<sha7> (see edge-version.sh)
#   CHANNEL  stable | edge  (written to the install receipt)
#   OUTDIR   receives tunlion_<ver>-1_<arch>.deb and tunlion-<ver>-1.<rpmarch>.rpm
#            (with any '+' in <ver> written as '.')
#   ARCH     amd64 (default) or arm64
#
# Needs nfpm on PATH. Set SOURCE_DATE_EPOCH for reproducible mtimes (defaults
# to the binary's mtime). Prints the two package paths, one per line.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"

die() { echo "build-packages: $*" >&2; exit 1; }
[ "$#" -ge 4 ] || die "usage: build-packages.sh BINARY VERSION CHANNEL OUTDIR [ARCH]"
bin="$1"; version="$2"; channel="$3"; outdir="$4"; arch="${5:-amd64}"

[ -x "$bin" ] || die "$bin is not an executable file"
case "$channel" in stable|edge) ;; *) die "channel must be stable or edge, got $channel" ;; esac
case "$arch" in amd64|arm64) ;; *) die "arch must be amd64 or arm64, got $arch" ;; esac
# Package version grammar shared by dpkg and rpm: no '-' (that separates the
# release), no '~' (would sort below the plain release), no spaces.
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+edge\.[0-9]{14}\.g[0-9a-f]{7,40}|\+ci\.[0-9]+)?$ ]] \
  || die "version '$version' is not 1.2.3 or 1.2.3+edge.<14 digits>.g<sha> (or 1.2.3+ci.N in tests)"
if [ "$channel" = edge ] && [[ "$version" != *+edge.* ]]; then
  die "an edge package must carry an +edge. version, got $version"
fi
if [ "$channel" = stable ] && [[ "$version" == *+edge.* ]]; then
  die "a stable package must not carry an +edge. version, got $version"
fi
if grep -q ELF <<<"$(file "$bin" 2>/dev/null)"; then
  grep -qi "static" <<<"$(file "$bin")" || die "$bin is not a static binary"
fi
command -v nfpm >/dev/null || die "nfpm is required"

mkdir -p "$outdir"
outdir="$(cd "$outdir" && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/completions"

install -m 0755 "$bin" "$stage/tunlion"
epoch="${SOURCE_DATE_EPOCH:-$(stat -c %Y "$bin")}"

# The man page and completions come from the binary itself, the same way the
# Homebrew formula and install.sh produce them. Only an amd64 binary can run
# on the amd64 build host; a cross-arch build reuses nothing and fails here
# loudly rather than shipping an empty page.
"$stage/tunlion" man > "$stage/tunlion.1"
[ -s "$stage/tunlion.1" ] || die "tunlion man produced nothing"
gzip -9n < "$stage/tunlion.1" > "$stage/tunlion.1.gz"
rm "$stage/tunlion.1"
"$stage/tunlion" completions bash > "$stage/completions/tunlion.bash"
"$stage/tunlion" completions zsh > "$stage/completions/_tunlion"
"$stage/tunlion" completions fish > "$stage/completions/tunlion.fish"
install -m 0644 "$repo_root/LICENSE" "$stage/copyright"
install -m 0755 "$here/postinstall.sh" "$stage/postinstall.sh"

export TUNLION_PKG_VERSION="$version"
export TUNLION_PKG_ARCH="$arch"
export SOURCE_DATE_EPOCH="$epoch"

receipt() {
  sed -e "s/@SOURCE@/$1/" -e "s/@CHANNEL@/$channel/" \
    "$here/install-receipt.json.in" > "$stage/install.json"
}

case "$arch" in amd64) rpm_arch=x86_64 ;; arm64) rpm_arch=aarch64 ;; esac
# File names carry the version with '+' spelled '.': a '+' in a URL path is
# read as a space by some S3-style object stores, and apt and dnf fetch these
# by path. The version INSIDE the package keeps its '+'.
fver="${version//+/.}"
deb="$outdir/tunlion_${fver}-1_${arch}.deb"
rpm="$outdir/tunlion-${fver}-1.${rpm_arch}.rpm"

# Each format carries its own receipt, so `tunlion update` names the manager
# that owns the file.
receipt apt
(cd "$stage" && nfpm package --config "$here/nfpm.yaml" --packager deb --target "$deb" >&2)
receipt rpm
(cd "$stage" && nfpm package --config "$here/nfpm.yaml" --packager rpm --target "$rpm" >&2)

echo "$deb"
echo "$rpm"
