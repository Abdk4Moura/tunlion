#!/usr/bin/env bash
# End-to-end proof of the apt + rpm repository, signature checks ON.
#
#   e2e.sh TUNLION_BINARY
#
# Runs the REAL publish path (publish.sh, r2guard.py, build-metadata.sh)
# against a local S3 server (moto) that also serves the bucket over plain
# http, with a throwaway signing key generated here. Then, in a Debian and a
# Fedora container:
#   - install tunlion from the stable suite (apt signed-by keyring; dnf
#     gpgcheck=1 and repo_gpgcheck=1), run `tunlion --version`;
#   - `tunlion update` prints the package manager's command and leaves
#     /usr/bin/tunlion byte-identical; `update --check --json` names the source;
#   - upgrade N -> N+1 (same binary, bumped version) and see the postinst
#     restart advice for a running daemon;
#   - switch to the edge suite, install, upgrade edge N -> N+1;
#   - a repository signed by a different key is refused.
# And on the host, the negative tests: a changed package under an existing
# version is refused and the object is untouched, a re-run of the same build
# is a no-op, the guard refuses deletes and out-of-layout writes, the publish
# scripts contain no delete call, and check-published.py catches a tampered
# index.
#
# Needs: docker, moto_server, aws (CLI v2), nfpm, apt-ftparchive, createrepo_c, rpm, gpg,
# python3, curl. Leaves nothing running (trap).
set -euo pipefail

bin="$(readlink -f "$1")"
here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
W="$(mktemp -d)"
DEB_IMAGE="${DEB_IMAGE:-debian:12}"
RPM_IMAGE="${RPM_IMAGE:-fedora:41}"
# The local S3 server: moto's standalone server (pip install 'moto[server]').
# It serves objects over plain http without auth, like the public custom
# domain does on R2.
S3_SERVER="${S3_SERVER:-moto_server}"
PORT="${S3_PORT:-9000}"
s3_pid=""

pass=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo; echo "=== $*"; }
cleanup() {
  docker rm -f pkg-deb pkg-rpm >/dev/null 2>&1 || true
  [ -n "$s3_pid" ] && kill "$s3_pid" 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT

# ------------------------------------------------------------- signing keys
step "throwaway signing keys"
export GNUPGHOME="$W/gen"
mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase "e2e-pass" \
  --quick-gen-key "Tunlion CI Test <ci@invalid>" rsa3072 sign 1d
gpg --batch --pinentry-mode loopback --passphrase "e2e-pass" --armor --export-secret-keys > "$W/test-secret.asc"
gpg --batch --armor --export > "$W/test-key.asc"
WRONG="$W/wrong"; mkdir -p "$WRONG"; chmod 700 "$WRONG"
GNUPGHOME="$WRONG" gpg --batch --pinentry-mode loopback --passphrase "" \
  --quick-gen-key "Not Tunlion <wrong@invalid>" rsa3072 sign 1d
GNUPGHOME="$WRONG" gpg --batch --armor --export > "$W/wrong-key.asc"
unset GNUPGHOME
eval "$(PKG_GPG_PRIVATE_KEY="$(cat "$W/test-secret.asc")" PKG_GPG_PASSPHRASE="e2e-pass" \
  bash "$here/import-key.sh" "$W/signer" | sed 's/^/export /')"
ok "test key $PKG_GPG_KEYID imported through import-key.sh"

# -------------------------------------------------------------------- MinIO
step "local S3 server"
export AWS_ACCESS_KEY_ID=e2e-access AWS_SECRET_ACCESS_KEY=e2e-secret-key AWS_DEFAULT_REGION=us-east-1
export R2_PKG_ENDPOINT="http://127.0.0.1:$PORT" R2_PKG_BUCKET=tunlion-pkg
"$S3_SERVER" -H 127.0.0.1 -p "$PORT" > "$W/s3.log" 2>&1 &
s3_pid=$!
up=no
for _ in $(seq 60); do curl -fs "$R2_PKG_ENDPOINT/" >/dev/null && { up=yes; break; }; sleep 1; done
[ "$up" = yes ] || { cat "$W/s3.log"; fail "the local S3 server did not start"; }
aws --endpoint-url "$R2_PKG_ENDPOINT" s3api create-bucket --bucket "$R2_PKG_BUCKET" >/dev/null
# Anonymous read, like the public custom domain on R2.
cat > "$W/policy.json" <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::$R2_PKG_BUCKET/*"]}]}
EOF
aws --endpoint-url "$R2_PKG_ENDPOINT" s3api put-bucket-policy --bucket "$R2_PKG_BUCKET" --policy "file://$W/policy.json"
BASE="$R2_PKG_ENDPOINT/$R2_PKG_BUCKET"
ok "bucket served at $BASE"

# ----------------------------------------------------------------- packages
step "packages: two stable and two edge versions around one binary"
core="$("$bin" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
[ -n "$core" ] || fail "cannot read a version from $bin --version"
S1="$core+ci.1"; S2="$core+ci.2"
E1="$core+edge.20260101000000.gaaaaaaa"; E2="$core+edge.20260102000000.gbbbbbbb"
digest="$(sha256sum "$bin" | cut -d' ' -f1)"
build() { bash "$repo_root/packaging/linux/build-packages.sh" "$bin" "$1" "$2" "$W/pkgs/$1" >/dev/null; }
build "$S1" stable; build "$S2" stable; build "$E1" edge; build "$E2" edge
ok "built deb+rpm for $S1 $S2 $E1 $E2"

publish() { bash "$here/publish.sh" "$1" "$W/pkgs/$2" "${3:-$digest}"; }
publish stable "$S1"
publish edge "$E1"
python3 "$here/check-published.py" remote stable --keyring "$W/test-key.asc"
python3 "$here/check-published.py" remote edge --keyring "$W/test-key.asc"
ok "published $S1 (stable) and $E1 (edge); remote metadata matches the pool"

# Container stages are skipped with E2E_HOST_ONLY=1 (a quick local run of the
# publish path and its negatives); CI always runs them.
if [ "${E2E_HOST_ONLY:-0}" != 1 ]; then
# --------------------------------------------------------------- containers
docker rm -f pkg-deb pkg-rpm >/dev/null 2>&1 || true
docker run -d --name pkg-deb --network host "$DEB_IMAGE" sleep infinity >/dev/null
docker run -d --name pkg-rpm --network host "$RPM_IMAGE" sleep infinity >/dev/null
dx() { docker exec -i pkg-deb bash -euo pipefail -c "$1"; }
rx() { docker exec -i pkg-rpm bash -euo pipefail -c "$1"; }
docker cp "$W/test-key.asc" pkg-deb:/tmp/tunlion.asc
docker cp "$W/wrong-key.asc" pkg-deb:/tmp/wrong.asc
docker cp "$W/test-key.asc" pkg-rpm:/tmp/tunlion.asc
docker cp "$W/wrong-key.asc" pkg-rpm:/tmp/wrong.asc

sources() { # SUITE
  cat <<EOF
Types: deb
URIs: $BASE/apt
Suites: $1
Components: main
Signed-By: /etc/apt/keyrings/tunlion.asc
EOF
}
repofile() { # stable-enabled edge-enabled
  sed -e "s#@BASE_URL@#$BASE#g" \
      -e "s#^gpgkey=.*#gpgkey=file:///etc/pki/rpm-gpg/tunlion.asc#" "$here/tunlion.repo.in" \
    | awk -v s="$1" -v e="$2" '/^\[tunlion\]/{sec="s"} /^\[tunlion-edge\]/{sec="e"} /^enabled=/{print "enabled=" (sec=="s"?s:e); next} {print}'
}

step "apt: install from stable with signed-by"
dx "install -d -m 0755 /etc/apt/keyrings && install -m 0644 /tmp/tunlion.asc /etc/apt/keyrings/tunlion.asc"
sources stable | docker exec -i pkg-deb tee /etc/apt/sources.list.d/tunlion.sources >/dev/null
dx "! grep -rqs 'trusted=yes\|Trusted: yes\|allow-insecure' /etc/apt/sources.list /etc/apt/sources.list.d"
dx "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q tunlion"
dx "tunlion --version"
[ "$(dx "dpkg-query -W -f '\${Version}' tunlion")" = "$S1-1" ] || fail "apt installed the wrong version"
ok "apt-get install tunlion ($S1) with signature verification on"

step "rpm: install from stable with gpgcheck=1 and repo_gpgcheck=1"
rx "install -D -m 0644 /tmp/tunlion.asc /etc/pki/rpm-gpg/tunlion.asc"
repofile 1 0 | docker exec -i pkg-rpm tee /etc/yum.repos.d/tunlion.repo >/dev/null
rx "grep -q '^gpgcheck=1' /etc/yum.repos.d/tunlion.repo && grep -q '^repo_gpgcheck=1' /etc/yum.repos.d/tunlion.repo"
rx "! grep -qs 'gpgcheck=0' /etc/yum.repos.d/tunlion.repo"
rx "dnf -y -q install tunlion"
rx "tunlion --version"
[ "$(rx "rpm -q --qf '%{VERSION}-%{RELEASE}' tunlion")" = "$S1-1" ] || fail "dnf installed the wrong version"
rx "rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}' tunlion | grep -qi 'key id'"
ok "dnf install tunlion ($S1) with gpgcheck=1 repo_gpgcheck=1, signed package"

# ------------------------------------------------------- tunlion update
check_update() { # EXEC-FN SOURCE CHANNEL HINT
  local x="$1" src="$2" chan="$3" hint="$4"
  local before after out json
  before="$($x "sha256sum /usr/bin/tunlion | cut -d' ' -f1")"
  out="$($x "tunlion update 2>&1" || true)"
  echo "$out"
  grep -qF "$hint" <<<"$out" || fail "$src: tunlion update did not print '$hint'"
  after="$($x "sha256sum /usr/bin/tunlion | cut -d' ' -f1")"
  [ "$before" = "$after" ] || fail "$src: tunlion update changed /usr/bin/tunlion"
  json="$($x "tunlion --json update --check")"
  echo "$json"
  python3 - "$json" "$src" "$chan" "$hint" <<'EOF'
import json, sys
v = json.loads(sys.argv[1]); src, chan, hint = sys.argv[2:5]
assert v["ok"] is True and v["verb"] == "update", v
assert v["source"] == src, v
assert v["channel"] == chan, v
assert v["detected_by"] == "receipt" and v["receipt"] == "/usr/share/tunlion/install.json", v
assert v["action"] == "package-manager" and v["command"] == hint, v
EOF
  out="$($x "tunlion update --beta 2>&1" || true)"
  grep -q "changes nothing here, because $src manages this copy" <<<"$out" || fail "$src: --beta did not explain the suite switch"
  [ "$($x "sha256sum /usr/bin/tunlion | cut -d' ' -f1")" = "$before" ] || fail "$src: update --beta changed the binary"
}
step "tunlion update on package installs"
check_update dx apt stable "sudo apt update && sudo apt install --only-upgrade tunlion"
ok "apt: update prints the apt command, binary unchanged, --check --json names apt/stable"
check_update rx rpm stable "sudo dnf upgrade tunlion"
ok "rpm: update prints the dnf command, binary unchanged, --check --json names rpm/stable"

step "a copy outside the package still self-updates"
for x in dx rx; do
  $x "mkdir -p /root/.local/bin /root/.local/share/tunlion && cp /usr/bin/tunlion /root/.local/bin/tunlion"
  $x "printf '%s' '{\"source\":\"install-sh\",\"channel\":\"stable\",\"pkg\":\"tunlion\",\"bin\":\"/root/.local/bin/tunlion\"}' > /root/.local/share/tunlion/install.json"
  $x "cp /usr/bin/tunlion /usr/local/bin/tunlion-copy && mv /usr/local/bin/tunlion-copy /usr/local/bin/tunlion"
  # --check --json reaches the release API for a self-updating copy. Its
  # answer (or a network error) does not matter here; the decision does.
  for exe in /root/.local/bin/tunlion /usr/local/bin/tunlion; do
    out="$($x "$exe --json update --check 2>/dev/null || true")"
    echo "$exe: $out"
    python3 - "$out" "$exe" <<'EOF'
import json, sys
out, exe = sys.argv[1], sys.argv[2]
v = json.loads(out.strip().splitlines()[-1])
want = "install-sh" if "/.local/" in exe else "self-installed"
if v.get("ok") is False:
    # The release lookup failed (rate limit or no network): the classification
    # is still checked through the human form below.
    sys.exit(0)
assert v["source"] == want, v
assert v["action"] == "self-update", v
EOF
    human="$($x "$exe update --check 2>&1 || true")"
    echo "$human"
    grep -q "manages this file" <<<"$human" && fail "$exe was treated as package-managed"
    # The classification line is printed before the release lookup, so it is
    # there even when the GitHub API is rate limited.
    if [ "$exe" = /root/.local/bin/tunlion ]; then
      grep -q "installed by install-sh, channel stable, from /root/.local/share/tunlion/install.json" <<<"$human" \
        || fail "$exe: no install-sh classification"
    else
      grep -q "installed manually, channel unknown, no install receipt" <<<"$human" \
        || fail "$exe: not classified as self-installed"
    fi
  done
  $x "rm -f /usr/local/bin/tunlion /root/.local/bin/tunlion"
done
ok "install-sh and unmanaged copies take the self-update path"

# ---------------------------------------------------------- upgrade N -> N+1
step "upgrade stable $S1 -> $S2, with a daemon running"
for x in dx rx; do
  $x "mkdir -p /tmp/fake && printf '#!/bin/sh\nwhile :; do sleep 5; done\n' > /tmp/fake/tunlion && chmod +x /tmp/fake/tunlion"
  $x "(/tmp/fake/tunlion up >/dev/null 2>&1 & echo \$! > /tmp/fake/pid) ; sleep 0.5"
  # The stand-in must look like `tunlion up` to the package script's /proc scan.
  # By its recorded pid: a /proc grep for the name would match the grep itself.
  $x "tr '\\000' ' ' < /proc/\$(cat /tmp/fake/pid)/cmdline | grep -q '/tmp/fake/tunlion up'" \
    || fail "the stand-in daemon is not running"
done
publish stable "$S2"
out="$(dx "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade tunlion 2>&1" || true)"
echo "$out"
[ "$(dx "dpkg-query -W -f '\${Version}' tunlion")" = "$S2-1" ] || fail "apt did not upgrade to $S2"
grep -q "still on the previous binary" <<<"$out" || fail "apt postinst printed no restart advice"
dx "tunlion --version"
ok "apt upgrade $S1 -> $S2, postinst printed the restart advice"
out="$(rx "dnf -y --refresh upgrade tunlion 2>&1" || true)"
echo "$out"
[ "$(rx "rpm -q --qf '%{VERSION}-%{RELEASE}' tunlion")" = "$S2-1" ] || fail "dnf did not upgrade to $S2"
grep -q "still on the previous binary" <<<"$out" || fail "rpm %post printed no restart advice"
rx "tunlion --version"
ok "dnf upgrade $S1 -> $S2, %post printed the restart advice"
for x in dx rx; do $x "kill \$(cat /tmp/fake/pid) 2>/dev/null || true"; done

step "edge suite: switch, install $E1, upgrade to $E2"
sources edge | docker exec -i pkg-deb tee /etc/apt/sources.list.d/tunlion.sources >/dev/null
dx "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q tunlion"
[ "$(dx "dpkg-query -W -f '\${Version}' tunlion")" = "$E1-1" ] || fail "apt did not move to edge $E1"
repofile 0 1 | docker exec -i pkg-rpm tee /etc/yum.repos.d/tunlion.repo >/dev/null
rx "dnf -y -q --refresh distro-sync tunlion || dnf -y -q --refresh upgrade tunlion"
[ "$(rx "rpm -q --qf '%{VERSION}-%{RELEASE}' tunlion")" = "$E1-1" ] || fail "dnf did not move to edge $E1"
check_update dx apt edge "sudo apt update && sudo apt install --only-upgrade tunlion"
check_update rx rpm edge "sudo dnf upgrade tunlion"
publish edge "$E2"
dx "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade tunlion"
[ "$(dx "dpkg-query -W -f '\${Version}' tunlion")" = "$E2-1" ] || fail "apt did not upgrade edge to $E2"
rx "dnf -y -q --refresh upgrade tunlion"
[ "$(rx "rpm -q --qf '%{VERSION}-%{RELEASE}' tunlion")" = "$E2-1" ] || fail "dnf did not upgrade edge to $E2"
dx "tunlion --version"; rx "tunlion --version"
ok "edge: stable -> $E1 -> $E2 on apt and dnf, receipts say channel edge"

# ---------------------------------------------------- signature negatives
step "a repository signed by another key is refused"
dx "install -m 0644 /tmp/wrong.asc /etc/apt/keyrings/tunlion.asc && rm -rf /var/lib/apt/lists/*"
out="$(dx "apt-get update -q 2>&1 && echo rc=0 || echo rc=\$?")"
echo "$out"
grep -q "rc=0$" <<<"$out" && fail "apt-get update succeeded with the wrong key"
grep -qi "NO_PUBKEY\|is not signed" <<<"$out" || fail "apt failed, but not on the signature"
dx "apt-cache madison tunlion | grep -qF '$BASE'" && fail "apt still offers tunlion from a repository it cannot verify"
ok "apt refuses the suite when the keyring holds a different key"
dx "install -m 0644 /tmp/tunlion.asc /etc/apt/keyrings/tunlion.asc && apt-get update -q >/dev/null"
rx "install -m 0644 /tmp/wrong.asc /etc/pki/rpm-gpg/tunlion.asc && rpm -e gpg-pubkey --allmatches >/dev/null 2>&1 || true"
# Only our repository, so a flaky distro mirror cannot make this pass.
out="$(rx "dnf -y --refresh --disablerepo='*' --enablerepo=tunlion-edge makecache 2>&1 \
  && dnf -y --disablerepo='*' --enablerepo=tunlion-edge reinstall tunlion 2>&1 && echo rc=0 || echo rc=\$?")"
echo "$out"
grep -q "rc=0$" <<<"$out" && fail "dnf accepted metadata or a package signed by a key it does not trust"
grep -qiE "signature|gpg|pgp|public key|NOKEY" <<<"$out" || fail "dnf failed, but not on the signature"
rx "install -m 0644 /tmp/tunlion.asc /etc/pki/rpm-gpg/tunlion.asc && rpm --import /etc/pki/rpm-gpg/tunlion.asc"
ok "dnf refuses repomd/packages when gpgkey is a different key"

else
  publish stable "$S2"
  publish edge "$E2"
fi

# -------------------------------------------------- add-only negatives
step "publish refuses to overwrite an existing package path"
key="apt/pool/stable/t/tunlion/tunlion_${S2//+/.}-1_amd64.deb"
etag() { aws --endpoint-url "$R2_PKG_ENDPOINT" s3api head-object --bucket "$R2_PKG_BUCKET" --key "$1" --query ETag --output text; }
before="$(etag "$key")"
cp "$bin" "$W/tampered"; printf 'tampered' >> "$W/tampered"
bash "$repo_root/packaging/linux/build-packages.sh" "$W/tampered" "$S2" stable "$W/pkgs/tampered" >/dev/null
tdigest="$(sha256sum "$W/tampered" | cut -d' ' -f1)"
if bash "$here/publish.sh" stable "$W/pkgs/tampered" "$tdigest" > "$W/refuse.log" 2>&1; then
  cat "$W/refuse.log"; fail "publish overwrote $key"
fi
cat "$W/refuse.log"
grep -q "already exist with different contents" "$W/refuse.log" || fail "publish failed, but not with the overwrite refusal"
grep -q "r2guard: added\|r2guard: wrote" "$W/refuse.log" && fail "publish uploaded something before refusing"
[ "$(etag "$key")" = "$before" ] || fail "$key changed"
ok "a different package under an existing version is refused before any upload; object untouched"

publish stable "$S2" > "$W/rerun.log" 2>&1 || { cat "$W/rerun.log"; fail "re-running the same build failed"; }
grep -q "already published from this build" "$W/rerun.log" || fail "re-run did not recognise the existing package"
[ "$(etag "$key")" = "$before" ] || fail "$key changed on a re-run"
ok "re-running the same build is a no-op for package files"

step "the guard refuses deletes and anything outside the layout"
g() { python3 "$here/r2guard.py" "$@"; }
expect_refused() { if g "$@" >/dev/null 2>&1; then fail "r2guard $* was allowed"; fi; }
echo x > "$W/x"
expect_refused delete "$key"
expect_refused put-meta "$key" "$W/x"
expect_refused put-package "apt/dists/stable/InRelease" "$W/x" "$digest"
expect_refused put-meta "apt/pool/stable/x" "$W/x"
expect_refused put-meta "../apt/dists/stable/InRelease" "$W/x"
expect_refused put-meta "index.html" "$W/x"
expect_refused put-package "rpm/stable/Packages/evil.rpm" "$W/x" "$digest"
expect_refused pull "" "$W/pull"
[ "$(g classify "$key")" = package ] && [ "$(g classify apt/dists/edge/InRelease)" = metadata ] \
  && [ "$(g classify rpm/edge/repodata/repomd.xml)" = metadata ] || fail "classify is wrong"
[ "$(etag "$key")" = "$before" ] || fail "$key changed"
ok "delete, metadata-over-package, package-over-metadata, traversal and unknown keys are refused"
# No delete call anywhere on the publish path.
if grep -nE "delete-object|delete-objects|s3 rm|s3 mv|s3 sync|--delete|DeleteObject" \
     "$here/publish.sh" "$here/r2guard.py" "$here/build-metadata.sh" "$here/sign-rpm.sh" "$here/import-key.sh"; then
  fail "a delete call is on the publish path"
fi
ok "the publish path has no delete call"

step "check-published catches a tampered index"
pk="apt/dists/stable/main/binary-amd64/Packages"
aws --endpoint-url "$R2_PKG_ENDPOINT" s3api get-object --bucket "$R2_PKG_BUCKET" --key "$pk" "$W/Packages" >/dev/null
printf '\nPackage: tunlion\nVersion: 99\nFilename: pool/stable/t/tunlion/ghost.deb\n' >> "$W/Packages"
g put-meta "$pk" "$W/Packages" >/dev/null
if python3 "$here/check-published.py" remote stable --keyring "$W/test-key.asc" > "$W/check.log" 2>&1; then
  cat "$W/check.log"; fail "check-published accepted a tampered Packages"
fi
cat "$W/check.log"
bash "$here/publish.sh" stable --reindex >/dev/null
python3 "$here/check-published.py" remote stable --keyring "$W/test-key.asc"
python3 "$here/check-published.py" remote edge --keyring "$W/test-key.asc"
ok "a tampered Packages is caught; --reindex repairs it from the pool"

if [ "${E2E_HOST_ONLY:-0}" != 1 ]; then
step "the future tunlion-desktop package swaps with tunlion cleanly"
mkdir -p "$W/desk"
cp "$bin" "$W/desk/tunlion"
printf '{"source":"desktop","channel":"stable","pkg":"tunlion-desktop"}\n' > "$W/desk/install.json"
cat > "$W/desk/nfpm.yaml" <<EOF
name: tunlion-desktop
arch: amd64
platform: linux
version: $core
version_schema: none
release: "1"
maintainer: Tunlion CI <ci@invalid>
description: stand-in for the future desktop package (relationship test only)
license: MIT
provides: [tunlion-cli]
conflicts: [tunlion]
replaces: [tunlion]
contents:
  - src: ./tunlion
    dst: /usr/bin/tunlion
    file_info: {mode: 0755}
  - src: ./install.json
    dst: /usr/share/tunlion/install.json
EOF
(cd "$W/desk" && nfpm package -f nfpm.yaml -p deb -t "$W/desk/" >/dev/null && nfpm package -f nfpm.yaml -p rpm -t "$W/desk/" >/dev/null)
bash "$here/sign-rpm.sh" "$W/desk/"*.rpm
docker cp "$W/desk/$(cd "$W/desk" && ls *.deb)" pkg-deb:/tmp/desktop.deb
docker cp "$W/desk/$(cd "$W/desk" && ls *.rpm)" pkg-rpm:/tmp/desktop.rpm
dx "DEBIAN_FRONTEND=noninteractive apt-get install -y -q /tmp/desktop.deb"
dx "dpkg-query -W -f '\${Status}' tunlion 2>/dev/null | grep -q 'install ok installed' && exit 1 || true"
dx "dpkg-query -S /usr/bin/tunlion | grep -q '^tunlion-desktop:'"
dx "tunlion update 2>&1 | grep -q 'desktop app'"
rx "dnf -y -q install --allowerasing /tmp/desktop.rpm"
rx "! rpm -q tunlion >/dev/null"
rx "rpm -qf /usr/bin/tunlion | grep -q '^tunlion-desktop'"
rx "tunlion update 2>&1 | grep -q 'desktop app'"
ok "tunlion-desktop (Provides tunlion-cli, Conflicts/Replaces tunlion) replaces tunlion on apt and dnf; update defers to the app"

fi
echo
echo "e2e: all $pass checks passed"
