#!/usr/bin/env bash
# Import the repository signing key into a private, throwaway GNUPGHOME.
#
#   PKG_GPG_PRIVATE_KEY=<armored secret key> PKG_GPG_PASSPHRASE=<pass> \
#     import-key.sh DIR
#
# Prints shell assignments for GNUPGHOME, PKG_GPG_KEYID and PKG_GPG_PASSFILE
# (append them to $GITHUB_ENV in a workflow). The passphrase goes to a 0600
# file inside DIR and never onto a command line.
set -euo pipefail
dir="$1"
: "${PKG_GPG_PRIVATE_KEY:?PKG_GPG_PRIVATE_KEY is required}"
mkdir -p "$dir"
chmod 700 "$dir"
export GNUPGHOME="$dir/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
echo "allow-loopback-pinentry" > "$GNUPGHOME/gpg-agent.conf"
passfile="$dir/passphrase"
( umask 077; printf '%s' "${PKG_GPG_PASSPHRASE:-}" > "$passfile" )
printf '%s\n' "$PKG_GPG_PRIVATE_KEY" | gpg --batch --quiet --pinentry-mode loopback \
  --passphrase-file "$passfile" --import 2>/dev/null
keyid="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ { print $10; exit }')"
[ -n "$keyid" ] || { echo "import-key: no secret key imported" >&2; exit 1; }
# Fail now, not halfway through a publish, if the passphrase is wrong.
echo probe | gpg --batch --yes --pinentry-mode loopback --passphrase-file "$passfile" \
  --local-user "$keyid" --clearsign >/dev/null \
  || { echo "import-key: the key cannot sign (wrong PKG_GPG_PASSPHRASE?)" >&2; exit 1; }
echo "GNUPGHOME=$GNUPGHOME"
echo "PKG_GPG_KEYID=$keyid"
echo "PKG_GPG_PASSFILE=$passfile"
