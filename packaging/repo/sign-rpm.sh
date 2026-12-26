#!/usr/bin/env bash
# Sign an .rpm in place with the repository key.
#
#   sign-rpm.sh FILE.rpm
#
# Uses PKG_GPG_KEYID, PKG_GPG_PASSFILE (may be an empty file) and GNUPGHOME,
# as set up by import-key.sh. Needs rpmsign (the `rpm` package on Ubuntu).
set -euo pipefail
f="$1"
: "${PKG_GPG_KEYID:?}" "${GNUPGHOME:?}"
extra="--batch --pinentry-mode loopback"
if [ -n "${PKG_GPG_PASSFILE:-}" ]; then extra="$extra --passphrase-file $PKG_GPG_PASSFILE"; fi
# Ubuntu's rpm points %__gpg at /usr/bin/gpg2, which Ubuntu does not ship.
rpmsign --addsign \
  --define "__gpg $(command -v gpg)" \
  --define "_gpg_name $PKG_GPG_KEYID" \
  --define "_gpg_path $GNUPGHOME" \
  --define "_gpg_sign_cmd_extra_args $extra" \
  "$f" >/dev/null
# Prove the signature is there and made by this key before it can be published.
grep -qi "${PKG_GPG_KEYID: -16}" <<<"$(rpm -qp --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' "$f" 2>/dev/null)" \
  || { echo "sign-rpm: $f is not signed by $PKG_GPG_KEYID" >&2; exit 1; }
echo "sign-rpm: signed $(basename "$f")" >&2
