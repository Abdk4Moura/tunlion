#!/usr/bin/env bash
# Sourced by lib/fixture.sh and lib/access.sh.
# --- Reading a device's records (devices.json) ---
# A record is {label, deviceKey, secret, ...}: `label` names the device (the
# old `name` field is gone) and `deviceKey` is the one key it stands for.
# Gates read records here, so the fields are spelled in one place.
#   store_records FILE LABEL        every record in FILE filed under LABEL, one
#                                   JSON object per line (none when FILE is absent)
#   store_labels_for_key FILE KEY   the label of every record in FILE bound to
#                                   KEY (hex), one per line
#   store_secrets DIR               every pair secret DIR's devices.json holds,
#                                   one hex string per line
_store_read() {  # $1 file, $2 what, $3 argument
  python3 -I - "$@" <<'PY'
import json, sys
path, what, arg = sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ""
try:
    records = json.load(open(path))
except FileNotFoundError:
    records = []
for r in records:
    if what == "label" and r.get("label") == arg:
        print(json.dumps(r))
    elif what == "key" and r.get("deviceKey") == arg and r.get("label"):
        print(r["label"])
    elif what == "secret" and r.get("secret"):
        print(r["secret"])
PY
}
store_records() { _store_read "$1" label "$2"; }
store_labels_for_key() { _store_read "$1" key "$2"; }
store_secrets() { _store_read "$1/devices.json" secret; }
