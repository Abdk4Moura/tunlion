"""K5 of core-key-join-gates.sh: the owner's view of a device that joined with
a key. Prints what it found, and exits non-zero on a mismatch."""
import json
import os
import sys

keys = json.loads(os.environ["KEYS"])
devs_raw = os.environ.get("DEVS", "")
pub = os.environ["JOIN_PUB"]

rows = keys.get("data", keys)
rows = rows.get("keys", rows) if isinstance(rows, dict) else rows
ci = [k for k in rows if k.get("groups") == ["ci"]]
assert len(ci) == 1, rows
key = ci[0]
assert key.get("used") == 1, key
print("key devices:", key.get("devices"))

if devs_raw:
    devs = json.loads(devs_raw)
    listed = devs.get("data", {}).get("devices", [])
    for d in listed:
        text = json.dumps(d)
        if pub in text or d.get("name") == "runner":
            rel = (d.get("relationship") or d.get("kind") or "").lower()
            assert "own" not in rel and "owner" not in rel, d
print("ok")
