"""K5 of core-key-join-gates.sh: the owner's view of a device that joined with
a key. Exits non-zero on a mismatch."""
import json
import os

keys = json.loads(os.environ["KEYS"])
devs = json.loads(os.environ["DEVS"])
pub = os.environ["JOIN_PUB"]

ci = [k for k in keys["keys"] if k.get("groups") == ["ci"]]
assert len(ci) == 1, keys
assert ci[0]["used"] == 1 and pub in ci[0]["devices"], ci[0]

rows = [d for d in devs["data"]["devices"] if d.get("key") == pub]
assert len(rows) == 1, devs
m = rows[0].get("membership") or {}
# A key member of ci, nothing more: not one of the owner's own devices.
assert m.get("by") == "key" and m.get("groups") == ["ci"], rows[0]
assert rows[0].get("tier") == "KEY", rows[0]
print("ok")
