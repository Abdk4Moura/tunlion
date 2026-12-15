#!/usr/bin/env python3
"""Guard: the desktop app and the tray decide nothing.

Every client renders what the core says (`devices --json` rows and their
`view`, `requests --json`, the CLI's own sentences) and sends the user's intent
back. This script fails on the second-source patterns that were found in the
desktop and tray source (non-test code in desktop/{common,popover,tray,
src-tauri}/src and desktop/ui):

  liveness-from-time   online/offline worked out from `lastSeen` or the clock
  status-words         the words of a device's state ("online ·", "last seen",
                       "local network", "relayed", "not reached") spoken here
  tier-logic           a decision from a device's `tier` (FLEET, EXTERNAL, ...)
  key-names            a name formed from a key (hex runs shortened here)
  local-permission     who may do what worked out from `caps` here
  device-list          a device list sorted, filtered or grouped here
  ceremony-steps       a ceremony step or confirmation kept here
                       (pendingOwnerConsent, answerOwner, a joiner's own ask)

Test code, fixtures, and code that only builds headless renders (`cfg(test)`,
`cfg(feature = "renders")`) are not scanned. A pattern found in the source
that is still to be moved into the core is listed in
desktop/scripts/one-interface-allow.json with its count; the count may only go
down. The file is the list of what is left (it feeds
proofs/rulebook/DISCOVERY.md).

    python3 desktop/scripts/check-one-interface.py
    python3 desktop/scripts/check-one-interface.py --list   # every hit
"""
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DESKTOP = os.path.join(ROOT, "desktop")
ALLOW = os.path.join(DESKTOP, "scripts", "one-interface-allow.json")
TREES = ["common/src", "popover/src", "tray/src", "src-tauri/src", "ui"]
EXT = (".rs", ".js", ".html", ".slint")

PATTERNS = [
    ("liveness-from-time", r"\.last_seen\b|\blastSeen\b|Date\.now\(\)"),
    ("status-words", r"\"(online|offline) ?·|last seen|\"local network\"|\"relayed\"|\"not reached|Reachable (on|directly)|online through the relay|has been offline since|hasn't been seen from"),
    ("tier-logic", r"\"(FLEET|MESH|EPHEMERAL|EXTERNAL|NEEDS REVIEW|PAIRED)\"|\.tier\b|'(FLEET|MESH|EXTERNAL)'"),
    ("key-names", r"plain_keys\(|\[0-9a-f\]\{"),
    ("local-permission", r"fn (may|can)_\w+|may_(exec|send|shell)\b|\.caps\.(any|contains)|\.caps\.iter\(\)\.(any|filter_map)|\bgrantee\b"),
    ("device-list", r"devs?\.(sort|retain|dedup)|devices\.(sort|retain)|out\.sort_by\(|\.sort_by\(\|a, b\| .*(label|online)|list\.sort\("),
    ("ceremony-steps", r"pendingOwnerConsent|answerOwner|OwnerConsentScreen|second confirmation|enum \w*(Step|Stage)\b"),
]


def strip_gated(text):
    """Blank out items gated by cfg(test) or cfg(feature = "renders"), and
    line comments, keeping line numbers."""
    out = text.split("\n")
    i = 0
    while i < len(out):
        if re.match(r"\s*#\[cfg\((test|feature = \"renders\")\)\]", out[i]):
            j = i
            depth, seen = 0, False
            while j < len(out):
                for ch in out[j]:
                    if ch == "{":
                        depth += 1
                        seen = True
                    elif ch == "}":
                        depth -= 1
                end = (seen and depth <= 0) or (not seen and out[j].rstrip().endswith(";"))
                out[j] = ""
                j += 1
                if end:
                    break
            i = j
        else:
            i += 1
    return [re.sub(r"^\s*//.*$", "", l) if not l.lstrip().startswith("//!") else "" for l in out]


def scan():
    hits = {}
    for tree in TREES:
        for dp, _, fs in os.walk(os.path.join(DESKTOP, tree)):
            for f in fs:
                if not f.endswith(EXT):
                    continue
                path = os.path.join(dp, f)
                rel = os.path.relpath(path, DESKTOP)
                lines = strip_gated(open(path, encoding="utf-8").read()) if f.endswith(".rs") else open(path, encoding="utf-8").read().split("\n")
                if f.endswith(".slint"):
                    lines = [re.sub(r"//.*$", "", l) for l in lines]
                for n, line in enumerate(lines, 1):
                    for name, rx in PATTERNS:
                        if re.search(rx, line):
                            hits.setdefault((rel, name), []).append((n, line.strip()))
    return hits


def main():
    hits = scan()
    if "--list" in sys.argv:
        for (rel, name), ls in sorted(hits.items()):
            for n, l in ls:
                print(f"{rel}:{n}: [{name}] {l[:140]}")
        return 0
    allow = json.load(open(ALLOW)) if os.path.exists(ALLOW) else {}
    bad = []
    for (rel, name), ls in sorted(hits.items()):
        left = allow.get(f"{rel}:{name}", 0)
        if len(ls) > left:
            for n, l in ls:
                bad.append(f"{rel}:{n}: [{name}] {l[:140]}")
    stale = [k for k, v in allow.items() if len(hits.get(tuple(k.rsplit(":", 1)), [])) < v]
    if bad:
        print("The desktop or the tray decides something the core says. Render the core's answer (add it to the core interface once if it is missing):")
        print("\n".join(bad))
        return 1
    if stale:
        print("one-interface-allow.json lists more than is left; lower these counts:")
        print("\n".join(stale))
        return 1
    print(f"ok: {sum(len(v) for v in hits.values())} allowed hits left (see one-interface-allow.json)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
