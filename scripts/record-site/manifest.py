#!/usr/bin/env python3
"""Merge the parts' manifests into manifest.json and MANIFEST.md.

  manifest.py DIR SHA

DIR holds the published files and manifest-<part>.json from each part. The
Markdown lists every file with what it shows, the page it is for, the device,
the command and the redactions, and ends with the caption notes the site must
carry (the IP rewrite and the throwaway meshes).
"""
import glob
import json
import os
import sys
from datetime import datetime, timezone

d, sha = sys.argv[1], sys.argv[2]
entries = []
for m in sorted(glob.glob(os.path.join(d, "manifest-*.json"))):
    part = os.path.basename(m)[len("manifest-"):-len(".json")]
    for e in json.load(open(m)):
        e["part"] = part
        e["present"] = os.path.exists(os.path.join(d, e["file"]))
        entries.append(e)
now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
json.dump({"commit": sha, "made": now, "files": entries}, open(os.path.join(d, "manifest.json"), "w"), indent=1)

rewritten = any(any("->" in r or "rewritten" in r for r in e.get("redactions", [])) for e in entries)
out = [f"# Site recordings, {now}", "",
       f"Build: commit `{sha}` (the CI artifacts of that commit). Re-record with",
       f"`scripts/record-site.sh {sha[:9]}` on branch ci/record-site (see its header).", ""]
for part in sorted({e["part"] for e in entries}):
    out.append(f"## {part}")
    out.append("")
    seen = set()
    for e in entries:
        if e["part"] != part:
            continue
        key = (e["what"], e["page"], e["device"], e["command"])
        files = [x["file"] for x in entries if x["part"] == part and
                 (x["what"], x["page"], x["device"], x["command"]) == key]
        if key in seen:
            continue
        seen.add(key)
        sizes = ", ".join(f"`{f}` ({os.path.getsize(os.path.join(d, f)) // 1024} KB)" if os.path.exists(
            os.path.join(d, f)) else f"`{f}` (missing)" for f in files)
        out += [f"- **{e['what']}**", f"  - files: {sizes}", f"  - page: {e['page']}",
                f"  - device: {e['device']}", f"  - command: `{e['command']}`",
                f"  - redactions: {'; '.join(e.get('redactions') or ['none'])}"]
        if e.get("notes"):
            out.append(f"  - notes: {e['notes']}")
    out.append("")
out += ["## Caption notes for the site", "",
        "- Every device in these recordings belongs to a throwaway mesh made for the run, on a signaling",
        "  backend started for the run and stopped after it. No code, key or address shown still works.",
        "- Public IP addresses in the terminal recordings were rewritten after recording to documentation",
        "  addresses (RFC 5737: 203.0.113.x and 198.51.100.x; IPv6: 2001:db8::), and the run's throwaway",
        "  signaling name (a trycloudflare.com address) is shown as signal.example.net. Nothing else in",
        "  the output was edited; where idle waits were shortened, the entry says so." if rewritten else
        "- No public IP address appeared, so none was rewritten.",
        "- Join keys were read from CI secrets and never shown; where a token could reach the screen it",
        "  is blanked.",
        "- Entries whose notes say \"demo mode\" show the Android debug build's fixed sample mesh, not a",
        "  live one; their captions must say so (a sample screen), or they should wait for a real capture.",
        ""]
open(os.path.join(d, "MANIFEST.md"), "w").write("\n".join(out))
missing = [e["file"] for e in entries if not e["present"]]
print(f"{len(entries)} files in the manifest; {len(missing)} missing")
