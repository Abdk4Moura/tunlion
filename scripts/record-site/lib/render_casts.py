#!/usr/bin/env python3
"""Render a part's recordings and write its manifest, on build-1.

  render_casts.py PART SHA OUTDIR SPEC.json

SPEC: a list of {"cast": path, "name": "net-reach", "title": ..., "what": ...,
"page": ..., "device": ..., "command": ..., "notes": ..., "max_gap": 1.5}.
Each cast becomes OUTDIR/publish/<name>.svg (plays once), <name>-still.svg
(its last screen) and <name>.txt (the last screen as text). Every public IP
is rewritten to a documentation address, and any join key token (tlk_...) or
pairing secret that reaches the screen is blanked; each rewrite is listed in
the entry's "redactions". The manifest is OUTDIR/publish/manifest-PART.json.
"""
import json
import os
import subprocess
import sys

part, sha, outdir, spec_path = sys.argv[1:5]
here = os.path.dirname(os.path.abspath(__file__))
pub = os.path.join(outdir, "publish")
os.makedirs(pub, exist_ok=True)
entries, failed = [], []
for s in json.load(open(spec_path)):
    if not os.path.exists(s["cast"]):
        failed.append(f"{s['name']}: no recording ({os.path.basename(s['cast'])})")
        continue
    base = os.path.join(pub, s["name"])
    ips = base + ".ips"
    argv = [sys.executable, os.path.join(here, "render.py"), s["cast"], base, "--title", s["title"],
            "--public-ips", "--ips-out", ips,
            "--redact", r"tlk_[A-Za-z0-9_\-]{8,}=>tlk_(the key is never shown)"]
    for r_ in s.get("redact", []):
        argv += ["--redact", r_]
    if s.get("max_gap"):
        argv += ["--max-gap", str(s["max_gap"])]
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        failed.append(f"{s['name']}: render failed: {r.stderr.strip()[-200:]}")
        continue
    red = []
    if os.path.exists(ips):
        red += [l.strip() for l in open(ips) if l.strip()]
        os.remove(ips)
    if "tlk_(the key is never shown)" in open(base + ".svg").read():
        red.append("a join key token blanked")
    if s.get("redact"):
        red.append("the run's throwaway signaling address (a trycloudflare.com name) shown as signal.example.net")
    notes = s.get("notes", "")
    for line in r.stdout.splitlines():
        if line.startswith("idle waits shortened"):
            notes = (notes + " " if notes else "") + "Playback: " + line + "."
    sizes = {k: os.path.getsize(base + k) for k in (".svg", "-still.svg")}
    for f, theme in ((s["name"] + ".svg", "dark terminal (both site themes)"),
                     (s["name"] + "-still.svg", "dark terminal, still (reduced motion)"),
                     (s["name"] + ".txt", "transcript of the last screen")):
        entries.append({"file": f, "what": s["what"], "page": s["page"], "device": s["device"], "commit": sha,
                        "command": s["command"], "redactions": red or ["none needed"], "theme": theme,
                        "notes": notes, "bytes": os.path.getsize(os.path.join(pub, f))})
    print(f"{s['name']}: {sizes}")
json.dump(entries, open(os.path.join(pub, f"manifest-{part}.json"), "w"), indent=1)
for f in failed:
    print("FAILED", f)
sys.exit(1 if failed else 0)
