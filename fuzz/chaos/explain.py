#!/usr/bin/env python3
"""Explain a chaos job, or one finding of it, from what came back.

    python3 -I fuzz/chaos/explain.py chaos-results/<job>             # the job
    python3 -I fuzz/chaos/explain.py chaos-results/<job>/out/findings/<id>
    python3 -I fuzz/chaos/explain.py <finding> --log alpha-daemon.log  # one whole log

For a finding: which rules fired, every failed op with its stderr tail and
payload digests, every fault and whether it bit, and the last lines of each
log. Logs are read plain or gzipped (the retention rules gzip them).
For a job: its summary, retention record, findings, and each world's last run.
"""
import argparse
import gzip
import json
from pathlib import Path

TAIL = 25


def read_log(p: Path) -> str:
    if p.name.endswith(".gz"):
        return gzip.decompress(p.read_bytes()).decode(errors="replace")
    if p.exists():
        return p.read_text(errors="replace")
    return gzip.decompress(p.with_name(p.name + ".gz").read_bytes()).decode(errors="replace")


def _logs(d: Path) -> list[Path]:
    return sorted(x for x in d.iterdir() if x.is_file()) if d.is_dir() else []


def finding(d: Path, tail: int) -> None:
    v = json.loads((d / "verdict.json").read_text())
    print(f"finding {d.name}: {v.get('label')} (reproduced: {v.get('reproduced')})")
    print(f"  replay: chaos.py replay {d / 'schedule.json'}; logs are from {v.get('schedule_of_this_run')}")
    for f in v.get("findings") or []:
        print(f"  {'HARD' if f.get('hard') else 'soft'} {f['oracle']}: {f['what'][:300]}")
    for i, o in enumerate(v.get("ops") or []):
        if o.get("ok"):
            continue
        digest = ""
        if o.get("want_sha256"):
            digest = f" want {o.get('want_bytes')} B {o['want_sha256'][:12]}, got {o.get('got_bytes')} B " \
                     f"{(o.get('got_sha256') or '-')[:12]}"
        print(f"  op{i:02d} {o['op']} {o['src']}->{o['dst']} rc={o.get('rc')} {o.get('elapsed')}s{digest}")
        if o.get("stderr_tail"):
            print("      " + o["stderr_tail"].replace("\n", "\n      ")[-600:])
    for f in v.get("faults") or []:
        st = f.get("step", f)
        on = st.get("target") or f"{st.get('a')}|{st.get('b')}"
        print(f"  fault {st.get('fault')} on {on} at {st.get('at')} for {st.get('dur')}s: "
              f"bit={f.get('bit')}")
    for p in _logs(d / "logs"):
        lines = read_log(p).splitlines()
        print(f"--- {p.name} ({len(lines)} lines), last {min(tail, len(lines))}:")
        for ln in lines[-tail:]:
            print("  " + ln[:400])


def job(j: Path, tail: int) -> None:
    out = j / "out" if (j / "out").is_dir() else j
    for name in ("summary.json", "replay-rates.json", "retention.json"):
        if (out / name).is_file():
            print(f"{name}: {(out / name).read_text().strip()[:1500]}")
    for f in sorted((out / "findings").glob("*/verdict.json")):
        finding(f.parent, tail)
    for w in sorted((out / "last-run-dev").glob("w*")):
        meta = w / "summary.json" if (w / "summary.json").exists() else w / "last-run.json"
        last = json.loads(meta.read_text()) if meta.exists() else {"kept": "everything (layout from before retention)"}
        man = json.loads((w / "payload-manifest.json").read_text()) if (w / "payload-manifest.json").exists() else []
        print(f"{w.name}: last run {last.get('last_run')}, kept {last.get('kept')}, "
              f"{len(man)} payload file(s) in the manifest ({sum(r['size'] for r in man)} B)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", type=Path)
    ap.add_argument("--tail", type=int, default=TAIL)
    ap.add_argument("--log", help="print this log of a finding (or a path under the job) whole")
    a = ap.parse_args()
    if a.log:
        base = a.path / "logs" if (a.path / "logs").is_dir() else a.path
        print(read_log(base / a.log), end="")
    elif (a.path / "verdict.json").is_file():
        finding(a.path, a.tail)
    else:
        job(a.path, a.tail)


if __name__ == "__main__":
    main()
