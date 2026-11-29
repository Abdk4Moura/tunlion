#!/usr/bin/env python3
"""Explain a chaos job, or one finding of it, from what came back.

    python3 -I fuzz/chaos/explain.py chaos-results/<job>             # the job
    python3 -I fuzz/chaos/explain.py chaos-results/<job>/out/findings/<id>
    python3 -I fuzz/chaos/explain.py <finding> --log alpha-daemon.log  # one whole log
    python3 -I fuzz/chaos/explain.py --known <finding dir | job dir | signature>

--known: is it a known finding? Each signature (ledger.py) with its tag, its
ledger entries (status, PR, merge commit, the corpus schedule that reproduces
it) and what the shared store observed (how often, which jobs and worktrees).
A signature argument may be partial: words are matched against every
signature in the ledger and the store (`--known "O11 lan-dial"`).

For a finding: which rules fired, every failed op with its stderr tail and
payload digests, every fault and whether it bit, and the last lines of each
log. Logs are read plain or gzipped (the retention rules gzip them).
For a job: its summary, retention record, findings, and each world's last run.
"""
import argparse
import gzip
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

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


def _ledger_mod():
    spec = importlib.util.spec_from_file_location("ledger", HERE / "ledger.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def known(arg: str, store_arg: str | None) -> int:
    """Look a finding up in the ledger and the store before investigating it.
    Exit 0 when every signature is known and not fixed (open, flaky, by
    design, or observed by another job), 1 when one is NEW, 6 when one is
    marked FIXED (seen again, that is a regression)."""
    L = _ledger_mod()
    entries = L.load_ledger()
    led = L.by_signature(entries)
    store = L.store_dir(store_arg)
    obs = L.load_observed(store)
    p = Path(arg)
    sigs: list[str] = []
    if (p / "verdict.json").is_file():
        sigs = L.signatures_of_verdict(json.loads((p / "verdict.json").read_text()))
    elif p.is_dir():
        out = p / "out" if (p / "out").is_dir() else p
        for v in sorted((out / "findings").glob("*/verdict.json")):
            sigs += [s for s in L.signatures_of_verdict(json.loads(v.read_text())) if s not in sigs]
        if not sigs:
            print(f"{p}: no hard findings")
            return 0
    elif arg in led or arg in obs:
        sigs = [arg]
    else:
        words = arg.replace(":", " ").split()
        sigs = sorted(s for s in set(led) | set(obs) if all(w in s for w in words))
        if not sigs:
            print(f"{arg!r}: no ledger entry and nothing observed in the store "
                  f"({store or 'no store'}) matches: NEW as far as anyone recorded")
            return 1
    print(f"ledger {L.LEDGER} ({len(entries)} entries); store {store or 'none'} ({len(obs)} signatures observed)")
    worst = 0
    for s in sigs:
        tag, why = L.classify(s, led, obs)
        worst = max(worst, {"REGRESSION": 6, "NEW": 1}.get(tag, 0))
        if tag == "REGRESSION":
            tag, why = "FIXED", "if this finding is yours, it is a REGRESSION: " + why
        print(f"{tag:<11} {s}\n            {why}")
        for e in led.get(s) or []:
            mc = f" merge {e['merge_commit'][:12]}" if e.get("merge_commit") else ""
            print(f"  ledger: {e['status']} #{e.get('pr')}{mc}" + (f" owner {e['owner']}" if e.get("owner") else "")
                  + f" corpus {','.join(e.get('corpus') or []) or '-'}")
            print(f"          {e['description']}")
        o = obs.get(s)
        if o:
            print(f"  store: hit {o.get('count')} time(s), first {o.get('first_seen')}, last {o.get('last_seen')}")
            for j in (o.get("jobs") or [])[:3] + (o.get("jobs") or [])[3:][-3:]:
                print(f"    {j.get('job')} ({j.get('mode')}, {j.get('worktree')}): {j.get('finding')}")
    return worst


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", type=Path)
    ap.add_argument("--known", metavar="FINDING_OR_SIGNATURE",
                    help="look it up in the ledger and the shared store (see above)")
    ap.add_argument("--store", help="the shared store (default CHAOS_STORE, fuzz/chaos/store or ~/chaos-store)")
    ap.add_argument("--tail", type=int, default=TAIL)
    ap.add_argument("--log", help="print this log of a finding (or a path under the job) whole")
    a = ap.parse_args()
    if a.known:
        raise SystemExit(known(a.known, a.store))
    if a.path is None:
        ap.error("a job or finding dir, or --known")
    if a.log:
        base = a.path / "logs" if (a.path / "logs").is_dir() else a.path
        print(read_log(base / a.log), end="")
    elif (a.path / "verdict.json").is_file():
        finding(a.path, a.tail)
    else:
        job(a.path, a.tail)


if __name__ == "__main__":
    main()
