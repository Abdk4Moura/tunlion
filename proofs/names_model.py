#!/usr/bin/env python3
"""Device names: which names a daemon serves, online and offline, and when it
re-applies its OS registration. The reference for l3/names_svc.rs.

Run:  python3 proofs/names_model.py            exhaustive check + mutants
      python3 proofs/names_model.py --check    also check names_vectors.json
      python3 proofs/names_model.py --vectors  also rewrite names_vectors.json

Three pieces, each checked exhaustively over a small world, and each with
mutants that the checks must catch:

1. SERVED (merge + zone): the live links' names plus remembered devices that
   the LOCAL store lists as members, minus remembered devices a live link
   clashes with (same address, or same name: the live one wins). A name two
   devices share resolves to nothing.
2. VERDICT (bare names): a bare name is served only when the hosts file does
   not list it and the last SETTLED upstream check said "absent". An
   unsettled check (offline) never replaces a settled verdict.
3. DUE (registration): apply `want` when it differs from what the OS holds;
   after a failure, wait out the backoff, unless `want` changed since.

Offline (the server and the upstream DNS unreachable) is just inputs here:
no live links, every check unsettled. The liveness property says a member
device remembered and settled earlier keeps BOTH of its names.
"""

import itertools
import json
import os
import sys

# ----------------------------------------------------------------- the spec --

ABSENT, RESOLVES, UNKNOWN = "absent", "resolves", "unknown"


def merge_known(live, known, members, m=frozenset()):
    """live: [(name, addr)]; known: {key: (name, addr)}; members: set(keys)."""
    out = list(live)
    for key in sorted(known):
        name, addr = known[key]
        if "no_member_filter" not in m and key not in members:
            continue
        if "seed_beats_live" not in m and any(a == addr for _, a in live):
            continue
        if "seed_name_clash" not in m and any(n == name for n, _ in live):
            continue
        out.append((name, addr))
    return out


def keep_verdict(fresh, prev, m=frozenset()):
    """The verdict stored after a check: unsettled never replaces settled."""
    if "unknown_overwrites" in m:
        return fresh
    if fresh == UNKNOWN and prev in (ABSENT, RESOLVES):
        return prev
    return fresh


def lookup(entries, mesh, shadowed, query, bare):
    """The zone: (name or None). Mirrors dns::Zone::lookup."""
    if not bare and mesh is None:
        return None
    if bare and query in shadowed:
        return None
    hits = {a for n, a in entries if n == query}
    # Same name + same address is one entry (Zone::new merges them).
    return next(iter(hits)) if len(hits) == 1 else None


def shadowed_set(labels, hosts, checked, m=frozenset()):
    out = set()
    for l in labels:
        in_hosts = l in hosts and "ignore_hosts" not in m
        if in_hosts or checked.get(l) != ABSENT:
            out.add(l)
    return out


def backoff(n):
    return min(30 << min(n, 5), 600)


def due(applied, failed, failed_want, want, now, m=frozenset()):
    if failed is not None:
        at, n = failed
        if "backoff_ignores_want" not in m and failed_want != want:
            return True
        return now >= at + backoff(n)
    return applied != ("set", want)


# ------------------------------------------------------------ the checks ----

KEYS = ["k1", "k2"]
ADDRS = ["a1", "a2"]
NAMES = ["dvps", "mac"]


def worlds():
    """Every small world: per device key, its live name (or none), whether it
    is remembered and under which name, whether it is a member; hosts file,
    previous verdicts and the fresh check result per name."""
    dev_states = []
    for live in [None, "dvps", "mac"]:
        for known in [None, "dvps", "mac"]:
            for member in [False, True]:
                dev_states.append((live, known, member))
    for d1, d2 in itertools.product(dev_states, repeat=2):
        for hosts in [frozenset(), frozenset(["dvps"])]:
            for prev in itertools.product([None, ABSENT, RESOLVES], repeat=2):
                for fresh in itertools.product([ABSENT, RESOLVES, UNKNOWN], repeat=2):
                    for mesh in [None, "lion"]:
                        yield d1, d2, hosts, dict(zip(NAMES, prev)), dict(zip(NAMES, fresh)), mesh


def evaluate(world, m=frozenset()):
    d1, d2, hosts, prev, fresh, mesh = world
    live, known, members = [], {}, set()
    for key, addr, (lv, kn, mem) in zip(KEYS, ADDRS, (d1, d2)):
        if lv:
            live.append((lv, addr))
        if kn:
            known[key] = (kn, addr)
        if mem:
            members.add(key)
    entries = merge_known(live, known, members, m)
    labels = {n for n, _ in entries}
    checked = {}
    for n in NAMES:
        v = keep_verdict(fresh[n], prev[n], m)
        if v is not None:
            checked[n] = v
    shadowed = shadowed_set(labels, hosts, checked, m)
    served = {}
    for q in NAMES:
        served[(q, True)] = lookup(entries, mesh, shadowed, q, True)
        served[(q, False)] = lookup(entries, mesh, shadowed, q, False)
    return live, known, members, checked, served


def check_served(m=frozenset()):
    """Returns the first violated property, or None."""
    for world in worlds():
        d1, d2, hosts, prev, fresh, mesh = world
        live, known, members, checked, served = evaluate(world, m)
        live_addrs = {a for _, a in live}
        for (q, bare), addr in served.items():
            if addr is None:
                continue
            # P1: an address served from memory alone belongs to a member.
            if addr not in live_addrs:
                key = KEYS[ADDRS.index(addr)]
                if key not in members:
                    return f"P1 non-member served from memory: {world}"
            # P2: a bare name is never one the hosts file lists, and only
            # served on a settled "absent".
            if bare and (q in hosts or checked.get(q) != ABSENT):
                return f"P2 bare name served unchecked or shadowed: {q} {world}"
            # P3: a bare name the upstream answers is never served.
            if bare and fresh[q] == RESOLVES:
                return f"P3 bare name the upstream resolves was served: {q} {world}"
            # P4: a name that two different devices hold resolves to nothing.
            holders = set()
            for n, a in live:
                if n == q:
                    holders.add(a)
            live_names = {n for n, _ in live}
            for key, (n, a) in known.items():
                # Memory holds a name only where no live link holds it.
                if n == q and key in members and a not in live_addrs and n not in live_names:
                    holders.add(a)
            if len(holders) > 1:
                return f"P4 shared name resolved: {q} {world}"
        # P5 (liveness, offline): no live links, every check unsettled; a
        # member remembered under a name nobody else holds, settled absent
        # earlier, not in the hosts file, keeps both names.
        if not live and all(f == UNKNOWN for f in fresh.values()):
            for key, (n, a) in known.items():
                others = [k for k, (n2, _) in known.items() if n2 == n and k != key and k in members]
                if key in members and not others:
                    if mesh and served[(n, False)] != a:
                        return f"P5 offline member lost its qualified name: {n} {world}"
                    if prev[n] == ABSENT and n not in hosts and served[(n, True)] != a:
                        return f"P5 offline member lost its settled bare name: {n} {world}"
        # P7: a live device answers only to its current name: memory never
        # keeps an old name pointing at a live device's address.
        for (q, bare), addr in served.items():
            if addr in live_addrs and all(n != q for n, a in live if a == addr):
                return f"P7 a live device still answers to an old name: {q} {world}"
        # P6: a live link's name is never taken from it by memory: a stale
        # remembered entry (the same device under an old name, or another
        # device that once had the name) never makes the live name shared.
        for n, a in live:
            same = [x for x in live if x[0] == n]
            if len(same) == 1 and mesh and served[(n, False)] != a:
                return f"P6 live device lost its name: {n} {world}"
    return None


def check_due(m=frozenset()):
    wants = [None, "lion", "den"]
    for applied_w, failed_n, fw, want in itertools.product([None] + wants, [None, 1, 3], wants, wants):
        applied = None if applied_w is None else ("set", applied_w)
        failed = None if failed_n is None else (100, failed_n)
        failed_want = fw if failed else None
        for now in [100, 100 + backoff(failed_n or 0) - 1, 100 + backoff(failed_n or 0)]:
            d = due(applied, failed, failed_want, want, now, m)
            if failed is None:
                if d != (applied != ("set", want)):
                    return f"D1 unfailed: due iff the OS holds something else: {applied} {want}"
            else:
                # D2: a changed want is tried at once.
                if failed_want != want and not d:
                    return f"D2 a new want waited out the old backoff: {failed_want}->{want} at {now}"
                # D3: the same want is not retried inside the backoff.
                if failed_want == want and d != (now >= 100 + backoff(failed_n)):
                    return f"D3 backoff not honoured: {want} n={failed_n} at {now}"
    return None


MUTANTS = ["no_member_filter", "seed_beats_live", "seed_name_clash", "unknown_overwrites", "ignore_hosts", "backoff_ignores_want"]


def vectors():
    """Cases for the Rust tests: merge_known and due, from the model."""
    merge = []
    for world in worlds():
        d1, d2, hosts, prev, fresh, mesh = world
        if hosts or mesh is None or any(prev.values()) or any(v != ABSENT for v in fresh.values()):
            continue
        live, known, members = [], {}, []
        for key, addr, (lv, kn, mem) in zip(KEYS, ADDRS, (d1, d2)):
            if lv:
                live.append([lv, addr])
            if kn:
                known[key] = [kn, addr]
            if mem:
                members.append(key)
        out = merge_known([tuple(x) for x in live], {k: tuple(v) for k, v in known.items()}, set(members))
        merge.append({"live": live, "known": known, "members": members, "out": [list(x) for x in out]})
    dues = []
    for applied_w, failed_n, fw, want in itertools.product([None, "lion", "den"], [None, 1, 3], [None, "lion"], [None, "lion", "den"]):
        failed = None if failed_n is None else [100, failed_n]
        for now in [100, 100 + backoff(failed_n or 0) - 1, 100 + backoff(failed_n or 0)]:
            dues.append({
                "applied": applied_w, "failed": failed, "failed_want": fw if failed else None,
                "want": want, "now": now,
                "due": due(None if applied_w is None else ("set", applied_w), None if failed is None else tuple(failed), fw if failed else None, want, now),
            })
    return {"merge_known": merge, "due": dues}


def main():
    ok = True
    n = sum(1 for _ in worlds())
    for name, chk in [("served", check_served), ("due", check_due)]:
        r = chk()
        print(f"{name}: {'PROVEN' if r is None else 'VIOLATED: ' + r}" + (f" ({n} worlds)" if name == "served" else ""))
        ok &= r is None
    for mut in MUTANTS:
        caught = check_served(frozenset([mut])) or check_due(frozenset([mut]))
        print(f"mutant {mut}: {'caught: ' + caught[:90] if caught else 'NOT CAUGHT'}")
        ok &= caught is not None
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "names_vectors.json")
    if "--check" in sys.argv:
        want = json.dumps(vectors(), sort_keys=True, separators=(",", ":")) + "\n"
        same = open(path).read() == want
        print(f"names_vectors.json: {'matches the model' if same else 'DRIFTED: run --vectors'}")
        ok &= same
    if "--vectors" in sys.argv:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "names_vectors.json")
        with open(path, "w") as f:
            json.dump(vectors(), f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
        print(f"wrote {path}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
