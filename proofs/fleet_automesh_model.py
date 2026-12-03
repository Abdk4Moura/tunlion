#!/usr/bin/env python3
"""Exhaustive model check for fleet auto-mesh on signed objects.

Auto-mesh is the behaviour that every device enrolled with owner proof finds
and links with every other one, with no per-pair step. This model checks it on
the access objects of docs/design-access.md (sections 2, 5, 6 and 14): `Enrol`,
`Remove` and `Freeze`, signed with owner proof and spread by gossip. It replaces
the earlier model of owner-signed roster generations and v1 device
certificates (design section 17).

Same discipline as establishment_model.py: enumerate the ENTIRE reachable state
space of the model, then assert the properties over every state.

THE AUTHORITY
-------------
Whether a device is enrolled with owner proof is NOT decided here. Every
admission and every invariant asks `proofs/access_model.py`'s reference
engine (`Engine.owner_enrolled`) about the objects a device holds. This model
adds what the reference model has no notion of: per-device views that lag,
gossip between them, links that open and must close, and devices going
offline. A mutant here changes the behaviour around the engine (which objects
are consulted, when links are swept), never the engine.

WHAT IS MODELLED
----------------
Credentials, as in access_model.genesis: a passkey `pk1` (rank 2, the
genesis) and `okmac`, a rank-1 owner-device key added by it and held on
device 1 (cast name "mac"). Device 0 ("dovm") is where the owner confirms with
the passkey: objects the passkey signs are inserted there first. Both are
enrolled at setup. Devices 2.. ("pop", "phone") join later.

Per device:
  held    the signed objects it holds (None: no access store, never joined)
  online  reachable right now
  known   devices it holds an auto-mesh link with

A link opens only when both ends admit each other (a fleet hello is verified
on both sides), and when either end's sweep drops the other the link closes
for both. Gossip copies every object the sender holds; the
receiver keeps them all and lets the engine decide what counts.

Actions:
  join(i, j)     device i redeems a join code shown on device j: j signs
                 Enrol(i) with its owner proof (the passkey on device 0, the
                 rank-1 key on device 1) and delivers its whole store to i
  freeze(d)      the passkey signs Freeze(d) on device 0
  remove(d)      the passkey signs Remove(d) on device 0
  keep(d)        removal "keep": the passkey re-signs Enrol(d) for a device
                 whose only enrolment was signed by a key that is now cut
  discover(a, b) a and b link: both online, both hold a store, and each
                 one's engine says the other is enrolled with owner proof
  gossip(a, b)   over a link: b receives a's objects
  sweep          after every insert, a device drops every sibling its engine
                 no longer counts as enrolled (part of the insert, atomic)
  offline/online churn

Tier 2 adds a THIEF who holds device 1 ("mac") and its rank-1 key, and a
device X ("x1") of the thief's: steal() signs Enrol(X) with okmac and gives X
device 1's store; inject(a) puts an Enrol(X) signed by a key that is no
credential ("okT") into a's store (anything verifies against its own key;
counting it is the engine's job). The owner answers by freezing device 1.

STATE <-> CODE MAPPING (origin/main as of c54334b07, and what step 4 changes)
------------------------------------------------------------------------------
  join            tunlion owner accept-join / tunlion join <code>
                  (cli/src/owner_proof.rs: the Enrol is signed and inserted,
                  then the sealed mesh-join-bundle carries every frame;
                  access_store::activate_from_join_bundle on the joiner).
                  Delivery of that bundle is identity_expose_model.py's job.
  freeze/remove   Object::Freeze / Object::Remove signed with owner proof
                  (owner_proof.rs sign_with_owner_auth, pending batch)
  gossip          access_store::handle_gossip_msg / apply_gossip_verified;
                  classify_peer_scope gives an owner-enrolled peer every
                  object (recv/dispatch/phases/store_done.rs)
  engine          tunlion_access::Engine::owner_enrolled via
                  access_store::is_owner_enrolled (replays access_vectors.json)
  sweep           recv/dispatch/phases/store_done.rs retire_cut_devices on
                  every insert that adds objects
  discover        today: recv/dispatch/handlers/control_fleet.rs fleet-hello,
                  verify_hello (v1 certificate) + DeviceStore::sibling_admissible
                  (v1 roster). Step 4 replaces both with the engine question
                  above, asked of the store the device holds.

Two findings this model makes explicit for step 4 (see the mutants):
  - today's sweep keys on access_store::all_cut_devices, which lists only
    devices NAMED by a Freeze or Remove. A device whose only Enrol was signed
    by a key held on a frozen device is no longer enrolled, but is not named,
    so its link stays open. That is mutant `sweep-named-only`, and S2 catches
    it: the step 4 sweep must drop every sibling the engine no longer counts.
  - admission must come from the receiver's own store, never from objects a
    hello carries (mutant `hello-objects`).

WHAT IS PROVEN
--------------
Safety, in every reachable state, for every device a that ground truth has not
cut (the thief's devices are not held to these):
  S1  signed: b in known[a] implies a holds an Enrol of b signed by a
      credential (never by a key that is no credential)
  S2  view-bound: b in known[a] implies a's engine counts b as enrolled with
      owner proof (this with the sweep is the revocation rule)
  S3  fail closed: a device that holds no store has admitted no one
  S4  freeze holds: once a holds the owner's Freeze or Remove of d, d is not
      in known[a]; once a holds the Freeze of device 1, nothing enrolled only
      by device 1's key is in known[a] (the cascade, stated without the engine)

Liveness, by backward reachability: EVERY reachable state can still reach
convergence, where every device ground truth counts as enrolled (the engine
over every object minted so far) is online, holds every credential-signed
object, and knows exactly the other enrolled devices. "No reachable state is a
trap."

MUTATION CONTROLS
-----------------
`main` runs each mutant and REQUIRES it to fail:
  any-signer        an Enrol counts whoever signed it        -> S1 (thief tier)
  no-cascade        an Enrol by a frozen device's key counts -> S4 (thief tier)
  no-sweep          objects are stored, links are kept       -> S2
  sweep-named-only  the sweep drops only devices a Freeze or
                    Remove names (today's all_cut_devices)    -> S2
  open-no-store     a device with no store admits anyone      -> S3
  hello-objects     admission also reads the peer's objects   -> S1 (thief tier)
  join-enrol-only   the joiner gets its own Enrol, not the
                    store it needs to recognise the others    -> a trap (liveness)

THE RESIDUAL THIS MAKES EXPLICIT
--------------------------------
Between a Freeze being signed and gossip bringing it to a device, that device
still holds the frozen sibling. That is propagation latency, and the model
proves it closes; it does not pretend the window is zero. A device no live
member can reach keeps its stale view until one can.
"""

import os
import sys
from functools import lru_cache
from itertools import product

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import access_model as am  # noqa: E402  (the authority for object semantics)

OWNER = 0                  # the device the passkey confirms on
OWNER_DEV = 1              # the owner device holding the rank-1 key
NAMES = ("dovm", "mac", "pop", "phone")
INTRUDER = "x1"
PK, K1, FAKE = "pk1", "okmac", "okT"
SIGNER_ON = {OWNER: PK, OWNER_DEV: K1}
CREDS = (("genesis", PK, 2, "OWNER"), ("cred_add", K1, 1, PK), ("mesh", am.FOREVER, PK))
assert am.HELD_ON[K1] == "mac" and NAMES[OWNER_DEV] == "mac"

MUTANT = None


def enrol(dev, signer):
    return ("enrol", dev, am.FOREVER, signer)


@lru_cache(maxsize=None)
def engine_enrolled(held):
    """The authority: the devices access_model's engine counts as enrolled
    with owner proof, given exactly these held objects."""
    e = am.Engine(list(CREDS) + sorted(held, key=repr), {}, 1)
    return frozenset(d for d in NAMES + (INTRUDER,) if e.owner_enrolled(d))


@lru_cache(maxsize=None)
def cut_named(held):
    """Devices a Freeze or Remove in `held` names that the engine cuts
    (access_store::all_cut_devices)."""
    e = am.Engine(list(CREDS) + sorted(held, key=repr), {}, 1)
    return frozenset(o[1] for o in held if o[0] in ("freeze", "remove") and not e.device_ok(o[1]))


def admits(held, b, peer_held=None):
    """Does a device holding `held` admit `b`? The mutants change what is
    consulted, never the engine."""
    if MUTANT == "hello-objects" and peer_held:
        held = held | peer_held
    if MUTANT == "any-signer":
        return b not in cut_named(held) and any(o[0] == "enrol" and o[1] == b for o in held)
    if MUTANT == "no-cascade":
        e = am.Engine(list(CREDS) + sorted(held, key=repr), {}, 1)
        return e.device_ok(b) and any(o[0] == "enrol" and o[1] == b and o[-1] in (PK, K1) for o in held)
    return b in engine_enrolled(held)


def sweep(held, known, n):
    """The links a device keeps after an insert (`known` holds indices)."""
    if MUTANT == "no-sweep":
        return known
    if MUTANT == "sweep-named-only":
        return frozenset(b for b in known if name(b, n) not in cut_named(held))
    return frozenset(b for b in known if admits(held, name(b, n)))


# device tuple: (held, online, known); held is None before joining
H, ON, K = range(3)


def initial(n, thief):
    base = frozenset({enrol(NAMES[0], PK), enrol(NAMES[1], PK)})
    devs = [(base, True, frozenset()), (base, True, frozenset())]
    for _ in range(2, n):
        devs.append((None, True, frozenset()))
    if thief:
        devs.append((None, True, frozenset()))
    return tuple(devs)


def name(i, n):
    return NAMES[i] if i < n else INTRUDER


def minted(state):
    out = set()
    for d in state:
        if d[H] is not None:
            out |= d[H]
    return frozenset(out)


def truly_cut(state):
    return _cut_by(minted(state))


@lru_cache(maxsize=None)
def _cut_by(every):
    """Ground truth: devices cut by everything minted so far."""
    e = am.Engine(list(CREDS) + sorted(every, key=repr), {}, 1)
    return frozenset(d for d in NAMES + (INTRUDER,) if not e.device_ok(d))


def successors(state, n, max_cut, allow_offline, thief):
    devs = [list(d) for d in state]
    total = len(devs)
    out = []
    every = minted(state)
    cuts = sum(1 for o in every if o[0] in ("freeze", "remove"))

    def emit(label, d2):
        out.append((label, tuple(tuple(x) for x in d2)))

    def copy():
        return [list(x) for x in devs]

    def insert(d2, i, objs):
        # The sweep closes the link, so both ends lose it.
        d2[i][H] = d2[i][H] | objs
        kept = sweep(d2[i][H], d2[i][K], n)
        for b in d2[i][K] - kept:
            d2[b][K] = d2[b][K] - {i}
        d2[i][K] = kept

    for i in range(2, n):
        if devs[i][H] is not None or not devs[i][ON]:
            continue
        for j in (OWNER, OWNER_DEV):
            if not devs[j][ON]:
                continue
            if j == OWNER_DEV and any(o[0] in ("freeze", "remove") and o[1] == "mac" for o in every):
                continue          # the honest owner does not enrol from a cut device
            d2 = copy()
            insert(d2, j, frozenset({enrol(NAMES[i], SIGNER_ON[j])}))
            if MUTANT == "join-enrol-only":
                d2[i][H] = frozenset({enrol(NAMES[i], SIGNER_ON[j])})
            else:
                d2[i][H] = d2[j][H]
            emit(f"join({i},{j})", d2)

    if cuts < max_cut:
        for d in range(1, total):
            if devs[d][H] is None:
                continue
            for kind in (("freeze",) if thief else ("freeze", "remove")):
                o = (kind, name(d, n), PK)
                if o in every:
                    continue
                d2 = copy()
                insert(d2, OWNER, frozenset({o}))
                emit(f"{kind}({d})", d2)

    tc = truly_cut(state)
    for d in range(2, n):
        if devs[d][H] is None or name(d, n) in tc:
            continue
        if name(d, n) in engine_enrolled(every):
            continue
        o = enrol(name(d, n), PK)
        if o in devs[OWNER][H]:
            continue
        d2 = copy()
        insert(d2, OWNER, frozenset({o}))
        emit(f"keep({d})", d2)

    if thief:
        x = total - 1
        if devs[x][H] is None and devs[OWNER_DEV][ON]:
            d2 = copy()
            insert(d2, OWNER_DEV, frozenset({enrol(INTRUDER, K1)}))
            d2[x][H] = d2[OWNER_DEV][H]
            emit("steal", d2)
        fake = enrol(INTRUDER, FAKE)
        for a in (OWNER, total - 2):
            if devs[a][H] is not None and fake not in every:
                d2 = copy()
                insert(d2, a, frozenset({fake}))
                emit(f"inject({a})", d2)

    for a, b in product(range(total), repeat=2):
        if a == b:
            continue
        da, db = devs[a], devs[b]
        if not (da[ON] and db[ON]):
            continue
        if da[H] is None:
            if MUTANT == "open-no-store" and db[H] is not None and b not in da[K]:
                d2 = copy()
                d2[a][K] = da[K] | {b}
                emit(f"discover({a},{b})", d2)
            continue
        if db[H] is None:
            continue
        # A fleet hello is verified on both sides; the link opens only when
        # each end admits the other.
        if a < b and b not in da[K] and admits(da[H], name(b, n), db[H]) \
                and admits(db[H], name(a, n), da[H]):
            d2 = copy()
            d2[a][K] = da[K] | {b}
            d2[b][K] = db[K] | {a}
            emit(f"discover({a},{b})", d2)
        if b in da[K] and not da[H] <= db[H]:
            d2 = copy()
            insert(d2, b, da[H])
            emit(f"gossip({a},{b})", d2)

    if allow_offline:
        for i in range(1, total):
            d2 = copy()
            d2[i][ON] = not devs[i][ON]
            emit(f"{'offline' if devs[i][ON] else 'online'}({i})", d2)
    return out


def known_names(d, n):
    return {name(b, n) for b in d[K]}


def check_safety(state, n):
    tc = truly_cut(state)
    for a, d in enumerate(state):
        if name(a, n) in tc or name(a, n) == INTRUDER:
            continue                      # the thief's devices are not held to these
        if d[H] is None:
            if d[K]:
                return f"S3 violated: {name(a, n)} admitted {sorted(known_names(d, n))} holding no store"
            continue
        held = d[H]
        for b in known_names(d, n):
            if not any(o[0] == "enrol" and o[1] == b and o[-1] in (PK, K1) for o in held):
                return f"S1 violated: {name(a, n)} admitted {b} with no credential-signed Enrol"
        for o in held:
            if o[0] in ("freeze", "remove") and o[-1] == PK and o[1] in known_names(d, n):
                return f"S4 violated: {name(a, n)} keeps {o[1]} after holding the owner's {o[0]}"
        if ("freeze", "mac", PK) in held or ("remove", "mac", PK) in held:
            for b in known_names(d, n):
                if not any(o[0] == "enrol" and o[1] == b and o[-1] == PK for o in held):
                    return f"S4 violated: {name(a, n)} keeps {b}, enrolled only by the cut mac's key"
        for b in known_names(d, n):
            if b not in engine_enrolled(held):
                return f"S2 violated: {name(a, n)} keeps {b}, which its own objects no longer enrol"
    return None


def is_goal(state, n):
    every = minted(state)
    live = engine_enrolled(every)
    views = set()
    for i, d in enumerate(state):
        nm = name(i, n)
        if nm not in live:
            continue
        if not d[ON] or d[H] is None:
            return False
        views.add(frozenset(o for o in d[H] if o[-1] != FAKE))
        if known_names(d, n) != live - {nm}:
            return False
    if len(views) > 1:
        return False                      # live devices hold the same signed objects
    # everyone was given the chance to join
    return all(d[H] is not None for d in state[:n])


def explore(n, max_cut, allow_offline, thief=False, cap=3_000_000):
    start = initial(n, thief)
    seen = {start}
    stack = [start]
    edges = {}
    while stack:
        s = stack.pop()
        v = check_safety(s, n)
        if v:
            return None, None, f"{v}\n  in state {s}"
        succ = successors(s, n, max_cut, allow_offline, thief)
        edges[s] = [t for _, t in succ]
        for _, t in succ:
            if t not in seen:
                if len(seen) >= cap:
                    return None, None, f"state cap {cap} exceeded"
                seen.add(t)
                stack.append(t)
    return seen, edges, None


def backward_can_reach_goal(seen, edges, n):
    rev = {s: [] for s in seen}
    for s, ts in edges.items():
        for t in ts:
            rev[t].append(s)
    good = {s for s in seen if is_goal(s, n)}
    work = list(good)
    while work:
        s = work.pop()
        for p in rev[s]:
            if p not in good:
                good.add(p)
                work.append(p)
    return good


def run(label, n, max_cut, allow_offline, thief=False, quiet=False):
    seen, edges, err = explore(n, max_cut, allow_offline, thief)
    if err:
        if not quiet:
            print(f"  {label:<30} FAILED: {err}")
        return False, err
    good = backward_can_reach_goal(seen, edges, n)
    traps = seen - good
    if not good or traps:
        msg = "goal unreachable" if not good else f"trap: {len(traps)} state(s) cannot converge, e.g. {next(iter(traps))}"
        if not quiet:
            print(f"  {label:<30} FAILED: {msg}")
        return False, msg
    if not quiet:
        print(f"  {label:<30} PROVEN  ({len(seen)} states, 0 unsafe, 0 traps)")
    return True, None


def fixed_cases():
    """Pin the engine's answers this model leans on, so a change in
    access_model.py that would hollow out the tiers shows up here first."""
    base = frozenset({enrol("dovm", PK), enrol("mac", PK)})
    pop_by_mac = base | {enrol("pop", K1)}
    cases = [
        ("setup enrols dovm and mac", engine_enrolled(base), {"dovm", "mac"}),
        ("the mac's rank-1 key enrols", engine_enrolled(pop_by_mac), {"dovm", "mac", "pop"}),
        ("a key that is no credential enrols nothing", engine_enrolled(base | {enrol("x1", FAKE)}), {"dovm", "mac"}),
        ("freezing the mac cuts what its key enrolled",
         engine_enrolled(pop_by_mac | {("freeze", "mac", PK)}), {"dovm"}),
        ("removal keep re-signs at rank 2",
         engine_enrolled(pop_by_mac | {("remove", "mac", PK), enrol("pop", PK)}), {"dovm", "pop"}),
    ]
    for what, got, want in cases:
        if got != frozenset(want):
            return f"fixed case '{what}': engine gave {sorted(got)}, expected {sorted(want)}"
    return None


MUTANTS = (
    ("any-signer", dict(n=2, max_cut=0, allow_offline=False, thief=True), "S1"),
    ("no-cascade", dict(n=2, max_cut=1, allow_offline=False, thief=True), "S4"),
    ("no-sweep", dict(n=3, max_cut=1, allow_offline=False), "S2|S4"),
    ("sweep-named-only", dict(n=3, max_cut=1, allow_offline=False), "S2|S4"),
    ("open-no-store", dict(n=3, max_cut=0, allow_offline=False), "S3"),
    ("join-enrol-only", dict(n=3, max_cut=0, allow_offline=False), "trap|goal"),
    ("hello-objects", dict(n=2, max_cut=1, allow_offline=False, thief=True), "S1|S2"),
)


def main():
    global MUTANT
    only = sys.argv[1] if len(sys.argv) > 1 else None
    print("Fleet auto-mesh model check (Enrol, Remove, Freeze; engine: proofs/access_model.py)")
    ok = True
    err = fixed_cases()
    print(f"  fixed engine cases             {'FAILED: ' + err if err else 'PROVEN'}")
    ok &= err is None

    if only in (None, "0"):
        print("\nTier 0 GoodNet: all devices online, nothing frozen or removed.")
        for n in (2, 3, 4):
            ok &= run(f"GoodNet N={n}", n, 0, False)[0]

    if only in (None, "1"):
        print("\nTier 1 Degraded: freeze and remove on the owner, gossip lag,")
        print("  removal keep, offline/online churn.")
        ok &= run("Degraded N=3 cuts=1", 3, 1, True)[0]
        ok &= run("Degraded N=3 cuts=2", 3, 2, True)[0]
        ok &= run("Degraded N=4 cuts=1", 4, 1, False)[0]

    if only in (None, "2"):
        print("\nTier 2 Thief: the mac's key enrols the thief's device; forged")
        print("  Enrols are injected; the owner freezes the mac.")
        ok &= run("Thief N=2 cuts=1 churn", 2, 1, True, thief=True)[0]
        ok &= run("Thief N=3 cuts=1", 3, 1, False, thief=True)[0]
        ok &= run("Thief N=3 cuts=2", 3, 2, False, thief=True)[0]

    if only in (None, "m"):
        print("\nMutation controls: each mutant MUST fail, or the tier proves nothing.")
        for mutant, kw, expect in MUTANTS:
            MUTANT = mutant
            engine_enrolled.cache_clear()
            try:
                passed, err = run(f"mutant {mutant}", quiet=True, **kw)
            finally:
                MUTANT = None
            caught = (not passed) and err is not None and err.startswith(tuple(expect.split("|")))
            first = (err or "-").splitlines()[0]
            print(f"  mutant {mutant:<18} {'CAUGHT' if caught else 'NOT CAUGHT'} (expects {expect}; {first})")
            ok &= caught

    print("\n" + ("ALL PROVEN" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
