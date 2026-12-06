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
Credentials: a passkey `pk1` (rank 2) as the root, and `okmac`, a rank-1
owner-device key added by it and held on device 1 (cast name "mac"). The
product's genesis is always the recovery phrase (rank 3; access_model.genesis);
this model keeps a rank-2 root because what it checks (delivery, the rank-1
key's enrolments, and the owner's cuts above rank 1) does not depend on the
rank above, and access_model's engine takes a genesis of any kind at its
kind's rank. Device 0 ("dovm") is where the owner confirms with
the passkey: objects the passkey signs are inserted there first. Both are
enrolled at setup. Devices 2.. ("pop", "phone") join later.

Per device:
  held     the signed objects it holds (None: no access store, never joined)
  online   reachable right now
  known    devices it holds an auto-mesh link with
  pending  objects were inserted and its sweep has not run yet

A link opens only when both ends' engines enrol the other (a fleet hello is
verified on both sides), and when either end's sweep drops the other the link
closes for both. Gossip copies every object the sender holds; the receiver
keeps them all and lets the engine decide what counts. A device whose own
objects no longer enrol it still links with any device its engine enrols:
its own refusal would be no boundary (the peer's engine decides), and it is
how a kept device, or one whose spite Freeze lapsed, hears that it is back.

Actions:
  join(i, j)     device i redeems a join code shown on device j: j signs
                 Enrol(i) with its owner proof (the passkey on device 0, the
                 rank-1 key on device 1) and delivers its whole store to i
  freeze(d)      the passkey signs Freeze(d) on device 0
  remove(d)      the passkey signs Remove(d) on device 0
  keep(d)        removal "keep": the passkey re-signs Enrol(d) for a device
                 that was not frozen or removed but whose enrolment lapsed
  discover(a, b) a and b link: both online, both hold a store, and each
                 one's engine says the other is enrolled with owner proof
  gossip(a, b)   over a link: b receives a's objects
  sweep(a)       a drops every link its engine no longer counts. It is a step
                 of its own after the insert, so gossip can carry new objects
                 onward first: that is how a device can learn of its own
                 Freeze, or of the Freeze its enrolment rests on, before the
                 link to it closes
  offline/online churn

Tier 2 adds a THIEF who holds device 1 ("mac") and its rank-1 key, and a
device X ("x1") of the thief's. While the owner has not cut the mac, the
thief may sign with okmac: Enrol(X) directly, or a rank-1 credential "okT2"
added through okmac and Enrol(X) by it (steal and steal-via-added-key, giving
X the mac's store), and one spite Freeze or Remove of an honest device. The
device the owner confirms on is not a spite target here: the passkey's
settling objects start from it in this model, while the product lets the
passkey confirm on any screen. inject(a) puts an Enrol(X) signed by a key that
is no credential ("okT") into a's store (anything verifies against its own
key; counting it is the engine's job). The owner answers by freezing the mac.
The cut budget counts only the owner's rank-2 cuts.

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
  sweep           recv/dispatch/phases/store_done.rs retire_cut_devices after
                  an insert that adds objects
  discover        today: recv/dispatch/handlers/control_fleet.rs fleet-hello,
                  verify_hello (v1 certificate) + DeviceStore::sibling_admissible
                  (v1 roster), still gated by fleet_automesh_v1_model.py. Step 4
                  replaces both with the engine question above, asked of the
                  store the device holds, on both ends.

Findings this model makes explicit for step 4 (see the mutants):
  - today's sweep keys on access_store::all_cut_devices, which lists only
    devices NAMED by a Freeze or Remove. A device whose only Enrol was signed
    by a key held on a frozen device is no longer enrolled, but is not named,
    so its link stays open. That is mutant `sweep-named-only`, caught by S4:
    the step 4 sweep must drop every peer the engine no longer counts.
  - admission must come from the receiver's own store, never from objects a
    hello carries (mutant `hello-objects`), and on both ends (`one-sided`).

WHAT IS PROVEN
--------------
Safety, in every reachable state, for every device a that ground truth has not
cut (the thief's devices are not held to these). S1 and S3 hold in every
state; S4 and S2 hold whenever a's sweep has run (a pending device is inside
the propagation window below):
  S1  signed: b in known[a] implies a holds an Enrol of b signed by a key its
      objects name as a credential (never by a key that is no credential)
  S3  fail closed: a device that holds no store has admitted no one
  S4  freeze holds: once a holds a rank-2 Freeze or Remove of d, d is not in
      known[a]; once a holds the rank-2 Freeze or Remove of the mac, every b
      in known[a] has an Enrol by a credential not added through the mac's key
      (the cascade, stated without the engine)
  S2  view-bound: b in known[a] implies a's engine counts b as enrolled with
      owner proof (this with the sweep is the revocation rule). Checked last,
      so the independent S1, S3 and S4 are the first witnesses.

Liveness, by backward reachability: EVERY reachable state can still reach
convergence, where every honest device that holds a store and was not frozen
or removed counts as enrolled (so a removal keep, or a lapsed spite cut, has
taken effect), every enrolled device is online with no sweep pending, they
all hold the same signed objects, and each knows exactly the others. "No
reachable state is a trap."

Tiers on every pull request (`python3 fleet_automesh_model.py`):
  0 GoodNet N=2, 3 (smoke), 4: 3,778 states
  1 Degraded N=3 churn: 5,752 (one cut), 35,592 (two cuts)
  2 Thief N=2 churn: 10,664, 27,032; Spite N=3: 22,088 (one cut, churn),
    14,010 (two cuts). Tiers 0 to 2 and the mutants: about 8 s, 130 MB.
  3 Thief N=3 with the sweep inside the insert (atomic): 75,313 (one cut),
    164,842 (two cuts), about 12 s and 840 MB; too large for do-vm's limit.
`--full` (nightly, in the proof workflow's scheduled job) adds Degraded N=4
with a cut (525,684) and Spite N=3 with two cuts and churn (56,040).
Degraded N=4 with churn, and Thief N=3 with the separate sweep step, each
pass 2,500,000 states (over 11 GB) and are not run.

MUTATION CONTROLS
-----------------
`main` runs each mutant and REQUIRES it to fail:
  any-signer          an Enrol counts whoever signed it          -> S4 (thief)
  no-cascade          an Enrol by a frozen device's key counts   -> S4 (thief)
  no-sweep            objects are stored, links are kept         -> S4
  sweep-named-only    the sweep drops only devices a Freeze or
                      Remove names (today's all_cut_devices)      -> S4
  one-sided           a link opens when one end admits            -> S4
  open-no-store       a device with no store admits anyone        -> S3
  hello-objects       admission also reads the peer's objects     -> S1 (thief)
  join-enrol-only     the joiner gets its own Enrol, not the
                      store it needs to recognise the others      -> no convergence
  keep-rank1          removal keep re-signs with okmac            -> a trap
  self-lapsed-refuses a device its own objects no longer enrol
                      links with no one                           -> a trap
                      (also on the spite path, Spite N=3)

THE RESIDUAL THIS MAKES EXPLICIT
--------------------------------
Between a Freeze being signed and gossip bringing it to a device, and between
an insert and that device's sweep, the device still holds the frozen sibling.
That is propagation latency, and the model proves it closes; it does not
pretend the window is zero. A device no live member can reach keeps its stale
view until one can.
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
PK, K1, FAKE, T2 = "pk1", "okmac", "okT", "okT2"
SIGNER_ON = {OWNER: PK, OWNER_DEV: K1}
# A key another key adds declares itself in the same step (access_model's
# KEYDECL): otherwise it would not count.
CREDS = (("genesis", PK, 2, "OWNER"), ("cred_add", K1, 1, PK), ("cred_add", K1, 1, K1), ("mesh", am.FOREVER, PK))
RANK2 = frozenset(o[1] for o in CREDS if o[0] in ("genesis", "cred_add") and o[2] == 2)
assert am.HELD_ON[K1] == "mac" and NAMES[OWNER_DEV] == "mac"
assert T2 not in am.HELD_ON and FAKE in am.HELD_ON

MUTANT = None
ATOMIC = False             # run the sweep inside the insert (see successors)


def enrol(dev, signer):
    return ("enrol", dev, am.FOREVER, signer)


def engine(held):
    return am.Engine(list(CREDS) + sorted(held, key=repr), {}, 1)


@lru_cache(maxsize=None)
def engine_enrolled(held):
    """The authority: the devices access_model's engine counts as enrolled
    with owner proof, given exactly these held objects."""
    e = engine(held)
    return frozenset(d for d in NAMES + (INTRUDER,) if e.owner_enrolled(d))


@lru_cache(maxsize=None)
def cut_named(held):
    """Devices a Freeze or Remove in `held` names that the engine cuts
    (access_store::all_cut_devices)."""
    e = engine(held)
    return frozenset(o[1] for o in held if o[0] in ("freeze", "remove") and not e.device_ok(o[1]))


def credentials(held):
    """Every credential the objects name, by their add chain (not by liveness)."""
    return frozenset(o[1] for o in tuple(CREDS) + tuple(held) if o[0] in ("genesis", "cred_add"))


def via_mac(held):
    """K1 and every credential added through it, transitively."""
    out, grew = {K1}, True
    while grew:
        grew = False
        for o in tuple(CREDS) + tuple(held):
            if o[0] == "cred_add" and o[-1] in out and o[1] not in out:
                out.add(o[1])
                grew = True
    return out


def admits(held, b, peer_held=None):
    """Does a device holding `held` admit `b`? The mutants change what is
    consulted, never the engine."""
    if MUTANT == "hello-objects" and peer_held:
        held = held | peer_held
    if MUTANT == "any-signer":
        return b not in cut_named(held) and any(o[0] == "enrol" and o[1] == b for o in held)
    if MUTANT == "no-cascade":
        return engine(held).device_ok(b) and any(
            o[0] == "enrol" and o[1] == b and o[-1] in credentials(held) for o in held)
    return b in engine_enrolled(held)


def sweep(held, known, n):
    """The links a device keeps after its sweep (`known` holds indices)."""
    if MUTANT == "no-sweep":
        return known
    if MUTANT == "sweep-named-only":
        return frozenset(b for b in known if name(b, n) not in cut_named(held))
    return frozenset(b for b in known if admits(held, name(b, n)))


# device tuple: (held, online, known, pending); held is None before joining;
# pending: objects were inserted and this device's sweep has not run yet
H, ON, K, P = range(4)


def initial(n, thief):
    base = frozenset({enrol(NAMES[0], PK), enrol(NAMES[1], PK)})
    devs = [(base, True, frozenset(), False), (base, True, frozenset(), False)]
    for _ in range(2, n):
        devs.append((None, True, frozenset(), False))
    if thief is True:
        devs.append((None, True, frozenset(), False))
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
    e = engine(every)
    return frozenset(d for d in NAMES + (INTRUDER,) if not e.device_ok(d))


def owner_cuts(every):
    """The cut budget counts only the owner's own (rank-2) cuts."""
    return sum(1 for o in every if o[0] in ("freeze", "remove") and o[-1] in RANK2)


def successors(state, n, max_cut, allow_offline, thief):
    devs = [list(d) for d in state]
    total = len(devs)
    out = []
    every = minted(state)

    def emit(label, d2):
        out.append((label, tuple(tuple(x) for x in d2)))

    def copy():
        return [list(x) for x in devs]

    def insert(d2, i, objs):
        # The store insert and the sweep are separate steps: gossip can carry
        # the new objects onward before this device closes any link. With
        # ATOMIC the sweep runs inside the insert (a smaller state space).
        if not objs <= d2[i][H]:
            d2[i][H] = d2[i][H] | objs
            d2[i][P] = True
            if ATOMIC:
                do_sweep(d2, i)

    def do_sweep(d2, a):
        kept = sweep(d2[a][H], d2[a][K], n)
        for b in d2[a][K] - kept:          # the link closes for both ends
            d2[b][K] = d2[b][K] - {a}
        d2[a][K] = kept
        d2[a][P] = False

    def mac_cut_by_owner():
        return any(o[0] in ("freeze", "remove") and o[1] == "mac" and o[-1] in RANK2 for o in every)

    for i in range(2, n):
        if devs[i][H] is not None or not devs[i][ON]:
            continue
        for j in (OWNER, OWNER_DEV):
            if not devs[j][ON]:
                continue
            if j == OWNER_DEV and mac_cut_by_owner():
                continue          # the honest owner does not enrol from a cut device
            d2 = copy()
            insert(d2, j, frozenset({enrol(NAMES[i], SIGNER_ON[j])}))
            if MUTANT == "join-enrol-only":
                d2[i][H] = frozenset({enrol(NAMES[i], SIGNER_ON[j])})
            else:
                d2[i][H] = d2[j][H]
            d2[i][P] = False
            emit(f"join({i},{j})", d2)

    if owner_cuts(every) < max_cut:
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

    # Removal keep: re-sign at rank 2 a device whose only enrolment rests on
    # a key that is now cut.
    tc = truly_cut(state)
    for d in range(2, n):
        if devs[d][H] is None or name(d, n) in tc:
            continue
        if name(d, n) in engine_enrolled(every):
            continue
        o = enrol(name(d, n), K1 if MUTANT == "keep-rank1" else PK)
        if o in devs[OWNER][H]:
            continue
        d2 = copy()
        insert(d2, OWNER, frozenset({o}))
        emit(f"keep({d})", d2)

    if thief and devs[OWNER_DEV][ON] and not mac_cut_by_owner():
        # The thief holds the mac and signs with okmac: the intruder's Enrol
        # (directly, or through a rank-1 key it adds), and one spite Freeze or
        # Remove of an honest device. The device the owner confirms on is not
        # a target here: the passkey's settling objects start from it.
        x = total - 1
        if thief is True and devs[x][H] is None:
            for label, objs in (("steal", {enrol(INTRUDER, K1)}),
                                ("steal-via-added-key", {("cred_add", T2, 1, K1), ("cred_add", T2, 1, T2),
                                                         enrol(INTRUDER, T2)})):
                d2 = copy()
                insert(d2, OWNER_DEV, frozenset(objs))
                d2[x][H] = d2[OWNER_DEV][H]
                emit(label, d2)
        if not any(o[0] in ("freeze", "remove") and o[-1] == K1 for o in every):
            for d in range(2, n):
                if devs[d][H] is None:
                    continue
                for kind in ("freeze", "remove"):
                    d2 = copy()
                    insert(d2, OWNER_DEV, frozenset({(kind, name(d, n), K1)}))
                    emit(f"spite-{kind}({d})", d2)
    if thief is True:
        fake = enrol(INTRUDER, FAKE)
        for a in (OWNER, total - 2):
            if devs[a][H] is not None and fake not in every:
                d2 = copy()
                insert(d2, a, frozenset({fake}))
                emit(f"inject({a})", d2)

    for a in range(total):
        if devs[a][P]:
            d2 = copy()
            do_sweep(d2, a)
            emit(f"sweep({a})", d2)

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
        # each end's engine enrols the other.
        def ok(x, y, hx, hy):
            if MUTANT == "self-lapsed-refuses" and name(x, n) not in engine_enrolled(hx):
                return False
            return admits(hx, name(y, n), hy)
        a_ok, b_ok = ok(a, b, da[H], db[H]), ok(b, a, db[H], da[H])
        if a < b and b not in da[K] and ((a_ok and b_ok) or (MUTANT == "one-sided" and (a_ok or b_ok))):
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
        creds = credentials(held)
        for b in known_names(d, n):
            if not any(o[0] == "enrol" and o[1] == b and o[-1] in creds for o in held):
                return f"S1 violated: {name(a, n)} admitted {b} with no credential-signed Enrol"
        if d[P]:
            continue                      # S2 and S4 hold once this device's sweep has run
        for o in held:
            if o[0] in ("freeze", "remove") and o[-1] in RANK2 and o[1] in known_names(d, n):
                return f"S4 violated: {name(a, n)} keeps {o[1]} after holding the owner's {o[0]}"
        if any(o[0] in ("freeze", "remove") and o[1] == "mac" and o[-1] in RANK2 for o in held):
            through = via_mac(held)
            for b in known_names(d, n):
                if not any(o[0] == "enrol" and o[1] == b and o[-1] not in through and o[-1] in creds
                           for o in held):
                    return f"S4 violated: {name(a, n)} keeps {b}, enrolled only through the cut mac's key"
        # S2 last: the independent statements above are the first witnesses.
        for b in known_names(d, n):
            if b not in engine_enrolled(held):
                return f"S2 violated: {name(a, n)} keeps {b}, which its own objects no longer enrol"
    return None


def is_goal(state, n):
    every = minted(state)
    live = engine_enrolled(every)
    tc = truly_cut(state)
    # Every honest device that was not frozen or removed counts as enrolled:
    # a removal keep (or a lapsed spite cut) has taken effect.
    if not all(name(i, n) in live for i in range(n) if state[i][H] is not None and name(i, n) not in tc):
        return False
    views = set()
    for i, d in enumerate(state):
        nm = name(i, n)
        if d[P]:
            return False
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


def run(label, n, max_cut, allow_offline, thief=False, quiet=False, atomic=False):
    global ATOMIC
    ATOMIC = atomic
    try:
        seen, edges, err = explore(n, max_cut, allow_offline, thief)
    finally:
        ATOMIC = False
    if err:
        if not quiet:
            print(f"  {label:<30} FAILED: {err[:400]}")
        return False, err
    good = backward_can_reach_goal(seen, edges, n)
    traps = seen - good
    if not good or traps:
        msg = "goal unreachable" if not good else f"trap: {len(traps)} state(s) cannot converge, e.g. {str(next(iter(traps)))[:300]}"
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


# (mutant, tier arguments, what must catch it); FULL_MUTANTS run nightly only.
MUTANTS = (
    ("any-signer", dict(n=2, max_cut=1, allow_offline=False, thief=True), "S1|S4"),
    ("no-cascade", dict(n=2, max_cut=1, allow_offline=False, thief=True), "S4"),
    ("no-sweep", dict(n=3, max_cut=1, allow_offline=False), "S4"),
    ("sweep-named-only", dict(n=3, max_cut=1, allow_offline=False), "S4"),
    ("one-sided", dict(n=3, max_cut=1, allow_offline=False), "S4"),
    ("open-no-store", dict(n=3, max_cut=0, allow_offline=False), "S3"),
    ("hello-objects", dict(n=2, max_cut=1, allow_offline=False, thief=True), "S1"),
    ("join-enrol-only", dict(n=3, max_cut=0, allow_offline=False), "trap|goal"),
    ("keep-rank1", dict(n=3, max_cut=1, allow_offline=False), "trap"),
    ("self-lapsed-refuses", dict(n=3, max_cut=1, allow_offline=False), "trap"),
    # the spite path: a device learns of its own rank-1 Freeze or Remove, which
    # lapses when the owner freezes the mac
    ("self-lapsed-refuses", dict(n=3, max_cut=1, allow_offline=False, thief="spite"), "trap"),
)
FULL_MUTANTS = (
    ("sweep-named-only", dict(n=4, max_cut=1, allow_offline=False), "S4"),
)

TIERS = {
    "0": ("Tier 0 GoodNet: all devices online, nothing frozen or removed (N=2, 3 are smoke).",
          [("GoodNet N=2", 2, 0, False, False), ("GoodNet N=3", 3, 0, False, False),
           ("GoodNet N=4", 4, 0, False, False)]),
    "1": ("Tier 1 Degraded: Freeze and Remove by the owner, gossip lag, a sweep that\n"
          "  runs after the insert, removal keep, offline/online churn.",
          [("Degraded N=3 cuts=1 churn", 3, 1, True, False), ("Degraded N=3 cuts=2 churn", 3, 2, True, False)]),
    "2": ("Tier 2 Thief: the mac's key enrols the thief's device (directly or through a\n"
          "  key it adds), signs a spite Freeze or Remove, a forged Enrol is injected,\n"
          "  and the owner freezes the mac. Spite: the same thief without its own device,\n"
          "  against a third honest device.",
          [("Thief N=2 cuts=1 churn", 2, 1, True, True), ("Thief N=2 cuts=2 churn", 2, 2, True, True),
           ("Spite N=3 cuts=1 churn", 3, 1, True, "spite"), ("Spite N=3 cuts=2", 3, 2, False, "spite")]),
    # The thief's own device beside a third honest device (x1 and pop both
    # enrolled through okmac; pop kept, x1 not) fits only with the atomic sweep:
    # 75,313 and 164,842 states, up to about 840 MB. Not for do-vm.
    "3": ("Tier 3 Thief N=3: the thief's own device and a third honest device, with the\n"
          "  sweep inside the insert (atomic).",
          [("Thief N=3 cuts=1 atomic", 3, 1, False, True, True),
           ("Thief N=3 cuts=2 atomic", 3, 2, False, True, True)]),
}
# Measured on a 16 GB lease: Degraded N=4 cuts=1 is 525,684 states (32 s,
# 3 GB). Degraded N=4 with churn and the thief's own device with N=3 each
# pass 2,500,000 states (over 11 GB) and are not run anywhere.
FULL_TIERS = [
    ("Degraded N=4 cuts=1", 4, 1, False, False, False),
    ("Spite N=3 cuts=2 churn", 3, 2, True, "spite", False),
]


def run_mutants(table):
    global MUTANT
    ok = True
    for mutant, kw, expect in table:
        MUTANT = mutant
        try:
            passed, err = run(f"mutant {mutant}", quiet=True, **kw)
        finally:
            MUTANT = None
        caught = (not passed) and err is not None and err.startswith(tuple(expect.split("|")))
        first = (err or "-").splitlines()[0][:110]
        print(f"  mutant {mutant:<20} {'CAUGHT' if caught else 'NOT CAUGHT'} (expects {expect}; {first})")
        ok &= caught
    return ok


def main():
    args = sys.argv[1:]
    full = "--full" in args
    only = next((a for a in args if not a.startswith("--")), None)
    print("Fleet auto-mesh model check (Enrol, Remove, Freeze; engine: proofs/access_model.py)")
    ok = True
    err = fixed_cases()
    print(f"  fixed engine cases             {'FAILED: ' + err if err else 'PROVEN'}")
    ok &= err is None

    if full:
        print("\nFull tier (nightly): N=4 with a cut, and the spite path with two cuts and churn.")
        for label, n, c, off, th, atomic in FULL_TIERS:
            ok &= run(label, n, c, off, th, atomic=atomic)[0]
        print("\nFull-tier mutation controls.")
        ok &= run_mutants(FULL_MUTANTS)
    else:
        for key, (title, runs) in TIERS.items():
            if only not in (None, key):
                continue
            print("\n" + title)
            for label, n, c, off, th, *atomic in runs:
                ok &= run(label, n, c, off, th, atomic=bool(atomic and atomic[0]))[0]
        if only in (None, "m"):
            print("\nMutation controls: each mutant MUST fail, or the tier proves nothing.")
            ok &= run_mutants(MUTANTS)

    print("\n" + ("ALL PROVEN" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
