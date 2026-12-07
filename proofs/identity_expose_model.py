#!/usr/bin/env python3
"""Exhaustive model of delivering a signed object after a code ceremony.

After a code's PAKE key confirmation, one side hands the other a signed object
it needs, over the authenticated channel:

  enrol  `tl join <code>`: the device showing the code signs `Enrol` of the
         joiner's device key with owner proof and sends the joiner the sealed
         store (the mesh, the credentials, that Enrol). Without it the joiner
         is enrolled in everyone else's store but cannot recognise anyone.
  pair   `tl pair`: each device signs a `Pair` naming the other's device key
         and hands it over (a mutual pairing is two independent instances,
         one per direction).

docs/design-access.md sections 2 and 14 define the objects; section 17 retires
the v1 device certificate this model used to deliver, and keeps the delivery.
The object semantics (who may sign an Enrol, what a Pair names) are
proofs/access_model.py's; this model checks only that the object arrives,
that both sides tell the truth about whether it did, and that nothing else is
taken in its place.

The delivery rules (a frame that goes out once, unacknowledged, left a device
paired but without its object while both sides said "connected"):

  - the sender re-sends the SAME frame on a backoff until acknowledged, and
    does not succeed until then;
  - the receiver verifies a frame before keeping it: the object must be signed
    by the key the ceremony confirmed (for an Enrol: a live owner credential
    of the mesh the code named; for a Pair: the peer's device key) and must
    name the receiver's own device key. A frame that fails is dropped
    unacknowledged;
  - the acknowledgement names the hash of the object it accepts; the sender
    counts only an acknowledgement of its own object;
  - the receiver acknowledges every copy it accepted (duplicates harmless) and
    does not succeed without the object;
  - after succeeding, the receiver lingers answering re-sent copies until the
    sender leaves or no copy came for a quiet spell.

The model: sender A, receiver B. The relay may lose up to F frames (copies or
acknowledgements) and delivers the rest in any order. A sends at most R copies
before its deadline. A relay or a third device may inject ONE frame: an
acknowledgement of a different object ("stale-ack"), or one of the candidate
objects in BAD below, written as proofs/access_model.py objects: an Enrol
signed by no credential, an Enrol signed by a rank-1 key whose device is
frozen in the same bundle, an Enrol of another device (another joiner of the
same accept-join batch), a bundle from another mesh, an Enrol whose lifetime
has passed, a mesh that has ended, a key join (membership without an
enrolment with owner proof), a Pair signed by a key
other than the confirmed one, a Pair naming another device. Timers
follow the establishment model's rule: a deadline or quiet timer fires only
when what it waits for is genuinely absent.

The receiver's check is not a flag: `accept` asks access_model's engine.
A bundle is kept when its genesis credential is the one the code named and
`Engine(bundle).owner_enrolled(self)`; a Pair is kept when
`Engine([pair]).intro_until(confirmed peer, self)` is live. The genuine
object goes through the same check, so a check that is too strict deadlocks
or fails P4. Properties, for each kind, F in 0..R and every injection (F = R
already loses every copy, so a larger budget adds no state):
  P1 safety: no side reports success unless B holds A's genuine object.
  P2 no deadlock: every non-terminal state has a successor, every path ends.
  P3 GoodNet (F=0): every ending is both OK, object at B.
  P4 Degraded (F < R): every ending has B OK with the object, and A OK unless
     a copy was lost while B was lingering (then A fails honestly: it cannot
     know the object landed).
  P5 integrity: B never keeps or acknowledges an injected object, and an
     injected frame never changes an ending's outcome.
  P6 total loss: at F = R an ending where every copy was lost is reachable,
     and it is FAIL on both sides (P1 already rules out any success there).

STATE <-> CODE MAPPING (origin/main as of c54334b07)
-----------------------------------------------------
  enrol  cli/src/owner_proof.rs: accept-join seals the store for each verified
         joiner (seal_mesh_join_bundle, "mesh-join-bundle"), the joiner opens
         it (join_mesh_cmd, open_mesh_join_bundle,
         access_store::activate_from_join_bundle) and replies "mesh-join-ack".
         TODAY the bundle goes out ONCE, the owner lingers 5 s for the ack and
         reports success whether or not it came, the joiner leaves at once,
         the ack names no object and is counted from any sender
         (owner_proof.rs ~2664), and the joiner's check is presence only
         (access_store::store_has_enrol from activate_from_join_bundle: any
         verified Enrol naming it, not one the engine counts): mutants
         `send-once`, `ok-without-ack`, `no-linger`, `ack-unbound` and
         `no-signer-check`, each caught below. Step 4 brings this path to the
         rules above.
  pair   cli/src/pair_cmd.rs and cli/src/lan_pair.rs deliver the v1
         certificate as "identity-expose" / "identity-expose-ack" with the
         re-send, linger and acknowledgement rules above
         (crates/filament-peerloop/src/expose.rs). Step 4 deletes the v1
         certificate and its expose_ack/exposes version negotiation (there are
         no older peers to serve) and hands over the signed Pair on the same
         machinery.

A checker that cannot fail proves nothing: each mutant below must be caught.
Exit status is non-zero on any counterexample or any uncaught mutant.
"""
import os
import sys
from collections import deque
from itertools import product
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import access_model as am  # noqa: E402  (the authority for object semantics)

R = 4  # copies A sends before its deadline (the real budget allows ~30)
F_ = am.FOREVER
# The root the join code names. A rank-2 passkey here for brevity: the
# product's genesis is always the phrase (rank 3), and nothing this model checks
# (delivery and the receiver's check) depends on the rank above 2.
ROOT = "pk1"
JOINER = "pop"               # B for an enrol
PEER, ME = "pop", "ana"      # A and B for a pair: A's key was confirmed
_MESH = (("genesis", ROOT, 2, "OWNER"), ("mesh", F_, ROOT))
GOOD = {
    "enrol": _MESH + (("enrol", JOINER, F_, ROOT),),
    "pair": (("pair", PEER, ME, F_, None, PEER),),
}
BAD = {
    "enrol": {
        "unsigned": _MESH + (("enrol", JOINER, F_, "okT"),),
        "cut-signer": _MESH + (("cred_add", "okmac", 1, ROOT), ("freeze", "mac", ROOT),
                               ("enrol", JOINER, F_, "okmac")),
        "other-subject": _MESH + (("enrol", "dvps", F_, ROOT),),
        "other-mesh": (("genesis", "pk2", 2, "OWNER"), ("mesh", F_, "pk2"), ("enrol", JOINER, F_, "pk2")),
        "expired-enrol": _MESH + (("enrol", JOINER, 0, ROOT),),
        "ended-mesh": (("genesis", ROOT, 2, "OWNER"), ("mesh", 0, ROOT), ("enrol", JOINER, F_, ROOT)),
        # a key join is membership, not an enrolment with owner proof
        "key-joined": _MESH + (("enrol", "dvps", F_, ROOT),
                               ("authkey", "kid1", ("ci",), None, F_, False, "pubk", ROOT),
                               ("redeem", "kid1", JOINER, "n1", 0, "sig:pubk", "dvps")),
    },
    "pair": {
        "unsigned": (("pair", PEER, ME, F_, None, "eve"),),
        "other-subject": (("pair", PEER, "bob", F_, None, PEER),),
    },
}


def accept(kind, objs, mutant=None):
    """Does B keep this delivered object? Decided by the engine."""
    e = am.Engine(list(objs), {}, 1)
    if kind == "enrol":
        genesis = {o[1] for o in objs if o[0] == "genesis"}
        if genesis != {ROOT} and mutant != "no-genesis-check":
            return False
        if mutant == "no-signer-check":      # today's store_has_enrol: presence only
            return any(o[0] == "enrol" and o[1] == JOINER for o in objs)
        if mutant == "no-subject-check":
            return any(e.owner_enrolled(o[1]) for o in objs if o[0] == "enrol")
        if mutant == "ignore-until":
            return e.device_ok(JOINER) and any(
                o[0] == "enrol" and o[1] == JOINER and e.cred_ok(o[-1]) for o in objs)
        if mutant == "member-until":
            return e.member_until(JOINER) > 1
        return e.owner_enrolled(JOINER)
    if mutant == "no-signer-check":
        return any(o[0] == "pair" and o[1:3] == (PEER, ME) for o in objs)
    if mutant == "no-subject-check":
        return any(o[0] == "pair" and e.intro_until(PEER, o[2]) > 1 for o in objs)
    return e.intro_until(PEER, ME) > 1


INJECTIONS = tuple((k, None) for k in GOOD) + tuple(
    (k, b) for k in GOOD for b in tuple(BAD[k]) + ("stale-ack",))

RUN, LINGER, OK, FAIL = "RUN", "LINGER", "OK", "FAIL"

MUTANTS = {
    "send-once": "the sender never re-sends (today's accept-join bundle)",
    "ok-without-ack": "the sender succeeds once a copy is out, without the ack (today's accept-join)",
    "no-wait": "the receiver completes without the object it was promised",
    "ack-once": "the receiver acknowledges only the first copy",
    "no-linger": "the receiver leaves the moment it succeeds (today's join)",
    "no-promise": "the sender completes before its frame went out",
    "ack-unbound": "the sender counts any acknowledgement, not one naming its object",
    "no-signer-check": "the receiver keeps any object naming it (today's store_has_enrol)",
    "no-subject-check": "the receiver keeps an object enrolling or pairing another device",
    "no-genesis-check": "the receiver keeps a bundle from a mesh the code did not name",
    "ignore-until": "the receiver ignores the Enrol's and the mesh's lifetimes",
    "member-until": "the receiver takes any membership (a key join) for an enrolment",
}


class S(NamedTuple):
    a: str = RUN
    copies: int = 0         # genuine copies A sent
    acked: bool = False     # A holds an acknowledgement it counts
    b: str = RUN
    held: bool = False      # B keeps A's genuine object
    held_bad: bool = False  # B kept an injected object
    acked_any: bool = False  # B acknowledged a genuine copy
    acked_bad: bool = False  # B acknowledged an injected object
    chx: int = 0            # genuine copies in flight to B
    chk: int = 0            # genuine acknowledgements in flight to A
    bad_x: int = 0          # injected object frames in flight to B
    bad_k: int = 0          # injected acknowledgements in flight to A
    injected: bool = False
    losses: int = 0
    lil: bool = False       # a copy was lost while B lingered


def successors(s, kind, F, inj, mutant):
    out = []
    a_gone = s.a in (OK, FAIL)
    b_gone = s.b in (OK, FAIL)

    # ---- A, the sender -------------------------------------------------
    if s.a == RUN:
        if s.copies == 0:
            out.append(s._replace(copies=1, chx=s.chx + 1))
        elif not s.acked and s.copies < R and mutant != "send-once":
            out.append(s._replace(copies=s.copies + 1, chx=s.chx + 1))
        if s.copies > 0 and (s.acked or mutant == "ok-without-ack"):
            out.append(s._replace(a=OK))
        elif mutant == "no-promise" and s.copies == 0:
            out.append(s._replace(a=OK))
        # Deadline: every copy is out and nothing in flight can still answer.
        exhausted = s.copies >= R or (mutant == "send-once" and s.copies > 0)
        if not s.acked and exhausted and s.chk == 0 and s.bad_k == 0 and (s.chx == 0 or b_gone):
            out.append(s._replace(a=FAIL))
    if s.chk > 0:
        out.append(s._replace(chk=s.chk - 1, acked=s.acked or s.a == RUN))
    if s.bad_k > 0:
        # An acknowledgement naming another object counts for nothing.
        counts = mutant == "ack-unbound" and s.a == RUN
        out.append(s._replace(bad_k=s.bad_k - 1, acked=s.acked or counts))

    # ---- B, the receiver -----------------------------------------------
    if s.chx > 0:
        if s.b in (RUN, LINGER) and not accept(kind, GOOD[kind], mutant):
            out.append(s._replace(chx=s.chx - 1))  # a check too strict drops it
        elif s.b in (RUN, LINGER):
            send_ack = not (mutant == "ack-once" and s.acked_any)
            out.append(s._replace(chx=s.chx - 1, held=True,
                                  acked_any=s.acked_any or send_ack,
                                  chk=s.chk + (1 if send_ack else 0)))
        else:
            out.append(s._replace(chx=s.chx - 1))  # B already left
    if s.bad_x > 0:
        if s.b in (RUN, LINGER) and accept(kind, BAD[kind][inj], mutant):
            out.append(s._replace(bad_x=s.bad_x - 1, held_bad=True, acked_bad=True,
                                  chk=s.chk + 1))
        else:
            out.append(s._replace(bad_x=s.bad_x - 1))  # verified and dropped
    if s.b == RUN:
        have = s.held or s.held_bad
        if mutant == "no-wait":
            if have or (s.copies > 0 and s.chx == 0):
                out.append(s._replace(b=OK))
        elif have:
            linger = (s.acked_any or s.acked_bad) and mutant != "no-linger"
            out.append(s._replace(b=LINGER if linger else OK))
        elif s.chx == 0 and (a_gone or s.copies >= R or (mutant == "send-once" and s.copies > 0)):
            out.append(s._replace(b=FAIL))
    if s.b == LINGER:
        # Leave when A left (peer-left), or after a quiet spell, which only
        # happens when a copy was lost (A re-sends inside the quiet window).
        if a_gone or (s.lil and s.chx == 0):
            out.append(s._replace(b=OK))

    # ---- the relay ------------------------------------------------------
    if inj and not s.injected and not (a_gone and b_gone):
        if inj == "stale-ack":
            out.append(s._replace(injected=True, bad_k=1))
        else:
            out.append(s._replace(injected=True, bad_x=1))
    if s.losses < F:
        if s.chx > 0:
            out.append(s._replace(chx=s.chx - 1, losses=s.losses + 1, lil=s.lil or s.b == LINGER))
        if s.chk > 0:
            out.append(s._replace(chk=s.chk - 1, losses=s.losses + 1))
    return out


def explore(kind, F, inj, mutant=None):
    start = S()
    seen = {start}
    q = deque([start])
    ends, errors = set(), []
    while q:
        s = q.popleft()
        if (s.a == OK or s.b in (OK, LINGER)) and not s.held:
            errors.append(("P1 success without the genuine object", s))
        if s.held_bad or s.acked_bad:
            errors.append(("P5 an injected object was kept or acknowledged", s))
        nxt = successors(s, kind, F, inj, mutant)
        if not nxt:
            if s.a in (OK, FAIL) and s.b in (OK, FAIL):
                ends.add(s)  # both left; frames still in flight go nowhere
            else:
                errors.append(("P2 deadlock", s))
        for n in nxt:
            if n not in seen:
                seen.add(n)
                q.append(n)
    for e in ends:
        if F == 0 and not (e.a == OK and e.b == OK and e.held):
            errors.append(("P3 GoodNet ending is not both OK with the object", e))
        if F < R:
            if not (e.b == OK and e.held):
                errors.append(("P4 Degraded: the object did not land", e))
            elif e.a == FAIL and not e.lil:
                errors.append(("P4 Degraded: the sender failed without a loss during linger", e))
    return len(seen), ends, errors


def check(mutant=None, quiet=False):
    total, bad, outcomes = 0, [], {}
    for F, (kind, inj) in product(range(0, R + 1), INJECTIONS):
        n, ends, errors = explore(kind, F, inj, mutant)
        total += n
        if errors:
            bad.append(((kind, F, inj), errors[0]))
        outcomes[(kind, F, inj)] = sorted({(e.a, e.b, e.held) for e in ends})
        if not quiet and inj is None:
            print(f"  {kind:<5} F={F}: {n:5d} states, endings {outcomes[(kind, F, inj)]}"
                  f"{'  VIOLATION' if errors else ''}")
    if not bad:
        # P5, second half: an injected frame never changes the outcomes.
        for (kind, F, inj), o in outcomes.items():
            if inj and o != outcomes[(kind, F, None)]:
                bad.append(((kind, F, inj), ("P5 an injected frame changed the outcomes", o)))
    return total, bad


def main():
    print("Signed-object delivery after a code ceremony (Enrol, Pair; R=%d copies)" % R)
    total, bad = check()
    if bad:
        for cfg, (what, s) in bad:
            print(f"COUNTEREXAMPLE {cfg}: {what}: {s}")
        sys.exit(1)
    print(f"OK: P1-P5 hold in {total} states (each kind, loss budget and injection).")
    for kind in GOOD:
        if not accept(kind, GOOD[kind]) or any(accept(kind, b) for b in BAD[kind].values()):
            print(f"COUNTEREXAMPLE: {kind}: the engine check keeps a bad object or refuses the genuine one")
            sys.exit(1)
        _, ends, _ = explore(kind, R, None)
        lost = [e for e in ends if not e.held]
        if not lost or any(e.a != FAIL or e.b != FAIL for e in lost):
            print(f"COUNTEREXAMPLE: {kind}: total loss is unreachable or does not fail both sides")
            sys.exit(1)
    print("OK: P6 total loss is reachable for each kind, and every such ending fails both sides.")
    print("\nMutation controls: each mutant MUST be caught.")
    uncaught = []
    for m, why in MUTANTS.items():
        _, mbad = check(m, quiet=True)
        caught = bool(mbad)
        first = mbad[0][1][0] if mbad else "-"
        print(f"  mutant {m:<16} {'CAUGHT' if caught else 'NOT CAUGHT'} ({why}; {first})")
        if not caught:
            uncaught.append(m)
    if uncaught:
        sys.exit(1)


if __name__ == "__main__":
    main()
