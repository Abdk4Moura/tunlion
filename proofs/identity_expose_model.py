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
before its deadline. A relay or a third device may inject ONE frame: an object
signed by a key the ceremony did not confirm ("forged"), an object naming
another device ("other-subject", e.g. another joiner of the same accept-join
batch), or an acknowledgement of a different object ("stale-ack"). Timers
follow the establishment model's rule: a deadline or quiet timer fires only
when what it waits for is genuinely absent.

Both kinds use one delivery; they differ only in what the receiver's check
compares (the confirmed signer, its own device key), which the injections
exercise. Properties, for F in 0..R+1 and every injection:
  P1 safety: no side reports success unless B holds A's genuine object.
  P2 no deadlock: every non-terminal state has a successor, every path ends.
  P3 GoodNet (F=0): every ending is both OK, object at B.
  P4 Degraded (F < R): every ending has B OK with the object, and A OK unless
     a copy was lost while B was lingering (then A fails honestly: it cannot
     know the object landed).
  P5 integrity: B never keeps or acknowledges an injected object, and an
     injected frame never changes an ending's outcome.
  P6 total loss (F > R): both sides fail, neither succeeds.

STATE <-> CODE MAPPING (origin/main as of c54334b07)
-----------------------------------------------------
  enrol  cli/src/owner_proof.rs: accept-join seals the store for each verified
         joiner (seal_mesh_join_bundle, "mesh-join-bundle"), the joiner opens
         it (join_mesh_cmd, open_mesh_join_bundle,
         access_store::activate_from_join_bundle) and replies "mesh-join-ack".
         TODAY the bundle goes out ONCE, the owner lingers 5 s for the ack and
         reports success whether or not it came, the joiner leaves at once,
         and the ack names no object: mutants `send-once`, `ok-without-ack`,
         `no-linger` and `ack-unbound`, each caught below. Step 4 brings this
         path to the rules above.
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
import sys
from collections import deque
from itertools import product
from typing import NamedTuple

R = 4  # copies A sends before its deadline (the real budget allows ~30)
INJECTIONS = (None, "forged", "other-subject", "stale-ack")

RUN, LINGER, OK, FAIL = "RUN", "LINGER", "OK", "FAIL"

MUTANTS = {
    "send-once": "the sender never re-sends (today's accept-join bundle)",
    "ok-without-ack": "the sender succeeds once a copy is out, without the ack (today's accept-join)",
    "no-wait": "the receiver completes without the object it was promised",
    "ack-once": "the receiver acknowledges only the first copy",
    "no-linger": "the receiver leaves the moment it succeeds (today's join)",
    "no-promise": "the sender completes before its frame went out",
    "ack-unbound": "the sender counts any acknowledgement, not one naming its object",
    "no-signer-check": "the receiver keeps an object the confirmed key did not sign",
    "no-subject-check": "the receiver keeps an object naming another device",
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


def accepts_bad(inj, mutant):
    """Would B keep this injected object?"""
    return (inj == "forged" and mutant == "no-signer-check") or (
        inj == "other-subject" and mutant == "no-subject-check")


def successors(s, F, inj, mutant):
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
        if s.b in (RUN, LINGER):
            send_ack = not (mutant == "ack-once" and s.acked_any)
            out.append(s._replace(chx=s.chx - 1, held=True,
                                  acked_any=s.acked_any or send_ack,
                                  chk=s.chk + (1 if send_ack else 0)))
        else:
            out.append(s._replace(chx=s.chx - 1))  # B already left
    if s.bad_x > 0:
        if s.b in (RUN, LINGER) and accepts_bad(inj, mutant):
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


def explore(F, inj, mutant=None):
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
        nxt = successors(s, F, inj, mutant)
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
        if F > R and (e.a == OK or e.b == OK) and not e.held:
            errors.append(("P6 total loss ended in a success", e))
    return len(seen), ends, errors


def check(mutant=None, quiet=False):
    total, bad, outcomes = 0, [], {}
    for F, inj in product(range(0, R + 2), INJECTIONS):
        n, ends, errors = explore(F, inj, mutant)
        total += n
        if errors:
            bad.append(((F, inj), errors[0]))
        outcomes[(F, inj)] = sorted({(e.a, e.b, e.held) for e in ends})
        if not quiet and inj is None:
            print(f"  F={F}: {n:5d} states, endings {outcomes[(F, inj)]}"
                  f"{'  VIOLATION' if errors else ''}")
    if not bad:
        # P5, second half: an injected frame never changes the outcomes.
        for (F, inj), o in outcomes.items():
            if inj and o != outcomes[(F, None)]:
                bad.append(((F, inj), ("P5 an injected frame changed the outcomes", o)))
    return total, bad


def main():
    print("Signed-object delivery after a code ceremony (Enrol, Pair; R=%d copies)" % R)
    total, bad = check()
    if bad:
        for cfg, (what, s) in bad:
            print(f"COUNTEREXAMPLE {cfg}: {what}: {s}")
        sys.exit(1)
    print(f"OK: P1-P5 hold in {total} states (every loss budget and injection).")
    _, ends, _ = explore(R + 1, None)
    if not any(e.a == FAIL and e.b == FAIL for e in ends):
        print("COUNTEREXAMPLE: total loss never fails both sides")
        sys.exit(1)
    print("OK: P6 every copy lost ends with both sides failing, never succeeding.")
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
