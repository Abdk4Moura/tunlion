#!/usr/bin/env python3
"""Exhaustive symbolic model of the short matching code (SAS) on a join.

WHAT IS MODELLED
----------------
The owner O and a joiner J run a join authenticated by the join code (root,
secret). The adversary M sits on both links and HOLDS THE CODE (a leaked or
raced code, or a signalling server that saw it): it can compute every MAC the
code allows, so the code alone authenticates nothing against it. It controls
delivery, may relay or substitute every message, and picks its own values
whenever it likes, after seeing everything it was shown so far.

The protocol:

  O1  O picks a fresh owner nonce `no` and sends C = H(no), a commitment
  J1  on a commitment c, J picks a fresh joiner nonce `nj` and sends its
      proof (nj, device_pub, signature, MAC over c); the signature binds nj
      to device_pub, so M can relay the proof whole or replace it with its own
      (its own nonce, its own key), never mix the two
  O2  on a proof, O reveals `no`
  J2  on a reveal n, J accepts only if H(n) = c (the commitment binds)
  SAS both compute SAS = H("tunlion/join-sas/v1", root, no, nj, device_pub)
      over what they hold, and a person compares the two codes

Assumptions (outside the model, stated so they are checked elsewhere):
  - the owner nonce has high entropy (128 bits), so C = H(no) both hides no
    and binds O to it;
  - the joiner's signature binds nj to device_pub: M may copy a nonce it saw
    and sign it with its own key, which the model covers as M's own choice;
  - one session per join code: a code is single-use, and retries or aborts
    are not modelled (each attempt is a fresh 2^-24 chance).

Values are symbols. A hash is a random oracle: two SAS values match for sure
only when their inputs are identical; otherwise M can make them match only by
GRINDING, which needs some value M chooses, entering either SAS, chosen at a
time M already knows every other input of BOTH codes (it then tries values
until the codes agree). With no such choice the codes agree by chance only:
2^-24 for three words, and the code is single-use.

CHECKED, over every adversary schedule
--------------------------------------
  COMPLETE  with M relaying everything, both sides finish, O accepts J's key
            and the two codes are equal (direction-independent)
  MATCH     in every schedule where O accepts a key other than J's, the two
            codes have different inputs and M chose none of its values while
            knowing every other input of both codes

Mutants (each MUST be caught):
  no-commitment      O1 sends `no` itself: M learns it, waits for nj, grinds
  sas-over-code      the SAS covers the code only: identical under a MITM
  sas-one-direction  the SAS leaves out the owner's nonce: M grinds its own
                     joiner nonce once it holds J's
  sas-swapped-order  the joiner puts the two nonces in the other order: an
                     honest run computes two different codes

Each side builds its code's inputs on its own, from what it holds, in the
order it learns them, so an order or direction bug shows as a mismatch.
"""

import sys

MUTANTS = ("no-commitment", "sas-over-code", "sas-one-direction", "sas-swapped-order")
LABEL = "tunlion/join-sas/v1"
HONEST = frozenset({"no", "nj"})          # fresh values the honest parties pick


def owner_sas_inputs(mut, root, own_nonce, proof_nonce, proof_key):
    """The owner's code: it holds its own nonce first, then the proof."""
    if mut == "sas-over-code":
        return (LABEL, root)
    if mut == "sas-one-direction":
        return (LABEL, root, proof_nonce, proof_key)
    return (LABEL, root, own_nonce, proof_nonce, proof_key)


def joiner_sas_inputs(mut, root, my_nonce, my_key, opened_nonce):
    """The joiner's code: it holds its own nonce and key first, then the
    owner nonce it was opened."""
    if mut == "sas-over-code":
        return (LABEL, root)
    if mut == "sas-one-direction":
        return (LABEL, root, my_nonce, my_key)
    if mut == "sas-swapped-order":
        return (LABEL, root, my_nonce, opened_nonce, my_key)
    return (LABEL, root, opened_nonce, my_nonce, my_key)


def initial():
    return {
        "O": 0, "J": 0,                     # stages
        "o_sent": None,                     # what O put on the wire at O1
        "j_got": None,                      # ("relay",) or ("own", a): what J received at J1
        "j_proof": False,                   # J sent its proof
        "o_got": None,                      # ("relay",) or ("own",): the proof O received
        "o_revealed": False,
        "j_owner_nonce": None,              # the owner nonce J ends up with
        "know": frozenset({"root", "pkJ"}),  # M holds the code; device keys are public
        "chosen": (),                       # (symbol, knowledge when chosen)
    }


def moves(st, mut):
    """Every enabled step, honest or adversary, as (label, next state)."""
    commit = mut != "no-commitment"
    out = []

    def nxt(**kw):
        s = dict(st)
        s.update(kw)
        return s
    if st["O"] == 0:
        learned = "H(no)" if commit else "no"
        out.append(("O1", nxt(O=1, o_sent=True, know=st["know"] | {learned})))
    if st["j_got"] is None:
        if st["o_sent"]:
            out.append(("M relays O1 to J", nxt(j_got=("relay",))))
        # M's own owner nonce toward J, committed (or sent) now
        chosen = st["chosen"] + (("a1", st["know"]),)
        out.append(("M sends its own O1 to J", nxt(j_got=("own", "a1"), chosen=chosen,
                                                  know=st["know"] | {"a1"})))
    if st["j_got"] is not None and not st["j_proof"]:
        own_nonce = None if commit else ("no" if st["j_got"] == ("relay",) else "a1")
        out.append(("J1", nxt(J=1, j_proof=True, know=st["know"] | {"nj"},
                              j_owner_nonce=own_nonce or st["j_owner_nonce"])))
    if st["O"] == 1 and st["o_got"] is None:
        if st["j_proof"]:
            out.append(("M relays J's proof to O", nxt(o_got=("relay",))))
        chosen = st["chosen"] + (("njM", st["know"]),)
        out.append(("M sends its own proof to O", nxt(o_got=("own",), chosen=chosen,
                                                     know=st["know"] | {"njM", "pkM"})))
    if st["O"] == 1 and st["o_got"] is not None:
        out.append(("O2", nxt(O=2, o_revealed=True, know=st["know"] | {"no"})))
    if commit and st["j_proof"] and st["J"] == 1:
        # J2: J accepts only the opening of the commitment it received
        if st["j_got"] == ("relay",) and st["o_revealed"]:
            out.append(("M relays O2 to J", nxt(J=2, j_owner_nonce="no")))
        if st["j_got"] == ("own", "a1"):
            out.append(("M opens its own commitment to J", nxt(J=2, j_owner_nonce="a1")))
    if not commit and st["J"] == 1:
        out.append(("J done", nxt(J=2)))
    return out


def verdict(st, mut):
    """None, or the violation in a finished run."""
    relayed = st["o_got"] == ("relay",)
    o_in = owner_sas_inputs(mut, "root", "no", "nj" if relayed else "njM", "pkJ" if relayed else "pkM")
    j_in = joiner_sas_inputs(mut, "root", "nj", "pkJ", st["j_owner_nonce"])
    if relayed and st["j_got"] == ("relay",):
        if o_in != j_in:
            return f"COMPLETE violated: an honest run computes different codes {o_in} / {j_in}"
        return None
    if relayed:
        return None                         # O accepted J's own key: no impersonation
    if o_in == j_in:
        return f"MATCH violated: the codes have identical inputs {o_in} although O accepted M's key"
    needed = (set(o_in) | set(j_in)) & HONEST
    for sym, know in st["chosen"]:
        if sym in set(o_in) | set(j_in) and needed <= know:
            return (f"MATCH violated: M chose {sym} knowing {sorted(needed)}, every honest input of both codes "
                    f"({o_in} / {j_in}), and can grind a match")
    return None


def explore(mut=None):
    """Depth-first over every schedule; returns (error, trace, finished runs,
    whether an honest relay run finished)."""
    stack = [(initial(), ())]
    runs, honest_done = 0, False
    while stack:
        st, tr = stack.pop()
        if st["O"] == 2 and st["J"] == 2:
            runs += 1
            honest_done |= st["o_got"] == ("relay",) and st["j_got"] == ("relay",)
            err = verdict(st, mut)
            if err:
                return err, tr, runs, honest_done
            continue
        for label, s in moves(st, mut):
            stack.append((s, tr + (label,)))
    return None, (), runs, honest_done


def main():
    err, tr, runs, honest = explore()
    print(f"join_sas_model: {runs} adversary schedules, honest run reached={honest}")
    if err:
        print(f"FAIL {err}\n  trace: {' / '.join(tr)}")
        return 1
    if not honest:
        print("FAIL the honest run never finishes (vacuous model)")
        return 1
    print("PROVEN COMPLETE MATCH")
    if "--self-test" in sys.argv:
        missed = []
        for mut in MUTANTS:
            err, tr, runs, _ = explore(mut)
            if err:
                print(f"mutant {mut:18s} CAUGHT ({runs} schedules): {err}\n  trace: {' / '.join(tr)}")
            else:
                print(f"mutant {mut:18s} MISSED ({runs} schedules)")
                missed.append(mut)
        if missed:
            print(f"FAIL mutants not caught: {missed}")
            return 1
        print(f"all {len(MUTANTS)} mutants caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
