#!/usr/bin/env python3
"""Exhaustive symbolic model of the pairing key schedule: SPAKE2 combined with
an ML-KEM-768 exchange.

The ceremony (crates/filament-pair, driven by the two Rust ceremonies and the
browser's):

  1. Each side sends its SPAKE2 element and an ML-KEM-768 encapsulation key.
  2. Roles come from the two elements: the side whose element sorts lower
     decapsulates ("D"), the other encapsulates ("E") to D's key.
  3. E derives the session key at once and sends its confirmation MAC with
     the ciphertext; D decapsulates, derives, verifies, then confirms.
  4. session key k = KDF(K_spake2 || ss_mlkem, transcript), where the
     transcript names the KEM and holds both elements, D's encapsulation key
     and the ciphertext. The confirmation MACs, the pinned device secret and
     the enrolment seal keys are all derived from k, never from K_spake2.

Abstract crypto. Terms are tuples; the attacker computes a function only when
it knows every input. SPAKE2: K depends on both elements and on each side's
password; an attacker that sent its own element with guess g knows the K of
the side it fooled iff g is that side's password. A discrete-log oracle (a
future quantum computer, used on a recording) lets the attacker compute, for
any candidate password, the K an honest run would have had. ML-KEM: the
shared secret is known only to the holder of the decapsulation key and to
whoever encapsulated. The attacker is also given a ciphertext RE-RANDOMISER
(a different ciphertext that decapsulates to the same secret), a power it
does not have against ML-KEM: the schedule's agreement property must not
lean on the KEM being non-malleable.

Adversaries:
  passive-DL  records an honest run; later has a discrete-log oracle and
              tries every password in the dictionary offline, checking each
              candidate against the recorded confirmation MACs. No KEM break.
  active      a classical relay during the run: for every message it may
              forward it, drop it, or replace it (its own element with any
              guess, its own encapsulation key, its own ciphertext to D's key,
              a re-randomised ciphertext, or a MAC it can compute).

Properties:
  P1 HNDL: passive-DL learns neither the session key nor the password.
  P2 agreement: whenever both sides accept and the attacker did not guess
     the password, they hold the same session key and the same transcript.
     (With a right guess the attacker is a full man in the middle: that one
     guess per run is P3's bound, as for SPAKE2 alone.)
  P3 online bound: if a side accepts while the attacker knows its session
     key, or accepts a peer other than the honest one, the attacker's
     injected element carried that side's password (one guess, one run).
  P4 correctness: an untouched run ends with both sides accepting the same k.

Known limit (issue #1011): the KEM roles are fixed here (D always sends the
encapsulation key); an attacker steering the roles through element order, an
encapsulating side absorbing a ciphertext, and a decapsulating side confirming
before it verifies are not explored.

Out of scope, stated plainly: an ACTIVE attacker with a discrete-log oracle
during a live pairing. SPAKE2 gives no protection against that, so neither
does this schedule; it needs a post-quantum PAKE (draft-vos-cfrg-pqpake,
tracked, not built on).

Mutants (each must be caught):
  kem-omitted      the KEM secret is left out of the KDF
  transcript-free  the KDF does not bind the transcript
  mac-on-spake     the confirmation MAC is keyed by K_spake2, so it does not
                   authenticate the KEM exchange
  decap-received-ek D's transcript names the encapsulation key it received
                   instead of its own, so a substituted key goes unbound

STATE <-> CODE MAPPING
  crates/filament-pair/src/lib.rs   `Session` (start, finish, ciphertext,
        absorb_ciphertext, key), `kem_role`, `session_key`; `confirm_mac`
        and `secret_from_k` take the session key.
  crates/filament-peerloop/src/{send,recv}/ceremony.rs   `ek` on pake-msg,
        `ct` on the encapsulating side's pake-confirm, the version refusal.
  frontend/src/net/app/pakePairing.js   the browser's ceremony, same frames.
  cli/src/pair_cmd.rs, cli/src/lan_pair.rs   seal enrolment and identity
        frames with `sealing_key_from_k(Ceremony::k())`, the session key.

Exit status is non-zero on any counterexample or any uncaught mutant.
"""
import sys
from itertools import product

WORDS = (0, 1, 2, 3)  # the dictionary; the code is WORDS[0]
CODE = 0
KEM = "ML-KEM-768"


class Schedule:
    def __init__(self, mutant=None):
        self.mutant = mutant

    def kdf(self, K, ss, T):
        parts = [("K", K)]
        if self.mutant != "kem-omitted":
            parts.append(("ss", ss))
        if self.mutant != "transcript-free":
            parts.append(("T", T))
        return ("k",) + tuple(parts)

    def mac_key(self, K, k):
        return K if self.mutant == "mac-on-spake" else k

    def mac(self, key, direction):
        return ("mac", key, direction)


def spake_K(el_a, el_b, pw_a_side, pw_b_side):
    """The K a side derives from (its element, the element it received). Two
    honest elements under one password agree; anything else is a fresh value
    tied to what each end used."""
    return ("K", tuple(sorted([el_a, el_b])), pw_a_side, pw_b_side)


def element(owner, pw):
    return ("el", owner, pw)


def ss_of(ct):
    while ct[0] == "rr":
        ct = ct[1]
    return ("ss", ct[1], ct[2])


def run(schedule, attack):
    """One run. `attack` maps each message to forward/replace choices. Returns
    (accept_D, accept_E, k_D, k_E, T_D, T_E, knowledge, guesses)."""
    X, Y = element("D", CODE), element("E", CODE)
    ekD = ("ek", "D")
    # message 1: D -> E (element X, key ekD); message 2: E -> D (element Y)
    x_seen = attack["X"](X)
    ek_seen = attack["ek"](ekD)
    y_seen = attack["Y"](Y)
    guesses = {m for m in (x_seen, y_seen) if m and m[1] == "A"}

    def K_for(own, own_pw, received):
        if received is None:
            return None
        recv_pw = received[2]
        if received[1] == "A":
            # The attacker's element: K agrees with the attacker's only when
            # its guess equals this side's password.
            return ("K-vs-A", own, received) if recv_pw == own_pw else ("K-mismatch", own, received)
        return spake_K(own, received, own_pw, recv_pw)

    K_E = K_for(Y, CODE, x_seen)
    K_D = K_for(X, CODE, y_seen)
    knowledge = set()
    for K in (K_E, K_D):
        if K and K[0] == "K-vs-A":
            knowledge.add(K)

    # E encapsulates to the key it saw.
    ct = ("ct", ek_seen[1], "E") if ek_seen else None
    ss_E = ss_of(ct) if ct else None
    if ek_seen and ek_seen[1] == "A":
        knowledge.add(ss_E)
    T_E = (KEM, tuple(sorted([str(x_seen), str(Y)])), ek_seen, ct)
    k_E = schedule.kdf(K_E, ss_E, T_E) if (K_E and ct) else None
    mac_E = schedule.mac(schedule.mac_key(K_E, k_E), "E->D") if k_E else None

    # ciphertext and E's MAC travel together to D
    ct_seen = attack["ct"](ct, knowledge)
    if ct_seen and ct_seen[0] == "ct" and ct_seen[1] == "D" and ct_seen[2] == "A":
        knowledge.add(ss_of(ct_seen))
    ss_D = ss_of(ct_seen) if ct_seen else None
    # D's transcript names ITS OWN encapsulation key; the mutant names the key
    # it received with the peer's element instead.
    ek_in_T_D = ("ek", "E") if schedule.mutant == "decap-received-ek" else ekD
    T_D = (KEM, tuple(sorted([str(X), str(y_seen)])), ek_in_T_D, ct_seen)
    k_D = schedule.kdf(K_D, ss_D, T_D) if (K_D and ct_seen) else None
    mac_E_seen = attack["macE"](mac_E, schedule, knowledge, K_D, ss_D, T_D)
    accept_D = bool(k_D) and mac_E_seen == schedule.mac(schedule.mac_key(K_D, k_D), "E->D")
    mac_D = schedule.mac(schedule.mac_key(K_D, k_D), "D->E") if accept_D else None
    mac_D_seen = attack["macD"](mac_D, schedule, knowledge, K_E, ss_E, T_E)
    accept_E = bool(k_E) and mac_D_seen == schedule.mac(schedule.mac_key(K_E, k_E), "D->E")
    return dict(accept_D=accept_D, accept_E=accept_E, k_D=k_D, k_E=k_E, T_D=T_D, T_E=T_E,
                K_D=K_D, K_E=K_E, ss_D=ss_D, ss_E=ss_E, knowledge=knowledge, guesses=guesses,
                record=(X, ekD, Y, ct, mac_E, mac_D))


def knows(knowledge, term):
    """Can the attacker build `term` from what it knows? Structural: a key
    term is computable iff every secret leaf in it is known."""
    if term is None:
        return False
    if term in knowledge:
        return True
    if term[0] in ("K", "K-mismatch", "K-vs-A"):
        return False
    if term[0] == "ss":
        return term in knowledge
    if term[0] == "k":
        return all(knows(knowledge, v) if tag in ("K", "ss") else True for tag, v in term[1:])
    return False


def forge_mac(direction):
    """Attacker strategy for a MAC slot: forward, drop, or forge one if it can
    compute the receiver's expected key from its knowledge."""
    def forward(m, *_):
        return m

    def drop(m, *_):
        return None

    def forge(m, schedule, knowledge, K, ss, T):
        k = schedule.kdf(K, ss, T)
        key = schedule.mac_key(K, k)
        if knows(knowledge, key):
            return schedule.mac(key, direction)
        return m
    return (forward, drop, forge)


def strategies():
    els = [lambda m: m, lambda m: None] + [(lambda g: (lambda m: element("A", g)))(g) for g in WORDS]
    eks = [lambda m: m, lambda m: None, lambda m: ("ek", "A")]

    def ct_forward(c, kn):
        return c

    def ct_drop(c, kn):
        return None

    def ct_own(c, kn):
        return ("ct", "D", "A")  # the attacker's own encapsulation to D's key

    def ct_rerandomise(c, kn):
        return ("rr", c) if c else None
    cts = [ct_forward, ct_drop, ct_own, ct_rerandomise]
    for x, ek, y, ct, me, md in product(els, eks, els, cts, forge_mac("E->D"), forge_mac("D->E")):
        yield {"X": x, "ek": ek, "Y": y, "ct": ct, "macE": me, "macD": md}


def passive_dl_breaks(schedule):
    """P1: from a recording of an honest run plus a discrete-log oracle, can
    the attacker single out the password and the session key? For each
    candidate password it rebuilds the honest K, then the session key, then
    E's MAC, and compares with the recorded MAC. ss is never known."""
    r = run(schedule, honest())
    X, ekD, Y, ct, mac_E, _ = r["record"]
    hits = []
    for g in WORDS:
        K = spake_K(X, Y, g, g)  # what the DL oracle yields for guess g
        T = (KEM, tuple(sorted([str(X), str(Y)])), ekD, ct)
        k = schedule.kdf(K, r["ss_E"], T)
        key = schedule.mac_key(K, k)
        # Decided by what the attacker can build: the DL oracle hands it this
        # candidate's K, nothing else (ss stays unknown).
        if knows({K}, key) and schedule.mac(key, "E->D") == mac_E:
            hits.append(g)
    return hits


def honest():
    fwd = lambda m, *a: m
    return {"X": lambda m: m, "ek": lambda m: m, "Y": lambda m: m, "ct": lambda c, kn: c,
            "macE": fwd, "macD": fwd}


def check(schedule):
    problems = []
    r = run(schedule, honest())
    if not (r["accept_D"] and r["accept_E"] and r["k_D"] == r["k_E"]):
        problems.append("P4: an untouched run did not end with both sides on one key")
    hits = passive_dl_breaks(schedule)
    if hits:
        problems.append(f"P1: a recording plus a discrete-log oracle singles out password {hits}")
    n = 0
    for att in strategies():
        n += 1
        r = run(schedule, att)
        right_guess = any(g[2] == CODE for g in r["guesses"])
        if r["accept_D"] and r["accept_E"] and not right_guess and (r["k_D"] != r["k_E"] or r["T_D"] != r["T_E"]):
            problems.append("P2: both accepted with different keys or transcripts")
            break
        for side in ("D", "E"):
            if not r[f"accept_{side}"]:
                continue
            K = r[f"K_{side}"]
            fooled = K[0] != "K"
            leaked = knows(r["knowledge"], r[f"k_{side}"])
            if (fooled or leaked) and not right_guess:
                problems.append(f"P3: {side} accepted a key the attacker holds without a right guess")
                break
        if len(problems) > 1:
            break
    return problems, n


MUTANTS = {
    "kem-omitted": "P1",
    "transcript-free": "P2",
    "mac-on-spake": "P1/P2",
    "decap-received-ek": "P4",
}


def main():
    problems, n = check(Schedule())
    print(f"pairing key schedule: {n} active strategies + passive-DL, dictionary of {len(WORDS)}")
    if problems:
        for p in problems:
            print("  COUNTEREXAMPLE", p)
        sys.exit(1)
    print("  P1 P2 P3 P4 hold")
    bad = False
    for m, prop in MUTANTS.items():
        found, _ = check(Schedule(m))
        if found:
            print(f"  mutant {m:<16} caught ({found[0]})")
        else:
            print(f"  mutant {m:<16} NOT CAUGHT (expected {prop})")
            bad = True
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
