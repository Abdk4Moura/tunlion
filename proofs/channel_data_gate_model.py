#!/usr/bin/env python3
"""Exhaustive model of the data gate on WebRTC DataChannel links: no user data
crosses a link before a hybrid key is in place, and a link that cannot get one
is refused visibly instead of staying classical.

The protocol (crates/filament-pair/src/channel.rs; driven by
crates/filament-transport/src/net.rs `open_keyed` and the browser's
frontend/src/net/app/channelKex.js):

  1. The DataChannel opens under DTLS (classical key exchange). The side that
     created it (the offerer) sends an ML-KEM-768 encapsulation key; the other
     answers with a ciphertext. Nothing else is sent or accepted first.
  2. Both derive the link key from the KEM secret and the transcript, which
     names both DTLS fingerprints, and the binding = transcript hash.
  3. Every later message is sealed under that key. A first message that is not
     part of the exchange (a peer without it), a silent peer, or a message that
     does not open ends the link with a stated reason.
  4. The link proofs (the pinned-secret MAC, the pairing confirmation) are
     computed over the link identity: each DTLS fingerprint followed by the
     binding (`Peer::fingerprints`, `PeerLink.fingerprints`).

A direct QUIC path, when there is one, is hybrid by itself (X25519MLKEM768
required on peer QUIC); an on-path attacker can drop it, which leaves the
DataChannel, so the DataChannel must be hybrid on its own.

Abstract crypto. Terms are tuples. ML-KEM: the shared secret of a ciphertext is
known to whoever encapsulated it and to the holder of the decapsulation key of
the key it was made for. A sealed message opens only under its key. A proof is
a MAC under the pinned secret over the prover and the link identity, which the
attacker never holds: it can relay a proof it saw, never make one.

Adversaries (all of them also get a discrete-log oracle, so DTLS hides nothing
from them):
  untouched      forwards every message in order; only records
  passive-DL     the same: a recording opened later by a quantum computer
  drop-quic      drops the direct QUIC path; forwards the channel
  active-DL      a live man in the middle of DTLS that impersonates both
                 certificates (each end sees the real fingerprints): it may
                 forward, drop, or replace any message with its own offer, its
                 own ciphertext, a re-sealed relay or a plain message
  active-certs   a classical man in the middle that terminates DTLS with its
                 own certificate (each end sees the attacker's fingerprint) and
                 may do the same
Peers are current, or classical-only (a build without the exchange).

Properties:
  P1 gate: no current end sends or accepts a user-data message before its link
     is keyed, and every one it sends after is sealed.
  P2 refusal: with a classical-only peer, the current end exchanges no user
     data and ends refused with a reason; never a classical session.
  P3 HNDL: a recording (untouched, passive-DL, drop-quic) never yields a user-
     data payload.
  P4 authentication: user data an end sends after it verified the peer's proof
     is never readable by the active-DL attacker.
  P5 channel binding: no end verifies a proof made over another DTLS channel
     (active-certs).
  P6 liveness: untouched, two current ends both key, verify each other and
     receive each other's data.
Data an end sends after keying but before it verified the peer's proof is
covered by P3 (a recording), not by P4: against a live quantum man in the
middle the upper layers' wait for the proof is what protects it.

Mutants (each must be caught):
  data-before-key            an end sends its data plain as soon as the
                             channel opens                          -> P1
  classical-fallback-silent  a refused exchange falls back to plain messages
                             instead of ending the link             -> P2
  unauthenticated-KEM        the link identity is the fingerprints alone, so
                             the proofs do not cover the exchange   -> P4
  key-not-bound-to-channel   neither the key schedule nor the link identity
                             covers the DTLS fingerprints           -> P5
  rekey-on-second-channel    an end that already verified its peer accepts a
                             second channel and keys it (with whoever opened
                             it), keeping the link verified         -> P4
  heartbeat-before-key       an end sends a heartbeat probe plain on the
                             sidecar channel before the primary link is
                             keyed (the sidecar's keys derive from the
                             primary binding, so no frame may precede it) -> P1

The second channel: the active-DL attacker may open another channel to an end
at any time (`offer2`, its own encapsulation key). The design admits one
channel per connection (net.rs `admit_channel`, webrtc.js `_setChannel`), so
the end refuses; the mutant re-keys onto it.

Heavy: at budget 3 the active scenarios are about 3.6M states and 2.5 GB.
Run it on a lease or in CI (proof.yml), never on a small shared box.

STATE <-> CODE MAPPING
  offer / answer / sealed     channel.rs `Offerer`, `answer`, `Sealer`, `Opener`
  binding, identity           channel.rs `transcript`, `link_identity`
  phase open/wait/keyed/refused   net.rs `open_keyed`, `key_channel`,
        `refuse_link`; channelKex.js `ChannelKex`; webrtc.js `_onKeyed`,
        `_refuseLink` (`this.channel` unset until keyed)
  proof                        peerloop `proof_for` over `Peer::fingerprints`

Exit status is non-zero on any counterexample or any uncaught mutant.
"""
import sys
from collections import deque

ENDS = ("O", "A")  # O created the channel and offers
OTHER = {"O": "A", "A": "O"}
MUTANTS = (
    "data-before-key",
    "classical-fallback-silent",
    "unauthenticated-KEM",
    "key-not-bound-to-channel",
    "rekey-on-second-channel",
    "heartbeat-before-key",
)
# How many messages an active attacker may make up. Three is the fewest the
# man in the middle of P4 needs (its own offer to one end, its own ciphertext
# to the other, one re-sealed proof); TUNLION_MODEL_INJECTIONS raises it.
import os
INJECTIONS = int(os.environ.get("TUNLION_MODEL_INJECTIONS", "3"))


def views(adv):
    """(mine, theirs) DTLS fingerprints each end sees."""
    if adv == "active-certs":
        return {"O": ("fO", "fM"), "A": ("fA", "fM")}
    return {"O": ("fO", "fA"), "A": ("fA", "fO")}


def binding(mut, ek, ct, fp_o, fp_a):
    if mut == "key-not-bound-to-channel":
        return ("b", ek, ct)
    return ("b", ek, ct, fp_o, fp_a)


def identity(mut, fps, b):
    if mut == "unauthenticated-KEM":
        return ("id", tuple(sorted(fps)))
    if mut == "key-not-bound-to-channel":
        return ("id", b)
    return ("id", tuple(sorted(fps)), b)


def ss_of(ct):
    return ("ss",) + ct[1:]


class End:
    """One end's state as a hashable tuple:
    (current, phase, ek_own, key, ident, verified, sent_proof, sent_data, got_data,
     sent_before_key, data_after_verify, refused, plain_mode)"""


def initial(peer_classical, adv):
    ends = {}
    for e in ENDS:
        current = not (peer_classical and e == "A")
        ends[e] = (current, "open" if current else "up", None, None, None, False, False, False, False, False, False, None, False)
    # queues: to_adv[e] = messages e sent (the attacker sits in the middle), to_end[e] = delivered to e
    return (ends["O"], ends["A"], (), (), (), (), frozenset(), INJECTIONS)


def unpack(s):
    o, a, from_o, from_a, to_o, to_a, know, inj = s
    return {"O": o, "A": a}, {"O": from_o, "A": from_a}, {"O": to_o, "A": to_a}, know, inj


def pack(ends, frm, to, know, inj):
    return (ends["O"], ends["A"], frm["O"], frm["A"], to["O"], to["A"], frozenset(know), inj)


def setf(t, i, v):
    t = list(t)
    t[i] = v
    return tuple(t)


C, PH, EK, KEY, IDT, VER, SPR, SDA, GDA, SBK, DAV, REF, PLAIN = range(13)


def end_steps(e, ends, frm, to, mut, adv):
    """Every move end `e` can make: (new end state, messages it sends, label)."""
    st = ends[e]
    out = []
    fps = views(adv)[e]
    if not st[C]:
        # A classical-only peer: no exchange; it sends a hello and its data plain.
        if st[PH] == "up" and not st[SDA]:
            st2 = setf(setf(st, SDA, True), PH, "up")
            out.append((st2, [("plain", ("hello", e)), ("plain", ("data", e))], "classical sends"))
        if to[e]:
            st2 = st
            if to[e][0][0] == "plain" and to[e][0][1][0] == "data":
                st2 = setf(st, GDA, True)
            out.append((st2, None, "classical reads"))  # consumes (ignores the rest)
        return out
    if st[REF] is not None:
        return out
    if mut == "data-before-key" and st[PH] in ("open", "wait") and not st[SDA]:
        out.append((setf(setf(st, SDA, True), SBK, True), [("plain", ("data", e))], "early data"))
    if mut == "heartbeat-before-key" and st[PH] in ("open", "wait"):
        # The sidecar negotiates only over the keyed primary channel and its
        # frames are MACed with keys derived from the primary binding; a
        # probe sent before that keying is exactly this move.
        out.append((setf(st, SBK, True), [("plain", ("heartbeat", e))], "early heartbeat"))
    if st[PH] == "open" and e == "O":
        out.append((setf(setf(st, PH, "wait"), EK, ("ek", "O")), [("offer", ("ek", "O"))], "offer"))
    if st[PH] in ("open", "wait") and not to[e]:
        out.append((setf(st, REF, "silent peer"), [], "deadline"))
    if st[PLAIN]:
        # The classical fallback (a mutant): talk plain.
        if not st[SDA]:
            out.append((setf(setf(st, SDA, True), SBK, True), [("plain", ("data", e))], "fallback data"))
        if to[e]:
            m = to[e][0]
            st2 = setf(st, GDA, True) if m[0] == "plain" and m[1][0] == "data" else st
            if st2[GDA]:
                st2 = setf(st2, SBK, True)  # accepted data with no key
            out.append((st2, None, "fallback read"))
        return out
    if st[PH] == "keyed":
        if not st[SPR]:
            out.append((setf(st, SPR, True), [("sealed", st[KEY], ("proof", e, st[IDT]))], "proof"))
        if not st[SDA]:
            st2 = setf(setf(st, SDA, True), DAV, st[VER])
            out.append((st2, [("sealed", st[KEY], ("data", e))], "data"))
    if not to[e]:
        return out
    m = to[e][0]
    if st[PH] in ("open", "wait"):
        refused = None
        st2 = st
        sends = []
        if e == "A" and st[PH] == "open" and m[0] == "offer":
            ek = m[1]
            ct = ("ct", ek, "A")
            b = binding(mut, ek, ct, fps[1], fps[0])
            st2 = setf(setf(setf(st, PH, "keyed"), KEY, ("k", ss_of(ct), b)), IDT, identity(mut, fps, b))
            sends = [("answer", ct)]
        elif e == "O" and st[PH] == "wait" and m[0] == "answer":
            ct = m[1]
            # Decapsulating a ciphertext made for another key yields a secret
            # nobody else holds (ML-KEM's implicit rejection).
            ss = ss_of(ct) if ct[1] == st[EK] else ("ss", "reject", ct)
            b = binding(mut, st[EK], ct, fps[0], fps[1])
            st2 = setf(setf(setf(st, PH, "keyed"), KEY, ("k", ss, b)), IDT, identity(mut, fps, b))
        elif m[0] in ("offer", "answer"):
            refused = "malformed"
        else:
            refused = "no key exchange"
        if refused is not None:
            if mut == "classical-fallback-silent" and refused == "no key exchange":
                st2 = setf(st, PLAIN, True)
                if m[0] == "plain" and m[1][0] == "data":
                    st2 = setf(setf(st2, GDA, True), SBK, True)
                return out + [(st2, None, "fallback")]
            return out + [(setf(st, REF, refused), None, "refuse")]
        return out + [(st2, sends, "kex")]
    # keyed
    if m[0] == "offer2":
        if mut != "rekey-on-second-channel":
            return out + [(setf(st, REF, "second channel"), None, "refuse")]
        ct = ("ct", m[1], e)
        b = binding(mut, m[1], ct, fps[1], fps[0])
        st2 = setf(setf(st, KEY, ("k", ss_of(ct), b)), SDA, False)
        return out + [(st2, [("answer2", ct)], "kex")]
    if m[0] != "sealed" or m[1] != st[KEY]:
        return out + [(setf(st, REF, "unsealed"), None, "refuse")]
    payload = m[2]
    if payload[0] == "proof":
        # The proof names its prover (`proof_for`'s prover uid), so an end's
        # own proof reflected back to it never verifies.
        good = payload[1] == OTHER[e] and payload[2] == st[IDT]
        st2 = setf(st, VER, True) if good else setf(st, REF, "bad proof")
        return out + [(st2, None, "verify")]
    if payload[0] == "data":
        return out + [(setf(st, GDA, True), None, "receive data")]
    return out + [(st, None, "ignore")]


def readable(know, msg):
    if msg[0] == "plain":
        return msg[1]
    if msg[0] == "sealed" and msg[1][1] in know:
        return msg[2]
    return None


def learn(know, msg):
    """What the attacker learns from a message passing it."""
    know = set(know)
    p = readable(know, msg)
    if p is not None:
        know.add(p)
    if msg[0] == "offer":
        know.add(("seen-ek", msg[1]))
    if msg[0] in ("answer", "answer2"):
        know.add(("seen-ct", msg[1]))
        if msg[1][2] == "M" or msg[1][1] == ("ek", "M"):
            know.add(ss_of(msg[1]))
    return know


def adv_steps(adv, frm, to, know, inj, mut):
    """Attacker moves: (frm, to, know, inj). It always takes the next message a
    side sent (and learns from it); an active one may also make one up."""
    moves = []
    for e in ENDS:
        if frm[e]:
            m, rest = frm[e][0], frm[e][1:]
            k2 = learn(know, m)
            f2 = dict(frm)
            f2[e] = rest
            if adv == "drop-quic" or adv in ("untouched", "passive-DL") or adv.startswith("active"):
                t2 = dict(to)
                t2[OTHER[e]] = to[OTHER[e]] + (m,)
                moves.append((f2, t2, k2, inj))
            if adv.startswith("active"):
                moves.append((f2, dict(to), k2, inj))  # drop it
    if adv.startswith("active") and inj > 0:
        made = [("offer", ("ek", "M")), ("plain", ("data", "M"))]
        if adv == "active-DL":
            made.append(("offer2", ("ek", "M")))
        for t in know:
            if t[0] == "seen-ek":
                made.append(("answer", ("ct", t[1], "M")))
            if t[0] == "seen-ct":
                made.append(("answer", t[1]))
        # Re-seal what it can read under a key it can build: it knows the KEM
        # secret of the exchanges it took part in, and bindings are public.
        # (Forwarding a sealed message unchanged is the forward move above.)
        pairs = {"active-DL": (("fO", "fA"),), "active-certs": (("fO", "fM"), ("fM", "fA"))}[adv]
        payloads = [t for t in know if t[0] in ("proof", "data")]
        for t in know:
            if t[0] != "ss":
                continue
            ek, ct = t[1], ("ct",) + t[1:]
            for fo, fa in pairs:
                k = ("k", t, binding(mut, ek, ct, fo, fa))
                made.extend(("sealed", k, p) for p in payloads)
        for target in ENDS:
            for msg in made:
                t2 = dict(to)
                t2[target] = to[target] + (msg,)
                # It knows whatever it put in what it made (the secret of
                # its own ciphertext, for one).
                moves.append((dict(frm), t2, learn(know, msg), inj - 1))
    return moves


def successors(s, mut, adv):
    ends, frm, to, know, inj = unpack(s)
    out = []
    for e in ENDS:
        for st2, sends, _label in end_steps(e, ends, frm, to, mut, adv):
            e2 = dict(ends)
            e2[e] = st2
            t2 = dict(to)
            f2 = dict(frm)
            if sends is None:  # consumed the head of its inbox
                t2[e] = to[e][1:]
            elif _label in ("kex", "refuse", "verify", "receive data", "ignore", "fallback", "fallback read"):
                t2[e] = to[e][1:]
            if sends:
                f2[e] = frm[e] + tuple(sends)
            out.append(pack(e2, f2, t2, know, inj))
    for f2, t2, k2, inj2 in adv_steps(adv, frm, to, know, inj, mut):
        out.append(pack(ends, f2, t2, k2, inj2))
    return out


def violations(s, adv, peer_classical):
    ends, frm, to, know, inj = unpack(s)
    v = []
    for e in ENDS:
        st = ends[e]
        if not st[C]:
            continue
        # P2 first: a fallback also moves unkeyed data, and P2 is the property
        # that names it. Under an active attacker the peer is whoever answers.
        if peer_classical and not adv.startswith("active") and (st[SDA] and st[PH] != "keyed" or st[GDA]):
            v.append(f"P2 {e} exchanged user data with a classical peer")
        if st[SBK]:
            v.append(f"P1 {e} moved user data with no key")
        if adv in ("untouched", "passive-DL", "drop-quic") and ("data", e) in know:
            v.append(f"P3 a recording yields {e}'s data")
        if adv == "active-DL" and st[DAV] and ("data", e) in know:
            v.append(f"P4 the attacker reads data {e} sent after verifying the peer")
        if adv == "active-certs" and st[VER]:
            v.append(f"P5 {e} verified a proof made over another channel")
    return v


def terminal_checks(s, adv, peer_classical):
    ends, *_ = unpack(s)
    v = []
    if peer_classical and not adv.startswith("active"):
        st = ends["O"]
        if st[REF] is None and not st[PLAIN]:
            v.append("P2 the current end neither refused nor talked: stuck silently")
        if st[PLAIN]:
            v.append("P2 the current end fell back to a classical session")
    return v


def explore(mut, adv, peer_classical):
    start = initial(peer_classical, adv)
    seen = {start}
    q = deque([start])
    live = False
    while q:
        s = q.popleft()
        v = violations(s, adv, peer_classical)
        if v:
            return v[0], len(seen), live
        nxt = successors(s, mut, adv)
        if not nxt:
            v = terminal_checks(s, adv, peer_classical)
            if v:
                return v[0], len(seen), live
        ends, *_ = unpack(s)
        if all(ends[e][VER] and ends[e][GDA] for e in ENDS):
            live = True
        for n in nxt:
            if n not in seen:
                seen.add(n)
                q.append(n)
    return None, len(seen), live


SCENARIOS = [
    ("untouched", False),
    ("passive-DL", False),
    ("drop-quic", False),
    ("active-DL", False),
    ("active-certs", False),
    ("untouched", True),
    ("active-DL", True),
]


def run(mut, verbose=False):
    """Every property violated under `mut` (one line per scenario)."""
    found = []
    for adv, classical in SCENARIOS:
        bad, n, live = explore(mut, adv, classical)
        tag = f"{adv}{' / classical peer' if classical else ''}"
        if adv == "untouched" and not classical and not live and bad is None:
            bad = "P6 two current ends never both verified and received data"
        if verbose:
            print(f"  {tag:<32} {n:>7} states  {'ok' if bad is None else 'VIOLATION: ' + bad}")
        if bad:
            found.append(f"{tag}: {bad}")
    return found


def main():
    print("channel data gate model")
    failures = 0
    bad = run(None, verbose=True)
    if bad:
        print(f"FAIL: the design violates {bad}")
        failures += 1
    else:
        print("  all properties hold")
    want = {
        "data-before-key": "P1",
        "classical-fallback-silent": "P2",
        "unauthenticated-KEM": "P4",
        "key-not-bound-to-channel": "P5",
        "rekey-on-second-channel": "P4",
        "heartbeat-before-key": "P1",
    }
    for m in MUTANTS:
        bad = run(m)
        hit = [b for b in bad if f": {want[m]} " in b]
        print(f"  mutant {m:<28} {'caught: ' + hit[0] if hit else 'NOT CAUGHT ' + str(bad)}")
        if not hit:
            failures += 1
    if failures:
        print(f"FAIL: {failures}")
        return 1
    print("channel data gate: all properties hold and every mutant is caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
