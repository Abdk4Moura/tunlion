#!/usr/bin/env python3
"""Exhaustive model of the WireGuard preshared key on the L3 kernel path.

WHAT IS MODELLED
----------------
Two daemons share a link. The link's DIRECT QUIC connections come and go:
a new one is dialled, either end's handoff switches to it (independently, in
any order), and any of them can die, dropping what was in flight on it. Each
connection carries an ordered, reliable control stream per direction while it
lives. Only a direct QUIC connection can derive a PSK (its TLS exporter);
a relayed or WebRTC link (cur = None here) derives nothing and offers nothing.

  psk(c)   the exporter of connection c with the PSK label and the sorted
           WireGuard public keys as context. Both ends of c get the same value;
           no other connection does. In the model the value IS c.

The protocol (one initiator: the end whose overlay address sorts first; the
other end only answers):

  I tick   while I's current connection c is direct and either I has not
           installed psk(c) or an offer is unanswered: send offer(seq, id(c))
           on c, remember (seq, c). seq rises per offer.
  R offer  if R's current connection is the one the offer names and seq is
           newer than the last one R installed: install psk(c) on R's WG peer,
           answer ack(seq, id(c)) on c. Otherwise drop it.
  I ack    if the ack names an offer I made and seq is newer than the last one
           I installed: install the psk of THAT offer (not of I's current
           connection). Older offers are forgotten.
  WG       a handshake completes only when both ends hold the same PSK; an end
           routes its L3 traffic into WireGuard ("up") only after a handshake.

CHECKED, over every reachable state
-----------------------------------
  P1  derivable: an end only ever holds a PSK of a connection the other end
      also held (so the other end could derive it).
  P2  install before up: an end is up only while BOTH ends hold a PSK.
  P3  agreement at rest: when both ends sit on the same live connection, no
      message is in flight and the initiator has nothing to send, the two
      PSKs are equal and are that connection's (rotation happened on both).
  P4  bounded disagreement: from every state where both ends sit on the same
      live connection, every order of delivering what is in flight, followed
      by at most ONE more offer round trip, leaves both ends on that
      connection's PSK. Ends never disagree for longer than one exchange on a
      live link, which is inside one WireGuard handshake retry (5 s).

`--self-test` runs each mutant and requires the model to catch it:
  early-install     I installs at offer time, before R answers
  early-route       an end routes into WG as soon as it installs
  skip-rotate-R     R answers a newer offer but keeps its old PSK
  skip-rotate-I     I keeps its first PSK on later acks
  no-seq            installs ignore the sequence (stale offer or ack wins)
  current-conn      R derives from its own current connection, not the named one
  no-reoffer        I stops offering once its PSK matches its connection,
                    even with an offer unanswered

The default tier (two connections, five offers) runs in about a second and
is what CI runs. `--full` uses three connections (about 10 million states,
minutes): run it on a lease, never on a shared small box.
"""
import sys
from collections import deque

# state = (n, alive, q_ir, q_ri, I, R, hs)
#   n      connections created so far
#   alive  tuple of bools, one per created connection
#   q_ir   tuple per connection of queued (seq, conn) offers from I to R
#   q_ri   tuple per connection of queued (seq, conn) acks from R to I
#   I      (cur, inst, seq_inst, next_seq, offers, up, held)
#   R      (cur, inst, seq_inst, up, held)
#   hs     a handshake with equal PSKs has completed at least once


def initial():
    I = (None, None, 0, 1, frozenset(), False, frozenset())
    R = (None, None, 0, False, frozenset())
    return (0, (), (), (), I, R, False)


def tick_wanted(I, m):
    cur, inst, seq_inst, nxt, offers, up, held = I
    if cur is None:
        return False
    if inst != cur:
        return True
    return bool(offers) and not m.get("no-reoffer")


def r_offer(R, I, seq, c, m):
    """R receives offer(seq, c). Returns (R, I, ack-or-None)."""
    rcur, rinst, rseq, rup, rheld = R
    derives = (rcur is not None) if m.get("current-conn") else (rcur == c)
    newer = True if m.get("no-seq") else seq > rseq
    if not (derives and newer):
        return R, I, None
    psk = rcur if m.get("current-conn") else c
    if m.get("skip-rotate-R") and rinst is not None:
        psk = rinst
    rup2 = rup or bool(m.get("early-route"))
    return (rcur, psk, seq, rup2, rheld), I, (seq, c)


def i_ack(I, seq, c, m):
    cur, inst, seq_inst, nxt, offers, up, held = I
    if (seq, c) not in offers:
        return I
    if not m.get("no-seq") and seq <= seq_inst:
        return I
    psk = c
    if m.get("skip-rotate-I") and inst is not None:
        psk = inst
    if m.get("early-install"):
        psk = inst  # already installed at offer time
    offers = frozenset(o for o in offers if o[0] > seq)
    up2 = up or bool(m.get("early-route"))
    return (cur, psk, max(seq, seq_inst), nxt, offers, up2, held)


def i_tick(I, m):
    cur, inst, seq_inst, nxt, offers, up, held = I
    offers = offers | {(nxt, cur)}
    if m.get("early-install"):
        inst = cur
        up = up or bool(m.get("early-route"))
    return (cur, inst, seq_inst, nxt + 1, offers, up, held), (nxt, cur)


def setq(qs, c, v):
    return qs[:c] + (v,) + qs[c + 1:]


def successors(s, K, S, m, faults=True):
    n, alive, q_ir, q_ri, I, R, hs = s
    out = []
    if faults:
        if n < K:  # a new direct connection is dialled
            out.append(("dial", (n + 1, alive + (True,), q_ir + ((),), q_ri + ((),), I, R, hs)))
        for c in range(n):  # an end's handoff moves to a live connection
            if not alive[c]:
                continue
            if I[0] != c:
                I2 = (c,) + I[1:6] + (I[6] | {c},)
                out.append((f"I-adopt{c}", (n, alive, q_ir, q_ri, I2, R, hs)))
            if R[0] != c:
                R2 = (c,) + R[1:4] + (R[4] | {c},)
                out.append((f"R-adopt{c}", (n, alive, q_ir, q_ri, I, R2, hs)))
        for c in range(n):  # a connection dies with what it carried
            if not alive[c]:
                continue
            a2 = alive[:c] + (False,) + alive[c + 1:]
            I2 = (None,) + I[1:] if I[0] == c else I
            R2 = (None,) + R[1:] if R[0] == c else R
            out.append((f"kill{c}", (n, a2, setq(q_ir, c, ()), setq(q_ri, c, ()), I2, R2, hs)))
        for e in ("I", "R"):  # an end falls back to a relayed path
            X = I if e == "I" else R
            if X[0] is not None:
                X2 = (None,) + X[1:]
                out.append((f"{e}-relay", (n, alive, q_ir, q_ri, X2 if e == "I" else I, X2 if e == "R" else R, hs)))
    if tick_wanted(I, m) and I[3] <= S:
        I2, msg = i_tick(I, m)
        c = I[0]
        out.append(("I-tick", (n, alive, setq(q_ir, c, q_ir[c] + (msg,)), q_ri, I2, R, hs)))
    for c in range(n):
        if alive[c] and q_ir[c]:
            (seq, cc), rest = q_ir[c][0], q_ir[c][1:]
            R2, I2, ack = r_offer(R, I, seq, cc, m)
            q_ri2 = setq(q_ri, c, q_ri[c] + (ack,)) if ack else q_ri
            out.append((f"R-recv{c}", (n, alive, setq(q_ir, c, rest), q_ri2, I2, R2, hs)))
        if alive[c] and q_ri[c]:
            (seq, cc), rest = q_ri[c][0], q_ri[c][1:]
            I2 = i_ack(I, seq, cc, m)
            out.append((f"I-recv{c}", (n, alive, q_ir, setq(q_ri, c, rest), I2, R, hs)))
    # WireGuard handshake: only with equal PSKs on both ends.
    if I[1] is not None and I[1] == R[1] and not (I[5] and R[3]):
        I2 = I[:5] + (True,) + I[6:]
        R2 = R[:3] + (True,) + R[4:]
        out.append(("wg-handshake", (n, alive, q_ir, q_ri, I2, R2, True)))
    return out


def in_flight(s):
    n, alive, q_ir, q_ri, *_ = s
    return any(alive[c] and (q_ir[c] or q_ri[c]) for c in range(n))


def aligned(s):
    n, alive, q_ir, q_ri, I, R, hs = s
    return I[0] is not None and I[0] == R[0] and alive[I[0]]


def check_state(s, m):
    n, alive, q_ir, q_ri, I, R, hs = s
    # P1
    if I[1] is not None and I[1] not in R[4]:
        return "P1: I holds a PSK R cannot derive"
    if R[1] is not None and R[1] not in I[6]:
        return "P1: R holds a PSK I cannot derive"
    # P2
    if (I[5] or R[3]) and (I[1] is None or R[1] is None):
        return "P2: an end routes into WireGuard before both ends hold a PSK"
    # P3
    if aligned(s) and not in_flight(s) and not tick_wanted(I, m):
        if not (I[1] == R[1] == I[0]):
            return f"P3: at rest on c{I[0]} with I={I[1]} R={R[1]}"
    return None


def settle_ok(s, K, S, m):
    """P4: drain every interleaving, then at most one more round trip."""
    seen = {s}
    todo = [s]
    drained = []
    while todo:
        x = todo.pop()
        moves = [y for (lbl, y) in successors(x, K, S + 4, m, faults=False)
                 if lbl.startswith(("R-recv", "I-recv"))]
        if not moves:
            drained.append(x)
        for y in moves:
            if y not in seen:
                seen.add(y)
                todo.append(y)
    for x in drained:
        y = x
        I = y[4]
        if tick_wanted(I, m):
            c = I[0]
            n, alive, q_ir, q_ri, I, R, hs = y
            I2, msg = i_tick(I, m)
            y = (n, alive, setq(q_ir, c, (msg,)), q_ri, I2, R, hs)
            for _ in range(2):
                moves = [z for (lbl, z) in successors(y, K, S + 4, m, faults=False)
                         if lbl.startswith(("R-recv", "I-recv"))]
                if moves:
                    y = moves[0]
        I, R = y[4], y[5]
        if not (I[1] == R[1] == I[0]):
            return f"P4: still apart after one round trip on c{I[0]} (I={I[1]} R={R[1]})"
    return None


def explore(K, S, m):
    s0 = initial()
    parent = {s0: None}
    q = deque([s0])
    hs_seen = False
    while q:
        s = q.popleft()
        err = check_state(s, m)
        if err is None and aligned(s):
            err = settle_ok(s, K, S, m)
        if err:
            return err, trace(parent, s), len(parent), hs_seen
        hs_seen = hs_seen or s[6]
        for lbl, t in successors(s, K, S, m):
            if t not in parent:
                parent[t] = (s, lbl)
                q.append(t)
    return None, None, len(parent), hs_seen


def trace(parent, s):
    steps = []
    while parent[s] is not None:
        s, lbl = parent[s]
        steps.append(lbl)
    return list(reversed(steps))


MUTANTS = ["early-install", "early-route", "skip-rotate-R", "skip-rotate-I",
           "no-seq", "current-conn", "no-reoffer"]


def main():
    K, S = (3, 5) if "--full" in sys.argv else (2, 4)
    err, tr, n, hs = explore(K, S, {})
    print(f"wg_psk_model K={K} S={S}: {n} states, handshake reached={hs}")
    if err:
        print(f"FAIL {err}\n  trace: {' '.join(tr)}")
        sys.exit(1)
    if not hs:
        print("FAIL the WireGuard handshake is never reached (vacuous model)")
        sys.exit(1)
    print("PROVEN P1 P2 P3 P4")
    if "--self-test" in sys.argv:
        missed = []
        for mut in MUTANTS:
            err, tr, n, _ = explore(K, S, {mut: True})
            if err:
                print(f"mutant {mut:14s} CAUGHT ({n} states): {err}\n  trace: {' '.join(tr)}")
            else:
                print(f"mutant {mut:14s} MISSED ({n} states)")
                missed.append(mut)
        if missed:
            print(f"FAIL mutants not caught: {missed}")
            sys.exit(1)
        print(f"all {len(MUTANTS)} mutants caught")


if __name__ == "__main__":
    main()
