#!/usr/bin/env python3
"""Exhaustive model of one device capability whose end lives in TWO stores.

WHAT IS MODELLED
----------------
A device record and the owner-signed capability store each carry an end for
the same (device, capability):

  record   has_cap, end (None = no end), source ("signed" or not)
  signed   a list of grant entries for that device key and capability, each
           with an end; possibly empty (no entry at all)

and the two gate readers the CLI uses:

  record gate   the record allows the capability at t when it holds it, its own
                end has not passed, and, when the record says a signed grant
                backs it, the signed store does not hold such grants that have
                ALL ended (absence is not an end)
  signed gate   the signed store allows it at t when an entry is live at t
                after each entry is clamped to the record's end, if it has one

and the write `grant --for` makes to move the end from the current state to
a new end `n`: an earlier end writes the record first, then the signed store,
then marks the record as signed-backed; a later end (or no end) writes the
signed store first. Each step can fail, leaving the steps before it done.

CHECKED, over every state and every time in a bounded universe
--------------------------------------------------------------
  E1  whenever both stores carry an end, each gate's effective end is no later
      than either end (the earliest end is in force)
  E2  a gate never allows past the record's end
  E3  a partial write (any step failing) never allows at any time more than
      the requested end does: access after a failure is within the new end
  E4  a complete write gives exactly the requested end at both gates
  E5  absence: with no signed entry at all, the record gate is the record end

`--self-test` breaks the rule (no clamp; signed-first for an earlier end; drop
on absence) and checks that each mutant is caught.
"""
import itertools
import sys

T = 6                      # times 0..T-1
ENDS = [1, 2, 3, 4, 5]     # finite ends; None means "no end"
NONE = None


def active(end, t):
    return end is NONE or t < end


def record_gate(rec, signed, t, m):
    has, end, source = rec
    if not has or not active(end, t):
        return False
    if source == "signed" and signed:
        if all(not active(e, t) for e in signed):
            return False
    if source == "signed" and not signed and m.get("drop_on_absence"):
        return False
    return True


def signed_gate(rec, signed, t, m):
    has, end, _ = rec
    for e in signed:
        eff = e
        if not m.get("no_clamp") and end is not NONE:
            eff = end if eff is NONE else min(eff, end)
        if active(eff, t):
            return True
    return False


def gates(rec, signed, t, m):
    return record_gate(rec, signed, t, m), signed_gate(rec, signed, t, m)


def earlier(cur, n):
    if cur is NONE:
        return n is not NONE
    return n is not NONE and n < cur


def write_steps(rec, signed, n, m):
    """Every intermediate state of the write, in order (the last is complete)."""
    has, cur, source = rec
    sign_new = [n if n is not NONE else 99]  # `never` signs the long default
    first_record = earlier(cur, n)
    if m.get("signed_first_always"):
        first_record = False
    steps = []
    state = (rec, signed)
    order = ["record", "signed"] if first_record else ["signed", "record"]
    for step in order:
        r, s = state
        if step == "record":
            # set_cap_end_in: a bounded end is noted "legacy" until the
            # signed mark; no end clears the note.
            r = (True, n, "legacy" if n is not NONE else "none")
        else:
            s = sign_new
        state = (r, s)
        steps.append(state)
    r, s = state
    if n is not NONE:
        r = (r[0], r[1], "signed")
    steps.append((r, s))
    return steps


def states():
    ends = ENDS + [NONE]
    for cur in ends:
        for source in ("signed", "legacy"):
            for k in range(0, 3):
                for signed in itertools.product(ends, repeat=k):
                    yield (True, cur, source), list(signed)


def check(m):
    fails = []
    for rec, signed in states():
        for t in range(T):
            rg, sg = gates(rec, signed, t, m)
            # E2
            if (rg or sg) and not active(rec[1], t):
                fails.append(("E2", rec, signed, t))
            # E1: both stores carry an end
            if signed and rec[1] is not NONE:
                latest_signed = max((99 if e is NONE else e) for e in signed)
                bound = min(rec[1], latest_signed)
                if sg and t >= bound:
                    fails.append(("E1-signed", rec, signed, t))
                if rec[2] == "signed" and rg and t >= bound:
                    fails.append(("E1-record", rec, signed, t))
            # E5
            if not signed and rec[2] == "signed" and rg != active(rec[1], t):
                fails.append(("E5", rec, signed, t))
        # E3 / E4 over writes to each new end
        for n in ENDS + [NONE]:
            steps = write_steps(rec, signed, n, m)
            target = steps[-1]
            for idx, (r, s) in enumerate(steps):
                for t in range(T):
                    rg, sg = gates(r, s, t, m)
                    within_new = active(n, t)
                    if (rg or sg) and not within_new and idx < len(steps) - 1:
                        # A partial state may keep the OLD end when that is
                        # earlier; it must never exceed the new end.
                        fails.append(("E3", rec, signed, n, idx, t))
            r, s = target
            for t in range(T):
                rg, sg = gates(r, s, t, m)
                if rg != active(n, t) or sg != active(n, t):
                    fails.append(("E4", rec, signed, n, t))
    return fails


MUTANTS = {
    "no clamp on the signed side": {"no_clamp": True},
    "signed store first for an earlier end": {"signed_first_always": True},
    "drop when no signed entry exists": {"drop_on_absence": True},
}


def main(argv):
    fails = check({})
    if fails:
        print(f"two-store end model: {len(fails)} violation(s), first: {fails[0]}")
        return 1
    n_states = sum(1 for _ in states())
    print(f"two-store end model: E1-E5 hold over {n_states} states x {T} times x {len(ENDS) + 1} new ends")
    if "--self-test" in argv:
        for name, m in MUTANTS.items():
            if not check(m):
                print(f"self-test: mutant NOT caught: {name}")
                return 1
            print(f"self-test: caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
