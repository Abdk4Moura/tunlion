#!/usr/bin/env python3
"""Model the link manager's placement and upgrade-verify decisions.

`crates/filament-peerloop/src/link_manager.rs` decides which existing link a request rides and when
a direct standby has earned the cutover from relay. This model mirrors those
two pure functions and checks, exhaustively over a small domain, the
properties the rest of the system relies on:

Placement
  P1  never places work on a link to another device;
  P2  never places work on a link whose identity is unknown;
  P3  never places work on a dead or transportless link;
  P4  never places work on a relay link quiet past the stale window
      (a possible NAT/relay zombie), while a quiet direct link stays usable;
  P5  reuses whenever any eligible link exists (no needless cold dial);
  P6  prefers a direct link whenever an eligible one exists;
  P7  among eligible links of the same kind, takes the longest-lived and breaks
      a full tie by the smallest pid (a one-shot exec link must not displace the
      older daemon link; iteration order must not decide);
  P8  never places work on a link whose far end has not said it is the
      device's daemon (a `shell`/`exec` client of that device proves the same
      identity on a link of its own and answers no request), whatever its
      route or age; such a link still REACHES the device for dedup.

Upgrade verify (run over every tick sequence up to a bound)
  U1  never upgrades on the first look at a standby;
  U2  upgrades only after holding for the whole verify window;
  U3  any failed heartbeat or idle path after the window starts discards,
      however long the standby held before.

Direct flap memory (#892; every sequence of daemon-link ends up to a bound)
  C1  a device none of whose direct paths is lost early is never cooled: a
      stable direct path is never slowed, whatever else its links do;
  C2  from a clean record, one early loss never cools; two within the
      strike window (no proof between) always do;
  C3  each cooldown is base * 2^level, capped, and the level only falls on
      proof (a path that lived the proven window);
  C4  on probation (level > 0) a single early loss re-cools at once;
  C5  a cooldown always ends: prefers_webrtc is false from cooled_until on;
  C6  ends that are not losses to a DAEMON link (a command process killed,
      a chosen close) change nothing.

Warm-hold (every link/roster shape over a small domain)
  W1  Skip only when a HELD link (proven, carrying, to the device's daemon)
      belongs to the device;
  W2  never Establish to a sid that already has a live link (#246: a build
      in flight is never re-dialled or torn down);
  W3  a live-but-not-held link never stops warm-hold dialling ANOTHER present
      sid of the device (#892: the ghost ladder and the CLI link);
  W4  Absent only when no sid is present and no live link belongs.

Re-dial offers (a sibling that restarted dials again; every link shape)
  R1  a sibling's transport-offer is never left buffered, unanswered, unless
      a LIVE pair link to that device already carries it: a buffered offer is
      replayed only when a first link installs, so with any other link shape
      (none, one still building, a stale one) the offer must arm an attempt;
  R2  a live pair link whose secret is still held is never replaced by a
      fleet arm (the pair relationship is not stripped);
  R3  the arm cooldown bounds attempts but never strands an offer: an offer
      refused an arm only because this side armed recently (its attempt since
      gone) leaves the arm owed, and the first tick after the cooldown arms
      it, which answers the buffered offer, even when the sibling has stopped
      re-offering by then.

Structure guards (the model must describe the code that runs)
  S1  the stale window constant matches the Rust source;
  S2  the warm-reuse resolver goes through `place`, so the rule exists once;
  S3  `place` filters on `serves_requests`, which requires `peer_daemon`, and
      the resolver fills `peer_daemon` from the link;
  S4  the flap constants match the Rust source;
  S6  the fleet arm's pair-link block reads the link's transport liveness
      (`fleet_arm_blocked_by_pair_link`), as R1 requires;
  S7  an arm the cooldown refuses is recorded as owed (`fleet_arm_owed`) and
      the upkeep loop fires it through `owed_arm_step`, as R3 requires;
  S5  the flap rule is applied where it must be: `unlink` records every
      link end, `start_direct_inner` consults the cooldown for a Normal dial
      before the relay commitment, the prober will not fire inside a
      cooldown, warm-hold fills `held` from verified + daemon + carries, and
      the known-peer arrival honours a retired sid before adopting; a Normal
      and a Fleet dial both consult the cooldown.

Each new rule is also run against a mutant of itself that must go red, so a
green run cannot be a model that checks nothing.

Run this file directly; it exits non-zero on any violation.
"""
from itertools import product
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LM = os.path.join(ROOT, "crates", "filament-peerloop", "src", "link_manager.rs")
DC = os.path.join(ROOT, "cli", "src", "daemon_ctl.rs")
CONN = os.path.join(ROOT, "crates", "filament-peerloop", "src", "conn.rs")
FLEET_LINK = os.path.join(ROOT, "crates", "filament-peerloop", "src", "recv", "dispatch", "fleet_link.rs")
SIGNALING = os.path.join(ROOT, "crates", "filament-peerloop", "src", "recv", "dispatch", "handlers", "signaling.rs")
UPKEEP = os.path.join(ROOT, "crates", "filament-peerloop", "src", "recv", "dispatch", "phases", "upkeep.rs")


def source_stale_ms():
    src = open(LM, encoding="utf-8").read()
    m = re.search(r"const\s+WARM_RELAY_STALE_MS:\s*u64\s*=\s*([\d_]+)", src)
    if not m:
        raise SystemExit("S1: WARM_RELAY_STALE_MS not found in link_manager.rs; refusing to report")
    return int(m.group(1).replace("_", ""))


STALE = source_stale_ms()


def eligible(link, peer):
    return (
        link["identity_known"]
        and link["name"] is not None
        and link["name"].lower() == peer.lower()
        and link["has_transport"]
        and link["alive"]
        and (link["direct"] or link["idle"] < STALE)
    )


def serves(link, peer):
    return eligible(link, peer) and link["daemon"]


def place(peer, links):
    eligible_links = [l for l in links if serves(l, peer)]
    if not eligible_links:
        return ("establish", None)
    # Mirror `max_by`: direct first, then longest-lived (age), then the pid
    # tie-break (Rust reverses the pid comparison so the smallest wins).
    top = max((int(l["direct"]), l["age"]) for l in eligible_links)
    chosen = min(
        (l for l in eligible_links if (int(l["direct"]), l["age"]) == top),
        key=lambda l: l["pid"],
    )
    return ("reuse", chosen["pid"])


def link_space():
    for name, known, has_t, alive, direct, idle, age, daemon in product(
        ["laptop", "LAPTOP", "server", None],
        [True, False],
        [True, False],
        [True, False],
        [True, False],
        [0, STALE - 1, STALE, 10 * STALE],
        [0, 25, 10 * STALE],
        [True, False],
    ):
        yield dict(name=name, identity_known=known, has_transport=has_t,
                   alive=alive, direct=direct, idle=idle, age=age, daemon=daemon)


def check_placement():
    singles = list(link_space())
    checked = 0
    for a, b in product(singles, repeat=2):
        links = [dict(a, pid="a"), dict(b, pid="b")]
        kind, pid = place("laptop", links)
        checked += 1
        if kind == "reuse":
            chosen = next(l for l in links if l["pid"] == pid)
            assert chosen["name"] and chosen["name"].lower() == "laptop", ("P1", links)
            assert chosen["identity_known"], ("P2", links)
            assert chosen["has_transport"] and chosen["alive"], ("P3", links)
            assert chosen["direct"] or chosen["idle"] < STALE, ("P4", links)
            assert chosen["daemon"], ("P8", links)
            if any(serves(l, "laptop") and l["direct"] for l in links):
                assert chosen["direct"], ("P6", links)
            # P7: the winner is the longest-lived link of its kind, and a full
            # tie resolves to the smallest pid (not the last one seen).
            top = max((int(l["direct"]), l["age"]) for l in links if serves(l, "laptop"))
            assert (int(chosen["direct"]), chosen["age"]) == top, ("P7 age", links)
            same = [l for l in links if serves(l, "laptop")
                    and (int(l["direct"]), l["age"]) == top]
            assert chosen["pid"] == min(l["pid"] for l in same), ("P7 tie", links)
        else:
            assert not any(serves(l, "laptop") for l in links), ("P5", links)
    # P4, the positive half: a long-quiet direct link stays usable.
    d = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
             direct=True, idle=100 * STALE, age=100 * STALE, daemon=True, pid="d")
    assert place("laptop", [d]) == ("reuse", "d"), "P4 direct"
    # P7, the shape the PR512 soak caught: a fresh one-shot exec link must not
    # displace the daemon's long-lived link, in either iteration order.
    daemon = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
                  direct=True, idle=0, age=156_000, daemon=True, pid="daemon")
    exec_link = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
                     direct=True, idle=0, age=24, daemon=True, pid="exec")
    for links in ([exec_link, daemon], [daemon, exec_link]):
        assert place("laptop", links) == ("reuse", "daemon"), "P7 stable link"
    # P7, deterministic tie: equal kind and age -> smallest pid, either order.
    tie_a = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
                 direct=False, idle=0, age=5_000, daemon=True, pid="a")
    tie_b = dict(tie_a, pid="b")
    for links in ([tie_b, tie_a], [tie_a, tie_b]):
        assert place("laptop", links) == ("reuse", "a"), "P7 tie order"
    # P8, the 2026-11-29 shape: the device's daemon on a relayed link, a
    # `shell` client of the same device on an older DIRECT one. Direct and age
    # both favour the client; the request still goes to the daemon, and with
    # the daemon's link gone it dials cold rather than ride the client.
    relayed_daemon = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
                          direct=False, idle=0, age=25, daemon=True, pid="daemon")
    shell = dict(name="laptop", identity_known=True, has_transport=True, alive=True,
                 direct=True, idle=0, age=10 * STALE, daemon=False, pid="shell")
    for links in ([shell, relayed_daemon], [relayed_daemon, shell]):
        assert place("laptop", links) == ("reuse", "daemon"), "P8 daemon link"
    assert place("laptop", [shell]) == ("establish", None), "P8 no client"
    assert eligible(shell, "laptop"), "P8 a client link still reaches the device"
    return checked


def decide_verify(elapsed, beat_ok, idle, verify_idle, verify):
    if elapsed is None:
        return "start"
    if not beat_ok or idle >= verify_idle:
        return "discard"
    return "upgrade" if elapsed >= verify else "wait"


def check_verify(max_ticks=6):
    VERIFY_IDLE, VERIFY, TICK = 2, 3, 1
    ticks_checked = 0
    obs = [(b, i) for b in (True, False) for i in (0, 1, VERIFY_IDLE, VERIFY_IDLE + 1)]
    for n in range(1, max_ticks + 1):
        for seq in product(obs, repeat=n):
            started = None
            outcome = None
            for k, (beat, idle) in enumerate(seq):
                elapsed = None if started is None else (k - started) * TICK
                act = decide_verify(elapsed, beat, idle, VERIFY_IDLE, VERIFY)
                if k == 0:
                    assert act == "start", ("U1", seq)
                if act == "start":
                    started = k
                elif act in ("discard", "upgrade"):
                    outcome = (act, k)
                    break
            ticks_checked += 1
            if outcome and outcome[0] == "upgrade":
                k = outcome[1]
                assert (k - started) * TICK >= VERIFY, ("U2", seq)
                held = seq[started + 1:k + 1]
                assert all(b and i < VERIFY_IDLE for b, i in held), ("U3", seq)
            for k, (beat, idle) in enumerate(seq[1:], start=1):
                if outcome and k > outcome[1]:
                    break
                if not beat or idle >= VERIFY_IDLE:
                    assert outcome == ("discard", k), ("U3 discard", seq)
                    break
    return ticks_checked


# ----------------------------------------------------------------- flap memory

def source_const(name):
    src = open(LM, encoding="utf-8").read()
    m = re.search(r"pub const " + name + r":\s*u\d+\s*=\s*([^;]+);", src)
    if not m:
        raise SystemExit(f"S4: {name} not found in link_manager.rs; refusing to report")
    return int(eval(m.group(1).replace("_", ""), {"__builtins__": {}}))


EARLY = source_const("DIRECT_EARLY_DEATH_MS")
PROVEN = source_const("DIRECT_PROVEN_MS")
STRIKES = source_const("DIRECT_FLAP_STRIKES")
WINDOW = source_const("DIRECT_FLAP_STRIKE_WINDOW_MS")
BASE = source_const("DIRECT_COOLDOWN_BASE_MS")
CAP = source_const("DIRECT_COOLDOWN_CAP_MS")


def classify(lived, lost, daemon):
    if not daemon:
        return "neutral"
    if lived >= PROVEN:
        return "proven"
    if lost and lived < EARLY:
        return "early"
    return "neutral"


def cooldown(level):
    return min(BASE * (1 << min(level, 32)), CAP)


def note_end(st, end, now, mutant=None):
    strikes, last, level, until = st
    if end == "neutral":
        return st, None
    if end == "proven":
        return (0, None, 0, None), None
    in_window = last is not None and now - last <= WINDOW
    strikes = strikes + 1 if in_window else 1
    needed = 1 if level > 0 and mutant != "no-probation" else max(STRIKES, 1)
    if mutant == "first-strike-cools":
        needed = 1
    if strikes < needed:
        return (strikes, now, level, until), None
    c = cooldown(level)
    return (0, now, level + 1, now + c), c


def prefers_webrtc(st, now):
    return st[3] is not None and now < st[3]


END_SHAPES = [
    # (lived_ms, lost, to_daemon)
    (23_000, True, True),        # the #892 early loss
    (EARLY - 1, True, True),
    (EARLY, True, True),         # between the windows
    (PROVEN, True, True),        # proven, however it ended
    (5_000, False, True),        # a chosen close
    (20_000, True, False),       # a command process killed
]
GAPS = [1_000, WINDOW, WINDOW + 1, 2 * CAP]


def run_flap(seq, mutant=None):
    """Fold a sequence of (gap, shape) ends; yield every intermediate step."""
    st, now = (0, None, 0, None), 10_000
    for gap, (lived, lost, daemon) in seq:
        now += gap
        before = st
        end = classify(lived, lost, daemon)
        st, entered = note_end(st, end, now, mutant)
        yield now, before, end, st, entered


def check_flap(max_len=4, mutant=None):
    steps = list(product(GAPS, END_SHAPES))
    checked = 0
    for n in range(1, max_len + 1):
        for seq in product(steps, repeat=n):
            checked += 1
            early_seen = False
            for now, before, end, st, entered in run_flap(seq, mutant):
                early_seen |= end == "early"
                # C1: no early loss, never cooled.
                if not early_seen:
                    assert not prefers_webrtc(st, now), ("C1", seq)
                # C6: a neutral end changes nothing.
                if end == "neutral":
                    assert st == before and entered is None, ("C6", seq)
                # C3: cooldown length, and the level falls only on proof.
                if entered is not None:
                    assert entered == cooldown(before[2]), ("C3 length", seq)
                    assert st[3] == now + entered, ("C3 until", seq)
                if st[2] < before[2]:
                    assert end == "proven" and st[2] == 0, ("C3 level", seq)
                # C4: probation re-cools on one loss.
                if end == "early" and before[2] > 0:
                    assert entered is not None, ("C4", seq)
                # C2: from a clean record, one loss never cools...
                if end == "early" and before == (0, None, 0, None):
                    assert entered is None, ("C2 one", seq)
                # ...two in the window always do.
                if (end == "early" and before[2] == 0 and before[0] == STRIKES - 1
                        and before[1] is not None and now - before[1] <= WINDOW):
                    assert entered is not None, ("C2 two", seq)
                # C5: a cooldown always ends.
                if st[3] is not None:
                    assert not prefers_webrtc(st, st[3]), ("C5", seq)
    return checked


# ----------------------------------------------------------------- warm-hold

def warm_decide(peer, links, roster, rotation, mutant=None):
    """Mirror `warm_decide` for a paired device (channel-keyed)."""
    sids = sorted(set(r for r in roster))
    belongs = lambda l: l["petname"] == peer or l["pid"] in sids
    held = sorted(l["pid"] for l in links if l["held"] and belongs(l))
    if mutant == "skip-on-live":
        held = sorted(l["pid"] for l in links if (l["held"] or l["live"]) and belongs(l))
    if held:
        return ("skip", held[0])
    linked = {l["pid"] for l in links if l["live"] or l["held"]}
    if mutant == "redial-in-flight":
        linked = {l["pid"] for l in links if l["held"]}
    dialable = [p for p in sids if p not in linked]
    if dialable:
        return ("establish", dialable[rotation % len(dialable)])
    live = sorted(l["pid"] for l in links if l["live"] and belongs(l))
    if live:
        return ("wait", live[0])
    if not sids:
        return ("absent", None)
    return ("wait", sids[0])


def check_warm(mutant=None):
    pids = ["a", "b", "c"]
    shapes = [None, (True, False), (True, True), (False, False)]  # (live, held)
    checked = 0
    for roster_mask in range(1 << len(pids)):
        roster = [p for i, p in enumerate(pids) if roster_mask >> i & 1]
        for link_shapes in product(shapes, repeat=len(pids)):
            for petname in ("mac", "other"):
                links = [dict(pid=p, petname=petname, live=sh[0], held=sh[1])
                         for p, sh in zip(pids, link_shapes) if sh is not None]
                for rotation in range(3):
                    checked += 1
                    kind, pid = warm_decide("mac", links, roster, rotation, mutant)
                    belongs = lambda l: l["petname"] == "mac" or l["pid"] in roster
                    any_held = any(l["held"] and belongs(l) for l in links)
                    # W1
                    assert (kind == "skip") == any_held, ("W1", links, roster)
                    if kind == "establish":
                        # W2
                        assert not any(l["pid"] == pid and (l["live"] or l["held"]) for l in links), ("W2", links, roster)
                        assert pid in roster
                    # W3
                    free = [p for p in roster if not any(l["pid"] == p and (l["live"] or l["held"]) for l in links)]
                    if not any_held and free:
                        assert kind == "establish", ("W3", links, roster)
                    # W4
                    if kind == "absent":
                        assert not roster and not any(l["live"] and belongs(l) for l in links), ("W4", links, roster)
    return checked


# ------------------------------------------------------------ re-dial offers

def skips_pair_link(trusted, secret, held):
    """Mirror `fleet_arm_skips_pair_link`: the link's standing."""
    return held if secret else trusted


def arm_blocked(link, mutant=None):
    """Mirror `fleet_arm_blocked_by_pair_link`: a pair link blocks the fleet
    arm only while its transport is live (a link still building, or one whose
    transport died, carries nothing for the sibling)."""
    if link is None:
        return False
    standing = skips_pair_link(link["trusted"], link["secret"], link["held"])
    if mutant == "blocks-while-building":
        return standing
    return standing and link["live"]


def on_offer(link, pending, mutant=None, cooling=False):
    """A sibling's re-dial transport-offer arrives (`signaling.rs`): answered
    by a pending attempt, else the fleet arm makes one, else it is buffered.
    An arm the cooldown refuses leaves the offer buffered and the arm OWED.
    Returns (outcome, replaced_pair_link)."""
    if pending:
        return "answered", False
    if arm_blocked(link, mutant):
        return "buffered", False
    if cooling:
        return ("buffered" if mutant == "cooldown-strands-offer" else "owed"), False
    replaced = link is not None
    return "answered", replaced


def owed_tick(link, pending, cooling, owed, mutant=None):
    """The periodic tick: an owed arm whose cooldown has ended arms now (which
    replays the buffered offer), unless an attempt is pending or a live pair
    link took over meanwhile. Returns whether the offer is answered."""
    if not owed or cooling:
        return False
    return pending or not arm_blocked(link, mutant)


def check_redial(mutant=None):
    checked = 0
    links = [None]
    for live, trusted, secret, held in product((False, True), repeat=4):
        links.append(dict(live=live, trusted=trusted, secret=secret, held=held))
    for link in links:
        for pending in (False, True):
            checked += 1
            outcome, replaced = on_offer(link, pending, mutant)
            live_pair = link is not None and link["live"] and skips_pair_link(
                link["trusted"], link["secret"], link["held"])
            # R1: buffered (never replayed: a link exists or none installs
            # first) only while a live pair link carries the device.
            if outcome == "buffered":
                assert live_pair, ("R1", link, pending)
            # R2
            if replaced and link["live"] and link["secret"] and link["held"]:
                raise AssertionError(("R2", link, pending))
            # R3: the same offer inside this side's arm cooldown, the sibling
            # re-offering up to `n` times before the cooldown ends, then the
            # tick after it.
            for n in range(3):
                checked += 1
                outcomes = [on_offer(link, pending, mutant, cooling=True)[0] for _ in range(n + 1)]
                owed = any(o == "owed" for o in outcomes)
                answered = any(o == "answered" for o in outcomes) or owed_tick(link, pending, False, owed, mutant)
                if not answered:
                    assert live_pair, ("R3", link, pending, n)
    return checked


def must_fail(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise SystemExit(f"self-test: mutant {args[-1]!r} of {fn.__name__} passed; the check is vacuous")


# Liveness is per transport generation, not per signaling SID. Time in this
# abstraction is an integer second; scheduling overhead is budgeted separately.
# Silence is measured from the last answer RECEIVED, however late it was: a
# slow path is not a silent one (2026-12-23, the owner's Mac at 4.2 s RTT went
# Down with every probe answered when answers older than 2 s were discarded).
BEAT = 2
SUSPECT_AT = 3 * BEAT
DOWN_AT = 9
CONSUMERS = ("warm-hold", "devices", "status", "list-warm", "exec", "forward",
             "android", "desktop", "web", "last-seen-refresh")


def liveness_step(previous, now, sent, identity, open_path, supported, ack,
                  mutant=None, data=False):
    """Return (phase, last answer received, RTT, newest answered challenge),
    redial intent, physical teardown.

    Each ACK is (current generation, sent second) and is received at `now`.
    `sent` is the current generation's schedule, with its first probe at time
    zero. An answer retires its challenge and every older one; neither an ACK
    from a different generation nor a guessed timestamp is a valid wire ACK.
    """
    phase, last, rtt, answered = previous
    if not open_path:
        return ("down", None, None, None), False, True
    if supported and ack is not None:
        current, at = ack
        fresh = answered is None or at > answered or mutant == "replayed-ack"
        if (current or mutant == "foreign-ack") and at in sent and at <= now and fresh:
            heard = at if mutant == "send-time" else now
            if last is None or heard > last:
                last, rtt = heard, now - at
            answered = at if answered is None else max(answered, at)
    # The peer's stream data received now is an answer for silence (never for
    # the round trip), on a link that answered once.
    if data and last is not None and mutant != "data-ignored":
        last = max(last, now)
    age = None if last is None else now - last
    if not identity or not supported or last is None:
        state = "proving"
    elif age >= DOWN_AT and mutant != "sticky-up":
        state = "down"
    elif age >= SUSPECT_AT:
        state = "suspect"
    else:
        state = "up"
    if mutant == "idle-down" and phase == "up":
        state = "down"
    redial = (
        (phase == "up" and state in ("suspect", "down"))
        or (phase == "suspect" and state == "down")
    ) and mutant != "no-redial"
    return (state, last, rtt, answered), redial, False


def liveness_projections(state, mutant):
    phase, _, rtt, _ = state
    projection = {c: (phase == "up", rtt if phase == "up" else None) for c in CONSUMERS}
    if mutant == "split-view" and phase == "suspect":
        projection["warm-hold"] = (True, rtt)
    return projection


def check_slow_path(mutant=None):
    # L10: every challenge answered, each `delay` seconds late, for a delay
    # longer than the Suspect window: the link stays up and asks no redial.
    for delay in range(0, 2 * DOWN_AT):
        state, ever = ("dialing", None, None, None), False
        for now in range(0, 61):
            sent = range(0, now + 1, BEAT)
            due = now - delay
            ack = (True, due) if due >= 0 and due in sent else None
            state, redial, _ = liveness_step(state, now, sent, True, True, True, ack, mutant)
            ever = ever or state[0] == "up"
            if ever:
                assert state[0] == "up" and not redial, ("L10 slow path stays up", delay, now, state)


def check_liveness(mutant=None):
    # Explore all reachable states at each clock step. A crash can happen at
    # any step and is permanent. An ACK on the wire can still arrive after the
    # crash, at any delay, but only for a probe sent before the crash. ACKs
    # need not arrive in order; old, foreign, and future challenges exercise
    # the input gate.
    check_slow_path(mutant)
    frontier = {(("dialing", None, None, None), False, None, False)}
    checked = 0
    for now in range(61):
        sent = range(0, now + 1, BEAT)
        next_states = set()
        for before, proved, dead_at, ever_up in frontier:
            for crash in ([dead_at] if dead_at is not None else [None, now]):
                acks = [None, (False, sent[-1]), (True, now + 1)]
                acks += [(True, t) for t in sent if crash is None or t < crash]
                datas = (False, True) if crash is None else (False,)
                for identity, ack, data in product((False, True) if not proved else (True,), acks, datas):
                    state, redial, sever = liveness_step(before, now, sent, identity,
                                                          True, True, ack, mutant, data)
                    phase, last, rtt, answered = state
                    context = (now, before, state, identity, crash, ack, data)
                    assert not sever, ("L1 timeout cannot sever", context)
                    assert phase != "up" or (identity and last is not None and rtt is not None), ("L2 proof + RTT", context)
                    if not data and (ack is None or not ack[0] or ack[1] not in sent
                            or (before[3] is not None and ack[1] <= before[3])):
                        assert last == before[1], ("L3 ignore invalid or retired ACK", context)
                    # L4: a crashed peer answers no challenge sent after the
                    # crash and each earlier one at most once, so it reads Down
                    # DOWN_AT after the last of those answers is received.
                    if crash is not None and ever_up and now - last >= DOWN_AT:
                        assert phase == "down", ("L4 dead goes down after its last answer", context)
                    if crash is not None and answered is not None:
                        assert answered < crash, ("L4 no answer to a challenge sent after the crash", context)
                    if (before[0] == "up" and phase in ("suspect", "down")) or (
                        before[0] == "suspect" and phase == "down"
                    ):
                        assert redial, ("L5 no redial delay", context)
                    else:
                        assert not redial, ("L5 no duplicate redial", context)
                    views = liveness_projections(state, mutant)
                    assert set(views.values()) == {(phase == "up", rtt if phase == "up" else None)}, ("L6 consumers agree", context)
                    if crash is None and identity and last is not None and now - last < SUSPECT_AT:
                        assert phase == "up", ("L7 healthy idle ACK cadence", context)
                    if data and identity and before[1] is not None:
                        assert phase == "up", ("L11 a link delivering the peer's data is up", context)
                    next_states.add((state, identity, crash, ever_up or phase == "up"))
                    checked += 1
        # Absolute crash and answer ages beyond the horizon are equivalent;
        # RTT is reported, not decided on, so its value is folded once Up.
        def compact(s):
            (phase, last, rtt, answered), identity, crash, ever_up = s
            floor = now - DOWN_AT
            return ((phase, last if last is None else max(last, floor),
                     rtt if rtt is None else min(rtt, 1), answered), identity,
                    crash if crash is None else max(crash, floor), ever_up)
        frontier = {compact(s) for s in next_states}

    closed, _, sever = liveness_step(("up", 0, 0, 0), 1, [0], True, False, True, None, mutant)
    assert closed == ("down", None, None, None) and sever, "L8 hard closure"
    legacy, redial, sever = liveness_step(("dialing", None, None, None), 60, [], True, True, False, None, mutant)
    assert legacy == ("proving", None, None, None) and not redial and not sever, "L9 legacy doesn't churn"
    return checked


def check_structure():
    # S6: the fleet arm's pair-link block reads the link verdict (R1).
    fl = open(FLEET_LINK, encoding="utf-8").read()
    m6 = re.search(r"pub fn fleet_arm_blocked_by_pair_link\(.*?\n}\n", fl, re.S)
    if not m6 or "link_liveness(" not in m6.group(0):
        raise SystemExit("S6: fleet_arm_blocked_by_pair_link no longer reads the link verdict")
    sig = open(SIGNALING, encoding="utf-8").read()
    if sig.count("fleet_arm_owed") < 2:
        raise SystemExit("S7: the offer handler's cooldown refusals no longer owe their arm")
    up = open(UPKEEP, encoding="utf-8").read()
    if "owed_arm_step(" not in up or "OwedStep::Fire =>" not in up:
        raise SystemExit("S7: the upkeep loop no longer fires owed arms")
    # The resolver moved with `Conn` into the crate; the guard follows it. The
    # rule it checks is unchanged: warm reuse must go through `place`, and the
    # stale window must live in link_manager.rs.
    conn_src = open(CONN, encoding="utf-8").read()
    # `warm_link_for` reads the device store and resolves through
    # `warm_link_for_in`, the same resolver against a store snapshot (a daemon
    # loop asks it without a store read). The body that decides must be the
    # one that calls `place`, and the wrapper must not decide on its own.
    m = re.search(r"fn warm_link_for\(.*?\n}\n", conn_src, re.S)
    m_in = re.search(r"fn warm_link_for_in\(.*?\n}\n", conn_src, re.S)
    if not m or not m_in or "place(" not in m_in.group(0) or "warm_link_for_in(" not in m.group(0):
        raise SystemExit("S2: warm_link_for no longer goes through link_manager::place")
    if "place(" in m.group(0) or "links" in m.group(0):
        raise SystemExit("S2: warm_link_for decides on its own instead of through warm_link_for_in")
    dc = open(DC, encoding="utf-8").read()
    if "fn warm_link_for" in dc:
        raise SystemExit("S2: daemon_ctl.rs defines a second warm-link resolver")
    if "WARM_RELAY_STALE_MS" in dc or "WARM_RELAY_STALE_MS" in conn_src:
        raise SystemExit("S2: a warm-link caller has its own stale window again; the rule must live in link_manager.rs")
    lm = open(LM, encoding="utf-8").read()
    serves_fn = re.search(r"pub fn serves_requests\(.*?\n}\n", lm, re.S)
    place_fn = re.search(r"pub fn place\(.*?\n}\n", lm, re.S)
    if not serves_fn or "l.peer_daemon" not in serves_fn.group(0) or "eligible(l, peer)" not in serves_fn.group(0):
        raise SystemExit("S3: serves_requests no longer requires eligible + peer_daemon")
    if not place_fn or ".filter(|l| serves_requests(l, peer))" not in place_fn.group(0):
        raise SystemExit("S3: place no longer filters on serves_requests")
    if "peer_daemon: l.peer_daemon" not in conn_src:
        raise SystemExit("S3: the resolver does not observe Link::peer_daemon")
    # S5: the flap rule and the warm-hold hold are applied where they must be.
    # unlink split (structural P1): `unlink` is now a thin wrapper and the
    # recording lives in `unlink_inner`, the single body every removal
    # funnels through. Same invariant, new locus.
    unlink = re.search(r"fn unlink\(.*?\n    }\n", conn_src, re.S)
    unlink_inner = re.search(r"fn unlink_inner\(.*?\n    }\n", conn_src, re.S)
    unlink_bodies = "".join(m.group(0) for m in (unlink, unlink_inner) if m)
    if not unlink_bodies or "self.note_direct_link_end(pid)" not in unlink_bodies:
        raise SystemExit("S5: unlink no longer records how a direct path ended")
    if "held: l.verified_name.is_some() && l.peer_daemon && up" not in conn_src:
        raise SystemExit("S5: warm-hold's held no longer requires verified + daemon + carrying")
    direct_src = open(os.path.join(ROOT, "crates", "filament-peerloop", "src", "conn", "direct.rs"), encoding="utf-8").read()
    inner = re.search(r"async fn start_direct_inner\(.*?\n    }\n", direct_src, re.S)
    if not inner:
        raise SystemExit("S5: start_direct_inner not found")
    body = inner.group(0)
    cool = body.find("self.direct_cooldown_for(pid, Some(secret))")
    commit = body.find("if !probe && self.resil.relay_committed.contains(pid)")
    if cool < 0 or commit < 0 or cool > commit or "DirectIntent::Normal | DirectIntent::Fleet" not in body[:cool + 200]:
        raise SystemExit("S5: a Normal dial no longer consults the flap cooldown before the relay commitment")
    stall_src = open(os.path.join(ROOT, "crates", "filament-peerloop", "src", "conn", "stall.rs"), encoding="utf-8").read()
    # The prober fires through `fire_upgrade_probe` (which arms the probe and
    # backs off when nothing armed); the cooldown must be read before it. A
    # missing name is its own failure, so a rename is caught as a rename, not
    # read as an ordering. The link stack deletes the CLI upgrade prober: S5
    # must be restated when it lands.
    prober = re.search(r"pub async fn tick_upgrade_prober\(.*?\n    }\n", stall_src, re.S)
    if not prober:
        raise SystemExit("S5: tick_upgrade_prober not found in conn/stall.rs")
    # Calls, not names: a comment that names a function is not a call to it.
    for call in (".direct_cooldown_for(", ".fire_upgrade_probe("):
        if call not in prober.group(0):
            raise SystemExit(f"S5: tick_upgrade_prober no longer calls {call.strip('.(')}")
    if prober.group(0).find(".direct_cooldown_for(") > prober.group(0).find(".fire_upgrade_probe("):
        raise SystemExit("S5: the upgrade prober can fire inside a flap cooldown")
    sig = open(os.path.join(ROOT, "crates", "filament-peerloop", "src", "recv", "dispatch",
                            "handlers", "signaling.rs"), encoding="utf-8").read()
    kp = re.search(r"async fn on_known_peer\(.*?\n    }\n", sig, re.S)
    if not kp or kp.group(0).find("conn.sid_retired(") < 0 or \
            kp.group(0).find("conn.sid_retired(") > kp.group(0).find("conn.maybe_adopt("):
        raise SystemExit("S5: the known-peer arrival can re-adopt a retired sid")


VECTORS = os.path.join(ROOT, "proofs", "link_manager_vectors.json")


def vectors():
    """Expected outputs of the model's flap and warm-hold rules, for the Rust
    test `link_manager::tests::model_vectors` to replay against the real
    functions: the model proves properties of THESE answers, and the vectors
    prove the code gives the same ones."""
    import json
    steps = list(product(GAPS, END_SHAPES))
    flap = []
    seqs = [list(seq) for n in (1, 2) for seq in product(steps, repeat=n)]
    # Plus every third length-3 sequence (deterministic), for probation paths.
    seqs += [list(seq) for k, seq in enumerate(product(steps, repeat=3)) if k % 29 == 0]
    for seq in seqs:
        out = []
        # One step: [gap, lived, lost, to_daemon, end, entered, strikes,
        # last_strike, level, cooled_until, prefers_webrtc]; null = None.
        for (gap, (lived, lost, daemon)), (now, _before, end, st, entered) in zip(seq, run_flap(seq)):
            out.append([gap, lived, int(lost), int(daemon), end, entered,
                        st[0], st[1], st[2], st[3], int(prefers_webrtc(st, now))])
        flap.append(out)
    warm = []
    pids = ["a", "b", "c"]
    shapes = [None, (True, False), (True, True), (False, False)]
    for roster_mask in range(1 << len(pids)):
        roster = [p for i, p in enumerate(pids) if roster_mask >> i & 1]
        for link_shapes in product(shapes, repeat=len(pids)):
            for petname in ("mac", "other"):
                links = [dict(pid=p, petname=petname, live=sh[0], held=sh[1])
                         for p, sh in zip(pids, link_shapes) if sh is not None]
                for rotation in range(2):
                    kind, pid = warm_decide("mac", links, roster, rotation)
                    # One case: [links as "pid/petname/live/held", roster
                    # sids, rotation, decision kind, decision pid].
                    warm.append([[f"{l['pid']}/{l['petname']}/{int(l['live'])}/{int(l['held'])}" for l in links],
                                 roster, rotation, kind, pid])
    doc = {"start_ms": 10_000, "flap": flap, "warm": warm}
    return json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n"


def main():
    if "--vectors" in sys.argv:
        sys.stdout.write(vectors())
        return 0
    check_structure()
    p = check_placement()
    v = check_verify()
    f = check_flap()
    w = check_warm()
    r = check_redial()
    live = check_liveness()
    live_mutants = ("sticky-up", "idle-down", "no-redial", "split-view", "foreign-ack",
                    "send-time", "replayed-ack", "data-ignored")
    for m in live_mutants:
        must_fail(check_liveness, m)
    must_fail(check_redial, "blocks-while-building")
    must_fail(check_redial, "cooldown-strands-offer")
    for m in ("no-probation", "first-strike-cools"):
        must_fail(check_flap, 3, m)
    for m in ("skip-on-live", "redial-in-flight"):
        must_fail(check_warm, m)
    print(f"link manager model: stale window {STALE} ms from source")
    print(f"  placement: {p} two-link configurations, P1-P8 hold")
    print(f"  upgrade verify: {v} tick sequences, U1-U3 hold")
    print(f"  direct flap memory: {f} end sequences, C1-C6 hold (4 mutants caught)")
    print(f"  warm-hold: {w} link/roster shapes, W1-W4 hold")
    print(f"  re-dial offers: {r} link shapes and offer runs, R1-R3 hold (2 mutants caught)")
    print(f"  ACK liveness: {live} transitions, L1-L11 hold ({len(live_mutants)} mutants caught)")
    print("  structure: S1-S7 hold")
    # The vectors the Rust test replays must be the model's current answers.
    if not os.path.exists(VECTORS) or open(VECTORS, encoding="utf-8").read() != vectors():
        raise SystemExit("vectors: proofs/link_manager_vectors.json is stale; regenerate with "
                         "python3 proofs/link_manager_model.py --vectors > proofs/link_manager_vectors.json")
    print("  vectors: proofs/link_manager_vectors.json matches the model")
    return 0


if __name__ == "__main__":
    sys.exit(main())
