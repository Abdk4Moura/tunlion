"""The rule book: the mesh as one state machine, the single source of truth.

Three consumers run it: the exhaustive check (`enumerate_graph`), the
simulator fuzzer (`serve`, JSON lines), and the real-mesh driver (`real.py`).
The oracle (`oracle.py`) compares what a consumer observes with what the model
predicts after every step.

A device's HISTORY is how it got where it is:
  fresh      no mesh yet
  code       joined by a spoken code: one of the owner's devices, no owner key
  group      joined with a group join key: a member, nothing more
  ownedkey   joined with an owned join key: one of the owner's devices, under
             the name the owner signed
  primary    holds an owner key (the first device after setup, or any owned
             device after `owner add`)
  delegated  joined by the legacy signed invitation file (`filament-invite:v2:`,
             `tunlion join <file>`), a flow only the PREVIOUS build has: a
             delegated pairing record (caps [transfer], an expiry). It is NOT a
             member and not one of the owner's devices: it keeps only its own
             grant (transfer), so a send works and an exec is refused as
             not-granted. The owner is offered exactly what the core's one rule
             offers for such a record (`owner_actions_for`: remove, plus
             unfreeze when frozen); rename and the rest are refused with a
             reason. It is a starting state: only a device on the previous
             build can reach it.
  revoked    removed by the owner

A device also has a build: `head` (the build under test) or `previous` (the
last release, or the parent commit). A fleet mid-upgrade has both; the rules
below do not depend on the build, which is the point: a member is a member to
every purpose whichever build answers.

Membership is ONE notion: a device is a member iff its history is code, group,
ownedkey or primary. Every purpose (L3 route, name, exec, send) asks it.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from itertools import product

FRESH, CODE, GROUP, OWNEDKEY, PRIMARY, REVOKED = "fresh", "code", "group", "ownedkey", "primary", "revoked"
DELEGATED = "delegated"
MEMBER = {CODE, GROUP, OWNEDKEY, PRIMARY}
HEAD, PREVIOUS = "head", "previous"
OWNER_DEVICE = {CODE, OWNEDKEY, PRIMARY}


@dataclass(frozen=True)
class Dev:
    hist: str = FRESH
    name: str = ""
    online: bool = True
    mode: str = "userspace"          # userspace | kernel-user | kernel-system
    version: str = "head"
    renames: int = 0
    reset_clean: bool = True         # config dir state after the last reset
    ghost: bool = False              # an earlier incarnation, reset and not removed, still holds this name
    inviter: str = ""                # a delegated device: the owner device whose invitation it claimed
    ghost_cred: bool = False         # reset while holding an owner credential: that credential stays live until the old device is removed
    ghost_name: str = ""             # the name the old device is listed by, and removed by
    prior: str = ""                  # a removed device: the history it had, which a viewer that has not heard still sees


@dataclass(frozen=True)
class State:
    devs: tuple                      # ((label, Dev), ...) sorted by label
    grants: frozenset = frozenset()  # (a, b): a may open a shell on b
    partition: frozenset = frozenset()  # labels cut off from the rest
    set_up: bool = False
    cut_creds: int = 0               # owner credentials cut by a removal (`owner list` counts them in its total)
    unheard: frozenset = frozenset() # (viewer, device, name): a rename the viewer has not heard; it shows `name` until the heal
    unheard_cut: frozenset = frozenset()  # (viewer, device): a removal the viewer has not heard; it counts the device a member until the heal

    def d(self, label) -> Dev:
        return dict(self.devs)[label]

    def with_dev(self, label, dev) -> "State":
        return replace(self, devs=tuple((l, dev if l == label else x) for l, x in self.devs))

    @property
    def labels(self):
        return [l for l, _ in self.devs]


def initial(labels, previous=()) -> State:
    """A mesh with nothing in it. `previous` lists the devices running the
    previous build (the starting state of an upgrade journey)."""
    return State(devs=tuple((l, Dev(version=PREVIOUS if l in previous else HEAD)) for l in sorted(labels)))


def is_member(s: State, l) -> bool:
    return s.d(l).hist in MEMBER


def online_member(s: State, l) -> bool:
    return is_member(s, l) and s.d(l).online


def primaries_online(s: State, but=None):
    return [l for l in s.labels if s.d(l).hist == PRIMARY and s.d(l).online and l != but]


def separated(s: State, a, b) -> bool:
    return (a in s.partition) != (b in s.partition)


def cut_off(s: State, viewer, signer) -> bool:
    """Whether `viewer` cannot hear a change `signer` signs now: a partition
    lies between them. It hears it with the heal (gossip on the healed links).
    Every signed change asks this: a rename, a removal."""
    return separated(s, viewer, signer)


def hist_seen(s: State, d) -> str:
    """The history a viewer that counts `d` sees: a removed device it has not
    heard of keeps the one it had (a group member stays one)."""
    return s.d(d).prior if s.d(d).hist == REVOKED and s.d(d).prior else s.d(d).hist


def counts(s: State, viewer, d) -> bool:
    """Whether `viewer` counts `d` a member: it is one, or it was removed by
    a signer `viewer` was cut off from and the heal has not come."""
    return is_member(s, d) or (viewer, d) in s.unheard_cut


def signer(s: State, but=None):
    """The owner-key device an owner action is signed on: the first online
    one by label, never `but` (a device is removed by another owner device).
    The person is at that device; the real driver signs there too
    (`real.LocalMesh.owner_of`). None when there is none."""
    return next((l for l in s.labels if l != but and s.d(l).hist == PRIMARY and s.d(l).online), None)


def shown_name(s: State, viewer, d) -> str:
    """The name `viewer` lists `d` by: the signed name it last heard (a rename
    it is cut off from reaches it with the heal), `-<key>` added when an
    earlier incarnation of `d` still holds the name."""
    for v, x, name in s.unheard:
        if (v, x) == (viewer, d):
            return name
    return s.d(d).name + (NAME_SUFFIX if s.d(d).ghost and d != viewer else "")


def told_of_removal(s: State, remover, d) -> bool:
    """Whether `d` hears of its removal by `remover` as it happens (over
    their live link), before s applies it. Otherwise it is told when it
    returns. Pure."""
    return s.d(d).online and not cut_off(s, d, remover)


# --------------------------------------------------------------------- rules
# Each rule: name -> (who-args generator, precondition, effect, invariants it can break)

class Refused(Exception):
    pass


def _need(cond, why):
    if not cond:
        raise Refused(why)


def r_setup(s, d):
    _need(not s.set_up, "a mesh already exists")
    _need(s.d(d).hist == FRESH, f"{d} is not fresh")
    return replace(s.with_dev(d, replace(s.d(d), hist=PRIMARY, name=host_name(d))), set_up=True)


def _joinable(s, d, how):
    _need(s.set_up, "no mesh yet")
    _need(s.d(d).hist == FRESH, f"{d} is not fresh")
    _need(s.d(d).online, f"{d} is offline")
    p = [x for x in primaries_online(s) if not separated(s, x, d)]
    _need(p, "no owner-key device is online and reachable to admit it")
    return p


def r_code_join(s, d):
    _joinable(s, d, "code")
    return s.with_dev(d, replace(s.d(d), hist=CODE, name=host_name(d)))


def r_group_join(s, d):
    _joinable(s, d, "group")
    return s.with_dev(d, replace(s.d(d), hist=GROUP, name=host_name(d)))


def r_owned_join(s, d):
    _joinable(s, d, "ownedkey")
    # The key's name is signed at creation; here it is the label.
    return s.with_dev(d, replace(s.d(d), hist=OWNEDKEY, name=host_name(d)))


def r_legacy_join(s, d):
    """The legacy invitation file: the owner's previous build makes it
    (`add --for device --via file`), the joiner's previous build claims it
    (`join <file>`). The new build has no such flow."""
    p = _joinable(s, d, "legacy")
    _need(s.d(d).version == PREVIOUS, f"{d} is not on the previous build, which alone joins by invitation file")
    _need([x for x in p if s.d(x).version == PREVIOUS], "no previous-build owner-key device to make the invitation")
    # The invitation is made on the owner device the person is at: the first
    # online owner-key device, as the real driver picks it (`owner_of`).
    inviter = signer(s)
    return s.with_dev(d, replace(s.d(d), hist=DELEGATED, name=host_name(d), inviter=inviter))


def r_upgrade(s, d):
    """The device's daemon is stopped and started again on the build under
    test, in place: same config directory, same key, same records."""
    _need(s.d(d).version == PREVIOUS, f"{d} is not on the previous build")
    _need(s.d(d).online, f"{d} is offline")
    return s.with_dev(d, replace(s.d(d), version=HEAD))


def r_owner_add(s, d):
    _need(s.d(d).hist in (CODE, OWNEDKEY), f"{d} is not one of the owner's devices without an owner key")
    _need(s.d(d).online, f"{d} is offline")
    return s.with_dev(d, replace(s.d(d), hist=PRIMARY))


def r_rename(s, d):
    # The product's one rule (owner_actions::refusal): a rename signs a name for
    # one of the owner's devices; a member through a group key is not one, so
    # it "cannot be renamed from here".
    _need(s.d(d).hist in OWNER_DEVICE, f"{d} is not one of the owner's devices")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    n = s.d(d).renames + 1
    # Signed on one owner device; a viewer cut off from it hears with the heal.
    by = signer(s)
    held = {(v, x) for v, x, _ in s.unheard}
    late = frozenset((v, d, shown_name(s, v, d)) for v in s.labels
                     if v != d and cut_off(s, v, by) and (v, d) not in held)
    return replace(s.with_dev(d, replace(s.d(d), name=f"{host_name(d)}-r{n}", renames=n, ghost=False)),
                   unheard=s.unheard | late)


def _forget(s, d):
    """Names `d` has not heard and names not heard of `d`: gone with `d`'s record."""
    return frozenset(u for u in s.unheard if d not in u[:2])


def r_remove(s, d):
    _need(is_member(s, d) or s.d(d).hist == DELEGATED, f"{d} is not a member")
    by = signer(s, but=d)
    _need(by, "removing needs another online owner-key device")
    # A device cut off from the signer still counts `d` a member, and honours
    # its grants, until the heal (then `heal` drops them).
    late = frozenset((v, d) for v in s.labels if cut_off(s, v, by) and is_member(s, v))
    g = s.grants if late else frozenset(x for x in s.grants if d not in x)
    cut = s.cut_creds + (1 if s.d(d).hist == PRIMARY else 0)    # the credential held on the device is cut with it
    return replace(s.with_dev(d, replace(s.d(d), hist=REVOKED, prior=s.d(d).hist)), grants=g, cut_creds=cut, unheard=_forget(s, d),
                   unheard_cut=s.unheard_cut | late)


def r_grant(s, a, b):
    _need(a != b and is_member(s, a) and is_member(s, b), "both must be members")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    _need((a, b) not in s.grants, "already granted")
    return replace(s, grants=s.grants | {(a, b)})


def r_revoke(s, a, b):
    _need((a, b) in s.grants, "no such grant")
    _need(is_member(s, a) and is_member(s, b), "a grant of a removed device is no longer the owner's to revoke")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    return replace(s, grants=s.grants - {(a, b)})


def r_restart(s, d):
    _need(s.d(d).online, f"{d} is offline")
    return s


def r_offline(s, d):
    _need(s.d(d).online, f"{d} is already offline")
    return s.with_dev(d, replace(s.d(d), online=False))


def r_online(s, d):
    _need(not s.d(d).online, f"{d} is already online")
    return s.with_dev(d, replace(s.d(d), online=True))


def r_partition(s, d):
    _need(not s.partition, "already partitioned")
    _need(len(s.labels) >= 2, "needs two devices")
    return replace(s, partition=frozenset({d}))


def r_heal(s):
    _need(s.partition, "not partitioned")
    # Everyone hears what was signed while cut off: names, and removals (whose
    # grants end with them).
    g = frozenset(x for x in s.grants if not any(s.d(l).hist == REVOKED for l in x))
    return replace(s, partition=frozenset(), unheard=frozenset(), unheard_cut=frozenset(), grants=g)


def r_reset_device(s, d):
    # Only a device that held a signed name leaves it behind; a group-key member
    # called itself whatever it liked and no owner signed one.
    _need(s.d(d).hist != FRESH, f"{d} has nothing to reset")
    sole = s.d(d).hist == PRIMARY and not [x for x in s.labels if x != d and s.d(x).hist == PRIMARY]
    _need(not sole, "resetting the only owner-key device ends the mesh")
    g = frozenset(x for x in s.grants if d not in x)
    was = s.d(d)
    return replace(s.with_dev(d, replace(was, hist=FRESH, name="", prior="", reset_clean=True, renames=0, ghost=was.hist != GROUP,
                                         ghost_cred=was.hist == PRIMARY, ghost_name=was.name if was.hist == PRIMARY else "")), grants=g,
                   unheard=_forget(s, d), unheard_cut=frozenset(u for u in s.unheard_cut if d not in u))


def r_remove_ghost(s, d):
    # The owner removes the OLD device a reset left behind (listed under the name
    # it had): its credential, live until now, is cut with it.
    _need(s.d(d).ghost_cred, f"{d} left no owner credential behind")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    cut = s.cut_creds + 1
    return replace(s.with_dev(d, replace(s.d(d), ghost_cred=False, ghost_name="")), cut_creds=cut)


def _probe(s, a, b):
    _need(a != b, "a device does not probe itself")
    return s


RULES = {
    "setup": (("d",), r_setup),
    "code_join": (("d",), r_code_join),
    "group_join": (("d",), r_group_join),
    "owned_join": (("d",), r_owned_join),
    "legacy_join": (("d",), r_legacy_join),
    "upgrade": (("d",), r_upgrade),
    "owner_add": (("d",), r_owner_add),
    "rename": (("d",), r_rename),
    "remove": (("d",), r_remove),
    "remove_ghost": (("d",), r_remove_ghost),
    "grant": (("a", "b"), r_grant),
    "revoke": (("a", "b"), r_revoke),
    "restart": (("d",), r_restart),
    "offline": (("d",), r_offline),
    "online": (("d",), r_online),
    "partition": (("d",), r_partition),
    "heal": ((), r_heal),
    "reset_device": (("d",), r_reset_device),
    "exec": (("a", "b"), _probe),
    "send": (("a", "b"), _probe),
    "ping_ip": (("a", "b"), _probe),
    "ping_name": (("a", "b"), _probe),
}


def apply(s: State, name: str, args: dict) -> State:
    params, fn = RULES[name]
    return fn(s, *[args[p] for p in params])


def enabled(s: State):
    """Every (name, args) whose precondition holds, in a stable order."""
    out = []
    for name, (params, fn) in RULES.items():
        for combo in product(s.labels, repeat=len(params)):
            try:
                fn(s, *combo)
            except Refused:
                continue
            out.append((name, dict(zip(params, combo))))
    return out


# ------------------------------------------------------- login accounts
def login_account(daemon, daemon_is_root, lent, covers, owner_device, requested=None):
    """Which local account a shell opens as, and if not, which lock refused.

    Lock 1 is the machine's lend set (only a root daemon can switch; a daemon
    that is not root lends only itself; root is lent only by name). Lock 2 is
    the owner's grants: `covers` is one entry per live matching shell grant,
    each None (names none: the default account only), "*" (any lent account
    but root, for an owner's own device) or a list of names. Returns
    ("ok", account) or ("not-lent" | "not-covered" | "not-a-name", account).
    Mirrors crates/filament-peerloop/src/login_account.rs::resolve."""
    machine = [daemon] if (not daemon_is_root or not lent) else list(lent)
    if daemon_is_root:
        default = next((a for a in machine if a != "root"), machine[0])
    else:
        default = daemon
    account = default if requested is None else requested
    if not account or account.startswith("-") or any(c in account for c in "/ \t\n\0"):
        return ("not-a-name", account)
    if account not in machine:
        return ("not-lent", account)

    def covered(c):
        if c is None:
            return account == default
        if c == "*":
            return owner_device and account != "root"
        return account in c

    if not (any(covered(c) for c in covers) if covers else covered(None)):
        return ("not-covered", account)
    return ("ok", account)


# Canonical outcome strings for `exec`, `send` and every probe. A consumer
# maps its own refusal type onto exactly these (production `Refusal::Code`:
# NotGranted -> "not-granted", Revoked/CertRevoked -> "revoked", an unknown or
# non-member peer -> "not-member", no live link -> "offline"). "ok" is the only
# success. A refusal is never silent: an outcome outside this set is a
# divergence of its own.
OUTCOMES = ("ok", "not-granted", "not-member", "offline", "revoked")
LINK_VERDICTS = ("up", "suspect", "down", "none")

# ------------------------------------------------------------- predictions
def host_name(label: str) -> str:
    """What a device of this label is called: never the bare label, since `b`
    is the mesh's own search label and a device named so is not served."""
    return f"dev-{label}"


NAME_SUFFIX = "-<key>"     # four hex digits of the device's key


def expect(s: State) -> dict:
    """What every consumer must observe in state `s`. Each key is the
    invariant it checks; a consumer omits keys it cannot observe."""
    ls = s.labels
    # Listed as a member by some device: a member, or a removed device a
    # device cut off from the removal still counts.
    members = [l for l in ls if is_member(s, l) or any(x == l and s.d(v).online for v, x in s.unheard_cut)]
    # The viewers: online devices that count themselves members.
    on = [l for l in ls if s.d(l).online and counts(s, l, l)]
    l3, dns, links, execs, sends = {}, {}, {}, {}, {}
    for a in ls:
        for b in ls:
            if a == b:
                continue
            k = f"{a}>{b}"
            # A device that joined with a group key is a member, nothing more:
            # no L3 reach, no name, until a grant gives it some (F54: the
            # product's answer, found by the group_join journey).
            # Each end dials only a device it counts a member.
            agree = counts(s, a, b) and counts(s, b, a)
            group = GROUP in (hist_seen(s, a), hist_seen(s, b))
            reach = a in on and b in on and agree and not separated(s, a, b) and not group
            l3[k] = reach
            # A name is not reach: a member's signed name keeps resolving
            # while a partition cuts the link (the responder serves each
            # remembered device that is still a member, names_svc merge_known),
            # so dns ignores the partition; L3 does not.
            dns[k] = a in on and b in on and counts(s, a, b) and not group
            links[k] = "up" if reach else "down"
            execs[k] = _why(s, a, b, need_grant=True)
            sends[k] = _why(s, a, b, need_grant=False)
    # A name is one device's: a reset device's earlier self is still a member
    # (offline) under the name, so its replacement is listed `name-<key>` by the others.
    # A group-key member's name is whatever it calls itself, no owner signed one.
    names = {a: {b: shown_name(s, a, b) for b in ls if counts(s, a, b) and hist_seen(s, b) != GROUP} for a in on}
    # ONE membership: every purpose asks the engine and gets the answer the
    # others get. A member is listed by every member's `devices`, is never met
    # with "a device of another owner" and never has its l3-announce ignored as
    # "not a member". (Two answers in one daemon is the fleet bug of F-fleet.)
    listing, notice, ignored = {}, {}, {}
    for a in on:
        for b in ls:
            if a == b:
                continue
            listing[f"{a}>{b}"] = counts(s, a, b)
            if b in on:
                notice[f"{a}>{b}"] = False
                ignored[f"{a}>{b}"] = False
    # What the owner is offered for a device the mesh does not count: only what
    # the core's one rule offers for a legacy record (remove; unfreeze when frozen).
    owner_actions = {b: ["remove"] for b in ls if s.d(b).hist == DELEGATED}
    # `owner list` on an owner-key device: `credentials: N/M live`. The phrase,
    # each owner-key device and each reset owner device not yet removed are live;
    # each credential a removal cut counts in the total. Unobservable while a
    # partition or an offline member keeps a viewer from hearing the others.
    live = 1 + sum(1 for _, x in s.devs if x.hist == PRIMARY) + sum(1 for _, x in s.devs if x.ghost_cred)
    heard = not s.partition and all(s.d(l).online for l in members)
    creds = {a: f"{live}/{live + s.cut_creds}" for a in on if s.d(a).hist == PRIMARY} if heard else {}
    return {
        "creds": creds,
        "members": members,
        "owner_actions": owner_actions,
        "listing": listing, "notice": notice, "ignored": ignored,
        "l3": l3, "dns": dns, "links": links,
        "names": names,
        "exec": execs, "send": sends,
        "reset_empty": {l: True for l in ls if s.d(l).hist == FRESH},
        # A reset device that held an owner credential says it stays listed.
        "reset_says": {l: s.d(l).ghost_cred for l in ls if s.d(l).hist == FRESH},
        # A look (status, devices, id, ...) makes nothing on a fresh device.
        "looks_empty": {l: True for l in ls if s.d(l).hist == FRESH},
    }


def _why(s, a, b, need_grant):
    """The outcome of an action from a to b, with the real reason."""
    # A device is told it was removed (its own standing). A removed PEER is
    # known as removed only to a device of the mesh that cut it; one outside
    # the mesh holds no record of it, so it answers "not-member". A device cut
    # off from the removal has heard of neither until the heal (`counts`).
    if (s.d(a).hist == REVOKED and not counts(s, a, a)) or (s.d(b).hist == REVOKED and counts(s, a, a) and not counts(s, a, b)):
        return "revoked"
    if s.d(b).hist == REVOKED and not counts(s, a, b):
        return "not-member"
    # A delegated device holds its own grant toward the device that invited it
    # and nothing toward anyone else: to every other device it is no member.
    # `x` is held by `other` when `other` counts it a member.
    held = lambda x, other: counts(s, other, x) or (s.d(x).hist == DELEGATED and s.d(x).inviter == other)
    if not held(a, b) or not held(b, a):
        return "not-member"
    if not s.d(a).online:
        return "offline"
    if not s.d(b).online or separated(s, a, b):
        return "offline"
    if need_grant and (DELEGATED in (s.d(a).hist, s.d(b).hist) or (a, b) not in s.grants):
        return "not-granted"      # a delegated device holds transfer only: no exec either way
    return "ok"


# ------------------------------------------------------------ the full graph
def state_key(s: State):
    return (tuple(sorted((d.hist, d.online) for _, d in s.devs)), bool(s.partition), bool(s.grants))


def enumerate_graph(n: int, limit: int = 200000):
    """All (state-key, action-name) edges reachable with n devices, by BFS
    over concrete states deduplicated by `state_key` (devices are
    interchangeable, so one representative per key). This is M in
    "N of M transitions covered"."""
    labels = [chr(ord("a") + i) for i in range(n)]
    start = initial(labels)
    seen = {state_key(start): start}
    edges = set()
    todo = [start]
    while todo and len(seen) < limit:
        s = todo.pop()
        k = state_key(s)
        for name, args in enabled(s):
            edges.add((k, name))
            try:
                t = apply(s, name, args)
            except Refused:
                continue
            tk = state_key(t)
            if tk not in seen:
                seen[tk] = t
                todo.append(t)
    return seen, edges
