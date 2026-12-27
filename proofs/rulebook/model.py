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
last release, or the parent commit). A fleet mid-upgrade has both. Two devices
on different builds hold no link (owner decision, 2026-12-24: no backwards
compatibility, the owner's devices are migrated, not mixed): each refuses the
other at the link handshake with a version reason (`same_build`). Every other
rule does not depend on the build: a member is a member to every purpose
whichever build answers.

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
    # The names earlier incarnations still hold: each one reset while it was
    # neither a group-key member nor removed keeps the name it had then (its
    # signed name, a rename included) until the owner removes it.
    held: frozenset = frozenset()
    inviter: str = ""                # a delegated device: the owner device whose invitation it claimed
    was: str = ""                    # a removed device: the history it was removed from
    by: str = ""                     # a removed device: the owner-key device whose credential signed its removal
    # Of the earlier incarnations in `held`, the names of those reset while they
    # held an owner credential: that credential stays live until the owner
    # removes the old device (by that name).
    held_creds: frozenset = frozenset()
    reset_cred: bool = False         # the last reset was of a device whose store held an owner credential (its screen says it stays listed)

    @property
    def ghost(self) -> bool:
        """An earlier incarnation still holds a name."""
        return bool(self.held)


@dataclass(frozen=True)
class State:
    devs: tuple                      # ((label, Dev), ...) sorted by label
    grants: frozenset = frozenset()  # (a, b): a may open a shell on b
    partition: frozenset = frozenset()  # labels cut off from the rest
    set_up: bool = False
    # What each device's store has learned, (viewer, fact): a fact is a
    # device's enrolment (its label), its removal (("out", label)) or its
    # n-th signed name (("name", label, n)). Each reaches a viewer only by
    # gossip over a live link, so a device cut off while another joins, is
    # removed or renamed does not hear of it until a link carries it.
    knows: frozenset = frozenset()
    # Pairs that have had a live link, {a, b}: the names a responder serves
    # from memory are the names of devices it has had a verified link to
    # (names_svc `remember`, `merge_known`).
    met: frozenset = frozenset()
    cut_creds: int = 0               # owner credentials cut by a removal (`owner list` counts them in its total)
    # Fresh devices whose join was refused because they run another build than
    # the owner-key device that would admit them (`cross_join`): "version".
    cross_refused: frozenset = frozenset()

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


def same_build(s: State, a, b) -> bool:
    """Whether a and b run the same build, the one condition for a link
    between them beyond being online, members and not cut apart: a link
    between builds is refused at its handshake, with a version reason. Pure."""
    return s.d(a).version == s.d(b).version


def told_of_removal(s: State, remover, d) -> bool:
    """Whether `d` hears of its removal by `remover` as it happens (over
    their live link), before s applies it. Otherwise it is told when it
    returns. Pure."""
    return s.d(d).online and not separated(s, remover, d)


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
    # Its owner credential is a signed fact like any other: it reaches a
    # device by gossip (`cred_fact`).
    t = replace(s.with_dev(d, replace(s.d(d), hist=PRIMARY, name=host_name(d))), set_up=True)
    return replace(t, knows=t.knows | {(d, cred_fact(d))})


def key_holders(s: State, by):
    """The devices that hold a join key made on `by` and answer on its
    channel: `by`, and every online device enrolled with owner proof that the
    key's record reaches from it (not cut apart from it). A device across a
    partition never receives the record, so it cannot admit the key. Pure."""
    return [x for x in s.labels
            if x == by or (s.d(x).online and s.d(x).hist in OWNER_DEVICE and not separated(s, x, by))]


def _joinable(s, d, how):
    """A join is admitted by the device the person acts on (`signer`, where the
    driver runs `add` or makes the key) or, for a key, by a device that holds
    the key's record. Fuzz seed 1587: the key was made on a partitioned owner
    device, so only it held the record and answered on the key's channel; the
    rule book counted another owner device the joiner could reach, which
    never received the key, and expected the join to pass."""
    _need(s.set_up, "no mesh yet")
    _need(s.d(d).hist == FRESH, f"{d} is not fresh")
    _need(s.d(d).online, f"{d} is offline")
    p = [x for x in primaries_online(s) if not separated(s, x, d)]
    _need(p, "no owner-key device is online and reachable to admit it")
    by = signer(s)
    if how in ("group", "ownedkey"):
        _need([x for x in key_holders(s, by) if not separated(s, x, d)],
              "no device that holds the key is reachable to admit it (the key was made across a partition)")
    else:
        _need(not separated(s, by, d), "the owner-key device the person is at cannot reach it to admit it")
    _need(same_build(s, by, d), f"{d} runs another build than the owner-key device that admits it: its join is refused (cross_join)")
    return p


def r_code_join(s, d):
    _joinable(s, d, "code")
    return s.with_dev(d, replace(s.d(d), hist=CODE, name=host_name(d)))


def r_group_join(s, d):
    _joinable(s, d, "group")
    return s.with_dev(d, replace(s.d(d), hist=GROUP, name=host_name(d)))


def r_owned_join(s, d):
    _joinable(s, d, "ownedkey")
    # The key's name is signed at creation; here it is the label. ONE NAME
    # RULE: while a reset device's earlier self holds it, the new device is
    # listed under the suffixed name, as a code join is (ghost stays set).
    return s.with_dev(d, replace(s.d(d), hist=OWNEDKEY, name=host_name(d)))


def r_cross_join(s, d):
    """A spoken-code join of a fresh device on another build than the
    owner-key device that admits it: the ceremony's link is refused at its
    handshake, the owner's `add` ends with the version refusal, and the device
    stays fresh (owner decision 2026-12-24: two builds hold no link)."""
    _need(s.set_up, "no mesh yet")
    _need(s.d(d).hist == FRESH, f"{d} is not fresh")
    _need(s.d(d).online, f"{d} is offline")
    by = signer(s)
    _need(by is not None and not separated(s, by, d), "no owner-key device is online and reachable to admit it")
    _need(not same_build(s, by, d), f"{d} runs the build of the owner-key device: its join is not refused")
    return replace(s, cross_refused=s.cross_refused | {d})


def r_legacy_join(s, d):
    """The legacy invitation file: the owner's previous build makes it
    (`add --for device --via file`), the joiner's previous build claims it
    (`join <file>`). The new build has no such flow."""
    p = _joinable(s, d, "legacy")
    _need(s.d(d).version == PREVIOUS, f"{d} is not on the previous build, which alone joins by invitation file")
    _need([x for x in p if s.d(x).version == PREVIOUS], "no previous-build owner-key device to make the invitation")
    # The invitation is made on the owner device the person is at: the first
    # online owner-key device, as the real driver picks it (`owner_of`).
    inviter = next(x for x in s.labels if s.d(x).hist == PRIMARY and s.d(x).online)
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
    t = s.with_dev(d, replace(s.d(d), hist=PRIMARY))
    return replace(t, knows=t.knows | {(d, cred_fact(d))})


def signer(s: State):
    """The owner-key device an owner action is signed on: the first online one
    (the real driver acts from it). None when there is none. Pure."""
    return next((x for x in s.labels if s.d(x).hist == PRIMARY and s.d(x).online), None)


def r_rename(s, d):
    # The product's one rule (owner_actions::refusal): a rename signs a name for
    # one of the owner's devices; a member through a group key is not one, so
    # it "cannot be renamed from here".
    _need(s.d(d).hist in OWNER_DEVICE, f"{d} is not one of the owner's devices")
    by = signer(s)
    _need(by, "no owner-key device is online to sign it")
    n = s.d(d).renames + 1
    # The signed name is the signer's own until a live link carries it (spread).
    t = s.with_dev(d, replace(s.d(d), name=f"{host_name(d)}-r{n}", renames=n))
    return replace(t, knows=t.knows | {(by, ("name", d, n))})


def remover(s: State, d):
    """The owner-key device that removes d: the first online one other than d
    (the real driver removes from it). None when there is none. Pure."""
    return next((x for x in s.labels if x != d and s.d(x).hist == PRIMARY and s.d(x).online), None)


def r_remove(s, d):
    _need(is_member(s, d) or s.d(d).hist == DELEGATED, f"{d} is not a member")
    by = remover(s, d)
    _need(by, "removing needs another online owner-key device")
    # Its grants stay in the stores: a device that has not heard of the removal
    # still honours them; one that has refuses the removed device first (_why).
    g = s.grants
    # The credential held on the device is cut with it.
    cut = s.cut_creds + (1 if s.d(d).hist == PRIMARY else 0)
    # The removal is the remover's own until a live link carries it (spread).
    return replace(s.with_dev(d, replace(s.d(d), hist=REVOKED, was=s.d(d).hist, by=by)), grants=g, cut_creds=cut,
                   knows=s.knows | {(by, ("out", d))})


def r_grant(s, a, b):
    _need(a != b and is_member(s, a) and is_member(s, b), "both must be members")
    # The grant is made on b, which must itself count a a member: a device
    # whose store never heard of a (cut off while a joined) refuses it, "is
    # neither a member of your mesh nor paired with this device" (fuzz user
    # seed 1159: c, cut off before b joined, granting b).
    _need(counts(s, b, a), "the device granting does not count the grantee a member")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    _need((a, b) not in s.grants, "already granted")
    return replace(s, grants=s.grants | {(a, b)})


def r_revoke(s, a, b):
    _need((a, b) in s.grants, "no such grant")
    _need(is_member(s, a) and is_member(s, b), "a removed device's grant is not the owner's to revoke")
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
    return replace(s, partition=frozenset())


def r_reset_device(s, d):
    # Only a device that held a signed name leaves it behind; a group-key member
    # called itself whatever it liked and no owner signed one.
    _need(s.d(d).hist != FRESH, f"{d} has nothing to reset")
    sole = s.d(d).hist == PRIMARY and not [x for x in s.labels if x != d and s.d(x).hist == PRIMARY]
    _need(not sole, "resetting the only owner-key device ends the mesh")
    g = frozenset(x for x in s.grants if d not in x)
    knows = frozenset((v, f) for v, f in s.knows if v != d and not concerns(f, d))
    met = frozenset(p for p in s.met if d not in p)
    was = s.d(d)
    keeps = was.hist not in (GROUP, REVOKED)
    # The credential the mesh still lists: one held by an owner-key device. A
    # removal cut it, heard or not.
    cred = was.hist == PRIMARY
    return replace(s.with_dev(d, replace(was, hist=FRESH, name="", reset_clean=True, renames=0,
                                         held=was.held | ({was.name} if keeps else set()),
                                         held_creds=was.held_creds | ({was.name} if cred else set()),
                                         reset_cred=holds_credential_here(s, d))),
                   grants=g, knows=knows, met=met)


def holds_credential_here(s: State, d) -> bool:
    """Whether d's own store says d holds a live owner credential: it is an
    owner-key device, or it was one and has not heard of its removal (the
    removal reaches it over a live link, `told_of_removal`; until then its
    store is the one it held before). What a reset says on d's screen, which
    is made from d's config dir alone. Pure."""
    x = s.d(d)
    return x.hist == PRIMARY or (x.hist == REVOKED and x.was == PRIMARY and not knows_own_removal(s, d))


def r_remove_ghost(s, d):
    """The owner removes an OLD device a reset left behind, by the name it is
    listed under: one that held an owner credential (live until now, cut with
    it). Its name is freed with it."""
    _need(s.d(d).held_creds, f"{d} left no owner credential behind")
    _need(primaries_online(s), "no owner-key device is online to sign it")
    old = min(s.d(d).held_creds)
    x = s.d(d)
    return replace(s.with_dev(d, replace(x, held=x.held - {old}, held_creds=x.held_creds - {old})), cut_creds=s.cut_creds + 1)


def _probe(s, a, b):
    _need(a != b, "a device does not probe itself")
    return s


RULES = {
    "setup": (("d",), r_setup),
    "code_join": (("d",), r_code_join),
    "group_join": (("d",), r_group_join),
    "owned_join": (("d",), r_owned_join),
    "legacy_join": (("d",), r_legacy_join),
    "cross_join": (("d",), r_cross_join),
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
    return spread(fn(s, *[args[p] for p in params]))


def linked(s: State, a, b) -> bool:
    """Whether a and b hold a live link: both online members, not cut apart."""
    return a != b and online_member(s, a) and online_member(s, b) and not separated(s, a, b) and same_build(s, a, b)


def joined_as(s: State, d) -> str:
    """How d joined: its history, or for a removed device the one it was
    removed from (a group member that has not heard of its removal is still
    one). Pure."""
    x = s.d(d)
    return x.was if x.hist == REVOKED and x.was else x.hist


def cred_fact(x):
    """The fact that x holds an owner credential (its `cred_add`). Pure."""
    return ("cred", x)


def takes_notice(s: State, gone, knows) -> bool:
    """Whether a removed device takes the refusal that tells it of its removal
    (`access_store::cut_notice_takes`): only when it already holds the owner
    credential that signed the removal. The notice adds no credential: a
    carrier can leave out a credential's later removal, which voids every cut
    it signed, and nothing in the notice proves it did not. Pure."""
    return (gone, cred_fact(s.d(gone).by)) in knows


def concerns(fact, d) -> bool:
    """Whether a fact is about device d: its enrolment, removal or a name. Pure."""
    return fact == d or (isinstance(fact, tuple) and fact[1] == d)


def name_seen(s: State, v, b) -> str:
    """The name of b that v's store holds: the latest signed name that has
    reached it, else the name b joined under. Pure."""
    n = max((f[2] for w, f in s.knows if w == v and isinstance(f, tuple) and f[0] == "name" and f[1] == b), default=0)
    if n == s.d(b).renames:
        return s.d(b).name
    return host_name(b) if n == 0 else f"{host_name(b)}-r{n}"


def knows_of(s: State, v, fact) -> bool:
    return (v, fact) in s.knows


def knows_own_removal(s: State, v) -> bool:
    """v was removed and has heard of it: no longer a viewer, lists nothing."""
    return s.d(v).hist == REVOKED and knows_of(s, v, ("out", v))


def believes_member(s: State, v) -> bool:
    """v counts itself a member: it is one, or it was removed and has not
    heard of it yet (its store has no removal of it). Pure."""
    return s.d(v).hist in MEMBER or (s.d(v).hist == REVOKED and not knows_own_removal(s, v))


def counts(s: State, v, x) -> bool:
    """v's store holds x's enrolment and no removal of it: v counts x a member
    (the gate's answer, whatever the listing shows). Pure."""
    return s.d(x).hist in MEMBER | {REVOKED} and knows_of(s, v, x) and not knows_of(s, v, ("out", x))


def removals_heard(s: State) -> list:
    """The removed devices whose removal some online device's store holds
    (the removed device itself included, once told): what the running stores
    say. A removal only a cut-off or offline device holds is in none. Pure."""
    viewers = [v for v in s.labels if s.d(v).online]
    return sorted(d for d in s.labels if s.d(d).hist == REVOKED and any(knows_of(s, v, ("out", d)) for v in viewers))


def heard_alike(s: State) -> bool:
    """Every online device that counts itself a member holds the same facts:
    no signed change made across a partition is still unheard. Pure."""
    seen = [frozenset(f for w, f in s.knows if w == v) for v in s.labels if s.d(v).online and believes_member(s, v)]
    return len(set(seen)) <= 1


def lists(s: State, v, x) -> bool:
    """v's store holds x's enrolment and no removal of it. A member through a
    group key lists one of the owner's devices only once it has had a link to
    it (its fleet record; the owner's devices are not shown to a key member
    from the store, cli device_names::enrolled_members_here). Pure."""
    if joined_as(s, v) == GROUP and joined_as(s, x) in OWNER_DEVICE and frozenset((v, x)) not in s.met:
        return False
    return counts(s, v, x)


def spread(s: State) -> State:
    """What the live links carry after a step: the access store's gossip.
    Each member knows its own enrolment. Two online devices not cut apart,
    each counting itself a member, hold a link unless one knows the other is
    removed; over it they pool every fact their stores hold (enrolments and
    removals alike), until nothing more spreads. A device that knows another
    is removed refuses its link and tells it so (a refusal is not silence).
    Every linked pair of members has met. A device with no live link (offline,
    or cut off by a partition) keeps what it knew. Pure."""
    knows = set(s.knows) | {(l, l) for l in s.labels if is_member(s, l)}
    met = set(s.met)
    for a in s.labels:
        for b in s.labels:
            if linked(s, a, b):
                met.add(frozenset((a, b)))
    near = lambda a, b: (a != b and s.d(a).online and s.d(b).online and not separated(s, a, b) and same_build(s, a, b)
                         and s.d(a).hist in MEMBER | {REVOKED} and s.d(b).hist in MEMBER | {REVOKED})
    grew = True
    while grew:
        grew = False
        for a in s.labels:
            for b in s.labels:
                if not near(a, b) or (b, ("out", b)) in knows or (a, ("out", a)) in knows:
                    continue
                if (a, ("out", b)) in knows or (b, ("out", a)) in knows:
                    # Refused, and told: the removed end hears of its removal.
                    for gone, teller in ((b, a), (a, b)):
                        if (teller, ("out", gone)) in knows and (gone, ("out", gone)) not in knows and takes_notice(s, gone, knows):
                            knows.add((gone, ("out", gone)))
                            grew = True
                    continue
                for v, x in list(knows):
                    if v == b and (a, x) not in knows:
                        knows.add((a, x))
                        grew = True
    return replace(s, knows=frozenset(knows), met=frozenset(met))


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
# non-member peer -> "not-member", no live link -> "offline", a peer of another
# build refused at the link handshake -> "version"). "ok" is the only success.
# A refusal is never silent: an outcome outside this set is a divergence of
# its own.
OUTCOMES = ("ok", "not-granted", "not-member", "offline", "revoked", "version")
LINK_VERDICTS = ("up", "suspect", "down", "none")

# ------------------------------------------------------------- predictions
def host_name(label: str) -> str:
    """What a device of this label is called: never the bare label, since `b`
    is the mesh's own search label and a device named so is not served."""
    return f"dev-{label}"


NAME_SUFFIX = "-<key>"     # four hex digits of the device's key

# A join is listed by every member within this many seconds of the step: the
# admission crosses the links that already exist, pushed when the store
# changes, not on the periodic gossip's rotation.
JOINS = ("code_join", "group_join", "owned_join")
JOIN_SETTLE_BOUND = 5.0


def expect(s: State) -> dict:
    """What every consumer must observe in state `s`. Each key is the
    invariant it checks; a consumer omits keys it cannot observe."""
    ls = s.labels
    members = [l for l in ls if is_member(s, l)]
    on = [l for l in members if s.d(l).online]
    # Devices that count themselves members and can be asked: a removed device
    # that has not heard of its removal still answers as one.
    viewers = [l for l in ls if s.d(l).online and believes_member(s, l)]
    l3, dns, links, execs, sends = {}, {}, {}, {}, {}
    for a in ls:
        for b in ls:
            if a == b:
                continue
            k = f"{a}>{b}"
            # A device that joined with a group key is a member, nothing more:
            # no L3 reach, no name, until a grant gives it some (F54: the
            # product's answer, found by the group_join journey).
            # Each end dials only a device its store counts a member: a removal
            # neither has heard of (made across a partition) leaves them linked.
            reach = (a in viewers and b in viewers and not separated(s, a, b) and same_build(s, a, b)
                     and counts(s, a, b) and counts(s, b, a)
                     and GROUP not in (joined_as(s, a), joined_as(s, b)))
            l3[k] = reach
            # A name is not reach: a member's signed name keeps resolving
            # while a partition cuts the link, because the responder serves
            # each remembered device that is still a member (names_svc
            # merge_known). Remembered means a verified link once named it: a
            # device that joined while the other was cut off has never been
            # linked to it, so neither serves the other's name until they meet.
            # A removed device serves no name once it has heard of its removal
            # (names_svc served_entries), and a viewer serves no name for a
            # device it has heard is removed.
            # Two builds hold no link, as a partition cuts one: a name keeps
            # resolving from memory between devices that have met.
            # A device that knows a is removed refuses a's link, so a reaches
            # it by no name, whatever a's memory holds; a, told by a notice it
            # cannot take (`takes_notice`), still counts itself a member.
            refused = not separated(s, a, b) and knows_of(s, b, ("out", a))
            dns[k] = (a in viewers and s.d(b).online and lists(s, a, b) and not refused
                      and GROUP not in (joined_as(s, a), joined_as(s, b))
                      and ((not separated(s, a, b) and same_build(s, a, b)) or frozenset((a, b)) in s.met))
            links[k] = "up" if reach else "down"
            execs[k] = _why(s, a, b, need_grant=True)
            sends[k] = _why(s, a, b, need_grant=False)
    # A name is one device's: a reset device's earlier self is still a member
    # (offline) under the name, so its replacement is listed `name-<key>` by the others.
    # A group-key member's name is whatever it calls itself, no owner signed one.
    named = [b for b in members if s.d(b).hist != GROUP]
    # Each viewer shows the signed name its own store holds (spread).
    names = {a: {b: (name_seen(s, a, b) if b != a else s.d(b).name) + (NAME_SUFFIX if s.d(b).name in s.d(b).held and b != a else "")
                 for b in named} for a in on}
    # ONE membership: every purpose asks the engine and gets the answer the
    # others get. A member is listed by every member's `devices`, is never met
    # with "a device of another owner" and never has its l3-announce ignored as
    # "not a member". (Two answers in one daemon is the fleet bug of F-fleet.)
    listing, notice, ignored = {}, {}, {}
    for a in viewers:
        for b in ls:
            if a == b:
                continue
            # Listed once its enrolment has reached a's store, and until its
            # removal has (gossip over a live link): a device cut off while b
            # joined, or while b was removed, does not hear of it yet.
            listing[f"{a}>{b}"] = lists(s, a, b)
            if a in on and b in on:
                notice[f"{a}>{b}"] = False
                ignored[f"{a}>{b}"] = False
    # A device that knows the owner removed it is not a viewer: its own
    # devices listing must be empty.
    empty_listing = {l: True for l in ls if s.d(l).online and knows_own_removal(s, l)}
    # What the owner is offered for a device the mesh does not count: only what
    # the core's one rule offers for a legacy record (remove; unfreeze when frozen).
    owner_actions = {b: ["remove"] for b in ls if s.d(b).hist == DELEGATED}
    # What the viewers' listings add up to, with every member itself: a
    # removed device still listed by a viewer that has not heard is counted.
    counted = sorted(set(members) | {b for k, v in listing.items() if v for b in [k.split(">")[1]]})
    # `owner list` on an owner-key device: `credentials: N/M live`. The phrase,
    # each owner-key device and each reset owner device not yet removed are live;
    # each credential a removal cut counts in the total. Unobservable while a
    # partition or an offline member keeps a viewer from hearing the others.
    live = 1 + sum(1 for _, x in s.devs if x.hist == PRIMARY) + sum(len(x.held_creds) for _, x in s.devs)
    heard = not s.partition and all(s.d(l).online for l in members)
    creds = {a: f"{live}/{live + s.cut_creds}" for a in on if s.d(a).hist == PRIMARY} if heard else {}
    return {
        "creds": creds,
        "members": counted,
        "owner_actions": owner_actions,
        "listing": listing, "empty_listing": empty_listing, "notice": notice, "ignored": ignored,
        "l3": l3, "dns": dns, "links": links,
        "names": names,
        "exec": execs, "send": sends,
        "reset_empty": {l: True for l in ls if s.d(l).hist == FRESH},
        # A join across builds is refused with the version reason (`cross_join`).
        "join": {l: "version" for l in s.cross_refused if s.d(l).hist == FRESH},
        # A reset device whose store held an owner credential says it stays
        # listed (holds_credential_here): its screen is made from its own store.
        "reset_says": {l: s.d(l).reset_cred for l in ls if s.d(l).hist == FRESH},
        # A look (status, devices, id, ...) makes nothing on a fresh device.
        "looks_empty": {l: True for l in ls if s.d(l).hist == FRESH},
    }


def _why(s, a, b, need_grant):
    """The outcome of an action from a to b, with the real reason."""
    # A device is told it was removed (its own standing). A removed PEER is
    # known as removed only to a device of the mesh whose store holds the
    # removal; one outside the mesh holds no record of it, so it answers
    # "not-member". A device that has not heard of a removal (made across a
    # partition) still counts the removed device, or itself, a member.
    if (s.d(a).hist == REVOKED and knows_of(s, a, ("out", a))) or (believes_member(s, a) and knows_of(s, a, ("out", b))):
        return "revoked"
    if s.d(b).hist == REVOKED and not believes_member(s, a):
        return "not-member"
    # A delegated device holds its own grant toward the device that invited it
    # and nothing toward anyone else: to every other device it is no member.
    # `x` is held by `other` when other's store counts it a member.
    # (A device outside the mesh's gossip, a delegated one, goes by membership.)
    counted = lambda other, x: counts(s, other, x) if believes_member(s, other) else is_member(s, x)
    held = lambda x, other: (believes_member(s, x) and counted(other, x)) or (s.d(x).hist == DELEGATED and s.d(x).inviter == other)
    # A reset device's name still names its earlier self, a member that is
    # gone: an action addressed to it finds no live link.
    if s.d(b).hist == FRESH and s.d(b).ghost and is_member(s, a):
        return "offline"
    # Two joined devices of different builds, online and not cut apart: the
    # link handshake refuses, with a version reason, before any other question.
    if (FRESH not in (s.d(a).hist, s.d(b).hist) and s.d(a).online and s.d(b).online
            and not separated(s, a, b) and not same_build(s, a, b)):
        return "version"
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


def link_keep(held):
    """Which of a device's links stays (crates/filament-peerloop/src/link_arbiter.rs::keep):
    Up first, then the best path class (lower rank), then the lowest channel
    binding. `held` is a list of (binding: bytes, rank: int, up: bool); None
    when empty."""
    if not held:
        return None
    return min(held, key=lambda h: (not h[2], h[1], h[0]))[0]


def link_keeper(ours, theirs):
    """The end that makes the keep decision: the lower device key
    (link_arbiter.rs::is_keeper)."""
    return ours < theirs
