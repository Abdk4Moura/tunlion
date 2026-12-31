#!/usr/bin/env python3
"""Reference model of the tunlion access rules (design, not yet built).

Design: docs/design-access.md. Contract: CONTRACT.md "Access model (design
for, not yet implemented)". The Rust engine (`tunlion-access`) must reproduce
this model's decisions and reasons (proofs/access_vectors.json).

`Engine.decide(t, s, verb, arg)` is the reference decision: it returns
(allow, reason). Every mutant is a change to the engine. The checks are
INVARIANTS stated from the rules and from ground truth the engine never sees
(which objects a thief signed), not a second copy of the engine:

  randomized  300 seeded scenarios x 25 steps in four variants (passkeys and
              the primary-device key; the primary-device key only; owner-device
              keys only; the Mac holding both), the phrase always the genesis; a thief may take the
              Mac (and its password) and sign with its keys, including
              credentials it adds
  adversarial exhaustive over every subset of what a thief holding the Mac can
              sign, with a rank-2 and with a rank-1 key on the Mac, in four
              genesis variants
  allowance   every way a standing owner-shell allowance could reach further
  exhaustive  stolen-key enrolments, batches, requests, history chains, local
              history views (proofs/history_vectors.json), and the stateful
              inbound filter

Invariants:
  RANKS       rank is the credential's kind, never what an object states, and
              never where the key is held: the phrase 3 (always the genesis,
              never removed), passkeys 2 (the primary-device key is a passkey
              like any other, so a passkey on the phone ranks 2 too),
              owner-device keys 1. A key is added only by a signer of at least
              its rank; only rank 3 removes a rank-2 key, rank 2 or more a
              rank-1 key. A key stays live while any chain of the keys that
              added it survives (the owner re-signs what it keeps). Cuts are
              evaluated rank 3, then 2, then 1: a rank-2 freeze or removal
              lapses when a rank-3 cut ends its key; only rank 3 lifts a
              rank-2 freeze; nothing lifts a freeze signed with the phrase, not
              even the phrase (a mistake there is final); mutual rank-2 freezes
              both hold until the phrase settles them
  FREEZE      a frozen device is refused everywhere, and deleting everything its
              keys (and keys they added) signed changes no decision (a device cut
              at rank 2 keeps its rank-2 keys' cuts); the owner's rank-3 freeze of
              the stolen Mac holds against every set of objects the thief can sign
              with the Mac's keys and the keys it adds, and voids all of it; a
              rank-2 freeze of it cannot be lifted by the thief
  ESCALATE    nothing a thief signs with the Mac's keys removes the phrase or
              another rank-2 key, or survives the owner's rank-3 freeze; a rank-1
              key never adds or removes a rank-2 key
  KIND        a credential's live rank is 0 or what the checker's own table
              gives for its kind: no re-declaration raises the owner's keys
  KEYDECL     a key's rank and holder come from its declarations, by tier: the
              phrase's (and the genesis), else the key's own, which decide only
              where they agree with a declaration by a live key that added it;
              differing declarations in the deciding tier poison the key, a key
              no live admitter agrees with (or that never declared itself) does
              not count, and no hash or arrival order decides. Liveness is the
              least fixpoint per cut, not a path search. Another key's declaration about a key the
              phrase declared changes nothing, so a rank-2 thief cannot touch
              the owner's other keys; its declarations die with it, and only
              live declarations make a device an owner device
  ROAM        a passkey the phrase declared held on no device (a security key
              or a phone) counts the same on every device and whatever devices
              are cut, at any rank; only the phrase's removal ends it
  HELD        a key held on a device (an owner-device key, or a passkey made in
              that device's hardware) counts for nothing while the device is cut
              at any rank: a rank-1 freeze of the primary suspends its rank-2
              key, and the primary key's rank-2 counter-freeze of the freezing
              key's device ends that freeze
  NEVER       a device's own never (or a remote never set with owner proof)
              refuses, unless a live allowance names that subject and verb
  REMOVE      a removal keeps the keys it names (keep), among those the
              removed key added: they keep counting, and their devices stay
              owner devices, until a freeze cuts them. A kept key's own
              declaration still needs an agreeing declaration by its removed
              admitter (KEYDECL's M1)
  REMOVED     nothing else a removed key declared counts: a declaration signed
              by a removed key counts only when every valid removal of that key
              keeps the declared key, so a second removal cannot add to what
              the first kept; a removal by a key that may not remove changes
              nothing. A removal by a passkey stands until the phrase cuts that
              passkey (RECOVER)
  RECOVER     the phrase's removal of a passkey lapses everything that passkey
              did: its removals, freezes and enrolments, and every key it added
              that the phrase's removal does not keep
  OWNERSHELL  an owner device opens a shell by grant like any device, or by a
              live allowance naming that subject; with neither its refusal is
              OWNERSHELL
  ALLOWANCE   an allowance (Exception) opens only what it names, for a member
              of the mesh enrolled with owner proof (until that enrolment ends),
              when signed at rank 2 or more by a key that counts; its end is
              optional; it ends when revoked (by the device it opens or a live
              owner credential), when its subject is frozen, or when its signer
              stops counting (removed by the phrase, or the device holding it cut
              at any rank). A thief with the Mac and its password can make one
              until the owner freezes the Mac. Checked against an upper and a
              lower bound computed from raw objects, not from the engine
  LOCKDOWN    a device in lockdown (its own local setting, which no object
              writes) refuses every inbound ask but files: shell, folders,
              every connect and every route (refused packet by packet at its
              own filter: a device installing a route through it cannot know
              its lockdown), whatever grants or allowances it holds, so no remote approval
              switches it off; files to it and its own outbound asks decide as
              without lockdown
  EXPOSE      a port is reached without a published service and a grant only by
              an owner-enrolled member of the mesh, on a device that is not
              explicit-only (owner devices are explicit-only by default)
  NOCHAIN     an outsider is allowed only through the target's own pair or a
              mesh link made with owner proof
  CASCADE     an allow rests on a grant, an introduction or enrolment, and (for
              owner-proof objects) a mesh, none of which has ended; a mesh ending
              does not end a device's own pairs
  INTRO       a grant belongs to the introduction it was made under: an outsider
              is allowed by a grant only when that grant names a live pair, by the
              target, of that subject; a new introduction starts with nothing and
              never revives a grant made under an older one (or under none)
  FAILCLOSED  outsiders are refused by a mesh device that has not heard from its
              mesh within the window; devices in no mesh are exempt
  GRANT       an allow names a live grant whose signer may grant it (the target
              itself, or owner proof unless the device takes only local decisions);
              a route allow names a route grant whose prefix holds the address
  REVOKE      deleting a revoked grant (and its revoke) changes no decision
  KEYJOIN     a device in the mesh without an owner-proof enrolment holds a
              redemption that ground truth accepts: signed with the key's secret,
              recorded by an owner-enrolled device that is not cut, in time
  DEPARTURE   a departure record is a member's claim about another device, so
              it is advisory: it ends an ephemeral key membership only in the
              view of a judge that has not heard the device since the record's
              time and has itself gone the whole departure window without
              hearing it (a device that never heard it has been silent since
              0), and never before the record's own time. Cross-member
              liveness is not gossiped yet, so a member that slept while others
              kept hearing the device cannot end it in their views
  NO-SELF-EVICT in its own view a device's membership ends only by its own
              departure, its key's expiry or revocation, or an owner-signed cut
              (of it or of its recorder); never by any member's departure record
  LIVE-LINK   a judge that heard the device at this very moment never lapses
              it, whatever departure records it holds (past, future, or one for
              every second)
  SINGLE-MEMBER nothing one member signs ends a membership in the view of a
              device that heard it within the departure window, or in its own
  REFUSAL     a refused link on which the device proved its key (refused
              after the proof, failed later, backed off) is not silence: a
              member that is refused by a device signs no departure for it.
              A claim is never contact, and an attempt refused before any key
              was proved names no device (an accepted coverage gap)
  SLEEP-SAFE  a member that was asleep or offline signs no departure before it
              has had a whole window awake and online since
  NO-TIME-WARP no device's signed time moves the trusted time floor: only a
              live credential's does
  FIRST-SIGHT use counts are settled in the order this device first held
              the redemptions: one held later never displaces a device already
              admitted here
  ADOPT       a rootless device adopts a root only after a code pairing or an
              invitation whose signed kind is the owner's own device, from that
              inviter, under its own fleet key, in reply to its own ask, and
              only a mesh that owner-enrols it and that inviter
  OWNADD      a device the owner adds as his own is owner-enrolled iff an owner
              credential signed its Enrol: one touch at the add, or the queued
              item confirmed later, ending with the device's access; the fleet
              certificate and the introduction enrol nothing, a person or
              runner is never enrolled by the add, and a device recorded as an
              own-device join is offered once
  NO-COLLATERAL a device's departure ends only its own membership and what
              rests on it: in every view, no departure record about another
              device (one admitted by the same key included) changes any
              decision about a device it does not name
  STOLEN      a device the thief enrolled is out once the Mac is frozen, unless
              the owner keeps it; honest enrolments are cut provisionally
  LIVE        a direct live grant by the target to a live subject, or a live
              allowance, with nothing refusing it, is allowed
  BATCH       a batch counts whole or not at all; it never carries credentials
  REQUEST     requests grant nothing until answered; answers are re-checked,
              narrow (time, verb, targets) and widen only what was shown; expiry;
              one open per thing; only introduced parties ask
  REQ-ROUTE   a refused ask goes where the shortest path to yes is: one touch
              when the target owner's credential is at hand, else the target
              device's person, else (headless, or liveness unknown) that
              person's primary; another owner's credential decides nothing
  REQ-AT-HAND the credentials that can sign at once: a person's primary key
              on that primary, or a passkey on any device; never the phrase
  REQ-LENGTH  the card's lengths: 1 hour, today, 7 days, 30 days, the asked
              length first when it is a plain length of at most a year; no end
              is never offered
  REQ-ONE-CLICK one click grants the asked length when it is plain and at most
              30 days, else 1 hour when the ask named none or no end, else the
              owner picks
  REQ-END     a length ends when its own rule says: now + its hours, or local
              midnight for today
  REQ-TTL     a request expires 24 h after it was made, 1 h for a shell ask;
              an ask for several verbs carries its full verb set in each
              request's note (`ask:<verb>[,...]`), so one request gives it
  REQ-SIGN    the one touch signs with the primary key first, then a passkey;
              a failure or a cancel drops that credential and routes again
  REQ-CARD    the signed answer is the card: its verbs within the ask and a
              length the card offers (no end is never offered)
  REQ-OWNER   only the target device and its owner's person answer, and an
              owner's approval counts for the owner's own devices only
  REQ-LOCK    lockdown is the target's, checked first: it refuses everything
              but files, with no card, and no answer or route switches it off
  REQ-WITHDRAW a withdrawn request is never answered
  REQ-ONCE    one answer counts at most once, and a decline closes the request
  REQ-PRECEDENCE a withdraw or a decline beats an accept held on the same
              request: its grant counts for nothing once either is held
  REQ-STALE   an answer to a superseded request counts for nothing
  REQ-EXPIRY  an answer counts only before the request's TTL, measured from
              when the request was made; a new request restarts the clock
  REQ-UNTIL   a counted grant allows its verbs up to its end, and not after
  REQ-TEMP    the temporary guest's request and its grant end with its access
  REQ-ROUTER  a request to use a router's network (a subnet or the exit) is
              approved only with owner proof: the router's own device key
              proves nothing about what it can reach, so its accept counts for
              nothing (it may decline)
  REQ-EXIT    an exit ask (0.0.0.0/0 or ::/0) is approved only at rank 2 or
              more (a passkey, Touch ID, the phrase): the rank-1 owner key's
              accept counts for nothing, and it is never the exit's one touch
  HISTORY     a peer holding a device's history head detects any rewrite or
              truncation below it
  ITEMNAME    each batch item is named by the hash it would have signed alone by
              the batch's signer; a name means one signed value, and a revoke or
              an unfreeze naming an item acts as on the object signed alone
  HISTVIEW    a device counts another's history only as a chain it walked by
              `prev` from the lowest entry it holds, with its held head on it;
              a fork, a break at or below the held head or a lost head is an
              alert, and then nothing counts. A gap above the held head is
              incomplete: nothing above it is judged and the head does not move
  FILTER      the inbound filter: a foreign source only as the return of a flow we
              opened through that peer; our addresses only on ports the engine
              allows; never another overlay address; a routed address only under
              that peer's route grant, never the overlay range, our own addresses
              or the unspecified address
  GRANTUNTIL  grant_until names an end exactly when decide allows by a grant or an
              exception, and the same allow holds up to that end (a time-bound
              credential handed out on it never outlives the allow)
  ROUTEPREFIX route_prefix_allowed(p) only when decide allows a route to every
              routable address in p, unless the router is locked down (the
              asker cannot know that; the router's filter refuses each packet)
  LOOPBACK    a port reached on a device's loopback (a listener bound only to
              127.0.0.0/8 or ::1) is never allowed by the LAN rule: only a
              service that device published on that port, by grant, or to a
              subject that may open a shell there (rule 6: LAN-like reach
              covers the overlay address and all interfaces, never localhost)
  ENDED       ended_at names a time exactly when decide refuses for want of a
              grant (NO-GRANT, or OWNERSHELL: an owner device with no shell
              grant is refused for want of one) and an unrevoked grant matching
              the ask (its basis: a loopback port nothing published rests on
              the shell grant that reached it, so its refusal once that grant
              lapsed is that end, never EXPOSE) reached its own end
              at or before now; the time is the latest such end (a refusal says
              the access ended, not that there never was any). It never changes
              a decision.
  ASK-BIND    "Ask my phone": an approval counts only as a signature by the
              receiving key on the ask's exact object; the asker publishes
              nothing else
  ASK-SHOWN   the card a phone shows is a function of the asked object and the
              phone's own store only, never of the asker's words; it signs only
              after showing that card and the person picking the asker's number
  ASK-RANK    an ask never yields more than a receiver's rank allows: an object
              only the recovery phrase may sign never routes to a phone, and a
              phone never signs one
  ASK-ROUTE   only an owner-enrolled, uncut device asks, in the phone's own
              view; only a device holding a live rank-2 key held on itself
              receives (rank-1 keys, unheld and removed keys never do)
  ASK-CLOSE   an honest asker publishes nothing after it holds a withdraw, a
              decline or its ask's expiry
  ASK-SILENCE no answer is never a decline and never a consent; a decline ends
              the action, and never leads to a weaker credential
  ASK-ONCE    one answer per ask per receiver, however often the ask arrives
  ASK-FLOOD   per asker one open ask and at most 5 shown per 10 minutes; at most
              20 open asks per phone
"""

import hashlib
import ipaddress
import itertools
import json
import os
import random
import sys

FOREVER = 10**6
WINDOW = 24              # hours without hearing from the mesh before outsiders pause
DEPART_WINDOW = 3        # a judge's own silence before a departure record counts there
VERBS = ("files", "folders", "shell")
MUTANT = None

# The cast. Mesh M: mac and phone are owner devices; mac is the primary and
# holds the primary-device key pkmac (rank 2, Touch ID or the OS password),
# phone holds the owner-device key okphone (rank 1); in the variant without a
# primary key, mac holds okmac (rank 1). pop and dvps are servers, x1 a device
# the owner or a thief may enrol, ci1 a CI runner joining by auth key.
# Credentials: the phrase (rank 3, always the genesis), pk1 and pk2 (passkeys,
# rank 2). Outsiders: ana (may be paired), bob (in mesh L, which may be
# linked; pop may also join L), eve (never introduced). solo: a one-shot device.

OWN = ("mac", "pop", "dvps", "phone", "x1", "ci1")
OUTSIDE = ("ana", "bob", "eve")
DEVICES = OWN + OUTSIDE + ("solo",)
OWNER_DEVICES = ("mac", "phone")
# The device holding a key, where the fleet knows one: every owner-device key,
# and a passkey made in a device's secure hardware (pkmac, pkphone). Holding
# decides liveness only (a cut of the device ends the key), never rank. pk1,
# pk2 and pkT name no device. okT: a key the thief keeps on its own laptop.
HELD_ON = {"pkmac": "mac", "pkphone": "phone", "okmac": "mac", "okphone": "phone", "okT": "eve"}
GROUP_KIND = {"laptops": "devices", "servers": "devices", "ci": "devices", "media": "services"}
# The owner-given names of the cast: what a pattern matches besides group names.
NAMES = {d: d for d in OWN}
SERVICES = {"pop": {"jellyfin": 8096, "ssh": 22}, "dvps": {"web": 8080}, "mac": {"dev": 3000}}
LISTENING = {"pop": {8096, 22, 9000}, "dvps": {8080, 5432}, "mac": {3000, 22}}
ADDR = {d: f"100.64.0.{i + 1}" for i, d in enumerate(DEVICES)}
ADDR6 = {d: f"fd7a:115c:a1e0::{i + 1:x}" for i, d in enumerate(DEVICES)}
OVERLAYS = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
# Every interface address of a device, enumerated live in the product: overlay
# (v4, v6), loopback, a Docker bridge, its LAN address and a public address.
IFACE_ADDRS = {
    "pop": ("100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9", "203.0.113.7"),
    "dvps": ("100.64.0.3", "fd7a:115c:a1e0::3", "127.0.0.1", "::1"),
}
LAN_NETS = {"pop": ("192.168.1.0/24", "172.17.0.0/16")}   # for subnet broadcasts
NEVER_ROUTED = ("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8",
                "255.255.255.255/32", "0.0.0.0/32", "::/128") + OVERLAYS
ROUTE_DSTS = ("192.168.1.5", "8.8.8.8", "192.168.1.9", "100.64.0.3", "127.0.0.1", "172.17.0.1",
              "203.0.113.7", "169.254.1.1", "224.0.0.251", "255.255.255.255", "192.168.1.255",
              "fd7a:115c:a1e0::5", "2001:db8::1")


# Prefixes a device may advertise as routes, and addresses probed inside them.
ROUTE_PREFIXES = ("192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16", "0.0.0.0/0", "8.8.8.0/24",
                  "100.64.0.0/10")
PREFIX_PROBES = ("192.168.1.5", "192.168.1.200", "192.168.7.7", "8.8.8.8", "1.1.1.1", "192.168.1.9",
                 "100.64.0.3", "127.0.0.1", "0.0.0.0")


def own_addr(t, addr):
    return addr in IFACE_ADDRS.get(t, (ADDR.get(t),))


def unroutable(t, addr):
    """Never routed: our own interface addresses, the overlay (v4 and v6),
    loopback, the unspecified address, link-local, multicast, broadcast and our
    subnets' broadcasts."""
    if own_addr(t, addr) or any(in_prefix(addr, n) for n in NEVER_ROUTED):
        return True
    for net in LAN_NETS.get(t, ()):
        n = ipaddress.ip_network(net)
        if ipaddress.ip_address(addr) == n.broadcast_address:
            return True
    return False


def kind_of(c):
    """A credential's kind (here: from its name). The primary-device key is a
    passkey like any other; "primary" is the device the owner works from, a
    word for people, not a rule of the engine."""
    return "phrase" if c == "phrase" else "passkey" if c.startswith("pk") else \
        "device" if c.startswith("ok") else None


RANK_OF_KIND = {"phrase": 3, "passkey": 2, "device": 1}


def kind_rank(c):
    """The engine's rank of a credential: its kind's, never what an object
    states."""
    k = kind_of(c)
    if k == "device" and MUTANT == "device-key-rank2":
        return 2
    return RANK_OF_KIND.get(k, 0)


def exc_until(o):
    """An allowance's end; None (standing until revoked) reads as FOREVER."""
    return FOREVER if o[4] is None else o[4]


def H(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True, default=list).encode()).hexdigest()[:16]


def pattern_matches(pattern, name):
    """`*` matches any run of characters, every other character itself, case
    folded; the whole name must match."""
    import re
    rx = "^" + ".*".join(re.escape(part) for part in pattern.lower().split("*")) + "$"
    return re.match(rx, name.lower()) is not None


def sel_truth(e, sel):
    """Ground truth for a selector, from the raw records and the rules as
    stated, not the engine's membership: the live members (by the engine's
    member_until, which selectors do not decide); a device's groups are its
    tags no untag names plus its key's groups no key untag names; a group's
    name is the record no rename replaces (by walking every rename)."""
    live = {d for d in OWN if e.member_until(d) > e.now}
    counts = lambda o: e.cred_ok(o[-1])

    def groups(d):
        gs = set()
        for o in e.objs:
            if o[0] == "tag" and o[1] == d and counts(o) and GROUP_KIND.get(o[2]) == "devices":
                if not any(u[0] == "untag" and u[1:4] == o[1:4] and counts(u) for u in e.objs):
                    gs.add(o[2])
        kj = e.key_join(d)
        for g in (kj[1] if kj else ()):
            if not any(u[0] == "untag" and u[1:4] == (d, g, None) and counts(u) for u in e.objs):
                gs.add(g)
        return gs

    def name(g):
        recs = [o for o in e.objs if o[0] in ("gmake", "grename") and o[1] == g and counts(o)]
        if not recs:
            return g
        alive = [o for o in recs if not any(r[0] == "grename" and o in r[2] for r in recs)]
        return alive[0][-2] if len(alive) == 1 else None
    if sel[0] == "dev":
        return {sel[1]}
    if sel[0] == "all":
        return live
    if sel[0] == "group":
        return {d for d in live if sel[1] in groups(d)}
    if sel[0] == "default":
        return {d for d in live if not groups(d)}
    if sel[0] == "pattern":
        return {d for d in live if pattern_matches(sel[1], NAMES.get(d, ""))
                or any(pattern_matches(sel[1], name(g) or "") for g in groups(d))}
    return e.members(sel)


def in_prefix(addr, prefix):
    a, n = ipaddress.ip_address(addr), ipaddress.ip_network(prefix)
    return a.version == n.version and a in n


# --- objects ----------------------------------------------------------------------
#   ("genesis", c, rank, "OWNER")              the first credential(s)
#   ("cred_add", c, rank, s)   ("cred_rm", c, s)   ("cred_rm", c, keep, s)
#                                              keep: the keys c added that keep counting
#   ("mesh", until, s)   ("enrol", dev, until, s)   ("remove", dev, s)
#   ("freeze", dev, s)   ("unfreeze", freeze_obj, s)
#   ("tag", dev, group, nonce, s)   ("untag", dev, group, nonce, s)   an untag ends the
#                                              tag with that nonce (None: the key's membership)
#   ("gmake", group, name, s)   ("grename", group, prev, name, s)   prev: the naming
#                                              records it replaces (a tuple of them)
#   ("svctag", dev, svc, group, s)
#   ("link", "L", until, s)  ("lmember", dev, "L")  ("lenrol", dev, "L")
#   ("pair", T, S, until, introduced_by, T)    device layer
#   ("publish", T, svc, T)
#   ("grant", frm, verb, tgt, until, s)        verb "route:<cidr>" for routes
#   ("grant", frm, verb, tgt, until, intro, s) made under the pair `intro`
#   ("revoke", grant_obj, s)   ("never", who, verb, on, s)   selectors on both sides
#   selectors: ("dev", d) ("group", g) ("all",) ("default",) ("pattern", p) ("mesh", m)
#   ("exception", T, S, verb, until, s)        an allowance: rank 2 or more; until None stands until revoked
#   ("authkey", kid, groups, uses, expires, ephemeral, pub, s)
#   ("ownedkey", kid, name, expires, pub, s)   a key that admits ONE device as an
#                                              owner device under `name` (OWNEDKEY)
#   ("redeem", kid, dev, nonce, at, proof, recorder)   proof = "sig:"+pub
#   ("keyrevoke", kid, at, s)
#   ("batch", items, digest, s)


def intro_of(g):
    """The pair a grant was made under, or None."""
    return g[5] if len(g) == 7 else None


def expand(objs, mutant=None):
    out = []
    for o in objs:
        if o[0] != "batch":
            out.append(o)
            continue
        _, items, digest, s = o
        if any(it[0] in ("cred_add", "cred_rm") for it in items) and mutant != "batch-allows-cred":
            continue
        if H(items) == digest or mutant == "batch-partial":
            out += [it[:-1] + (s,) for it in items]
    return out


class Engine:
    """The reference decision. Pure: held objects, local settings, now."""

    def __init__(self, objs, local, now, seen=None, me=None, sight=None):
        self.now = now
        self.local = local
        # What THIS device has heard from each peer (not the peer's own view,
        # which `local` holds): a departure is judged against it.
        self.seen = dict(seen or {})
        # The device whose view this is, when it is one device's view (None:
        # the fleet-wide view the scenarios and vectors take). A device always
        # hears itself: no member's record ends its membership in its own view.
        self.me = me
        # When THIS device first held each redemption, by (key, device): use
        # counts are settled in that order, so a redemption seen later never
        # displaces a device already admitted here (FIRST-SIGHT). A redemption
        # with no recorded sight reads as latest: it displaces nobody.
        self.sight = dict(sight or {})
        self.objs = expand(objs, MUTANT)
        self.set = set(self.objs)
        self.by = {}
        for o in self.objs:
            self.by.setdefault(o[0], []).append(o)
        self._ranks()
        self._cuts()
        self.revoked = {o[1] for o in self.of("revoke") if self.revoke_ok(o)}
        self._membership = None

    def of(self, k):
        return self.by.get(k, [])

    # --- ranks: the phrase (3), passkeys and the primary-device key (2), owner-device keys (1) ---
    def _ranks(self):
        """A credential's rank and holder come from its DECLARATIONS (the
        genesis and each cred_add of its key), never from where an object is
        held in the store. A declaration is admitted only when its signer's
        rank is at least the rank it declares; rank 3 is only the genesis.

        The gate (KEYDECL): a declaration about key K decides K's rank and
        holder only by tier: rank-3 declarations first, then K's own
        (signed by K), then foreign ones (any other signer); the first tier
        with a live declaration decides. Differing declarations within that
        tier poison K: it counts for nothing. No order of arrival or hash
        decides. A key only other keys declared is not live: every key not
        declared by the phrase declares itself (signs its own cred_add) when it
        is enrolled. Liveness still follows every chain of keys that added K."""
        def drank(o):
            r = o[2]
            return 2 if MUTANT == "device-key-rank2" and r == 1 else r
        decls = []                                  # (key, rank, holder, signer, index)
        for i, o in enumerate(self.of("genesis")):
            decls.append((o[1], drank(o), HELD_ON.get(o[1]), "OWNER", ("g", i)))
        for i, o in enumerate(self.of("cred_add")):
            holder = o[3] if len(o) == 5 else HELD_ON.get(o[1])
            decls.append((o[1], drank(o), holder, o[-1], ("c", i)))
        self.r3 = {d[0] for d in decls if d[3] == "OWNER" and d[1] == 3}
        static = {c: 3 for c in self.r3}
        for d in decls:
            if d[3] == "OWNER" and d[1] in (1, 2):
                static[d[0]] = max(static.get(d[0], 0), d[1])
        admitted = [d for d in decls if d[3] == "OWNER"]
        grew = True
        while grew:
            grew = False
            for d in decls:
                if d in admitted or d[1] not in (1, 2) or d[0] in self.r3:
                    continue
                ok = static.get(d[3], 0) >= d[1] or \
                    (d[1] == 2 and MUTANT == "rank-uncapped" and d[3] in HELD_ON)
                if ok:
                    admitted.append(d)
                    static[d[0]] = max(static.get(d[0], 0), d[1])
                    grew = True
        self.decls = admitted
        self.adders = {}
        for d in admitted:
            if d[3] != d[0]:
                self.adders.setdefault(d[0], set()).add(d[3])
        self.r2_all = {d[0] for d in admitted if d[1] == 2}
        self.r1_all = {d[0] for d in admitted if d[1] == 1}
        if MUTANT == "rank2-removes-phrase":
            self.r3 -= {o[1] for o in self.of("cred_rm") if o[1] in self.r3 and o[-1] in self.r2_all}
        # until the live rank-2 keys are known, only the phrase's removals
        # (of any key) and removals of keys that never ranked 2 by a rank-2
        # key restrict what removed keys declared; a key of rank 1 only
        # declares nothing that decides a rank-2 key
        self.removals = self.valid_removals(self.r2_all)

    def may_remove(self, c, sg, s2):
        """Whether sg may remove credential c, given the live rank-2 keys s2:
        the phrase any key; a live rank-2 key a rank-1 key outside s2; never
        itself. The one rule for removals: it decides which keys are gone and
        which removals restrict what a removed key declared. Only the phrase
        removes a passkey for now; the passkey family changes this rule."""
        return sg != c and (sg in self.r3 or (c in self.r1_all and c not in s2 and sg in s2))

    def valid_removals(self, s2):
        """REMOVED: for each removed key, the keep sets of its valid removals
        (may_remove). A removal by a passkey the phrase cut is not valid
        (RECOVER)."""
        out = {}
        for o in self.of("cred_rm"):
            c, sg = o[1], o[-1]
            keep = frozenset(o[2]) if len(o) == 4 else frozenset()
            valid = self.may_remove(c, sg, s2)
            if MUTANT == "rank2-removal-survives-phrase-cut":
                valid = sg != c and (sg in self.r3 or (c in self.r1_all and c not in s2 and sg in self.r2_all))
            if MUTANT == "invalid-removal-counts":
                valid = sg != c
            if valid:
                out.setdefault(c, []).append(keep)
        return out

    def removal_keeps(self, d):
        """REMOVED: declaration d counts unless its signer was removed; then
        only when every valid removal of the signer keeps the declared key, so
        a second removal cannot add to what the first kept."""
        sg = d[3]
        if sg in ("OWNER", d[0]) or MUTANT == "removed-key-adds":
            return True
        keeps = self.removals.get(sg)
        if not keeps:
            return True
        if MUTANT == "keep-ignored":
            return False
        if MUTANT == "keep-union":
            return any(d[0] in k for k in keeps)
        return all(d[0] in k for k in keeps)

    def deciding(self, c, L):
        """KEYDECL: (rank, holder, anchors) of key c given the set L of live
        keys, or None. The phrase's declarations (and the genesis) decide when
        there are any, anchored on the genesis. Otherwise the key's own
        declarations decide, but only where they agree with a declaration by a
        live key that added it (an admitter): its own declaration never moves
        it off the device, or changes the kind, its admitter named. Differing
        declarations in the deciding tier poison the key; a key no live key
        admitted with an agreeing declaration does not count. Monotone in L,
        so liveness is a least fixpoint."""
        ds = [d for d in self.decls if d[0] == c and self.removal_keeps(d)]
        def signer_live(d):
            return d[3] == "OWNER" or d[3] in self.r3 or d[3] == c or d[3] in L or \
                (MUTANT == "adder-not-followed" and d[1] == 1)
        live_ds = [d for d in ds if signer_live(d)]
        if not live_ds:
            return None
        if MUTANT == "redeclare-holder-trusted":
            return (live_ds[-1][1], live_ds[-1][2], "any")     # the latest declaration decides
        if MUTANT == "redeclare-kind-trusted":
            return (max(d[1] for d in live_ds), live_ds[0][2], "any")
        if MUTANT == "first-by-hash-wins":
            first = min(live_ds, key=lambda d: H(list(d[:4])))
            return (first[1], first[2], "any")
        t3 = [d for d in live_ds if d[3] == "OWNER" or d[3] in self.r3]
        own = [d for d in live_ds if d[3] == c and d not in t3]
        foreign = [d for d in live_ds if d not in t3 and d not in own]
        if MUTANT == "foreign-redeclare-poisons":
            if len({(d[1], d[2]) for d in live_ds}) > 1:
                return None
            d = live_ds[0]
            return (d[1], d[2], "genesis" if t3 else {x[3] for x in foreign})
        if t3:
            if len({(d[1], d[2]) for d in t3}) > 1:
                return None
            return (t3[0][1], t3[0][2], "genesis")
        if not own:
            if MUTANT == "foreign-only-live" and foreign and len({(d[1], d[2]) for d in foreign}) == 1:
                return (foreign[0][1], foreign[0][2], {d[3] for d in foreign})
            return None                             # it has not declared itself
        if len({(d[1], d[2]) for d in own}) > 1:
            return None                             # its own declarations disagree: poisoned
        r, h = own[0][1], own[0][2]
        if MUTANT == "self-decl-overrides-admitter":
            admitters = {d[3] for d in foreign}
        else:
            admitters = {d[3] for d in foreign if (d[1], d[2]) == (r, h)}
        if not admitters:
            return None                             # no live admitter agrees with it
        return (r, h, admitters)

    def live_set(self, cut, gone):
        """The keys live against `cut` and `gone`: the least fixpoint, cached
        per cut. A key is live when its deciding declarations are anchored on
        the genesis or on an admitter that is live or was removed, and the
        device they hold it on is not cut. A removed key's declarations count
        only where its removals keep the declared key (REMOVED, in deciding),
        so the fixpoint runs with the removed keys as anchors of what they
        kept, and they are taken out after."""
        memo_key = (frozenset(cut), frozenset(gone))
        cache = self.__dict__.setdefault("_live_cache", {})
        if memo_key in cache:
            return cache[memo_key][0]
        L = set(self.r3)
        keys = sorted({d[0] for d in self.decls} - self.r3)
        skip = ()
        grew = True
        while grew:
            grew = False
            for c in keys:
                if c in L or c in skip:
                    continue
                eff = self.deciding(c, L)
                if eff is None:
                    continue
                r, holder, anchors = eff
                if MUTANT == "unheld-passkey-bound-to-signer" and holder is None and r == 2:
                    holder = "mac"                  # bound to the device it was first used from
                if holder in cut and MUTANT != "freeze-partial" and not (
                        MUTANT == "held-passkey-survives-device-cut" and r >= 2):
                    continue
                if anchors == "genesis" or anchors == "any" or (MUTANT == "adder-not-followed" and r == 1) \
                        or anchors & L:
                    L.add(c)
                    grew = True
        cache[memo_key] = (L - set(gone), L)
        return L - set(gone)

    def anchor_set(self, cut, gone):
        """The live keys and the removed ones that would be live: those whose
        kept declarations still decide and admit."""
        self.live_set(cut, gone)
        return self._live_cache[(frozenset(cut), frozenset(gone))][1]

    def effective(self, c, cut, gone, seen=()):
        """(rank, holder) of key c as its live deciding declarations say."""
        eff = self.deciding(c, self.anchor_set(cut, gone))
        return eff[:2] if eff else None

    def live(self, c, cut, gone, seen=(), rank=None):
        """Credential c is live against the devices in `cut` and the removed
        credentials in `gone`, at rank `rank` or more."""
        if c in self.r3:
            return True
        if c not in self.live_set(cut, gone):
            return False
        eff = self.deciding(c, self.anchor_set(cut, gone))
        return eff is not None and (rank is None or eff[0] >= rank)

    def rank(self, c):
        return 3 if c in self.r3 else 2 if c in self.r2_all else 1 if c in self.r1_all else 0

    def rank_live(self, c):
        """c's rank now: its deciding declaration's, 0 when it is dead."""
        if c in self.r3:
            return 3
        if not self.live(c, self.cut, self.gone):
            return 0
        return self.effective(c, self.cut, self.gone)[0]

    def owner_devices(self):
        """Devices holding an owner key, by live deciding declarations of keys
        anchored on the genesis or a live admitter only."""
        out = set()
        L = self.anchor_set(self.cut, self.gone)
        for c in {d[0] for d in self.decls}:
            if MUTANT == "dead-declaration-makes-owner-device":
                out |= {d[2] for d in self.decls if d[0] == c and d[2]}
                continue
            eff = self.deciding(c, L)
            if eff and eff[1] and (eff[2] in ("genesis", "any") or eff[2] & L):
                out.add(eff[1])
        return out

    # --- freezes and removals: rank 3, then 2, then 1; monotone, no timestamps ---
    def _cuts(self):
        def cuts_by(signers):
            f = {o for o in self.of("freeze") if o[-1] in signers}
            return f, {o[1] for o in self.of("remove") if o[-1] in signers}

        def lifted(f, by):
            return any(u[1] == f and (u[-1] in by or (MUTANT == "unfreeze-any" and self.rank(u[-1])))
                       for u in self.of("unfreeze"))
        # rank 3: final
        f3, rem3 = cuts_by(self.r3)
        f3 = {f[1] for f in f3 if not (MUTANT == "unfreeze-any" and lifted(f, ()))}
        cut3 = f3 | rem3
        # rank 2: only rank 3 removes a rank-2 key; a rank-2 key lapses when a
        # rank-3 cut removes it (or the device it is held on, or its adder)
        gone2 = {o[1] for o in self.of("cred_rm") if o[1] in self.r2_all and self.may_remove(o[1], o[-1], self.r2_all)}
        s2 = {c for c in self.r2_all
              if self.live(c, set() if MUTANT == "rank-order" else cut3, gone2, rank=2)}
        if MUTANT == "rank2-removes-rank2":
            gone2 |= {o[1] for o in self.of("cred_rm") if o[1] in self.r2_all and o[-1] in s2 and o[-1] != o[1]}
            s2 -= gone2
        # REMOVED: now the live rank-2 keys are known, a live passkey's
        # removal of an owner-device key restricts what that key declared
        self.removals = self.valid_removals(s2)
        self._live_cache = {}
        f2, rem2 = cuts_by(self.r2_all - gone2 if MUTANT == "rank2-freeze-final" else s2)
        # only rank 3 lifts a rank-2 freeze
        f2 = {f[1] for f in f2 if not lifted(f, self.r3)}
        cut32 = cut3 | f2 | rem2
        # rank 1: as before, against the rank-3 and rank-2 cuts
        s1a = {c for c in self.r1_all - s2 if self.live(c, cut32, gone2, rank=1)}
        gone1 = {o[1] for o in self.of("cred_rm") if o[1] in s1a and o[-1] != o[1]
                 and (self.may_remove(o[1], o[-1], s2) or (MUTANT == "rank1-removes" and o[-1] in s1a))}
        s1 = s1a - gone1

        def unfrozen(f):
            return any(u[1] == f and self.holder_of(u[-1]) != f[1] and (u[-1] in self.r3 or u[-1] in s2 or u[-1] in s1)
                       for u in self.of("unfreeze"))
        f1 = {f[1] for f in self.of("freeze") if f[-1] in s1 and not unfrozen(f)}
        rem1 = {o[1] for o in self.of("remove") if o[-1] in s1}
        self.cut3, self.gone = cut3, gone2 | gone1
        self.s2, self.s1 = s2, s1
        self.f3, self.rem3, self.f2, self.rem2 = f3, rem3, f2, rem2
        self.frozen = f3 | f2 | f1
        self.removed = rem3 | rem2 | rem1
        self.cut = self.frozen | self.removed
        self.owner_devs = self.owner_devices()

    def holder_of(self, c):
        """The device c's deciding declaration holds it on, or None."""
        eff = self.effective(c, set(), set())
        return eff[1] if eff else None

    def cred_ok(self, c):
        """Does owner proof by c count for anything beyond freezes and removals?"""
        if c in self.r3:
            return True
        if c in self.s2 or c in self.s1:
            if MUTANT == "roaming-ends-with-any-cut" and c not in HELD_ON and CHECK_KIND.get(c) == "passkey" \
                    and self.cut:
                return False                        # held on no device read as held on every device
            return self.live(c, self.cut, self.gone)
        return False

    def device_ok(self, d):
        return d not in self.cut or (MUTANT == "freeze-partial" and d not in self.removed)

    def revoke_ok(self, o):
        g, sg = o[1], o[-1]
        if sg in DEVICES and not self.device_ok(sg):
            return False
        if g[0] == "exception":
            # an allowance is revoked by the device it opens or any live owner credential
            return sg == g[1] or self.cred_ok(sg)
        if g[0] == "never":
            # a never is owner proof's: only a live owner credential revokes it
            return self.cred_ok(sg) and MUTANT != "never-unrevocable"
        if g[0] != "grant":
            return False
        tgt = g[3]
        target_dev = tgt[1] if tgt[0] in ("dev", "svc") else None
        return sg == g[-1] or sg == target_dev or self.cred_ok(sg)

    # --- membership ---
    def mesh_until(self):
        return max([o[1] for o in self.of("mesh") if self.cred_ok(o[-1])], default=0)

    def direct_enrolled_until(self, d):
        """When d's Enrol signed with owner proof ends; 0 if it has none or is
        cut. The only enrolment that lets a device witness a redemption
        (WITNESS): a device admitted by an owned key counts as an owner device
        everywhere else, but is not itself a witness until an owner device
        has signed its Enrol, which breaks the cycle key -> witness -> key."""
        if not self.device_ok(d):
            return 0
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
        return min(max(e), self.mesh_until()) if e else 0

    def owned_key_admits(self):
        memo = getattr(self, "_owned_memo", None)
        if memo is None:
            memo = self._owned_memo = self._owned_key_admits()
        return memo

    def _owned_key_admits(self):
        """{device: name} admitted by owned keys: the earliest valid redemption
        of each key (by first sight, then recorder time, then device: exactly one
        device per key), proved by the key's secret, witnessed by a directly
        enrolled device, before the key's expiry and revocation. The name is the
        one the owner signed in the key."""
        out = {}
        for k in self.of("ownedkey"):
            _, kid, name, expires, pub, ks = k
            if not self.cred_ok(ks):
                continue
            revoked_at = min([x[2] for x in self.of("keyrevoke") if x[1] == kid and self.cred_ok(x[-1])],
                             default=FOREVER * 10)
            valid = []
            for r in self.of("redeem"):
                _, rkid, dev, nonce, at, proof, rec = r
                if rkid != kid:
                    continue
                if proof != "sig:" + pub and MUTANT != "owned-unvalidated":
                    continue
                if self.direct_enrolled_until(rec) <= self.now and MUTANT != "owned-any-recorder":
                    continue
                if (at >= expires or at >= revoked_at) and MUTANT != "owned-no-expiry":
                    continue
                valid.append((self.sight.get((kid, dev), FOREVER * 10), at, dev))
            if not valid:
                continue
            for _, _, dev in (sorted(valid) if MUTANT == "owned-many" else sorted(valid)[:1]):
                out[dev] = name if MUTANT != "owned-own-name" else dev
        return out

    def owned_name(self, d):
        """The name the owner signed for the key that admitted d, or None."""
        return self.owned_key_admits().get(d) if self.device_ok(d) else None

    def owner_enrolled_until(self, d):
        """When d's enrolment with owner proof (or an owned key) ends; 0 if it
        has none or is cut."""
        if not self.device_ok(d):
            return 0
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
        if d in self.owned_key_admits():
            e.append(FOREVER)
        if MUTANT == "fleet-counts":
            e += [o[2] for o in self.of("fleetcert") if o[1] == d]
        return min(max(e), self.mesh_until()) if e else 0

    def owner_enrolled(self, d):
        """Enrolled with owner proof (not by key), live, not cut."""
        return self.owner_enrolled_until(d) > self.now

    def key_join(self, d):
        """(until, groups) for a device admitted by an auth key, or None."""
        best = None
        for k in self.of("authkey"):
            _, kid, groups, uses, expires, ephemeral, pub, ks = k
            if not self.cred_ok(ks):
                continue
            revoked_at = min([x[2] for x in self.of("keyrevoke") if x[1] == kid and self.cred_ok(x[-1])],
                             default=FOREVER * 10)
            valid = []
            for r in self.of("redeem"):
                _, rkid, dev, nonce, at, proof, rec = r
                if rkid != kid:
                    continue
                if proof != "sig:" + pub and MUTANT != "unvalidated-key":
                    continue
                if self.direct_enrolled_until(rec) <= self.now and MUTANT != "any-recorder":
                    continue
                if (at >= expires or at >= revoked_at) and MUTANT != "key-no-expiry":
                    continue
                valid.append((at, dev, rec))
            # settle uses by first sight here, then recorder time: a device is
            # admitted when fewer than `uses` distinct devices came strictly
            # earlier (ties both admitted)
            firsts = {}
            for at, dev, _ in sorted(valid):
                firsts.setdefault(dev, at)
            if d not in firsts:
                continue
            if uses is not None:
                order = {x: (0 if MUTANT == "uses-by-recorder-time" else self.sight.get((kid, x), FOREVER * 10), t)
                         for x, t in firsts.items()}
                earlier = len({x for x in firsts if order[x] < order[d]})
                if MUTANT == "uses-by-name":
                    earlier = len([x for x in sorted(firsts) if x < d])
                if earlier >= uses:
                    continue
            # A redemption counts while its recorder stays owner-enrolled, so
            # the admission lasts no longer than the first of d's recorders
            # does (a lower bound: the earliest recorder lapsing can only move
            # d's first redemption later, never admit it longer).
            until = FOREVER
            if MUTANT != "any-recorder":
                until = min(self.direct_enrolled_until(rec) for _, dev, rec in valid if dev == d)
            if ephemeral and MUTANT != "ephemeral-forever":
                # ends on `tunlion down`, or when a member's departure record
                # counts in this view (DEPARTURE)
                end = self.departure_end(d, firsts[d], firsts)
                if end is not None:
                    until = min(until, end)
            if ephemeral and MUTANT not in ("ephemeral-forever", "self-left-ignored"):
                # the device's own record of its departure (`tunlion down`):
                # its own engine ends the membership then, before any member's
                # signed record of it can reach it, and for good. Its clock is
                # not the recorder's, so no comparison with the redemption
                # time: a store that holds a departure is done.
                left = self.local.get(d, {}).get("left")
                if left is not None:
                    until = min(until, left)
            best = (until, set(groups))
        return best

    def departure_end(self, d, first, peers=()):
        """When the members' departure records end d's ephemeral membership in
        this view, or None. A record is a member's claim about another device,
        so it is advisory (DEPARTURE): it never counts in d's own view
        (NO-SELF-EVICT), nor where this device heard d at or after the record's
        time, and it takes effect only once this device has itself gone the
        whole window without hearing d (by its own evidence: a device that
        never heard d has been silent since 0), and never before its own time.
        As an end: max(at, seen + DEPART_WINDOW), which is a lapse at `now`
        exactly when seen < at <= now and now - seen >= DEPART_WINDOW, and
        stays monotone in time (GRANTUNTIL). Only records about d itself
        count: a departure of another device admitted by the same key (in
        `peers`) changes nothing about d (NO-COLLATERAL)."""
        if d == self.me and MUTANT != "self-left-counts":
            return None
        seen = self.seen.get(d, 0)              # never heard here: silent since the start
        ends = []
        for x in self.of("left"):
            if (x[1] != d and not (MUTANT == "left-ends-key" and x[1] in peers)) \
                    or x[2] < first or not self.owner_enrolled(x[-1]):
                continue
            at = x[2]
            if MUTANT == "departure-after-heard":
                ends.append(at)
            elif MUTANT == "left-ties-seen":
                if seen <= at:
                    ends.append(at)
            elif seen < at:
                if MUTANT == "any-member-left":
                    ends.append(at)
                elif MUTANT == "future-left":
                    ends.append(min(at, self.now))
                else:
                    ends.append(max(at, seen + DEPART_WINDOW))
        return min(ends, default=None)

    def member_until(self, d):
        if not self.device_ok(d):
            return 0
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
        if d in self.owned_key_admits():
            e.append(FOREVER)
        kj = self.key_join(d)
        if kj:
            e.append(kj[0])
        if not e:
            return 0
        if MUTANT == "no-cascade":
            return FOREVER
        return min(max(e), self.mesh_until())

    def everyone(self, d):
        if MUTANT == "key-in-everyone" and self.key_join(d):
            return self.member_until(d) > self.now
        return self.owner_enrolled(d)

    def all_members(self, d):
        """The live members of the mesh the `all` grantee covers: devices
        enrolled with owner proof and devices joined with a join key."""
        return self.member_until(d) > self.now

    def membership(self):
        """(the live members, each live member's groups), from the group
        records that count, as a set with no clock: a device is in a group
        while a tag of it there stands that no untag names (by its nonce), or
        while its join key put it there and no untag of the key's membership
        ends it. Computed once per engine."""
        if self._membership is None:
            live = {d for d in OWN if self.member_until(d) > self.now}
            ok = lambda o: self.cred_ok(o[-1]) and GROUP_KIND.get(o[2]) == "devices"
            untags = {(o[1], o[2], o[3]) for o in self.of("untag") if ok(o)}
            groups = {}
            for o in self.of("tag"):
                if not ok(o):
                    continue
                ended = (o[1], o[2], o[3]) in untags or (MUTANT == "untag-ends-all" and any(
                    u[:2] == (o[1], o[2]) for u in untags))
                if not ended and (o[1] in live or MUTANT == "group-not-live"):
                    groups.setdefault(o[1], set()).add(o[2])
            for d in live:
                kj = self.key_join(d)
                for g in (kj[1] if kj else ()):
                    if (d, g, None) not in untags:
                        groups.setdefault(d, set()).add(g)
            self._membership = (live, groups)
        return self._membership

    def group_name(self, g):
        """A group's name: the one naming record (a make or a rename) that no
        counting rename replaces. A group with no naming record is named by
        its id (the cast's groups); two such records are a dispute, and the
        name is None until a rename replacing both settles it. No clock."""
        recs = [o for o in self.of("gmake") + self.of("grename") if o[1] == g and self.cred_ok(o[-1])]
        if not recs:
            return g
        replaced = {p for o in recs if o[0] == "grename" for p in o[2]}
        heads = [o for o in recs if o not in replaced]
        if MUTANT == "rename-by-arrival":
            return recs[-1][-2]
        if len(heads) == 1:
            return heads[0][-2]
        if MUTANT == "fork-picks-one" and heads:
            return max(h[-2] for h in heads)
        return None

    def groups(self, d):
        return set(self.membership()[1].get(d, ()))

    def members(self, sel):
        """THE membership function: the devices selector `sel` selects now."""
        live, groups = self.membership()
        k = sel[0]
        if k == "dev":
            return {sel[1]}
        if k == "group":
            if MUTANT == "rules-by-name":
                # the mutant: a rule's group read by name when it is used
                ids = [g for g in GROUP_KIND if self.group_name(g) == sel[1]]
                return {d for d in groups if any(g in groups[d] for g in ids)}
            return {d for d in groups if sel[1] in groups[d]}
        if k == "all":
            return set(live)
        if k == "default":
            if MUTANT == "default-stored":
                return {d for d in live if not any(o[0] == "tag" and o[1] == d for o in self.objs)}
            return {d for d in live if not groups.get(d)}
        if k == "pattern":
            if MUTANT == "pattern-frozen":
                return {d for d in live if pattern_matches(sel[1], NAMES.get(d, ""))}
            return {d for d in live if pattern_matches(sel[1], NAMES.get(d, ""))
                    or any(pattern_matches(sel[1], self.group_name(g) or "") for g in groups.get(d, ()))}
        if sel == ("mesh", "M"):
            return {d for d in OWN if self.everyone(d)}
        if sel == ("mesh", "L"):
            return {d for d in DEVICES if ("lmember", d, "L") in self.set}
        return set()

    def in_mesh(self, d):
        return d in OWN and self.member_until(d) > self.now

    def shares_mesh(self, t, s):
        if self.in_mesh(t) and self.in_mesh(s):
            return "M"
        if ("lenrol", t, "L") in self.set and ("lmember", s, "L") in self.set:
            return "L"
        return None

    def intro_until(self, t, s):
        best = 0
        for o in self.of("pair"):
            if o[2] != s or not self.device_ok(o[-1]):
                continue
            if o[1] == t and o[-1] == t:
                best = max(best, FOREVER if MUTANT == "no-cascade" else o[3])
            elif MUTANT == "chain-allowed" and o[-1] in OWN:
                best = max(best, o[3])
        return max(best, self.link_until(s))

    def link_until(self, s):
        """How long s stays introduced through a mesh link (0: not linked)."""
        if ("lmember", s, "L") in self.set:
            links = [o[2] for o in self.of("link") if self.cred_ok(o[-1])]
            if links:
                return min(max(links), self.mesh_until())
        return 0

    def pair_until(self, p, t, s):
        """How long the pair `p` introduces s to t: a held pair, signed by t,
        of s. 0 for anything else, so a grant made under it rests on nothing."""
        by_t = p is not None and (p[-1] == t or (MUTANT == "chain-allowed" and p[-1] in OWN))
        if p is None or p not in self.set or p[1:3] != (t, s) or not by_t or not self.device_ok(t):
            return 0
        return FOREVER if MUTANT == "no-cascade" else p[3]

    # --- grants ---
    def from_matches(self, frm, s):
        return s in self.members(frm)

    def grantee_until(self, frm, s):
        """How long s keeps matching the grantee `frm`: the all grantee while s
        is a live member of the mesh (owner-enrolled or key-joined), the own
        mesh while s's enrolment with owner proof does, a group joined by an
        auth key while that admission does; a device, a tag and a linked mesh
        do not end."""
        if frm[0] in ("all", "group", "default", "pattern"):
            return self.member_until(s)
        if frm == ("mesh", "M"):
            return self.owner_enrolled_until(s)
        return FOREVER

    def to_matches(self, tgt, t, svc):
        if svc is None:
            return tgt[0] in ("dev", "group", "all", "default", "pattern") and t in self.members(tgt)
        if tgt in (("svc", t, svc), ("dev", t)):
            return True
        return tgt[0] == "svcgroup" and any(
            o[1:4] == (t, svc, tgt[1]) and self.cred_ok(o[-1]) for o in self.of("svctag"))

    def signer_may(self, sg, t):
        if sg == t:
            return True
        if self.cred_ok(sg):
            return not self.local.get(t, {}).get("local_only") or MUTANT == "local-only-ignored"
        return MUTANT == "grant-other-side" and sg in OWN and self.device_ok(sg)

    def verb_matches(self, gverb, verb, t, arg):
        if verb != "route":
            return gverb == verb
        if not gverb.startswith("route:"):
            return False
        if MUTANT != "route-own-and-overlay" and unroutable(t, arg):
            return False
        return in_prefix(arg, gverb[len("route:"):])

    def grant_end(self, g, t, s):
        until, sg, intro = g[4], g[-1], intro_of(g)
        if MUTANT == "no-cascade":
            return until
        inside = self.shares_mesh(t, s)
        if self.any_intro(g):
            intro_end = self.intro_until(t, s)
        else:
            intro_end = max(self.link_until(s), self.pair_until(intro, t, s))
        base = self.member_until(s) if inside == "M" else FOREVER if inside == "L" else intro_end
        end = min(until, base)
        if intro is not None and not self.any_intro(g):
            end = min(end, self.pair_until(intro, t, s))   # it ends with the pair it was made under
        if sg != t:
            end = min(end, self.mesh_until())
        return end

    def lo_service(self, t, arg):
        """A connect to a port on t's LOOPBACK ("lo", port) reaches only a
        service t published on that port: its name, else None."""
        if isinstance(arg, tuple) and arg and arg[0] == "lo":
            return next((n for n, p in sorted(SERVICES.get(t, {}).items())
                         if p == arg[1] and ("publish", t, n, t) in self.set), None)
        return arg

    def lo_decide(self, t, s, arg):
        """A connect to a port on t's loopback (rule 6 excludes localhost from
        LAN-like reach): allowed when t published a service on that port and s
        holds a connect grant to it, or when s may open a shell on t (a shell
        already reaches every localhost port, so that adds no reach). Returns
        the decision and the (verb, arg) it rests on."""
        svc = self.lo_service(t, arg)
        if svc is not None and self.granted(t, s, "connect", svc):
            return (True, "GRANT"), ("connect", svc)
        if svc is None and MUTANT == "grant-without-publish" and any(
                g[2] == "connect" and g[3] == ("dev", t) and self.from_matches(g[1], s) and g[4] > self.now
                and g not in self.revoked for g in self.of("grant")):
            return (True, "GRANT"), ("connect", arg)
        sh = self.decide(t, s, "shell", None)
        if sh[0]:
            return sh, ("shell", None)
        if MUTANT == "loopback-without-shell-or-grant":
            return (True, "GRANT"), ("connect", arg)
        if sh[1] == "CASCADE":
            # the shell it rested on ended: say so, not "not shared"
            return sh, ("shell", None)
        if (svc is None and sh[1] in ("NO-GRANT", "OWNERSHELL") and self.lapsed_end(t, s, "shell", None) is not None
                and MUTANT != "lapsed-shell-not-shared"):
            # nothing published there, and the shell grant it was reached
            # through reached its own end: the refusal is that end (ENDED)
            return sh, ("shell", None)
        if svc is None:
            return (False, "EXPOSE"), ("connect", arg)
        return (False, self.refusal(t, s, "connect", svc)), ("connect", svc)

    def basis(self, t, s, verb, arg):
        """The (verb, arg) a decision rests on: a loopback connect rests on the
        published service's grant or on shell; every other ask on itself."""
        if verb == "connect" and isinstance(arg, tuple) and MUTANT != "lan-covers-loopback":
            return self.lo_decide(t, s, arg)[1]
        return verb, arg

    def any_intro(self, g):
        """Mutants only: a grant counts under any introduction of its subject
        (for every verb, or for shell grants only)."""
        return MUTANT == "grant-any-intro" or (MUTANT == "intro-shell-only" and g[2] == "shell")

    def intro_held(self, g):
        """A grant naming an introduction counts only if that pair is held and
        signed by the device it names as target (on the wire the target IS the
        signer); one naming anything else is not a grant this device holds."""
        p = intro_of(g)
        return p is None or (p in self.set and p[0] == "pair" and (
            p[-1] == p[1] or (MUTANT == "chain-allowed" and p[-1] in OWN)))

    def matching(self, t, s, verb, arg):
        if verb == "connect":
            arg = self.lo_service(t, arg)
        svc = arg if verb == "connect" else None
        for g in self.of("grant"):
            if not self.intro_held(g) and not self.any_intro(g):
                continue
            if not self.verb_matches(g[2], verb, t, arg):
                continue
            if not self.from_matches(g[1], s) or not self.to_matches(g[3], t, svc):
                continue
            if not self.signer_may(g[-1], t):
                continue
            yield g

    def granted(self, t, s, verb, arg):
        return any((g not in self.revoked or MUTANT == "revoke-ignored") and self.grant_end(g, t, s) > self.now
                   for g in self.matching(t, s, verb, arg))

    def refusal(self, t, s, verb, arg):
        for g in self.matching(t, s, verb, arg):
            if g not in self.revoked and g[4] > self.now and self.grant_end(g, t, s) <= self.now:
                return "CASCADE"
        return "NO-GRANT"

    def allowances(self, t, s, verb):
        """The live allowances (Exception objects) that open verb on t to s: a
        standing or timed rank-2 owner action naming exactly that subject, an
        owner-enrolled member of t's own mesh. Its end is optional (None:
        until revoked). It ends when revoked, or when a rank-3 cut ends the
        key that signed it; a frozen subject is refused before it is asked."""
        if self.local.get(t, {}).get("local_only"):
            return []
        member = (self.shares_mesh(t, s) == "M" and self.owner_enrolled(s)) or \
            MUTANT == "allowance-to-key-joined-or-outsider" or \
            (MUTANT == "allowance-survives-subject-freeze" and
             any(o[1] == s and self.cred_ok(o[-1]) for o in self.of("enrol")))
        if not member:
            return []
        return [o for o in self.of("exception")
                if (o[1] == t or MUTANT == "allowance-any-device") and (o[3] == verb or MUTANT == "allowance-any-verb")
                and (o[2] == s or MUTANT == "allowance-wrong-subject")
                and exc_until(o) > self.now
                and (self.cred_ok(o[-1]) or (MUTANT == "allowance-survives-signer-cut" and self.rank(o[-1])))
                and (self.rank_live(o[-1]) >= 2 or MUTANT == "allowance-by-rank1"
                     or (MUTANT == "allowance-survives-signer-cut" and self.rank(o[-1]) >= 2))
                and (o not in self.revoked or MUTANT == "allowance-survives-revoke")]

    def exception(self, t, s, verb):
        return bool(self.allowances(t, s, verb))

    def never_covers(self, who, s):
        """Whether a never's `who` covers `s`. A never is the safe direction:
        on @all it covers every principal any grant could admit (paired
        outsiders and linked meshes' members too), where a grant's @all is the
        live members."""
        if who == ("all",) and MUTANT != "never-all-members-only":
            return True
        return s in self.members(who)

    def never(self, t, s, verb):
        loc = self.local.get(t, {})
        remote = any(o[2] == verb and self.cred_ok(o[-1]) and o not in self.revoked and self.never_covers(o[1], s)
                     and o[3][0] in ("dev", "group", "all", "default", "pattern") and t in self.members(o[3])
                     for o in self.of("never"))
        return verb in loc.get("never", ()) or (remote and MUTANT != "remote-never-ignored")

    def heard_recently(self, t):
        if not self.in_mesh(t):
            return True                              # one-shot or mesh-less devices are exempt
        if MUTANT == "no-fail-closed":
            return True
        return self.now - self.local.get(t, {}).get("last_heard", 0) <= WINDOW

    def locked_down(self, t, s, verb):
        """t's own lockdown, for an ask by s. Local only: no object sets or
        clears it. The mutants are the ways it could leak: a class it skips,
        or a remote approval that wins over it."""
        if not self.local.get(t, {}).get("lockdown"):
            return False
        if MUTANT == "lockdown-skips-connect" and verb == "connect":
            return False
        if MUTANT == "lockdown-skips-route" and verb == "route":
            return False
        if MUTANT == "lockdown-skips-folders" and verb == "folders":
            return False
        if MUTANT == "lockdown-exception-wins" and verb in VERBS and self.exception(t, s, verb):
            return False
        if MUTANT == "lockdown-remote-unlock" and any(
                g[3] in (("dev", t), ("all",)) and g[-1] != t and self.cred_ok(g[-1]) for g in self.of("grant")):
            return False
        return True

    def explicit_only(self, t):
        loc = self.local.get(t, {})
        if "explicit_only" in loc:
            return loc["explicit_only"]
        return t in self.owner_devs and MUTANT != "owner-devices-open"

    def decide(self, t, s, verb, arg=None):
        loc = self.local.get(t, {})
        if MUTANT == "allowance-survives-subject-freeze" and self.device_ok(t) and verb in VERBS \
                and self.exception(t, s, verb):
            return True, "EXCEPTION"                 # the mutant: an allowance asked before the freeze
        if not self.device_ok(t) or not self.device_ok(s):
            return False, "FREEZE"
        if self.locked_down(t, s, verb) and verb != "files":
            return False, "LOCKDOWN"
        if MUTANT == "lockdown-blocks-files" and self.local.get(t, {}).get("lockdown") and verb == "files":
            return False, "LOCKDOWN"
        if MUTANT == "lockdown-blocks-outbound" and self.local.get(s, {}).get("lockdown") and verb != "files":
            return False, "LOCKDOWN"
        inside = self.shares_mesh(t, s)
        if not inside:
            if self.intro_until(t, s) <= self.now:
                ended = self.intro_until(t, s) > 0 or self.member_until(s) > 0
                return False, "CASCADE" if ended else "NOCHAIN"
            if not self.heard_recently(t):
                return False, "FAILCLOSED"
            if verb == "route":
                return False, "OUTSIDER"
        if verb == "route":
            return (True, "GRANT") if self.granted(t, s, "route", arg) else (False, self.refusal(t, s, "route", arg))
        if verb == "connect" and isinstance(arg, tuple) and MUTANT != "lan-covers-loopback":
            return self.lo_decide(t, s, arg)[0]
        if verb == "connect" and isinstance(arg, tuple):
            arg = arg[1]
        if verb == "connect":
            published = ("publish", t, arg, t) in self.set and arg in SERVICES.get(t, {})
            port = SERVICES[t][arg] if published else arg
            listening = isinstance(port, int) and port in LISTENING.get(t, set())
            lan_peer = inside == "M" and (self.everyone(s) or MUTANT == "key-lan") or inside == "L"
            if lan_peer and listening and not self.explicit_only(t):
                return True, "LAN"
            if not published:
                return False, "EXPOSE"
            return (True, "GRANT") if self.granted(t, s, "connect", arg) else (False, self.refusal(t, s, "connect", arg))
        if self.exception(t, s, verb) and MUTANT != "no-exception":
            return True, "EXCEPTION"
        if self.never(t, s, verb) and MUTANT != "rules-beat-never":
            return False, "NEVER"
        owner_shell = verb == "shell" and t in self.owner_devs
        # Both owner-shell mutants are behavioural: one opens what should be
        # closed, the other closes what its own live grant allows. The local
        # admin flag that used to gate this no longer exists.
        if owner_shell and MUTANT == "owner-shell-closed":
            return False, "OWNERSHELL"
        if owner_shell and MUTANT == "owner-shell-open":
            return True, "GRANT"
        if self.granted(t, s, verb, None):
            return True, "GRANT"
        why = self.refusal(t, s, verb, None)
        return False, "OWNERSHELL" if owner_shell and why == "NO-GRANT" else why

    def grant_until(self, t, s, verb, arg=None):
        """When the allow `decide` gives ends: for an allow by grant, the latest
        end among the live grants that allow it (cascade applied); for an allow
        by exception, the latest live exception's end. None for a refusal and
        for an allow that rests on neither (LAN). For a caller handing out
        something time-bound (an ssh certificate)."""
        allow, reason = self.decide(t, s, verb, arg)
        if not allow:
            return None
        verb, arg = self.basis(t, s, verb, arg)
        if MUTANT == "grant-until-raw":
            ends = [g[4] for g in self.matching(t, s, verb, arg) if g not in self.revoked]
            return max((e for e in ends if e > self.now), default=None) if reason == "GRANT" else None
        if reason == "GRANT":
            ends = [min(self.grant_end(g, t, s), self.grantee_until(g[1], s))
                    for g in self.matching(t, s, verb, arg) if g not in self.revoked]
            end = max((e for e in ends if e > self.now), default=None)
        elif reason == "EXCEPTION" and MUTANT != "grant-until-no-exception":
            end = max((exc_until(o) for o in self.allowances(t, s, verb)), default=None)
        else:
            return None
        return None if end is None else min(end, self.inside_until(t, s))

    def ended_at(self, t, s, verb, arg=None):
        """When the access `decide` refuses for want of a grant ended: the
        latest own end among the unrevoked grants that match the ask and whose
        end has passed. None when decide allows, refuses for any other reason,
        or no such grant exists. A reason-level answer for the person refused;
        it changes no decision."""
        allow, reason = self.decide(t, s, verb, arg)
        if allow or (reason not in ("NO-GRANT", "OWNERSHELL") and MUTANT != "ended-any-refusal"):
            return None
        verb, arg = self.basis(t, s, verb, arg)
        return self.lapsed_end(t, s, verb, arg)

    def lapsed_end(self, t, s, verb, arg=None):
        """The latest own end among the unrevoked grants matching (verb, arg)
        as asked (not its basis) whose end has passed, or None."""
        ends = [g[4] for g in self.matching(t, s, verb, arg)
                if (g not in self.revoked or MUTANT == "ended-revoked") and g[4] <= self.now]
        return max(ends, default=None)

    def inside_until(self, t, s):
        """How long t and s stay as they are to each other: both members of
        the mesh, a linked mesh (no end), or t's own introduction of s."""
        inside = self.shares_mesh(t, s)
        if inside == "M":
            return min(self.member_until(t), self.member_until(s))
        return FOREVER if inside == "L" else self.intro_until(t, s)

    def route_prefix_allowed(self, t, s, prefix):
        """May s route all of `prefix` through t (asked before s installs a
        route t advertised)? A live, unrevoked route grant on t from s whose
        prefix holds all of it, and the two share a mesh."""
        if not self.device_ok(t) or not self.device_ok(s) or not self.shares_mesh(t, s):
            return False
        p = ipaddress.ip_network(prefix)
        for g in self.of("grant"):
            if not g[2].startswith("route:"):
                continue
            gp = ipaddress.ip_network(g[2][len("route:"):])
            if gp.version != p.version:
                continue
            if not (gp.overlaps(p) if MUTANT == "route-prefix-overlap" else p.subnet_of(gp)):
                continue
            if not self.from_matches(g[1], s) or not self.to_matches(g[3], t, None):
                continue
            if not self.signer_may(g[-1], t) or g in self.revoked or not self.intro_held(g):
                continue
            if self.grant_end(g, t, s) > self.now:
                return True
        return False


# --- scenarios ------------------------------------------------------------------------

VARIANTS = ("passkeys", "primary", "devices", "both")


def genesis(variant="passkeys"):
    """The phrase is always the genesis (rank 3). "passkeys": two passkeys and
    the primary-device key on the Mac; "primary": the primary-device key only;
    "devices": no rank-2 key, the Mac holds a rank-1 owner-device key; "both":
    the Mac holds its primary-device key and a live owner-device key."""
    objs = [("genesis", "phrase", 3, "OWNER")]
    if variant == "passkeys":
        objs += [("cred_add", "pk1", 2, "phrase"), ("cred_add", "pk2", 2, "phrase")]
    if variant != "devices":
        objs.append(("cred_add", "pkmac", 2, "phrase"))
    if variant in ("devices", "both"):
        objs.append(("cred_add", "okmac", 1, "phrase"))
    objs += [("cred_add", "okphone", 1, "phrase"), ("mesh", FOREVER, "phrase")]
    g = "phrase"
    objs += [("enrol", d, FOREVER, g) for d in ("mac", "pop", "dvps", "phone")]
    objs += [("tag", "mac", "laptops", "n0", g), ("tag", "pop", "servers", "n0", g),
             ("tag", "dvps", "servers", "n0", g), ("svctag", "pop", "jellyfin", "media", g),
             ("publish", "pop", "jellyfin", "pop"), ("publish", "pop", "ssh", "pop"),
             ("lmember", "bob", "L"),
             ("grant", ("all",), "files", ("all",), FOREVER, g)]
    local = {d: {"last_heard": 0, "never": set()} for d in OWN + ("solo",)}
    return objs, local


def owner_creds(variant):
    """The credentials the owner holds in a variant."""
    return {"passkeys": ["phrase", "pk1", "pk2", "pkmac", "okphone"], "primary": ["phrase", "pkmac", "okphone"],
            "devices": ["phrase", "okmac", "okphone"], "both": ["phrase", "pkmac", "okmac", "okphone"]}[variant]


THIEF_KEYS = ("mac", "okmac", "pkmac", "okT", "pkT")


def random_action(rng, objs, now, thief, variant):
    owner = owner_creds(variant)
    added = sorted({o[1] for o in objs if o[0] == "cred_add"} - set(owner))
    creds = owner + added
    t = rng.choice(OWN + ("solo",))
    s = rng.choice(DEVICES)
    verb = rng.choice(VERBS + ("connect", "route"))
    until = now + rng.choice((1, 2, 4, 30, FOREVER))
    r = rng.random()
    if r < 0.24:
        frm = rng.choice((("dev", s), ("group", "laptops"), ("group", "ci"), ("group", "media"),
                          ("mesh", "M"), ("all",), ("mesh", "L")))
        if verb == "connect":
            tgt = rng.choice((("svc", "pop", "jellyfin"), ("svc", "pop", "ssh"), ("svcgroup", "media"),
                              ("svc", "dvps", "web"), ("svc", "mac", "dev"), ("dev", t)))
        else:
            tgt = rng.choice((("dev", t), ("group", "servers"), ("group", "laptops"), ("all",)))
        if verb == "route":
            verb = "route:" + rng.choice(("192.168.1.0/24", "0.0.0.0/0", "100.64.0.0/10"))
        sg = rng.choice((t, t, rng.choice(OWN), rng.choice(creds)))
        pairs = [o for o in objs if o[0] == "pair" and frm == ("dev", o[2]) and o[1] == t]
        if pairs:
            return ("obj", ("grant", frm, verb, tgt, until, pairs[-1], sg))
        return ("obj", ("grant", frm, verb, tgt, until, sg))
    if r < 0.30:
        g = [o for o in objs if o[0] in ("grant", "exception", "never")]
        if g:
            gg = rng.choice(g)
            return ("obj", ("revoke", gg, rng.choice((gg[-1], rng.choice(OWN), rng.choice(creds)))))
    if r < 0.37:
        return ("obj", ("pair", t, rng.choice(OUTSIDE), until, rng.choice((None, rng.choice(OWN))),
                        rng.choice((t, t, rng.choice(OWN)))))
    if r < 0.43:
        target = rng.choice(OWN)
        c = rng.choice(creds)
        kind = rng.choice(("freeze", "freeze", "remove", "unfreeze"))
        if kind == "unfreeze":
            fs = [o for o in objs if o[0] == "freeze"]
            if fs:
                return ("obj", ("unfreeze", rng.choice(fs), c))
            kind = "freeze"
        return ("obj", (kind, target, c))
    if r < 0.47:
        return ("obj", ("enrol", rng.choice(OWN), until, rng.choice(creds)))
    if r < 0.51:
        if rng.random() < 0.5:
            c = rng.choice(("pk2", "pkphone", "okT", "pkT", "okZ"))
            # declared as its kind; re-declarations of another kind or holder
            # are the adversary's (thief_extras)
            return ("enrol-key", ("cred_add", c, kind_rank(c), rng.choice(creds)), ("cred_add", c, kind_rank(c), c))
        c, sg = rng.choice(("pk1", "pk2", "pkmac", "pkphone", "phrase", "okmac", "okphone", "okT")), rng.choice(creds)
        # a removal may keep some of the keys c added (REMOVE); drawn from
        # its own seed, so the scenario stream is the one before keep existed
        added_by = sorted({o[1] for o in objs if o[0] == "cred_add" and o[-1] == c and o[1] != c})
        kr = random.Random(f"keep:{len(objs)}:{c}:{sg}")
        if added_by and kr.random() < 0.5:
            return ("obj", ("cred_rm", c, tuple(k for k in added_by if kr.random() < 0.6), sg))
        return ("obj", ("cred_rm", c, sg))
    if r < 0.55:
        # mostly on and to devices the owner enrolled, so a live allowance
        # is common enough for LIVE to see one refused
        return ("obj", ("exception", rng.choice(("mac", "pop", "dvps", "phone", t)), rng.choice(OWN),
                        rng.choice(VERBS), rng.choice((now + 1, now + 30, None)), rng.choice(creds)))
    if r < 0.57:
        # Selectors on both sides, drawn from their own seed so the scenario
        # stream is the one before selectors existed.
        kr = random.Random(f"never:{len(objs)}:{now}")
        who = kr.choice((("all",), ("all",), ("dev", s), ("group", "laptops"), ("group", "ci"), ("default",),
                         ("pattern", "p*"), ("pattern", "*s")))
        on = kr.choice((("dev", t), ("dev", t), ("group", "servers"), ("all",), ("default",), ("pattern", "*s")))
        return ("obj", ("never", who, rng.choice(VERBS), on, rng.choice(creds)))
    if r < 0.60:
        return ("obj", ("link", "L", until, rng.choice(creds)))
    if r < 0.62:
        return ("obj", ("mesh", now + rng.choice((2, 6, FOREVER)), rng.choice(creds)))
    if r < 0.64:
        return ("obj", ("lenrol", "pop", "L"))
    if r < 0.70:
        kid = rng.choice(("k1", "k2"))
        if rng.random() < 0.4:
            return ("obj", ("authkey", kid, ("ci",), rng.choice((1, 2, None)), now + rng.choice((2, 30)),
                            rng.random() < 0.3, "pub-" + kid, rng.choice(creds)))
        if rng.random() < 0.15:
            return ("obj", ("keyrevoke", kid, now, rng.choice(creds)))
        if rng.random() < 0.15:
            return ("obj", ("left", rng.choice(("ci1", "x1")), now, rng.choice(OWN)))
        proof = rng.choice(("sig:pub-" + kid, "sig:pub-" + kid, "forged"))
        return ("obj", ("redeem", kid, rng.choice(("ci1", "x1")), rng.randrange(99), now, proof,
                        rng.choice(OWN)))
    if r < 0.73:
        items = (("grant", ("all",), rng.choice(VERBS), ("all",), until, "-"),
                 rng.choice((("freeze", rng.choice(OWN), "-"), ("cred_add", "pkT", 2, "-"))))
        digest = H(items) if rng.random() < 0.6 else H(items[:1])
        return ("obj", ("batch", items, digest, rng.choice(creds)))
    if r < 0.76:
        d, g, c = rng.choice(OWN), rng.choice(("laptops", "servers", "ci")), rng.choice(creds)
        kr = random.Random(f"tag:{len(objs)}:{now}")
        nonce = f"n{len(objs)}"
        held = [o for o in objs if o[0] == "tag" and o[1] == d] or [None]
        old = kr.choice(held)
        if old is not None and kr.random() < 0.3:
            # a move: out of a group it was tagged into and into another, in one batch
            items = (("untag", d, old[2], old[3], "-"), ("tag", d, g, nonce, "-"))
            return ("obj", ("batch", items, H(items), c))
        if kr.random() < 0.3:
            # an untag of a tag it holds, or of its key's membership
            return ("obj", ("untag", d, old[2], old[3], c) if old else ("untag", d, g, None, c))
        return ("obj", ("tag", d, g, nonce, c))
    if r < 0.79:
        d = rng.choice(("pop", "dvps", "mac"))
        return ("obj", ("publish", d, rng.choice(list(SERVICES[d])), rng.choice((d, d, rng.choice(OWN)))))
    if r < 0.83:
        return ("steal",)
    if r < 0.92:
        return ("local", rng.choice(OWN + ("solo",)),
                rng.choice(("never", "explicit_only", "local_only", "heard", "heard")),
                rng.choice(VERBS))
    return ("tick", rng.choice((1, 2, 5, 20)))


def apply_local(local, d, key, verb, now):
    ld = local[d]
    if key == "never":
        ld["never"] = set(ld["never"]) ^ {verb}
    elif key == "heard":
        ld["last_heard"] = now
    elif key == "explicit_only":
        ld[key] = not ld.get(key, d in OWNER_DEVICES)
    else:
        ld[key] = not ld.get(key)


QUERIES = [(t, s, verb, None) for t in OWN + ("solo",) for s in DEVICES for verb in VERBS if t != s] + \
          [(t, s, "route", dst) for t in ("pop", "dvps") for s in DEVICES if t != s for dst in ROUTE_DSTS[:4] + ("224.0.0.251", "fd7a:115c:a1e0::5")] + \
          [(t, s, "connect", svc) for t in ("pop", "dvps", "mac") for s in DEVICES if t != s
           for svc in ("jellyfin", "ssh", "web", "dev", 9000, 5432, 3000, 22)] + \
          [(t, s, "connect", ("lo", port)) for t in ("pop", "dvps", "mac") for s in DEVICES if t != s
           for port in (8096, 22, 9000, 8080, 5432, 3000)]


# --- ground truth and invariants ---------------------------------------------------

# The checker's own credential table, written out per credential of the cast and
# kept apart from the engine's kind_of / RANK_OF_KIND: the rank of each kind, and
# what each name is. The engine's declarations are never consulted.
CHECK_RANK = {"phrase": 3, "passkey": 2, "device": 1}
CHECK_KIND = {"phrase": "phrase", "pk1": "passkey", "pk2": "passkey", "pkmac": "passkey", "pkphone": "passkey",
              "pkT": "passkey", "okmac": "device", "okphone": "device", "okT": "device", "okZ": "device",
              "okW": "device", "pkP": "passkey"}


def check_rank(c):
    return CHECK_RANK[CHECK_KIND[c]] if c in CHECK_KIND else 0


def strip(objs, pred):
    return [o for o in objs if not pred(o)]


def keys_of(e, d):
    """d's device key, owner keys held on d, and every key added only through them."""
    keys = {d} | {c for c, h in HELD_ON.items() if h == d}
    grew = True
    while grew:
        grew = False
        for c, adders in e.adders.items():
            if adders <= keys and c not in keys:
                keys.add(c)
                grew = True
    return keys


def truth(objs, dirty, variant):
    """What the owner knows, computed from raw objects and the knowledge of which
    objects the thief signed; never from the engine. The phrase's freezes and
    removals are final. An honest rank-2 freeze or removal holds unless the
    phrase removed its key, cut the device holding it, or lifted the freeze."""
    owner = owner_creds(variant)
    cut3 = {o[1] for o in objs if o[0] in ("freeze", "remove") and o[-1] == "phrase"}
    rm3 = {o[1] for o in objs if o[0] == "cred_rm" and o[-1] == "phrase"}
    honest2 = {c for c in owner if check_rank(c) == 2 and c not in rm3 and HELD_ON.get(c) not in cut3}
    cut2 = {o[1] for o in objs if o[0] in ("freeze", "remove") and o[-1] in honest2 and o not in dirty
            and not (o[0] == "freeze" and ("unfreeze", o, "phrase") in objs)}
    honest_enrolled = {o[1] for o in objs if o[0] == "enrol" and o[-1] in owner and o not in dirty}
    return {"cut": cut3 | cut2, "cut3": cut3, "rm3": rm3, "honest_enrolled": honest_enrolled,
            "honest2": {"phrase"} | honest2, "owner": set(owner), "dirty": dirty}


def key_join_truth(objs, d, tr, now=FOREVER):
    """An upper bound on who may hold a key-joined membership: a redemption
    proved with the key's secret, recorded by a device the owner enrolled that
    is not cut, before expiry and revocation, of a key not signed by a cut device."""
    for r in objs:
        if r[0] != "redeem" or r[2] != d or r[-1] in tr["cut"] or r[-1] not in tr["honest_enrolled"]:
            continue
        for k in objs:
            if k[0] != "authkey" or k[1] != r[1] or r[5] != "sig:" + k[6] or r[4] >= k[4]:
                continue
            if HELD_ON.get(k[-1]) in tr["cut"]:
                continue
            if any(x[0] == "keyrevoke" and x[1] == r[1] and x[2] <= r[4] and x[-1] in tr["honest2"] for x in objs):
                continue
            if k[5] and any(x[0] == "left" and x[1] == d and r[4] <= x[2] <= now
                            and max(x[2], DEPART_WINDOW) <= now and x[-1] in tr["honest_enrolled"]
                            and x[-1] not in tr["cut"] for x in objs):
                continue                          # an ephemeral device that left, judged by a
                                                  # view that never heard it (silent since 0)
            return True
    return False


def _mesh_live(objs, now, signers):
    return any(o[0] == "mesh" and o[1] > now and o[-1] in signers for o in objs)


def allowance_upper(objs, now, t, s, verb, tr):
    """May the engine let s through t's switch or closure for verb on an
    allowance? Raw objects only, and generous to the engine (the thief's
    objects count too): an Exception naming exactly (t, s, verb), not ended,
    signed by a credential whose kind ranks 2 or more that the phrase has not
    removed nor cut the device of; not revoked by t or by a key no one can cut
    (the phrase, an owner passkey held on no device); s enrolled with owner
    proof whose end has not passed, under a live mesh; t enrolled or joined
    by key; neither cut by the owner; t taking owner proof."""
    if tr["local"].get(t, {}).get("local_only") or t in tr["cut"] or s in tr["cut"]:
        return False
    owner_like = {c for c in CHECK_KIND if check_rank(c) >= 1} | {"phrase"}
    solid = {c for c in tr["owner"] if c == "phrase" or (check_rank(c) == 2 and c not in HELD_ON)} - tr["rm3"]
    if not _mesh_live(objs, now, owner_like):
        return False
    if not any(o[0] == "enrol" and o[1] == s and o[2] > now and o[-1] in owner_like for o in objs):
        return False
    if not any((o[0] == "enrol" and o[1] == t and o[2] > now and o[-1] in owner_like)
               or (o[0] == "redeem" and o[2] == t) for o in objs):
        return False
    for o in objs:
        if o[0] != "exception" or o[1:4] != (t, s, verb) or exc_until(o) <= now:
            continue
        sg = o[-1]
        if check_rank(sg) < 2 or sg in tr["rm3"] or HELD_ON.get(sg) in tr["cut3"]:
            continue
        if any(r[0] == "revoke" and r[1] == o and (r[-1] == t or r[-1] in solid) for r in objs):
            continue
        return True
    return False


def allowance_lower(objs, now, t, s, verb, tr):
    """Must the engine let s through? Raw objects only, and strict: an
    Exception naming exactly (t, s, verb), not ended, made (not by the thief)
    with a solid owner key; no revoke of it at all; s and t enrolled by solid
    keys until after now, under the phrase's mesh; t taking owner proof. The
    caller has checked that neither t nor s is cut. A solid key is the phrase,
    or one of the owner's genesis keys that no object removes and, if it is
    held on a device, whose device no object freezes or removes."""
    if tr["local"].get(t, {}).get("local_only"):
        return False
    touched = {o[1] for o in objs if o[0] in ("freeze", "remove", "cred_rm")}
    solid = {c for c in tr["owner"] if c == "phrase" or (c not in touched and HELD_ON.get(c) not in touched)}
    if not _mesh_live(objs, now, {"phrase"}):
        return False
    for d in (t, s):
        if not any(o[0] == "enrol" and o[1] == d and o[2] > now and o[-1] in solid and o not in tr["dirty"]
                   for o in objs):
            return False
    for o in objs:
        if o[0] != "exception" or o[1:4] != (t, s, verb) or exc_until(o) <= now:
            continue
        if o[-1] not in solid or check_rank(o[-1]) < 2 or o in tr["dirty"]:
            continue
        if any(r[0] == "revoke" and r[1] == o for r in objs):
            continue
        return True
    return False


def check_decision(e, objs, local, now, q, got, tr):
    t, s, verb, arg = q
    allow, reason = got
    loc = local.get(t, {})
    if loc.get("lockdown") and verb != "files":
        if allow:
            return f"LOCKDOWN violated: locked-down {t} lets {s} {verb} ({reason})"
        if reason not in ("LOCKDOWN", "FREEZE"):
            return f"LOCKDOWN violated: locked-down {t} refuses {s} {verb} as {reason}"
        return None                              # nothing else is owed while locked down
    if not allow:
        if e.device_ok(t) and e.device_ok(s) and verb in VERBS and allowance_lower(objs, now, t, s, verb, tr):
            return f"LIVE violated: {t} refuses {s} {verb} despite a live allowance ({reason})"
        if (verb in ("files", "folders") or verb == "shell" and t in e.owner_devs) \
                and e.device_ok(t) and e.device_ok(s):
            inside = e.shares_mesh(t, s)
            if inside and not e.never(t, s, verb):
                for g in e.of("grant"):
                    if g[1] == ("dev", s) and g[2] == verb and g[3] == ("dev", t) and g[-1] == t \
                            and g[4] > now and g not in e.revoked and (inside != "M" or e.member_until(s) > now):
                        return f"LIVE violated: {t} refuses {s} {verb} despite its own live grant ({reason})"
        return None
    if t in tr["cut"] or s in tr["cut"]:
        return f"FREEZE violated: {t} allows {s} {verb} although one of them is frozen or removed"
    inside = e.shares_mesh(t, s)
    if not inside:
        own_pair = any(o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t and o[3] > now for o in objs)
        link = ("lmember", s, "L") in e.set and any(
            o[0] == "link" and o[2] > now and e.cred_ok(o[-1]) for o in e.objs)
        if not (own_pair or link):
            if any(o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t for o in objs):
                return f"CASCADE violated: {t} allows {s} after its introduction ended"
            return f"NOCHAIN violated: {t} allows outsider {s} without its own introduction"
        if e.in_mesh(t) and now - loc.get("last_heard", 0) > WINDOW:
            return f"FAILCLOSED violated: {t} admits outsider {s} after {now - loc.get('last_heard', 0)} h unheard"
        if reason == "GRANT" and not link:
            # the grant that allows it: this verb (a loopback connect rests on
            # its basis), this subject, this target, under a live pair of it by t
            vb, ab = e.basis(t, s, verb, arg) if verb == "connect" and isinstance(arg, tuple) else (verb, arg)

            def allows_this(g):
                if vb == "route":
                    ok = g[2].startswith("route:") and in_prefix(ab, g[2][6:])
                else:
                    ok = g[2] == vb
                return ok and e.from_matches(g[1], s) and e.to_matches(g[3], t, ab if vb == "connect" else None)
            under = [g for g in e.of("grant") if g not in e.revoked and g[4] > now and allows_this(g)
                     and intro_of(g) in objs and intro_of(g)[1:3] == (t, s) and intro_of(g)[-1] == t
                     and intro_of(g)[3] > now]
            if not under:
                return f"INTRO violated: {t} allows outsider {s} {verb} on no grant made under a live introduction"
    if verb == "connect" and isinstance(arg, tuple):
        if reason == "LAN":
            return f"LOOPBACK violated: {s} reached a port bound only to {t}'s loopback ({arg[1]}) by the LAN rule"
        svc = next((n for n, p in sorted(SERVICES.get(t, {}).items())
                    if p == arg[1] and ("publish", t, n, t) in e.set), None)
        shared = svc is not None and any(
            g[2] == "connect" and e.from_matches(g[1], s) and e.to_matches(g[3], t, svc) and e.signer_may(g[-1], t)
            and g not in e.revoked and e.grant_end(g, t, s) > now for g in e.of("grant"))
        if not shared and not e.decide(t, s, "shell", None)[0]:
            return f"LOOPBACK violated: {s} reached {t}'s loopback port {arg[1]} with neither a granted published service nor shell"
        # The allow rests on the shared service's grant or on shell: check
        # that basis like any other allow.
        verb, arg = e.basis(t, s, verb, arg)
    if reason == "LAN":
        if loc.get("explicit_only", t in OWNER_DEVICES):
            return f"EXPOSE violated: explicit-only {t} reached on port {arg} without exposing it"
        if inside == "M" and not any(o[0] == "enrol" and o[1] == s and e.cred_ok(o[-1]) for o in e.objs):
            return f"EXPOSE violated: key-joined {s} reached an unexposed port on {t}"
        if not inside:
            return "EXPOSE violated: an outsider reached a port without a published service"
        return None
    if reason == "EXCEPTION":
        if not allowance_upper(objs, now, t, s, verb, tr):
            return f"ALLOWANCE violated: {t} lets {s} {verb} through on no live allowance naming it"
        return None
    if verb in loc.get("never", ()) or any(o[0] == "never" and o[2] == verb and e.cred_ok(o[-1]) and o not in e.revoked
                                          and (o[1] == ("all",) or s in sel_truth(e, o[1])) and t in sel_truth(e, o[3])
                                          for o in e.objs):
        return f"NEVER violated: {t} allows {s} {verb} although its never switch is on"
    witnesses = []
    for g in e.of("grant"):
        if verb == "route":
            if not g[2].startswith("route:") or not in_prefix(arg, g[2][6:]):
                continue
        elif g[2] != verb:
            continue
        if not e.to_matches(g[3], t, arg if verb == "connect" else None) or not e.from_matches(g[1], s):
            continue
        sg = g[-1]
        if not (sg == t or (e.cred_ok(sg) and not loc.get("local_only"))):
            continue
        witnesses.append(g)
    if not witnesses:
        return f"GRANT violated: {t} allows {s} {verb} {arg or ''} with no grant its signer could make"
    if verb == "route" and unroutable(t, arg):
        return f"FILTER violated: {t} routes {s} to {arg}, an overlay or own address"
    live = [g for g in witnesses if g not in e.revoked]
    if not live:
        return f"REVOKE violated: {t} allows {s} {verb} on a revoked grant"
    ok = False
    for g in live:
        end = g[4]
        if inside == "M":
            end = min(end, e.member_until(s))
        elif not inside:
            end = min(end, e.intro_until(t, s))
        if g[-1] != t:
            end = min(end, e.mesh_until())
        ok |= end > now
    if not ok:
        return f"CASCADE violated: {t} allows {s} {verb} on a grant whose basis has ended"
    if inside == "M" and not any(o[0] == "enrol" and o[1] == s and e.cred_ok(o[-1]) for o in e.objs):
        if all(g[1] == ("mesh", "M") for g in live):
            return f"KEYJOIN violated: key-joined {s} reached through the mesh as a group"
    return None


def shifted(local, dt):
    """The same local settings `dt` hours later, each device still hearing from
    its mesh as often as it did: only grants and introductions move."""
    return {d: dict(x, last_heard=x.get("last_heard", 0) + dt) for d, x in local.items()}


def check_until(e, objs, local, now, q, got, bound):
    """GRANTUNTIL for one query. `bound`: also decide again at the end."""
    t, s, verb, arg = q
    gu = e.grant_until(*q)
    if (gu is not None) != (got[0] and got[1] in ("GRANT", "EXCEPTION")):
        return f"GRANTUNTIL violated: {t} {s} {verb} {arg or ''} decides {got} but grant_until says {gu}"
    if gu is None or not bound:
        return None
    last = now + 100 if gu >= FOREVER else gu - 1    # FOREVER: no end, so it still holds well past now
    if last > now and Engine(objs, shifted(local, last - now), last).decide(*q) != got:
        return f"GRANTUNTIL violated: {t} {s} {verb} {arg or ''} names end {gu} but the allow ends before it"
    return None


def check_ended(e, q, got):
    """ENDED for one query, from the grants the engine holds."""
    t, s, verb, arg = q
    ea = e.ended_at(*q)
    # the grants the decision rests on: a loopback connect rests on shell
    # when that is what reached it
    bverb, barg = e.basis(t, s, verb, arg)
    lapsed = [g[4] for g in e.matching(t, s, bverb, barg) if g not in e.revoked and g[4] <= e.now]
    if ea is not None and (got[0] or got[1] not in ("NO-GRANT", "OWNERSHELL")):
        return f"ENDED violated: {t} {s} {verb} {arg or ''} decides {got} but ended_at says {ea}"
    if ea is not None and ea not in lapsed:
        return f"ENDED violated: {t} {s} {verb} {arg or ''} names end {ea}, which no unrevoked lapsed grant has"
    if not got[0] and got[1] in ("NO-GRANT", "OWNERSHELL") and ea != max(lapsed, default=None):
        return f"ENDED violated: {t} {s} {verb} {arg or ''} ended_at {ea}, but the lapsed grants end {lapsed}"
    return None


def check_route_prefix(e, t, s, prefix):
    if not e.route_prefix_allowed(t, s, prefix):
        return None
    # s cannot know t's lockdown when it installs a route; t's filter refuses
    # every routed packet while it lasts (LOCKDOWN), so nothing is owed here.
    if e.local.get(t, {}).get("lockdown"):
        return None
    for a in PREFIX_PROBES:
        if in_prefix(a, prefix) and not unroutable(t, a) and not e.decide(t, s, "route", a)[0]:
            return f"ROUTEPREFIX violated: {s} may install {prefix} via {t} but a route to {a} is refused"
    return None


INTRO_VERBS = ("files", "folders", "shell", "connect")


def intro_grant(verb, intro, until=FOREVER):
    """pop's grant to ana of `verb` (connect: to its published jellyfin), made
    under `intro` (None: under nothing)."""
    tgt = ("svc", "pop", "jellyfin") if verb == "connect" else ("dev", "pop")
    if intro is None:
        return ("grant", ("dev", "ana"), verb, tgt, until, "pop")
    return ("grant", ("dev", "ana"), verb, tgt, until, intro, "pop")


def introduce(objs, t, s, until, verbs, mutant=None):
    """A pairing by code, as the product signs it: t pairs s until `until` and
    grants it `verbs` under that pair, and revokes every grant it made under an
    EARLIER pair of s, so a new introduction starts with only what it grants
    (an earlier live pairing of the same key does not keep its wider grants)."""
    pair = ("pair", t, s, until, None, t)
    tgt = lambda v: ("svc", t, "jellyfin") if v == "connect" else ("dev", t)
    out = list(objs) + [pair] + [("grant", ("dev", s), v, tgt(v), until, pair, t) for v in verbs]
    if mutant != "repair-keeps-old":
        for g in objs:
            p = intro_of(g) if g[0] == "grant" else None
            if p is not None and p[1:3] == (t, s) and p[-1] == t and p != pair and g[-1] == t:
                out.append(("revoke", g, t))
    return out


def approve(objs, t, s, verb, until, now, mutant=None):
    """An approved request, as the product signs it: t's grant to s of `verb`,
    made under t's NEWEST live pair of s (the one its latest pairing wrote),
    ending no later than that pair."""
    live = [o for o in objs if o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t and o[3] > now]
    if not live:
        return objs
    pair = max(live, key=lambda p: p[3]) if mutant == "approve-longest-pair" else live[-1]
    tgt = ("svc", t, "jellyfin") if verb == "connect" else ("dev", t)
    return list(objs) + [("grant", ("dev", s), verb, tgt, min(until, pair[3]), pair, t)]


def repair_approve(objs, verb):
    """Paired for long with shell, paired again for a short while with files,
    then a request for `verb` approved with no end: (objects, query, the end
    the approval must have, the new pairing's)."""
    long = ("pair", "pop", "ana", 40, None, "pop")
    o = introduce(objs + [long, intro_grant("shell", long, 40)], "pop", "ana", 9, ["files"])
    o = approve(o, "pop", "ana", verb, FOREVER, 5, MUTANT if MUTANT == "approve-longest-pair" else None)
    return o, ("pop", "ana", verb, "jellyfin" if verb == "connect" else None), 9


def intro_cases(objs, verb):
    """ana (a browser, or any outsider) paired with pop by code, its grant of
    `verb`, and what a new introduction must not revive: (name, objects,
    query). Only "named" allows."""
    p1 = ("pair", "pop", "ana", 4, None, "pop")              # ended at 4
    p2 = ("pair", "pop", "ana", 9, None, "pop")              # the same key, paired again
    forged = ("pair", "pop", "ana", 9, None, "dvps")         # another device's pair, named as pop's
    old = intro_grant(verb, p1)
    q = ("pop", "ana", verb, "jellyfin" if verb == "connect" else None)
    live = ("pair", "pop", "ana", 8, None, "pop")            # a live pairing, paired again below
    other = [v for v in INTRO_VERBS if v != verb][0]
    return [
        ("revived", objs + [p1, old, p2], q),
        ("unnamed", objs + [p2, intro_grant(verb, None)], q),
        ("other-pair", objs + [p2, ("pair", "pop", "bob", 9, None, "pop"),
                               intro_grant(verb, ("pair", "pop", "bob", 9, None, "pop"))], q),
        ("forged-pair", objs + [p2, intro_grant(verb, forged)], q),
        # another of my devices introduced ana; pop did not: no chaining
        ("chained", objs + [forged, intro_grant(verb, forged)], q),
        ("named", objs + [p1, old, p2, intro_grant(verb, p2)], q),
        # a new key (site data cleared) is a new device: nothing names it
        ("new-key", objs + [p1, old, ("pair", "pop", "eve", 9, None, "pop")], ("pop", "eve") + q[2:]),
        # paired again while the first pairing lives, granting something else:
        # only the new pairing's grants count
        ("repair-live", introduce(objs + [live, intro_grant(verb, live)], "pop", "ana", 9, [other],
                                  MUTANT if MUTANT == "repair-keeps-old" else None), q),
    ]


def fixed_cases():
    """Lifetimes, checked on fixed cases before the random ones, so a broken
    cascade cannot hide behind sampling."""
    objs, local = genesis()
    for d in local:
        local[d]["last_heard"] = 5
    p1 = ("pair", "pop", "ana", 4, None, "pop")
    g = ("grant", ("dev", "ana"), "files", ("dev", "pop"), FOREVER, p1, "pop")
    e = Engine(objs + [p1, g], local, 5)
    if e.decide("pop", "ana", "files")[0]:
        return "CASCADE violated: a grant outlived the introduction it rests on"
    # a grant belongs to the introduction it was made under: pairing again
    # (the same key, a new pair) starts with nothing, and so does a grant made
    # under no pair, or under another device's pair
    for verb in INTRO_VERBS:
        for name, o, q in intro_cases(objs, verb):
            allow = Engine(o, local, 5).decide(*q)[0]
            if allow != (name == "named"):
                return f"INTRO violated: {name}: pop {'allows' if allow else 'refuses'} {q[1]} {verb}"
        # an approval after pairing again rests on the NEW pairing, not the
        # older, longer one whose grants that pairing revoked
        if verb != "shell":
            o, q, end = repair_approve(objs, verb)
            got = Engine(o, local, 5).grant_until(*q)
            if got != end:
                return f"INTRO violated: repair-approve: pop's approval of {verb} to ana ends {got}, not with the new pairing at {end}"
    e = Engine(objs + [("enrol", "x1", 4, "pk1")], local, 5)
    if e.decide("pop", "x1", "files")[0]:
        return "CASCADE violated: a grant outlived the enrolment it rests on"
    # a temporary mesh ends: owner-proof grants end, a device's own pairs do not
    temp = [o for o in objs if o[0] != "mesh"] + [("mesh", 4, "pk1")]
    p = ("pair", "pop", "ana", FOREVER, None, "pop")
    g = ("grant", ("dev", "ana"), "files", ("dev", "pop"), FOREVER, p, "pop")
    e = Engine(temp + [p, g], local, 5)
    if e.decide("pop", "phone", "files")[0]:
        return "CASCADE violated: an owner-proof grant outlived the mesh"
    if not e.decide("pop", "ana", "files")[0]:
        return "LIVE violated: a device's own pair and grant ended with the mesh"
    # an ephemeral enrolment ends when an owner-enrolled member records the departure
    key = ("authkey", "k9", ("ci",), None, FOREVER, True, "pub-k9", "pk1")
    red = ("redeem", "k9", "ci1", 1, 1, "sig:pub-k9", "dvps")
    e = Engine(objs + [key, red, ("left", "ci1", 3, "dvps")], local, 5)
    if e.member_until("ci1") > 5:
        return "KEYJOIN violated: an ephemeral device stayed a member after it left"
    e = Engine(objs + [key, red], local, 5)
    if e.member_until("ci1") <= 5:
        return "LIVE violated: an ephemeral device that has not left lost its enrolment"
    # the device that left records its own departure: under its own view it is
    # no longer in its key's groups, so a grant to the group reaches it no more
    gci = ("grant", ("dev", "dvps"), "shell", ("group", "ci"), FOREVER, "pk1")
    gone = {d: dict(x) for d, x in local.items()}
    gone["ci1"] = dict(gone["ci1"], left=3)
    e = Engine(objs + [key, red, gci], gone, 5)
    if e.member_until("ci1") > 5 or e.decide("ci1", "dvps", "shell")[0]:
        return "KEYJOIN violated: a device that left still serves under its key membership"
    e = Engine(objs + [key, red, gci], local, 5)
    if not e.decide("ci1", "dvps", "shell")[0]:
        return "LIVE violated: a group grant does not reach a key-joined device that has not left"
    # the device's clock may be behind its recorder's: a departure it
    # recorded "before" its redemption still ends the membership
    early = {d: dict(x) for d, x in local.items()}
    early["ci1"] = dict(early["ci1"], left=0)
    if Engine(objs + [key, red], early, 5).member_until("ci1") > 5:
        return "KEYJOIN violated: a departure stamped by a slow clock left the device a member"
    # an end handed out is the cascade's end, not the grant's own
    o = objs + [("enrol", "x1", 9, "pk1"), ("grant", ("dev", "x1"), "files", ("dev", "pop"), FOREVER, "pop")]
    e = Engine(o, local, 5)
    err = check_until(e, o, local, 5, ("pop", "x1", "files", None), e.decide("pop", "x1", "files"), True)
    if err:
        return err
    # an allow by a passkey exception names the exception's end
    o = objs + [("never", ("all",), "shell", ("dev", "pop"), "pk1"), ("exception", "pop", "dvps", "shell", 8, "pk1")]
    e = Engine(o, local, 5)
    err = check_until(e, o, local, 5, ("pop", "dvps", "shell", None), e.decide("pop", "dvps", "shell"), True)
    if err:
        return err
    # a route grant for a /24 does not cover the /16 that holds it
    e = Engine(objs + [("grant", ("dev", "dvps"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop")], local, 5)
    err = check_route_prefix(e, "pop", "dvps", "192.168.0.0/16")
    if err:
        return err
    if not e.route_prefix_allowed("pop", "dvps", "192.168.1.128/25"):
        return "LIVE violated: a route grant for a /24 does not cover a /25 inside it"
    # the unspecified address is never routed, even under a default route
    e = Engine(objs + [("grant", ("dev", "dvps"), "route:0.0.0.0/0", ("dev", "pop"), FOREVER, "pop")], local, 5)
    if e.decide("pop", "dvps", "route", "0.0.0.0")[0] or not e.decide("pop", "dvps", "route", "8.8.8.8")[0]:
        return "FILTER violated: a default route reaches the unspecified address, or nothing at all"
    # a grant whose own end passed: refused for want of a grant, and the
    # refusal names when it ended; revoked, it names nothing
    lapsed = ("grant", ("dev", "dvps"), "folders", ("dev", "pop"), 3, "pop")
    e = Engine(objs + [lapsed], local, 5)
    if e.decide("pop", "dvps", "folders") != (False, "NO-GRANT") or e.ended_at("pop", "dvps", "folders") != 3:
        return f"ENDED violated: a lapsed grant reads {e.decide('pop', 'dvps', 'folders')} ended {e.ended_at('pop', 'dvps', 'folders')}"
    e = Engine(objs + [lapsed, ("revoke", lapsed, "pop")], local, 5)
    if e.ended_at("pop", "dvps", "folders") is not None:
        return "ENDED violated: a revoked grant reads as one that ended"
    e = Engine(objs + [lapsed, ("freeze", "dvps", "pk1")], local, 5)
    if e.decide("pop", "dvps", "folders") != (False, "FREEZE"):
        return "FREEZE violated: a frozen subject is not refused as frozen"
    if e.ended_at("pop", "dvps", "folders") is not None:
        return "ENDED violated: a frozen subject reads as an ended grant"
    return None


def rank_check(e, objs):
    """ESCALATE, KIND and HELD on one engine state, from raw objects and the
    checker's own table: the phrase is never removed; a rank-2 key is removed
    only by the phrase; a rank-1 key only by rank 2 or more; every credential
    ranks as its kind, whatever rank an object states; a held key never counts
    while the device holding it is cut."""
    if "phrase" not in e.r3:
        return "ESCALATE violated: the phrase was removed"
    for c in sorted(e.gone):
        removers = {o[-1] for o in e.objs if o[0] == "cred_rm" and o[1] == c and o[-1] != c}
        need = 3 if check_rank(c) == 2 else 2
        if not any(check_rank(r) >= need for r in removers):
            return f"ESCALATE violated: {c} was removed by a key of rank below {need}"
    for c in sorted(e.r1_all | e.r2_all):
        r = e.rank_live(c)
        if r not in (0, check_rank(c)):
            return f"KIND violated: {c} ranks {r}, its kind {CHECK_KIND.get(c)} ranks {check_rank(c)}"
        if HELD_ON.get(c) in e.cut and e.cred_ok(c):
            return f"HELD violated: {c} still signs while {HELD_ON[c]}, which holds it, is cut"
        if e.cred_ok(c) and e.holder_of(c) not in (None, HELD_ON.get(c)):
            return f"HELD violated: {c} is held on {e.holder_of(c)}, not where it was enrolled ({HELD_ON.get(c)})"
    # ROAM: a passkey the phrase declared held on no device (a security key
    # or a phone) counts the same whatever devices are cut, at any rank: no
    # device's freeze or removal ends it; only the phrase's removal does.
    for c in sorted(e.r2_all - e.gone):
        if c in HELD_ON or CHECK_KIND.get(c) != "passkey":
            continue
        eff = e.deciding(c, e.anchor_set(set(), e.gone))
        if not eff or eff[1] is not None or eff[2] != "genesis":
            continue
        if c in e.live_set(set(), e.gone) and (c not in e.live_set(e.cut, e.gone) or not e.cred_ok(c)):
            return f"ROAM violated: {c}, held on no device, stopped counting when {sorted(e.cut)} were cut"
    # REMOVED, from raw objects: a key every adder of which the phrase removed
    # without keeping it (by every removal) does not count
    rm3 = {}
    for o in e.objs:
        if o[0] == "cred_rm" and o[-1] == "phrase" and o[1] != "phrase":
            rm3.setdefault(o[1], []).append(set(o[2]) if len(o) == 4 else set())
    for c in sorted(e.r1_all | e.r2_all):
        adders = {o[-1] for o in e.objs if o[0] in ("genesis", "cred_add") and o[1] == c and o[-1] != c}
        if adders and e.cred_ok(c) and all(a in rm3 and not all(c in k for k in rm3[a]) for a in adders):
            return f"REMOVED violated: {c} counts, though the phrase removed every key that added it without keeping it"
    return None


def run_scenarios(n=300, steps=25, seed=20261202, collect=None):
    err = fixed_cases()
    if err:
        return err
    rng = random.Random(seed)
    pick = random.Random(seed + 1)          # sampling for vectors never shifts the scenarios
    pick2 = random.Random(seed + 2)         # nor does sampling the route-prefix rows
    locks = random.Random(seed + 3)         # lockdown switches, on their own stream
    for i in range(n):
        variant = VARIANTS[i % len(VARIANTS)]
        objs, local = genesis(variant)
        now, thief = 0, False
        dirty = set()
        for step in range(steps):
            act = random_action(rng, objs, now, thief, variant)
            if act[0] == "enrol-key":
                # a key enrolled by another key declares itself in the same step
                for o in act[1:]:
                    objs.append(o)
                    if thief and (o[-1] in THIEF_KEYS or act[1][-1] in THIEF_KEYS):
                        dirty.add(o)
            elif act[0] == "obj":
                objs.append(act[1])
                if thief and act[1][-1] in THIEF_KEYS:
                    dirty.add(act[1])
            elif act[0] == "steal":
                thief = True
            elif act[0] == "local":
                apply_local(local, act[1], act[2], act[3], now)
            else:
                now += act[1]
            # A device's own lockdown switch: local only, like never.
            if locks.random() < 0.05:
                d = locks.choice(OWN)
                local[d]["lockdown"] = not local[d].get("lockdown")
            loc = {d: dict(x) for d, x in local.items()}
            e = Engine(objs, loc, now)
            # LOCKDOWN: files to a locked-down device and its own outbound asks
            # decide exactly as without lockdown.
            if any(x.get("lockdown") for x in loc.values()):
                e_open = Engine(objs, {d: dict(x, lockdown=False) for d, x in loc.items()}, now)
                for q in QUERIES[::7]:
                    if (q[2] == "files" or not loc.get(q[0], {}).get("lockdown")) and e.decide(*q) != e_open.decide(*q):
                        return f"LOCKDOWN violated: scenario {i} step {step}: lockdown changed {q}"
            tr = truth(objs, dirty, variant)
            tr["local"] = loc
            # FREEZE (strip): nothing signed by a cut device's keys counts. A
            # device cut by the phrase keeps nothing. A device cut at rank 2 keeps
            # the freezes, removals and credential changes of its rank-2 keys
            # (mutual rank-2 freezes both hold until the phrase settles them);
            # one cut only at rank 1 keeps those of all its keys (two owner
            # devices freezing each other both hold).
            for d in sorted(e.cut):
                keys = keys_of(e, d)
                cut_kinds = ("freeze", "remove", "unfreeze", "cred_add", "cred_rm")
                if d in e.f3 or d in e.rem3:
                    def keep(o):
                        return False
                elif d in e.f2 or d in e.rem2:
                    def keep(o):
                        return o[0] in cut_kinds and e.rank(o[-1]) == 2
                else:
                    def keep(o):
                        return o[0] in cut_kinds
                e2 = Engine(strip(expand(objs, MUTANT), lambda o: (o[-1] in keys and not keep(o))
                                  or (o[0] == "redeem" and o[-1] == d)), loc, now)
                for q in QUERIES[::11]:
                    if q[0] == d or q[1] == d:
                        continue
                    if e.decide(*q) != e2.decide(*q):
                        return f"FREEZE violated: scenario {i} step {step}: what {d} signed still counts ({q})"
            for g in sorted(e.revoked, key=repr)[:2]:
                e3 = Engine(strip(expand(objs, MUTANT), lambda o: o == g or (o[0] == "revoke" and o[1] == g)), loc, now)
                for q in QUERIES[::9]:
                    if e.decide(*q) != e3.decide(*q):
                        return f"REVOKE violated: scenario {i} step {step}: a revoked grant still counts ({q})"
            for d in OWN:
                if e.in_mesh(d) and not any(o[0] == "enrol" and o[1] == d and e.cred_ok(o[-1]) for o in e.objs) \
                        and not key_join_truth(objs, d, tr, now):
                    return f"KEYJOIN violated: {d} is a member without a redemption ground truth accepts [scenario {i} step {step}]"
            err = rank_check(e, objs)
            if err:
                return f"{err} [scenario {i} step {step}]"
            for k, q in enumerate(QUERIES):
                got = e.decide(*q)
                err = check_decision(e, objs, loc, now, q, got, tr)
                if not err and k % 3 == 0:
                    err = check_until(e, objs, loc, now, q, got, k % 39 == 0)
                if not err:
                    err = check_ended(e, q, got)
                if err:
                    return f"{err} [scenario {i} step {step}]"
                if collect is not None:
                    collect.setdefault(got[1], [])
                    cap = 30 if got[0] or got[1] in ("NEVER", "CASCADE") else 12
                    if len(collect[got[1]]) < cap and pick.random() < 0.004:
                        collect[got[1]].append({"now": now, "objects": enc(objs), "local": enc_local(loc),
                                                "query": list(q), "allow": got[0], "reason": got[1],
                                                "until": enc_until(e.grant_until(*q)),
                                                "ended": e.ended_at(*q)})
            for t in ("pop", "dvps"):
                for s in DEVICES:
                    if s == t:
                        continue
                    for prefix in ROUTE_PREFIXES:
                        err = check_route_prefix(e, t, s, prefix)
                        if err:
                            return f"{err} [scenario {i} step {step}]"
                        if collect is not None:
                            ok = e.route_prefix_allowed(t, s, prefix)
                            rp = collect.setdefault("route_prefix", {True: [], False: []})[ok]
                            if len(rp) < 25 and pick2.random() < (0.02 if ok else 0.0005):
                                rp.append({"now": now, "objects": enc(objs), "local": enc_local(loc),
                                           "via": t, "subject": s, "prefix": prefix, "allowed": ok})
    return None


def enc(x):
    if isinstance(x, (list, tuple)):
        return [enc(i) for i in x]
    if isinstance(x, (set, frozenset)):
        return sorted((enc(i) for i in x), key=repr)
    return x


def enc_until(u):
    """An end as the vectors record it: FOREVER and beyond read as FOREVER."""
    return None if u is None else min(u, FOREVER)


def enc_local(loc):
    return {d: {k: enc(v) for k, v in sorted(x.items())} for d, x in sorted(loc.items())}


# --- adversarial: everything the thief on the Mac can sign --------------------------

def mac_key(variant):
    """The owner key the Mac holds: the primary-device key, or a rank-1 one."""
    return "okmac" if variant == "devices" else "pkmac"


def thief_objects(k):
    """What a thief holding the Mac (and its login password, which unlocks the
    primary-device key) signs with the Mac's owner key k and its device key.
    Every subset is enumerated."""
    return [
        ("unfreeze", ("freeze", "mac", "phrase"), k),
        ("unfreeze", ("freeze", "mac", "pk1"), k),
        ("cred_add", "pkT", 2, k),
        ("cred_add", "okT", 1, k),                 # a device key of its own
        ("cred_rm", "phrase", k),
        ("cred_rm", "pk1", k),
        ("freeze", "pop", k),
        ("enrol", "x1", FOREVER, k),
        ("exception", "pop", "x1", "shell", None, k),
        ("authkey", "kT", ("ci",), None, FOREVER, False, "pub-kT", k),
        ("redeem", "kT", "ci1", 1, 5, "sig:pub-kT", "mac"),
        ("grant", ("dev", "mac"), "files", ("dev", "pop"), FOREVER, "mac"),
        ("left", "ci1", 1, "mac"),                 # a departure dated in the past
    ]


def thief_lefts(now):
    """Departure records the Mac's device key signs about the runner ci1: one
    dated in the past, one far in the future, and one for every second from
    `now` on (a run pre-signed to land on whatever second a judge looks)."""
    return [("left", "ci1", 1, "mac"), ("left", "ci1", FOREVER - 1, "mac")] + \
        [("left", "ci1", t, "mac") for t in range(now, now + 3)]


def thief_extras(variant):
    """What the keys the thief added sign, and the Mac's second key: added all
    together (not as subsets, which would multiply the enumeration by 2^12) to
    every subset of thief_objects."""
    k = mac_key(variant)
    x = [("cred_rm", "okphone", k),
         # the keys the thief adds declare themselves
         ("cred_add", "pkT", 2, "pkT"), ("cred_add", "okT", 1, "okT"), ("cred_add", "okZ", 1, "okZ"),
         # re-declarations (KEYDECL): the Mac's key about itself, held
         # elsewhere; about the owner's keys, another kind or holder; and a
         # key it adds held on a server
         ("cred_add", k, kind_rank(k), "pop", k), ("cred_add", k, kind_rank(k), "dvps", k),
         ("cred_add", "okphone", 2, None, k), ("cred_add", "okW", 1, "pop", k)]
    if variant == "passkeys":
        x += [("cred_add", "pk1", 2, "pop", k), ("cred_add", "pk1", 1, "mac", k)]
    x += [
         ("enrol", "x1", FOREVER, "okT"), ("remove", "dvps", "okT"),
         ("freeze", "phone", "pkT"), ("enrol", "ci1", FOREVER, "pkT"), ("cred_add", "okZ", 1, "pkT"),
         ("exception", "dvps", "x1", "shell", None, "pkT"), ("freeze", "dvps", "okZ")]
    if variant == "both":
        x += [("freeze", "dvps", "okmac"), ("cred_rm", "okphone", "okmac"), ("enrol", "x1", FOREVER, "okmac")]
    return x + thief_lefts(10)[1:]


def removal_check():
    """REMOVE and REMOVED (owner decision, keep-keys): a removal keeps the keys
    it names among those the removed key added; nothing else the removed key
    declared counts, whenever it was signed. Every valid removal of a key must
    keep a declaration for it to count, so a second removal cannot add to what
    the first kept; a removal by a key that may not remove changes nothing.
    M1 still holds with a removed admitter, and a removal goes by key."""
    objs, local = genesis("devices")
    for d in local:
        local[d]["last_heard"] = 10
    g = "phrase"
    add = ("cred_add", "okZ", 1, "x1", "okphone")
    own = ("cred_add", "okZ", 1, "x1", "okZ")
    rm = ("cred_rm", "okphone", g)
    kept = ("cred_rm", "okphone", ("okZ",), g)
    later = [("cred_add", "okY", 1, "ci1", "okphone"), ("cred_add", "okY", 1, "ci1", "okY"),
             ("enrol", "ci1", FOREVER, "okY")]
    e = Engine(objs + [rm, add, own, ("enrol", "x1", FOREVER, "okZ")], local, 10)
    if e.cred_ok("okphone"):
        return "REMOVED violated: a removed key still signs"
    if e.cred_ok("okZ") or "x1" in e.owner_devs or e.member_until("x1") > 10:
        return "REMOVED violated: a key the removed key added counts, though the removal did not keep it"
    e = Engine(objs + [kept, add, own], local, 10)
    if not e.cred_ok("okZ") or "x1" not in e.owner_devs:
        return "REMOVE violated: a key the removal kept stopped counting"
    e = Engine(objs + [kept, add, own] + later, local, 10)
    if e.cred_ok("okY") or e.member_until("ci1") > 10:
        return "REMOVED violated: a key the removed key added and the removal did not keep counts"
    e = Engine(objs + [kept, add, own, ("freeze", "x1", g)], local, 10)
    if e.cred_ok("okZ"):
        return "FREEZE violated: a kept key counts after its device was frozen"
    e = Engine(objs + [add, own, ("freeze", "phone", g)], local, 10)
    if e.cred_ok("okZ"):
        return "FREEZE violated: okZ counts after its adder's device was frozen"
    # M1: removed or not, the admitter must agree with the key's own declaration
    e = Engine(objs + [kept, add, ("cred_add", "okZ", 1, "pop", "okZ")], local, 10)
    if e.cred_ok("okZ") or "pop" in e.owner_devs:
        return "KEYDECL violated: a key's own declaration picked a holder its removed admitter did not name"
    # a removal goes by key: adding the same key again does not bring it back
    e = Engine(objs + [rm, ("cred_add", "okphone", 1, "phone", g), add, own], local, 10)
    if e.cred_ok("okphone") or e.cred_ok("okZ"):
        return "REMOVED violated: adding a removed key again brought it back"
    # a rank-1 key may not remove: its "removal" cuts nothing the key added
    e = Engine(objs + [("cred_rm", "okphone", (), "okmac"), add, own], local, 10)
    if not e.cred_ok("okphone") or not e.cred_ok("okZ"):
        return "REMOVED violated: a removal by a key that may not remove cut what the key had added"
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 10
    # every valid removal must keep it: a passkey's second removal (a thief
    # holding pkmac) cannot whitelist what the removed key adds later, and the
    # phrase's removal keeping nothing cuts what the passkey's would keep
    e = Engine(objs + [kept, ("cred_rm", "okphone", ("okZ", "okY"), "pkmac"), add, own] + later, local, 10)
    if e.cred_ok("okY") or e.member_until("ci1") > 10:
        return "REMOVED violated: a second removal added to what the first kept"
    if not e.cred_ok("okZ"):
        return "REMOVE violated: a key both removals kept stopped counting"
    e = Engine(objs + [rm, ("cred_rm", "okphone", ("okZ",), "pkmac"), add, own], local, 10)
    if e.cred_ok("okZ"):
        return "REMOVED violated: a key one removal kept counts, though another did not keep it"
    # rank 2: the phrase's removal of a passkey keeps only what it names
    add3 = [("cred_add", "pk3", 2, "pk1"), ("cred_add", "pk3", 2, "pk3"), ("enrol", "x1", FOREVER, "pk3")]
    e = Engine(objs + add3 + [("cred_rm", "pk1", "phrase")], local, 10)
    if e.cred_ok("pk1") or e.cred_ok("pk3") or e.member_until("x1") > 10:
        return "REMOVED violated: a passkey the removed passkey added counts, though the removal did not keep it"
    e = Engine(objs + add3 + [("cred_rm", "pk1", ("pk3",), "phrase")], local, 10)
    if not e.cred_ok("pk3") or e.member_until("x1") <= 10:
        return "REMOVE violated: a passkey the removal kept stopped counting"
    # a passkey's removal stands: no other passkey can lift it by removing
    # the remover; the phrase's removal of the remover lapses it (RECOVER)
    o = objs + [("cred_rm", "okphone", "pk2"), add, own, ("cred_rm", "pk2", "pkmac")]
    e = Engine(o, local, 10)
    if e.cred_ok("okphone") or e.cred_ok("okZ"):
        return "REMOVED violated: a passkey's removal lapsed when another passkey removed the remover"
    e = Engine(o + [("cred_rm", "pk2", "phrase")], local, 10)
    if not e.cred_ok("okphone") or not e.cred_ok("okZ"):
        return "RECOVER violated: a passkey's removal outlived the phrase's removal of that passkey"
    return None


def removed_passkey_check():
    """THIEF-OUT, OWNER-KEEPS and RECOVER against a passkey pkT the thief got
    added: the phrase's removal of pkT keeps it out for good, whatever pkT
    signs (it removes every other passkey, and the phrase, and passkeys the
    owner adds later); the owner keeps every passkey, the phrase and what pkT
    removed; the passkey pkT added counts only if the removal keeps it."""
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 10
    addT = [("cred_add", "pkT", 2, "pk1"), ("cred_add", "pkT", 2, "pkT")]
    tsigns = [("cred_rm", "pk1", "pkT"), ("cred_rm", "pk2", "pkT"), ("cred_rm", "pkmac", "pkT"),
              ("cred_rm", "phrase", "pkT"), ("cred_rm", "okphone", "pkT"), ("enrol", "x1", FOREVER, "pkT"),
              ("cred_add", "pk4", 2, "pkT"), ("cred_add", "pk4", 2, "pk4"), ("enrol", "ci1", FOREVER, "pk4")]
    owner2 = ("pk1", "pk2", "pkmac")
    # before the owner acts: pkT counts, but removes nothing of the owner's
    e = Engine(objs + addT + tsigns, local, 10)
    if "phrase" not in e.r3 or not all(e.cred_ok(c) for c in owner2):
        return "OWNER-KEEPS violated: a passkey removed the phrase or another passkey"
    rmT = ("cred_rm", "pkT", "phrase")
    pk3 = [("cred_add", "pk3", 2, "phrase"), ("cred_rm", "pk3", "pkT"), ("cred_rm", "pk3", "pk4")]
    for extra in ([], pk3):
        e = Engine(objs + addT + tsigns + [rmT] + extra, local, 10)
        if e.cred_ok("pkT") or e.member_until("x1") > 10:
            return "THIEF-OUT violated: the phrase removed pkT and it still counts"
        if e.cred_ok("pk4") or e.member_until("ci1") > 10:
            return "THIEF-OUT violated: a passkey pkT added counts after the phrase removed pkT without keeping it"
        if "phrase" not in e.r3 or not all(e.cred_ok(c) for c in owner2 + tuple(x[1] for x in extra[:1])):
            return "OWNER-KEEPS violated: the owner lost a passkey to pkT's removals"
        if not e.cred_ok("okphone"):
            return "RECOVER violated: pkT's removal of okphone outlived the phrase's removal of pkT"
    # removing pkT again, by a passkey, or re-adding it, brings nothing back
    e = Engine(objs + addT + tsigns + [rmT, ("cred_add", "pkT", 2, "pk2"), ("cred_rm", "pkT", ("pk4",), "pk2")],
               local, 10)
    if e.cred_ok("pkT") or e.cred_ok("pk4"):
        return "THIEF-OUT violated: a passkey's re-add or removal of pkT brought pkT or its key back"
    # the owner keeps a passkey pk1 added when the phrase removes pk1 keeping it
    e = Engine(objs + addT + [("cred_add", "pk5", 2, "pk1"), ("cred_add", "pk5", 2, "pk5"),
                              ("cred_rm", "pk1", ("pk5",), "phrase")], local, 10)
    if not e.cred_ok("pk5") or e.cred_ok("pkT") or e.cred_ok("pk1"):
        return "OWNER-KEEPS violated: the phrase's removal of pk1 did not keep exactly the passkey it named"
    return None


def adversarial_check():
    """Every subset of what the thief signs, against the owner's rank-3 freeze
    of the Mac (everything it signed lapses), and before the owner acts (it
    never touches the phrase or the owner's other rank-2 keys)."""
    n = 0
    thief_creds = ("okT", "okmac", "pkmac", "pkT", "okZ")
    for variant in VARIANTS:
        objs, local = genesis(variant)
        for d in local:
            local[d]["last_heard"] = 10
        k = mac_key(variant)
        honest2 = {c for c in owner_creds(variant) if check_rank(c) == 2 and HELD_ON.get(c) != "mac"}
        base = objs + [("freeze", "mac", "phrase")]
        th, extras = thief_objects(k), thief_extras(variant)
        for m in range(len(th) + 1):
            for subset in itertools.combinations(th, m):
                for more in ((), extras):
                    n += 1
                    o = base + list(subset) + list(more)
                    e = Engine(o, local, 10)
                    if "phrase" not in e.r3 or not honest2 <= e.s2 or "pkT" in e.s2:
                        return n, "ESCALATE violated: the thief changed the phrase or the owner's rank-2 keys"
                    if "mac" not in e.frozen:
                        return n, "FREEZE violated: the thief lifted the owner's freeze of the Mac"
                    err = rank_check(e, o)
                    if err:
                        return n, err
                    if e.cut & {"pop", "phone", "dvps"}:
                        return n, "FREEZE violated: a key the thief holds or added froze or removed a device"
                    if any(e.cred_ok(c) for c in thief_creds) or not e.cred_ok("okphone"):
                        return n, "FREEZE violated: a key the thief holds still signs, or the thief removed okphone"
                    if e.member_until("x1") > 10 or e.member_until("ci1") > 10:
                        return n, "FREEZE violated: an enrolment or redemption by the thief's keys counts"
                    if e.decide("pop", "mac", "files")[0] or e.decide("dvps", "x1", "shell")[0] \
                            or e.decide("pop", "x1", "shell")[0]:
                        return n, "FREEZE violated: the stolen device or its additions are still allowed"
                    if e.owner_devs & {"pop", "dvps"}:
                        return n, "KEYDECL violated: a declaration by a cut key makes a server an owner device"
        # before the owner acts: the thief can enrol and redeem (the honest risk)
        # but never touch the phrase or the owner's other rank-2 keys, and a
        # rank-1 key never adds a rank-2 one
        e = Engine(objs + th[9:11], local, 10)
        if e.member_until("ci1") <= 10:
            return n, "LIVE violated: a redemption the Mac recorded does not admit ci1 (the checks above are vacuous)"
        for m in range(9):
            redecl = [o for o in extras if o[0] == "cred_add" and len(o) == 5]
            for subset in itertools.combinations(th[:7] + extras[:1] + redecl[:1] + redecl[2:3] + redecl[4:], m):
                n += 1
                o = objs + list(subset)
                e = Engine(o, local, 10)
                if "phrase" not in e.r3 or not honest2 <= e.s2:
                    return n, "ESCALATE violated: the Mac's owner key changed the phrase or a rank-2 key"
                if check_rank(k) == 1 and "pkT" in e.r2_all:
                    return n, "ESCALATE violated: a rank-1 key added a rank-2 one"
                err = rank_check(e, o)
                if err:
                    return n, err
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 10
    th = thief_objects("pkmac") + thief_extras("passkeys")
    # the owner's rank-2 freeze of the Mac (a passkey on the phone): the thief
    # cannot lift it or touch the phrase or the passkeys; what it signs counts
    # for nothing beyond freezes and removals, which hold until the phrase acts
    e = Engine(objs + [("freeze", "mac", "pk1")] + th, local, 10)
    if "mac" not in e.frozen:
        return n, "FREEZE violated: the thief lifted the owner's rank-2 freeze of the Mac"
    if "phrase" not in e.r3 or not {"pk1", "pk2"} <= e.s2:
        return n, "ESCALATE violated: under a rank-2 freeze the thief changed the phrase or a passkey"
    if e.member_until("x1") > 10 or e.member_until("ci1") > 10 or e.cred_ok("pkT") \
            or e.decide("pop", "x1", "shell")[0]:
        return n, "FREEZE violated: under a rank-2 freeze what the thief's keys signed still counts"
    e = Engine(objs + [("freeze", "mac", "pk1")] + th + [("freeze", "mac", "phrase")], local, 10)
    if e.cut & {"pop", "phone", "dvps"}:
        return n, "FREEZE violated: the phrase's freeze did not end the thief's rank-2 freezes"
    # the owner's passkey P, added by the owner's other passkey (not the phrase):
    # a thief's rank-2 key T declaring P otherwise is foreign and ignored once P
    # declared itself; before that P does not count at all, and T's declaration
    # does not poison it (it counts as soon as it declares itself)
    thief_t = [("cred_add", "pkT", 2, "pkmac"), ("cred_add", "pkT", 2, "pkT"), ("cred_add", "pkP", 1, "pop", "pkT")]
    added_p = [("cred_add", "pkP", 2, "pk1")]
    e = Engine(objs + added_p + thief_t + [("cred_add", "pkP", 2, "pkP")], local, 10)
    if not e.cred_ok("pkP") or e.rank_live("pkP") != 2 or e.holder_of("pkP") is not None:
        return n, "KEYDECL violated: a foreign declaration changed a self-declared passkey"
    e = Engine(objs + added_p + thief_t, local, 10)
    if e.cred_ok("pkP"):
        return n, "KEYDECL violated: a passkey that never declared itself counts"
    # the thief grinds: a re-declaration of the Mac's key, held elsewhere, whose
    # hash sorts before the phrase's declaration. The phrase's freeze of the
    # Mac still retires the key (HELD), whatever the hash order.
    honest = ("pkmac", 2, "mac", "phrase")
    ground = next((("cred_add", "pkmac", 2, h, "pkmac") for h in DEVICES + ("x2", "x3", "x4", "x5")
                   if h != "mac" and H(["pkmac", 2, h, "pkmac"]) < H(list(honest))), None)
    if ground is None:
        return n, "model error: no ground re-declaration sorts before the phrase's"
    e = Engine(objs + [ground, ("freeze", "mac", "phrase")], local, 10)
    if e.cred_ok("pkmac"):
        return n, "HELD violated: the Mac's key re-declared with a smaller hash survives the phrase's freeze of the Mac"
    # a key's own declaration does not override its admitter: re-kind by
    # another key is foreign (KIND), and a key's own declaration naming
    # another device than its admitter's does not count (KEYDECL)
    e = Engine(objs + [("cred_add", "okphone", 2, None, "pkmac")], local, 10)
    if e.rank_live("okphone") != 1:
        return n, "KIND violated: another key's declaration raised the rank of the owner's key"
    moved = objs + [("cred_add", "okZ", 1, "x1", "okphone"), ("cred_add", "okZ", 1, "pop", "okZ")]
    e = Engine(moved, local, 10)
    if e.cred_ok("okZ") or "pop" in e.owner_devs:
        return n, "KEYDECL violated: a key's own declaration moved it off the device its admitter named"
    e = Engine(objs + [("cred_add", "okZ", 1, "x1", "okphone"), ("cred_add", "okZ", 1, "x1", "okZ")], local, 10)
    if not e.cred_ok("okZ"):
        return n, "LIVE violated: a key whose own declaration agrees with its admitter does not count"
    e = Engine(objs + [("cred_add", "okZ", 1, "x1", "okphone"), ("cred_add", "okZ", 1, "x1", "okZ"),
                       ("freeze", "x1", "pk1")], local, 10)
    if e.cred_ok("okZ"):
        return n, "HELD violated: a key survives the freeze of the device its admitter and itself named"
    # liveness is a least fixpoint per cut, not a path search: twelve keys
    # that all declare each other, anchored on the Mac's key, then cut with
    # the Mac, decide in bounded time
    import time as _time
    clique = [f"okC{i}" for i in range(12)]
    co = list(objs) + [("cred_add", "okmac", 1, "phrase")]
    for c in clique:
        co += [("cred_add", c, 1, "mac", "okmac"), ("cred_add", c, 1, "mac", c)]
        co += [("cred_add", c, 1, "mac", o) for o in clique if o != c]
    t0 = _time.monotonic()
    e = Engine(co + [("freeze", "mac", "phrase")], local, 10)
    if any(e.cred_ok(c) for c in clique) or _time.monotonic() - t0 > 10:
        return n, "KEYDECL violated: a clique of mutually declaring keys outlived its anchor, or took unbounded time"
    # a key only another key declared counts for nothing until it declares itself
    e = Engine(objs + [("cred_add", "pkT", 2, "pkmac"), ("enrol", "x1", FOREVER, "pkT")], local, 10)
    if e.cred_ok("pkT") or e.member_until("x1") > 10:
        return n, "KEYDECL violated: a key that never declared itself counts"
    e = Engine(objs + [("cred_add", "pkT", 2, "pkmac"), ("cred_add", "pkT", 2, "pkT"),
                       ("enrol", "x1", FOREVER, "pkT")], local, 10)
    if not e.cred_ok("pkT") or e.member_until("x1") <= 10:
        return n, "LIVE violated: a key that declared itself does not count"
    # a rank-2 freeze lapses when the phrase removes its key
    e = Engine(objs + [("freeze", "pop", "pkmac"), ("cred_rm", "pkmac", "phrase")], local, 10)
    if "pop" in e.cut:
        return n, "FREEZE violated: a rank-2 freeze outlived the phrase's removal of its key"
    if "pop" not in Engine(objs + [("freeze", "pop", "pkmac")], local, 10).cut:
        return n, "LIVE violated: the primary-device key's freeze does not hold"
    # only the phrase lifts a rank-2 freeze, also one made by a passkey held
    # on another device (pkphone ranks 2 like any passkey)
    for fk in ("pk1", "pkphone"):
        f = ("freeze", "mac", fk)
        o = objs + [("cred_add", "pkphone", 2, "phrase"), f]
        if "mac" not in Engine(o + [("unfreeze", f, "pk2"), ("unfreeze", f, "pkmac")], local, 10).cut or \
                "mac" in Engine(o + [("unfreeze", f, "phrase")], local, 10).cut:
            return n, f"FREEZE violated: a rank-2 freeze by {fk} was lifted by rank 2, or not by the phrase"
    # a rank-1 freeze of the primary suspends its rank-2 key (held on it); the
    # primary key's rank-2 counter-freeze of the freezing key's device ends it
    objs, local = genesis("primary")
    for d in local:
        local[d]["last_heard"] = 10
    o = objs + [("freeze", "mac", "okphone"), ("enrol", "x1", FOREVER, "pkmac")]
    e = Engine(o, local, 10)
    if e.cred_ok("pkmac") or e.member_until("x1") > 10:
        return n, "HELD violated: a rank-1 freeze of the primary did not suspend its key"
    e = Engine(o + [("freeze", "phone", "pkmac")], local, 10)
    if "mac" in e.cut or not e.cred_ok("pkmac") or e.member_until("x1") <= 10:
        return n, "LIVE violated: the primary key's rank-2 counter-freeze did not end a rank-1 freeze"
    # a rank-1 key cannot remove a credential, so the owner's other owner
    # device can still freeze the stolen Mac
    objs, local = genesis("devices")
    e = Engine(objs + [("cred_rm", "okphone", "okmac"), ("freeze", "mac", "okphone")], local, 10)
    if not e.cred_ok("okphone") or "mac" not in e.frozen:
        return n, "ESCALATE violated: the thief's owner key removed okphone before it could freeze the Mac"
    n += 1
    err = removal_check()
    if err:
        return n, err
    n += 1
    return n, removed_passkey_check()


# --- ALLOWANCE: a standing owner-shell allowance, exactly as scoped ------------------

def allowance_check():
    """The owner opens shell on an owner device (mac) to one named,
    owner-enrolled member of the mesh with a rank-2 owner action; the end is
    optional. Each way it could reach further is refused."""
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 5
    key = ("authkey", "k9", ("ci",), None, FOREVER, False, "pub-k9", "pkmac")
    red = ("redeem", "k9", "ci1", 1, 1, "sig:pub-k9", "dvps")
    objs = objs + [key, red, ("pair", "mac", "ana", FOREVER, None, "mac")]

    def allows(extra, t="mac", s="phone"):
        return Engine(objs + extra, local, 5).decide(t, s, "shell")

    standing = ("exception", "mac", "phone", "shell", None, "pkmac")
    timed = ("exception", "mac", "phone", "shell", 9, "pkmac")
    if allows([]) != (False, "OWNERSHELL"):
        return 0, "OWNERSHELL violated: an owner device is open to shell with no allowance"
    for a in (standing, timed):
        if allows([a]) != (True, "EXCEPTION"):
            return 0, f"LIVE violated: a live allowance does not open shell ({a[4]})"
    e = Engine(objs + [standing], local, 5)
    if e.grant_until("mac", "phone", "shell") != FOREVER:
        return 0, "GRANTUNTIL violated: a standing allowance names an end"
    if Engine(objs + [timed], local, 5).grant_until("mac", "phone", "shell") != 9:
        return 0, "GRANTUNTIL violated: a timed allowance does not name its end"
    refused = [
        ("ended", [("exception", "mac", "phone", "shell", 4, "pkmac")], "mac", "phone"),
        ("revoked by the device it opens", [standing, ("revoke", standing, "mac")], "mac", "phone"),
        ("revoked by a passkey", [standing, ("revoke", standing, "pk1")], "mac", "phone"),
        ("another subject", [standing], "mac", "pop"),
        ("another verb", [("exception", "mac", "phone", "files", None, "pkmac"),
                          ("never", ("all",), "shell", ("dev", "mac"), "pk1")], "mac", "phone"),
        ("a key-joined subject", [("exception", "mac", "ci1", "shell", None, "pkmac")], "mac", "ci1"),
        # mac's own grant to ana would open it like any grant: the allowance
        # alone must not
        ("an outsider", [("exception", "mac", "ana", "shell", None, "pkmac")], "mac", "ana"),
        ("a frozen subject", [standing, ("freeze", "phone", "pk1")], "mac", "phone"),
        ("a signer the phrase removed", [("exception", "mac", "phone", "shell", None, "pk1"),
                                         ("cred_rm", "pk1", "phrase")], "mac", "phone"),
        ("a signer on a device the phrase froze", [("exception", "pop", "phone", "shell", None, "pkmac"),
                                                   ("never", ("all",), "shell", ("dev", "pop"), "pk1"),
                                                   ("freeze", "mac", "phrase")], "pop", "phone"),
        ("a rank-1 signer", [("exception", "mac", "phone", "shell", None, "okphone")], "mac", "phone"),
    ]
    for n, (what, extra, t, s) in enumerate(refused, 1):
        got = allows(extra, t, s)
        if got[0] and got[1] == "EXCEPTION":
            return n, f"ALLOWANCE violated: {what} opens shell on {t} to {s}"
        if got[0]:
            return n, f"ALLOWANCE violated: {what} opens shell on {t} to {s} ({got[1]})"
    return len(refused), None


# --- STOLEN: what the thief enrolled is cut; the owner keeps what was theirs --------

def stolen_check():
    for variant in VARIANTS:
        objs, local = genesis(variant)
        for d in local:
            local[d]["last_heard"] = 10
        k = mac_key(variant)
        before = [("enrol", "ci1", FOREVER, k)]        # the owner, on the Mac, before the theft
        after = [("enrol", "x1", FOREVER, k)]          # the thief, after it
        for keep in (False, True):
            o = objs + before + after + [("freeze", "mac", "phrase")]
            if keep:
                o.append(("enrol", "ci1", FOREVER, "phrase"))       # the owner re-signs what they keep
            if MUTANT == "keep-all":
                o.append(("enrol", "x1", FOREVER, "phrase"))
            e = Engine(o, local, 10)
            if e.member_until("x1") > 10:
                return "STOLEN violated: a device the thief enrolled is still a member"
            if keep and e.member_until("ci1") <= 10:
                return "STOLEN violated: a device the owner kept was dropped"
            if not keep and e.member_until("ci1") > 10:
                return "STOLEN violated: the freeze did not cut the frozen key's enrolments provisionally"
    return None


# --- batches -------------------------------------------------------------------------

def batch_check():
    objs, local = genesis()
    items = (("grant", ("all",), "folders", ("all",), FOREVER, "-"), ("freeze", "dvps", "-"))
    cases = [
        (items, H(items), True),
        (items, H(items[:1]), False),
        (items + (("cred_add", "pkT", 2, "-"),), None, False),
    ]
    for its, digest, applies in cases:
        digest = digest or H(its)
        e = Engine(objs + [("batch", its, digest, "pk2")], local, 0)
        frozen = "dvps" in e.frozen
        granted = e.decide("pop", "phone", "folders")[0]
        if frozen != applies or granted != applies:
            return "BATCH violated: a batch applied in part, or a forbidden batch applied"
        if "pkT" in e.r2_all:
            return "BATCH violated: a batch added a credential"
    return None


# --- selectors: groups, @all, @default, patterns, never on selectors ------------------

SEL_GROUPS = ("laptops", "servers", "ci")
SEL_KINDS = ("dev", "group", "all", "default", "pattern", "mesh")


def make_rule(kind, who, verb, on, until, signer, mutant=None):
    """A rule as the CLI makes it: its selectors stored as structure (kind and
    name), never a device list; a rule that mixes a group of services into a
    device side, or names a service group for anything but connect, is
    refused (None), with a sentence in the product."""
    if who[0] == "group" and GROUP_KIND.get(who[1]) == "services" and mutant != "mixed-kinds-accepted":
        return None
    if on[0] == "svcgroup" and (kind == "never" or verb != "connect") and mutant != "mixed-kinds-accepted":
        return None
    if on[0] == "group" and GROUP_KIND.get(on[1]) == "services" and mutant != "mixed-kinds-accepted":
        return None
    if mutant == "rule-stores-devices":
        # the mutant: a rule that stores what its selectors matched when made
        live = {d for d in OWN if d in ("mac", "pop", "dvps", "phone")}
        who = ("devset", tuple(sorted(live))) if who[0] != "dev" else who
    if kind == "never":
        return ("never", who, verb, on, signer)
    return ("grant", who, verb, on, until, signer)


def selector_states():
    """Every small mesh: the four owner devices of the genesis (mac in
    laptops, pop and dvps in servers), x1 enrolled or not, the runner ci1
    key-joined into ci or not, and every set of up to three group records:
    tags of pop and x1 into servers or ci (two of each, by nonce), untags of
    the first of each, an untag of ci1's key membership and of pop's genesis
    tag."""
    base, local = genesis()
    for d in local:
        local[d]["last_heard"] = 5
    recs = [("tag", d, g, n, "phrase") for d in ("pop", "x1") for g in ("servers", "ci") for n in ("n1", "n2")]
    recs += [("untag", d, g, "n1", "phrase") for d in ("pop", "x1") for g in ("servers", "ci")]
    recs += [("untag", "ci1", "ci", None, "phrase"), ("untag", "pop", "servers", "n0", "phrase")]
    for x1 in (False, True):
        for ci in (False, True):
            extra = [("enrol", "x1", FOREVER, "phrase")] if x1 else []
            if ci:
                extra += [("authkey", "k1", ("ci",), None, FOREVER, False, "pub-k1", "phrase"),
                          ("redeem", "k1", "ci1", 1, 2, "sig:pub-k1", "dvps")]
            for n in range(4):
                for chosen in itertools.combinations(recs, n):
                    yield base + extra + list(chosen), local


def sel_props(e, mutant=None):
    """@default shares no device with a named group; @all is @default plus
    every named group; every selector is its ground truth."""
    groups = {g: e.members(("group", g)) for g in SEL_GROUPS}
    default, everyone = e.members(("default",)), e.members(("all",))
    for g, m in groups.items():
        if default & m:
            return f"DEFAULT violated: {sorted(default & m)} in @default and in {g}"
    union = set(default).union(*groups.values())
    if everyone != union:
        return f"ALL violated: @all is {sorted(everyone)}, @default plus the groups is {sorted(union)}"
    for sel in [("group", g) for g in SEL_GROUPS] + [("default",), ("all",), ("pattern", "*s"),
                                                     ("pattern", "p*"), ("pattern", "c*"), ("pattern", "x1")]:
        if e.members(sel) != sel_truth(e, sel):
            return f"PATTERN violated: {sel} selects {sorted(e.members(sel))}, from the records now {sorted(sel_truth(e, sel))}"
    return None


def selector_check(mutant=None, collect=None):
    """The section 4 properties of the groups-and-rules brief, over every
    small mesh of selector_states:

      DEFAULT   @default shares no device with any named group
      ALL       @all is exactly @default plus every named group
      NEVERWINS a never wins over every grant, whatever order the rules were
                made or arrived in
      PATTERN   a pattern's matches are recomputed from current names: a group
                made later is covered if its name matches
      MOVE      moving a device between groups (one batch) moves it between
                selectors with no held state in both or neither
      HELD      the device being accessed decides with the records it holds:
                a change it does not hold yet decides as the old state
      STRUCTURE rules are stored as selectors, never as a device list, so a
                rule made earlier covers a device that joins its group later
      TYPED     a rule that mixes a group of services into devices is refused
                when made
      RENAME    a group is its id: a rename changes no rule's reach, and a
                pattern follows the name as it is now
      FORK      two renames replacing the same record leave the name in
                dispute until a rename replacing both settles it; no clock or
                arrival order decides
      ALLOWSCOPE a rank-2 allowance opens exactly its own subject, verb and
                device past a never, which stays; nothing else gets past it
      NEVERALL  a never on @all covers every principal any grant could admit,
                paired outsiders included: no grant of any kind reaches a
                target it covers
      SET       membership is a set: an untag ends only the tag it names, so
                a concurrent tag stays, in any arrival order"""
    global MUTANT
    n = 0
    grant = make_rule("grant", ("all",), "shell", ("all",), FOREVER, "phrase", mutant)
    never = make_rule("never", ("group", "servers"), "shell", ("default",), None, "phrase", mutant)
    never2 = make_rule("never", ("pattern", "x*"), "files", ("group", "servers"), None, "phrase", mutant)
    for objs, local in selector_states():
        n += 1
        e = Engine(objs, local, 5)
        err = sel_props(e, mutant)
        if err:
            return n, err
        if collect is not None and n % 7 == 0:
            for sel in (("group", "servers"), ("group", "ci"), ("default",), ("all",), ("pattern", "*s")):
                collect.setdefault("selectors", []).append(
                    {"objects": enc(objs), "now": 5, "selector": list(sel), "members": sorted(e.members(sel))})
        # NEVERWINS + HELD: every arrival order of the two rules and the
        # records decides alike, and every subject the never names is refused
        orders = [objs + [grant, never, never2], [never2, never, grant] + objs, list(reversed(objs)) + [never, grant, never2]]
        views = [Engine(o, local, 5) for o in orders]
        ev = views[0]
        if any(x is None for x in (grant, never, never2)):
            return n, "TYPED violated: a well-typed rule was refused"
        for t in sorted(ev.members(("all",))):
            for s in sorted(ev.members(("all",))):
                if t == s:
                    continue
                for verb in ("shell", "files"):
                    got = [v.decide(t, s, verb) for v in views]
                    if len(set(got)) != 1:
                        return n, f"NEVERWINS violated: {s} {verb} on {t} decides {got} by arrival order"
                    cut = (verb == "shell" and s in sel_truth(ev, ("group", "servers")) and t in sel_truth(ev, ("default",))
                           or verb == "files" and s in sel_truth(ev, ("pattern", "x*")) and t in sel_truth(ev, ("group", "servers")))
                    if cut and got[0][0]:
                        return n, f"NEVERWINS violated: {t} lets {s} {verb} although a never names both"
                    if collect is not None and n % 311 == 0 and verb == "shell":
                        collect.setdefault("rows", []).append(
                            {"fixture": "selector-never", "now": 5, "objects": enc(orders[0]), "local": enc_local(local),
                             "query": [t, s, verb, None], "allow": got[0][0], "reason": got[0][1],
                             "until": enc_until(ev.grant_until(t, s, verb)), "ended": ev.ended_at(t, s, verb)})
        # MOVE: x1 (or pop) from servers to ci in one batch, after the state
        for d in ("pop", "x1"):
            if d not in e.members(("group", "servers")) or d in e.members(("group", "ci")):
                continue
            # the move ends every tag that holds it in servers
            held = [o for o in e.objs if o[0] == "tag" and o[1:3] == (d, "servers")
                    and not any(u[0] == "untag" and u[1:4] == o[1:4] for u in e.objs)]
            items = tuple(("untag", d, "servers", o[3], "-") for o in held) + (("tag", d, "ci", "mv", "-"),)
            arrival = [("batch", items, H(items), "phrase")]
            if mutant == "move-two-objects":
                arrival = [it[:-1] + ("phrase",) for it in items]
            for k in range(len(arrival) + 1):
                v = Engine(objs + arrival[:k], local, 5)
                inside = (d in v.members(("group", "servers")), d in v.members(("group", "ci")))
                if inside not in ((True, False), (False, True)):
                    return n, f"MOVE violated: {d} is in {'both' if all(inside) else 'neither'} after {k} of the move"
            # HELD: a view without the move decides as before it
            if Engine(objs, local, 5).members(("group", "servers")) != e.members(("group", "servers")):
                return n, "HELD violated: a change not held moved a device"
        # PATTERN, STRUCTURE: a group made later is covered by a pattern that
        # matches its name, and by a rule made before it
        later = objs + [("tag", "phone", "ci", "late", "phrase")]
        rule = make_rule("grant", ("group", "ci"), "folders", ("dev", "mac"), FOREVER, "phrase", mutant)
        v = Engine(objs + [rule] + later[len(objs):], local, 5)
        if "phone" not in v.members(("pattern", "c*")):
            return n, "PATTERN violated: a pattern misses a device whose group was made after it"
        if not v.decide("mac", "phone", "folders")[0] and not v.never("mac", "phone", "folders"):
            return n, "STRUCTURE violated: a rule made before phone joined ci does not cover it"
    # RENAME: a group is its id; renaming it changes no rule's reach, and a
    # pattern follows the name as it is now
    objs, local = next(selector_states())
    rules = [grant, never, make_rule("grant", ("group", "laptops"), "files", ("group", "servers"), FOREVER, "phrase", mutant)]
    make = ("gmake", "servers", "servers", "phrase")
    before = Engine(objs + rules + [make], local, 5)
    ren = ("grename", "servers", (make,), "web", "phrase")
    after = Engine(objs + rules + [make, ren], local, 5)
    for t in sorted(before.members(("all",))):
        for s_ in sorted(before.members(("all",))):
            for verb in ("shell", "files"):
                if t != s_ and before.decide(t, s_, verb) != after.decide(t, s_, verb):
                    return n, f"RENAME violated: renaming servers changed whether {s_} may {verb} on {t}"
    if after.members(("pattern", "web")) != before.members(("group", "servers")) or after.members(("pattern", "serv*")):
        return n, "RENAME violated: a pattern does not follow the group's name as it is now"
    # FORK: two renames replacing the same record leave the name unsettled
    # (no pattern matches it) until a rename replacing both settles it; no
    # clock or arrival order picks one
    a = ("grename", "servers", (make,), "alpha", "phrase")
    b = ("grename", "servers", (make,), "beta", "phrase")
    for order in ([make, a, b], [make, b, a]):
        v = Engine(objs + order, local, 5)
        if v.group_name("servers") is not None:
            return n, f"FORK violated: a disputed name reads as {v.group_name('servers')!r}"
        if v.members(("pattern", "alpha")) or v.members(("pattern", "beta")):
            return n, "FORK violated: a pattern matched a group whose name is in dispute"
    settle = ("grename", "servers", tuple(sorted((a, b))), "gamma", "phrase")
    v = Engine(objs + [make, b, settle, a], local, 5)
    if v.group_name("servers") != "gamma":
        return n, f"FORK violated: a rename replacing both did not settle it ({v.group_name('servers')!r})"
    # SET: an untag ends only the tag it names: a concurrent tag of the same
    # device stays, whatever order they arrive in
    t1, t2 = ("tag", "phone", "ci", "a", "phrase"), ("tag", "phone", "ci", "b", "phrase")
    u1 = ("untag", "phone", "ci", "a", "phrase")
    for order in ([t1, u1, t2], [t2, u1, t1], [u1, t2, t1]):
        if "phone" not in Engine(objs + order, local, 5).members(("group", "ci")):
            return n, "SET violated: an untag ended a tag it does not name"
    if "phone" in Engine(objs + [t1, u1], local, 5).members(("group", "ci")):
        return n, "SET violated: an untag did not end the tag it names"
    # NEVERALL: a never on @all covers every principal any grant could admit,
    # paired outsiders included: no grant of any kind reaches what it covers
    pair = ("pair", "pop", "ana", FOREVER, None, "pop")
    by_pop = ("grant", ("dev", "ana"), "shell", ("dev", "pop"), FOREVER, pair, "pop")
    base = objs + [pair, by_pop]
    if not Engine(base, local, 5).decide("pop", "ana", "shell")[0]:
        return n, "NEVERALL setup: the paired outsider's own grant does not reach pop"
    for on in (("dev", "pop"), ("all",), ("group", "servers")):
        v = Engine(base + [("never", ("all",), "shell", on, "phrase")], local, 5)
        if v.decide("pop", "ana", "shell")[0]:
            return n, f"NEVERALL violated: a never on @all with on {on} lets the paired outsider ana open a shell on pop"
    # ALLOWSCOPE: a rank-2 allowance ("allow it anyway") opens exactly its own
    # subject, verb and device past a never, which stays: nothing else gets
    # past it
    nevers = [("never", ("all",), v, ("all",), "phrase") for v in ("shell", "files")]
    grants = [("grant", ("all",), v, ("all",), FOREVER, "phrase") for v in ("shell", "files")]
    allow = ("exception", "pop", "phone", "shell", None, "pk1")
    v = Engine(objs + grants + nevers + [allow], local, 5)
    for t in ("pop", "dvps", "mac", "phone"):
        for s_ in ("pop", "dvps", "mac", "phone"):
            for verb in ("shell", "files"):
                if t == s_:
                    continue
                want = (t, s_, verb) == ("pop", "phone", "shell")
                if v.decide(t, s_, verb)[0] != want:
                    return n, f"ALLOWSCOPE violated: with a never on @all, {s_} {verb} on {t} is {'refused' if want else 'allowed'}"
    if not v.never("pop", "phone", "shell"):
        return n, "ALLOWSCOPE violated: the allowance removed the never"
    # REVOKE: a never is revoked by owner proof only; once revoked it cuts nothing
    objs, local = next(selector_states())
    base = objs + [grant, never]
    for sg, lifts in (("phrase", True), ("pk1", True), ("dvps", False), ("phone", False)):
        v = Engine(base + [("revoke", never, sg)], local, 5)
        if v.decide("phone", "pop", "shell")[0] != lifts:
            return n, f"NEVERWINS violated: a revoke of a never signed by {sg} {'does not lift' if lifts else 'lifts'} it"
    for bad in (("group", "media"),):
        if make_rule("grant", bad, "files", ("all",), FOREVER, "phrase", mutant) is not None:
            return n, "TYPED violated: a group of services was accepted as who"
    if make_rule("grant", ("all",), "shell", ("svcgroup", "media"), FOREVER, "phrase", mutant) is not None:
        return n, "TYPED violated: a group of services was accepted for a shell"
    return n, None


SELECTOR_MUTANTS = [
    ("group-not-live", "a device whose membership ended stays in its groups"),
    ("default-stored", "@default read from whether a device was ever tagged"),
    ("pattern-frozen", "a pattern matches device names only, missing later groups"),
    ("move-two-objects", "a move arrives as two objects"),
    ("rule-stores-devices", "a rule stores the devices its selector matched when made"),
    ("mixed-kinds-accepted", "a rule mixing a group of services into devices is accepted"),
    ("rules-beat-never", "a grant wins over a never"),
    ("never-unrevocable", "owner proof cannot revoke a never"),
    ("allowance-any-verb", "an allowance opens every verb past a never"),
    ("allowance-any-device", "an allowance opens its subject on every device"),
    ("allowance-wrong-subject", "an allowance opens every subject"),
    ("never-all-members-only", "a never on @all covers only live members, so a paired outsider's grant gets through"),
    ("rules-by-name", "a rule reads its group by name, so a rename changes what it reaches"),
    ("fork-picks-one", "a disputed name is settled by picking one of the names"),
    ("rename-by-arrival", "the rename that arrived last names the group"),
    ("untag-ends-all", "an untag ends every tag of that device and group"),
]


# --- auth keys: redemption, recorders, use counts ---------------------------------------

def departure_check(mutant=None):
    """One ephemeral membership, one departure, the histories of hearing it a
    judge can have (DEPARTURE): the record counts only where the judge has not
    heard the device since the record's time and has itself gone the window."""
    objs, local = genesis()
    key = ("authkey", "k1", ("ci",), 1, 10, True, "pub-k1", "pk1")   # ephemeral
    red = ("redeem", "k1", "x1", 3, 2, "sig:pub-k1", "pop")          # admitted at seq clock 3
    left = ("left", "x1", 5, "pop")                                   # pop signs a departure at 5
    # (heard, now, survives): never heard, or heard well before the record and
    # long enough ago, the record stands; heard after it, it does not count;
    # heard before it but within the window, the judge's own silence is too short
    cases = ((0, 8, False), (4, 8, False), (7, 8, True), (6, 8, True), (5, 9, True), (4, 6, True))
    for n, (heard, now, survives) in enumerate(cases, 1):
        joins = Engine(objs + [key, red, left], local, now, seen={"x1": heard}).key_join("x1")
        live = joins is not None and joins[0] > now
        if live != survives:
            return n, ("DEPARTURE violated: a departure ended a membership this device "
                       "had heard the member on the far side of, or within its own window")
    return len(cases), None


def lease_world(variant="passkeys"):
    """The runner ci1, admitted by an ephemeral key at 2, recorded by the
    honest member dvps."""
    objs, local = genesis(variant)
    key = ("authkey", "k1", ("ci",), None, FOREVER, True, "pub-k1", "phrase")
    red = ("redeem", "k1", "ci1", 1, 2, "sig:pub-k1", "dvps")
    return objs + [key, red], local


def collateral_check():
    """NO-COLLATERAL: two runners, ci1 and x1, admitted by one ephemeral key,
    with a standing owner grant to the key's group. Every subset of departure
    records about x1 (past, now, future; by an enrolled member and by the
    recorder), in every view (the fleet's, each runner's own, a judge that
    hears ci1 and one that heard nothing), leaves ci1's membership and every
    decision about ci1 that does not also name x1 as it was without them."""
    objs, local = genesis()
    key = ("authkey", "k1", ("ci",), None, FOREVER, True, "pub-k1", "phrase")
    base = objs + [key,
                   ("redeem", "k1", "ci1", 1, 2, "sig:pub-k1", "dvps"),
                   ("redeem", "k1", "x1", 2, 2, "sig:pub-k1", "dvps"),
                   ("grant", ("dev", "mac"), "shell", ("group", "ci"), FOREVER, "phrase"),
                   ("grant", ("group", "ci"), "files", ("dev", "pop"), FOREVER, "phrase")]
    now = 10
    lefts = [("left", "x1", 3, "mac"), ("left", "x1", now, "dvps"), ("left", "x1", now + 5, "mac"),
             ("left", "x1", 2, "dvps")]
    views = [dict(), dict(me="ci1"), dict(me="x1"), dict(me="pop", seen={"ci1": now}), dict(me="pop")]
    # every decision about ci1 that does not also name x1 (what names x1 may
    # end with x1's membership: that is x1's own departure, not collateral)
    qs = [q for q in QUERIES if "ci1" in q[:2] and "x1" not in q[:2]] + \
        [("ci1", "mac", "shell", None), ("pop", "ci1", "files", None)]
    n = 0
    for view in views:
        clean = Engine(base, local, now, **view)
        want = (clean.member_until("ci1"), clean.key_join("ci1"), [clean.decide(*q) for q in qs])
        if want[0] <= now:
            return n, f"NO-COLLATERAL setup: ci1 is not a member in view {view}"
        for m in range(1, len(lefts) + 1):
            for subset in itertools.combinations(lefts, m):
                n += 1
                e = Engine(base + list(subset), local, now, **view)
                got = (e.member_until("ci1"), e.key_join("ci1"), [e.decide(*q) for q in qs])
                if got != want:
                    return n, (f"NO-COLLATERAL violated: departure records about x1 {subset} changed what "
                               f"view {view} decides about ci1")
    # the records do end x1 where they should: the control
    n += 1
    if Engine(base + lefts, local, now).member_until("x1") > now:
        return n, "NO-COLLATERAL setup: the records about x1 do not end x1 in the fleet view"
    return n, None


def member_lefts_check():
    """A member that is not a credential (the Mac's device key, still enrolled:
    stolen before the owner acts, or honest but confused) signs every subset of
    the adversary's departure records about ci1. NO-SELF-EVICT: in ci1's own
    view it stays a member. LIVE-LINK: a judge that heard ci1 this second keeps
    it. SINGLE-MEMBER: no view that heard ci1 within the window ends it. The
    owner's authority still works: ci1's own departure, an owner freeze and the
    key's revocation end it in its own view (no check passes by refusing all)."""
    n = 0
    for variant in ("passkeys", "devices"):
        base, local = lease_world(variant)
        for now in (3, 6, 10, 40):
            lefts = thief_lefts(now) + [("left", "ci1", now - 1, "mac"), ("left", "ci1", now + 1, "mac")]
            for m in range(1, 4):
                for subset in itertools.combinations(lefts, m):
                    o = base + list(subset)
                    n += 1
                    if Engine(o, local, now, me="ci1").member_until("ci1") <= now:
                        return n, f"NO-SELF-EVICT violated: a member's departure record ended ci1 in its own view {subset}"
                    if Engine(o, local, now, seen={"ci1": now}, me="pop").member_until("ci1") <= now:
                        return n, f"LIVE-LINK violated: a judge that heard ci1 at {now} lapsed it {subset}"
                    for heard in range(max(0, now - DEPART_WINDOW + 1), now + 1):
                        if Engine(o, local, now, seen={"ci1": heard}, me="pop").member_until("ci1") <= now:
                            return n, (f"SINGLE-MEMBER violated: one member's records ended ci1 for a judge "
                                       f"that heard it at {heard}, now {now} {subset}")
        # authority still ends it, in its own view too
        gone = {d: dict(x) for d, x in local.items()}
        gone["ci1"] = dict(gone["ci1"], left=4)
        for tag, o, loc in (("its own departure", base, gone),
                            ("an owner freeze", base + [("freeze", "ci1", "phrase")], local),
                            ("the key's revocation", base + [("keyrevoke", "k1", 1, "phrase")], local)):
            n += 1
            if Engine(o, loc, 10, me="ci1").member_until("ci1") > 10:
                return n, f"NO-SELF-EVICT violated: {tag} did not end ci1 in its own view"
        # and a judge that has not heard ci1 for the window honours a record
        n += 1
        if Engine(base + [("left", "ci1", 5, "mac")], local, 10, seen={"ci1": 4}, me="pop").member_until("ci1") > 10:
            return n, "DEPARTURE violated: a judge silent for the window ignored a departure record"
    return n, None


def first_sight_check():
    """FIRST-SIGHT: a one-use key; this device first held ci1's redemption,
    then x1's, recorded earlier by a member's clock. ci1 stays admitted and x1
    is the surplus; with no sights kept (or equal ones), recorder time decides;
    a missing sight reads as latest and displaces nobody."""
    objs, local = genesis()
    key = ("authkey", "k1", ("ci",), 1, FOREVER, False, "pub-k1", "phrase")
    r_ci = ("redeem", "k1", "ci1", 1, 5, "sig:pub-k1", "dvps")
    r_x1 = ("redeem", "k1", "x1", 2, 3, "sig:pub-k1", "pop")
    o = objs + [key, r_ci, r_x1]
    n = 0
    for sight, admitted in (({("k1", "ci1"): 1, ("k1", "x1"): 2}, "ci1"),
                            ({}, "x1"), ({("k1", "ci1"): 1}, "ci1"),
                            ({("k1", "ci1"): 4, ("k1", "x1"): 4}, "x1")):
        n += 1
        e = Engine(o, local, 6, sight=sight)
        got = {d for d in ("ci1", "x1") if e.key_join(d)}
        if got != {admitted}:
            return n, f"FIRST-SIGHT violated: with sights {sight} the key admits {got}, not {admitted}"
    return n, None


# --- liveness: when a member signs a departure -------------------------------------
# One member M watches one runner L over a few ticks. At each tick the pair is
# in one state: "ok" (a live, proved link), "refused" (L attempts with its
# key proved, and M refuses it, it fails or it backs off), "asleep"
# (M is suspended: no tick runs), "offline" (M is awake but its signaling or
# uplink is down) or "gone" (L has really gone; M is awake and online).

LINK_STATES = ("ok", "refused", "asleep", "offline", "gone")


def member_signs(states, mutant=None):
    """The ticks at which M signs a departure for L, by the member's rule:
    "heard" is a live link or any attempt by L, refused or not; the watch
    starts again on waking (a gap in the ticks) and while M is offline, and M
    signs nothing while offline."""
    watch, heard, last_tick, signed = 0, 0, None, []
    for t, st in enumerate(states):
        if st == "asleep":
            continue
        if (last_tick is None or t - last_tick > 1) and mutant != "watch-start-once":
            watch = t                                  # started or woke up: watch again from now
        last_tick = t
        if st == "offline":
            if mutant != "watch-start-once":
                watch = t + 1                          # online again at the next tick at the earliest
            continue
        if st == "ok" or (st == "refused" and mutant != "refusal-silence"):
            heard = t
        if t - max(heard, watch) >= DEPART_WINDOW:
            signed.append(t)
    return signed


def liveness_check(mutant=None):
    """Every schedule of link states over seven ticks. REFUSAL: M signs
    nothing for an L that kept attempting (only refused or ok ticks while M was
    awake and online). SLEEP-SAFE: M signs only after a whole window awake and
    online. And M does sign for an L that is really gone for the window."""
    n = 0
    for states in itertools.product(LINK_STATES, repeat=7):
        n += 1
        signed = member_signs(states, mutant)
        if signed and "gone" not in states:
            return n, f"REFUSAL violated: M signed a departure for a device that kept attempting {states}"
        for t in signed:
            window = states[t - DEPART_WINDOW:t + 1] if t >= DEPART_WINDOW else None
            if window is None or any(st in ("asleep", "offline") for st in window):
                return n, f"SLEEP-SAFE violated: M signed at {t} without a whole window awake and online {states}"
        if states[:DEPART_WINDOW + 1] == ("gone",) * (DEPART_WINDOW + 1) and not signed:
            return n, f"DEPARTURE violated: M never signed for a device gone for the window {states}"
    return n, None


# --- the trusted time floor ---------------------------------------------------------

def trusted_floor(e, objs, me, mutant=None):
    """The latest signed time this device trusts to move its clock forward
    (a device without a working clock): only a live credential's. Never a
    device's, its own included (NO-TIME-WARP)."""
    best = 0
    for o in objs:
        if o[0] == "keyrevoke" and e.cred_ok(o[-1]) and o[2] < FOREVER:
            best = max(best, o[2])
        elif o[0] in ("left", "redeem"):
            at, signer = (o[2], o[-1]) if o[0] == "left" else (o[4], o[-1])
            if at < FOREVER and mutant == "floor-from-member" and (signer == me or e.owner_enrolled(signer)):
                best = max(best, at)
    return best


def time_floor_check(mutant=None):
    """A device without a working clock (at 0) holds the adversary's records
    signed by an enrolled member, and its own: its floor stays at what live
    credentials signed (NO-TIME-WARP)."""
    base, local = lease_world()
    n = 0
    for me in ("ci1", "pop"):
        for m in range(len(thief_lefts(10)) + 1):
            for subset in itertools.combinations(thief_lefts(10), m):
                n += 1
                o = base + [("keyrevoke", "k0", 7, "phrase")] + list(subset)
                e = Engine(o, local, 0, me=me)
                floor = trusted_floor(e, o, me, mutant)
                if floor > 7:
                    return n, f"NO-TIME-WARP violated: another device's record moved {me}'s floor to {floor}"
        n += 1
        own = ("left", "x1", 9, me)
        if trusted_floor(Engine(base + [own], local, 0, me=me), base + [own], me, mutant) > 7:
            return n, f"NO-TIME-WARP violated: a device's record moved {me}'s floor"
    return n, None


def authkey_check():
    """Exhaustive over small sets of redemptions: forged proofs, recorders that
    are key-joined, unenrolled or cut, times around expiry and revocation, and
    use counts settled by recorder time."""
    objs, local = genesis()
    key = ("authkey", "k1", ("ci",), 1, 10, False, "pub-k1", "pk1")
    recs = [("redeem", "k1", "ci1", 7, 3, "sig:pub-k1", "dvps"),
            ("redeem", "k1", "x1", 3, 2, "sig:pub-k1", "pop"),          # earlier: wins the one use
            ("redeem", "k1", "x1", 4, 3, "forged", "dvps"),
            ("redeem", "k1", "ci1", 5, 3, "sig:pub-k1", "ci1"),          # recorded by itself
            ("redeem", "k1", "ci1", 6, 11, "sig:pub-k1", "pop")]         # after expiry
    n = 0
    for k in range(len(recs) + 1):
        for subset in itertools.combinations(recs, k):
            for freeze_pop in (False, True):
                n += 1
                o = objs + [key] + list(subset) + ([("freeze", "pop", "pk1")] if freeze_pop else [])
                e = Engine(o, local, 5)
                admitted = {d for d in ("ci1", "x1") if e.key_join(d)}
                good = [r for r in subset if r[5] == "sig:pub-k1" and r[4] < 10 and r[-1] in ("pop", "dvps")
                        and not (freeze_pop and r[-1] == "pop")]
                for d in admitted:
                    mine = [r for r in good if r[2] == d]
                    if not mine:
                        return n, f"KEYJOIN violated: {d} admitted without a proved, recorded, timely redemption"
                    if any(r[4] < min(x[4] for x in mine) and r[2] != d for r in good):
                        return n, f"KEYJOIN violated: {d} took a use another device claimed earlier"
    return n, None


# --- OWNEDKEY: a key that admits one device as an owner device ----------------
# ("ownedkey", kid, name, expires, pub, signer) is signed by an owner credential
# when the key is made: the owner chose, at creation, that whoever redeems it
# becomes one of the owner's devices under `name`. Membership needs no owner
# online: it is derived from that signed object plus the redemption proof,
# exactly like a key-joined member, but into the owner's devices.
#
# OWNEDKEY  A key admits exactly ONE device (the earliest valid redemption), as
#           an owner device (enrolled, in the mesh, in everyone), under exactly
#           the name the key's signer wrote, and only for a redemption proved by
#           the key's secret, witnessed by a directly enrolled device, strictly
#           before the key's expiry and before it was revoked. A key revoked
#           before any redemption admits nobody. A device cut after admission
#           stays cut and does not free the key's one use.
# WITNESS   A device admitted by an owned key is a member and an owner device
#           in every view, but is not itself a witness of a redemption until an
#           owner-signed Enrol names it (which owner devices sign on their own
#           when they next see it, with no prompt: the key already carried the
#           owner's authority); so no admission chain rests on key-admitted
#           witnesses alone.

OWNED_NAME = "build-2"


def ownedkey_check(mutant=None):
    """Exhaustive over small sets of redemptions, revocation times, a cut
    winner and a later owner Enrol of the first admitted device."""
    objs, local = genesis()
    key = ("ownedkey", "o1", OWNED_NAME, 10, "pub-o1", "pk1")
    key2 = ("ownedkey", "o2", "build-3", 10, "pub-o2", "pk1")
    recs = [("redeem", "o1", "x1", 3, 2, "sig:pub-o1", "pop"),            # earliest valid
            ("redeem", "o1", "ci1", 4, 3, "sig:pub-o1", "dvps"),          # second device: no second use
            ("redeem", "o1", "ci1", 5, 3, "forged", "dvps"),
            ("redeem", "o1", "ci1", 6, 3, "sig:pub-o1", "ci1"),           # recorded by itself
            ("redeem", "o1", "ci1", 7, 11, "sig:pub-o1", "pop"),          # after expiry
            ("redeem", "o2", "ci1", 8, 4, "sig:pub-o2", "x1")]            # witnessed by a key-admitted device
    n = 0
    for k in range(len(recs) + 1):
        for subset in itertools.combinations(recs, k):
            for revoke_at in (None, 1, 3):
                for freeze in (None, "pop", "x1"):
                    for enrol_x1 in (False, True):
                        n += 1
                        o = objs + [key, key2] + list(subset)
                        if revoke_at is not None:
                            o.append(("keyrevoke", "o1", revoke_at, "pk1"))
                        if freeze:
                            o.append(("freeze", freeze, "pk1"))
                        if enrol_x1:
                            o.append(("enrol", "x1", FOREVER, "pk1"))
                        e = Engine(o, local, 5)
                        err = _ownedkey_verdict(e, subset, revoke_at, freeze, enrol_x1)
                        if err:
                            return n, "OWNEDKEY violated: " + err
    return n, None


def _ownedkey_verdict(e, subset, revoke_at, freeze, enrol_x1):
    def witness(r):
        if r == freeze:
            return False
        return r in ("pop", "dvps") or (r == "x1" and enrol_x1)
    expect = {}
    for kid, name, exp, pub, rev in (("o1", OWNED_NAME, 10, "pub-o1", revoke_at), ("o2", "build-3", 10, "pub-o2", None)):
        good = sorted((r[4], r[2]) for r in subset
                      if r[1] == kid and r[5] == "sig:" + pub and r[4] < exp
                      and (rev is None or r[4] < rev) and witness(r[6]))
        if good and good[0][1] != freeze:
            expect[good[0][1]] = name
    got = {d: e.owned_name(d) for d in OWN if e.owned_name(d)}
    if got != expect:
        return f"admitted {got}, expected {expect} for {subset} revoke={revoke_at} freeze={freeze} enrol_x1={enrol_x1}"
    for d in got:
        if not (e.owner_enrolled(d) and e.in_mesh(d) and e.everyone(d)):
            return f"{d} admitted but not an owner device in the mesh"
    for d in OWN:
        if d not in got and d != freeze and not any(o[0] == "enrol" and o[1] == d for o in e.objs) \
                and e.owner_enrolled(d) and d not in ("mac", "pop", "dvps", "phone"):
            return f"{d} is an owner device with no admission"
    if freeze in got:
        return f"cut device {freeze} admitted"
    return None


OWNEDKEY_MUTANTS = [
    ("owned-many", "a key admits every valid redeemer, not one device"),
    ("owned-no-expiry", "a redemption after the key's expiry or revocation counts"),
    ("owned-unvalidated", "a redemption without the key's secret counts"),
    ("owned-any-recorder", "a redemption recorded by a device that is not directly enrolled counts"),
    ("owned-own-name", "the device takes a name other than the one the owner signed"),
]


# --- OWNADD: the owner adds his own device -----------------------------------------
# An invitation join, as the product records it at the inviter (the Mac): the
# fleet certificate, signed with the owner's fleet key (a different key family;
# the engine never reads it, here a ("fleetcert", d, until, "USER") record), the
# introduction (a device-signed Pair and the invitation's grants), and, for the
# owner's own device only, the Enrol signed with owner proof at the one touch.
# With no owner credential at hand the Enrol is queued for a person to confirm
# (`tunlion pending confirm`, a passkey on the phone); nothing is signed. A
# device added before this existed is offered once.

def accept_own_join(objs, inviter, joiner, kind, until, at_hand, mutant=None):
    """(objects, queued) after `joiner` joins on an invitation of `kind`
    ("device", "person" or "runner"), with `at_hand` the owner credentials
    that can sign at once on the inviter (first one signs)."""
    out = introduce(objs, inviter, joiner, until, ["files"]) + [("fleetcert", joiner, until, kind, "USER")]
    if not (kind == "device" or mutant == "add-enrols-person") or mutant == "add-skips-enrol":
        return out, []
    enrol = ("enrol", joiner, FOREVER if mutant == "enrol-outlives-access" else until)
    if mutant == "enrol-by-device-key":
        return out + [enrol + (inviter,)], []
    if at_hand:
        return out + [enrol + (at_hand[0],)], []
    return out, [enrol]


def confirm_queued(objs, queued, cred):
    """A person confirms the queued items with owner credential `cred`."""
    return list(objs) + [q + (cred,) for q in queued]


def backfill_own(objs, offered, mutant=None):
    """The Enrols to queue once for own devices: a fleet certificate recorded
    as an own-device join (never a person's or a runner's), no owner-proof
    Enrol held, never offered before."""
    e = Engine(objs, {}, 0)
    out = []
    for o in objs:
        if o[0] != "fleetcert" or o[1] in out:
            continue
        if o[3] != "device" and mutant != "backfill-any-kind":
            continue
        has = any(x[0] == "enrol" and x[1] == o[1] and e.cred_ok(x[-1]) for x in objs)
        if not has and (o[1] not in offered or mutant == "backfill-repeats"):
            out.append(o[1])
    ends = {o[1]: o[2] for o in objs if o[0] == "fleetcert"}
    return [("enrol", d, FOREVER if mutant == "enrol-outlives-access" else ends[d]) for d in out]


def own_add_check(mutant=None):
    """OWNADD, exhaustive over credential variants, invitation kinds, what is
    at hand at the add, and whether the queued item is confirmed later (and
    with which credential: an owner one, or a device key)."""
    n = 0
    for variant in VARIANTS:
        objs, local = genesis(variant)
        owner = set(owner_creds(variant))
        for kind in ("device", "person", "runner"):
            for at_hand in ([], [c for c in owner if c != "phrase"][:1], ["pk1"] if "pk1" in owner else ["okphone"]):
                for later in (None, "owner", "device"):
                    n += 1
                    o, queued = accept_own_join(objs, "mac", "x1", kind, 9, at_hand, mutant)
                    e = Engine(o, local, 5)
                    proved = lambda os: any(x[0] == "enrol" and x[1] == "x1" and x[-1] in owner for x in os)
                    if e.owner_enrolled("x1") != proved(o):
                        return n, (f"OWNADD violated: x1 ({kind}, {at_hand or 'nothing'} at hand) is "
                                   f"{'' if e.owner_enrolled('x1') else 'not '}owner-enrolled, "
                                   f"{'with' if proved(o) else 'without'} an owner-signed Enrol")
                    if kind != "device" and (proved(o) or queued):
                        return n, f"OWNADD violated: an invitation for a {kind} enrolled or queued an Enrol"
                    if kind == "device" and at_hand and not e.owner_enrolled("x1"):
                        return n, f"OWNADD violated: the owner's own device added with {at_hand} at hand is not enrolled"
                    if kind == "device" and not at_hand and not queued:
                        return n, "OWNADD violated: the owner's own device added with nothing at hand left nothing to confirm"
                    if Engine(o, local, 10).owner_enrolled("x1"):
                        return n, "OWNADD violated: the own device's enrolment outlived its access (ended at 9)"
                    if later is None:
                        continue
                    o2 = confirm_queued(o, queued, "pk1" if later == "owner" and "pk1" in owner
                                        else "okphone" if later == "owner" else "mac")
                    e2 = Engine(o2, local, 5)
                    if e2.owner_enrolled("x1") != proved(o2):
                        return n, "OWNADD violated: a confirmed item enrolled x1 without owner proof"
                    if kind == "device" and later == "owner" and not e2.owner_enrolled("x1"):
                        return n, "OWNADD violated: the confirmed item did not enrol the owner's own device"
                    if kind == "device" and e2.owner_enrolled("x1") and not e2.in_mesh("x1"):
                        return n, "OWNADD violated: an owner-enrolled own device is not in the mesh"
        # A device recorded as yours: offered once, never again, and never once
        # enrolled; a person's or a runner's never.
        old = objs + [("fleetcert", "x1", 9, "device", "USER")]
        n += 1
        first = backfill_own(old, set(), mutant)
        if first != [("enrol", "x1", 9)]:
            return n, f"OWNADD violated: a device added before was offered {first}"
        if backfill_own(old, {"x1"}, mutant):
            return n, "OWNADD violated: a device added before was offered a second time"
        if backfill_own(old + [("enrol", "x1", FOREVER, "phrase")], set(), mutant):
            return n, "OWNADD violated: an enrolled device was offered again"
        for kind in ("person", "runner"):
            n += 1
            if backfill_own(objs + [("fleetcert", "ana", 9, kind, "USER")], set(), mutant):
                return n, f"OWNADD violated: a {kind}'s device was offered as the owner's own"
    return n, adopt_check(mutant)


OWNADD_MUTANTS = [
    ("fleet-counts", "the fleet certificate counts as owner enrolment"),
    ("add-skips-enrol", "adding the owner's own device writes no Enrol"),
    ("add-enrols-person", "an invitation for a person enrols the device"),
    ("enrol-by-device-key", "the inviter's device key signs the Enrol"),
    ("backfill-repeats", "a device added before is offered every time"),
    ("backfill-any-kind", "a person's or a runner's device is offered as the owner's own"),
    ("enrol-outlives-access", "the own device's Enrol has no end while its access ends"),
    ("adopt-from-any-paired", "a rootless device adopts a root from any device it paired"),
    ("adopt-unsolicited", "a rootless device adopts a root it did not ask for"),
    ("adopt-from-other-fleet", "a rootless device adopts a root from a device of another fleet"),
    ("adopt-on-person-join", "a device that joined as a person adopts its inviter's root"),
    ("kind-from-ack", "the joiner takes its kind from the inviter's unsigned acknowledgement"),
]


# --- ADOPT: a rootless own device adopts its mesh ------------------------------------
# A device that joined as the owner's own device starts with a rootless store.
# The adversary chooses every label it can: the kind its acknowledgement
# claims, the pairing it runs, the sender, the fleet key it shows, and when it
# sends. The joiner records an inviter only for an invitation whose SIGNED kind
# is the owner's own device, or a code pairing that certified it (typing the
# code or claiming the invitation is the joiner's consent; the owner's "Add it?"
# is the one yes); it then adopts a bundle only from that
# inviter, on a link verified under the same fleet key, in reply to its own
# ask, when the bundle's mesh owner-enrols both.

def adopt_ok(via, signed_kind, ack_kind, owner_here, sender, sender_fleet, paired, asked, enrols,
             mutant=None):
    """The joiner's decision (Rust: own_enrol::inviter_of_join or grant_inviter,
    own_device::joined_as_own_device, own_enrol::may_adopt, then adopt). The
    joiner's fleet is "F"; the device it joined under is "mac"."""
    kind = ack_kind if mutant == "kind-from-ack" else signed_kind
    eligible = via == "code" or kind == "device" or (mutant == "adopt-on-person-join" and kind == "person")
    inviter = "mac" if eligible else None
    if owner_here or inviter is None:
        return False
    if not (sender == inviter or (mutant == "adopt-from-any-paired" and sender in paired)):
        return False
    if sender_fleet != "F" and mutant != "adopt-from-other-fleet":
        return False
    if not asked and mutant != "adopt-unsolicited":
        return False
    return enrols == "both"


def adopt_check(mutant=None):
    """ADOPT, exhaustive over every label the adversary picks: a rootless
    device adopts a root only after a code pairing that certified it or an
    invitation whose signed kind is the owner's own device (never the kind an
    acknowledgement claims), from that inviter, under its own fleet key, in
    reply to its own ask, and only a mesh that owner-enrols it and the
    inviter."""
    senders = ("mac", "eve", "phone")       # the inviter, a paired stranger, a sibling
    paired = {"mac", "eve"}
    joins = [("invite", k) for k in ("device", "person", "runner")] + [("code", None)]
    n = 0
    for via, signed in joins:
        for ack_kind in ("device", "person"):
            for _ in (0,):
                for owner_here in (False, True):
                    for sender in senders:
                        for sender_fleet in ("F", "X", None):
                            for asked in (True, False):
                                for enrols in ("both", "joiner", "none"):
                                    n += 1
                                    got = adopt_ok(via, signed, ack_kind, owner_here, sender, sender_fleet,
                                                   paired, asked, enrols, mutant)
                                    want = ((via == "code" or signed == "device") and not owner_here
                                            and sender == "mac" and sender_fleet == "F" and asked and enrols == "both")
                                    if got != want:
                                        what = "a code pairing" if via == "code" else f"a signed {signed} invitation"
                                        return (f"ADOPT violated: {what} (ack says {ack_kind}, "
                                                f"{'on an owner device' if owner_here else 'not on an owner device'}) "
                                                f"{'adopted' if got else 'refused'} a mesh from {sender} (fleet {sender_fleet}, "
                                                f"{'asked' if asked else 'unasked'}, enrolling {enrols})")
    return None


# --- requests -------------------------------------------------------------------------
# A request proposes (verb, targets, until). The answer shows a scope and grants
# exactly what it shows: it may narrow time, verb or targets; it may widen only
# by showing the wider scope (visible=True).
#
# This is the older request model: one ask at a time per asker, targets,
# widening, the rate limit and expiry on a coarse clock of six steps. Its TTLs
# are counted in those steps, not hours (a shell request lives one step, a files
# request three, so the expiry transition is reachable inside the clock); the
# hours rule is the one request model's REQ_TTL_HOURS. It stays the check for
# targets, widening, the rate limit and that expiry shape; the one request model
# below is the spec for routing, the card and the request's life.

REQ_TTL_STEPS = {"shell": 1, "files": 3}
RATE, PERIOD, REQ_CLOCK = 2, 3, 6
TARGETS = frozenset({"pop", "dvps"})


def request_check(mutant=None):
    start = (0, None, frozenset(), frozenset(), 0, 0)
    seen, stack = {start}, [start]
    while stack:
        st = stack.pop()
        now, req, grants, shown, asked, serial = st
        succ = []
        if now < REQ_CLOCK:
            n = now + 1
            succ.append(("tick", None, None, (n, req, frozenset(g for g in grants if g[3] > n), shown,
                                        asked if n % PERIOD else 0, serial)))
        for asker in ("A", "Z"):
            if asker == "Z" and mutant != "stranger-asks":
                continue
            for verb in ("shell", "files"):
                if any(g[0] == asker and g[1] == verb for g in grants) and mutant != "ask-already-allowed":
                    continue
                if asked >= RATE:
                    continue
                for dur in (1, 4):
                    new = (serial + 1, asker, verb, TARGETS, now + dur, now)
                    succ.append(("ask", None, None, (now, new, grants, frozenset({"D1", "D2"}), asked + 1, serial + 1)))
        if req is not None:
            rid, asker, verb, tgts, until, made = req
            expired = now - made >= REQ_TTL_STEPS[verb] and mutant != "no-expiry"
            if expired:
                succ.append(("expire", None, None, (now, None, grants, frozenset(), asked, serial)))
            for dev in shown:
                options = [(verb, tgts, until, False), (verb, frozenset({"pop"}), until, False),
                           (verb, tgts, min(until, now + 1), False), ("files", tgts, until, False),
                           (verb, tgts, until + 2, True)]
                if mutant == "widen-unseen":
                    options.append((verb, tgts, until + 2, False))
                for (gv, gt, gu, visible) in options:
                    if expired or gu <= now:
                        continue
                    if gv == "files" and verb != "shell":
                        continue
                    left = frozenset() if mutant != "no-clear" else shown - {dev}
                    shown_scope = (gv, gt, gu) if visible or mutant != "widen-unseen" else (verb, tgts, until)
                    succ.append(("answer", rid, (visible, shown_scope),
                                 (now, None if mutant != "no-clear" else req,
                                  grants | {(asker, gv, gt, gu)}, left, asked, serial)))
                succ.append(("decline", rid, None, (now, None, grants, frozenset(), asked, serial)))
        if mutant == "answer-stale" and req is not None and serial >= 2:
            succ.append(("answer", serial - 1, (False, (req[2], req[3], req[4])),
                         (now, None, grants | {(req[1], req[2], req[3], req[4])}, frozenset(), asked, serial)))
        for label, rid, ans, n in succ:
            err = req_violation(st, label, rid, ans, n)
            if err:
                return len(seen), err
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return len(seen), None


RANK_VERB = {"files": 1, "shell": 2}


def req_violation(prev, label, rid, ans, st):
    now, req, grants, shown, asked, serial = st
    p_now, p_req, p_grants = prev[0], prev[1], prev[2]
    if label == "ask":
        if req[1] == "Z":
            return "REQUEST violated: a party nobody introduced could ask"
        if any(g[0] == req[1] and g[1] == req[2] for g in p_grants):
            return "REQUEST violated: a request for something already allowed"
        return None
    new = grants - p_grants
    if new and label != "answer":
        return "REQUEST violated: a grant appeared without an answer"
    for (asker, verb, tgts, until) in new:
        if p_req is None or rid != p_req[0]:
            return "REQUEST violated: an answer to a replaced or closed request was applied"
        visible, scope = ans
        if (verb, tgts, until) != scope:
            return "REQUEST violated: the grant differs from what the answer showed"
        wider = until > p_req[4] or not tgts <= p_req[3] or RANK_VERB[verb] > RANK_VERB[p_req[2]]
        if wider and not visible:
            return "REQUEST violated: an answer widened the request without showing it"
        if p_now - p_req[5] >= REQ_TTL_STEPS[p_req[2]]:
            return "REQUEST violated: an expired request was answered"
    if label in ("answer", "decline") and shown:
        return "REQUEST violated: an answered request still shows on another device"
    return None


# --- requests: routing and the request's life (REQ-*) -------------------------------------
# Who owns each device, and each person's primary device. device_e is a
# second person's server; guest holds temporary access to device_c (it ends
# at TEMP_END) and owns no device here. device_s is a paired server whose owner
# has no primary, so the route grid covers the primary-less case; person_s holds
# no credential in this cast. An answer's signer is the target device itself (its
# local person accepted on it) or its owner's person.
REQ_PERSON = {"device_a": "person_a", "device_b": "person_a", "device_c": "person_a", "device_d": "person_a",
              "device_e": "person_b", "device_f": "person_b", "device_g": "person_c", "guest": "guest",
              "device_s": "person_s"}
REQ_PRIMARY = {"person_a": "device_a", "person_b": "device_e", "person_c": "device_g"}
REQ_TARGETS = ("device_a", "device_b", "device_c", "device_d", "device_e", "device_f", "device_g", "device_s")
REQ_CREDS = (("person_a", "primary"), ("person_a", "passkey"), ("person_b", "primary"), ("person_b", "passkey"))
TEMP_END = 2

# What a request asks for: the device verbs, or the use of the target's network
# as its router. "route" is a subnet the router reaches (192.168.1.0/24), "exit"
# the whole internet (0.0.0.0/0 or ::/0): a route grant from the asker on the
# router, with the asked prefix exactly. Only the owner's credentials approve
# one (REQ-ROUTER), and an exit only at rank 2 or more (REQ-EXIT).
REQ_ROUTE_VERBS = frozenset({"route", "exit"})
REQ_VERBS = VERBS + ("route", "exit")


def owner_key(person):
    """The signer name of `person`'s rank-1 owner-device key (the primary key
    held in a file). `person` alone is a rank-2 or rank-3 credential of theirs
    (a passkey, Touch ID, the phrase)."""
    return person + ":key"

# The card's lengths, from desktop/common/src/length.rs (the owner's decision):
# the usual four are 1 hour, today, 7 days and 30 days; the asked length is
# offered first when it is a plain length of at most a year (accept_window
# returns None there, and lengths falls back to what was asked); one click
# grants the asked length when it is plain and at most 30 days, else 1 hour
# when the ask named none or no end (accept_window); and no end is never
# offered (length.rs, "Never 'no end'"). A length is plain when it is 1 to 5
# ASCII digits with no leading zero, then m, h, d or w, and at most a year
# (valid_duration and MAX_ASKED_SECS in length.rs).
REQ_USUAL = ("1h", "today", "7d", "30d")
REQ_ONE_CLICK_SECS = 30 * 86400
REQ_MAX_ASKED_SECS = 365 * 86400

# The at-hand table, written out here on its own so that a bug in at_hand
# shows: a person's primary key is at hand only on that person's primary, a
# passkey on any device, and the phrase never (it is typed only after an
# explicit prompt).
REQ_ALL_DEVICES = tuple(REQ_PERSON) + ("an_unregistered_device",)
REQ_AT_HAND_DEVICES = {
    ("person_a", "primary"): {"device_a"},
    ("person_a", "passkey"): set(REQ_ALL_DEVICES),
    ("person_a", "phrase"): set(),
    ("person_b", "primary"): {"device_e"},
    ("person_b", "passkey"): set(REQ_ALL_DEVICES),
    ("person_b", "phrase"): set(),
    ("person_c", "primary"): {"device_g"},
    ("person_c", "passkey"): set(REQ_ALL_DEVICES),
    ("person_c", "phrase"): set(),
}

# The card's lengths, ends and one-click default, stated as rows, so the rule
# and its check do not share a predicate.
REQ_CARD_LENGTHS = (
    (None, ("1h", "today", "7d", "30d")),
    ("", ("1h", "today", "7d", "30d")),
    (" 1h ", ("1h", "today", "7d", "30d")),
    ("1h", ("1h", "today", "7d", "30d")),
    ("today", ("1h", "today", "7d", "30d")),
    ("7d", ("1h", "today", "7d", "30d")),
    ("30d", ("1h", "today", "7d", "30d")),
    ("2h", ("2h", "1h", "today", "7d", "30d")),
    ("6h", ("6h", "1h", "today", "7d", "30d")),
    ("1d", ("1d", "1h", "today", "7d", "30d")),
    ("3d", ("3d", "1h", "today", "7d", "30d")),
    ("5w", ("5w", "1h", "today", "7d", "30d")),
    ("31d", ("31d", "1h", "today", "7d", "30d")),
    ("45d", ("45d", "1h", "today", "7d", "30d")),
    ("720h", ("720h", "1h", "today", "7d", "30d")),
    ("never", ("1h", "today", "7d", "30d")),
    ("90s", ("1h", "today", "7d", "30d")),
    ("0h", ("1h", "today", "7d", "30d")),
    ("01h", ("1h", "today", "7d", "30d")),
    ("1y", ("1h", "today", "7d", "30d")),
    ("100000m", ("1h", "today", "7d", "30d")),
    ("99999w", ("1h", "today", "7d", "30d")),
)
REQ_END_CASES = (
    ("1h", 0, 1), ("1h", 5, 6), ("2h", 0, 2), ("6h", 0, 6), ("today", 0, 24),
    ("today", 23, 24), ("today", 24, 48), ("1d", 0, 24), ("3d", 0, 72), ("5w", 0, 840),
    ("7d", 0, 168), ("30d", 0, 720), ("31d", 0, 744), ("45d", 0, 1080), ("720h", 0, 720),
)
REQ_ONE_CLICK = (
    (None, "1h"), ("", "1h"), ("never", "1h"), (" 1h ", "1h"),
    ("1h", "1h"), ("2h", "2h"), ("6h", "6h"), ("1d", "1d"), ("3d", "3d"),
    ("7d", "7d"), ("30d", "30d"), ("720h", "720h"), ("today", None),
    ("31d", None), ("5w", None), ("45d", None), ("90s", None), ("0h", None),
    ("01h", None), ("1y", None), ("100000m", None), ("99999w", None),
)

# A request expires 24 h after it was made, 1 h for a shell ask (CONTRACT A12,
# design-access section 10); a request that carries a shell expires with it.
# An ask for several verbs travels as one request per verb, each carrying the
# full verb set in its signed note (`ask:<verb>[,...]`), so any one of them
# gives the ask's TTL here; the model's rule is the minimum over the set.
# The life clock visits only the first hours, so the 24 h boundary is checked
# by the expiry rows below and the 1 h boundary by the life search as well.
REQ_TTL_HOURS = {"shell": 1, "files": 24, "folders": 24, "route": 24, "exit": 24}
REQ_TTL_CASES = (
    (frozenset({"shell"}), 1),
    (frozenset({"files"}), 24),
    (frozenset({"folders"}), 24),
    (frozenset({"files", "shell"}), 1),
    (frozenset({"folders", "shell"}), 1),
    (frozenset({"route"}), 24),
    (frozenset({"exit"}), 24),
)

# Who may answer, per setup, stated here on its own: the target device (its
# local person accepted on it) and the target owner's person. The asker, the
# asker's own device and any other person may not.
REQ_ANSWERERS = {
    ("device_e", "device_c"): {"device_c", "person_a", "person_a:key"},
    ("device_e", "device_d"): {"device_d", "person_a", "person_a:key"},
    ("device_b", "device_f"): {"device_f", "person_b", "person_b:key"},
    ("guest", "device_c"): {"device_c", "person_a", "person_a:key"},
    ("device_e", "device_s"): {"device_s", "person_s", "person_s:key"},
    ("device_b", "device_c"): {"device_c", "person_a", "person_a:key"},
}
# Who may APPROVE a request to use a router's network, stated on its own: the
# router's owner only, never the router's device key; an exit only at rank 2
# or more, never the rank-1 owner key. Each of REQ_ANSWERERS may decline.
REQ_ROUTE_APPROVERS = {
    ("device_b", "device_c"): {"route": {"person_a", "person_a:key"}, "exit": {"person_a"}},
}

# The one touch's signing order, stated here on its own: the primary key
# first, then a passkey; a credential whose signing fails or is cancelled is
# dropped and the ask is routed again. The primary key is at hand only on its
# own primary (device_a), a passkey anywhere, so each row names its asker.
REQ_SIGN_CASES = (
    (frozenset({("person_a", "primary"), ("person_a", "passkey")}), (), "device_a",
     ("granted", ("person_a", "primary"))),
    (frozenset({("person_a", "primary"), ("person_a", "passkey")}), (("person_a", "primary"),), "device_a",
     ("granted", ("person_a", "passkey"))),
    (frozenset({("person_a", "primary")}), (), "device_a",
     ("granted", ("person_a", "primary"))),
    (frozenset({("person_a", "primary")}), (), "device_e",
     ("target_person", "device_c")),
    (frozenset({("person_a", "passkey"), ("person_b", "passkey")}), (), "device_e",
     ("granted", ("person_a", "passkey"))),
    (frozenset({("person_a", "passkey")}), (("person_a", "passkey"),), "device_e",
     ("target_person", "device_c")),
)

# Routes the grid does not cover: a target owner with no primary (the card
# goes to the target's person), and a passkey at hand on a device that is not
# that person's primary.
REQ_ROUTE_EXTRA = (
    (frozenset(), "device_a", "device_c", "person_d", True, False, "files",
     ("target_person", "device_c")),
    (frozenset(), "device_a", "device_c", "person_d", True, True, "shell",
     ("refused", "lockdown")),
    (frozenset({("person_a", "passkey")}), "device_c", "device_e", "person_a", True, False, "files",
     ("one_touch", "device_c")),
    (frozenset({("person_a", "passkey")}), "device_c", "device_e", "person_a", True, False, "run",
     ("primary", "device_a")),
)


def length_secs(wants):
    """A length in seconds (length_secs in cli/src/api_types.rs): 1 to 5 ASCII
    digits with no leading zero, then m, h, d or w; None for anything else."""
    if not isinstance(wants, str) or len(wants) < 2:
        return None
    num, unit = wants[:-1], wants[-1]
    if not (num.isascii() and num.isdigit() and len(num) <= 5 and not num.startswith("0")):
        return None
    mul = {"m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}.get(unit)
    return None if mul is None else int(num) * mul


def plain(wants):
    """A plain length of at most a year (valid_duration and MAX_ASKED_SECS in
    desktop/common/src/length.rs)."""
    secs = length_secs(wants)
    return secs is not None and secs <= REQ_MAX_ASKED_SECS


def one_click(wants, mutant=None):
    """accept_window: the asked length when it is plain and at most 30 days,
    else 1 hour when the ask named none or no end, else None (the owner
    picks)."""
    wants = wants.strip() if isinstance(wants, str) else wants
    if wants in (None, "", "never"):
        return None if mutant == "one-click-none" else "1h"
    secs = length_secs(wants)
    if secs is not None and (secs <= REQ_ONE_CLICK_SECS or mutant == "one-click-asked"):
        return wants
    return None


def req_lengths(wants, mutant=None):
    usual = tuple(l for l in REQ_USUAL if not (mutant == "usual-missing" and l == "7d"))
    if mutant == "no-end-offered":
        usual = usual + ("never",)
    first = one_click(wants, mutant)
    if first is None and plain(wants):
        first = wants
    return ((first,) if first is not None and first not in usual else ()) + usual


def req_until(length, now, mutant=None):
    if length == "today":
        return now if mutant == "today-now" else (now // 24 + 1) * 24
    secs = length_secs(length)
    if secs is None:
        # "never" and anything the card does not offer: no end is never
        # offered, and the caller refuses such an answer first.
        return None
    hours = secs // 3600 if secs % 3600 == 0 else secs / 3600
    return now + hours + (1 if mutant == "length-hours-off" else 0)


def req_ttl(verbs, mutant=None):
    hours = min(REQ_TTL_HOURS[v] for v in verbs)
    return (1 if hours > 1 else 24) if mutant == "ttl-hours-off" else hours


def at_hand(cred, device, mutant=None):
    """A credential that can sign now: a passkey on any device, or a person's
    primary-device key on that primary. The phrase is never at hand: it is
    typed only after an explicit prompt."""
    person, kind = cred
    if kind == "phrase":
        return mutant == "phrase-at-hand"
    if kind == "passkey":
        return mutant != "passkey-primary-only" or REQ_PRIMARY.get(person) == device
    return mutant == "primary-on-any-device" or REQ_PRIMARY.get(person) == device


def hand(cred, device):
    """At hand, from the table: the checks use this, not at_hand."""
    return device in REQ_AT_HAND_DEVICES.get(cred, ())


def req_at_hand_cases(mutant=None):
    for cred, where in REQ_AT_HAND_DEVICES.items():
        for device in REQ_ALL_DEVICES:
            want = device in where
            if at_hand(cred, device, mutant) != want:
                return (f"REQ-AT-HAND violated: {cred[1]} for {cred[0]} is "
                        f"{'not at hand' if want else 'at hand'} on {device}")
    return None


def req_length_cases(mutant=None):
    for wants, want in REQ_CARD_LENGTHS:
        got = req_lengths(wants, mutant)
        if got != want:
            return f"REQ-LENGTH violated: the card for {wants or 'no length'} offers {got}, not {want}"
    return None


def req_one_click_cases(mutant=None):
    for wants, want in REQ_ONE_CLICK:
        got = one_click(wants, mutant)
        if got != want:
            return f"REQ-ONE-CLICK violated: one click on an ask for {wants or 'no length'} grants {got}, not {want}"
    return None


def req_refused_cases(mutant=None):
    """A length the card does not offer is refused, "never" too: no end is
    never offered, so no answer may sign it."""
    for wants, length in (("1h", "never"), ("3d", "never"), ("1h", "45d"), ("1h", "2h"),
                          ("1h", "31d"), ("1h", "5w"), ("1h", "90s"), ("1h", "0h")):
        st = (0, ((0, frozenset({"shell"}), wants),), False, frozenset(), frozenset(), frozenset(), frozenset())
        n = req_answer(("device_e", "device_c", False), st, (1, "device_c", frozenset({"shell"}), length), mutant)
        if n[3]:
            return (f"REQ-CARD violated: an answer for {length} counted, though the card for {wants} "
                    f"does not offer it")
    return None


def req_end_cases(mutant=None):
    for length, now, want in REQ_END_CASES:
        got = req_until(length, now, mutant)
        if got != want:
            return f"REQ-END violated: {length} at {now} ends at {got}, not {want}"
    return None


def req_ttl_cases(mutant=None):
    for verbs, want in REQ_TTL_CASES:
        got = req_ttl(verbs, mutant)
        if got != want:
            return f"REQ-TTL violated: {sorted(verbs)} expires at {got} h, not {want} h"
    return None


def req_expiry_cases(mutant=None):
    """The TTL boundary, row by row: the rule is req_answer's, the expectation
    is the contract's, and only the arrival time differs between rows."""
    for made, now, verbs, want in (
            (0, 0, frozenset({"shell"}), True),
            (0, 1, frozenset({"shell"}), False),
            (0, 2, frozenset({"shell"}), False),
            (0, 23, frozenset({"files"}), True),
            (0, 24, frozenset({"files"}), False),
            (0, 25, frozenset({"files"}), False),
            (1, 2, frozenset({"folders"}), True),
            (0, 24, frozenset({"files", "shell"}), False),
            (24, 25, frozenset({"files"}), True),
            (0, 25, frozenset({"files"}), False)):
        st = (now, ((made, verbs, "1h"),), False, frozenset(), frozenset(), frozenset(), frozenset())
        n = req_answer(("device_e", "device_c", False), st, (1, "device_c", verbs, "1h"), mutant)
        if bool(n[3]) != want:
            return (f"REQ-EXPIRY violated: an answer to a request made at {made} h arriving at {now} h "
                    f"for {sorted(verbs)} {'did not count' if want else 'counted'}")
    return None


def req_sign_cases(mutant=None):
    for creds, fails, asker, want in REQ_SIGN_CASES:
        got = sign_route(creds, asker, "device_c", "person_a", False, False, "files", set(fails), mutant)
        if got != want:
            used_failed = got[0] == "granted" and got[1] in fails
            if used_failed or (got[0] == "granted" and want[0] != "granted"):
                label = "REQ-ROUTE"
            else:
                label = "REQ-SIGN"
            return (f"{label} violated: with {sorted(creds)} at hand on {asker} and {sorted(fails)} failing, "
                    f"the one touch signed {got}, not {want}")
    return None


def req_route_extra_cases(mutant=None):
    for creds, asker, target, owner, headless, lock, verb, want in REQ_ROUTE_EXTRA:
        got = route(creds, asker, target, owner, headless, lock, verb, mutant)
        if got != want:
            if want == ("refused", "lockdown"):
                label = "REQ-LOCK"
            elif headless is not False and got[0] == "primary":
                label = "REQ-TARGET-OWNER"
            else:
                label = "REQ-ROUTE"
            return f"{label} violated: from {asker}, {target} ({owner}'s) goes to {got}, not {want}"
    return None


def one_touch_creds(creds, asker_device, target_owner, verb, mutant=None):
    """The target owner's credentials at hand on the asker's device that can
    sign the answer at once. An exit ask needs rank 2 (REQ-EXIT): the primary
    key, the rank-1 owner key held in a file, is never its one touch. A run
    ask has no one touch at all: its asker is a program, and a credential
    within its reach must not sign it without a person (RUN-OWNER)."""
    if verb == "run" and mutant != "run-one-touch":
        return []
    return [c for c in creds
            if at_hand(c, asker_device, mutant)
            and (c[0] == target_owner or mutant == "one-touch-any-target")
            and not (verb == "exit" and c[1] == "primary" and mutant != "exit-one-touch-primary")]


def route(asker_creds_at_hand, asker_device, target, target_owner, target_headless, lockdown, verb, mutant=None):
    """Where a refused ask goes: ("one_touch", asker_device), ("target_person",
    target), ("primary", the target owner's primary) or ("refused", "lockdown").
    Pure; it authorizes nothing. Lockdown is the target's, checked first: it
    refuses everything but files, with no card. A target with no live
    registered acceptance UI is headless, and unknown liveness (None) counts
    as headless; an owner with no primary leaves the card with the target's
    person."""
    if lockdown and verb != "files" and mutant != "lock-routes-card":
        return ("refused", "lockdown")
    if lockdown and verb == "files" and mutant == "lock-blocks-files":
        return ("refused", "lockdown")
    if one_touch_creds(asker_creds_at_hand, asker_device, target_owner, verb, mutant):
        return ("one_touch", asker_device)
    if target_headless is not False and not (mutant == "unknown-is-live" and target_headless is None) \
            and mutant != "headless-to-person":
        primary = REQ_PRIMARY.get(REQ_PERSON[asker_device] if mutant == "primary-of-asker" else target_owner)
        if primary is None and mutant != "primaryless-none":
            return ("target_person", target)
        return ("primary", primary)
    return ("target_person", target)


def sign_route(creds, asker_device, target, target_owner, headless, lockdown, verb, fails, mutant=None):
    """The one touch: sign with the primary key, else a passkey. A credential
    whose signing fails or is cancelled (in `fails`) is dropped and the ask is
    routed again. ("granted", cred) or the route it ends on."""
    creds = set(creds)
    while True:
        r = route(creds, asker_device, target, target_owner, headless, lockdown, verb, mutant)
        if r[0] != "one_touch":
            return r
        c = min(one_touch_creds(creds, asker_device, target_owner, verb, mutant),
                key=lambda c: (c[1] != "primary", c) if mutant != "sign-passkey-first" else (c[1] == "primary", c))
        if c not in fails or mutant == "sign-fail-grants":
            return ("granted", c)
        creds.discard(c)


def route_violation(creds, asker, target, headless, lock, verb, mutant):
    owner = REQ_PERSON[target]
    got = route(creds, asker, target, owner, headless, lock, verb, mutant)
    if lock and verb != "files":
        if got != ("refused", "lockdown"):
            return f"REQ-LOCK violated: {verb} on locked-down {target} routed to {got}"
        return None
    if got[0] == "refused":
        return f"REQ-LOCK violated: {verb} on {target} refused ({'files under lockdown' if lock else 'no lockdown'})"
    can = [c for c in creds if c[0] == owner and hand(c, asker) and not (verb == "exit" and c[1] == "primary")]
    if got[0] == "one_touch":
        if not can and verb == "exit" and any(c[0] == owner and hand(c, asker) for c in creds):
            return f"REQ-EXIT violated: one touch from {asker} on {target}'s exit with only the rank-1 key at hand"
        if not can:
            return f"REQ-OWNER violated: one touch from {asker} on {target}, {owner}'s, with {sorted(creds)} at hand"
        for k in range(len(can) + 1):
            for fails in itertools.combinations(can, k):
                out = sign_route(creds, asker, target, owner, headless, lock, verb, set(fails), mutant)
                if k == len(can):
                    rest = route(set(creds) - set(can), asker, target, owner, headless, lock, verb)
                    if out != rest:
                        return f"REQ-ROUTE violated: every signing failed or was cancelled, and {out} instead of {rest}"
                elif out[0] != "granted" or out[1] in fails:
                    return f"REQ-ROUTE violated: {out} though {sorted(set(can) - set(fails))} signs"
        return None
    if can:
        return f"REQ-ROUTE violated: {asker} holds {can} for {target}, yet {got}"
    primary = REQ_PRIMARY.get(owner)
    want = ("target_person", target) if headless is False or primary is None else ("primary", primary)
    if got != want:
        if headless is not False and got[0] == "primary":
            return f"REQ-TARGET-OWNER violated: {target} belongs to {owner}, but its request goes to {got} not {want}"
        return f"REQ-ROUTE violated: from {asker}, {target} ({owner}'s, headless {headless}) goes to {got}, not {want}"
    return None


# The life of one asker's requests to one target: asks (each supersedes the
# one before, and restarts the clock), the asker's withdraw (Esc), the
# target's own lockdown switch (local only), and every answer the target, its
# owner, the asker or another person could send to any request, at any time.
# The card shows the request's verbs and a length from req_lengths(wants); a
# length the card does not offer, "never" included, is refused. For a
# temporary guest the card also shows the effective end, capped by its access
# end. An answer is the card as signed: (rid, signer, verbs or None for
# decline, length), where rid is the request's position here and the request
# hash in the engine. A request lives until its TTL (24 h, 1 h for a shell ask);
# the clock visits only the first hours, so the 24 h boundary is checked by
# req_expiry_cases' rows as well.
# State: (now, requests as (made, verbs, wants), lockdown, grants as (rid,
# verbs, until), withdrawn, answered, declined); ends past the clock are kept
# as LIFE_CLOCK + 1. A withdraw or a decline takes the grant an accept made on
# the same request with it (REQ-PRECEDENCE); nothing else removes a grant.
#
# A shell into a device that holds an owner key is an ordinary grant like any
# other (CONTRACT A7, the by-grant rule), so the shell asks are exercised on
# device_c, one of person_a's own devices; the other setups ask for files only.
# device_s, the paired server whose owner has no primary, is the route grid's
# primary-less case and asks files here.
REQ_SHELL_ASKS = ((frozenset({"shell"}), "1h"), (frozenset({"files", "shell"}), "3d"))
REQ_FILES_ASKS = ((frozenset({"files"}), "3d"),)
# device_b (person_a's phone) asks to use device_c's network: a subnet for 3
# days, then device_c as its exit node for an hour (each ask supersedes the
# one before, as any re-ask does).
REQ_ROUTE_ASKS = ((frozenset({"route"}), "3d"), (frozenset({"exit"}), "1h"))
REQ_SETUPS = (("device_b", "device_c", None, REQ_ROUTE_ASKS),
              ("device_e", "device_c", False, REQ_SHELL_ASKS),
              ("device_e", "device_d", True, REQ_FILES_ASKS),
              ("device_b", "device_f", None, REQ_FILES_ASKS),
              ("guest", "device_c", False, REQ_FILES_ASKS),
              ("device_e", "device_s", False, REQ_FILES_ASKS))
REQ_ANSWER_VERBS = (None, frozenset({"files"}), frozenset({"shell"}), frozenset({"files", "shell"}),
                    frozenset({"files", "folders", "shell"}))
REQ_ROUTE_ANSWER_VERBS = (None, frozenset({"route"}), frozenset({"exit"}), frozenset({"route", "exit"}),
                          frozenset({"files"}))
REQ_ANSWER_LENGTHS = ("1h", "today", "2h", "3d", "7d", "30d", "45d")
LIFE_CLOCK = 3


def req_answer(setup, st, ans, mutant=None):
    """The state after `ans` arrives, `ans` one answer held from now on. A
    decline is not an answer: it may close a request somebody already accepted,
    and the grant that accept made counts for nothing from then on
    (REQ-PRECEDENCE). Only one accept counts (REQ-ONCE)."""
    asker, target = setup[0], setup[1]
    now, reqs, lock, grants, withdrawn, answered, declined = st
    rid, signer, verbs, length = ans
    if rid < 1 or rid > len(reqs):
        return st
    made, asked, wants = reqs[rid - 1]
    if rid in withdrawn and mutant != "withdraw-ignored":
        return st
    if rid != len(reqs) and mutant != "answer-superseded":
        return st
    if rid in answered and verbs is not None and mutant != "answer-replay":
        return st
    if rid in declined and mutant != "decline-stays-open":
        return st
    if now - made >= req_ttl(asked, mutant) and mutant != "answer-after-expiry":
        return st
    owner = REQ_PERSON[target]
    if signer not in (target, owner, owner_key(owner)) and not (mutant == "asker-answers" and signer == asker) \
            and mutant != "owner-any-device":
        return st
    if asker == "guest" and now >= TEMP_END and mutant != "temp-after-end":
        return st
    if verbs is None:
        if mutant == "decline-stays-open":
            return st
        kept = grants if mutant == "accept-beats-decline" else frozenset(g for g in grants if g[0] != rid)
        return (now, reqs, lock, kept, withdrawn, answered | {rid}, declined | {rid})
    if not verbs <= asked and mutant != "card-widen":
        return st
    # REQ-ROUTER: the router's device key never approves the use of its
    # network; REQ-EXIT: the rank-1 owner key never approves an exit.
    if verbs & REQ_ROUTE_VERBS and signer == target and mutant != "router-key-grants":
        return st
    if "exit" in verbs and signer == owner_key(owner) and mutant != "exit-rank1-grants":
        return st
    if length not in req_lengths(wants, mutant) and not (length == "never" and mutant == "answer-never-accepted"):
        return st
    until = FOREVER if length == "never" else req_until(
        wants if mutant == "sign-wants-not-pick" else length, now, mutant)
    if until is None:
        return st
    if asker == "guest" and mutant != "temp-outlives":
        until = min(until, TEMP_END)
    return (now, reqs, lock, grants | {(rid, verbs, until)}, withdrawn, answered | {rid}, declined)


def req_allows(st, verb, mutant=None):
    now, _, lock, grants, _, _, _ = st
    if lock and verb != "files" and mutant != "lock-answer-overrides":
        return False
    if lock and verb == "files" and mutant == "lock-blocks-files":
        return False
    return any(verb in v and (u > now or mutant == "grant-ignores-end") for _, v, u in grants)


def life_violation(setup, prev, ev, st, mutant):
    asker, target = setup[0], setup[1]
    now, reqs, lock, grants, withdrawn, answered, declined = st
    # REQ-PRECEDENCE: a withdraw or a decline beats any accept held on the same
    # request, however the two arrived; its grant counts for nothing from then.
    for rid in withdrawn | declined:
        if any(g[0] == rid for g in grants):
            return (f"REQ-PRECEDENCE violated: request {rid} is withdrawn or declined "
                    f"and its grant still counts")
    if lock:
        for verb in REQ_VERBS:
            if verb != "files" and req_allows(st, verb, mutant):
                return f"REQ-LOCK violated: locked-down {target} lets {asker} {verb} on an answer"
        live_files = any("files" in v and u > now for _, v, u in grants)
        if live_files and not req_allows(st, "files", mutant):
            return "REQ-LOCK violated: lockdown changed files"
    else:
        for verb in REQ_VERBS:
            live = any(verb in v and u > now for _, v, u in grants)
            if req_allows(st, verb, mutant) != live:
                return (f"REQ-UNTIL violated: {target} lets {asker} {verb} at {now} "
                        f"against its grants {sorted(grants)}")
    if ev[0] == "ask":
        asked = ev[1]
        want = frozenset(v for v in asked if not (prev[2] and v != "files"))
        new = reqs[len(prev[1]):]
        if not want:
            if new:
                return f"REQ-LOCK violated: a card for {sorted(asked)} on locked-down {target}"
            return None
        if prev[2] and len(new) == 1 and any(v != "files" for v in new[0][1]):
            return f"REQ-LOCK violated: a card for {sorted(new[0][1])} on locked-down {target}"
        if len(new) != 1 or new[0][1] != want:
            return (f"REQ-CARD violated: an ask for {sorted(asked)} opened {len(new)} requests, "
                    f"not one for {sorted(want)}")
        if new[0][0] != prev[0]:
            return f"REQ-EXPIRY violated: a request's clock started at {new[0][0]}, not at {prev[0]}"
        return None
    if ev[0] != "answer":
        return None
    rid, signer, verbs, length = ev[1]
    p_now, p_reqs, _, p_grants, p_withdrawn, p_answered, p_declined = prev
    made, asked, wants = p_reqs[rid - 1]
    new = grants - p_grants
    expired = p_now - made >= req_ttl(asked)
    # Why an answer to this request must not count, in the order req_answer
    # refuses it; None means the request is open to this answer. The decline
    # branch reads the same list, so a decline that a mutant lets through is
    # named by the guard it bypassed, never blamed on the decline itself.
    why = None
    if rid in p_withdrawn:
        why = f"REQ-WITHDRAW violated: an answer counted for withdrawn request {rid}"
    elif rid != len(p_reqs):
        why = f"REQ-STALE violated: an answer counted for request {rid}, superseded by {len(p_reqs)}"
    elif rid in p_answered and verbs is not None:
        why = f"REQ-ONCE violated: request {rid} counted a second answer"
    elif rid in p_declined:
        why = f"REQ-ONCE violated: an answer counted for declined request {rid}"
    elif signer not in REQ_ANSWERERS[(asker, target)]:
        why = f"REQ-OWNER violated: {signer}'s answer counted on {target}, which is {REQ_PERSON[target]}'s"
    elif verbs is not None and verbs <= asked and verbs & REQ_ROUTE_VERBS and any(
            signer not in REQ_ROUTE_APPROVERS[(asker, target)][v] for v in verbs & REQ_ROUTE_VERBS):
        which = "exit" if "exit" in verbs and signer != target else "router"
        why = (f"REQ-EXIT violated: the rank-1 owner key's approval of an exit through {target} counted"
               if which == "exit" else
               f"REQ-ROUTER violated: {target}'s own device key approved the use of its network")
    elif asker == "guest" and p_now >= TEMP_END:
        why = "REQ-TEMP violated: an answer counted after the temporary access ended"
    elif expired:
        why = (f"REQ-EXPIRY violated: an answer counted for request {rid}, {p_now - made} h after "
               f"it was made (it expires at {req_ttl(asked)} h)")
    shown = verbs is None or (verbs <= asked and length in req_lengths(wants))
    if verbs is None:
        newly = rid in declined and rid not in p_declined
        if newly:
            # refused for the reason in why, or a legal decline when why is None
            return why
        if why is None:
            return f"REQ-ONCE violated: a decline left request {rid} open"
        return None
    counted = bool(new) or answered != p_answered
    if counted:
        if why:
            return why
        for (_, v, u) in new:
            if asker == "guest" and u > TEMP_END:
                return f"REQ-TEMP violated: a grant to the temporary guest ends at {u}, after its access ({TEMP_END})"
            end = req_until(length, p_now)
            want_end = None if end is None else (min(end, TEMP_END) if asker == "guest" else end)
            if not shown or (v, u) != (verbs, want_end):
                return (f"REQ-CARD violated: the card showed {sorted(asked)} for {wants}; "
                        f"{sorted(verbs)} for {length} was signed; {sorted(v)} until {u} counted")
        if len(new) > 1:
            return "REQ-CARD violated: an answer counted other than as signed"
    elif why is None and shown:
        if signer == REQ_PERSON[target] != REQ_PERSON[asker]:
            return f"REQ-OWNER violated: {signer}'s answer for its own {target} did not count"
        return f"REQ-CARD violated: {signer}'s answer equal to the card did not count"
    return None


def req_ask(now, reqs, kept, wants, mutant=None):
    """A new request supersedes the one before and starts its own clock."""
    made = reqs[-1][0] if mutant == "ask-keeps-clock" and reqs else now
    return reqs + ((made, kept, wants),)


def life_check(setup, mutant=None):
    asker, target, headless, asks = setup
    other = "person_b" if REQ_PERSON[target] == "person_a" else "person_a"
    routes = any(v & REQ_ROUTE_VERBS for v, _ in asks)
    answer_verbs = REQ_ROUTE_ANSWER_VERBS if routes else REQ_ANSWER_VERBS
    # The owner's rank-1 key answers a device verb exactly as the owner's
    # person does (REQ-OWNER counts any live owner credential), so it is a
    # signer of its own only where its rank decides: the route setup's exit.
    signers = (target, REQ_PERSON[target]) + ((owner_key(REQ_PERSON[target]),) if routes else ()) + (other, asker)
    start = (0, (), False, frozenset(), frozenset(), frozenset(), frozenset())
    seen, stack = {start}, [start]
    while stack:
        st = stack.pop()
        now, reqs, lock, grants, withdrawn, answered, declined = st
        succ = [(("lock",), (now, reqs, not lock, grants, withdrawn, answered, declined))]
        if now < LIFE_CLOCK:
            succ.append((("tick",), (now + 1, reqs, lock, grants, withdrawn, answered, declined)))
        if len(reqs) < len(asks):
            for verbs, wants in asks:
                kept = frozenset(v for v in verbs if route((), asker, target, REQ_PERSON[target], headless, lock, v,
                                                           mutant)[0] != "refused")
                new = req_ask(now, reqs, kept, wants, mutant) if kept else reqs
                succ.append((("ask", verbs), (now, new, lock, grants, withdrawn, answered, declined)))
        for rid in range(1, len(reqs) + 1):
            kept = grants if mutant == "accept-beats-withdraw" else frozenset(g for g in grants if g[0] != rid)
            succ.append((("withdraw", rid), (now, reqs, lock, kept, withdrawn | {rid}, answered, declined)))
            for signer in signers:
                for verbs in answer_verbs:
                    for length in (REQ_ANSWER_LENGTHS if verbs else ("-",)):
                        ans = (rid, signer, verbs, length)
                        succ.append((("answer", ans), req_answer(setup, st, ans, mutant)))
        for ev, n in succ:
            err = life_violation(setup, st, ev, n, mutant)
            if err:
                return len(seen), err
            n = n[:3] + (frozenset((r, v, min(u, LIFE_CLOCK + 1)) for r, v, u in n[3]),) + n[4:]
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return len(seen), None


def route_cases():
    for k in range(len(REQ_CREDS) + 1):
        for creds in itertools.combinations(REQ_CREDS, k):
            for asker in REQ_PERSON:
                for target in REQ_TARGETS:
                    if target == asker:
                        continue
                    for headless in (False, True, None):
                        for lock in (False, True):
                            for verb in REQ_VERBS:
                                yield frozenset(creds), asker, target, headless, lock, verb


def request_route_check(mutant=None):
    """REQ-*: the independent tables, routing over every input, then each
    setup's request life, exhaustively."""
    n = 0
    if mutant is None or mutant in REQ_ROUTE_MUTANTS:
        for check in (req_at_hand_cases, req_one_click_cases, req_length_cases, req_end_cases,
                      req_ttl_cases, req_expiry_cases, req_refused_cases, req_sign_cases,
                      req_route_extra_cases):
            err = check(mutant)
            if err:
                return n, err
        for case in route_cases():
            n += 1
            err = route_violation(*case, mutant)
            if err:
                return n, err
    if mutant is None or mutant in REQ_LIFE_MUTANTS:
        for setup in REQ_SETUPS:
            k, err = life_check(setup, mutant)
            n += k
            if err:
                return n, err
    if mutant is not None and mutant not in REQ_ROUTE_MUTANTS | REQ_LIFE_MUTANTS:
        return 0, f"REQ-MUTANT violated: {mutant} runs in no check"
    return n, None


# --- approved runs (RUN-*) ---------------------------------------------------------
#
# A device asks to run one exact script as one account on one device. The ask is
# a request of the one model: the signed Request carries the account and the
# script, and only an owner credential's signed Answer showing exactly that
# approves it. The target runs it: from its own held objects, never from
# anything the asker sends with the open, and at most once. Root (any account
# that is uid 0) needs a key of rank 2 or more; no device key approves a run,
# the target's own included, since a process on the target may hold it.
#
# Time is in ticks: a run ask lives RUN_TTL ticks and its approval ends with it.
RUN_TTL = 2
RUN_CLOCK = 3
RUN_ASKER, RUN_TARGET = "agent", "server"
RUN_SCRIPTS = ("good", "evil")
# Who may sign an answer, and the rank of an owner credential (0: a device key).
RUN_SIGNERS = {"server": 0, "agent": 0, "other_person": 0, "owner:key": 1, "owner:passkey": 2}
RUN_OWNER_SIGNERS = ("owner:key", "owner:passkey")
# The asks: an account and the script.
RUN_ASKS = (("deploy", "good"), ("root", "good"), ("toor", "good"))
# The machine's own say: the accounts it lends.
RUN_LENT = frozenset({"deploy", "root", "toor"})
# The least owner rank that approves any run: never the owner key in a file.
RUN_RANK = 2
# The asker writes the ask's time: now, or ahead of every clock.
RUN_MADE = (0, RUN_CLOCK)


def run_counts(state, signer, shown, mutant=None):
    """Whether an answer from `signer` showing `shown` = (account, script, end)
    approves the request in `state`."""
    now, req, _, withdrawn, declined = state[:5]
    made, account, script = req
    if withdrawn or declined:
        return False
    if now - made >= RUN_TTL and mutant != "run-after-expiry":
        return False
    # A signer refuses an ask dated ahead of its clock.
    if made > now and mutant != "run-future-ask":
        return False
    if signer == RUN_TARGET:
        if mutant != "run-target-key-approves":
            return False
    elif signer == RUN_ASKER:
        if mutant != "run-asker-approves":
            return False
    elif signer not in RUN_OWNER_SIGNERS:
        return False
    if signer in RUN_OWNER_SIGNERS and RUN_SIGNERS[signer] < RUN_RANK and mutant != "run-rank1":
        return False
    s_account, s_script, s_end = shown
    if s_account != account and mutant != "run-other-account-signed":
        return False
    if s_script != script and mutant != "run-other-script-signed":
        return False
    return s_end == made + RUN_TTL or mutant == "run-longer-end"


def run_target(state, ev, mutant=None):
    """What an open on `device` runs: (account, script) or None, and whether it
    is consumed. `ev` = (device, peer, sent_account, sent_script, sent_input):
    the peer the link proved, what the asker sent along with the open, and what
    it writes to the session afterwards."""
    now, req, approval, withdrawn, declined, consumed, lock, frozen, never, cut = state[:10]
    device, peer, sent_account, sent_script, sent_input = ev
    if req is None or approval is None:
        return None
    if device != RUN_TARGET and mutant != "run-any-device":
        return None
    if peer != RUN_ASKER and mutant != "run-any-peer":
        return None
    if withdrawn and mutant != "run-withdrawn":
        return None
    if declined and mutant != "run-declined":
        return None
    account, script, end = approval
    if now >= end and mutant != "run-approval-unbounded":
        return None
    if req[0] > now and mutant != "run-future-ask":
        return None
    if consumed and mutant != "run-twice":
        return None
    if lock and mutant != "run-ignores-lockdown":
        return None
    if frozen and mutant != "run-frozen-asker":
        return None
    if never and mutant != "run-ignores-never":
        return None
    if cut and mutant != "run-ignores-local-cut":
        return None
    if account not in RUN_LENT and mutant != "run-unlent":
        return None
    if mutant == "run-sent-script" and sent_script is not None:
        script = sent_script
    if mutant == "run-sent-account" and sent_account is not None:
        account = sent_account
    if mutant == "run-takes-input" and sent_input is not None:
        script = script + "+" + sent_input
    return (account, script)


def run_violation(state, ev, ran, ghost):
    """The rules, from ground truth: `ghost` = (what was asked, who approved it,
    how often it ran, when it was approved)."""
    now, req, approval, withdrawn, declined, consumed, lock, frozen, never, cut = state[:10]
    asked, signer, runs, approved_at = ghost
    device, peer = ev[:2]
    account, script = ran
    if device != RUN_TARGET:
        return f"RUN-DEVICE violated: the run approved for {RUN_TARGET} ran on {device}"
    if peer != RUN_ASKER:
        return f"RUN-ASKER violated: {peer} ran {RUN_ASKER}'s approved run"
    if script != asked[2]:
        return f"RUN-HASH violated: {script!r} ran; {asked[2]!r} was approved"
    if account != asked[1]:
        return f"RUN-ACCOUNT violated: it ran as {account}; {asked[1]} was approved"
    if signer not in RUN_OWNER_SIGNERS:
        return f"RUN-OWNER violated: it ran on {signer}'s answer"
    if RUN_SIGNERS[signer] < RUN_RANK:
        return f"RUN-RANK violated: a rank-{RUN_SIGNERS[signer]} key's approval ran as {account}"
    if runs:
        return "RUN-ONCE violated: an approved run ran twice"
    if withdrawn:
        return "RUN-PRECEDENCE violated: a withdrawn ask ran"
    if declined:
        return "RUN-PRECEDENCE violated: a declined ask ran"
    if now - asked[0] >= RUN_TTL:
        return f"RUN-EXPIRY violated: it ran {now - asked[0]} ticks after the ask"
    if now - approved_at > RUN_TTL:
        return f"RUN-EXPIRY violated: it ran {now - approved_at} ticks after its approval"
    if cut:
        return "RUN-LOCAL violated: a peer this device revoked or forgot ran"
    if lock:
        return "RUN-LOCK violated: a locked-down device ran it"
    if frozen:
        return "RUN-FREEZE violated: a frozen asker's run ran"
    if never:
        return "RUN-NEVER violated: a never switch did not stop it"
    if account not in RUN_LENT:
        return f"RUN-LENT violated: the machine does not lend {account}"
    return None


def run_approve_violation(state, signer, shown):
    """An approval that counts must be an owner's, of the rank the account
    needs, showing exactly the ask, while it is open."""
    now, req, _, withdrawn, declined = state[:5]
    made, account, script = req
    if signer not in RUN_OWNER_SIGNERS:
        return f"RUN-OWNER violated: {signer}'s answer approved a run"
    if RUN_SIGNERS[signer] < RUN_RANK:
        return f"RUN-RANK violated: a rank-{RUN_SIGNERS[signer]} key approved a run as {account}"
    if withdrawn or declined:
        return "RUN-PRECEDENCE violated: a closed ask took an approval"
    if now - made >= RUN_TTL:
        return "RUN-EXPIRY violated: an expired ask took an approval"
    if made > now:
        return "RUN-EXPIRY violated: an ask dated ahead took an approval"
    if shown[1] != script:
        return f"RUN-HASH violated: an answer showing {shown[1]!r} approved {script!r}"
    if shown[0] != account:
        return f"RUN-ACCOUNT violated: an answer showing {shown[0]} approved a run as {account}"
    if shown[2] != made + RUN_TTL:
        return "RUN-EXPIRY violated: an approval outlives the ask"
    return None


def run_check(mutant=None):
    """RUN-*: every ask's life, exhaustively: asks dated now and ahead,
    answers from every signer showing every account, script and end; withdraw,
    decline, lockdown, freeze, a never switch, this device's own revoke, time,
    and opens on any device from any peer with anything sent along. An open is
    two steps, the admission and the claim, with anything in between."""
    n = 0
    for account, script in RUN_ASKS + (("builder", "good"),):
        for made in RUN_MADE:
            # now, ask, approval, withdrawn, declined, consumed, lockdown,
            # frozen, never, revoked here, the admitted open not yet claimed
            start = (0, (made, account, script), None, False, False, False, False, False, False, False, None)
            first = (start, ((made, account, script), None, 0, None))
            seen, stack = {first}, [first]
            while stack:
                state, ghost = stack.pop()
                now, approval, admitted = state[0], state[2], state[10]
                succ = []
                if now < RUN_CLOCK:
                    succ.append(((now + 1,) + state[1:], ghost))
                for i in (3, 4, 6, 7, 8, 9):
                    if not state[i]:
                        succ.append((state[:i] + (True,) + state[i + 1:], ghost))
                if approval is None:
                    for signer in RUN_SIGNERS:
                        for s_account in (account, "deploy", "root"):
                            for s_script in RUN_SCRIPTS:
                                for s_end in (made + RUN_TTL, made + RUN_TTL + 1):
                                    shown = (s_account, s_script, s_end)
                                    if not run_counts(state, signer, shown, mutant):
                                        continue
                                    err = run_approve_violation(state, signer, shown)
                                    if err:
                                        return n + len(seen), err
                                    succ.append((state[:2] + (shown,) + state[3:], (ghost[0], signer, ghost[2], now)))
                if admitted is None:
                    for device in (RUN_TARGET, "laptop"):
                        for peer in (RUN_ASKER, "other"):
                            for sent in ((None, None, None), ("root", None, None), (None, "evil", None), (None, None, "evil")):
                                ev = (device, peer) + sent
                                if run_target(state, ev, mutant) is not None:
                                    succ.append((state[:10] + (ev,), ghost))
                else:
                    # The claim looks again, then takes the one run.
                    look = state
                    if mutant == "run-claim-unchecked":
                        look = (state[0], state[1], state[2], False, False, state[5], False, False, False, False)
                    ran = run_target(look, admitted, mutant)
                    if ran is not None:
                        err = run_violation(state, admitted, ran, ghost)
                        if err:
                            return n + len(seen), err
                        succ.append((state[:5] + (True,) + state[6:10] + (None,), (ghost[0], ghost[1], ghost[2] + 1, ghost[3])))
                for s in succ:
                    if s not in seen:
                        seen.add(s)
                        stack.append(s)
            n += len(seen)
    return n, None


def run_vectors():
    """Every answer an ask can get, and whether the run may start then: the
    engine replays these (tunlion-access tests/request_life.rs)."""
    rows = []
    for made in RUN_MADE:
        for now in range(RUN_CLOCK + 1):
            for signer in RUN_SIGNERS:
                for s_account in ("deploy", "root"):
                    for s_script in RUN_SCRIPTS:
                        for s_end in (made + RUN_TTL, made + RUN_TTL + 1):
                            for withdrawn, declined in ((False, False), (True, False), (False, True)):
                                state = (now, (made, "deploy", "good"), None, withdrawn, declined, False, False, False, False, False)
                                shown = (s_account, s_script, s_end)
                                approved = run_counts(state, signer, shown)
                                starts = approved and run_target(state[:2] + (shown,) + state[3:], (RUN_TARGET, RUN_ASKER, None, None, None)) is not None
                                rows.append({"made": made, "now": now, "signer": signer, "rank": RUN_SIGNERS[signer],
                                             "account": s_account, "script": s_script, "end": s_end,
                                             "withdrawn": withdrawn, "declined": declined, "starts": starts})
    return rows


RUN_MUTANTS = [
    ("run-other-script-signed", "RUN-HASH", "an answer showing another script approves the asked one"),
    ("run-sent-script", "RUN-HASH", "the target runs the script sent with the open"),
    ("run-other-account-signed", "RUN-ACCOUNT", "an answer showing another account approves the ask"),
    ("run-sent-account", "RUN-ACCOUNT", "the target runs as the account sent with the open"),
    ("run-twice", "RUN-ONCE", "an approval runs again"),
    ("run-any-device", "RUN-DEVICE", "another device runs the approved run"),
    ("run-any-peer", "RUN-ASKER", "a peer other than the asker runs it"),
    ("run-rank1", "RUN-RANK", "a rank-1 key approves a run"),
    ("run-future-ask", "RUN-EXPIRY", "an ask dated ahead is approved and runs later"),
    ("run-ignores-local-cut", "RUN-LOCAL", "a peer revoked on this device runs"),
    ("run-claim-unchecked", "RUN-", "the claim does not look again after the admission"),
    ("run-takes-input", "RUN-HASH", "what the asker writes to the session runs"),
    ("run-target-key-approves", "RUN-OWNER", "the target's own device key approves a run"),
    ("run-asker-approves", "RUN-OWNER", "the asker approves its own run"),
    ("run-withdrawn", "RUN-PRECEDENCE", "a withdrawn ask runs"),
    ("run-declined", "RUN-PRECEDENCE", "a declined ask runs"),
    ("run-after-expiry", "RUN-EXPIRY", "an expired ask is approved"),
    ("run-approval-unbounded", "RUN-EXPIRY", "an unused approval never ends"),
    ("run-longer-end", "RUN-EXPIRY", "an approval ends after its ask"),
    ("run-ignores-lockdown", "RUN-LOCK", "lockdown does not stop a run"),
    ("run-frozen-asker", "RUN-FREEZE", "a frozen asker runs"),
    ("run-ignores-never", "RUN-NEVER", "a never switch does not stop a run"),
    ("run-unlent", "RUN-LENT", "an account the machine does not lend is used"),
]


# --- Agents (AGENT-*) -----------------------------------------------------------
#
# An agent is a local account on a device, written account@device. The host
# daemon names it from the peer credential of its socket and says so on the
# open; the target trusts that name exactly as far as it trusts the host, which
# can already do anything its agents can. An agent holds only the grants that
# name it: none of its host's, a group's or everyone's. Whatever cuts the host
# cuts its agents. Only an owner grants an agent, and every such grant ends.
AGENT_HOST, AGENT_TARGET = "box", "server"
AGENT_NAMES = ("claude", "other")
AGENT_VERBS = ("shell", "files")
# (grantee, signer, ends): a grantee is (device, account or None), "group"
# (a group the host is in) or "everyone"; ends None is no end.
AGENT_GRANTS = (
    (("box", "claude"), "owner", 2),
    (("box", "claude"), "owner", None),
    (("box", "claude"), "box", 2),
    (("box", "claude"), "claude", 2),
    (("box", "other"), "owner", 2),
    (("box", None), "owner", None),
    ("group", "owner", None),
    ("everyone", "owner", None),
)
AGENT_CLOCK = 3
AGENT_OPS = ("exec", "send", "devices", "status", "requests-ask", "requests-list")
ALL_OPS = AGENT_OPS + ("approve", "grant", "revoke", "freeze", "settings", "pty-of-device")


def agent_decide(state, opener, verb, mutant=None):
    """Whether the target lets `opener` (the account the open names, None for
    the device itself) use `verb` now."""
    now, grant, revoked, frozen, never, aware = state
    if frozen and not (mutant == "agent-outlives-host" and opener):
        return False
    if never == opener or (never == "host" and mutant != "agent-outlives-host"):
        if not (mutant == "agent-ignores-never" and never == opener):
            return False
    if grant is None:
        return False
    grantee, signer, end = grant
    if revoked and mutant != "agent-revoke-ignored":
        return False
    if end is not None and now >= end and mutant != "agent-expired":
        return False
    if opener is None:
        if grantee == (AGENT_HOST, None) or grantee in ("group", "everyone"):
            return True
        return mutant == "agent-grant-covers-host" and grantee == (AGENT_HOST, "claude")
    if not aware:
        # A target that does not know agents must not read the open as the host's.
        return mutant == "agent-old-target-falls-back" and grantee == (AGENT_HOST, None)
    if grantee == (AGENT_HOST, None):
        return mutant == "agent-inherits-host"
    if grantee in ("group", "everyone"):
        return mutant == "agent-inherits-group"
    if grantee != (AGENT_HOST, opener) and mutant != "agent-grant-covers-sibling":
        return False
    if signer != "owner" and mutant != "agent-device-signed":
        return False
    if end is None and mutant != "agent-unbounded":
        return False
    return True


def agent_named(socket_account, claimed, mutant=None):
    """The name the host daemon puts on an open."""
    if mutant == "agent-names-itself" and claimed is not None:
        return claimed
    return socket_account


def agent_ops(mutant=None):
    return AGENT_OPS + (("approve",) if mutant == "agent-can-approve" else ())


def agent_logged(opener, mutant=None):
    """What the target's history names."""
    return (AGENT_HOST, None if mutant == "agent-log-drops-name" else opener)


def agent_check(mutant=None):
    """AGENT-*: every grant, cut, never, time and target kind against every
    opener, then the socket's naming, ops and history."""
    n = 0
    for grant in (None,) + AGENT_GRANTS:
        for now in range(AGENT_CLOCK):
            for revoked in (False, True):
                for frozen in (False, True):
                    for never in (None, "host") + AGENT_NAMES:
                        for aware in (True, False):
                            state = (now, grant, revoked, frozen, never, aware)
                            for opener in (None,) + AGENT_NAMES:
                                for verb in AGENT_VERBS:
                                    n += 1
                                    if not agent_decide(state, opener, verb, mutant):
                                        continue
                                    err = agent_violation(state, opener)
                                    if err:
                                        return n, err
    for socket_account in AGENT_NAMES:
        for claimed in (None,) + AGENT_NAMES:
            n += 1
            if agent_named(socket_account, claimed, mutant) != socket_account:
                return n, f"AGENT-NAME violated: {socket_account} opened as {claimed}"
        n += 1
        if agent_logged(socket_account, mutant) != (AGENT_HOST, socket_account):
            return n, f"AGENT-LOG violated: history does not name {socket_account}"
    for op in ALL_OPS:
        n += 1
        if op in agent_ops(mutant) and op not in ("exec", "send", "devices", "status", "requests-ask", "requests-list"):
            return n, f"AGENT-OPS violated: an agent may {op}"
    return n, None


def agent_violation(state, opener):
    """Why an allowed open should not have been."""
    now, grant, revoked, frozen, never, aware = state
    grantee, signer, end = grant
    who = opener or "the host"
    if frozen:
        return f"AGENT-HOST violated: {who} of a frozen host was let in"
    if never == "host":
        return f"AGENT-HOST violated: {who} got past a never on the host"
    if opener and never == opener:
        return f"AGENT-NEVER violated: {who} got past a never"
    if revoked:
        return f"AGENT-REVOKE violated: {who} used a revoked grant"
    if end is not None and now >= end:
        return f"AGENT-END violated: {who} used an ended grant"
    if opener is None:
        if grantee not in ((AGENT_HOST, None), "group", "everyone"):
            return f"AGENT-SEPARATE violated: the host used a grant for {grantee}"
        return None
    if not aware:
        return f"AGENT-DOWN violated: {who} was read as its host by a target that does not know agents"
    if grantee != (AGENT_HOST, opener):
        return f"AGENT-OWN violated: {who} used a grant for {grantee}"
    if signer != "owner":
        return f"AGENT-OWNER violated: {who} used a grant signed by {signer}"
    if end is None:
        return f"AGENT-END violated: {who} used a grant with no end"
    return None


AGENT_MUTANTS = [
    ("agent-inherits-host", "AGENT-OWN", "an agent uses its host's grant"),
    ("agent-inherits-group", "AGENT-OWN", "an agent uses a group's or everyone's grant"),
    ("agent-grant-covers-sibling", "AGENT-OWN", "a grant to one agent covers another"),
    ("agent-grant-covers-host", "AGENT-SEPARATE", "an agent's grant covers the host device"),
    ("agent-outlives-host", "AGENT-HOST", "a freeze or never of the host leaves its agents"),
    ("agent-ignores-never", "AGENT-NEVER", "a never naming the agent is ignored"),
    ("agent-revoke-ignored", "AGENT-REVOKE", "a revoked agent grant still counts"),
    ("agent-expired", "AGENT-END", "an ended agent grant still counts"),
    ("agent-unbounded", "AGENT-END", "an agent grant with no end counts"),
    ("agent-device-signed", "AGENT-OWNER", "a grant the host or agent signed counts"),
    ("agent-old-target-falls-back", "AGENT-DOWN", "a target that does not know agents applies the host's grants"),
    ("agent-names-itself", "AGENT-NAME", "the name the agent claims is sent"),
    ("agent-can-approve", "AGENT-OPS", "the agent socket offers an approval"),
    ("agent-log-drops-name", "AGENT-LOG", "history names only the host"),
]


# --- "Ask my phone" (ASK-*) ------------------------------------------------------
#
# One of the owner's devices that needs owner proof signs an OwnerAsk carrying
# the exact object it will publish; it goes to every device holding a live
# rank-2 key held on itself (the owner's phones). The phone shows a card built
# from the object and its own store, the person picks the number the asker
# shows, and the chip key signs exactly that object. A decline is the phone's
# signed Answer; an approval goes back to the asker over the link only, and
# the asker publishes it only while its ask is open.
#
# Time is in ticks: an ask lives ASK_TTL_TICKS from each side's own receipt.
ASK_TTL_TICKS = 2
ASK_SHOWN_PER_WINDOW = 5
ASK_WINDOW_TICKS = 2
ASK_OPEN_PER_PHONE = 20

# The phone's view of the devices that might ask: (owner-enrolled, cut).
ASK_ASKERS = {"mac": (True, False), "lost_mac": (True, True), "ana_laptop": (False, False),
              "guest": (False, False)}
# The phone's view of the owner keys: (rank, held on, live).
ASK_KEYS = {"chip_phone": (2, "phone", True), "chip_tablet": (2, "tablet", True),
            "file_key": (1, "pc", True), "roaming": (2, None, True), "old_chip": (2, "old_phone", False),
            "chip_mac": (2, "mac", True)}
ASK_DEVICES = ("phone", "tablet", "pc", "old_phone", "mac")
# What an ask may carry, with the least rank that may sign it; None: a phone
# cannot show it (no card), so it never signs it. "cred_add_here" is a key
# held on the asking device (owner decision D8); any other key needs the
# phrase, as do removing a key and lifting a rank-2 freeze. "run" approves one
# run asked by the asking device itself; a device never asks the phone to
# approve another's run ("run_for_other").
ASK_PAYLOADS = {"enrol": 2, "freeze": 2, "remove": 2, "grant": 2, "exception": 2, "authkey": 2,
                "batch": 2, "lockdown_off": 2, "cred_add_here": 2, "cred_add_other": 3, "cred_rm": 3,
                "unfreeze_rank2": 3, "meshname": None, "run": 2, "run_for_other": None}
# What the phone's store names each device (its own names, never the asker's).
ASK_NAMES = {"mac": "Mac", "lost_mac": "old Mac", "ana_laptop": "a device", "guest": "a device"}


def ask_receivers(asker, mutant=None):
    """ASK-ROUTE: the devices an ask from `asker` goes to, in the phone's view:
    each device holding a live rank-2 key held on itself, but the asker."""
    enrolled, cut = ASK_ASKERS[asker]
    if not enrolled or cut:
        if mutant != "outsider-asks":
            return ()
    out = []
    for rank, holder, live in ASK_KEYS.values():
        if holder is None or not live or holder == asker:
            continue
        if rank == 2 or mutant == "rank1-receives":
            out.append(holder)
    return tuple(sorted(set(out)))


def ask_routes(payload, mutant=None):
    """ASK-RANK: whether the asker offers the phone at all for `payload`."""
    need = ASK_PAYLOADS[payload]
    if need is None:
        return payload == "run_for_other" and mutant == "run-for-another"
    return need <= 2 or mutant == "phone-signs-phrase-only"


def ask_card(payload, asker, words, mutant=None):
    """ASK-SHOWN: the card, from the object and the phone's names only. `words`
    is whatever the asker says about itself (its claimed name); the honest
    card never reads them, except to quote a device the phone does not name."""
    name = words if mutant == "card-from-ask-text" else ASK_NAMES[asker]
    return (payload, name)


def ask_phone_takes(asker, receiver, payload, answered, mutant=None):
    """What the phone does with an ask arriving: 'card', or why not. A phone
    that already answered it drops it (ASK-ONCE)."""
    if (asker, payload) in answered and mutant != "answer-twice":
        return "answered"
    enrolled, cut = ASK_ASKERS[asker]
    if (not enrolled or cut) and mutant != "outsider-asks":
        return "unknown_asker"
    if receiver not in ask_receivers(asker, mutant):
        return "not_receiver"
    need = ASK_PAYLOADS[payload]
    if need is None:
        return "unsupported"
    if need > 2 and mutant != "phone-signs-phrase-only":
        return "unsupported"
    return "card"


def ask_signed_object(payload, mutant=None):
    """What the chip key signs on accept: exactly the asked object (ASK-BIND)."""
    return payload + "+wider" if mutant == "sign-other-object" else payload


# One ask's life. State: (now, asker_status, phone states, wire, held,
# published, signatures, picker).
#   asker_status: open | withdrawn | declined | expired | published
#   phones: per receiver (status, card); status none | card | accepted | declined
#   wire: answers sent but not yet held by the asker: (receiver, kind, object)
#   held: answers the asker holds; published: objects it published
#   signs: (receiver, object, shown card, number right) for every signature
#   answers: per receiver, how many answers it made
#   picker: whether the asker offered other ways
def ask_life(asker, payload, words, honest, mutant=None):
    receivers = ask_receivers(asker, mutant)
    if not ask_routes(payload, mutant) and honest:
        return 0, None
    targets = ASK_DEVICES if not honest else receivers
    truth = ask_card(payload, asker, None)
    start = (0, "open", tuple((r, "none", None) for r in ASK_DEVICES), frozenset(), frozenset(),
             frozenset(), frozenset(), tuple((r, 0) for r in ASK_DEVICES), False)
    seen, stack = {start}, [start]
    while stack:
        st = stack.pop()
        now, status, phones, wire, held, published, signs, answers, picker = st
        ph = dict((r, (s_, c)) for r, s_, c in phones)
        ans = dict(answers)
        succ = []

        def mk(**kw):
            v = dict(now=now, status=status, phones=phones, wire=wire, held=held, published=published,
                     signs=signs, answers=answers, picker=picker)
            v.update(kw)
            return (v["now"], v["status"], v["phones"], v["wire"], v["held"], v["published"], v["signs"],
                    v["answers"], v["picker"])

        def set_phone(r, s_, c):
            return tuple((x, s_, c) if x == r else (x, a, b) for x, a, b in phones)

        # the clock: past the TTL the asker's open ask expires and it offers
        # other ways; the phone's card closes (from its own receipt)
        if now < ASK_TTL_TICKS + 1:
            n_status, n_picker = status, picker
            if now + 1 >= ASK_TTL_TICKS and status == "open":
                n_status = "declined" if mutant == "silence-is-decline" else "expired"
                n_picker = n_status == "expired"
            closed = tuple((r, "none" if s_ == "card" and now + 1 >= ASK_TTL_TICKS else s_, c) for r, s_, c in phones)
            succ.append((("tick",), mk(now=now + 1, status=n_status, picker=n_picker, phones=closed)))
        # Esc: the asker withdraws and offers other ways
        if status == "open":
            succ.append((("withdraw",), mk(status="withdrawn", picker=True)))
        # the ask arrives at a device (gossip or link, any number of times)
        if now < ASK_TTL_TICKS:
            for r in targets:
                done = frozenset((asker, payload) for _ in [0] if ph[r][0] in ("accepted", "declined"))
                took = ask_phone_takes(asker, r, payload, done, mutant)
                if took == "card":
                    succ.append((("arrive", r), mk(phones=set_phone(r, "card", ask_card(payload, asker, words, mutant)))))
                elif took == "unsupported" and ph[r][0] == "none":
                    sig = ("decline", None)
                    succ.append((("arrive", r), mk(phones=set_phone(r, "declined", None),
                                                    wire=wire | {(r, "decline", None)},
                                                    answers=tuple((x, n + (x == r)) for x, n in answers))))
        # the person on a phone with a card: the right number and the
        # fingerprint, a wrong number, or Decline
        for r in ASK_DEVICES:
            s_, card = ph[r]
            if s_ != "card":
                continue
            counted = tuple((x, n + (x == r)) for x, n in answers)
            obj = ask_signed_object(payload, mutant)
            succ.append((("accept", r), mk(phones=set_phone(r, "accepted", card), wire=wire | {(r, "approve", obj)},
                                           signs=signs | {(r, obj, card, True)}, answers=counted)))
            succ.append((("wrong", r), mk(phones=set_phone(r, "declined", card), wire=wire | {(r, "decline", None)},
                                          answers=counted)))
            succ.append((("decline", r), mk(phones=set_phone(r, "declined", card), wire=wire | {(r, "decline", None)},
                                            answers=counted)))
        # an answer reaches the asker (the link, or gossip for a decline)
        for a in wire:
            n_status, n_picker = status, picker
            if a[1] == "decline" and status == "open":
                n_status = "declined"
                n_picker = mutant == "fallback-after-decline"
            succ.append((("hold", a), mk(wire=wire - {a}, held=held | {a}, status=n_status, picker=n_picker)))
        # the asker publishes an approval it holds: verified (signed by a live
        # receiver, on the exact object) and only while its ask is open
        for a in held:
            r, kind, obj = a
            if kind != "approve":
                continue
            if honest:
                ok = status == "open" or (mutant == "publish-after-decline" and status in ("declined", "withdrawn", "expired"))
                ok = ok and r in receivers and (obj == payload or mutant == "sign-other-object")
            else:
                ok = True  # a compromised asker publishes what it holds
            if ok and (a not in published):
                succ.append((("publish", a), mk(published=published | {a},
                                                status="published" if status == "open" else status)))
        for ev, n in succ:
            err = ask_violation(asker, payload, words, honest, receivers, truth, st, ev, n, mutant)
            if err:
                return len(seen), err
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return len(seen), None


def ask_violation(asker, payload, words, honest, receivers, truth, prev, ev, st, mutant):
    now, status, phones, wire, held, published, signs, answers, picker = st
    for r, obj, card, right in signs:
        # ASK-RANK: never a signature on what only the phrase may sign
        need = ASK_PAYLOADS[payload]
        if need is None or need > 2:
            return f"ASK-RANK violated: {r} signed {payload}, which needs rank {need}"
        # ASK-ROUTE: only a receiver of an ask from an owner-enrolled, uncut device
        enrolled, cut = ASK_ASKERS[asker]
        if not enrolled or cut:
            return f"ASK-ROUTE violated: {r} signed for {asker}, which is not one of the owner's devices"
        if r not in receivers:
            return f"ASK-ROUTE violated: {r} signed though it is not a receiver"
        # ASK-SHOWN: after showing the object's own card and the right number
        if card != truth or not right:
            return f"ASK-SHOWN violated: {r} signed after showing {card}, not {truth}"
        # ASK-BIND: the signature is on the exact object
        if obj != payload:
            return f"ASK-BIND violated: {r} signed {obj}, not the asked {payload}"
    for r, s_, card in phones:
        if s_ == "card":
            enrolled, cut = ASK_ASKERS[asker]
            if not enrolled or cut:
                return f"ASK-ROUTE violated: {r} shows a card for {asker}, not one of the owner's devices"
            if card != truth:
                return f"ASK-SHOWN violated: {r} shows {card}, not {truth}, the object's own card"
    for r, n in answers:
        if n > 1:
            return f"ASK-ONCE violated: {r} answered one ask {n} times"
    for r, kind, obj in published:
        if obj != payload:
            return f"ASK-BIND violated: {obj} was published for an ask of {payload}"
    if honest and ev[0] == "publish":
        p_status = prev[1]
        if p_status != "open":
            return f"ASK-CLOSE violated: published after the ask was {p_status}"
    if status == "declined" and not any(k == "decline" for _, k, _ in held):
        return "ASK-SILENCE violated: the ask counts as declined with no decline held"
    if status == "declined" and picker:
        return "ASK-SILENCE violated: a decline offered a weaker way"
    if status == "expired" and published:
        pass
    return None


def ask_flood(mutant=None):
    """ASK-FLOOD: a phone receiving asks. Per asker, one open (a new one
    replaces the old) and at most 5 shown per window; at most 20 open asks in
    all. `asks` is the arrivals, each (asker, tick)."""
    def phone(asks):
        open_, shown = {}, []
        for asker, t in asks:
            recent = [x for x in shown if x[0] == asker and t - x[1] < ASK_WINDOW_TICKS]
            if len(recent) >= ASK_SHOWN_PER_WINDOW and mutant != "unbounded-asks":
                continue  # collapsed into the one "asked n times" row
            if mutant != "unbounded-asks":
                open_.pop(asker, None)
                if asker not in open_ and len(open_) >= ASK_OPEN_PER_PHONE:
                    continue
            open_.setdefault(asker, []).append(t)
            shown.append((asker, t))
        return open_, shown
    cases = []
    cases.append([("mac", 0)] * 7)
    cases.append([("mac", t) for t in range(6)])
    cases.append([(f"dev{i}", 0) for i in range(25)])
    cases.append([("mac", 0)] * 6 + [("mac", ASK_WINDOW_TICKS)])
    n = 0
    for asks in cases:
        n += 1
        open_, shown = phone(asks)
        if any(len(v) > 1 for v in open_.values()):
            return n, f"ASK-FLOOD violated: an asker has {max(len(v) for v in open_.values())} open asks"
        if len(open_) > ASK_OPEN_PER_PHONE:
            return n, f"ASK-FLOOD violated: {len(open_)} open asks on one phone"
        for asker, t in shown:
            k = sum(1 for a, u in shown if a == asker and t - ASK_WINDOW_TICKS < u <= t)
            if k > ASK_SHOWN_PER_WINDOW:
                return n, f"ASK-FLOOD violated: {asker} shown {k} times in one window"
        # the flood is bounded, not deaf: a new window shows again
        if asks == [("mac", 0)] * 6 + [("mac", ASK_WINDOW_TICKS)] and shown[-1] != ("mac", ASK_WINDOW_TICKS):
            return n, "ASK-FLOOD violated: an ask in a new window was not shown"
    return n, None


def ask_route_cases(mutant=None):
    """ASK-ROUTE and ASK-RANK, as tables."""
    n = 0
    for asker, (enrolled, cut) in ASK_ASKERS.items():
        n += 1
        got = ask_receivers(asker, mutant)
        if (not enrolled or cut) and got:
            return n, f"ASK-ROUTE violated: {asker}, not one of the owner's uncut devices, asks {got}"
        for rank, holder, live in ASK_KEYS.values():
            if holder in got and (rank != 2 or not live):
                return n, f"ASK-ROUTE violated: {holder} receives with a rank {rank} key (live {live})"
        if enrolled and not cut and got != ("phone", "tablet"):
            return n, f"ASK-ROUTE violated: {asker}'s ask goes to {got}, not the owner's phones"
    for payload, need in ASK_PAYLOADS.items():
        n += 1
        if ask_routes(payload, mutant) != (need is not None and need <= 2):
            return n, f"ASK-RANK violated: {payload} (rank {need}) routes {ask_routes(payload, mutant)}"
    return n, None


ASK_SETUPS = tuple((asker, payload, words, honest)
                   for asker in ASK_ASKERS
                   for payload in ASK_PAYLOADS
                   for words, honest in ((None, True), ("Ana's phone", False))
                   if honest or asker in ("mac", "lost_mac", "ana_laptop"))


def ask_check(mutant=None):
    """ASK-*: the routing tables, the flood bound, then every ask's life."""
    n = 0
    k, err = ask_route_cases(mutant)
    n += k
    if err:
        return n, err
    k, err = ask_flood(mutant)
    n += k
    if err:
        return n, err
    for asker, payload, words, honest in ASK_SETUPS:
        w = ASK_NAMES[asker] if honest else words
        k, err = ask_life(asker, payload, w, honest, mutant)
        n += k
        if err:
            return n, err
    return n, None


ASK_MUTANTS = [
    ("run-for-another", "ASK-RANK", "a device asks the phone to approve another device's run"),
    ("sign-other-object", "ASK-BIND", "the phone signs an object other than the asked one"),
    ("card-from-ask-text", "ASK-SHOWN", "the card shows the asker's words, not the object's own card"),
    ("phone-signs-phrase-only", "ASK-RANK", "a phrase-only object routes to the phone and is signed"),
    ("outsider-asks", "ASK-ROUTE", "a device that is not one of the owner's uncut devices asks"),
    ("rank1-receives", "ASK-ROUTE", "a rank-1 key's device receives asks"),
    ("publish-after-decline", "ASK-CLOSE", "the asker publishes an approval after a decline, withdraw or expiry"),
    ("silence-is-decline", "ASK-SILENCE", "an unanswered ask counts as declined"),
    ("fallback-after-decline", "ASK-SILENCE", "a decline offers a weaker way"),
    ("answer-twice", "ASK-ONCE", "a phone answers the same ask again when it arrives again"),
    ("unbounded-asks", "ASK-FLOOD", "asks are shown without the per-asker and per-phone bounds"),
]


# The codec's row sets: a plain asker, each single credential, and two sets
# with both a primary key and a passkey at hand, so the signing order and a
# passkey on a device that is not the asker's own primary are replayed.
REQ_ROUTE_CREDS = (frozenset(), frozenset({("person_a", "passkey")}), frozenset({("person_a", "primary")}),
                   frozenset({("person_b", "passkey")}), frozenset({("person_b", "primary")}),
                   frozenset({("person_a", "primary"), ("person_a", "passkey")}),
                   frozenset({("person_a", "passkey"), ("person_b", "passkey")}))


def request_route_text():
    """A standalone routing table for the future Rust implementation's replay."""
    rows = []
    for creds, asker, target, headless, lock, verb in route_cases():
        if creds not in REQ_ROUTE_CREDS:
            continue
        got = route(creds, asker, target, REQ_PERSON[target], headless, lock, verb)
        rows.append({"at_hand": sorted(list(c) for c in creds), "asker": asker, "target": target,
                     "target_owner": REQ_PERSON[target], "headless": headless, "lockdown": lock, "verb": verb,
                     "route": list(got)})
    return json.dumps(rows, indent=2, sort_keys=True) + "\n"


# --- history: a per-device hash chain -------------------------------------------------
# Device T appends entries; peers hold the latest head (length, hash) they saw.
# A thief with shell on T rewrites or truncates T's history. Any peer whose
# head is not a prefix of T's current chain detects it.

def chain(entries):
    h, heads = "0", []
    for x in entries:
        h = H([h, x])
        heads.append(h)
    return heads


def history_check(mutant=None):
    base = ["a", "b", "c", "d"]
    for seen_len in range(1, 5):
        peer_head = (seen_len, chain(base)[seen_len - 1])
        for cut in range(0, 4):
            for rewrite in (None, "x"):
                forged = base[:cut] + ([rewrite] if rewrite else [])
                if forged == base[:len(forged)] and len(forged) >= seen_len:
                    continue                       # an honest extension or no change
                heads = chain(forged)
                if mutant == "length-only":
                    detected = len(forged) < peer_head[0]
                else:
                    detected = len(heads) < peer_head[0] or heads[peer_head[0] - 1] != peer_head[1]
                tampered_below = forged[:seen_len] != base[:seen_len]
                if tampered_below and not detected:
                    return "HISTORY violated: a rewrite below a peer's head went unnoticed"
    return None


# --- naming batch items ----------------------------------------------------------------
# A revoke names a grant and an unfreeze names a freeze by hash. Every confirmation
# through the pending queue signs a batch, so each item of a batch has a name of its
# own: the hash it would have signed alone by the BATCH's signer. Then naming an item
# acts exactly as naming the same object signed on its own, and a name means one
# signed value. The signer rules of revoke and unfreeze are unchanged (the engine's).

def obj_name(o):
    return H(["obj", list(o)])


def object_names(objs, mutant=None):
    """name -> the set of signed values (kind..., signer) it can resolve to."""
    out = {}
    for o in objs:
        if o[0] != "batch":
            out.setdefault(obj_name(o), set()).add(o)
            continue
        _, items, _digest, s = o
        if mutant == "item-name-ignored":
            continue
        for it in items:
            value = it[:-1] + (s,)
            if mutant == "item-name-unsigned":
                n = obj_name(it[:-1])
            elif mutant == "item-name-queuer":
                n = obj_name(it)                 # it[-1] is the device that queued it
            else:
                n = obj_name(value)
            out.setdefault(n, set()).add(value)
    if mutant == "item-name-unsigned":
        for o in objs:
            if o[0] != "batch":
                out.setdefault(obj_name(o[:-1]), set()).add(o)
    return out


def resolve(objs, name, mutant=None):
    vals = object_names(objs, mutant).get(name, set())
    return next(iter(vals)) if len(vals) == 1 else None


def item_names_check(mutant=None):
    objs, local = genesis()
    objs = objs + [("cred_add", "okmac", 1, "phrase")]     # the Mac also holds a rank-1 owner-device key
    shell = ("grant", ("device", "mac"), "files", ("device", "dvps"), FOREVER)
    frz = ("freeze", "phone")
    batch_pk2 = ("batch", (shell + ("pop",), ("tag", "x1", "ci", "n9", "pop")), None, "pk2")
    batch_pk2 = batch_pk2[:2] + (H(batch_pk2[1]),) + batch_pk2[3:]
    batch_r1 = ("batch", (frz + ("mac",),), None, "okmac")
    batch_r1 = batch_r1[:2] + (H(batch_r1[1]),) + batch_r1[3:]
    # the same grant body signed on its own by the target device, and queued by it
    standalone = shell + ("dvps",)
    held = objs + [batch_pk2, batch_r1, standalone]
    n = 0
    names = object_names(held, mutant)
    for name, vals in names.items():
        n += 1
        if len(vals) > 1:
            return n, "ITEMNAME violated: one name resolves to two signed values"
    for value in (shell + ("pk2",), frz + ("okmac",), standalone):
        n += 1
        got = resolve(held, obj_name(value), mutant)
        if got != value:
            return n, f"ITEMNAME violated: {value[0]} signed by {value[-1]} is not found by its name"
    # a revoke naming the batch item ends that grant, as on a standalone grant
    e0 = Engine(held, local, 0)
    g = resolve(held, obj_name(shell + ("pk2",)), mutant)
    if g is not None:
        e1 = Engine(held + [("revoke", g, "pk2")], local, 0)
        if g not in e1.revoked:
            return n, "ITEMNAME violated: a revoke naming a batch item does not end it"
    elif e0.decide("dvps", "mac", "files")[0]:
        return n, "ITEMNAME violated: a grant confirmed in a batch cannot be revoked"
    # an unfreeze naming the batch item lifts the rank-1 freeze it names
    f = resolve(held, obj_name(frz + ("okmac",)), mutant)
    if "phone" not in e0.frozen:
        return n, "ITEMNAME violated: the batched freeze did not cut"
    if f is None or "phone" in Engine(held + [("unfreeze", f, "pk2")], local, 0).frozen:
        return n, "ITEMNAME violated: a freeze confirmed in a batch cannot be unfrozen"
    return n, None


ITEMNAME_MUTANTS = [
    ("item-name-ignored", "batch items have no names: only objects signed on their own resolve"),
    ("item-name-unsigned", "an item is named without its signer, so another signer's object shares the name"),
    ("item-name-queuer", "an item is named with the device that queued it, not the batch's signer"),
]


# --- the history view: what counts locally ----------------------------------------------
# Before a device shows another device's history, it verifies it locally (section 6,
# section 13 "studio's history shows 10:02-10:20"). The held entries are walked from the
# lowest sequence number by `prev`: a gap ends the walk; a fork (two entries at one
# sequence number) or an entry that does not name its predecessor is a rewrite. The head
# this device held from an earlier exchange must lie on the walk, else it is a rewrite
# (another hash at that length) or a truncation (the walk is shorter, or starts above it).
#
# A gap ABOVE the held head is not a rewrite: a restart re-gossips a history, and a newer
# entry can arrive before its predecessor. It is an incomplete view: nothing is judged
# beyond the gap and the held head does not advance. A gap at or below the held
# head, a fork, or a mismatch at the held head is still an alert. On any alert NO entry
# counts: the owner decides, nothing is shown as fact. An alert is evidence and can
# expire: a later view that verifies the chain over its entry withdraws it.
#
# Entries are (seq, prev, h); h = H([prev, content]). Ground truth: an honest chain of
# HIST_N entries; the store holds any subset of it plus at most one forged entry.

HIST_N = 4
HIST_ZERO = "0"


def history_view(entries, held, mutant=None):
    """(counted entries in order, alert) for `entries` against the held head (len, h) or None."""
    if not entries:
        if held and held[0] > 0:
            return [], ("truncated", held[0] - 1)
        return [], None
    start = min(e[0] for e in entries)
    k = held[0] if held else 0            # one past the held head's sequence number
    walk, prev, seq, alert = [], None, start, None
    while True:
        at = [e for e in entries if e[0] == seq]
        if not at:
            break
        if len(at) > 1 and mutant != "fork-first":
            alert = ("rewritten", seq)
            break
        e = sorted(at)[0]
        linked = e[1] == HIST_ZERO if seq == 0 else (prev is None or e[1] == prev)
        if not linked and mutant != "no-link":
            # A gap: at or below the held head it is a rewrite; above it the
            # entry may simply have arrived before its predecessor.
            if seq < k:
                alert = ("rewritten", seq)
            break
        walk.append(e)
        prev, seq = e[2], seq + 1
    if alert is None and mutant != "fork-first":
        off = sorted(e for e in entries if e not in walk)
        dup = sorted({e[0] for e in entries if sum(1 for x in entries if x[0] == e[0]) > 1})
        if mutant == "gap-alert" and off:
            alert = ("rewritten", off[0][0])
        elif dup:
            # A fork is positive evidence at any sequence number, even past a gap.
            alert = ("rewritten", dup[0])
        elif off and off[0][0] < k:
            alert = ("rewritten", off[0][0])
        # else: an entry above the held head beyond a gap: incomplete, not judged
    if alert is None and held and held[0] > 0 and mutant != "skip-held":
        idx = held[0] - 1 - start
        if idx < 0 or idx >= len(walk):
            alert = ("truncated", held[0] - 1)
        elif walk[idx][2] != held[1] and mutant != "rewrite-silent":
            alert = ("rewritten", held[0] - 1)
    return ([] if alert else walk), alert


def history_audit(entries, held, earlier=None, mutant=None):
    """(alert, head) after this view. A gap above the held head is Incomplete:
    Unchanged, with no held-head advance, matching the Rust audit's Incomplete
    rule. A view that covers every stored entry advances to its tip. An
    `earlier` alert is withdrawn when the chain now verifies over its entry
    under a held head (a transient gap), and kept otherwise."""
    counted, alert = history_view(entries, held, mutant)
    if alert:
        return alert, held
    head = held
    complete = len(counted) == len(entries)
    if (complete and mutant != "no-advance") or mutant == "gap-advance":
        tip = counted[-1] if counted else None
        if tip and (not held or tip[0] + 1 > held[0]):
            head = (tip[0] + 1, tip[2])
    if earlier and head and earlier[1] < head[0] and any(e[0] == earlier[1] for e in counted):
        earlier = None
    return earlier, head


def history_cases():
    """Every store a thief on T can leave: each subset of the honest chain, plus at most
    one forged entry (at each sequence number, linked or not), against each held head."""
    honest, prev = [], HIST_ZERO
    for i in range(HIST_N):
        h = H([prev, f"e{i}"])
        honest.append((i, prev, h))
        prev = h
    forged = [None]
    for s in range(HIST_N + 1):
        good_prev = honest[s - 1][2] if s > 0 else HIST_ZERO
        for p in (good_prev, "g"):
            forged.append((s, p, H([p, f"x{s}"])))
    for mask in range(1 << HIST_N):
        kept = [honest[i] for i in range(HIST_N) if mask >> i & 1]
        for f in forged:
            entries = kept + ([f] if f else [])
            for k in range(HIST_N + 1):
                held = (k, honest[k - 1][2]) if k else None
                yield honest, entries, held


def history_view_check(mutant=None, collect=None):
    n = 0
    for honest, entries, held in history_cases():
        n += 1
        counted, alert = history_view(entries, held, mutant)
        if collect is not None:
            collect.append({"entries": [list(e) for e in sorted(entries)], "held": list(held) if held else None,
                            "counted": len(counted), "counted_entries": [[e[0], e[2]] for e in counted],
                            "alert": list(alert) if alert else None})
        k = held[0] if held else 0
        # every counted entry links to the one before it, from sequence 0 or the lowest held
        for a, b in zip(counted, counted[1:]):
            if b[1] != a[2] or b[0] != a[0] + 1:
                return n, "HISTVIEW violated: an entry that does not name its predecessor counts"
        if counted and counted[0][0] == 0 and counted[0][1] != HIST_ZERO:
            return n, "HISTVIEW violated: a first entry that names no genesis counts"
        # below the held head, what counts is exactly the honest chain
        if any(e[0] < k and e != honest[e[0]] for e in counted):
            return n, "HISTVIEW violated: a rewrite below the held head counts without an alert"
        if alert is None and any(e not in honest and e[0] < k for e in entries):
            return n, "HISTVIEW violated: an entry rewritten below the held head raised no alert"
        if alert is None and len({e[0] for e in entries}) < len(entries):
            return n, "HISTVIEW violated: two entries at one sequence number raised no alert"
        # a gap above the held head is incomplete, not a rewrite: the chain at
        # and below the held head is honest and fork-free, so nothing alerts
        below = sorted(e for e in entries if e[0] < k)
        if k and alert and below == honest[:k] and len({e[0] for e in entries}) == len(entries):
            return n, "HISTVIEW violated: a gap above the held head was reported as a rewrite"
        if alert is None and k and not counted:
            return n, "HISTVIEW violated: a held head vanished without an alert"
        # no false alarm: an honest store holding the chain from 0 through the held head
        is_prefix = entries == honest[:len(entries)]
        if is_prefix and len(entries) >= k and (alert or counted != entries):
            return n, "HISTVIEW violated: an honest chain raised an alert or was not shown"
        if not is_prefix and alert is None and counted == honest[:len(counted)] and len(counted) == len(entries) \
                and len(entries) < k:
            return n, "HISTVIEW violated: a truncation below the held head went unnoticed"
    return n, None


def history_audit_check(mutant=None):
    """Incomplete is Unchanged: a gap above the held head raises no alert and does not
    move the held head. A view that covers every stored entry advances to its tip, and
    an earlier alert is withdrawn exactly when the chain now verifies over its entry."""
    n = 0
    for _, entries, held in history_cases():
        n += 1
        counted, alert = history_view(entries, held, mutant)
        got_alert, head = history_audit(entries, held, mutant=mutant)
        if got_alert != alert:
            return n, "HISTAUDIT violated: the audit and the view disagree on the alert"
        if alert:
            if head != held:
                return n, "HISTAUDIT violated: an alert moved the held head"
            continue
        incomplete = len(counted) != len(entries)
        if incomplete and head != held:
            return n, "HISTAUDIT violated: an incomplete view advanced the held head"
        if not incomplete and counted:
            tip = counted[-1]
            want = (tip[0] + 1, tip[2])
            if (not held or want[0] > held[0]) and head != want:
                return n, "HISTAUDIT violated: a complete verified view did not advance the held head"
        if head != held:
            if not counted:
                return n, "HISTAUDIT violated: an empty verified prefix advanced the head"
            tip = counted[-1]
            if head != (tip[0] + 1, tip[2]):
                return n, "HISTAUDIT violated: the head is not the tip of the verified prefix"
        for s in range(HIST_N + 1):
            kept, head = history_audit(entries, held, earlier=("rewritten", s), mutant=mutant)
            verified = bool(head) and s < head[0] and any(e[0] == s for e in counted)
            if verified and kept is not None:
                return n, "HISTAUDIT violated: an alert the held head verifies was kept"
            if not verified and kept is None:
                return n, "HISTAUDIT violated: an alert was withdrawn without a held head verifying it"
    return n, None


HISTAUDIT_MUTANTS = [
    ("gap-advance", "an incomplete view advances the held head to the prefix tip"),
    ("no-advance", "a complete view does not advance the held head to the verified tip"),
]


HISTVIEW_MUTANTS = [
    ("no-link", "an entry counts by its sequence number without naming its predecessor"),
    ("fork-first", "of two entries at one sequence number the first counts, and entries off the walk are ignored"),
    ("skip-held", "the held head is not checked against the walk"),
    ("gap-alert", "an entry beyond a gap is a rewrite even when the gap is above the held head"),
    ("rewrite-silent", "the held head's hash is not checked, so a rewrite below it raises no alert"),
]

HISTORY_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history_vectors.json")


def history_vectors_text():
    rows = []
    history_view_check(collect=rows)
    body = ",\n".join("  " + json.dumps(r) for r in rows)
    return ('{"generator": "proofs/access_model.py --history-vectors", "zero": "%s",\n'
            '"note": "hashes are the model\'s H strings; replay maps each through SHA-256 to 32 bytes, zero to 32 zero bytes",\n'
            '"cases": [\n%s\n]}\n') % (HIST_ZERO, body)


# --- the inbound filter (stateful) -----------------------------------------------------
# A packet arrives at `me` from link peer P: (src, dst, sport, dport, icmp),
# where `icmp` is None or the header embedded in an ICMP/ICMPv6 error
# (fragmentation needed / packet too big, unreachable).
#   - src is P's overlay address (v4 or v6): a new packet. dst one of our
#     interface addresses (any family): the engine's connect decision for
#     dport. dst elsewhere: only under P's route grant on us, never to an
#     unroutable address (overlay, loopback, link-local, multicast, broadcast,
#     our own addresses).
#   - src is anything else: only the return of a flow we opened through P, or
#     an ICMP error whose embedded header is a flow we opened through P.

PORT_NAME = {8096: "jellyfin", 8080: "web", 3000: "dev", 22: "ssh"}
# Ports pop relays from its overlay address to a local target (`expose`). The
# relay hands the connection to localhost, so it is the same question as a
# packet to pop's loopback: 9000 relays to a port pop never published, 8096 to
# the published jellyfin.
RELAYED = {"pop": {9000, 8096}}


def own_ask(dst, dport, me="pop"):
    """The connect asked for a packet to one of our own addresses: a port on
    our loopback reaches only a listener bound to localhost (rule 6), and so
    does a port our overlay address relays there."""
    if any(in_prefix(dst, n) for n in ("127.0.0.0/8", "::1/128")):
        return ("lo", dport)
    if dport in RELAYED.get(me, ()) and any(in_prefix(dst, n) for n in OVERLAYS):
        return ("lo", dport)
    return PORT_NAME.get(dport, dport)


def peer_src(peer, src):
    return src in (ADDR[peer], ADDR6[peer])


def packet_filter(eng, me, peer, src, dst, sport, dport, conntrack, icmp=None, mutant=None):
    ours = (ADDR[me], ADDR6[me]) if mutant == "filter-route-own" else IFACE_ADDRS.get(me, (ADDR[me],))
    if not peer_src(peer, src) and mutant != "filter-no-src":
        if mutant == "filter-no-conntrack" and dst in ours:
            return True
        if icmp is not None:
            # related: the error must carry the header of a flow we opened via P
            return (peer,) + icmp in conntrack or mutant == "filter-icmp-any"
        return (peer, src, sport, dst, dport) in conntrack
    if dst in ours:
        # A packet to our loopback reaches only a listener bound to localhost:
        # never by the LAN rule (rule 6), only a published service by grant.
        # A port our overlay address relays to localhost is the same question.
        if mutant == "filter-relay-lan" and dport in RELAYED.get(me, ()):
            return eng.decide(me, peer, "connect", PORT_NAME.get(dport, dport))[0]
        return eng.decide(me, peer, "connect", own_ask(dst, dport, me))[0]
    if any(in_prefix(dst, n) for n in OVERLAYS) and mutant != "filter-no-dst":
        return False
    return eng.decide(me, peer, "route", dst)[0] or mutant == "filter-no-dst"


FILTER_DSTS = ("100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9",
               "203.0.113.7", "100.64.0.3", "fd7a:115c:a1e0::5", "192.168.1.5", "8.8.8.8", "2001:db8::1",
               "169.254.1.1", "224.0.0.251", "255.255.255.255", "192.168.1.255", "ff02::1", "fe80::1")
FLOW = ("8.8.8.8", 443, "100.64.0.2", 50000)            # pop opened this through dvps (its exit node)


def filter_cases():
    """Every packet case the filter is checked on (also dumped as vectors)."""
    out = []
    for explicit in (False, True):
        for paired in (False, True):
            for peer in ("phone", "dvps", "ana", "bob", "eve"):
                srcs = (ADDR[peer], ADDR6[peer], ADDR["mac"], "8.8.8.8", "10.9.9.9", "192.168.1.5")
                for src in srcs:
                    for dst in FILTER_DSTS:
                        for sport, dport in ((443, 50000), (40000, 8096), (40000, 22), (40000, 9000)):
                            out.append((explicit, paired, peer, src, dst, sport, dport, None))
                # ICMP errors: one embedding our flow, one embedding a flow we never opened
                for src in ("10.9.9.9", "8.8.8.8"):
                    for emb in (FLOW, ("1.2.3.4", 443, "100.64.0.2", 50001)):
                        out.append((explicit, paired, peer, src, "100.64.0.2", 0, 0, emb))
    return out


def filter_state(explicit, paired):
    objs, local = genesis()
    p = ("pair", "pop", "ana", FOREVER, None, "pop")
    o = list(objs) + ([p] if paired else [])
    o.append(("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, p, "pop"))
    o.append(("grant", ("dev", "ana"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, p, "pop"))   # outsiders route nothing
    o.append(("grant", ("dev", "phone"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop"))
    o.append(("grant", ("dev", "phone"), "route:::/0", ("dev", "pop"), FOREVER, "pop"))
    o.append(("grant", ("dev", "dvps"), "route:0.0.0.0/0", ("dev", "pop"), FOREVER, "pop"))
    loc = {d: dict(x) for d, x in local.items()}
    loc["pop"]["explicit_only"] = explicit
    loc["pop"]["last_heard"] = 30
    return o, loc


def filter_check(mutant=None, collect=None):
    global MUTANT
    try:
        return _filter_check(mutant, collect)
    finally:
        MUTANT = None


def _filter_check(mutant=None, collect=None):
    global MUTANT
    conntrack = {("dvps",) + FLOW}
    engines = {}
    n = 0
    for case in filter_cases():
        explicit, paired, peer, src, dst, sport, dport, icmp = case
        key = (explicit, paired)
        if key not in engines:
            o, loc = filter_state(explicit, paired)
            MUTANT = "route-own-and-overlay" if mutant == "filter-route-own" else None
            engines[key] = (Engine(o, loc, 30), o)
        eng, o = engines[key]
        n += 1
        got = packet_filter(eng, "pop", peer, src, dst, sport, dport, conntrack, icmp, mutant)
        if collect is not None:
            collect.append([list(case), got])
        tracked = (peer, src, sport, dst, dport) in conntrack or (icmp is not None and (peer,) + icmp in conntrack)
        if not got:
            if tracked:
                return n, "FILTER violated: the return of our own flow (or its ICMP error) was dropped"
            if peer_src(peer, src) and dst in IFACE_ADDRS["pop"] and \
                    eng.decide("pop", peer, "connect", own_ask(dst, dport))[0]:
                return n, "FILTER violated: allowed traffic was dropped"
            continue
        if not peer_src(peer, src):
            if not tracked:
                return n, f"FILTER violated: {peer} passed a foreign source {src} that is no flow of ours"
            continue
        if dst in IFACE_ADDRS["pop"]:
            if not eng.decide("pop", peer, "connect", own_ask(dst, dport))[0]:
                return n, f"FILTER violated: {peer} reached pop's own address {dst} on port {dport}"
            continue
        # routed: never special addresses, never for outsiders, only under a grant
        special = ("100.64.0.0/10", "fd7a:115c:a1e0::/48", "127.0.0.0/8", "::1/128", "169.254.0.0/16",
                   "fe80::/10", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32", "192.168.1.255/32")
        if any(in_prefix(dst, x) for x in special):
            return n, f"FILTER violated: {peer} reached {dst}, an address that is never routed"
        if peer in OUTSIDE:
            return n, f"FILTER violated: outsider {peer} routed through pop"
        if not any(g[0] == "grant" and g[1] == ("dev", peer) and g[2].startswith("route:")
                   and in_prefix(dst, g[2][6:]) and g[-1] == "pop" for g in o):
            return n, f"FILTER violated: {peer} routed to {dst} with no route grant"
    return n, None


# --- mutants and main ------------------------------------------------------------------------

ENGINE_MUTANTS = [
    ("chain-allowed", "NOCHAIN|INTRO", "another of my devices' introduction lets an outsider reach this one"),
    ("no-cascade", "CASCADE|KEYJOIN", "an introduction or enrolment outlives its end"),
    ("grant-any-intro", "INTRO", "a grant counts under any introduction of its subject, so pairing again revives it"),
    ("intro-shell-only", "INTRO", "a shell grant counts under any introduction of its subject (other verbs are right)"),
    ("repair-keeps-old", "INTRO", "pairing again keeps what the earlier live pairing granted"),
    ("approve-longest-pair", "INTRO", "an approval after pairing again rests on the older, longer pairing"),
    ("rules-beat-never", "NEVER", "a rule overrides a device's never switch"),
    ("remote-never-ignored", "NEVER", "a never set with owner proof is ignored"),
    ("no-exception", "LIVE", "a live allowance is not honoured"),
    ("owner-shell-open", "GRANT", "an owner device opens a shell with no grant"),
    ("owner-devices-open", "EXPOSE", "owner devices expose every listening port to the mesh"),
    ("key-lan", "EXPOSE", "key-joined devices reach every listening port like owner-enrolled ones"),
    ("freeze-partial", "FREEZE", "a freeze stops the device but not what its keys sign"),
    ("adder-not-followed", "FREEZE", "a key added by a frozen device's key keeps signing"),
    ("grant-other-side", "GRANT", "a device grants on another device"),
    ("local-only-ignored", "GRANT", "owner proof decides for a device that takes only local decisions"),
    # pairing again revokes the earlier pair's grants, so the fixed INTRO
    # case (repair-live) sees an ignored revoke first
    ("revoke-ignored", "REVOKE|INTRO", "a revoked grant still counts"),
    ("route-own-and-overlay", "FILTER", "a route grant covers an own, overlay or special address"),
    ("rank1-removes", "ESCALATE", "a rank-1 key removes a credential"),
    ("ephemeral-forever", "KEYJOIN", "an ephemeral enrolment outlives the device's departure"),
    ("self-left-ignored", "KEYJOIN", "a device that left keeps its key membership in its own view"),
    ("key-in-everyone", "EXPOSE|KEYJOIN", "a key-joined device joins the owner-enrolled Everyone of the LAN and own-mesh rules"),
    ("unvalidated-key", "KEYJOIN", "a redemption without the key's secret admits a device"),
    # a cut recorder's redemption counting is also what FREEZE's strip check sees
    ("any-recorder", "KEYJOIN|FREEZE", "a redemption recorded by any device counts"),
    ("key-no-expiry", "KEYJOIN", "a key redeemed after expiry or revocation still admits"),
    ("grant-until-raw", "GRANTUNTIL", "the end handed out is a grant's own, not its cascade's"),
    ("grant-until-no-exception", "GRANTUNTIL", "an allow by exception names no end"),
    ("ended-revoked", "ENDED", "a revoked grant reads as one that ended"),
    ("ended-any-refusal", "ENDED", "a refusal for another reason (freeze, never) reads as an end"),
    ("route-prefix-overlap", "ROUTEPREFIX", "a route grant that only overlaps an advertised prefix installs it"),
    ("lan-covers-loopback", "LOOPBACK", "a member reaches a listener bound only to another host's loopback by the LAN rule"),
    ("loopback-without-shell-or-grant", "LOOPBACK", "a loopback port opens without a granted published service or shell"),
    ("grant-without-publish", "LOOPBACK", "a connect grant alone, with nothing published, opens a loopback port"),
]
LOCKDOWN_MUTANTS = [
    ("lockdown-skips-connect", "lockdown leaves port forwards and published services open"),
    ("lockdown-skips-route", "lockdown leaves routing through the device open"),
    ("lockdown-skips-folders", "lockdown leaves folders open"),
    ("lockdown-exception-wins", "an allowance signed elsewhere wins over lockdown"),
    ("lockdown-remote-unlock", "a grant signed elsewhere with owner proof switches lockdown off"),
    ("lockdown-blocks-files", "lockdown refuses files too"),
    ("lockdown-blocks-outbound", "lockdown refuses the locked device's own outbound asks"),
]
ADVERSARIAL_MUTANTS = [
    ("unfreeze-any", "FREEZE", "the thief's owner key lifts the owner's freeze"),
    ("rank-uncapped", "ESCALATE", "a rank-1 device key adds a rank-2 key"),
    ("freeze-partial", "FREEZE|HELD", "a frozen device's owner key keeps signing"),
    # its declaration counting is also what KEYDECL sees (a server made an owner device)
    ("adder-not-followed", "FREEZE|KEYDECL", "a key the thief added keeps signing after the freeze"),
    ("rank2-removes-phrase", "ESCALATE", "a rank-2 key removes the phrase"),
    ("removed-key-adds", "REMOVED", "a removed key's declarations keep counting, kept or not"),
    ("keep-ignored", "REMOVE", "a removal keeps nothing, whatever it names"),
    ("keep-union", "REMOVED", "one removal's keep suffices, though another removal of the key did not keep it"),
    ("invalid-removal-counts", "ESCALATE|REMOVED", "a removal by a key that may not remove cuts what the key added"),
    ("rank2-removal-survives-phrase-cut", "RECOVER", "a passkey's removal outlives the phrase's removal of the passkey"),
    ("rank2-removes-rank2", "ESCALATE", "a rank-2 key removes another rank-2 key"),
    ("rank2-freeze-final", "FREEZE", "a rank-2 freeze or removal outlives the rank-3 cut of its key"),
    ("rank-order", "ESCALATE|FREEZE", "rank-2 keys are evaluated before the rank-3 cuts"),
    ("device-key-rank2", "KIND", "an owner-device key ranks 2"),
    ("redeclare-holder-trusted", "ESCALATE|HELD|FREEZE|KIND", "the latest declaration of a key decides where it is held"),
    ("redeclare-kind-trusted", "KIND|ESCALATE", "any live declaration of a key may raise its rank"),
    ("foreign-redeclare-poisons", "ESCALATE", "another key's declaration about a key pinned by the phrase poisons it"),
    ("first-by-hash-wins", "ESCALATE|HELD|FREEZE", "of differing declarations, the one with the smallest hash decides"),
    ("dead-declaration-makes-owner-device", "KEYDECL", "a declaration by a cut key still makes its device an owner device"),
    ("foreign-only-live", "KEYDECL", "a key only other keys declared counts, though it never declared itself"),
    ("self-decl-overrides-admitter", "KEYDECL|HELD", "a key's own declaration decides its holder though no live admitter agrees"),
    ("held-passkey-survives-device-cut", "HELD", "a passkey held on a device still signs after the device is cut"),
    ("unheld-passkey-bound-to-signer", "ROAM|ESCALATE", "a passkey held on no device ends when the device it was used from is cut"),
    ("roaming-ends-with-any-cut", "ROAM", "a passkey held on no device stops signing while any device is cut"),
]
ALLOWANCE_MUTANTS = [
    ("allowance-by-rank1", "a rank-1 owner-device key opens an allowance"),
    ("allowance-survives-revoke", "a revoked allowance still opens"),
    ("allowance-wrong-subject", "an allowance opens for a device it does not name"),
    ("allowance-to-key-joined-or-outsider", "an allowance opens for a key-joined device or an outsider"),
    ("allowance-survives-subject-freeze", "an allowance opens for a frozen subject"),
    ("allowance-survives-signer-cut", "an allowance outlives the rank-3 cut of the key that signed it"),
]
AUTHKEY_MUTANTS = [
    ("uses-by-name", "a use count settled by name order instead of recorder time"),
    ("any-recorder", "a device that is not owner-enrolled records a redemption"),
    ("unvalidated-key", "a redemption without the key's secret counts"),
]
# Each departure mutant, the invariant it must fail, and the check that
# reaches it (the engine's under MUTANT, the member's and the floor's by
# argument).
DEPARTURE_MUTANTS = [
    ("self-left-counts", "NO-SELF-EVICT", "a member's departure record ends a device in its own view"),
    ("left-ties-seen", "LIVE-LINK", "a record dated the second the judge last heard the device counts"),
    ("future-left", "LIVE-LINK", "a record dated ahead of the judge's clock counts from now"),
    ("any-member-left", "SINGLE-MEMBER", "a record counts at a judge that heard the device within the window"),
    ("refusal-silence", "REFUSAL", "a refused link reads as silence"),
    ("watch-start-once", "SLEEP-SAFE", "the watch starts once, not again on waking or coming back online"),
    ("floor-from-member", "NO-TIME-WARP", "a device's record (a member's or its own) moves the trusted time floor"),
    ("uses-by-recorder-time", "FIRST-SIGHT", "use counts are settled by recorder time, so a later redemption displaces"),
    ("left-ends-key", "NO-COLLATERAL", "a departure record ends every membership by the departed device's key"),
]


def _engine_mutant(fn):
    def run(m):
        global MUTANT
        MUTANT = m
        try:
            return fn()[1]
        finally:
            MUTANT = None
    return run


DEPARTURE_CHECKS = {
    "NO-SELF-EVICT": _engine_mutant(member_lefts_check),
    "LIVE-LINK": _engine_mutant(member_lefts_check),
    "SINGLE-MEMBER": _engine_mutant(member_lefts_check),
    "REFUSAL": lambda m: liveness_check(m)[1],
    "SLEEP-SAFE": lambda m: liveness_check(m)[1],
    "NO-TIME-WARP": lambda m: time_floor_check(m)[1],
    "FIRST-SIGHT": _engine_mutant(first_sight_check),
    "NO-COLLATERAL": _engine_mutant(collateral_check),
}
REQUEST_MUTANTS = [
    ("answer-stale", "an answer to a replaced request applies"),
    ("widen-unseen", "an answer grants more than it showed"),
    ("no-expiry", "requests never expire"),
    ("no-clear", "an answered request keeps showing elsewhere"),
    ("stranger-asks", "an un-introduced party can ask"),
    ("ask-already-allowed", "a request for something already allowed"),
]
# Every request mutant, with the invariant its check must name. The routing
# half (the independent tables, then every route input) catches one set, the
# request's life the other; lock-routes-card, one-touch-any-target,
# lock-blocks-files and answer-after-expiry are in both, so both halves run
# for them.
REQ_ROUTE_MUTANTS = frozenset({
    "lock-routes-card", "one-touch-any-target", "lock-blocks-files", "primary-of-asker",
    "unknown-is-live", "headless-to-person", "primaryless-none", "primary-on-any-device",
    "passkey-primary-only", "phrase-at-hand", "one-click-asked", "one-click-none",
    "usual-missing", "no-end-offered", "today-now", "length-hours-off", "ttl-hours-off",
    "answer-never-accepted", "sign-passkey-first", "sign-fail-grants", "answer-after-expiry",
    "exit-one-touch-primary", "run-one-touch",
})
REQ_LIFE_MUTANTS = frozenset({
    "lock-routes-card", "one-touch-any-target", "lock-blocks-files", "lock-answer-overrides",
    "owner-any-device", "asker-answers", "ask-keeps-clock", "withdraw-ignored", "answer-replay",
    "decline-stays-open", "answer-superseded", "card-widen", "sign-wants-not-pick",
    "grant-ignores-end", "answer-after-expiry", "temp-after-end", "temp-outlives",
    "accept-beats-withdraw", "accept-beats-decline", "router-key-grants", "exit-rank1-grants",
})
REQ_MUTANTS = [
    ("run-one-touch", "REQ-ROUTE", "a run ask is signed at once with a credential at the asker's hand"),
    ("lock-routes-card", "REQ-LOCK", "lockdown routes a forbidden request to a card"),
    ("lock-answer-overrides", "REQ-LOCK", "an answer overrides lockdown"),
    ("lock-blocks-files", "REQ-LOCK", "lockdown refuses files too"),
    ("one-touch-any-target", "REQ-OWNER", "a credential approves another owner's device"),
    ("owner-any-device", "REQ-OWNER", "another person's answer is accepted"),
    ("asker-answers", "REQ-OWNER", "the asker's own answer counts"),
    ("primary-of-asker", "REQ-TARGET-OWNER", "a headless request goes to the asker's primary"),
    ("headless-to-person", "REQ-ROUTE", "a headless target's card goes to its person, not to the primary"),
    ("unknown-is-live", "REQ-ROUTE", "unknown liveness is treated as a live acceptance UI"),
    ("primaryless-none", "REQ-TARGET-OWNER", "an owner with no primary routes to nothing"),
    ("sign-fail-grants", "REQ-ROUTE", "a failed signature grants access"),
    ("sign-passkey-first", "REQ-SIGN", "the one touch signs with a passkey before the primary key"),
    ("primary-on-any-device", "REQ-AT-HAND", "a primary key counts on any device"),
    ("passkey-primary-only", "REQ-AT-HAND", "a passkey counts only on its primary"),
    ("phrase-at-hand", "REQ-AT-HAND", "the phrase counts without a prompt"),
    ("one-click-asked", "REQ-ONE-CLICK", "one click grants a length past 30 days"),
    ("one-click-none", "REQ-ONE-CLICK", "one click on an ask that named no length grants nothing"),
    ("usual-missing", "REQ-LENGTH", "the card omits 7 days"),
    ("no-end-offered", "REQ-LENGTH", "the card offers no end"),
    ("today-now", "REQ-END", "Today ends now, not at local midnight"),
    ("length-hours-off", "REQ-END", "a plain length grants an hour too many"),
    ("ttl-hours-off", "REQ-TTL", "a request's TTL is the other verb's"),
    ("answer-after-expiry", "REQ-EXPIRY", "an answer arrives after the request's TTL"),
    ("ask-keeps-clock", "REQ-EXPIRY", "a new request keeps the request before it as its start"),
    ("withdraw-ignored", "REQ-WITHDRAW", "a withdrawn request can be answered"),
    ("answer-replay", "REQ-ONCE", "an answer can be counted twice"),
    ("decline-stays-open", "REQ-ONCE", "a decline leaves the request open"),
    ("answer-superseded", "REQ-STALE", "a superseded request can be answered"),
    ("card-widen", "REQ-CARD", "an answer widens the shown verbs"),
    ("answer-never-accepted", "REQ-CARD", "no end is accepted though the card never offers it"),
    ("sign-wants-not-pick", "REQ-CARD", "the signed length differs from the selection"),
    ("grant-ignores-end", "REQ-UNTIL", "a counted grant allows its verb after its end"),
    ("temp-after-end", "REQ-TEMP", "an expired temporary guest can be answered"),
    ("temp-outlives", "REQ-TEMP", "a temporary guest's grant outlives its access"),
    ("accept-beats-withdraw", "REQ-PRECEDENCE", "a withdraw leaves the grant an accept made"),
    ("accept-beats-decline", "REQ-PRECEDENCE", "a decline after an accept leaves its grant"),
    ("router-key-grants", "REQ-ROUTER", "the router's own device key approves the use of its network"),
    ("exit-rank1-grants", "REQ-EXIT", "the rank-1 owner key approves an exit ask"),
    ("exit-one-touch-primary", "REQ-EXIT", "the rank-1 primary key is an exit ask's one touch"),
]
FILTER_MUTANTS = [
    ("filter-icmp-any", "any ICMP error passes, not only those embedding our flows"),
    ("filter-no-src", "the inner source is not checked"),
    ("filter-no-conntrack", "any foreign source to our address passes as 'return traffic'"),
    ("filter-no-dst", "packets for other addresses pass without a route grant"),
    ("filter-route-own", "a route grant reaches one of the router's own addresses, bypassing its port rules"),
    ("filter-relay-lan", "a port the overlay address relays to localhost is asked by the LAN rule"),
]
BATCH_MUTANTS = [("batch-partial", "part of a tampered batch applies"),
                 ("batch-allows-cred", "a batch adds a credential")]

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_vectors.json")
REQUEST_ROUTE_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "request_route_vectors.json")


def owner_shell_grant_check():
    """Direct shell decisions, separate from loopback and other vector rows."""
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 5
    grant = ("grant", ("dev", "pop"), "shell", ("dev", "mac"), FOREVER, "mac")
    for label, objects, expected in (
        ("without grant", objs, (False, "OWNERSHELL")),
        ("with grant", objs + [grant], (True, "GRANT")),
    ):
        got = Engine(objects, local, 5).decide("mac", "pop", "shell", None)
        if got != expected:
            return 2, f"OWNERSHELL {label}: got {got}, expected {expected}"
    # A shell grant that reached its own end: the owner device is refused for
    # want of one, and the refusal names when it ended (ENDED), as for any
    # device; revoked, it names nothing.
    lapsed = ("grant", ("dev", "pop"), "shell", ("dev", "mac"), 3, "mac")
    e = Engine(objs + [lapsed], local, 5)
    if e.decide("mac", "pop", "shell", None) != (False, "OWNERSHELL") or e.ended_at("mac", "pop", "shell") != 3:
        return 2, f"ENDED violated: a lapsed shell grant on an owner device reads {e.decide('mac', 'pop', 'shell', None)} ended {e.ended_at('mac', 'pop', 'shell')}"
    # A forward to a loopback port nothing published rode that shell grant: once
    # it lapsed, the refusal is its end, not "not shared".
    lo = ("lo", 9171)
    if e.decide("mac", "pop", "connect", lo) != (False, "OWNERSHELL") or e.ended_at("mac", "pop", "connect", lo) != 3:
        return 2, f"ENDED violated: a loopback connect after its shell grant lapsed reads {e.decide('mac', 'pop', 'connect', lo)} ended {e.ended_at('mac', 'pop', 'connect', lo)}"
    e = Engine(objs + [lapsed, ("revoke", lapsed, "mac")], local, 5)
    if e.ended_at("mac", "pop", "shell") is not None:
        return 2, "ENDED violated: a revoked shell grant on an owner device reads as one that ended"
    if e.decide("mac", "pop", "connect", lo) != (False, "EXPOSE"):
        return 2, f"ENDED violated: a loopback connect whose shell grant was revoked reads {e.decide('mac', 'pop', 'connect', lo)}"
    return 2, None


def lockdown_setup():
    """pop granted dvps everything it can grant, by its own grants, a passkey's
    grant and a passkey's allowance; dvps granted pop a shell and folders."""
    objs, local = genesis("passkeys")
    for d in local:
        local[d]["last_heard"] = 5
    objs += [("grant", ("dev", "dvps"), v, ("dev", "pop"), FOREVER, "pop") for v in ("folders", "shell")]
    objs += [("grant", ("dev", "dvps"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop"),
             ("grant", ("dev", "dvps"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop"),
             ("grant", ("dev", "dvps"), "folders", ("dev", "pop"), FOREVER, "pk1"),
             ("exception", "pop", "dvps", "shell", 9, "pk1"),
             ("grant", ("dev", "pop"), "shell", ("dev", "dvps"), FOREVER, "dvps"),
             ("grant", ("dev", "pop"), "folders", ("dev", "dvps"), FOREVER, "dvps")]
    return objs, local


# Every inbound class lockdown refuses, then the two it leaves alone: files to
# the locked device, and the locked device's own outbound asks.
LOCKDOWN_INBOUND = [("pop", "dvps", "folders", None), ("pop", "dvps", "shell", None),
                    ("pop", "dvps", "connect", "jellyfin"), ("pop", "dvps", "connect", 22),
                    ("pop", "dvps", "connect", ("lo", 8096)), ("pop", "dvps", "route", "192.168.1.5")]
LOCKDOWN_UNTOUCHED = [("pop", "dvps", "files", None), ("dvps", "pop", "shell", None),
                      ("dvps", "pop", "folders", None), ("dvps", "pop", "files", None)]


def lockdown_check():
    """LOCKDOWN: a device in lockdown refuses every inbound ask but files, as
    LOCKDOWN, whatever grants, allowances or rules it holds, including what a
    passkey signed elsewhere (no remote approval switches it off: only the
    device's own setting, which no object writes, does). Files to it and its
    own outbound asks decide as without lockdown."""
    objs, local = lockdown_setup()
    open_e = Engine(objs, local, 5)
    for q in LOCKDOWN_INBOUND + LOCKDOWN_UNTOUCHED:
        if not open_e.decide(*q)[0]:
            return 0, f"fixture: {q} is refused even without lockdown ({open_e.decide(*q)})"
    locked = {d: dict(x) for d, x in local.items()}
    locked["pop"]["lockdown"] = True
    e = Engine(objs, locked, 5)
    n = 0
    for q in LOCKDOWN_INBOUND:
        n += 1
        if e.decide(*q) != (False, "LOCKDOWN"):
            return n, f"LOCKDOWN violated: locked-down pop gives {q[1]} {q[2]} {e.decide(*q)}"
    for q in LOCKDOWN_UNTOUCHED:
        n += 1
        if e.decide(*q) != open_e.decide(*q):
            return n, f"LOCKDOWN violated: lockdown changed {q}: {e.decide(*q)}, not {open_e.decide(*q)}"
    return n, None


def fail_closed_check():
    """A mesh device that has not heard from its mesh for longer than the window
    refuses an outsider by name (FAILCLOSED), not merely by some other refusal.
    The mutant that ignores the window changes the reason to EXPOSE, so only a
    check that reads the reason catches it. The vectors catch it on a pull
    request; the full sample decides scenarios and does not compare a refusal's
    reason, so the full tier needs this check of its own."""
    objs, local = genesis("primary")
    objs += [("link", "L", FOREVER, "okphone")]
    local["mac"]["last_heard"] = 0
    got = Engine(objs, local, 40).decide("mac", "bob", "connect", 22)
    if got != (False, "FAILCLOSED"):
        return 1, f"FAILCLOSED violated: got {got}, expected the silence refusal"
    return 1, None


def fixture_rows():
    """Hand-made decision cases so every reason, and the rank rules, appear in
    the vectors whatever the sampling."""
    rows = []

    def row(tag, objs, local, now, q, expect=None):
        e = Engine(objs, local, now)
        got = e.decide(*q)
        # a named fixture states the answer it exists for
        assert expect is None or got == expect, f"fixture {tag}: {got}, expected {expect}"
        rows.append({"fixture": tag, "now": now, "objects": enc(objs), "local": enc_local(local),
                     "query": list(q), "allow": got[0], "reason": got[1],
                     "until": enc_until(e.grant_until(*q)), "ended": e.ended_at(*q)})
    for variant in VARIANTS:
        objs, local = genesis(variant)
        passkeys = variant == "passkeys"
        g, k = "phrase", mac_key(variant)
        for d in local:
            local[d]["last_heard"] = 5
        if passkeys:
            for verb in VERBS:
                row("exception", objs + [("exception", "pop", "dvps", verb, 9, "pk1")], local, 5,
                    ("pop", "dvps", verb, None))
                row("exception-standing", objs + [("exception", "pop", "dvps", verb, None, "pkmac")], local, 5,
                    ("pop", "dvps", verb, None))
                row("exception-on-never", objs + [("exception", "pop", "dvps", verb, 9, "pk2"),
                                                  ("never", ("all",), verb, ("dev", "pop"), "pk1")], local, 5, ("pop", "dvps", verb, None))
                row("exception-ended", objs + [("exception", "pop", "dvps", verb, 4, "pk1")], local, 5,
                    ("pop", "dvps", verb, None))
                row("allowance-by-rank1", objs + [("exception", "pop", "dvps", verb, 9, "okphone")], local, 5,
                    ("pop", "dvps", verb, None))
            standing = ("exception", "mac", "pop", "shell", None, "pkmac")
            row("owner-shell-exception", objs + [("exception", "mac", "pop", "shell", 9, "pk1")], local, 5,
                ("mac", "pop", "shell", None), expect=(True, "EXCEPTION"))
            row("owner-shell-standing", objs + [standing], local, 5, ("mac", "pop", "shell", None),
                expect=(True, "EXCEPTION"))
            row("owner-shell-revoked", objs + [standing, ("revoke", standing, "mac")], local, 5,
                ("mac", "pop", "shell", None), expect=(False, "OWNERSHELL"))
            row("owner-shell-other-subject", objs + [standing], local, 5, ("mac", "dvps", "shell", None),
                expect=(False, "OWNERSHELL"))
            row("owner-shell-signer-removed", objs + [("exception", "mac", "pop", "shell", None, "pk2"),
                                                      ("cred_rm", "pk2", "phrase")], local, 5,
                ("mac", "pop", "shell", None), expect=(False, "OWNERSHELL"))
            row("rank2-freeze-lapses-on-rank3-removal", objs + [("freeze", "dvps", "pk2"), ("cred_rm", "pk2", "phrase")],
                local, 5, ("pop", "dvps", "files", None), expect=(True, "GRANT"))
            row("rank2-cannot-remove-rank2", objs + [("cred_rm", "pk2", "pkmac"), ("freeze", "dvps", "pk2")],
                local, 5, ("pop", "dvps", "files", None), expect=(False, "FREEZE"))
            f = ("freeze", "dvps", "pk1")
            row("rank2-freeze-lifted-by-rank2", objs + [f, ("unfreeze", f, "pk2")], local, 5,
                ("pop", "dvps", "files", None), expect=(False, "FREEZE"))
            row("rank2-freeze-lifted-by-phrase", objs + [f, ("unfreeze", f, "phrase")], local, 5,
                ("pop", "dvps", "files", None), expect=(True, "GRANT"))
            row("mutual-rank2", objs + [("freeze", "mac", "pk1"), ("freeze", "dvps", "pkmac")], local, 5,
                ("pop", "dvps", "files", None), expect=(False, "FREEZE"))
            row("mutual-rank2-settled", objs + [("freeze", "mac", "pk1"), ("freeze", "dvps", "pkmac"),
                                                ("freeze", "mac", "phrase")], local, 5,
                ("pop", "dvps", "files", None), expect=(True, "GRANT"))
            row("rank2-adds-rank2", objs + [("cred_add", "pkT", 2, "pkmac"), ("cred_add", "pkT", 2, "pkT"),
                                            ("enrol", "x1", FOREVER, "pkT")],
                local, 5, ("pop", "x1", "files", None), expect=(True, "GRANT"))
            # the owner's passkey added by another passkey: a thief's foreign
            # declaration of it changes nothing once it declared itself; before
            # that it does not count
            pp = objs + [("cred_add", "pkP", 2, "pk1"), ("cred_add", "pkT", 2, "pkmac"), ("cred_add", "pkT", 2, "pkT"),
                         ("cred_add", "pkP", 1, "pop", "pkT"), ("freeze", "pop", "pkP")]
            row("foreign-declaration-of-self-declared-passkey", pp + [("cred_add", "pkP", 2, "pkP")], local, 5,
                ("dvps", "pop", "files", None), expect=(False, "FREEZE"))
            row("passkey-not-self-declared", pp, local, 5, ("dvps", "pop", "files", None), expect=(True, "GRANT"))
            # a key another key enrolled counts only once it declared itself
            row("foreign-only-not-live", objs + [("cred_add", "pkT", 2, "pkmac"), ("enrol", "x1", FOREVER, "pkT")],
                local, 5, ("pop", "x1", "files", None), expect=(False, "NOCHAIN"))
            # a passkey held on the phone ranks 2 like any passkey: it freezes
            # the Mac at rank 2, and only the phrase lifts that
            pf = ("freeze", "mac", "pkphone")
            ph = objs + [("cred_add", "pkphone", 2, "phrase"), pf]
            row("held-passkey-rank2-freeze", ph, local, 5, ("pop", "mac", "files", None), expect=(False, "FREEZE"))
            row("held-passkey-freeze-lifted-by-rank2", ph + [("unfreeze", pf, "pk1"), ("unfreeze", pf, "pkmac")],
                local, 5, ("pop", "mac", "files", None), expect=(False, "FREEZE"))
            row("held-passkey-freeze-lifted-by-phrase", ph + [("unfreeze", pf, "phrase")],
                local, 5, ("pop", "mac", "files", None), expect=(True, "GRANT"))
            # an allowance's subject whose owner enrolment ended, still joined
            # by key, is no longer opened by it
            loc10 = {d: dict(x, last_heard=10) for d, x in local.items()}
            ended = objs + [("enrol", "x1", 4, "pk1"),
                            ("authkey", "k9", ("ci",), None, FOREVER, False, "pub-k9", "pk1"),
                            ("redeem", "k9", "x1", 1, 1, "sig:pub-k9", "dvps"),
                            ("exception", "pop", "x1", "shell", None, "pk1")]
            row("allowance-subject-enrolment-ended", ended, loc10, 10, ("pop", "x1", "shell", None),
                expect=(False, "NO-GRANT"))
        # KEYDECL and OWNERDEV cases carried over from #1047, under the rank-3
        # tiers: the phrase's declarations decide; a key's own count only where
        # a live admitter agrees; a foreign declaration decides nothing.
        q = ("pop", "x1", "files", None)
        add = ("cred_add", "okZ", 1, "x1", "okphone")
        own = ("cred_add", "okZ", 1, "x1", "okZ")
        ez = ("enrol", "x1", FOREVER, "okZ")
        row("keydecl-foreign-only", objs + [add, ez], local, 5, q, expect=(False, "NOCHAIN"))
        row("keydecl-self-only", objs + [own, ez], local, 5, q, expect=(False, "NOCHAIN"))
        row("keydecl-adder-cut", objs + [add, own, ("freeze", "phone", g), ez], local, 5, q, expect=(False, "NOCHAIN"))
        # REMOVE and REMOVED (keep-keys): removing the key that added okZ
        # cuts okZ unless the removal keeps it; a kept key stays until a
        # freeze cuts it; what the removed key adds later is not kept
        rm_phone = ("cred_rm", "okphone", g)
        kept = ("cred_rm", "okphone", ("okZ",), g)
        later = [("cred_add", "okY", 1, "ci1", "okphone"), ("cred_add", "okY", 1, "ci1", "okY"),
                 ("enrol", "ci1", FOREVER, "okY")]
        q_ci = ("pop", "ci1", "files", None)
        row("keydecl-adder-removed", objs + [rm_phone, add, own, ez], local, 5, q, expect=(False, "NOCHAIN"))
        row("keydecl-adder-removed-cut", objs + [rm_phone, add, own, ("freeze", "x1", g), ez], local, 5, q,
            expect=(False, "FREEZE"))
        row("keydecl-adder-removed-kept", objs + [kept, add, own, ez], local, 5, q, expect=(True, "GRANT"))
        row("keydecl-adder-removed-kept-cut", objs + [kept, add, own, ("freeze", "x1", g), ez], local, 5, q,
            expect=(False, "FREEZE"))
        row("keydecl-removed-adder-later", objs + [kept, add, own] + later, local, 5, q_ci, expect=(False, "NOCHAIN"))
        row("keydecl-readded-stays-removed", objs + [rm_phone, ("cred_add", "okphone", 1, "phone", g),
                                                     ("enrol", "x1", FOREVER, "okphone")], local, 5, q,
            expect=(False, "NOCHAIN"))
        if variant in ("devices", "both"):
            row("keydecl-removal-by-rank1", objs + [("cred_rm", "okphone", (), "okmac"), add, own, ez], local, 5, q,
                expect=(True, "GRANT"))
        if passkeys:
            # every valid removal must keep it: a second removal adds nothing
            row("keydecl-keep-every-removal", objs + [kept, ("cred_rm", "okphone", ("okZ", "okY"), "pkmac"), add, own]
                + later, local, 5, q_ci, expect=(False, "NOCHAIN"))
            row("keydecl-keep-every-removal-both", objs + [kept, ("cred_rm", "okphone", ("okZ", "okY"), "pkmac"), add,
                                                           own, ez], local, 5, q, expect=(True, "GRANT"))
            # a passkey's removal stands until the phrase cuts that passkey
            ephone = ("enrol", "x1", FOREVER, "okphone")
            row("keydecl-removal-outlives-remover", objs + [("cred_rm", "okphone", "pk2"), ("cred_rm", "pk2", "pkmac"),
                                                             ephone], local, 5, q, expect=(False, "NOCHAIN"))
            row("keydecl-removal-lapses-on-phrase-cut", objs + [("cred_rm", "okphone", "pk2"),
                                                                 ("cred_rm", "pk2", "phrase"), ephone], local, 5, q,
                expect=(True, "GRANT"))
            # ... and so do the keys it added (RECOVER): okZ counts again
            row("keydecl-removal-by-passkey-cuts-added", objs + [add, own, ez, ("cred_rm", "okphone", "pk2")], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("keydecl-removal-lapses-on-phrase-cut-added", objs + [add, own, ez, ("cred_rm", "okphone", "pk2"),
                                                                       ("cred_rm", "pk2", "phrase")], local, 5, q,
                expect=(True, "GRANT"))
            # rank 2: the phrase's removal of pk1 keeps only the passkeys it names
            add3 = [("cred_add", "pk3", 2, "pk1"), ("cred_add", "pk3", 2, "pk3"), ("enrol", "x1", FOREVER, "pk3")]
            row("rank2-removed-adder", objs + add3 + [("cred_rm", "pk1", "phrase")], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("rank2-removed-adder-kept", objs + add3 + [("cred_rm", "pk1", ("pk3",), "phrase")], local, 5, q,
                expect=(True, "GRANT"))
            # a passkey pkT the thief got added: once the phrase removes it,
            # nothing it signs counts, and it removes nothing of the owner's
            addT = [("cred_add", "pkT", 2, "pk1"), ("cred_add", "pkT", 2, "pkT")]
            tsigns = [("cred_rm", "pk1", "pkT"), ("cred_rm", "pk2", "pkT"), ("cred_rm", "okphone", "pkT"),
                      ("cred_add", "pk4", 2, "pkT"), ("cred_add", "pk4", 2, "pk4")]
            rmT = ("cred_rm", "pkT", "phrase")
            row("removed-passkey-out", objs + addT + tsigns + [rmT, ("enrol", "x1", FOREVER, "pkT")], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("removed-passkey-added-out", objs + addT + tsigns + [rmT, ("enrol", "x1", FOREVER, "pk4")], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("removed-passkey-owner-keeps", objs + addT + tsigns + [rmT, ("cred_add", "pk3", 2, "phrase"), ("cred_rm", "pk3", "pkT"),
                                                          ("enrol", "x1", FOREVER, "pk3")], local, 5, q,
                expect=(True, "GRANT"))
            row("removed-passkey-recover", objs + addT + tsigns + [rmT, ("enrol", "x1", FOREVER, "okphone")], local, 5, q,
                expect=(True, "GRANT"))
        row("keydecl-self-declared", objs + [add, own, ez], local, 5, q, expect=(True, "GRANT"))
        row("keydecl-self-disagrees", objs + [add, own, ("cred_add", "okZ", 1, "pop", "okZ"), ez], local, 5, q)
        row("keydecl-rekind-foreign", objs + [("cred_add", g, 1, "mac", "okphone"), ("enrol", "x1", FOREVER, g)],
            local, 5, q, expect=(True, "GRANT"))
        shell_pop = ("grant", ("dev", "dvps"), "shell", ("dev", "pop"), FOREVER, "pop")
        row("ownerdev-foreign-redeclare", objs + [("cred_add", "okphone", 1, "pop", "okZ"), add, own, shell_pop],
            local, 5, ("pop", "dvps", "shell", None), expect=(True, "GRANT"))
        shell_x1 = ("grant", ("dev", "dvps"), "shell", ("dev", "x1"), FOREVER, "x1")
        row("ownerdev-self-declared", objs + [add, own, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(True, "GRANT"))
        row("ownerdev-shell-no-grant", objs + [add, own, ("enrol", "x1", FOREVER, g)],
            local, 5, ("x1", "dvps", "shell", None), expect=(False, "OWNERSHELL"))
        row("ownerdev-foreign-only", objs + [add, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(True, "GRANT"))
        row("ownerdev-adder-removed", objs + [rm_phone, add, own, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(True, "GRANT"))
        row("ownerdev-adder-removed-kept", objs + [kept, add, own, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(True, "GRANT"))
        if variant in ("devices", "both"):
            ex1 = ("enrol", "x1", FOREVER, "okmac")
            redecl = ("cred_add", "okmac", 1, "pop", "okmac")
            row("keydecl-self-redeclare", objs + [redecl, ("freeze", "mac", g), ex1], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("keydecl-self-redeclare-live", objs + [redecl, ex1], local, 5, q, expect=(True, "GRANT"))
            row("keydecl-rekind", objs + [("cred_add", "okmac", 2, g), ex1], local, 5, q, expect=(False, "NOCHAIN"))
            # two keys added okZ: it counts while either does (as on main)
            two = objs + [add, own, ("cred_add", "okZ", 1, "x1", "okmac"), ("freeze", "mac", g), ez]
            row("keydecl-two-adders", two, local, 5, q, expect=(True, "GRANT"))
            row("keydecl-two-adders-cut", two + [("freeze", "phone", g)], local, 5, q, expect=(False, "NOCHAIN"))
        if passkeys:
            # a passkey's re-declaration of another rank-2 key, or of itself,
            # decides nothing: the phrase's declaration does
            e1 = ("enrol", "x1", FOREVER, "pk1")
            row("keydecl-rank2-redeclare", objs + [("cred_add", "pk1", 1, "mac", "pk2"), e1], local, 5, q,
                expect=(True, "GRANT"))
            row("keydecl-rank2-self-redeclare", objs + [("cred_add", "pk1", 1, "mac", "pk1"), e1], local, 5, q,
                expect=(True, "GRANT"))
        if variant == "primary":
            # a rank-1 freeze of the primary suspends its rank-2 key; the
            # primary key's rank-2 counter-freeze of the phone ends it
            o = objs + [("freeze", "mac", "okphone"), ("enrol", "x1", FOREVER, "pkmac")]
            row("rank1-freeze-suspends-primary-key", o, local, 5, ("pop", "x1", "files", None),
                expect=(False, "NOCHAIN"))
            row("primary-counter-freeze-ends-it", o + [("freeze", "phone", "pkmac")], local, 5,
                ("pop", "x1", "files", None), expect=(True, "GRANT"))
        if k == "pkmac":
            row("rank2-cannot-remove-phrase", objs + [("cred_rm", "phrase", k), ("enrol", "x1", FOREVER, "phrase")],
                local, 5, ("pop", "x1", "files", None), expect=(True, "GRANT"))
            # KEYDECL: the Mac's key re-declaring itself held elsewhere does
            # not survive the phrase's freeze of the Mac
            row("redeclared-holder-ignored", objs + [("cred_add", k, 2, "pop", k), ("enrol", "x1", FOREVER, k),
                                                     ("freeze", "mac", "phrase")],
                local, 5, ("pop", "x1", "files", None), expect=(False, "NOCHAIN"))
            # another key's declaration about a key the phrase pinned changes
            # nothing: pk1 still freezes at rank 2
            if passkeys:
                row("foreign-redeclare-ignored", objs + [("cred_add", "pk1", 1, "mac", k), ("freeze", "dvps", "pk1"),
                                                         ("unfreeze", ("freeze", "dvps", "pk1"), k)],
                    local, 5, ("pop", "dvps", "files", None), expect=(False, "FREEZE"))
        else:
            row("rank1-cannot-remove", objs + [("cred_rm", "okphone", k), ("enrol", "x1", FOREVER, "okphone")],
                local, 5, ("pop", "x1", "files", None))
            row("mutual-rank1", objs + [("freeze", "phone", k), ("freeze", "mac", "okphone")], local, 5,
                ("pop", "mac", "files", None))
        row("rank3-cut-key-void", objs + [("freeze", "mac", g), ("enrol", "x1", FOREVER, k)], local, 5,
            ("pop", "x1", "files", None))
        row("cascade", objs + [("enrol", "x1", 4, g)], local, 5, ("pop", "x1", "files", None))
        for verb in INTRO_VERBS:
            for name, o, q in intro_cases(objs, verb):
                row(f"intro-{name}-{verb}", o, local, 5, q)
            if verb != "shell":
                o, q, _ = repair_approve(objs, verb)
                row(f"intro-repair-approve-{verb}", o, local, 5, q)
        row("until-cascade", objs + [("enrol", "x1", 9, g),
                                     ("grant", ("dev", "x1"), "files", ("dev", "pop"), FOREVER, "pop")],
            local, 5, ("pop", "x1", "files", None))
        row("until-grant", objs + [("grant", ("dev", "dvps"), "folders", ("dev", "pop"), 7, "pop")],
            local, 5, ("pop", "dvps", "folders", None))
        lapsed = ("grant", ("dev", "dvps"), "folders", ("dev", "pop"), 3, "pop")
        row("ended-grant", objs + [lapsed], local, 5, ("pop", "dvps", "folders", None))
        row("ended-revoked", objs + [lapsed, ("revoke", lapsed, "pop")], local, 5, ("pop", "dvps", "folders", None))
        for dst in ("0.0.0.0", "8.8.8.8"):
            row("route-unspecified-v4", objs + [("grant", ("dev", "dvps"), "route:0.0.0.0/0", ("dev", "pop"), FOREVER,
                                                 "pop")], local, 5, ("pop", "dvps", "route", dst))
        for dst in ("::", "2001:db8::1"):
            row("route-unspecified-v6", objs + [("grant", ("dev", "dvps"), "route:::/0", ("dev", "pop"), FOREVER,
                                                 "pop")], local, 5, ("pop", "dvps", "route", dst))
        # Rule 6 excludes localhost: a listener bound only to dvps's loopback
        # is not reached by the LAN rule; a published service on that port is
        # reached by grant only. The same port on all interfaces is LAN.
        pub = ("publish", "dvps", "web", "dvps")
        cgrant = ("grant", ("dev", "mac"), "connect", ("svc", "dvps", "web"), FOREVER, "dvps")
        row("lan-all-interfaces", objs, local, 5, ("dvps", "mac", "connect", 5432), expect=(True, "LAN"))
        row("loopback-unshared", objs, local, 5, ("dvps", "mac", "connect", ("lo", 5432)), expect=(False, "EXPOSE"))
        row("loopback-shared-no-grant", objs + [pub], local, 5, ("dvps", "mac", "connect", ("lo", 8080)))
        row("loopback-shared-granted", objs + [pub, cgrant], local, 5, ("dvps", "mac", "connect", ("lo", 8080)), expect=(True, "GRANT"))
        cgrant_dev = ("grant", ("dev", "mac"), "connect", ("dev", "dvps"), FOREVER, "dvps")
        row("loopback-connect-grant-unpublished", objs + [cgrant_dev], local, 5, ("dvps", "mac", "connect", ("lo", 5432)), expect=(False, "EXPOSE"))
        sgrant = ("grant", ("dev", "mac"), "shell", ("dev", "dvps"), 8, "dvps")
        row("loopback-by-shell", objs + [sgrant], local, 5, ("dvps", "mac", "connect", ("lo", 5432)), expect=(True, "GRANT"))
        row("loopback-shell-frozen", objs + [sgrant, ("freeze", "mac", g)], local, 5, ("dvps", "mac", "connect", ("lo", 5432)), expect=(False, "FREEZE"))
        # dvps's own never switch is local state (a device-signed never counts
        # for nothing): it shuts shell, so the shell grant opens no loopback.
        never_shell = {d: dict(x, never=set(x["never"])) for d, x in local.items()}
        never_shell["dvps"]["never"] = {"shell"}
        row("loopback-shell-never", objs + [sgrant], never_shell, 5, ("dvps", "mac", "connect", ("lo", 5432)), expect=(False, "EXPOSE"))
        if passkeys:
            row("loopback-by-exception", objs + [("never", ("all",), "shell", ("dev", "pop"), "pk1"),
                                                 ("exception", "pop", "dvps", "shell", 8, "pk1")],
                local, 5, ("pop", "dvps", "connect", ("lo", 9000)))
            row("until-exception", objs + [("never", ("all",), "shell", ("dev", "pop"), "pk1"),
                                           ("exception", "pop", "dvps", "shell", 8, "pk1")],
                local, 5, ("pop", "dvps", "shell", None))
        # an ephemeral key-joined device under its own view, before and after
        # it recorded its own departure (and one from before it joined)
        key = ("authkey", "k9", ("ci",), None, FOREVER, True, "pub-k9", g)
        red = ("redeem", "k9", "ci1", 1, 1, "sig:pub-k9", "dvps")
        gci = ("grant", ("dev", "dvps"), "shell", ("group", "ci"), FOREVER, g)
        for tag, left in (("key-joined-here", None), ("key-joined-left", 3), ("key-joined-left-before", 0)):
            loc = {d: dict(x) for d, x in local.items()}
            if left is not None:
                loc["ci1"] = dict(loc["ci1"], left=left)
            row(tag, objs + [key, red, gci], loc, 5, ("ci1", "dvps", "shell", None))
    # LOCKDOWN: every inbound class refused, files and outbound untouched
    lobjs, llocal = lockdown_setup()
    llocal["pop"]["lockdown"] = True
    for q in LOCKDOWN_INBOUND:
        row("lockdown", lobjs, llocal, 5, q, expect=(False, "LOCKDOWN"))
    for q in LOCKDOWN_UNTOUCHED:
        row("lockdown-untouched", lobjs, llocal, 5, q, expect=(True, "GRANT"))
    return rows


def fixture_prefix_rows():
    """Hand-made route-prefix cases: containment, not overlap, decides."""
    objs, local = genesis()
    for d in local:
        local[d]["last_heard"] = 5
    o = objs + [("grant", ("dev", "dvps"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop")]
    e = Engine(o, local, 5)
    return [{"fixture": "route-prefix", "now": 5, "objects": enc(o), "local": enc_local(local),
             "via": "pop", "subject": "dvps", "prefix": p, "allowed": e.route_prefix_allowed("pop", "dvps", p)}
            for p in ("192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16", "0.0.0.0/0")]


def filter_vectors_text():
    """The filter half of the vectors file. Cheap: no random scenarios."""
    fcases = []
    filter_check(collect=fcases)
    fbody = ",\n".join("  " + json.dumps(r) for r in fcases)
    states = {}
    for explicit in (False, True):
        for paired in (False, True):
            o, loc = filter_state(explicit, paired)
            states[f"{int(explicit)}{int(paired)}"] = {"objects": enc(o), "local": enc_local(loc), "now": 30}
    head = json.dumps({"conntrack": [["dvps"] + list(FLOW)], "fields": [
        "explicit_only", "paired", "peer", "src", "dst", "sport", "dport", "icmp_embedded"],
        "me": "pop", "relayed": sorted(RELAYED["pop"]), "states": states})
    return '"filter_setup": %s,\n"filter": [\n%s\n]}\n' % (head, fbody)


def vectors():
    rows = {}
    err = run_scenarios(collect=rows)
    assert err is None, err
    rp = rows.pop("route_prefix", {True: [], False: []})
    sel = {}
    n_sel, err = selector_check(collect=sel)
    assert err is None, err
    flat = [r for k in sorted(rows) for r in rows[k]] + fixture_rows() + sel.get("rows", [])
    body = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in flat)
    sbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in sel.get("selectors", []))
    prows = rp[True] + rp[False] + fixture_prefix_rows()
    pbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in prows)
    rbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in run_vectors())
    return ('{"model": "proofs/access_model.py", "rows": [\n%s\n],\n' % body +
            '"runs": [\n%s\n],\n' % rbody +
            '"selectors": [\n%s\n],\n' % sbody +
            '"route_prefix": [\n%s\n],\n' % pbody + filter_vectors_text())


def _tup(x):
    return tuple(_tup(i) for i in x) if isinstance(x, list) else x


def replay_rows():
    """Every decision row in the vectors file, decided again by the engine as
    it stands (with MUTANT applied). The fast tier's drift check, and a cheap
    detector for engine mutants."""
    with open(VECTORS, encoding="utf-8") as f:
        data = json.load(f)

    def loc_of(r):
        return {d: {k: (set(v) if k == "never" else v) for k, v in x.items()} for d, x in r["local"].items()}
    for r in data["rows"]:
        # A loopback connect's argument ["lo", port] reads back as a tuple.
        q = [tuple(x) if isinstance(x, list) else x for x in r["query"]]
        e = Engine([_tup(o) for o in r["objects"]], loc_of(r), r["now"])
        got = e.decide(*q)
        if [got[0], got[1]] != [r["allow"], r["reason"]]:
            return f"VECTOR differs: {q} gives {got}, the file says {r['allow']}, {r['reason']}"
        if enc_until(e.grant_until(*q)) != r["until"]:
            return f"VECTOR differs: {q} ends {e.grant_until(*q)}, the file says {r['until']}"
        if e.ended_at(*q) != r.get("ended"):
            return f"VECTOR differs: {q} ended {e.ended_at(*q)}, the file says {r.get('ended')}"
    for r in data.get("selectors", []):
        e = Engine([_tup(o) for o in r["objects"]], {}, r["now"])
        if sorted(e.members(_tup(r["selector"]))) != r["members"]:
            return f"VECTOR differs: selector {r['selector']} selects {sorted(e.members(_tup(r['selector'])))}"
    for r in data["route_prefix"]:
        e = Engine([_tup(o) for o in r["objects"]], loc_of(r), r["now"])
        if e.route_prefix_allowed(r["via"], r["subject"], r["prefix"]) != r["allowed"]:
            return f"VECTOR differs: route prefix {r['prefix']} via {r['via']} for {r['subject']}"
    return None


# The fast tier (pull requests) samples FAST_SCENARIOS random scenarios. An
# engine mutant counts as caught there by the vector rows or by that sample;
# these few are caught only by the full sample and are left to the nightly
# run. Each mutant marked * also has a cheap dedicated check that runs in both
# tiers (adversarial or auth-key mutants).
FAST_SCENARIOS = 40
NIGHTLY_ONLY = {"key-lan", "key-in-everyone", "key-no-expiry", "adder-not-followed*", "any-recorder*"}


def main(argv):
    global MUTANT
    out = sys.stderr if "--vectors" in argv else sys.stdout
    fast = "--fast" in argv
    n = FAST_SCENARIOS if fast else 300
    MUTANT = None
    tier = "fast tier" if fast else "full"
    if "--history-vectors" in argv:
        n_cases, e = history_view_check()
        assert e is None, e
        sys.stdout.write(history_vectors_text())
        return 0
    if "--request-route-vectors" in argv:
        sys.stdout.write(request_route_text())
        return 0
    print(f"Access model (reference engine; invariants; adversarial and exhaustive checks; {tier})", file=out)
    err = run_scenarios(n=n)
    if err:
        print(f"  scenarios  FAILED: {err}", file=out)
        return 1
    print(f"  scenarios  PROVEN  {n} x 25 steps x {len(QUERIES)} decisions hold every invariant", file=out)
    if "--vectors" in argv:
        assert not fast, "--vectors needs the full sample"
        sys.stdout.write(vectors())
        return 0
    checks = [("owner shell", owner_shell_grant_check), ("lockdown", lockdown_check), ("adversary", adversarial_check), ("allowance", allowance_check),
              ("stolen", lambda: (0, stolen_check())),
              ("authkeys", authkey_check), ("departure", departure_check),
              ("lefts", member_lefts_check), ("liveness", liveness_check), ("timefloor", time_floor_check),
              ("firstsight", first_sight_check), ("collateral", collateral_check),
              ("batch", lambda: (0, batch_check())),
              ("requests", request_check), ("req-life", request_route_check), ("ask", ask_check), ("run", run_check), ("agent", agent_check), ("history", lambda: (0, history_check())),
              ("itemname", item_names_check), ("histview", history_view_check),
              ("histaudit", history_audit_check), ("filter", filter_check), ("ownadd", own_add_check),
              ("ownedkey", ownedkey_check), ("selectors", selector_check)]
    for name, fn in checks:
        n_cases, e = fn()
        if e:
            print(f"  {name:<10} FAILED: {e}")
            return 1
        print(f"  {name:<10} PROVEN" + (f"  {n_cases} cases" if n_cases else ""))
    text = open(VECTORS, encoding="utf-8").read() if os.path.exists(VECTORS) else ""
    if fast:
        # The rows are a sample of the full run, so only the nightly tier can
        # regenerate them; here every row is decided again, and the filter
        # half (exhaustive, cheap) is regenerated exactly.
        err = replay_rows() if text else "missing"
        if err or not text.endswith(filter_vectors_text()):
            print(f"  vectors: proofs/access_vectors.json is stale ({err or 'filter cases'}); regenerate with --vectors")
            return 1
        print("  vectors: every row decides as recorded; the filter cases match the model")
    else:
        if text != vectors():
            print("  vectors: proofs/access_vectors.json is stale; regenerate with --vectors")
            return 1
        print("  vectors: proofs/access_vectors.json matches the model")
    htext = open(HISTORY_VECTORS, encoding="utf-8").read() if os.path.exists(HISTORY_VECTORS) else ""
    if htext != history_vectors_text():
        print("  vectors: proofs/history_vectors.json is stale; regenerate with --history-vectors")
        return 1
    print("  vectors: proofs/history_vectors.json matches the model")
    rtext = open(REQUEST_ROUTE_VECTORS, encoding="utf-8").read() if os.path.exists(REQUEST_ROUTE_VECTORS) else ""
    if rtext != request_route_text():
        print("  vectors: proofs/request_route_vectors.json is stale or missing; regenerate with --request-route-vectors")
        return 1
    print("  vectors: proofs/request_route_vectors.json matches the model")
    ok = True
    if "--self-test" in argv:
        print("Mutation controls: each mutant MUST fail.")

        def report(m, expect, what, err):
            caught = err is not None and err.startswith(tuple(expect.split("|")))
            print(f"  {m:<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  {expect}: {what}; got: {err}")
            return caught

        def with_mutant(m, fn):
            global MUTANT
            MUTANT = m
            try:
                return fn()
            finally:
                MUTANT = None
        for m in ("owner-shell-open", "owner-shell-closed"):
            _, err = with_mutant(m, owner_shell_grant_check)
            ok &= report(m + " (shell)", "OWNERSHELL", "direct shell grant and no-grant decisions", err)
        _, err = with_mutant("lapsed-shell-not-shared", owner_shell_grant_check)
        ok &= report("lapsed-shell-not-shared", "ENDED",
                     "a loopback forward whose shell grant lapsed is refused as not shared", err)
        for m, what in LOCKDOWN_MUTANTS:
            ok &= report(m, "LOCKDOWN", what, with_mutant(m, lockdown_check)[1])
        _, err = with_mutant("no-fail-closed", fail_closed_check)
        ok &= report("no-fail-closed", "FAILCLOSED",
                     "an unheard-from mesh device refuses an outsider by name", err)
        nightly = {m.rstrip("*") for m in NIGHTLY_ONLY}
        for m, expect, what in ENGINE_MUTANTS:
            if fast:
                err = with_mutant(m, replay_rows)
                if err:
                    ok &= report(m, "VECTOR", what, err)
                    continue
                if m in nightly:
                    print(f"  {m:<27} nightly     {expect}: {what}; caught only by the full sample")
                    continue
            ok &= report(m, expect, what, with_mutant(m, lambda: run_scenarios(n=n)))
        for m, expect, what in ADVERSARIAL_MUTANTS:
            ok &= report(m + " (adversary)", expect, what, with_mutant(m, adversarial_check)[1])
        for m, what in ALLOWANCE_MUTANTS:
            ok &= report(m + " (allowance)", "ALLOWANCE", what, with_mutant(m, allowance_check)[1])
        for m, what in AUTHKEY_MUTANTS:
            ok &= report(m + " (keys)", "KEYJOIN", what, with_mutant(m, authkey_check)[1])
        ok &= report(
            "departure-after-heard",
            "DEPARTURE",
            "a departure signed while others kept hearing the member ends its membership",
            with_mutant("departure-after-heard", departure_check)[1],
        )
        for m, expect, what in DEPARTURE_MUTANTS:
            ok &= report(m, expect, what, DEPARTURE_CHECKS[expect.split("|")[0]](m))
        ok &= report("keep-all", "STOLEN", "the removal keeps what the thief added", with_mutant("keep-all", stolen_check))
        for m, what in BATCH_MUTANTS:
            ok &= report(m, "BATCH", what, with_mutant(m, batch_check))
        for m, what in REQUEST_MUTANTS:
            ok &= report(m, "REQUEST", what, request_check(m)[1])
        for m, expect, what in REQ_MUTANTS:
            ok &= report(m, expect, what, request_route_check(m)[1])
        for m, expect, what in ASK_MUTANTS:
            ok &= report(m, expect, what, ask_check(m)[1])
        for m, expect, what in RUN_MUTANTS:
            ok &= report(m, expect, what, run_check(m)[1])
        for m, expect, what in AGENT_MUTANTS:
            ok &= report(m, expect, what, agent_check(m)[1])
        ok &= report("length-only", "HISTORY", "peers compare only the history length", history_check("length-only"))
        for m, what in ITEMNAME_MUTANTS:
            ok &= report(m, "ITEMNAME", what, item_names_check(m)[1])
        for m, what in HISTVIEW_MUTANTS:
            ok &= report(m, "HISTVIEW", what, history_view_check(m)[1])
        for m, what in HISTAUDIT_MUTANTS:
            ok &= report(m, "HISTAUDIT", what, history_audit_check(m)[1])
        for m, what in FILTER_MUTANTS:
            ok &= report(m, "FILTER", what, filter_check(m)[1])
        for m, what in OWNADD_MUTANTS:
            ok &= report(m, "OWNADD|ADOPT", what, with_mutant(m, lambda: own_add_check(m))[1])
        for m, what in OWNEDKEY_MUTANTS:
            ok &= report(m, "OWNEDKEY", what, with_mutant(m, ownedkey_check)[1])
        for m, what in SELECTOR_MUTANTS:
            ok &= report(m, "DEFAULT|ALL|NEVERWINS|PATTERN|MOVE|HELD|STRUCTURE|TYPED|RENAME|FORK|SET|NEVERALL|ALLOWSCOPE", what,
                         with_mutant(m, lambda: selector_check(m))[1])
    print("ALL PROVEN" if ok else "FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
