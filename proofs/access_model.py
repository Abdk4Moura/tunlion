#!/usr/bin/env python3
"""Reference model of the tunlion access rules (design, not yet built).

Design: docs/design-access.md. Contract: CONTRACT.md "Access model (design
for, not yet implemented)". The Rust engine (`tunlion-access`) must reproduce
this model's decisions and reasons (proofs/access_vectors.json).

`Engine.decide(t, s, verb, arg)` is the reference decision: it returns
(allow, reason). Every mutant is a change to the engine. The checks are
INVARIANTS stated from the rules and from ground truth the engine never sees
(which objects a thief signed), not a second copy of the engine:

  randomized  300 seeded scenarios x 25 steps, half with passkeys and half
              passkey-less (phrase as genesis); a thief may take the Mac and
              sign with its keys, including credentials it adds
  adversarial exhaustive over every subset of what a thief holding the Mac can
              sign, in both genesis variants
  exhaustive  stolen-key enrolments, batches, requests, history chains, local
              history views (proofs/history_vectors.json), and the stateful
              inbound filter

Invariants:
  FREEZE      a frozen device is refused everywhere, and deleting everything its
              keys (and keys they added) signed changes no decision; the owner's
              rank-2 freeze of the stolen Mac holds against every set of objects
              the thief can sign, and voids everything the thief's keys sign
  ESCALATE    nothing a thief signs with a device-held owner key adds or removes
              a passkey or the phrase, or revives itself
  NEVER       a device's own never (or a remote never set with owner proof)
              refuses, unless a live passkey exception names that subject and verb
  OWNERSHELL  owner devices refuse shell unless admin opened it there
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
  STOLEN      a device the thief enrolled is out once the Mac is frozen, unless
              the owner keeps it; honest enrolments are cut provisionally
  LIVE        a direct live grant by the target to a live subject, or a live
              passkey exception, with nothing refusing it, is allowed
  BATCH       a batch counts whole or not at all; it never carries credentials
  REQUEST     requests grant nothing until answered; answers are re-checked,
              narrow (time, verb, targets) and widen only what was shown; expiry;
              one open per thing; only introduced parties ask
  HISTORY     a peer holding a device's history head detects any rewrite or
              truncation below it
  ITEMNAME    each batch item is named by the hash it would have signed alone by
              the batch's signer; a name means one signed value, and a revoke or
              an unfreeze naming an item acts as on the object signed alone
  HISTVIEW    a device counts another's history only as a chain it walked by
              `prev` from the lowest entry it holds, with its held head on it;
              a fork, a break or a lost head is an alert, and then nothing counts
  FILTER      the inbound filter: a foreign source only as the return of a flow we
              opened through that peer; our addresses only on ports the engine
              allows; never another overlay address; a routed address only under
              that peer's route grant, never the overlay range, our own addresses
              or the unspecified address
  GRANTUNTIL  grant_until names an end exactly when decide allows by a grant or an
              exception, and the same allow holds up to that end (a time-bound
              credential handed out on it never outlives the allow)
  ROUTEPREFIX route_prefix_allowed(p) only when decide allows a route to every
              routable address in p
  LOOPBACK    a port reached on a device's loopback (a listener bound only to
              127.0.0.0/8 or ::1) is never allowed by the LAN rule: only a
              service that device published on that port, by grant, or to a
              subject that may open a shell there (rule 6: LAN-like reach
              covers the overlay address and all interfaces, never localhost)
  KEYDECL     a credential's kind and holder come from its live declarations by
              tier, and the first non-empty tier decides: (1) those signed by the
              highest authority (genesis, or a live rank-2 credential: passkeys
              and the phrase on main), (2) its own, signed by the key itself,
              (3) any other signer's. If the deciding tier's declarations
              disagree in kind or holder, the key counts for nothing. Tier 3
              never decides: a key only foreign signers declared is admitted but
              not live until it declares itself. A declaration is live while its
              signer is; owner devices are the holders named by live deciding
              declarations. No first-by-hash and no arrival order anywhere.
              A rank-2 key whose deciding declarations disagree is retired
              like a removal, so the phrase and last-credential rules still
              apply (a rank-2 signer may already remove it). A key admitted
              by several keys stays live while any of them is.
              Known limit: a key whose deciding tier is its own (added by a
              rank-1 key) can be retired by itself only; a key declared only by
              foreign signers is not live, so enrolment self-declares.
  OWNERDEV    no declaration by a dead key, and no foreign re-declaration,
              makes a device an owner device
  REMOVED     a removed owner-device key adds nothing that counts: a key it
              added counts only through another key that is not removed
  ENDED       ended_at names a time exactly when decide refuses for want of a
              grant and an unrevoked grant matching the ask reached its own end
              at or before now; the time is the latest such end (a refusal says
              the access ended, not that there never was any). It never changes
              a decision.
"""

import hashlib
import ipaddress
import itertools
import json
import os
import random
import sys
import time

FOREVER = 10**6
WINDOW = 24              # hours without hearing from the mesh before outsiders pause
VERBS = ("files", "folders", "shell")
MUTANT = None

# The cast. Mesh M: mac and phone are owner devices (holding okmac, okphone),
# pop and dvps are servers, x1 a device the owner or a thief may enrol, ci1 a
# CI runner joining by auth key. Rank-2 credentials: pk1, pk2 (passkeys) and the
# phrase. Outsiders: ana (may be paired), bob (in mesh L, which may be linked;
# pop may also join L), eve (never introduced). solo: a one-shot device.

OWN = ("mac", "pop", "dvps", "phone", "x1", "ci1")
OUTSIDE = ("ana", "bob", "eve")
DEVICES = OWN + OUTSIDE + ("solo",)
OWNER_DEVICES = ("mac", "phone")   # the honest owner devices (local defaults and ground truth only)
# Where each owner-device key is held when it is declared honestly. okT: a key
# the thief keeps on its own laptop; okZ: a key another owner device adds for x1.
# The engine never reads this: it takes each holder from the declarations.
HELD_ON = {"okmac": "mac", "okphone": "phone", "okT": "eve", "okZ": "x1"}
RANK = {"passkey": 2, "phrase": 2, "device": 1}
RANK2_NAMES = ("pk1", "pk2", "phrase", "pkT")
GROUP_KIND = {"laptops": "devices", "servers": "devices", "ci": "devices", "media": "services"}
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


def H(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True, default=list).encode()).hexdigest()[:16]


def in_prefix(addr, prefix):
    a, n = ipaddress.ip_address(addr), ipaddress.ip_network(prefix)
    return a.version == n.version and a in n


# --- objects ----------------------------------------------------------------------
#   ("genesis", c, kind, holder, "OWNER")      the first credential(s)
#   ("cred_add", c, kind, holder, s)   ("cred_rm", c, s)
#        kind: "passkey" | "phrase" (rank 2, holder None) | "device" (rank 1,
#        holder: the device holding it). Each declaration carries its own.
#   ("mesh", until, s)   ("enrol", dev, until, s)   ("remove", dev, s)
#   ("freeze", dev, s)   ("unfreeze", freeze_obj, s)
#   ("tag", dev, group, s)   ("svctag", dev, svc, group, s)
#   ("link", "L", until, s)  ("lmember", dev, "L")  ("lenrol", dev, "L")
#   ("pair", T, S, until, introduced_by, T)    device layer
#   ("publish", T, svc, T)
#   ("grant", frm, verb, tgt, until, s)        verb "route:<cidr>" for routes
#   ("grant", frm, verb, tgt, until, intro, s) made under the pair `intro`
#   ("revoke", grant_obj, s)   ("never", T, verb, s)
#   ("exception", T, S, verb, until, s)        rank-2 only
#   ("authkey", kid, groups, uses, expires, ephemeral, pub, s)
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

    def __init__(self, objs, local, now):
        self.now = now
        self.local = local
        self.objs = expand(objs, MUTANT)
        self.set = set(self.objs)
        self.by = {}
        for o in self.objs:
            self.by.setdefault(o[0], []).append(o)
        self._rank2()
        self._cuts()
        self.owner_devices = self._owner_devices()
        self.revoked = {o[1] for o in self.of("revoke") if self.revoke_ok(o)}

    def of(self, k):
        return self.by.get(k, [])

    # --- credentials: declarations, rank 2, rank 1 (KEYDECL) ---
    def _declarations(self):
        """Every declaration of each key: (kind, holder, signer, object). A
        genesis is signed by the key itself and is the highest authority."""
        self.decl = {}
        for o in self.of("genesis") + self.of("cred_add"):
            self.decl.setdefault(o[1], []).append((o[2], o[3], o[-1], o))

    def _last_kind(self, c):
        """Mutant redeclare-kind-trusted: the kind of c's latest declaration."""
        return self.decl[c][-1][0]

    def _rank2(self):
        self._declarations()
        r2 = {o[1] for o in self.of("genesis") if RANK[o[2]] == 2}
        grew = True
        while grew:
            grew = False
            for o in self.of("cred_add"):
                if RANK[o[2]] == 2 and o[1] not in r2 and (o[-1] in r2 or (MUTANT == "rank-uncapped" and o[-1] in HELD_ON)):
                    r2.add(o[1])
                    grew = True
        if MUTANT == "redeclare-kind-trusted":
            r2 = {c for c in r2 if RANK[self._last_kind(c)] == 2 or c not in self.decl}
        removed = {o[1] for o in self.of("cred_rm") if o[1] in r2 and o[-1] != o[1]
                   and (o[-1] in r2 or (MUTANT == "rank-uncapped" and o[-1] in HELD_ON))}
        # KEYDECL at rank 2: a rank-2 key's declarations by another rank-2 key
        # that is not removed must agree in kind and holder with each other
        # and with its genesis; a disagreement retires it like a removal (so
        # the phrase and last-credential rules below still hold). Its own
        # declarations, a second genesis of its own, and lower-rank
        # declarations count for nothing here: retiring P takes another live
        # rank-2 key, which could remove P anyway.
        auth = r2 - removed
        poisoned = set()
        for c in r2:
            ds = self.decl.get(c, ())
            other = {(k, h) for k, h, sg, _ in ds if sg in auth and (sg != c or MUTANT == "rank2-self-retire")}
            if MUTANT == "foreign-redeclare-poisons":
                other = {(k, h) for k, h, sg, _ in ds if sg != "OWNER" and (sg in auth or sg in self.decl)}
            gen = {(k, h) for k, h, sg, _ in ds if sg == "OWNER"}
            if other and len(other | gen) > 1:
                poisoned.add(c)
        # The phrase is the key some admitted declaration names as the phrase:
        # its genesis, or a declaration by a rank-2 key (removed or not, as the
        # store admitted it), never its own.
        self.phrases = {c for c in r2 if any(k == "phrase" and (sg == "OWNER" or (sg in r2 and sg != c))
                                             for k, _, sg, _ in self.decl.get(c, ()))}
        gone = removed | poisoned
        if MUTANT == "removal-cuts-passkey-chain":
            # what the Rust caught in the first hotfix: a removal also cuts
            # every rank-2 key reached only through the removed key
            reach = {o[1] for o in self.of("genesis") if RANK[o[2]] == 2}
            grew = True
            while grew:
                grew = False
                for o in self.of("cred_add"):
                    if RANK[o[2]] == 2 and o[1] in r2 and o[1] not in reach and o[-1] in reach and o[-1] not in gone:
                        reach.add(o[1])
                        grew = True
            gone |= r2 - reach
        passkeys_left = {c for c in r2 - gone if c not in self.phrases}
        if not passkeys_left:
            gone -= self.phrases               # the phrase stays until a passkey exists
        left = r2 - gone
        self.r2 = left if left else r2         # never remove the last rank-2 credential
        self.r2_ever = r2                      # rank-2 freezes and removals never lapse
        self.adder = {}
        r1 = set()
        for o in self.of("genesis"):
            if RANK[o[2]] == 1:
                r1.add(o[1])
                self.adder[o[1]] = "OWNER"
        grew = True
        while grew:
            grew = False
            for o in self.of("cred_add"):
                if RANK[o[2]] == 1 and o[1] not in r1 and o[1] not in self.r2 and o[-1] != o[1] \
                        and (o[-1] in self.r2 or o[-1] in r1):
                    r1.add(o[1])
                    self.adder.setdefault(o[1], o[-1])
                    grew = True
        self.r1_all = r1
        # REMOVED at rank 1: a removed owner-device key admits nothing
        # A removal stands once a rank-2 key made it: it does not lapse when
        # that key is itself removed later (rank-2 removals never lapse).
        remover2 = self.r2 if MUTANT == "removal-lapses-with-remover" else self.r2_ever
        self.removed1 = set() if MUTANT == "removed-key-adds" else {
            o[1] for o in self.of("cred_rm") if o[1] in r1 and o[-1] != o[1] and o[-1] in remover2}
        self._live_memo = {}

    def decided(self, c):
        """KEYDECL: the (kind, holder) c's deciding declarations give it, or
        None when none decide or they disagree. Tier 1: genesis and rank-2
        keys; else tier 2: c's own. Other keys' declarations (tier 3) never
        decide; they only admit c, and only where they agree with this."""
        ds = self.decl.get(c, ())
        if MUTANT in ("redeclare-holder-trusted", "first-by-hash-wins", "foreign-redeclare-poisons"):
            cand = [d for d in ds if d[2] in self.r2 or d[2] in ("OWNER", c) or d[2] in self.r1_all]
            if not cand:
                return None
            if MUTANT == "redeclare-holder-trusted":
                return cand[-1][:2]
            if MUTANT == "first-by-hash-wins":
                return min(cand, key=lambda d: H(list(d[3])))[:2]
            kh = {d[:2] for d in cand}
            return next(iter(kh)) if len(kh) == 1 else None
        tier1 = {d[:2] for d in ds if d[2] in self.r2 or d[2] == "OWNER"}
        if tier1:
            return next(iter(tier1)) if len(tier1) == 1 else None
        own = {d[:2] for d in ds if d[2] == c and RANK[d[0]] == 1}
        if MUTANT == "foreign-only-live" and not own:
            own = {d[:2] for d in ds if d[2] != c and RANK[d[0]] == 1}
        return next(iter(own)) if len(own) == 1 else None

    def tier1(self, c):
        return any(d[2] in self.r2 or d[2] == "OWNER" for d in self.decl.get(c, ()))

    def admits(self, c, kh, live):
        """A live declaration by another key admits c with (kind, holder) kh."""
        loose = MUTANT in ("redeclare-holder-trusted", "first-by-hash-wins", "foreign-redeclare-poisons",
                           "self-decl-overrides-admitter")
        for k, h, sg, _ in self.decl.get(c, ()):
            if sg == c or RANK[k] != 1 and not loose:
                continue
            if not loose and (k, h) != kh:
                continue
            if sg in self.r2 or sg == "OWNER" or sg in live or (MUTANT == "adder-not-followed" and sg in self.r1_all):
                return True
        return False

    def live1(self, cut):
        """The live rank-1 keys against `cut`: a least fixpoint, one pass per
        key added (monotone). A key is live when its deciding declarations
        agree, name it a device key on a device not cut, and it is decided at
        tier 1 or admitted by a live key whose declaration agrees with them."""
        key = frozenset(cut)
        if key in self._live_memo:
            return self._live_memo[key]
        live = set()
        grew = True
        while grew:
            grew = False
            for c in self.r1_all - live - self.removed1:
                kh = self.decided(c)
                if kh is None or kh[0] != "device" or kh[1] is None:
                    continue
                if kh[1] in cut and MUTANT != "freeze-partial":
                    continue
                if (self.tier1(c) and MUTANT not in ("redeclare-holder-trusted", "first-by-hash-wins",
                                                    "foreign-redeclare-poisons")) or self.admits(c, kh, live):
                    live.add(c)
                    grew = True
        self._live_memo[key] = live
        return live

    def held_on(self, c, cut=None):
        kh = self.decided(c) if c in self.r1_all else None
        return kh[1] if kh else None

    def r1_live(self, c, cut, seen=()):
        return c in self.live1(cut)

    def _owner_devices(self):
        """OWNERDEV: the holders named by live deciding declarations: decided
        at tier 1, or admitted by a live key (the key's own device being cut
        does not unmake it an owner device)."""
        if MUTANT == "dead-declaration-makes-owner-device":
            return {o[3] for o in self.of("cred_add") + self.of("genesis") if o[2] == "device"}
        live = self.live1(self.cut)
        out = set()
        for c in self.r1_all:
            kh = self.decided(c)
            if kh and kh[0] == "device" and kh[1] is not None and (self.tier1(c) or self.admits(c, kh, live)):
                out.add(kh[1])
        return out

    def rank(self, c):
        return 2 if c in self.r2 else 1 if c in self.r1_all else 0

    # --- freezes and removals: rank 2 first, monotone, no timestamps ---
    def _cuts(self):
        r2cut = self.r2 if MUTANT == "rank2-cuts-lapse" else self.r2_ever
        rem2 = {o[1] for o in self.of("remove") if o[-1] in r2cut}
        f2 = {f[1] for f in self.of("freeze") if f[-1] in r2cut and not (
            MUTANT == "unfreeze-any" and any(u[1] == f and self.rank(u[-1]) for u in self.of("unfreeze")))}
        cut2 = f2 | rem2
        s1a = {c for c in self.r1_all if self.r1_live(c, cut2)}
        # only rank 2 removes credentials
        # A removal by a rank-2 key already keeps the key out of live1
        # (removed1), so this only bites under the rank1-removes mutant.
        remover2 = self.r2 if MUTANT == "removal-lapses-with-remover" else self.r2_ever
        gone1 = {o[1] for o in self.of("cred_rm") if o[1] in s1a and o[-1] != o[1]
                 and (o[-1] in remover2 or (MUTANT == "rank1-removes" and o[-1] in s1a))}
        s1 = s1a - gone1
        self.s1 = s1

        def unfrozen(f):
            return any(u[1] == f and self.held_on(u[-1], cut2) != f[1] and (u[-1] in self.r2 or u[-1] in s1)
                       for u in self.of("unfreeze"))
        f1 = {f[1] for f in self.of("freeze") if f[-1] in s1 and not unfrozen(f)}
        rem1 = {o[1] for o in self.of("remove") if o[-1] in s1}
        self.f2, self.rem2 = f2, rem2
        self.frozen = f2 | f1
        self.removed = rem2 | rem1
        self.cut = self.frozen | self.removed

    def cred_ok(self, c):
        """Does owner proof by c count for anything beyond freezes and removals?"""
        if c in self.r2:
            return True
        return c in self.s1 and self.r1_live(c, self.cut)

    def device_ok(self, d):
        return d not in self.cut or (MUTANT == "freeze-partial" and d not in self.removed)

    def revoke_ok(self, o):
        g, sg = o[1], o[-1]
        if sg in DEVICES and not self.device_ok(sg):
            return False
        if g[0] != "grant":
            return False
        tgt = g[3]
        target_dev = tgt[1] if tgt[0] in ("dev", "svc") else None
        return sg == g[-1] or sg == target_dev or self.cred_ok(sg)

    # --- membership ---
    def mesh_until(self):
        return max([o[1] for o in self.of("mesh") if self.cred_ok(o[-1])], default=0)

    def owner_enrolled_until(self, d):
        """When d's enrolment with owner proof (not by key) ends; 0 if it has
        none or is cut."""
        if not self.device_ok(d):
            return 0
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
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
                if not self.owner_enrolled(rec) and MUTANT != "any-recorder":
                    continue
                if (at >= expires or at >= revoked_at) and MUTANT != "key-no-expiry":
                    continue
                valid.append((at, dev, rec))
            # settle uses by recorder time: a device is admitted when fewer than
            # `uses` distinct devices redeemed strictly earlier (ties both admitted)
            firsts = {}
            for at, dev, _ in sorted(valid):
                firsts.setdefault(dev, at)
            if d not in firsts:
                continue
            if uses is not None:
                earlier = len({x for x, t in firsts.items() if t < firsts[d]})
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
                until = min(self.owner_enrolled_until(rec) for _, dev, rec in valid if dev == d)
            if ephemeral and MUTANT != "ephemeral-forever":
                # ends on `tunlion down`, or after 30 minutes unheard by any
                # owner-enrolled member; the member signs the departure
                lefts = [x[2] for x in self.of("left") if x[1] == d and x[2] >= firsts[d]
                         and self.owner_enrolled(x[-1])]
                if lefts:
                    until = min(until, min(lefts))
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

    def member_until(self, d):
        if not self.device_ok(d):
            return 0
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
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

    def groups(self, d):
        g = {o[2] for o in self.of("tag") if o[1] == d and self.cred_ok(o[-1]) and GROUP_KIND[o[2]] == "devices"}
        kj = self.key_join(d)
        if kj and self.member_until(d) > self.now:
            g |= kj[1]
        return g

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
        if frm == ("dev", s):
            return True
        if frm[0] == "group":
            return frm[1] in self.groups(s)
        if frm in (("all",), ("mesh", "M")):
            return self.everyone(s)
        if frm == ("mesh", "L"):
            return ("lmember", s, "L") in self.set
        return False

    def grantee_until(self, frm, s):
        """How long s keeps matching the grantee `frm`: Everyone lasts while s's
        enrolment with owner proof does, a group joined by an auth key while
        that admission does; a device, a tag and a linked mesh do not end."""
        if frm in (("all",), ("mesh", "M")):
            return self.owner_enrolled_until(s)
        if frm[0] == "group":
            tagged = any(o[1] == s and o[2] == frm[1] and self.cred_ok(o[-1]) and GROUP_KIND[o[2]] == "devices"
                         for o in self.of("tag"))
            return FOREVER if tagged else self.member_until(s)
        return FOREVER

    def to_matches(self, tgt, t, svc):
        if svc is None:
            return tgt in (("dev", t), ("all",)) or (tgt[0] == "group" and tgt[1] in self.groups(t))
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

    def exception(self, t, s, verb):
        if self.local.get(t, {}).get("local_only"):
            return False
        return any(o[1:4] == (t, s, verb) and o[4] > self.now and self.cred_ok(o[-1]) and
                   (self.rank(o[-1]) == 2 or MUTANT == "exception-by-device-key")
                   for o in self.of("exception"))

    def never(self, t, verb):
        loc = self.local.get(t, {})
        remote = any(o[1:3] == (t, verb) and self.cred_ok(o[-1]) for o in self.of("never"))
        return verb in loc.get("never", ()) or (remote and MUTANT != "remote-never-ignored")

    def heard_recently(self, t):
        if not self.in_mesh(t):
            return True                              # one-shot or mesh-less devices are exempt
        if MUTANT == "no-fail-closed":
            return True
        return self.now - self.local.get(t, {}).get("last_heard", 0) <= WINDOW

    def explicit_only(self, t):
        loc = self.local.get(t, {})
        if "explicit_only" in loc:
            return loc["explicit_only"]
        return t in self.owner_devices and MUTANT != "owner-devices-open"

    def decide(self, t, s, verb, arg=None):
        loc = self.local.get(t, {})
        if not self.device_ok(t) or not self.device_ok(s):
            return False, "FREEZE"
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
        if inside and self.exception(t, s, verb) and MUTANT != "no-exception":
            return True, "EXCEPTION"
        if self.never(t, verb) and MUTANT != "rules-beat-never":
            return False, "NEVER"
        if verb == "shell" and t in self.owner_devices and not loc.get("admin_shell_open") \
                and MUTANT not in ("owner-shell-open", "rules-beat-never"):
            return False, "OWNERSHELL"
        return (True, "GRANT") if self.granted(t, s, verb, None) else (False, self.refusal(t, s, verb, None))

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
            end = max((o[4] for o in self.of("exception") if o[1:4] == (t, s, verb) and o[4] > self.now
                       and self.cred_ok(o[-1]) and self.rank(o[-1]) == 2), default=None)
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
        if allow or (reason != "NO-GRANT" and MUTANT != "ended-any-refusal"):
            return None
        verb, arg = self.basis(t, s, verb, arg)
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

def genesis(passkeys=True):
    if passkeys:
        objs = [("genesis", "pk1", "passkey", None, "OWNER"), ("cred_add", "pk2", "passkey", None, "pk1"),
                ("cred_add", "phrase", "phrase", None, "pk1"), ("cred_add", "okmac", "device", "mac", "pk1"),
                ("cred_add", "okphone", "device", "phone", "pk1"), ("mesh", FOREVER, "pk1")]
        g = "pk1"
    else:
        # the phrase is required until a passkey exists
        objs = [("genesis", "phrase", "phrase", None, "OWNER"), ("cred_add", "okmac", "device", "mac", "phrase"),
                ("cred_add", "okphone", "device", "phone", "phrase"), ("mesh", FOREVER, "phrase")]
        g = "phrase"
    objs += [("enrol", d, FOREVER, g) for d in ("mac", "pop", "dvps", "phone")]
    objs += [("tag", "mac", "laptops", g), ("tag", "pop", "servers", g),
             ("tag", "dvps", "servers", g), ("svctag", "pop", "jellyfin", "media", g),
             ("publish", "pop", "jellyfin", "pop"), ("publish", "pop", "ssh", "pop"),
             ("lmember", "bob", "L"),
             ("grant", ("all",), "files", ("all",), FOREVER, g)]
    local = {d: {"last_heard": 0, "never": set()} for d in OWN + ("solo",)}
    return objs, local


THIEF_KEYS = ("mac", "okmac", "okT", "pkT")


def random_action(rng, objs, now, thief, passkeys, drng=None):
    owner = (["pk1", "pk2", "phrase"] if passkeys else ["phrase"]) + ["okphone"]
    added = sorted({o[1] for o in objs if o[0] == "cred_add"} - set(owner) - {"okmac"})
    creds = owner + added + (["okmac"] if thief else [])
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
        g = [o for o in objs if o[0] == "grant"]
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
            c = rng.choice(("pk2", "okT", "pkT", "okZ"))
            sg = rng.choice(creds)
            if c.startswith("pk"):
                return ("obj", ("cred_add", c, "passkey", None, sg))
            # An owner-device key, held where it is honestly (or, now and then,
            # elsewhere), with its own declaration as enrolment signs it; or
            # only the key's own re-declaration, or only the adder's. The
            # choices come from `drng`, so the scenarios otherwise stay the
            # ones the rank-only model drew.
            drng = drng or rng
            holder = HELD_ON[c] if drng.random() < 0.8 else drng.choice(("pop", "x1", "mac"))
            r = drng.random()
            if r < 0.7:
                return ("objs", [("cred_add", c, "device", holder, sg), ("cred_add", c, "device", holder, c)])
            if r < 0.85:
                return ("obj", ("cred_add", c, "device", holder, c))
            return ("obj", ("cred_add", c, "device", holder, sg))
        return ("obj", ("cred_rm", rng.choice(("pk1", "pk2", "phrase", "okmac", "okphone", "okT")), rng.choice(creds)))
    if r < 0.55:
        return ("obj", ("exception", t, rng.choice(OWN), rng.choice(VERBS), now + 1, rng.choice(creds)))
    if r < 0.57:
        return ("obj", ("never", t, rng.choice(VERBS), rng.choice(creds)))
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
                 rng.choice((("freeze", rng.choice(OWN), "-"), ("cred_add", "pkT", "passkey", None, "-"))))
        digest = H(items) if rng.random() < 0.6 else H(items[:1])
        return ("obj", ("batch", items, digest, rng.choice(creds)))
    if r < 0.76:
        return ("obj", ("tag", rng.choice(OWN), rng.choice(("laptops", "servers", "ci")), rng.choice(creds)))
    if r < 0.79:
        d = rng.choice(("pop", "dvps", "mac"))
        return ("obj", ("publish", d, rng.choice(list(SERVICES[d])), rng.choice((d, d, rng.choice(OWN)))))
    if r < 0.83:
        return ("steal",)
    if r < 0.92:
        return ("local", rng.choice(OWN + ("solo",)),
                rng.choice(("never", "admin_shell_open", "explicit_only", "local_only", "heard", "heard")),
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

def strip(objs, pred):
    return [o for o in objs if not pred(o)]


def keys_of(e, d):
    """d's device key, owner keys held on d, and every key added through them."""
    keys = {d} | {c for c in e.r1_all if e.held_on(c) == d}
    grew = True
    while grew:
        grew = False
        for c in e.r1_all - keys:
            # added through them: every key that could admit it is among them
            if c in e.r2:
                continue
            ds = e.decl.get(c, ())
            if any(sg in e.r2 or sg == "OWNER" for _, _, sg, _ in ds):
                continue
            kh = e.decided(c)
            admitters = {sg for k, h, sg, _ in ds if sg != c and (k, h) == kh and sg in e.r1_all}
            if admitters and admitters <= keys:
                keys.add(c)
                grew = True
    return keys


def truth(objs, dirty, passkeys):
    """What the owner knows, computed from raw objects and the knowledge of which
    objects the thief signed; never from the engine. Rank-2 freezes and removals
    never lapse, even when their credential is later removed."""
    honest2 = {"pk1", "pk2", "phrase"} if passkeys else {"phrase"}
    cut = {o[1] for o in objs if o[0] in ("freeze", "remove") and o[-1] in honest2 and o not in dirty}
    honest_enrolled = {o[1] for o in objs if o[0] == "enrol" and o[-1] in honest2 | {"okphone"}}
    return {"cut": cut, "honest_enrolled": honest_enrolled, "honest2": honest2}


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
            if k[5] and any(x[0] == "left" and x[1] == d and r[4] <= x[2] <= now and x[-1] in tr["honest_enrolled"]
                            and x[-1] not in tr["cut"] for x in objs):
                continue                          # an ephemeral device that left
            return True
    return False


def check_decision(e, objs, local, now, q, got, tr):
    t, s, verb, arg = q
    allow, reason = got
    loc = local.get(t, {})
    if not allow:
        if e.device_ok(t) and e.device_ok(s) and e.shares_mesh(t, s) and verb in VERBS \
                and not loc.get("local_only") and any(
                    o[0] == "exception" and o[1:4] == (t, s, verb) and o[4] > now and e.rank(o[-1]) == 2
                    and e.cred_ok(o[-1]) for o in e.objs):
            return f"LIVE violated: {t} refuses {s} {verb} despite a live passkey exception ({reason})"
        if verb in ("files", "folders") and e.device_ok(t) and e.device_ok(s):
            inside = e.shares_mesh(t, s)
            if inside and not e.never(t, verb):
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
        if loc.get("explicit_only", t in e.owner_devices):
            return f"EXPOSE violated: explicit-only {t} reached on port {arg} without exposing it"
        if inside == "M" and not any(o[0] == "enrol" and o[1] == s and e.cred_ok(o[-1]) for o in e.objs):
            return f"EXPOSE violated: key-joined {s} reached an unexposed port on {t}"
        if not inside:
            return "EXPOSE violated: an outsider reached a port without a published service"
        return None
    if reason == "EXCEPTION":
        if not any(o[0] == "exception" and o[1:4] == (t, s, verb) and o[4] > now and e.rank(o[-1]) == 2
                   and e.cred_ok(o[-1]) for o in e.objs):
            return f"NEVER violated: {t} lets {s} {verb} through on an exception no passkey made"
        return None
    if verb in loc.get("never", ()) or any(o[0] == "never" and o[1:3] == (t, verb) and e.cred_ok(o[-1])
                                          for o in e.objs):
        return f"NEVER violated: {t} allows {s} {verb} although its never switch is on"
    if verb == "shell" and t in e.owner_devices and not loc.get("admin_shell_open"):
        return f"OWNERSHELL violated: owner device {t} allows shell to {s}"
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
        if all(g[1] in (("all",), ("mesh", "M")) for g in live):
            return f"KEYJOIN violated: key-joined {s} reached through Everyone"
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
    lapsed = [g[4] for g in e.matching(t, s, verb, arg) if g not in e.revoked and g[4] <= e.now]
    if ea is not None and (got[0] or got[1] != "NO-GRANT"):
        return f"ENDED violated: {t} {s} {verb} {arg or ''} decides {got} but ended_at says {ea}"
    if ea is not None and ea not in lapsed:
        return f"ENDED violated: {t} {s} {verb} {arg or ''} names end {ea}, which no unrevoked lapsed grant has"
    if not got[0] and got[1] == "NO-GRANT" and ea != max(lapsed, default=None):
        return f"ENDED violated: {t} {s} {verb} {arg or ''} ended_at {ea}, but the lapsed grants end {lapsed}"
    return None


def check_route_prefix(e, t, s, prefix):
    if not e.route_prefix_allowed(t, s, prefix):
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
    # a key an owner-device key added (and that declared itself) is cut with
    # the device of the key that added it, back to rank 2
    added = [("cred_add", "okZ", "device", "x1", "okmac"), ("cred_add", "okZ", "device", "x1", "okZ"),
             ("enrol", "ci1", FOREVER, "okZ")]
    if Engine(objs + added, local, 5).member_until("ci1") <= 5:
        return "LIVE violated: an enrolment by a key an owner-device key added does not count"
    if Engine(objs + added + [("freeze", "mac", "pk1")], local, 5).member_until("ci1") > 5:
        return "FREEZE violated: a key added by a frozen device's key still enrols"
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
    o = objs + [("never", "pop", "shell", "pk1"), ("exception", "pop", "dvps", "shell", 8, "pk1")]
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


def run_scenarios(n=300, steps=25, seed=20261202, collect=None):
    err = fixed_cases()
    if err:
        return err
    rng = random.Random(seed)
    pick = random.Random(seed + 1)          # sampling for vectors never shifts the scenarios
    pick2 = random.Random(seed + 2)         # nor does sampling the route-prefix rows
    drng = random.Random(seed + 3)          # nor do the declarations' holders
    for i in range(n):
        passkeys = i % 2 == 0
        objs, local = genesis(passkeys)
        now, thief = 0, False
        dirty = set()
        for step in range(steps):
            act = random_action(rng, objs, now, thief, passkeys, drng)
            if act[0] in ("obj", "objs"):
                for o in act[1] if act[0] == "objs" else [act[1]]:
                    objs.append(o)
                    if thief and o[-1] in THIEF_KEYS:
                        dirty.add(o)
            elif act[0] == "steal":
                thief = True
            elif act[0] == "local":
                apply_local(local, act[1], act[2], act[3], now)
            else:
                now += act[1]
            loc = {d: dict(x) for d, x in local.items()}
            e = Engine(objs, loc, now)
            tr = truth(objs, dirty, passkeys)
            # FREEZE (strip): nothing signed by a cut device's keys counts. A device
            # cut only at rank 1 keeps its own freezes, removals and credential
            # changes standing (two owner devices freezing each other both hold).
            for d in sorted(e.cut):
                keys = keys_of(e, d)
                keep_kinds = () if d in e.f2 or d in e.rem2 else \
                    ("freeze", "remove", "unfreeze", "cred_add", "cred_rm")
                e2 = Engine(strip(expand(objs, MUTANT), lambda o: (o[-1] in keys and o[0] not in keep_kinds)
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
            # KEYDECL and OWNERDEV, from the raw declarations: a live rank-1
            # key is held where a declaration by another key that counts names
            # it, and every owner device is named so. What counts is A2's rule,
            # computed here on its own: rank 2, or a key some counting key
            # declared on a device not cut; a removed owner-device key's
            # declarations count for nothing (REMOVED)
            decls = [o for o in e.objs if o[0] in ("genesis", "cred_add") and o[2] == "device" and o[-1] != o[1]]
            rm_now = {o[1] for o in e.objs if o[0] == "cred_rm" and o[1] in e.r1_all and o[-1] in e.r2 and o[-1] != o[1]}
            counting, grew = set(e.r2) | {"OWNER"}, True
            while grew:
                grew = False
                for o in decls:
                    if o[1] not in counting and o[-1] in counting and o[-1] not in rm_now and o[3] not in e.cut:
                        counting.add(o[1])
                        grew = True
            named = {}
            for o in decls:
                if o[-1] in counting:
                    named.setdefault(o[1], set()).add(o[3])
            for c in e.r1_all:
                if e.cred_ok(c) and e.held_on(c) not in named.get(c, ()):
                    return f"KEYDECL violated: {c} is held on {e.held_on(c)}, which no key that added it named [scenario {i} step {step}]"
            stray = e.owner_devices - set().union(*named.values())
            if stray:
                return f"OWNERDEV violated: {sorted(stray)} is an owner device no counting declaration names [scenario {i} step {step}]"
            cut2 = e.f2 | e.rem2
            for c in e.r1_all:
                if e.r1_live(c, cut2) and c not in e.s1 and not any(
                        o[0] == "cred_rm" and o[1] == c and o[-1] in e.r2 for o in e.objs):
                    return f"ESCALATE violated: {c} was removed by a rank-1 key [scenario {i} step {step}]"
            if passkeys and not {"pk1"} <= e.r2 | {o[1] for o in objs if o[0] == "cred_rm" and o[-1] in e.r2_ever}:
                return f"ESCALATE violated: a passkey was removed by a key that may not [scenario {i} step {step}]"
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

def thief_objects(g):
    return [
        ("unfreeze", ("freeze", "mac", g), "okmac"),
        ("cred_add", "pkT", "passkey", None, "okmac"),
        ("cred_add", "okT", "device", "eve", "okmac"),
        ("cred_add", "okT", "device", "eve", "okT"),          # okT declares itself, as enrolment does
        ("cred_rm", g, "okmac"),
        ("cred_rm", "okphone", "okmac"),
        ("freeze", "pop", "okmac"),
        ("enrol", "x1", FOREVER, "okmac"),
        ("grant", ("dev", "x1"), "shell", ("all",), FOREVER, "okmac"),
        ("grant", ("dev", "mac"), "files", ("dev", "pop"), FOREVER, "mac"),
        ("enrol", "x1", FOREVER, "okT"),
        ("freeze", "phone", "okT"),
        ("remove", "dvps", "okT"),
        ("authkey", "kT", ("ci",), None, FOREVER, False, "pub-kT", "okmac"),
        ("redeem", "kT", "ci1", 1, 5, "sig:pub-kT", "mac"),
    ] + redeclarations(g)


def redeclarations(g):
    """KEYDECL: re-declarations a device-held owner key can sign of keys that
    already exist: okmac of itself on another device (two holders, whose
    hashes sort after and before the owner's declaration), of the highest
    credential as a device key, and of okphone on pop."""
    return [
        ("cred_add", "okmac", "device", "eve", "okmac"),
        ("cred_add", "okmac", "device", "pop", "okmac"),
        ("cred_add", g, "device", "mac", "okmac"),
        ("cred_add", "okphone", "device", "pop", "okmac"),
    ]


def adversarial_check():
    n = 0
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        for d in local:
            local[d]["last_heard"] = 10
        g = "pk1" if passkeys else "phrase"
        honest2 = {"pk1", "pk2", "phrase"} if passkeys else {"phrase"}
        base = objs + [("freeze", "mac", g)]
        th = thief_objects(g)
        for k in range(len(th) + 1):
            for subset in itertools.combinations(th, k):
                n += 1
                e = Engine(base + list(subset), local, 10)
                if "mac" not in e.frozen:
                    return n, "FREEZE violated: the thief lifted the owner's freeze of the Mac"
                if not honest2 <= e.r2 or "pkT" in e.r2:
                    return n, "ESCALATE violated: the thief changed the passkeys or the phrase"
                if e.cut & {"pop", "phone", "dvps"}:
                    return n, "FREEZE violated: a key the thief holds or added froze or removed a device"
                if e.cred_ok("okT") or e.cred_ok("okmac") or not e.cred_ok("okphone"):
                    return n, "FREEZE violated: a key the thief holds still signs, or the thief removed okphone"
                if e.member_until("x1") > 10 or e.member_until("ci1") > 10:
                    return n, "FREEZE violated: an enrolment by the thief's keys counts"
                if e.decide("pop", "mac", "files")[0] or e.decide("dvps", "x1", "shell")[0]:
                    return n, "FREEZE violated: the stolen device or its additions are still allowed"
                if not e.owner_devices <= set(OWNER_DEVICES):
                    return n, f"OWNERDEV violated: {sorted(e.owner_devices - set(OWNER_DEVICES))} made an owner device"
        # the probe cases: a rank-1 key cannot remove a credential, so the
        # owner's other owner device can still freeze the stolen Mac; and a
        # rank-2 freeze outlives the removal of the credential that signed it
        e = Engine(objs + [("cred_rm", "okphone", "okmac"), ("freeze", "mac", "okphone")], local, 10)
        if not e.cred_ok("okphone") or "mac" not in e.frozen:
            return n, "ESCALATE violated: the thief's owner key removed okphone before it could freeze the Mac"
        if passkeys:
            e = Engine(objs + [("freeze", "mac", "pk2"), ("cred_rm", "pk2", "pk1")], local, 10)
            if "mac" not in e.frozen:
                return n, "FREEZE violated: a passkey freeze lapsed when the passkey was removed"
        # before the owner acts: the thief can enrol (the honest risk) but never escalate
        for k in range(len(th) + 1):
            for subset in itertools.combinations(th[:5], min(k, 5)):
                n += 1
                e = Engine(objs + list(subset), local, 10)
                if not honest2 <= e.r2 or "pkT" in e.r2:
                    return n, "ESCALATE violated: a device-held owner key changed the passkeys or the phrase"
    return n, None


# --- KEYDECL: re-declarations of existing keys ------------------------------------

def keydecl_check():
    """Exhaustive over the re-declarations a device-held owner key can sign
    before the owner acts, and fixed cases for the tiers: a key only foreign
    signers declared, its own declaration, two of its own that disagree, a
    re-kind by the highest authority, and a key two owner devices added."""
    n = 0
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        for d in local:
            local[d]["last_heard"] = 10
        g = "pk1" if passkeys else "phrase"
        honest2 = {"pk1", "pk2", "phrase"} if passkeys else {"phrase"}
        red = redeclarations(g)
        for k in range(len(red) + 1):
            for subset in itertools.combinations(red, k):
                n += 1
                e = Engine(objs + list(subset), local, 10)
                if not honest2 <= e.r2:
                    return n, "ESCALATE violated: a device-held owner key re-declared a passkey or the phrase"
                if e.held_on("okmac") != "mac" or e.held_on("okphone") != "phone":
                    return n, "KEYDECL violated: a re-declaration below the highest authority moved an owner key"
                if not (e.cred_ok("okmac") and e.cred_ok("okphone")):
                    return n, "KEYDECL violated: a re-declaration below the highest authority retired an owner key"
                if e.owner_devices != {"mac", "phone"}:
                    return n, f"OWNERDEV violated: owner devices {sorted(e.owner_devices)}"
        add = ("cred_add", "okZ", "device", "x1", "okphone")
        own = ("cred_add", "okZ", "device", "x1", "okZ")
        cases = [
            # (name, objects, okZ counts, x1 an owner device)
            ("foreign-only", [add], False, False),
            ("self-declared", [add, own], True, True),
            ("self-disagrees", [add, own, ("cred_add", "okZ", "device", "pop", "okZ")], False, False),
            ("self-only", [own], False, False),
            ("two-adders", [add, own, ("cred_add", "okZ", "device", "x1", "okmac"), ("freeze", "mac", g)], True, True),
            ("two-adders-cut", [add, own, ("cred_add", "okZ", "device", "x1", "okmac"), ("freeze", "mac", g),
                                ("freeze", "phone", g)], False, False),
            ("adder-cut", [add, own, ("freeze", "phone", g)], False, False),
            # REMOVED-STOPS: removing the key that added it cuts it, and x1
            # is no owner device (a removed key adds nothing that counts)
            ("adder-removed", [("cred_rm", "okphone", g), add, own], False, False),
            ("adder-removed-cut", [("cred_rm", "okphone", g), add, own, ("freeze", "x1", g)], False, False),
        ]
        for name, extra, counts, owner in cases:
            n += 1
            e = Engine(objs + extra, local, 10)
            if e.cred_ok("okZ") != counts or ("x1" in e.owner_devices) != owner:
                return n, (f"KEYDECL violated: {name}: okZ {'counts' if e.cred_ok('okZ') else 'does not count'}, "
                           f"x1 {'is' if 'x1' in e.owner_devices else 'is not'} an owner device")
        # Another rank-2 key T re-declaring a rank-2 key P differently retires
        # no more than T's removal of P would: under the same phrase and
        # last-credential rules, everything the removal keeps stays. P's own
        # re-declaration retires nothing (a credential cannot remove itself).
        r2keys = ["pk1", "pk2", "phrase"] if passkeys else ["phrase"]
        for t in r2keys:
            for p in r2keys:
                for kind, holder in (("device", "mac"), ("phrase", None), ("passkey", None)):
                    for extra in ([], [("cred_rm", "pk2", "pk1")] if passkeys else []):
                        n += 1
                        decl = ("cred_add", p, kind, holder, t)
                        e = Engine(objs + extra + [decl], local, 10)
                        if decl in objs or (kind, holder) == next(
                                (o[2], o[3]) for o in objs if o[0] in ("genesis", "cred_add") and o[1] == p):
                            continue
                        same = Engine(objs + extra + ([("cred_rm", p, t)] if t != p else []), local, 10)
                        # never more: what removal keeps, it keeps (once T is
                        # removed its removals stand but its declarations count
                        # for nothing; a re-declaration as the phrase can only
                        # bring the phrase rule into play, keeping more)
                        keys = r2keys + ["okmac", "okphone"]
                        if not e.r2 >= same.r2 or any(same.cred_ok(c) and not e.cred_ok(c) for c in keys):
                            return n, (f"KEYDECL violated: {t}'s re-declaration of {p} as {kind} does more than "
                                       f"its removal would: {sorted(e.r2)} against {sorted(same.r2)}")
        # its own declaration naming another device than the key that added it
        # named: it counts for nothing, frozen device or not, and makes no
        # owner device
        elsewhere = ("cred_add", "okZ", "device", "pop", "okZ")
        for extra in ([], [("freeze", "x1", g)]):
            n += 1
            e = Engine(objs + [add, elsewhere] + extra, local, 10)
            if e.cred_ok("okZ") or "pop" in e.owner_devices or "x1" in e.owner_devices:
                return n, "KEYDECL violated: a key's own declaration moved it off the device its adder named"
        # a second genesis of the root key, of another kind, retires nothing
        n += 1
        e = Engine(objs + [("genesis", g, "passkey" if g == "phrase" else "phrase", None, "OWNER")], local, 10)
        if g not in e.r2:
            return n, "KEYDECL violated: a second genesis retired the root key"
        if passkeys:
            # the phrase stays the phrase when the key that added it is removed
            # (as on main): pk1 and the phrase remove each other, the phrase
            # removes pk2; only the phrase stays
            n += 1
            e = Engine(objs + [("cred_rm", "pk1", "phrase"), ("cred_rm", "phrase", "pk1"), ("cred_rm", "pk2", "phrase")],
                       local, 10)
            if e.r2 != {"phrase"}:
                return n, f"KEYDECL violated: the phrase rule changed: rank 2 is {sorted(e.r2)}, not ['phrase']"
        # liveness is a fixpoint: many keys declaring each other under a cut
        # key decide in bounded time
        n += 1
        clique = [f"okC{i}" for i in range(12)]
        many = [("freeze", "mac", g)]
        for c in clique:
            many += [("cred_add", c, "device", "x1", "okmac"), ("cred_add", c, "device", "x1", c)]
            many += [("cred_add", d, "device", "x1", c) for d in clique if d != c]
        t0 = time.time()
        e = Engine(objs + many, local, 10)
        if any(e.cred_ok(c) for c in clique) or time.time() - t0 > 5:
            return n, f"KEYDECL violated: a clique under a cut key counts, or took {time.time() - t0:.1f} s"
        # the highest authority re-declaring an owner-device key as a passkey
        # retires it; it is not promoted
        n += 1
        e = Engine(objs + [("cred_add", "okmac", "passkey", None, g)], local, 10)
        if "okmac" in e.r2 or e.cred_ok("okmac") or "mac" in e.owner_devices:
            return n, "KEYDECL violated: a re-kind by the highest authority left the key counting"
    # REMOVAL-RETIRES: a passkey's removal retires it whenever it is not the
    # last rank-2 credential, so the last-credential fallback can never mask
    # a removal that voided itself
    n += 1
    objs, local = genesis(True)
    for d in local:
        local[d]["last_heard"] = 10
    for target, by in (("pk1", "pk2"), ("pk2", "pk1"), ("pk1", "phrase")):
        e = Engine(objs + [("cred_rm", target, by), ("enrol", "x1", FOREVER, target)], local, 10)
        if e.cred_ok(target) or e.member_until("x1") > 10:
            return n, f"REMOVED violated: {by}'s removal of {target} did not retire it"
        if not e.cred_ok(by):
            return n, f"REMOVED violated: {by}'s removal of {target} retired {by} too"
        # ... and so does a retirement by a conflicting re-declaration
        if by != "phrase":
            e = Engine(objs + [("cred_add", target, "device", "mac", by), ("enrol", "x1", FOREVER, target)], local, 10)
            if e.cred_ok(target) or e.member_until("x1") > 10:
                return n, f"REMOVED violated: {by}'s re-declaration of {target} did not retire it"
            if not e.cred_ok(by):
                return n, f"REMOVED violated: {by}'s re-declaration of {target} retired {by} too"
    # A removal stands once a rank-2 key made it: pk2 removes okphone, then
    # pk1 removes pk2; okphone stays removed and what it added stays out
    o = objs + [("cred_add", "okZ", "device", "x1", "okphone"), ("cred_add", "okZ", "device", "x1", "okZ"),
                ("cred_rm", "okphone", "pk2"), ("cred_rm", "pk2", "pk1")]
    e = Engine(o, local, 10)
    if e.cred_ok("okphone") or e.cred_ok("okZ") or "x1" in e.owner_devices:
        return n, "REMOVED violated: a removal lapsed when the key that made it was removed"
    # ... also when the phrase removes the remover (on this mesh the phrase is
    # rank 2 and rank-2 removals never lapse). A removal goes by key: adding
    # the same key again does not bring it back; the remedy is a new key.
    e = Engine(objs + [("cred_rm", "okphone", "pk2"), ("cred_rm", "pk2", "phrase")], local, 10)
    if e.cred_ok("okphone"):
        return n, "REMOVED violated: a removal lapsed when the phrase removed the key that made it"
    # REMOVED: a removed owner-device key adds nothing that counts
    n += 1
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        for d in local:
            local[d]["last_heard"] = 10
        g = "pk1" if passkeys else "phrase"
        later = [("cred_add", "okZ", "device", "x1", "okphone"), ("cred_add", "okZ", "device", "x1", "okZ"),
                 ("enrol", "x1", FOREVER, "okZ")]
        e = Engine(objs + [("cred_rm", "okphone", g)] + later, local, 10)
        if e.cred_ok("okZ") or e.member_until("x1") > 10 or "x1" in e.owner_devices:
            return n, "REMOVED violated: a key added by a removed owner-device key counts"
    return n, None


# --- STOLEN: what the thief enrolled is cut; the owner keeps what was theirs --------

def stolen_check():
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        for d in local:
            local[d]["last_heard"] = 10
        g = "pk1" if passkeys else "phrase"
        before = [("enrol", "ci1", FOREVER, "okmac")]        # the owner, on the Mac, before the theft
        after = [("enrol", "x1", FOREVER, "okmac")]          # the thief, after it
        for keep in (False, True):
            o = objs + before + after + [("freeze", "mac", g)]
            if keep:
                o.append(("enrol", "ci1", FOREVER, g))       # the owner re-signs what they keep
            if MUTANT == "keep-all":
                o.append(("enrol", "x1", FOREVER, g))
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
        (items + (("cred_add", "pkT", "passkey", None, "-"),), None, False),
    ]
    for its, digest, applies in cases:
        digest = digest or H(its)
        e = Engine(objs + [("batch", its, digest, "pk2")], local, 0)
        frozen = "dvps" in e.frozen
        granted = e.decide("pop", "phone", "folders")[0]
        if frozen != applies or granted != applies:
            return "BATCH violated: a batch applied in part, or a forbidden batch applied"
        if "pkT" in e.r2:
            return "BATCH violated: a batch added a credential"
    return None


# --- auth keys: redemption, recorders, use counts ---------------------------------------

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


# --- requests -------------------------------------------------------------------------
# A request proposes (verb, targets, until). The answer shows a scope and grants
# exactly what it shows: it may narrow time, verb or targets; it may widen only
# by showing the wider scope (visible=True).

REQ_TTL = {"shell": 1, "files": 3}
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
            expired = now - made >= REQ_TTL[verb] and mutant != "no-expiry"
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
        if p_now - p_req[5] >= REQ_TTL[p_req[2]]:
            return "REQUEST violated: an expired request was answered"
    if label in ("answer", "decline") and shown:
        return "REQUEST violated: an answered request still shows on another device"
    return None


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
    shell = ("grant", ("device", "mac"), "files", ("device", "dvps"), FOREVER)
    frz = ("freeze", "phone")
    batch_pk2 = ("batch", (shell + ("pop",), ("tag", "x1", "ci", "pop")), None, "pk2")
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
# lowest sequence number by `prev`: a gap, a fork (two entries at one sequence number), an
# entry that does not name its predecessor, or an entry off the walk is a rewrite. The
# head this device held from an earlier exchange must lie on the walk, else it is a
# rewrite (another hash at that length) or a truncation (the walk is shorter, or starts
# above it). On any alert NO entry counts: the owner decides, nothing is shown as fact.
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
            alert = ("rewritten", seq)
            break
        walk.append(e)
        prev, seq = e[2], seq + 1
    if alert is None and mutant != "fork-first":
        off = sorted(e for e in entries if e not in walk)
        if off:
            alert = ("rewritten", off[0][0])
    if alert is None and held and held[0] > 0 and mutant != "skip-held":
        idx = held[0] - 1 - start
        if idx < 0 or idx >= len(walk):
            alert = ("truncated", held[0] - 1)
        elif walk[idx][2] != held[1]:
            alert = ("rewritten", held[0] - 1)
    return ([] if alert else walk), alert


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


HISTVIEW_MUTANTS = [
    ("no-link", "an entry counts by its sequence number without naming its predecessor"),
    ("fork-first", "of two entries at one sequence number the first counts, and entries off the walk are ignored"),
    ("skip-held", "the held head is not checked against the walk"),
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
    ("rules-beat-never", "NEVER|OWNERSHELL", "a rule overrides a device's never switch"),
    ("remote-never-ignored", "NEVER", "a never set with owner proof is ignored"),
    ("no-exception", "LIVE", "a passkey exception is not honoured"),
    ("exception-by-device-key", "NEVER", "an owner key on a device can make an exception"),
    ("owner-shell-open", "OWNERSHELL", "owner devices are open to shell"),
    ("owner-devices-open", "EXPOSE", "owner devices expose every listening port to the mesh"),
    ("key-lan", "EXPOSE", "key-joined devices reach every listening port like owner-enrolled ones"),
    ("no-fail-closed", "FAILCLOSED", "outsiders are admitted by a device that has not heard from its mesh"),
    ("freeze-partial", "FREEZE", "a freeze stops the device but not what its keys sign"),
    ("adder-not-followed", "FREEZE", "a key added by a frozen device's key keeps signing"),
    ("grant-other-side", "GRANT", "a device grants on another device"),
    ("local-only-ignored", "GRANT", "owner proof decides for a device that takes only local decisions"),
    # pairing again revokes the earlier pair's grants, so the fixed INTRO
    # case (repair-live) sees an ignored revoke first
    ("revoke-ignored", "REVOKE|INTRO", "a revoked grant still counts"),
    ("route-own-and-overlay", "FILTER", "a route grant covers an own, overlay or special address"),
    ("rank2-cuts-lapse", "FREEZE", "a rank-2 freeze lapses when its credential is removed"),
    ("rank1-removes", "ESCALATE", "a rank-1 key removes a credential"),
    ("ephemeral-forever", "KEYJOIN", "an ephemeral enrolment outlives the device's departure"),
    ("self-left-ignored", "KEYJOIN", "a device that left keeps its key membership in its own view"),
    ("key-in-everyone", "KEYJOIN", "a key-joined device is part of Everyone"),
    ("unvalidated-key", "KEYJOIN", "a redemption without the key's secret admits a device"),
    ("any-recorder", "KEYJOIN", "a redemption recorded by any device counts"),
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
ADVERSARIAL_MUTANTS = [
    ("unfreeze-any", "FREEZE", "the thief's owner key lifts the owner's freeze"),
    ("rank-uncapped", "ESCALATE", "a device-held key adds or removes passkeys or the phrase"),
    ("freeze-partial", "FREEZE", "a frozen device's owner key keeps signing"),
    ("adder-not-followed", "FREEZE", "a key the thief added keeps signing after the freeze"),
]
AUTHKEY_MUTANTS = [
    ("uses-by-name", "a use count settled by name order instead of recorder time"),
    ("any-recorder", "a device that is not owner-enrolled records a redemption"),
    ("unvalidated-key", "a redemption without the key's secret counts"),
]
REQUEST_MUTANTS = [
    ("answer-stale", "an answer to a replaced request applies"),
    ("widen-unseen", "an answer grants more than it showed"),
    ("no-expiry", "requests never expire"),
    ("no-clear", "an answered request keeps showing elsewhere"),
    ("stranger-asks", "an un-introduced party can ask"),
    ("ask-already-allowed", "a request for something already allowed"),
]
FILTER_MUTANTS = [
    ("filter-icmp-any", "any ICMP error passes, not only those embedding our flows"),
    ("filter-no-src", "the inner source is not checked"),
    ("filter-no-conntrack", "any foreign source to our address passes as 'return traffic'"),
    ("filter-no-dst", "packets for other addresses pass without a route grant"),
    ("filter-route-own", "a route grant reaches one of the router's own addresses, bypassing its port rules"),
    ("filter-relay-lan", "a port the overlay address relays to localhost is asked by the LAN rule"),
]
KEYDECL_MUTANTS = [
    ("redeclare-holder-trusted", "FREEZE|KEYDECL", "a key's holder comes from its latest declaration"),
    ("redeclare-kind-trusted", "ESCALATE|KEYDECL", "a key's kind comes from its latest declaration, whoever signed it"),
    ("foreign-redeclare-poisons", "ESCALATE|KEYDECL", "every live declaration decides: a foreign one retires the key"),
    ("first-by-hash-wins", "FREEZE|KEYDECL", "of disagreeing declarations the one whose hash sorts first decides"),
    ("dead-declaration-makes-owner-device", "OWNERDEV", "every declared holder is an owner device"),
    ("foreign-only-live", "KEYDECL", "a key only foreign signers declared counts"),
    ("self-decl-overrides-admitter", "KEYDECL", "a key's own declaration decides its holder whatever its adder named"),
    ("rank2-self-retire", "KEYDECL", "a rank-2 key's own conflicting declaration retires it (it could not remove itself)"),
    ("removed-key-adds", "KEYDECL|REMOVED", "a removed owner-device key still adds keys that count"),
    ("removal-cuts-passkey-chain", "KEYDECL|REMOVED", "a passkey removal cuts every passkey it added, voiding itself"),
    ("removal-lapses-with-remover", "KEYDECL|REMOVED", "a removal lapses when the key that made it is removed"),
]
BATCH_MUTANTS = [("batch-partial", "part of a tampered batch applies"),
                 ("batch-allows-cred", "a batch adds a credential")]

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_vectors.json")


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
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        g = "pk1" if passkeys else "phrase"
        for d in local:
            local[d]["last_heard"] = 5
        if passkeys:
            for verb in VERBS:
                row("exception", objs + [("exception", "pop", "dvps", verb, 9, "pk1")], local, 5,
                    ("pop", "dvps", verb, None))
                row("exception-on-never", objs + [("exception", "pop", "dvps", verb, 9, "pk2"),
                                                  ("never", "pop", verb, "pk1")], local, 5, ("pop", "dvps", verb, None))
                row("exception-ended", objs + [("exception", "pop", "dvps", verb, 4, "pk1")], local, 5,
                    ("pop", "dvps", verb, None))
                row("exception-by-device-key", objs + [("exception", "pop", "dvps", verb, 9, "okmac")], local, 5,
                    ("pop", "dvps", verb, None))
            row("owner-shell-exception", objs + [("exception", "mac", "pop", "shell", 9, "pk1")], local, 5,
                ("mac", "pop", "shell", None))
            row("rank2-freeze-never-lapses", objs + [("freeze", "dvps", "pk2"), ("cred_rm", "pk2", "pk1")], local, 5,
                ("pop", "dvps", "files", None))
        row("rank1-cannot-remove", objs + [("cred_rm", "okphone", "okmac"), ("enrol", "x1", FOREVER, "okphone")],
            local, 5, ("pop", "x1", "files", None))
        row("rank1-cut-key-void", objs + [("freeze", "mac", g), ("enrol", "x1", FOREVER, "okmac")], local, 5,
            ("pop", "x1", "files", None))
        row("mutual-rank1", objs + [("freeze", "phone", "okmac"), ("freeze", "mac", "okphone")], local, 5,
            ("pop", "mac", "files", None))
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
            row("loopback-by-exception", objs + [("never", "pop", "shell", "pk1"),
                                                 ("exception", "pop", "dvps", "shell", 8, "pk1")],
                local, 5, ("pop", "dvps", "connect", ("lo", 9000)))
            row("until-exception", objs + [("never", "pop", "shell", "pk1"),
                                           ("exception", "pop", "dvps", "shell", 8, "pk1")],
                local, 5, ("pop", "dvps", "shell", None))
        # KEYDECL: an owner key re-declaring itself, a key only foreign signers
        # declared, its own declaration, two of its own that disagree, a
        # re-kind by the highest authority; OWNERDEV: a foreign re-declaration's
        # holder is no owner device, a self-declared key's holder is.
        q = ("pop", "x1", "files", None)
        ex1 = ("enrol", "x1", FOREVER, "okmac")
        row("keydecl-self-redeclare", objs + [("cred_add", "okmac", "device", "pop", "okmac"), ("freeze", "mac", g), ex1],
            local, 5, q, expect=(False, "NOCHAIN"))
        row("keydecl-self-redeclare-live", objs + [("cred_add", "okmac", "device", "pop", "okmac"), ex1], local, 5, q,
            expect=(True, "GRANT"))
        add = ("cred_add", "okZ", "device", "x1", "okphone")
        own = ("cred_add", "okZ", "device", "x1", "okZ")
        ez = ("enrol", "x1", FOREVER, "okZ")
        row("keydecl-foreign-only", objs + [add, ez], local, 5, q, expect=(False, "NOCHAIN"))
        # REMOVED: what a removed owner-device key adds does not count
        row("keydecl-removed-adder", objs + [("cred_rm", "okphone", g), add, own, ez], local, 5, q,
            expect=(False, "NOCHAIN"))
        row("keydecl-self-declared", objs + [add, own, ez], local, 5, q, expect=(True, "GRANT"))
        row("keydecl-self-disagrees", objs + [add, own, ("cred_add", "okZ", "device", "pop", "okZ"), ez], local, 5, q,
            expect=(False, "NOCHAIN"))
        row("keydecl-rekind", objs + [("cred_add", "okmac", "passkey", None, g), ex1], local, 5, q,
            expect=(False, "NOCHAIN"))
        if passkeys:
            # another rank-2 key re-declaring pk1 retires it, as its removal
            # would; pk1's own re-declaration retires nothing
            e1 = ("enrol", "x1", FOREVER, "pk1")
            row("keydecl-rank2-redeclare", objs + [("cred_add", "pk1", "device", "mac", "pk2"), e1], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("keydecl-rank2-remove", objs + [("cred_rm", "pk1", "pk2"), e1], local, 5, q, expect=(False, "NOCHAIN"))
            # a removal stands once made: removing the remover later does not
            # bring the removed key back
            row("keydecl-removal-outlives-remover", objs + [("cred_rm", "okphone", "pk2"), ("cred_rm", "pk2", "pk1"),
                                                             ("enrol", "x1", FOREVER, "okphone")], local, 5, q,
                expect=(False, "NOCHAIN"))
            row("keydecl-rank2-self-redeclare", objs + [("cred_add", "pk1", "device", "mac", "pk1"), e1], local, 5, q,
                expect=(True, "GRANT"))
        row("keydecl-rekind-foreign", objs + [("cred_add", g, "device", "mac", "okmac"), ("enrol", "x1", FOREVER, g)],
            local, 5, q, expect=(True, "GRANT"))
        shell_pop = ("grant", ("dev", "dvps"), "shell", ("dev", "pop"), FOREVER, "pop")
        row("ownerdev-foreign-redeclare", objs + [("cred_add", "okphone", "device", "pop", "okmac"), shell_pop],
            local, 5, ("pop", "dvps", "shell", None), expect=(True, "GRANT"))
        shell_x1 = ("grant", ("dev", "dvps"), "shell", ("dev", "x1"), FOREVER, "x1")
        row("ownerdev-self-declared", objs + [add, own, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(False, "OWNERSHELL"))
        row("ownerdev-foreign-only", objs + [add, ("enrol", "x1", FOREVER, g), shell_x1],
            local, 5, ("x1", "dvps", "shell", None), expect=(True, "GRANT"))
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
    flat = [r for k in sorted(rows) for r in rows[k]] + fixture_rows()
    body = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in flat)
    prows = rp[True] + rp[False] + fixture_prefix_rows()
    pbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in prows)
    return ('{"model": "proofs/access_model.py", "rows": [\n%s\n],\n' % body +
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
NIGHTLY_ONLY = {"key-lan", "key-in-everyone", "key-no-expiry", "any-recorder*"}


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
    checks = [("adversary", adversarial_check), ("stolen", lambda: (0, stolen_check())),
              ("keydecl", keydecl_check), ("authkeys", authkey_check), ("batch", lambda: (0, batch_check())),
              ("requests", request_check), ("history", lambda: (0, history_check())),
              ("itemname", item_names_check), ("histview", history_view_check), ("filter", filter_check)]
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
        for m, expect, what in KEYDECL_MUTANTS:
            err = with_mutant(m, keydecl_check)[1] or with_mutant(m, adversarial_check)[1]
            ok &= report(m + " (keydecl)", expect, what, err)
        for m, what in AUTHKEY_MUTANTS:
            ok &= report(m + " (keys)", "KEYJOIN", what, with_mutant(m, authkey_check)[1])
        ok &= report("keep-all", "STOLEN", "the removal keeps what the thief added", with_mutant("keep-all", stolen_check))
        for m, what in BATCH_MUTANTS:
            ok &= report(m, "BATCH", what, with_mutant(m, batch_check))
        for m, what in REQUEST_MUTANTS:
            ok &= report(m, "REQUEST", what, request_check(m)[1])
        ok &= report("length-only", "HISTORY", "peers compare only the history length", history_check("length-only"))
        for m, what in ITEMNAME_MUTANTS:
            ok &= report(m, "ITEMNAME", what, item_names_check(m)[1])
        for m, what in HISTVIEW_MUTANTS:
            ok &= report(m, "HISTVIEW", what, history_view_check(m)[1])
        for m, what in FILTER_MUTANTS:
            ok &= report(m, "FILTER", what, filter_check(m)[1])
    print("ALL PROVEN" if ok else "FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
