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
  exhaustive  stolen-key enrolments, batches, requests, history chains, and the
              stateful inbound filter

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
  FILTER      the inbound filter: a foreign source only as the return of a flow we
              opened through that peer; our addresses only on ports the engine
              allows; never another overlay address; a routed address only under
              that peer's route grant, never the overlay range or our own addresses
  TEMPMESH    once the mesh has ended, only the device layer remains: an allow
              rests on the target's own live pair and its own live grant to that
              device (or to a linked mesh), never on an enrolment, a group or
              service tag, Everyone, or anything else signed with owner proof
  SHARE       a service is reached by grant only while the latest publish of it
              by its device is live; a service's name decides nothing (renaming
              every service changes no decision)
  NAMES       a name resolves to one device or one service, never depending on
              the order things arrived; the viewer's own petnames win over names
              services chose; a bare name two services share resolves to neither
  CODE        a long code, minted on any device, pairs the guest with that device
              only: it is used once, before it expires; each side signs only
              about itself, the guest only what it was shown and accepted; it
              changes no decision about anyone else, and when its lifetime ends
              every decision about the two parties is what it was without it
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
VERBS = ("files", "folders", "shell")
MUTANT = None

# The cast. Mesh M: mac and phone are owner devices (holding okmac, okphone),
# pop and dovm are servers, x1 a device the owner or a thief may enrol, ci1 a
# CI runner joining by auth key. Rank-2 credentials: pk1, pk2 (passkeys) and the
# phrase. Outsiders: ana (may be paired), bob (in mesh L, which may be linked;
# pop may also join L), eve (never introduced). solo: a one-shot device.

OWN = ("mac", "pop", "dovm", "phone", "x1", "ci1")
OUTSIDE = ("ana", "bob", "eve")
DEVICES = OWN + OUTSIDE + ("solo",)
OWNER_DEVICES = ("mac", "phone")
HELD_ON = {"okmac": "mac", "okphone": "phone", "okT": "eve"}   # okT: a key the thief keeps on its own laptop
RANK2_NAMES = ("pk1", "pk2", "phrase", "pkT")
GROUP_KIND = {"laptops": "devices", "servers": "devices", "ci": "devices", "media": "services"}
SERVICES = {"pop": {"jellyfin": 8096, "ssh": 22}, "dovm": {"web": 8080}, "mac": {"dev": 3000},
            "solo": {"jupyter": 8888}, "ana": {"jupyter": 8888}, "phone": {"jupyter": 8888}}
LISTENING = {"pop": {8096, 22, 9000}, "dovm": {8080, 5432}, "mac": {3000, 22}, "solo": {8888}}
ADDR = {d: f"100.64.0.{i + 1}" for i, d in enumerate(DEVICES)}
ADDR6 = {d: f"fd7a:115c:a1e0::{i + 1:x}" for i, d in enumerate(DEVICES)}
OVERLAYS = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
# Every interface address of a device, enumerated live in the product: overlay
# (v4, v6), loopback, a Docker bridge, its LAN address and a public address.
IFACE_ADDRS = {
    "pop": ("100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9", "203.0.113.7"),
    "dovm": ("100.64.0.3", "fd7a:115c:a1e0::3", "127.0.0.1", "::1"),
}
LAN_NETS = {"pop": ("192.168.1.0/24", "172.17.0.0/16")}   # for subnet broadcasts
NEVER_ROUTED = ("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8",
                "255.255.255.255/32") + OVERLAYS
ROUTE_DSTS = ("192.168.1.5", "8.8.8.8", "192.168.1.9", "100.64.0.3", "127.0.0.1", "172.17.0.1",
              "203.0.113.7", "169.254.1.1", "224.0.0.251", "255.255.255.255", "192.168.1.255",
              "fd7a:115c:a1e0::5", "2001:db8::1")


def own_addr(t, addr):
    return addr in IFACE_ADDRS.get(t, (ADDR.get(t),))


def unroutable(t, addr):
    """Never routed: our own interface addresses, the overlay (v4 and v6),
    loopback, link-local, multicast, broadcast and our subnets' broadcasts."""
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
#   ("genesis", c, rank, "OWNER")              the first credential(s)
#   ("cred_add", c, rank, s)   ("cred_rm", c, s)
#   ("mesh", until, s)   ("enrol", dev, until, s)   ("remove", dev, s)
#   ("freeze", dev, s)   ("unfreeze", freeze_obj, s)
#   ("tag", dev, group, s)   ("svctag", dev, svc, group, s)
#   ("link", "L", until, s)  ("lmember", dev, "L")  ("lenrol", dev, "L")
#   ("pair", T, S, until, introduced_by, T)    device layer
#   ("publish", T, svc, name, port, until, at, T)   svc: the service's id; the latest
#                                             (by `at`) publish of it decides
#   ("grant", frm, verb, tgt, until, s)        verb "route:<cidr>" for routes
#   ("revoke", grant_obj, s)   ("never", T, verb, s)
#   ("exception", T, S, verb, until, s)        rank-2 only
#   ("authkey", kid, groups, uses, expires, ephemeral, pub, s)
#   ("redeem", kid, dev, nonce, at, proof, recorder)   proof = "sig:"+pub
#   ("keyrevoke", kid, at, s)
#   ("batch", items, digest, s)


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
        # only rank 2 (a passkey or the phrase) signs a Mesh object, so an
        # owner-device key that outlives a temporary mesh cannot revive it
        self._mesh_until = max([o[1] for o in self.of("mesh") if o[-1] in self.r2 or
                                (MUTANT == "rank1-mesh" and self.cred_ok(o[-1]))], default=0)
        self.revoked = {o[1] for o in self.of("revoke") if self.revoke_ok(o)}

    def of(self, k):
        return self.by.get(k, [])

    # --- rank 2: passkeys and the phrase ---
    def _rank2(self):
        r2 = {o[1] for o in self.of("genesis") if o[2] == 2}
        grew = True
        while grew:
            grew = False
            for o in self.of("cred_add"):
                if o[2] == 2 and o[1] not in r2 and (o[-1] in r2 or (MUTANT == "rank-uncapped" and o[-1] in HELD_ON)):
                    r2.add(o[1])
                    grew = True
        gone = {o[1] for o in self.of("cred_rm") if o[1] in r2 and o[-1] != o[1]
                and (o[-1] in r2 or (MUTANT == "rank-uncapped" and o[-1] in HELD_ON))}
        passkeys_left = {c for c in r2 - gone if c != "phrase"}
        if "phrase" in gone and not passkeys_left:
            gone.discard("phrase")             # the phrase stays until a passkey exists
        left = r2 - gone
        self.r2 = left if left else r2         # never remove the last rank-2 credential
        self.r2_ever = r2                      # rank-2 freezes and removals never lapse
        self.adder = {}
        r1 = set()
        for o in self.of("genesis"):
            if o[2] == 1:
                r1.add(o[1])
                self.adder[o[1]] = "OWNER"
        grew = True
        while grew:
            grew = False
            for o in self.of("cred_add"):
                if o[2] == 1 and o[1] not in r1 and o[1] not in self.r2 and (o[-1] in self.r2 or o[-1] in r1):
                    r1.add(o[1])
                    self.adder[o[1]] = o[-1]
                    grew = True
        self.r1_all = r1

    def r1_live(self, c, cut, seen=()):
        """Rank-1 credential c is live against `cut`: its device is not cut and
        its adder (and the adder's device) is live, back to rank 2."""
        if c not in self.r1_all or c in seen:
            return False
        if HELD_ON.get(c) in cut and MUTANT != "freeze-partial":
            return False
        a = self.adder[c]
        if a == "OWNER" or a in self.r2:
            return True
        if MUTANT == "adder-not-followed":
            return True
        return self.r1_live(a, cut, seen + (c,))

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
        gone1 = {o[1] for o in self.of("cred_rm") if o[1] in s1a and o[-1] != o[1]
                 and (o[-1] in self.r2 or (MUTANT == "rank1-removes" and o[-1] in s1a))}
        s1 = s1a - gone1
        self.s1 = s1

        def unfrozen(f):
            return any(u[1] == f and HELD_ON.get(u[-1]) != f[1] and (u[-1] in self.r2 or u[-1] in s1)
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
        return self._mesh_until

    def mesh_live(self):
        """Owner-proof objects (enrolments, tags, links, grants) end with the mesh."""
        return self._mesh_until > self.now

    def owner_enrolled(self, d):
        """Enrolled with owner proof (not by key), live, not cut."""
        if not self.device_ok(d):
            return False
        e = [o[2] for o in self.of("enrol") if o[1] == d and self.cred_ok(o[-1])]
        if MUTANT == "share-outlives-mesh":
            return bool(e) and max(e) > self.now
        return bool(e) and min(max(e), self.mesh_until()) > self.now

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
                valid.append((at, dev))
            # settle uses by recorder time: a device is admitted when fewer than
            # `uses` distinct devices redeemed strictly earlier (ties both admitted)
            firsts = {}
            for at, dev in sorted(valid):
                firsts.setdefault(dev, at)
            if d not in firsts:
                continue
            if uses is not None:
                earlier = len({x for x, t in firsts.items() if t < firsts[d]})
                if MUTANT == "uses-by-name":
                    earlier = len([x for x in sorted(firsts) if x < d])
                if earlier >= uses:
                    continue
            until = FOREVER
            if ephemeral and MUTANT != "ephemeral-forever":
                # ends on `tunlion down`, or after 30 minutes unheard by any
                # owner-enrolled member; the member signs the departure
                lefts = [x[2] for x in self.of("left") if x[1] == d and x[2] >= firsts[d]
                         and self.owner_enrolled(x[-1])]
                if lefts:
                    until = min(lefts)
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
        if not self.mesh_live() and MUTANT != "tag-outlives-mesh":
            g = set()
        kj = self.key_join(d)
        if kj and self.member_until(d) > self.now:
            g |= kj[1]
        return g

    def in_mesh(self, d):
        return d in OWN and self.member_until(d) > self.now

    def link_until(self):
        """When the link to mesh L ends: its live owner-proof Link, capped at
        our own mesh (a link is owner proof, so it ends with the mesh)."""
        links = [o[2] for o in self.of("link") if self.cred_ok(o[-1])]
        return min(max(links), self.mesh_until()) if links else 0

    def linked(self, s):
        return ("lmember", s, "L") in self.set and (self.link_until() > self.now or MUTANT == "link-outlives-mesh")

    def shares_mesh(self, t, s):
        if self.in_mesh(t) and self.in_mesh(s):
            return "M"
        if ("lenrol", t, "L") in self.set and self.linked(s):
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
        if ("lmember", s, "L") in self.set:
            best = max(best, self.link_until())
        return best

    # --- grants ---
    def from_matches(self, frm, s):
        if frm == ("dev", s):
            return True
        if frm[0] == "group":
            return frm[1] in self.groups(s)
        if frm in (("all",), ("mesh", "M")):
            return self.everyone(s)
        if frm == ("mesh", "L"):
            return self.linked(s)
        return False

    def to_matches(self, tgt, t, svc):
        if svc is None:
            return tgt in (("dev", t), ("all",)) or (tgt[0] == "group" and tgt[1] in self.groups(t))
        if tgt in (("svc", t, svc), ("dev", t)):
            return True
        if MUTANT == "grant-follows-name" and tgt[:2] == ("svc", t) and tgt[2] == self.name_of(t, svc):
            return True
        if not self.mesh_live() and MUTANT != "svctag-outlives-mesh":
            return False
        return tgt[0] == "svcgroup" and any(
            o[1:4] == (t, svc, tgt[1]) and self.cred_ok(o[-1]) for o in self.of("svctag"))

    # --- services: the latest publish decides ---
    def last_publish(self, t, svc):
        """The latest publish of `svc` by `t` itself: greatest `at`, and on a
        tie the earliest end, then the least name (order-independent)."""
        ps = [o for o in self.of("publish") if o[1] == t and o[2] == svc and o[-1] == t]
        return min(ps, key=lambda o: (-o[6], o[5], o[3])) if ps else None

    def published(self, t, svc):
        """The port of t's service `svc` while its latest publish is live, else None."""
        if MUTANT == "publish-any-live":
            live = [o for o in self.of("publish") if o[1:3] == (t, svc) and o[-1] == t and o[5] > self.now]
            return live[0][4] if live else None
        p = self.last_publish(t, svc)
        return p[4] if p is not None and (p[5] > self.now or MUTANT == "publish-forever") else None

    def services(self, t):
        """t's live services: (id, name, port), by id."""
        out = []
        for svc in sorted({o[2] for o in self.of("publish") if o[1] == t}):
            port = self.published(t, svc)
            if port is not None:
                out.append((svc, self.name_of(t, svc), port))
        return out

    def service_on(self, t, port):
        """What the filter asks for a packet to `port`: every live service on
        it (any of them may allow), else the bare port."""
        svcs = [sid for sid, _, p in self.services(t) if p == port]
        if MUTANT == "filter-one-service":
            svcs = svcs[:1]
        return svcs or [port]

    def port_allowed(self, t, s, port):
        return any(self.decide(t, s, "connect", x)[0] for x in self.service_on(t, port))

    def name_of(self, t, svc):
        p = self.last_publish(t, svc)
        return p[3] if p else None

    def signer_may(self, sg, t):
        if sg == t:
            return True
        if self.cred_ok(sg):
            # owner proof decides only for a device of its mesh: a device in no
            # mesh (a borrowed box, a one-shot guest) holds no owner key to verify
            if not self.in_mesh(t) and MUTANT != "owner-proof-outside":
                return False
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
        _, frm, verb, tgt, until, sg = g
        if MUTANT == "no-cascade":
            return until
        inside = self.shares_mesh(t, s)
        base = self.member_until(s) if inside == "M" else self.link_until() if inside == "L" else self.intro_until(t, s)
        end = min(until, base)
        if sg != t:
            end = min(end, self.mesh_until())
        return end

    def matching(self, t, s, verb, arg):
        svc = arg if verb == "connect" else None
        for g in self.of("grant"):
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
        return t in OWNER_DEVICES and MUTANT != "owner-devices-open"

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
        if verb == "connect":
            port = self.published(t, arg) if isinstance(arg, str) else None
            published = port is not None
            port = port if published else arg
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
        if verb == "shell" and t in OWNER_DEVICES and not loc.get("admin_shell_open") \
                and MUTANT not in ("owner-shell-open", "rules-beat-never"):
            return False, "OWNERSHELL"
        return (True, "GRANT") if self.granted(t, s, verb, None) else (False, self.refusal(t, s, verb, None))


# --- scenarios ------------------------------------------------------------------------

def genesis(passkeys=True, mesh=FOREVER):
    """The owner's fleet. `mesh` is when the mesh ends: FOREVER, or a
    temporary mesh (a LAN party) whose owner key has an end date."""
    if passkeys:
        objs = [("genesis", "pk1", 2, "OWNER"), ("cred_add", "pk2", 2, "pk1"), ("cred_add", "phrase", 2, "pk1"),
                ("cred_add", "okmac", 1, "pk1"), ("cred_add", "okphone", 1, "pk1"), ("mesh", mesh, "pk1")]
        g = "pk1"
    else:
        # the phrase is required until a passkey exists
        objs = [("genesis", "phrase", 2, "OWNER"), ("cred_add", "okmac", 1, "phrase"),
                ("cred_add", "okphone", 1, "phrase"), ("mesh", mesh, "phrase")]
        g = "phrase"
    objs += [("enrol", d, FOREVER, g) for d in ("mac", "pop", "dovm", "phone")]
    objs += [("tag", "mac", "laptops", g), ("tag", "pop", "servers", g),
             ("tag", "dovm", "servers", g), ("svctag", "pop", "jellyfin", "media", g),
             ("publish", "pop", "jellyfin", "jellyfin", 8096, FOREVER, 0, "pop"),
             ("publish", "pop", "ssh", "ssh", 22, FOREVER, 0, "pop"),
             ("lmember", "bob", "L"),
             ("grant", ("all",), "files", ("all",), FOREVER, g)]
    local = {d: {"last_heard": 0, "never": set()} for d in OWN + ("solo",)}
    return objs, local


THIEF_KEYS = ("mac", "okmac", "okT", "pkT")
NAMES = ("jellyfin", "ssh", "media", "web")


def random_action(rng, objs, now, thief, passkeys):
    owner = (["pk1", "pk2", "phrase"] if passkeys else ["phrase"]) + ["okphone"]
    added = sorted({o[1] for o in objs if o[0] == "cred_add"} - set(owner) - {"okmac"})
    creds = owner + added + (["okmac"] if thief else [])
    t = rng.choice(OWN + ("solo",))
    s = rng.choice(DEVICES)
    verb = rng.choice(VERBS + ("connect", "route"))
    until = now + rng.choice((1, 2, 4, 30, FOREVER))
    temp = any(o[0] == "mesh" and o[1] < FOREVER for o in objs[:6])
    if rng.random() < (0.35 if temp else 0.14):
        # a connection: t pairs s and grants it something on t, signed by t
        # (device layer, survives the mesh) or with owner proof (ends with it);
        # or a mesh, link or linked enrolment around the end of a temporary mesh
        k = rng.random()
        if k < 0.15:
            return ("obj", ("mesh", now + rng.choice((2, 6, 30)), rng.choice(creds)))
        if k < 0.25:
            return ("obj", rng.choice((("link", "L", now + rng.choice((2, 30, FOREVER)), rng.choice(creds)),
                                       ("lenrol", rng.choice(("pop", "dovm")), "L"))))
        d = rng.choice(("pop", "dovm", "mac"))
        s = rng.choice(OWN + OUTSIDE)
        sg = rng.choice((d, d, d, rng.choice(creds)))
        v = rng.choice(VERBS + ("connect", "connect"))
        if k < 0.35:
            # a rename onto another service's ID, next to a share of that ID
            other, svc = rng.sample(list(SERVICES["pop"]), 2)
            return ("objs", [("pair", "pop", s, until, None, "pop"),
                             ("publish", "pop", svc, other, SERVICES["pop"][svc], until, now, "pop"),
                             ("grant", ("dev", s), "connect", ("svc", "pop", other), until, "pop")])
        if v == "connect":
            svc = rng.choice(list(SERVICES[d]))
            tgt = ("svc", d, rng.choice(list(SERVICES[d])))
            frm = rng.choice((("dev", s), ("dev", s), ("mesh", "M"), ("mesh", "L"), ("group", "laptops")))
            if rng.random() < 0.3:              # pop's own grant on a service group the owner tagged
                d, svc, tgt, frm, sg = "pop", "jellyfin", ("svcgroup", "media"), ("dev", s), "pop"
            if frm == ("group", "laptops"):
                s = "mac"
            return ("objs", [("pair", d, s, until, None, d), ("publish", d, svc, rng.choice(NAMES), SERVICES[d][svc],
                                                             until, now, d),
                             ("grant", frm, "connect", tgt, until, sg)])
        frm = rng.choice((("dev", s), ("dev", s), ("mesh", "M"), ("group", "laptops"), ("group", "servers"),
                          ("mesh", "L")))
        if frm[0] == "group":                   # d's own grant to a group the owner tagged
            s = rng.choice([x for x in (("mac",) if frm[1] == "laptops" else ("pop", "dovm")) if x != d] or ["mac"])
            sg = d
        return ("objs", [("pair", d, s, until, None, d), ("grant", frm, v, ("dev", d), until, sg)])
    r = rng.random()
    if r < 0.24:
        frm = rng.choice((("dev", s), ("group", "laptops"), ("group", "ci"), ("group", "media"),
                          ("mesh", "M"), ("all",), ("mesh", "L")))
        if verb == "connect":
            tgt = rng.choice((("svc", "pop", "jellyfin"), ("svc", "pop", "ssh"), ("svcgroup", "media"),
                              ("svc", "dovm", "web"), ("svc", "mac", "dev"), ("dev", t)))
        else:
            tgt = rng.choice((("dev", t), ("group", "servers"), ("group", "laptops"), ("all",)))
        if verb == "route":
            verb = "route:" + rng.choice(("192.168.1.0/24", "0.0.0.0/0", "100.64.0.0/10"))
        sg = rng.choice((t, t, rng.choice(OWN), rng.choice(creds)))
        return ("obj", ("grant", frm, verb, tgt, until, sg))
    if r < 0.30:
        g = [o for o in objs if o[0] == "grant"]
        if g:
            gg = rng.choice(g)
            return ("obj", ("revoke", gg, rng.choice((gg[-1], rng.choice(OWN), rng.choice(creds)))))
    if r < 0.37:
        subj = rng.choice(OUTSIDE + OUTSIDE + tuple(d for d in OWN if d != t))
        return ("obj", ("pair", t, subj, until, rng.choice((None, rng.choice(OWN))),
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
            return ("obj", ("cred_add", c, 2 if c.startswith("pk") else 1, rng.choice(creds)))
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
                 rng.choice((("freeze", rng.choice(OWN), "-"), ("cred_add", "pkT", 2, "-"))))
        digest = H(items) if rng.random() < 0.6 else H(items[:1])
        return ("obj", ("batch", items, digest, rng.choice(creds)))
    if r < 0.76:
        return ("obj", ("tag", rng.choice(OWN), rng.choice(("laptops", "servers", "ci")), rng.choice(creds)))
    if r < 0.79:
        # `tl share`: publish a service under a name, for a lifetime, and grant
        # it to the mesh or to one device; or rename it, or end it early (a
        # later publish with an end of now)
        d = rng.choice(("pop", "dovm", "mac"))
        svc = rng.choice(list(SERVICES[d]))
        name = rng.choice(NAMES)
        if rng.random() < 0.5:
            frm = rng.choice((("mesh", "M"), ("dev", s)))
            return ("objs", [("publish", d, svc, name, SERVICES[d][svc], until, now, d),
                             ("grant", frm, "connect", ("svc", d, svc), until, d)])
        return ("obj", ("publish", d, svc, name, SERVICES[d][svc], rng.choice((until, now, now)), now,
                        rng.choice((d, d, rng.choice(OWN)))))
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
          [(t, s, "route", dst) for t in ("pop", "dovm") for s in DEVICES if t != s for dst in ROUTE_DSTS[:4] + ("224.0.0.251", "fd7a:115c:a1e0::5")] + \
          [(t, s, "connect", svc) for t in ("pop", "dovm", "mac") for s in DEVICES if t != s
           for svc in ("jellyfin", "ssh", "web", "dev", 9000, 5432, 3000, 22)]


# --- ground truth and invariants ---------------------------------------------------

def strip(objs, pred):
    return [o for o in objs if not pred(o)]


def keys_of(e, d):
    """d's device key, owner keys held on d, and every key added through them."""
    keys = {d} | {c for c, h in HELD_ON.items() if h == d}
    grew = True
    while grew:
        grew = False
        for c, a in e.adder.items():
            if a in keys and c not in keys:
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
    # an upper bound on the mesh's end: every mesh object a rank-2 credential
    # (a passkey or the phrase, whoever holds it) could have signed
    mesh_end = max([o[1] for o in expand(objs) if o[0] == "mesh" and o[-1] in RANK2_NAMES], default=0)
    return {"cut": cut, "honest_enrolled": honest_enrolled, "honest2": honest2, "mesh_end": mesh_end}


def publish_live(objs, t, svc, now):
    """Ground truth for a service: the publishes of it by its own device with
    the greatest `at` are all live (a later publish ending now ends it)."""
    ps = [o for o in objs if o[0] == "publish" and o[1:3] == (t, svc) and o[-1] == t]
    if not ps:
        return False
    top = max(o[6] for o in ps)
    return all(o[5] > now for o in ps if o[6] == top)


def member_truth(objs, d, tr, now):
    """An upper bound on d being a member now, from raw objects: before the
    mesh's end, not cut, with a live enrolment signed by any credential or a
    key join ground truth accepts."""
    if d not in OWN or now >= tr["mesh_end"] or d in tr["cut"]:
        return False
    return any(o[0] == "enrol" and o[1] == d and o[2] > now and o[-1] not in DEVICES for o in expand(objs)) \
        or key_join_truth(objs, d, tr, now)


def device_layer_witness(e, objs, t, s, verb, arg, now):
    """After the mesh ends: t's own live pair for s and t's own live grant to
    s, on t itself (a link ends with the mesh, so a grant to a linked mesh
    has no basis either)."""
    if not any(o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t and o[3] > now for o in objs):
        return False
    tgts = (("dev", t), ("svc", t, arg)) if verb == "connect" else (("dev", t), ("all",))
    for g in objs:
        if g[0] != "grant" or g[-1] != t or g[2] != verb or g[3] not in tgts or g[4] <= now or g in e.revoked:
            continue
        if g[1] == ("dev", s):
            return True
    return False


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
    if now >= tr["mesh_end"] and not (
            reason == "GRANT" and device_layer_witness(e, objs, t, s, verb, arg, now)):
        return f"TEMPMESH violated: {t} allows {s} {verb} {arg or ''} ({reason}) after the mesh ended"
    if reason == "GRANT" and verb == "connect" and not publish_live(objs, t, arg, now):
        return f"SHARE violated: {t} lets {s} reach {arg}, a service it no longer publishes"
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
    if reason == "LAN":
        if loc.get("explicit_only", t in OWNER_DEVICES):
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
    if verb == "shell" and t in OWNER_DEVICES and not loc.get("admin_shell_open"):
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
        if not (sg == t or (e.cred_ok(sg) and not loc.get("local_only") and member_truth(objs, t, tr, now))):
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


def fixed_cases():
    """Lifetimes, checked on fixed cases before the random ones, so a broken
    cascade cannot hide behind sampling."""
    objs, local = genesis()
    for d in local:
        local[d]["last_heard"] = 5
    g = ("grant", ("dev", "ana"), "files", ("dev", "pop"), FOREVER, "pop")
    e = Engine(objs + [("pair", "pop", "ana", 4, None, "pop"), g], local, 5)
    if e.decide("pop", "ana", "files")[0]:
        return "CASCADE violated: a grant outlived the introduction it rests on"
    e = Engine(objs + [("enrol", "x1", 4, "pk1")], local, 5)
    if e.decide("pop", "x1", "files")[0]:
        return "CASCADE violated: a grant outlived the enrolment it rests on"
    # a temporary mesh ends: owner-proof grants end, a device's own pairs do not
    temp = [o for o in objs if o[0] != "mesh"] + [("mesh", 4, "pk1")]
    e = Engine(temp + [("pair", "pop", "ana", FOREVER, None, "pop"), g], local, 5)
    if e.decide("pop", "phone", "files")[0]:
        return "CASCADE violated: an owner-proof grant outlived the mesh"
    if not e.decide("pop", "ana", "files")[0]:
        return "LIVE violated: a device's own pair and grant ended with the mesh"
    # a link ends with the mesh; an owner-device key cannot revive the mesh
    link = [("lenrol", "pop", "L"), ("link", "L", FOREVER, "pk1")]
    if not Engine(objs + link, local, 5).decide("pop", "bob", "connect", "jellyfin")[0]:
        return "LIVE violated: a linked mesh's member was refused while the link and the mesh live"
    if Engine(temp + link, local, 5).decide("pop", "bob", "connect", "jellyfin")[0]:
        return "TEMPMESH violated: a link outlived the mesh"
    if Engine(temp + [("mesh", FOREVER, "okphone")], local, 5).decide("pop", "phone", "files")[0]:
        return "TEMPMESH violated: an owner-device key revived the mesh"
    # what else ends with a temporary mesh: tags, service tags and shares to the mesh
    for extra, q in temp_mesh_cases():
        e = Engine(temp + extra, local, 5)
        if e.decide(*q)[0]:
            return f"TEMPMESH violated: {q} still allowed after the mesh ended"
        if not Engine(objs + extra, local, 5).decide(*q)[0]:
            return f"LIVE violated: {q} refused while the mesh lives"
    # a share ends with its lifetime, or when a later publish ends it
    for extra in ([("publish", "pop", "jellyfin", "jellyfin", 8096, 4, 1, "pop")],
                  [("publish", "pop", "jellyfin", "jellyfin", 8096, 3, 3, "pop")]):
        e = Engine(objs + extra + [("pair", "pop", "ana", FOREVER, None, "pop"),
                                   ("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop")],
                   local, 5)
        if e.decide("pop", "ana", "connect", "jellyfin")[0]:
            return "SHARE violated: a service was reached after its share ended"
    # a rename: ssh now calls itself "jellyfin"; the grant on jellyfin stays on jellyfin
    o = objs + [("pair", "pop", "ana", FOREVER, None, "pop"),
                ("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop"),
                ("publish", "pop", "ssh", "jellyfin", 22, FOREVER, 3, "pop")]
    for svc in ("jellyfin", "ssh"):
        q = ("pop", "ana", "connect", svc)
        if Engine(o, local, 5).decide(*q) != Engine(renamed(o), local, 5).decide(*q):
            return f"SHARE violated: a service's name decides {q}"
    # freezes by rank 2 never lapse; auth keys admit only before expiry and
    # only through a recorder enrolled with owner proof
    e = Engine(objs + [("freeze", "dovm", "pk2"), ("cred_rm", "pk2", "pk1")], local, 5)
    if e.decide("pop", "dovm", "files")[0]:
        return "FREEZE violated: a rank-2 freeze lapsed when its credential was removed"
    # a key added through the stolen Mac's key stops signing with the freeze
    e = Engine(objs + [("cred_add", "okZ", 1, "okmac"), ("freeze", "mac", "pk1"), ("enrol", "x1", FOREVER, "okZ")], local, 5)
    if e.member_until("x1") > 5:
        return "FREEZE violated: a key added by a frozen device's key still enrols"
    k4 = ("authkey", "k8", ("ci",), None, 4, False, "pub-k8", "pk1")
    for red in (("redeem", "k8", "x1", 1, 4, "sig:pub-k8", "dovm"), ("redeem", "k8", "x1", 1, 2, "sig:pub-k8", "ci1")):
        if Engine(objs + [k4, red], local, 5).member_until("x1") > 5:
            return "KEYJOIN violated: a redemption after expiry, or recorded by a device not enrolled, admitted x1"
    # an ephemeral enrolment ends when an owner-enrolled member records the departure
    key = ("authkey", "k9", ("ci",), None, FOREVER, True, "pub-k9", "pk1")
    red = ("redeem", "k9", "ci1", 1, 1, "sig:pub-k9", "dovm")
    e = Engine(objs + [key, red, ("left", "ci1", 3, "dovm")], local, 5)
    if e.member_until("ci1") > 5:
        return "KEYJOIN violated: an ephemeral device stayed a member after it left"
    e = Engine(objs + [key, red], local, 5)
    if e.member_until("ci1") <= 5:
        return "LIVE violated: an ephemeral device that has not left lost its enrolment"
    return None


CONNECT_QUERIES = [q for q in QUERIES if q[2] == "connect"]
TEMP_MESH = 4           # when a temporary mesh ends (every third scenario)


def renamed(objs):
    """Every publish under one name: a service's name must decide nothing."""
    return [o[:3] + ("same",) + o[4:] if o[0] == "publish" else o for o in objs]


def temp_mesh_cases():
    """(objects, query) pairs allowed while the mesh lives that must end with
    it: an owner-proof tag, a service tag, a share to Everyone."""
    pair = ("pair", "pop", "x1", FOREVER, None, "pop")
    enrol = ("enrol", "x1", FOREVER, "pk1")
    return [
        ([pair, enrol, ("tag", "x1", "laptops", "pk1"),
          ("grant", ("group", "laptops"), "folders", ("dev", "pop"), FOREVER, "pop")], ("pop", "x1", "folders", None)),
        ([pair, enrol, ("svctag", "pop", "ssh", "media", "pk1"),
          ("grant", ("dev", "x1"), "connect", ("svcgroup", "media"), FOREVER, "pop")], ("pop", "x1", "connect", "ssh")),
        ([pair, enrol, ("grant", ("mesh", "M"), "connect", ("svc", "pop", "ssh"), FOREVER, "pop")],
         ("pop", "x1", "connect", "ssh")),
    ]


SKIP_FIXED = False


def run_scenarios(n=300, steps=25, seed=20261202, collect=None):
    err = None if SKIP_FIXED else fixed_cases()
    if err:
        return err
    rng = random.Random(seed)
    pick = random.Random(seed + 1)          # sampling for vectors never shifts the scenarios
    for i in range(n):
        passkeys = i % 2 == 0
        objs, local = genesis(passkeys, TEMP_MESH if i % 3 == 2 else FOREVER)
        now, thief = 0, False
        dirty = set()
        for step in range(steps):
            act = random_action(rng, objs, now, thief, passkeys)
            if act[0] in ("obj", "objs"):
                new = [act[1]] if act[0] == "obj" else act[1]
                objs += new
                dirty |= {o for o in new if thief and o[-1] in THIEF_KEYS}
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
            e4 = Engine(renamed(expand(objs, MUTANT)), loc, now)
            for q in CONNECT_QUERIES:
                if e.decide(*q) != e4.decide(*q):
                    return f"SHARE violated: scenario {i} step {step}: a service's name decides {q}"
            for d in OWN:
                if e.in_mesh(d) and not any(o[0] == "enrol" and o[1] == d and e.cred_ok(o[-1]) for o in e.objs) \
                        and not key_join_truth(objs, d, tr, now):
                    return f"KEYJOIN violated: {d} is a member without a redemption ground truth accepts [scenario {i} step {step}]"
            cut2 = e.f2 | e.rem2
            for c in e.r1_all:
                if e.r1_live(c, cut2) and c not in e.s1 and not any(
                        o[0] == "cred_rm" and o[1] == c and o[-1] in e.r2 for o in e.objs):
                    return f"ESCALATE violated: {c} was removed by a rank-1 key [scenario {i} step {step}]"
            if passkeys and not {"pk1"} <= e.r2 | {o[1] for o in objs if o[0] == "cred_rm" and o[-1] in e.r2_ever}:
                return f"ESCALATE violated: a passkey was removed by a key that may not [scenario {i} step {step}]"
            for q in QUERIES:
                got = e.decide(*q)
                err = check_decision(e, objs, loc, now, q, got, tr)
                if err:
                    return f"{err} [scenario {i} step {step}]"
                if collect is not None:
                    collect.setdefault(got[1], [])
                    cap = 30 if got[0] or got[1] in ("NEVER", "CASCADE") else 12
                    if len(collect[got[1]]) < cap and pick.random() < 0.004:
                        collect[got[1]].append({"now": now, "objects": enc(objs), "local": enc_local(loc),
                                                "query": list(q), "allow": got[0], "reason": got[1]})
    return None


def enc(x):
    if isinstance(x, (list, tuple)):
        return [enc(i) for i in x]
    if isinstance(x, (set, frozenset)):
        return sorted((enc(i) for i in x), key=repr)
    return x


def enc_local(loc):
    return {d: {k: enc(v) for k, v in sorted(x.items())} for d, x in sorted(loc.items())}


# --- adversarial: everything the thief on the Mac can sign --------------------------

def thief_objects(g):
    return [
        ("unfreeze", ("freeze", "mac", g), "okmac"),
        ("cred_add", "pkT", 2, "okmac"),
        ("cred_add", "okT", 1, "okmac"),
        ("cred_rm", g, "okmac"),
        ("cred_rm", "okphone", "okmac"),
        ("freeze", "pop", "okmac"),
        ("enrol", "x1", FOREVER, "okmac"),
        ("grant", ("dev", "x1"), "shell", ("all",), FOREVER, "okmac"),
        ("grant", ("dev", "mac"), "files", ("dev", "pop"), FOREVER, "mac"),
        ("enrol", "x1", FOREVER, "okT"),
        ("freeze", "phone", "okT"),
        ("remove", "dovm", "okT"),
        ("authkey", "kT", ("ci",), None, FOREVER, False, "pub-kT", "okmac"),
        ("redeem", "kT", "ci1", 1, 5, "sig:pub-kT", "mac"),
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
                if e.cut & {"pop", "phone", "dovm"}:
                    return n, "FREEZE violated: a key the thief holds or added froze or removed a device"
                if e.cred_ok("okT") or e.cred_ok("okmac") or not e.cred_ok("okphone"):
                    return n, "FREEZE violated: a key the thief holds still signs, or the thief removed okphone"
                if e.member_until("x1") > 10 or e.member_until("ci1") > 10:
                    return n, "FREEZE violated: an enrolment by the thief's keys counts"
                if e.decide("pop", "mac", "files")[0] or e.decide("dovm", "x1", "shell")[0]:
                    return n, "FREEZE violated: the stolen device or its additions are still allowed"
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
    items = (("grant", ("all",), "folders", ("all",), FOREVER, "-"), ("freeze", "dovm", "-"))
    cases = [
        (items, H(items), True),
        (items, H(items[:1]), False),
        (items + (("cred_add", "pkT", 2, "-"),), None, False),
    ]
    for its, digest, applies in cases:
        digest = digest or H(its)
        e = Engine(objs + [("batch", its, digest, "pk2")], local, 0)
        frozen = "dovm" in e.frozen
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
    recs = [("redeem", "k1", "ci1", 7, 3, "sig:pub-k1", "dovm"),
            ("redeem", "k1", "x1", 3, 2, "sig:pub-k1", "pop"),          # earlier: wins the one use
            ("redeem", "k1", "x1", 4, 3, "forged", "dovm"),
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
                good = [r for r in subset if r[5] == "sig:pub-k1" and r[4] < 10 and r[-1] in ("pop", "dovm")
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
TARGETS = frozenset({"pop", "dovm"})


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

PORT_NAME = {8096: "jellyfin", 8080: "web", 3000: "dev", 22: "ssh"}   # only for the static-port mutant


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
        if mutant == "filter-static-port":
            return eng.decide(me, peer, "connect", PORT_NAME.get(dport, dport))[0]
        return eng.port_allowed(me, peer, dport)
    if any(in_prefix(dst, n) for n in OVERLAYS) and mutant != "filter-no-dst":
        return False
    return eng.decide(me, peer, "route", dst)[0] or mutant == "filter-no-dst"


FILTER_DSTS = ("100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9",
               "203.0.113.7", "100.64.0.3", "fd7a:115c:a1e0::5", "192.168.1.5", "8.8.8.8", "2001:db8::1",
               "169.254.1.1", "224.0.0.251", "255.255.255.255", "192.168.1.255", "ff02::1", "fe80::1")
FLOW = ("8.8.8.8", 443, "100.64.0.2", 50000)            # pop opened this through dovm (its exit node)


def filter_cases():
    """Every packet case the filter is checked on (also dumped as vectors)."""
    out = []
    for explicit in (False, True):
        for paired in (False, True):
            for peer in ("phone", "dovm", "ana", "bob", "eve"):
                srcs = (ADDR[peer], ADDR6[peer], ADDR["mac"], "8.8.8.8", "10.9.9.9", "192.168.1.5")
                for src in srcs:
                    for dst in FILTER_DSTS:
                        for sport, dport in ((443, 50000), (40000, 8096), (40000, 22), (40000, 9000)):
                            out.append((explicit, paired, peer, src, dst, sport, dport, None, ""))
                # ICMP errors: one embedding our flow, one embedding a flow we never opened
                for src in ("10.9.9.9", "8.8.8.8"):
                    for emb in (FLOW, ("1.2.3.4", 443, "100.64.0.2", 50001)):
                        out.append((explicit, paired, peer, src, "100.64.0.2", 0, 0, emb, ""))
                # a share that ended, and two live services on one port
                for variant in ("ended", "port2"):
                    for dport in (8096, 22, 9000):
                        out.append((explicit, paired, peer, ADDR[peer], "100.64.0.2", 40000, dport, None, variant))
    return out


FILTER_VARIANTS = ("", "ended", "port2")


def filter_state(explicit, paired, variant=""):
    objs, local = genesis()
    o = list(objs) + ([("pair", "pop", "ana", FOREVER, None, "pop")] if paired else [])
    o.append(("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop"))
    o.append(("grant", ("dev", "ana"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop"))   # outsiders route nothing
    o.append(("grant", ("dev", "phone"), "route:192.168.1.0/24", ("dev", "pop"), FOREVER, "pop"))
    o.append(("grant", ("dev", "phone"), "route:::/0", ("dev", "pop"), FOREVER, "pop"))
    o.append(("grant", ("dev", "dovm"), "route:0.0.0.0/0", ("dev", "pop"), FOREVER, "pop"))
    if variant == "ended":                  # jellyfin's share ended at 3
        o.append(("publish", "pop", "jellyfin", "jellyfin", 8096, 3, 25, "pop"))
    if variant == "port2":                  # media also on 8096, shared with eve
        o += [("publish", "pop", "media", "media", 8096, FOREVER, 1, "pop"), ("pair", "pop", "eve", FOREVER, None, "pop"),
              ("grant", ("dev", "eve"), "connect", ("svc", "pop", "media"), FOREVER, "pop")]
    loc = {d: dict(x) for d, x in local.items()}
    loc["pop"]["explicit_only"] = explicit
    loc["pop"]["last_heard"] = 30
    return o, loc


def live_on_port(objs, t, port, now):
    """Ground truth: every service t publishes live on `port` (its latest
    publish), else the bare port."""
    out = []
    for sid in sorted({o[2] for o in objs if o[0] == "publish" and o[1] == t and o[-1] == t}):
        ps = [o for o in objs if o[0] == "publish" and o[1:3] == (t, sid) and o[-1] == t]
        top = max(o[6] for o in ps)
        last = [o for o in ps if o[6] == top]
        if all(o[5] > now for o in last) and min(last, key=lambda o: (o[5], o[3]))[4] == port:
            out.append(sid)
    return out or [port]


def filter_check(mutant=None, collect=None):
    global MUTANT
    try:
        return _filter_check(mutant, collect)
    finally:
        MUTANT = None


def _filter_check(mutant=None, collect=None):
    global MUTANT
    conntrack = {("dovm",) + FLOW}
    engines = {}
    n = 0
    for case in filter_cases():
        explicit, paired, peer, src, dst, sport, dport, icmp, variant = case
        key = (explicit, paired, variant)
        if key not in engines:
            o, loc = filter_state(explicit, paired, variant)
            MUTANT = "route-own-and-overlay" if mutant == "filter-route-own" else \
                mutant if mutant == "filter-one-service" else None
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
                    any(eng.decide("pop", peer, "connect", x)[0] for x in live_on_port(o, "pop", dport, 30)):
                return n, "FILTER violated: allowed traffic was dropped"
            continue
        if not peer_src(peer, src):
            if not tracked:
                return n, f"FILTER violated: {peer} passed a foreign source {src} that is no flow of ours"
            continue
        if dst in IFACE_ADDRS["pop"]:
            if not any(eng.decide("pop", peer, "connect", x)[0] for x in live_on_port(o, "pop", dport, 30)):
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


# --- long codes: a temporary connection from any device (sections 2 and 8) ------------
# Any device mints a long code with its own device key, no owner proof. The
# minter keeps the code in memory only (the PAKE secret never enters the store
# or the disk; a restart ends it); a code is
#   ("code", cid, minter, minter_key, offer, ask, life, expires)
#     minter_key the minter's device-key fingerprint; the PAKE transcript is
#              checked against it, so whoever learns the code cannot play the
#              minter
#     offer    what the guest may do ON THE MINTER: (verb, device, service or None)
#     ask      what the minter asks to do on the guest ("Also let me reach ..."):
#              (verb, service or None), on whoever redeems
#     life     ("for", hours) from redemption, ("until", t), or ("keep",)
#     expires  when the code stops working; it is used once
# The minter's code table holds each code's state: ("fresh",), or ("redeemed",
# guest key), which the minter shows ("redeemed by <device>"). Redemption marks
# the code before anything is signed, so a second or concurrent attempt finds
# it used. The code is a bearer secret: whoever completes the PAKE first
# redeems it (a residual the minter sees); it does not name the guest's key.
# Each side then signs, with its own device key, a pair for the other and its
# grants on itself, until the end. A service the guest opens for the code is
# published under the code's own ID (`<cid>/<service>`), so the code can never
# end, rename, revive or open another share of it. A browser with its own
# device key redeems the same way.

LONG_CODE_MAX = 7 * 24      # hours a long code may wait to be used
CODE_VERBS = ("files", "folders", "shell", "connect")


def key_of(d):
    return "key:" + d


def code_end(life, at):
    if life[0] == "for":
        return at + life[1]
    return life[1] if life[0] == "until" else FOREVER


def mint(e, minter, offer, ask, life, expires, cid="c1", mutant=None):
    """A long code, or the reason it is refused. `e` is the minter's engine
    at the time of minting."""
    now = e.now
    if not e.device_ok(minter):
        return "FROZEN"
    if expires <= now or expires - now > LONG_CODE_MAX:
        return "EXPIRES"
    if life[0] == "until" and life[1] <= now or life[0] == "for" and life[1] <= 0:
        return "LIFE"
    for verb, dev, svc in offer:
        if dev != minter and mutant != "mint-beyond-scope":
            return "SCOPE"
        if verb not in CODE_VERBS or (verb == "connect") != (svc is not None):
            return "VERB"
        if verb == "connect" and e.published(dev, svc) is None:
            return "UNPUBLISHED"
    for verb, svc in ask:
        if verb not in CODE_VERBS or (verb == "connect") != (svc is not None):
            return "VERB"
    return ("code", cid, minter, key_of(minter), tuple(offer), tuple(ask), life, expires)


def code_service(minter_key, cid, svc, mutant=None):
    """The ID a code's service is published under on the guest: the minter's
    key, the code and the service, so no other minter can pick an ID that
    collides with it (and the guest refuses one it already publishes)."""
    if mutant == "code-reuses-service-id":
        return svc
    if mutant == "code-id-minter-chosen":
        return f"{cid}/{svc}"
    return f"{minter_key}/{cid}/{svc}"


def activated(e, t, s, mutant=None):
    """What a new pair of t's for s can carry: every live, unrevoked grant the
    engine itself would match for s on t (its from, target and signer, for
    any verb and any live service of t), whoever signed it: t's own grants to
    s, to a group s is in or on all, and owner-proof grants. Some may already
    apply (a shared mesh, an older pair); the pair can outlive those, so the
    redemption screen shows them all."""
    svcs = [sid for sid, _, _ in e.services(t)]
    out = []
    for g in e.of("grant"):
        if mutant == "activated-by-fields":
            ok = g[-1] == t and g[1] == ("dev", s) and (g[3] == ("dev", t) or g[3][:2] == ("svc", t))
        else:
            ok = e.from_matches(g[1], s) and e.signer_may(g[-1], t) and (
                e.to_matches(g[3], t, None) or any(e.to_matches(g[3], t, x) for x in svcs))
        if ok and ((g[4] > e.now and g not in e.revoked) or mutant == "activated-shows-ended"):
            out.append(g)
    return sorted(out, key=repr)


def redeem(state, code, at, guest, peer_key, accepted, published=frozenset(), mutant=None):
    """(the minter's new state for the code, result). The result is (what the
    minter signs, what the guest signs), or the reason it is refused. `state`
    is the minter's table entry (None: unknown here, e.g. after a restart);
    `peer_key` the key the guest's PAKE transcript ended with; `accepted` what
    the guest accepted of the ask it was shown; `published` the service IDs
    the guest already publishes."""
    _, cid, minter, minter_key, offer, ask, life, expires = code
    if peer_key != minter_key and mutant != "code-impostor":
        return state, "IMPOSTOR"                 # the guest refuses; nobody signs
    if state != ("fresh",) and mutant != "code-reuse":
        return state, "USED"
    if at >= expires and mutant != "code-no-expiry":
        return state, "EXPIRED"
    if guest == minter:
        return state, "SELF"
    if not set(accepted) <= set(ask):
        return state, "UNSHOWN"
    until = code_end(life, at)
    if until <= at:
        return state, "LIFE"
    if any(svc and code_service(minter_key, cid, svc, mutant) in published for v, svc in accepted) \
            and mutant != "code-taken-ignored":
        return state, "TAKEN"
    state = ("redeemed", key_of(guest))          # marked before anything is signed
    if mutant == "code-unshown":
        accepted = ask
    if mutant == "expired-still-allowed":
        until = FOREVER
    mine = [("pair", minter, guest, until, None, minter)]
    for verb, dev, svc in offer:
        tgt = ("svc", dev, svc) if svc else ("dev", dev)
        signer = "okmac" if mutant == "code-owner-key" and minter == "mac" else minter
        if mutant == "code-owner-key" and minter == "mac":
            tgt = ("all",) if svc is None else tgt
        mine.append(("grant", ("dev", guest), verb, tgt, until, signer))
    theirs = [("pair", guest, minter, until, None, guest)]
    for verb, svc in sorted(set(accepted), key=repr):
        if svc:
            sid = code_service(minter_key, cid, svc, mutant)
            theirs.append(("publish", guest, sid, svc, SERVICES[guest][svc], until, at, guest))
            theirs.append(("grant", ("dev", minter), verb, ("svc", guest, sid), until, guest))
        else:
            theirs.append(("grant", ("dev", minter), verb, ("dev", guest), until, guest))
    return state, (mine, theirs)


CODE_OFFERS = [(), (("files", "M", None),), (("shell", "M", None), ("files", "M", None)),
               (("connect", "M", "jellyfin"),), (("folders", "dovm", None),)]
CODE_ASKS = [(), (("shell", None),), (("shell", None), ("connect", "jupyter"))]
CODE_LIVES = [("for", 2), ("until", 6), ("until", 1), ("keep",), ("for", 0), ("until", 0)]
# an earlier code of pop's (c1, Keep) shares solo's jupyter with pop
EARLIER_SID = "key:pop/c1/jupyter"
CODE_QUERIES = [(v, None) for v in VERBS] + [("connect", x) for x in ("jellyfin", "ssh", "jupyter", EARLIER_SID, "dev")]
CODE_CAST = ("mac", "pop", "ci1", "solo", "ana", "phone")
CODE_STATES = ((("fresh",), 1, True), (("fresh",), 4, True), (("fresh",), 1, False),
               (("redeemed", "key:eve"), 1, True), (None, 1, True))
_BASE = {}


def baseline(mesh, objs, local, now, q):
    """The decision without the code (cached: the world is fixed per mesh)."""
    k = (mesh, now)
    if k not in _BASE:
        _BASE[k] = (Engine(objs, local, now), {})
    e, memo = _BASE[k]
    if q not in memo:
        memo[q] = e.decide(*q)
    return memo[q]


def code_world(mesh, frozen=False, mutant=None):
    """The fleet, a shell grant for the phone, every device open to the mesh,
    and third parties' shares of the service a code asks for: the phone shares
    jupyter with pop (live), ana shared it with pop (ended), solo granted it to
    ana before publishing it (dormant), and an earlier code of pop's (c1, kept)
    shares solo's jupyter with pop under that code's ID."""
    objs, local = genesis(True, mesh)
    earlier = ("code", "c1", "pop", key_of("pop"), (), (("connect", "jupyter"),), ("keep",), 3)
    _, (m0, t0) = redeem(("fresh",), earlier, 0, "solo", key_of("pop"), (("connect", "jupyter"),), mutant=mutant)
    objs = objs + [
        ("grant", ("dev", "phone"), "shell", ("all",), FOREVER, "pk1"),
        ("publish", "phone", "jupyter", "notebook", 8888, FOREVER, 0, "phone"),
        ("grant", ("dev", "pop"), "connect", ("svc", "phone", "jupyter"), FOREVER, "phone"),
        ("pair", "ana", "pop", FOREVER, None, "ana"),
        ("publish", "ana", "jupyter", "jupyter", 8888, 1, 0, "ana"),
        ("grant", ("dev", "pop"), "connect", ("svc", "ana", "jupyter"), FOREVER, "ana"),
        ("pair", "solo", "ana", FOREVER, None, "solo"),
        ("grant", ("dev", "ana"), "connect", ("svc", "solo", "jupyter"), FOREVER, "solo"),
        # grants ana would get on pop once pop pairs her: an owner-proof one,
        # and pop's own one on all
        ("grant", ("dev", "ana"), "shell", ("dev", "pop"), FOREVER, "pk1"),
        ("grant", ("dev", "ana"), "folders", ("all",), FOREVER, "pop"),
        # pop's earlier grants to solo: one revoked, one already ended
        ("grant", ("dev", "solo"), "files", ("dev", "pop"), 50, "pop"),
        ("revoke", ("grant", ("dev", "solo"), "files", ("dev", "pop"), 50, "pop"), "pop"),
        ("grant", ("dev", "solo"), "folders", ("dev", "pop"), 1, "pop"),
    ] + m0 + t0 + ([("freeze", "pop", "pk1")] if frozen else [])
    for d in local:
        local[d]["last_heard"] = 1
        local[d]["explicit_only"] = False
    return objs, local


def code_check(mutant=None, collect=None):
    _BASE.clear()                       # the baseline depends on the engine (and its mutant)
    try:
        return _code_check(mutant, collect)
    finally:
        _BASE.clear()


def _code_check(mutant=None, collect=None):
    """Exhaustive over minters (an owner device, a server, a device in no
    mesh, a frozen device), guests (a one-shot box, an outsider, one of our
    own devices, the minter itself), offers (including one beyond the
    minter), asks, what the guest accepts (including more than it was asked),
    lifetimes (including ones already over), expiry, the minter's state for
    the code (fresh, already redeemed, unknown after a restart), an impostor
    playing the minter, a second redemption, and a temporary mesh that ends
    first. Third parties hold shares of the service the code asks for."""
    n = 0
    fobjs, flocal = code_world(FOREVER, frozen=True, mutant=mutant)
    code = mint(Engine(fobjs, flocal, 0), "pop", (), (), ("for", 2), 3, mutant=mutant)
    if collect is not None:
        collect.append({"kind": "mint", "world": "frozen", "minter": "pop", "offer": [], "ask": [],
                        "life": ["for", 2], "expires": 3, "now": 0, "result": enc(code)})
    if code != "FROZEN":
        return 1, f"CODE violated: a frozen device minted a code ({code})"
    for mesh in (FOREVER, 5):
        objs, local = code_world(mesh, mutant=mutant)
        for minter in ("mac", "pop", "ci1"):
            me = Engine(objs, local, 0)
            for offer in CODE_OFFERS:
                offer = tuple((v, minter if d == "M" else d, x) for v, d, x in offer)
                for ask in CODE_ASKS:
                    for life in CODE_LIVES:
                        for expires in (3, 200):
                            code = mint(me, minter, offer, ask, life, expires, mutant=mutant)
                            if collect is not None and mesh == FOREVER:
                                collect.append({"kind": "mint", "world": "plain", "minter": minter, "offer": enc(offer),
                                                "ask": enc(ask), "life": enc(life), "expires": expires, "now": 0,
                                                "result": enc(code)})
                            beyond = any(d != minter for v, d, x in offer)
                            unpublished = any(v == "connect" and me.published(d, x) is None for v, d, x in offer)
                            expect = "EXPIRES" if expires > LONG_CODE_MAX else \
                                "LIFE" if life in (("for", 0), ("until", 0)) else "SCOPE" if beyond else \
                                "UNPUBLISHED" if unpublished else None
                            if (code if isinstance(code, str) else None) != expect:
                                return n, f"CODE violated: {minter} minted {offer} for {expires} h: {code}, not {expect}"
                            if expect:
                                continue
                            extra = ask + (("folders", None),)
                            for g in ("solo", "ana", "phone", minter):
                                for accepted in sorted({(), ask[:1], ask, extra}, key=repr):
                                    for state, at, honest in CODE_STATES:
                                        n += 1
                                        err = code_case(mesh, objs, local, code, state, at, g, honest, accepted, mutant,
                                                        collect if mesh == FOREVER and g != "phone" else None)
                                        if err:
                                            return n, f"{err} [{minter} {offer} {ask} {life} {expires} {g} {accepted} " \
                                                      f"{state} {at} {honest} mesh {mesh}]"
    return n, None


def code_case(mesh, objs, local, code, state, at, g, honest, accepted, mutant, collect):
    _, cid, minter, minter_key, offer, ask, life, expires = code
    peer = minter_key if honest else key_of("eve")
    published = frozenset(o[2] for o in objs if o[0] == "publish" and o[1] == g and o[-1] == g)
    after_state, got = redeem(state, code, at, g, peer, accepted, published, mutant=mutant)
    e_at = Engine(objs, local, at)
    shown_before = (activated(e_at, minter, g, mutant), activated(e_at, g, minter, mutant))
    for side in shown_before:
        for o in side:
            if o[4] <= at or any(r[0] == "revoke" and r[1] == o for r in objs):
                return f"CODE violated: the redemption shows {o}, a grant that has ended or was revoked"
    if collect is not None:
        collect.append({"kind": "redeem", "code": enc(code), "state": enc(state), "at": at, "guest": g,
                        "peer_key": peer, "accepted": enc(accepted), "published": sorted(published),
                        "result": enc(got), "state_after": enc(after_state),
                        "activated": enc(shown_before) if not isinstance(got, str) else None})
    until = code_end(life, at)
    taken = any(x and code_service(minter_key, cid, x) in published for v, x in accepted)
    expect = "IMPOSTOR" if not honest else "USED" if state != ("fresh",) else "EXPIRED" if at >= expires else \
        "SELF" if g == minter else "UNSHOWN" if not set(accepted) <= set(ask) else "LIFE" if until <= at else \
        "TAKEN" if taken else None
    if expect:
        if got != expect:
            return f"CODE violated: a redemption that must be refused ({expect}) gave {got}"
        if after_state != state:
            return "CODE violated: a refused redemption changed the minter's state for the code"
        return None
    if isinstance(got, str):
        return f"CODE violated: a fresh, unused code was refused ({got})"
    if after_state != ("redeemed", key_of(g)):
        return f"CODE violated: the minter does not show who redeemed the code ({after_state})"
    if not isinstance(redeem(after_state, code, at, "eve", minter_key, (), mutant=mutant)[1], str):
        return "CODE violated: a redeemed code was redeemed again"
    mine, theirs = got
    for side, who in ((mine, minter), (theirs, g)):
        for o in side:
            about = o[1] if o[0] in ("pair", "publish") else o[3][1] if o[3][0] in ("dev", "svc") else None
            if o[-1] != who or about != who:
                return f"CODE violated: {who} signed {o}, which is not about itself or not with its device key"
    new_sid = code_service(minter_key, cid, "jupyter")
    shown = {(v, code_service(minter_key, cid, x) if x else None) for v, x in accepted}
    if any(o[0] == "grant" and (o[2], o[3][2] if o[3][0] == "svc" else None) not in shown for o in theirs):
        return "CODE violated: the guest granted something it did not accept, or under another service's ID"
    after = objs + mine + theirs
    times = sorted({at, at + 1, until - 1, until, until + 3} - {FOREVER - 1, FOREVER, FOREVER + 3})
    for now in times:
        if now < at:
            continue
        e1 = Engine(after, local, now)
        for t in CODE_CAST:
            for s in CODE_CAST:
                if t == s:
                    continue
                party = {t, s} == {minter, g}
                for verb, arg in (CODE_QUERIES if party else CODE_QUERIES[2:7]) + [("connect", new_sid)]:
                    q = (t, s, verb, arg)
                    a0, a1 = baseline(mesh, objs, local, now, q), e1.decide(*q)
                    if not party:
                        if a0[0] != a1[0]:
                            return f"CODE violated: the code changed {q} ({a0} -> {a1}), not between its parties"
                        continue
                    if now >= until and a1[0] != a0[0]:
                        return f"CODE violated: {q} still {a1} after the code's lifetime ended"
                    if a1[0] and not a0[0]:
                        lhs = [(v, x) for v, d, x in offer] if t == minter else shown
                        # or a live, unrevoked grant t itself had already signed
                        # to s, which the code's pair (an introduction) now lets
                        # apply; the redemption screen showed it
                        prior = any(o[2] == verb and e1.to_matches(o[3], t, arg if verb == "connect" else None)
                                    and o[4] > now and o not in e1.revoked
                                    for o in shown_before[0 if t == minter else 1])
                        if (verb, arg) not in lhs and not prior:
                            return f"CODE violated: {q} allowed beyond what the code offered or the guest accepted"
                    if now < until and not a0[0] and t == minter and (verb, arg) in [(v, x) for v, d, x in offer] \
                            and verb == "files" and not a1[0]:
                        return f"LIVE violated: the code's offer {q} was refused ({a1})"
    return None


# --- names: `tl share` names, petnames, clashes (section 8) ----------------------------
# A viewer resolves a name against the live services it holds (device, service
# id, name the device chose) and its OWN petnames for devices (local, never
# received). Grants name the service id, so they follow renames.

def label_ok(x):
    return 0 < len(x) <= 63 and all(c.isascii() and (c.isalnum() or c == "-") for c in x) \
        and x[0] != "-" and x[-1] != "-" and x == x.lower()


def resolve(q, services, petnames, mutant=None):
    """("dev", d), ("svc", d, sid), or None. A petname is the viewer's own and
    wins over any name a service chose; `name.petname` picks that device's
    service; a bare name resolves only when exactly one service has it.
    Names are compared lower-case; a name that is not a DNS label (a dot, a
    space, anything but a-z, 0-9 and inner hyphens) never resolves."""
    low = (lambda x: x) if mutant == "name-case" else (lambda x: x.lower())
    q = low(q)
    pets = {}
    for d, p in petnames.items():
        pets.setdefault(low(p), set()).add(d)
    svcs = [(d, sid, low(n)) for d, sid, n in services if label_ok(low(n)) or mutant == "dotted-name"]
    if mutant != "service-shadows-device" and q in pets:
        return ("dev", min(pets[q])) if len(pets[q]) == 1 else None
    cands = {(d, sid) for d, sid, n in svcs if n == q}
    if not cands and "." in q:
        name, _, pet = q.rpartition(".")
        devs = pets.get(pet, set())
        if len(devs) == 1 or mutant == "qualified-any-device":
            cands = {(d, sid) for d, sid, n in svcs if n == name and (d in devs or mutant == "qualified-any-device")}
    if mutant == "service-shadows-device" and not cands and q in pets:
        return ("dev", min(pets[q])) if len(pets[q]) == 1 else None
    if len(cands) == 1 or (cands and mutant == "name-first-wins"):
        return ("svc",) + min(cands)
    return None


NAME_SERVICES = [("pop", "s1", "jellyfin"), ("dovm", "s2", "jellyfin"), ("pop", "s3", "Jellyfin"),
                 ("dovm", "s4", "pop"), ("pop", "s5", "jellyfin.dovm"), ("dovm", "s6", "web")]
NAME_PETS = [{"pop": "pop", "dovm": "dovm"}, {"pop": "box", "dovm": "box"}, {"pop": "web", "dovm": "dovm"}]
NAME_QUERIES = ("jellyfin", "Jellyfin", "jellyfin.pop", "jellyfin.dovm", "pop", "dovm", "web", "web.dovm",
                "box", "jellyfin.box", "s1", "jellyfin.dovm.pop")


def names_check(mutant=None, collect=None):
    """Exhaustive over subsets of services and three petname maps."""
    n = 0
    for k in range(len(NAME_SERVICES) + 1):
        for svcs in itertools.combinations(NAME_SERVICES, k):
            for pets in NAME_PETS:
                for q in NAME_QUERIES:
                    n += 1
                    got = resolve(q, list(svcs), pets, mutant)
                    if collect is not None:
                        collect.append({"services": enc(svcs), "petnames": pets, "query": q, "result": enc(got)})
                    err = name_violation(q, svcs, pets, got) or (
                        None if resolve(q, list(reversed(svcs)), dict(reversed(list(pets.items()))), mutant) == got
                        else "NAMES violated: the result depends on the order services arrived")
                    if err:
                        return n, f"{err} [{q} {svcs} {pets}]"
    return n, None


def name_violation(q, svcs, pets, got):
    ql = q.lower()
    owners = [d for d, p in pets.items() if p.lower() == ql]
    if owners:
        if got not in ((("dev", owners[0]),) if len(owners) == 1 else (None,)):
            return f"NAMES violated: {q} is the viewer's petname for {owners} but resolved to {got}"
        return None
    if got is None:
        same = [(d, sid) for d, sid, nm in svcs if nm.lower() == ql and label_ok(nm.lower())]
        if len(same) == 1:
            return f"NAMES violated: {q} names one service but resolved to nothing"
        return None
    if got[0] != "svc":
        return f"NAMES violated: {q} resolved to device {got} without being its petname"
    d, sid = got[1], got[2]
    nm = [x for dd, s2, x in svcs if (dd, s2) == (d, sid)][0].lower()
    if not label_ok(nm):
        return f"NAMES violated: {q} resolved to {got}, whose name {nm} is not a label"
    if nm == ql:
        if len([1 for dd, s2, x in svcs if x.lower() == ql]) != 1:
            return f"NAMES violated: {q} is shared by several services but resolved to {got}"
        return None
    name, _, pet = ql.rpartition(".")
    devs = [dd for dd, p in pets.items() if p.lower() == pet]
    if nm != name or devs != [d]:
        return f"NAMES violated: {q} resolved to {got} on a device that petname does not name"
    if len([1 for dd, s2, x in svcs if dd == d and x.lower() == name]) != 1:
        return f"NAMES violated: {q} is shared by several services on {d} but resolved to {got}"
    return None


# --- mutants and main ------------------------------------------------------------------------

ENGINE_MUTANTS = [
    ("chain-allowed", "NOCHAIN", "another of my devices' introduction lets an outsider reach this one"),
    ("no-cascade", "CASCADE|KEYJOIN", "an introduction or enrolment outlives its end"),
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
    ("revoke-ignored", "REVOKE", "a revoked grant still counts"),
    ("route-own-and-overlay", "FILTER", "a route grant covers an own, overlay or special address"),
    ("rank2-cuts-lapse", "FREEZE", "a rank-2 freeze lapses when its credential is removed"),
    ("rank1-removes", "ESCALATE", "a rank-1 key removes a credential"),
    ("ephemeral-forever", "KEYJOIN", "an ephemeral enrolment outlives the device's departure"),
    ("key-in-everyone", "KEYJOIN", "a key-joined device is part of Everyone"),
    ("unvalidated-key", "KEYJOIN", "a redemption without the key's secret admits a device"),
    ("any-recorder", "KEYJOIN", "a redemption recorded by any device counts"),
    ("key-no-expiry", "KEYJOIN", "a key redeemed after expiry or revocation still admits"),
    ("share-outlives-mesh", "TEMPMESH", "a share to Everyone outlives the mesh"),
    ("tag-outlives-mesh", "TEMPMESH", "an owner-proof group tag outlives the mesh"),
    ("svctag-outlives-mesh", "TEMPMESH", "an owner-proof service tag outlives the mesh"),
    ("publish-forever", "SHARE", "a share outlives its lifetime"),
    ("publish-any-live", "SHARE", "a share ended by a later publish still counts"),
    ("grant-follows-name", "SHARE", "a grant follows a service's name instead of its id"),
    ("owner-proof-outside", "GRANT|CODE", "owner proof decides for a device in no mesh"),
    ("link-outlives-mesh", "TEMPMESH", "a link to another mesh outlives our mesh, or holds without a live Link"),
    ("rank1-mesh", "TEMPMESH", "an owner-device key extends or revives the mesh"),
]
# The engine mutants above that the fixed cases also catch; the self-test runs
# each of them once more with the fixed cases stubbed out, so the random
# invariants must catch them on their own.
RANDOM_TOO = ("share-outlives-mesh", "tag-outlives-mesh", "svctag-outlives-mesh", "publish-forever",
              "publish-any-live", "grant-follows-name", "owner-proof-outside", "link-outlives-mesh", "rank1-mesh")
RANDOM_NIGHTLY = {"share-outlives-mesh"}     # the 40-scenario sample misses it; the full one catches it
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
    ("filter-static-port", "the filter names a port's service from a fixed table, not live publishes"),
    ("filter-one-service", "only one of the live services on a port is asked"),
]
CODE_MUTANTS = [
    ("code-no-expiry", "a long code works after it expires"),
    ("code-reuse", "a long code works twice"),
    ("code-unshown", "the guest grants what it was asked but did not accept"),
    ("mint-beyond-scope", "a device mints a code offering another device"),
    ("expired-still-allowed", "a code's connection outlives its lifetime"),
    ("code-owner-key", "a code's grants are signed with an owner key the minter holds"),
    ("code-impostor", "the guest signs for whoever completed the PAKE, not the minter's key"),
    ("code-reuses-service-id", "a code's publish reuses the asked service's ID, ending or reviving other shares"),
    ("code-id-minter-chosen", "a code's service ID is only what the minter chose, so another minter's code collides"),
    ("code-taken-ignored", "the guest accepts a code whose service ID it already publishes"),
    ("activated-shows-ended", "the redemption shows earlier grants that ended or were revoked"),
    ("activated-by-fields", "the redemption shows only t's own grants naming s and t, not every grant the pair activates"),
]
NAME_MUTANTS = [
    ("name-first-wins", "a bare name two services share resolves to one"),
    ("service-shadows-device", "a service's name wins over the viewer's petname"),
    ("qualified-any-device", "name.petname resolves on a device the petname does not name"),
    ("name-case", "names differing only in case are different names"),
    ("dotted-name", "a service name with a dot resolves"),
]
BATCH_MUTANTS = [("batch-partial", "part of a tampered batch applies"),
                 ("batch-allows-cred", "a batch adds a credential")]

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_vectors.json")


def fixture_rows():
    """Hand-made decision cases so every reason, and the rank rules, appear in
    the vectors whatever the sampling."""
    rows = []

    def row(tag, objs, local, now, q):
        e = Engine(objs, local, now)
        got = e.decide(*q)
        rows.append({"fixture": tag, "now": now, "objects": enc(objs), "local": enc_local(local),
                     "query": list(q), "allow": got[0], "reason": got[1]})
    for passkeys in (True, False):
        objs, local = genesis(passkeys)
        g = "pk1" if passkeys else "phrase"
        for d in local:
            local[d]["last_heard"] = 5
        if passkeys:
            for verb in VERBS:
                row("exception", objs + [("exception", "pop", "dovm", verb, 9, "pk1")], local, 5,
                    ("pop", "dovm", verb, None))
                row("exception-on-never", objs + [("exception", "pop", "dovm", verb, 9, "pk2"),
                                                  ("never", "pop", verb, "pk1")], local, 5, ("pop", "dovm", verb, None))
                row("exception-ended", objs + [("exception", "pop", "dovm", verb, 4, "pk1")], local, 5,
                    ("pop", "dovm", verb, None))
                row("exception-by-device-key", objs + [("exception", "pop", "dovm", verb, 9, "okmac")], local, 5,
                    ("pop", "dovm", verb, None))
            row("owner-shell-exception", objs + [("exception", "mac", "pop", "shell", 9, "pk1")], local, 5,
                ("mac", "pop", "shell", None))
            row("rank2-freeze-never-lapses", objs + [("freeze", "dovm", "pk2"), ("cred_rm", "pk2", "pk1")], local, 5,
                ("pop", "dovm", "files", None))
        row("rank1-cannot-remove", objs + [("cred_rm", "okphone", "okmac"), ("enrol", "x1", FOREVER, "okphone")],
            local, 5, ("pop", "x1", "files", None))
        row("rank1-cut-key-void", objs + [("freeze", "mac", g), ("enrol", "x1", FOREVER, "okmac")], local, 5,
            ("pop", "x1", "files", None))
        row("mutual-rank1", objs + [("freeze", "phone", "okmac"), ("freeze", "mac", "okphone")], local, 5,
            ("pop", "mac", "files", None))
        row("cascade", objs + [("enrol", "x1", 4, g)], local, 5, ("pop", "x1", "files", None))
        # a temporary mesh: what ends with it, and what does not
        temp = [o for o in objs if o[0] != "mesh"] + [("mesh", 4, g)]
        for extra, q in temp_mesh_cases():
            extra = [o[:-1] + (g,) if o[-1] == "pk1" else o for o in extra]
            row("temp-mesh-live", objs + extra, local, 5, q)
            row("temp-mesh-ended", temp + extra, local, 5, q)
        row("temp-mesh-own-pair", temp + [("pair", "pop", "ana", FOREVER, None, "pop"),
                                          ("grant", ("dev", "ana"), "files", ("dev", "pop"), FOREVER, "pop")],
            local, 5, ("pop", "ana", "files", None))
        # shares: a lifetime, ended early by a later publish, renamed
        shared = [("pair", "pop", "ana", FOREVER, None, "pop"),
                  ("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop")]
        for tag, extra in (("share-live", []), ("share-ended", [("publish", "pop", "jellyfin", "jellyfin", 8096, 4, 1, "pop")]),
                           ("share-unshared", [("publish", "pop", "jellyfin", "jellyfin", 8096, 3, 3, "pop")]),
                           ("share-renamed", [("publish", "pop", "jellyfin", "ssh", 8096, FOREVER, 3, "pop")]),
                           ("share-renamed-other", [("publish", "pop", "ssh", "jellyfin", 22, FOREVER, 3, "pop")])):
            for svc in ("jellyfin", "ssh"):
                row(tag, objs + shared + extra, local, 5, ("pop", "ana", "connect", svc))
        # a long code: the borrowed box (solo) lets the Mac in for 2 hours
        code = mint(Engine(objs, local, 0), "mac", (), (("shell", None), ("connect", "jupyter")), ("for", 2), 3)
        _, (mine, theirs) = redeem(("fresh",), code, 1, "solo", key_of("mac"), (("shell", None), ("connect", "jupyter")))
        for now in (2, 3):
            for q in (("solo", "mac", "shell", None), ("solo", "mac", "connect", "key:mac/c1/jupyter"),
                      ("solo", "mac", "connect", "jupyter"), ("solo", "pop", "shell", None), ("mac", "solo", "files", None)):
                row("code-%s" % ("live" if now == 2 else "ended"), objs + mine + theirs, local, now, q)
        # a link ends with the mesh; only rank 2 extends a mesh
        for tag, o in (("link-live", objs), ("link-ended", temp)):
            row(tag, o + [("lenrol", "pop", "L"), ("link", "L", FOREVER, g)], local, 5, ("pop", "bob", "connect", "jellyfin"))
        row("link-none", objs + [("lenrol", "pop", "L")], local, 5, ("pop", "bob", "connect", "jellyfin"))
        row("mesh-by-rank1", temp + [("mesh", FOREVER, "okphone")], local, 5, ("pop", "phone", "files", None))
        # owner proof decides nothing for a device in no mesh
        row("owner-proof-outside", objs + [("pair", "solo", "mac", FOREVER, None, "solo")], local, 5,
            ("solo", "mac", "files", None))
    return rows


def exhaustive_vectors_text():
    """The exhaustive tail of the vectors file: long codes, names and the
    filter. Cheap: no random scenarios."""
    fcases = []
    filter_check(collect=fcases)
    fbody = ",\n".join("  " + json.dumps(r) for r in fcases)
    states = {}
    for explicit in (False, True):
        for paired in (False, True):
            for variant in FILTER_VARIANTS:
                o, loc = filter_state(explicit, paired, variant)
                states[f"{int(explicit)}{int(paired)}{variant}"] = {"objects": enc(o), "local": enc_local(loc), "now": 30}
    head = json.dumps({"conntrack": [["dovm"] + list(FLOW)], "fields": [
        "explicit_only", "paired", "peer", "src", "dst", "sport", "dport", "icmp_embedded", "variant"],
        "me": "pop", "states": states})
    crows, nrows = [], []
    code_check(collect=crows)
    names_check(collect=nrows)
    cbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in crows)
    nbody = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in nrows)
    worlds = {}
    for name, frozen in (("plain", False), ("frozen", True)):
        cobjs, cloc = code_world(FOREVER, frozen)
        worlds[name] = {"objects": enc(cobjs), "local": enc_local(cloc)}
    csetup = json.dumps(worlds, sort_keys=True)
    return ('"code_setup": %s,\n"codes": [\n%s\n],\n"names": [\n%s\n],\n' % (csetup, cbody, nbody) +
            '"filter_setup": %s,\n"filter": [\n%s\n]}\n' % (head, fbody))


def vectors():
    rows = {}
    err = run_scenarios(collect=rows)
    assert err is None, err
    flat = [r for k in sorted(rows) for r in rows[k]] + fixture_rows()
    body = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in flat)
    return '{"model": "proofs/access_model.py", "rows": [\n%s\n],\n' % body + exhaustive_vectors_text()


def _tup(x):
    return tuple(_tup(i) for i in x) if isinstance(x, list) else x


def replay_rows():
    """Every decision row in the vectors file, decided again by the engine as
    it stands (with MUTANT applied). The fast tier's drift check, and a cheap
    detector for engine mutants."""
    with open(VECTORS, encoding="utf-8") as f:
        rows = json.load(f)["rows"]
    for r in rows:
        local = {d: {k: (set(v) if k == "never" else v) for k, v in x.items()} for d, x in r["local"].items()}
        q = r["query"]
        got = Engine([_tup(o) for o in r["objects"]], local, r["now"]).decide(*q)
        if [got[0], got[1]] != [r["allow"], r["reason"]]:
            return f"VECTOR differs: {q} gives {got}, the file says {r['allow']}, {r['reason']}"
    return None


# The fast tier (pull requests) samples FAST_SCENARIOS random scenarios. An
# engine mutant counts as caught there by the vector rows or by that sample;
# these few are caught only by the full sample and are left to the nightly
# run. Each mutant marked * also has a cheap dedicated check that runs in both
# tiers (adversarial or auth-key mutants).
FAST_SCENARIOS = 40
NIGHTLY_ONLY = {"key-lan", "key-in-everyone"}


def main(argv):
    global MUTANT
    out = sys.stderr if "--vectors" in argv else sys.stdout
    fast = "--fast" in argv
    n = FAST_SCENARIOS if fast else 300
    MUTANT = None
    tier = "fast tier" if fast else "full"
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
              ("authkeys", authkey_check), ("batch", lambda: (0, batch_check())),
              ("requests", request_check), ("history", lambda: (0, history_check())),
              ("filter", filter_check), ("codes", code_check), ("names", names_check)]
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
        if err or not text.endswith(exhaustive_vectors_text()):
            print(f"  vectors: proofs/access_vectors.json is stale ({err or 'code, name or filter cases'}); "
                  "regenerate with --vectors")
            return 1
        print("  vectors: every row decides as recorded; the code, name and filter cases match the model")
    else:
        if text != vectors():
            print("  vectors: proofs/access_vectors.json is stale; regenerate with --vectors")
            return 1
        print("  vectors: proofs/access_vectors.json matches the model")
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
        global SKIP_FIXED
        for m, expect, what in ENGINE_MUTANTS:
            if m not in RANDOM_TOO:
                continue
            if fast and m in RANDOM_NIGHTLY:
                print(f"  {m + ' (random)':<27} nightly     {expect}: {what}; without the fixed cases, full sample only")
                continue
            SKIP_FIXED = True
            try:
                ok &= report(m + " (random)", expect, what + ", without the fixed cases",
                             with_mutant(m, lambda: run_scenarios(n=n)))
            finally:
                SKIP_FIXED = False
        for m, expect, what in ADVERSARIAL_MUTANTS:
            ok &= report(m + " (adversary)", expect, what, with_mutant(m, adversarial_check)[1])
        for m, what in AUTHKEY_MUTANTS:
            ok &= report(m + " (keys)", "KEYJOIN", what, with_mutant(m, authkey_check)[1])
        ok &= report("keep-all", "STOLEN", "the removal keeps what the thief added", with_mutant("keep-all", stolen_check))
        for m, what in BATCH_MUTANTS:
            ok &= report(m, "BATCH", what, with_mutant(m, batch_check))
        for m, what in REQUEST_MUTANTS:
            ok &= report(m, "REQUEST", what, request_check(m)[1])
        ok &= report("length-only", "HISTORY", "peers compare only the history length", history_check("length-only"))
        for m, what in FILTER_MUTANTS:
            ok &= report(m, "FILTER", what, filter_check(m)[1])
        for m, what in CODE_MUTANTS:
            ok &= report(m, "CODE", what, code_check(m)[1])
        for m, what in NAME_MUTANTS:
            ok &= report(m, "NAMES", what, names_check(m)[1])
    print("ALL PROVEN" if ok else "FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
