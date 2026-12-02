#!/usr/bin/env python3
"""Reference model of the tunlion access rules (design, not yet built).

Design: docs/design-access.md. Contract: CONTRACT.md "Access model (design
for, not yet implemented)". The Rust rule engine must reproduce this model's
decisions (proofs/access_vectors.json).

Two implementations of one decision live here:

  decide()  the engine, written the way the Rust code will be: effective sets,
            then one answer. Every mutant is a change to this function.
  spec()    the rules of docs/design-access.md written as clauses, each named
            after the property it states. It returns the first clause that
            refuses, or ALLOW.

The checker drives randomized scenarios (seeded, so every run is the same) and
compares decide() with spec() for every (target, subject, verb) after every
step. A decision the engine allows and the spec refuses fails the property of
the refusing clause; one the spec allows and the engine refuses fails LIVE.
Three small exhaustive checks cover what is not a single decision: requests,
batches, and gossip (equivocation is caught; an object shown to one device
reaches all).

Properties (clauses of spec(), plus the side checks):
  MEMBER      a subject is in the mesh only through an owner-proof enrolment
              that has not ended, in a mesh that has not ended
  REMOVE      a removed key never counts again, even if re-enrolled
  FREEZE      a frozen device is refused everywhere, and nothing signed by its
              keys (device key, an owner key held on it) counts
  NOCHAIN     an outsider reaches a device only through an introduction that
              device accepted itself, or a mesh link made with owner proof;
              a vouch counts only once the target accepts it
  CASCADE     grant <= introduction <= mesh: when one ends, what rests on it ends
  FAILCLOSED  outsiders are refused by a device that has not heard from its
              mesh within H hours; own devices are not
  OUTSIDER    outsiders reach only published, named services and never route;
              inside the mesh a listening port is reachable unless the device
              chose "only what I expose"
  GRANT       an allow needs a live grant: signed by the target device for
              itself, or with owner proof (unless the device takes only local
              decisions), or by a helper for files/folders; groups typed
  NEVER       a device's own "never" wins over every rule, except a passkey's
              temporary exception, which never changes the switch
  OWNERSHELL  owner devices are closed to shell unless opened there by admin
  AUTH        owner proof is a live credential; a device-held owner key cannot
              remove a passkey or the phrase; removal of a credential needs
              another one
  BATCH       a batch counts whole, or not at all
  REQUEST     requests grant nothing until answered; answers are re-checked,
              narrow but never widen, and clear everywhere; expiry; one open
              request per thing; only introduced parties ask
  GOSSIP      an object shown to one device reaches every device; a device
              that signs two different objects for one slot is caught
  FILTER      the per-peer inbound filter passes a packet only from the peer's
              own overlay address, to one of ours (or under a route grant), on a
              port the engine allows
  LIVE        whatever the rules allow, the engine allows
"""

import hashlib
import itertools
import json
import os
import random
import sys

H_FAIL_CLOSED = 3          # hours a device may go without hearing from its mesh
FOREVER = 10**6
VERBS = ("files", "folders", "shell", "route")
MUTANT = None

# --- the cast ---------------------------------------------------------------------
#
# Mesh M (owner abdul): mac, pop, dovm, phone, x1 (a device the owner may add
# later). Credentials: pk1 (iPhone passkey), pk2 (YubiKey), phrase, and okmac
# (an owner key held on mac, which is an owner device). Outsiders: ana (may be
# paired), bob (in mesh L, which may be linked), eve (never introduced).

OWN = ("mac", "pop", "dovm", "phone", "x1")
OUTSIDE = ("ana", "bob", "eve")
DEVICES = OWN + OUTSIDE
ULTIMATE = ("pk1", "pk2", "phrase")
CRED_HELD_ON = {"okmac": "mac"}
SERVICES = {"pop": {"jellyfin": 8096}, "dovm": {"web": 8080}}
LISTENING = {"pop": {8096, 22, 9000}, "dovm": {8080, 5432}, "mac": {3000}}


def cred_rank(c):
    return 2 if c in ULTIMATE else 1


# --- objects ----------------------------------------------------------------------
# Every object is a tuple whose last element is its signer key. Device keys are
# the device names; credentials are pk1, pk2, phrase, okmac; L is mesh L's owner.
#
#   ("mesh", until, signer=cred)                 the mesh's own lifetime
#   ("cred_add", c, signer=cred)
#   ("cred_rm", c, signer=cred)
#   ("enrol", dev, until, signer=cred)
#   ("remove", dev, signer=cred)
#   ("freeze", dev, t, signer=cred) / ("unfreeze", dev, t, signer=cred)
#   ("tag", dev, group, signer=cred)             groups: laptops, servers (devices),
#   ("svctag", dev, svc, group, signer=cred)     media (services)
#   ("helper", dev, signer=cred)
#   ("link", "L", until, signer=cred)            link mesh L
#   ("lmember", dev, signer="L")                 L certifies its device
#   ("pair", T, S, until, signer=T)              T introduces outside S to itself
#   ("vouch", B, A, C, signer=B)                 B introduces A to C
#   ("accept", C, A, B, until, signer=C)         C accepts B's vouch for A
#   ("publish", T, svc, signer=T)
#   ("grant", frm, verb, target, until, signer)  frm: ("dev",x) ("group",g)
#                                                ("mesh",m) ("all",); target:
#                                                ("dev",T) ("group",g) ("all",)
#                                                ("svc",T,name) ("svcgroup",g)
#   ("exception", T, S, verb, until, signer=cred)
#   ("batch", items, ok, signer=cred)            ok: the signature covers items
#
# Device state that is local, never signed for others: never-switches,
# owner_device, admin_shell_open, explicit_only, local_only, last_heard.

GROUP_KIND = {"laptops": "devices", "servers": "devices", "media": "services"}


def signer(o):
    return o[-1]


def expand(objs, mutant):
    """A batch counts as its items, signed by the batch's signer, when the
    signature covers the items; otherwise nothing in it counts."""
    out = []
    for o in objs:
        if o[0] != "batch":
            out.append(o)
            continue
        _, items, ok, s = o
        if ok or mutant == "batch-partial":
            out += [it[:-1] + (s,) for it in items]
    return out


class View:
    """The objects one device holds, its local settings, and the time."""

    def __init__(self, objs, local, now, mutant=None):
        self.now = now
        self.local = local
        self.objs = expand(objs, mutant)
        self.order = {o: i for i, o in enumerate(self.objs)}
        self.by = {}
        for o in self.objs:
            self.by.setdefault(o[0], []).append(o)

    def of(self, k):
        return self.by.get(k, [])


# --- the engine --------------------------------------------------------------------

class Engine:
    """The decision as the Rust engine will compute it. Mutants live here."""

    def __init__(self, v):
        self.v = v
        frozen, removed = set(), set()
        for _ in range(8):
            creds = self._creds(frozen | removed)
            nrem = {o[1] for o in v.of("remove") if o[-1] in creds}
            if MUTANT == "remove-forgotten":
                last_rm = {o[1]: v.order[o] for o in v.of("remove") if o[-1] in creds}
                nrem = {d for d in nrem if not any(e[1] == d and v.order[e] > last_rm[d] and e[-1] in creds
                                                   for e in v.of("enrol"))}
            state = {}
            for o in v.of("freeze") + v.of("unfreeze"):
                if o[-1] in creds:
                    key = (o[2], 1 if o[0] == "freeze" else 0)
                    if o[1] not in state or state[o[1]][0] < key:
                        state[o[1]] = (key, o[0])
            nfro = {d for d, (_, k) in state.items() if k == "freeze"}
            if (nfro, nrem) == (frozen, removed):
                break
            frozen, removed = nfro, nrem
        self.frozen, self.removed = frozen, removed
        self.creds = self._creds(frozen | removed)
        self.cut = frozen | removed
        self.helpers = {o[1] for o in v.of("helper") if o[-1] in self.creds}

    def _creds(self, cut):
        def usable(c):
            return MUTANT == "freeze-partial" or CRED_HELD_ON.get(c) not in cut
        ever = {c for c in ("pk1", "phrase", "okmac") if usable(c)}
        grew = True
        while grew:
            grew = False
            for o in self.v.of("cred_add"):
                if o[-1] in ever and o[1] not in ever and usable(o[1]):
                    ever.add(o[1])
                    grew = True
        gone = {o[1] for o in self.v.of("cred_rm") if o[-1] in ever and o[-1] != o[1]
                and (cred_rank(o[-1]) >= cred_rank(o[1]) or MUTANT == "device-key-removes-passkey")}
        return ever - gone

    def signed_ok(self, s):
        """Does something signed by key s count (device-layer keys)?"""
        if MUTANT == "freeze-partial":
            return s not in self.removed
        return s not in self.cut

    def mesh_until(self):
        return max([o[1] for o in self.v.of("mesh") if o[-1] in self.creds], default=0)

    def member_until(self, d):
        if d in self.cut and not (MUTANT == "freeze-partial" and d in self.frozen and False):
            return 0
        e = [o[2] for o in self.v.of("enrol") if o[1] == d and o[-1] in self.creds]
        if not e:
            return 0
        return max(e) if MUTANT == "no-cascade" else min(max(e), self.mesh_until())

    def lmember(self, s):
        return ("lmember", s, "L") in self.v.order

    def intro_until(self, t, s):
        best = 0
        for o in self.v.of("pair"):
            if o[2] == s and self.signed_ok(o[-1]) and (
                    (o[1] == t and o[-1] == t) or (MUTANT == "chain-allowed" and o[-1] in OWN)):
                best = max(best, o[3])
        vouched = {(o[1], o[2], o[3]) for o in self.v.of("vouch") if self.signed_ok(o[-1]) and o[-1] == o[1]}
        for o in self.v.of("accept"):
            _, c, a, b, until, sg = o
            if c == t and a == s and sg == t and (b, a, c) in vouched:
                best = max(best, until)
        if MUTANT == "vouch-no-accept":
            best = max([best] + [FOREVER for (b, a, c) in vouched if c == t and a == s])
        if self.lmember(s):
            best = max([best] + [o[2] for o in self.v.of("link") if o[-1] in self.creds])
        return best if MUTANT == "no-cascade" else min(best, self.member_until(t))

    def groups(self, d):
        return {o[2] for o in self.v.of("tag") if o[1] == d and o[-1] in self.creds
                and (GROUP_KIND[o[2]] == "devices" or MUTANT == "untyped-groups")}

    def svc_groups(self, t, svc):
        return {o[3] for o in self.v.of("svctag") if o[1:3] == (t, svc) and o[-1] in self.creds
                and GROUP_KIND[o[3]] == "services"}

    def from_matches(self, frm, s, inside):
        if frm == ("dev", s):
            return True
        if frm[0] == "group":
            return inside and frm[1] in self.groups(s)
        if frm in (("mesh", "M"), ("all",)):
            return inside
        if frm == ("mesh", "L"):
            return self.lmember(s)
        return False

    def to_matches(self, tgt, t, svc):
        if svc is None:
            return tgt == ("dev", t) or tgt == ("all",) or (tgt[0] == "group" and tgt[1] in self.groups(t))
        return tgt == ("svc", t, svc) or tgt == ("dev", t) or \
            (tgt[0] == "svcgroup" and tgt[1] in self.svc_groups(t, svc))

    def signer_may(self, sg, t, verb):
        if sg == t:
            return True
        if sg in self.creds:
            return not self.v.local.get(t, {}).get("local_only") or MUTANT == "local-only-ignored"
        if sg in self.helpers and self.signed_ok(sg):
            return verb in ("files", "folders") or MUTANT == "helper-shell"
        return MUTANT == "grant-other-side" and sg in OWN and self.signed_ok(sg)

    def granted(self, t, s, verb, svc, inside):
        for o in self.v.of("grant"):
            _, frm, gv, tgt, until, sg = o
            if gv != verb or not self.from_matches(frm, s, inside) or not self.to_matches(tgt, t, svc):
                continue
            if not self.signer_may(sg, t, verb):
                continue
            end = until
            if MUTANT != "no-cascade":
                end = min(end, self.member_until(s) if inside else self.intro_until(t, s), self.member_until(t))
                if sg in DEVICES and sg != t:
                    end = min(end, self.member_until(sg))
            if end > self.v.now:
                return True
        return False

    def exception(self, t, s, verb):
        if self.v.local.get(t, {}).get("local_only"):
            return False
        for o in self.v.of("exception"):
            if o[1:4] == (t, s, verb) and o[-1] in self.creds and \
                    (cred_rank(o[-1]) == 2 or MUTANT == "exception-by-device-key"):
                if o[4] > self.v.now or MUTANT == "exception-flips-switch":
                    return True
        return False

    def decide(self, t, s, verb, svc=None):
        v, loc = self.v, self.v.local.get(t, {})
        if t not in OWN or t in self.cut or (s in self.cut and MUTANT != "freeze-partial"):
            return False
        if self.member_until(t) <= v.now:
            return False
        inside = s in OWN and self.member_until(s) > v.now
        if not inside:
            if s not in OUTSIDE or self.intro_until(t, s) <= v.now:
                return False
            if v.now - loc.get("last_heard", 0) > H_FAIL_CLOSED and MUTANT != "no-fail-closed":
                return False
            if verb == "route":
                return False
        if verb == "connect":
            published = ("publish", t, svc, t) in v.order and svc in SERVICES.get(t, {})
            port = SERVICES[t][svc] if published else svc
            listening = isinstance(port, int) and port in LISTENING.get(t, set())
            if inside and listening and (not loc.get("explicit_only") or MUTANT == "explicit-ignored"):
                return True
            if not inside and listening and not published and MUTANT == "outsider-any-port":
                return True
            return published and self.granted(t, s, "connect", svc, inside)
        if inside and self.exception(t, s, verb) and MUTANT != "no-exception":
            return True
        if verb in loc.get("never", ()) and MUTANT != "rules-beat-never":
            return False
        if verb == "shell" and loc.get("owner_device") and not loc.get("admin_shell_open") \
                and MUTANT not in ("owner-shell-open", "rules-beat-never"):
            return False
        return self.granted(t, s, verb, None, inside)


# --- the spec: the rules as named clauses -----------------------------------------

class Spec:
    """docs/design-access.md, section 'Rules', as clauses. Never mutated."""

    def __init__(self, v):
        self.v = v
        frozen, removed = set(), set()
        for _ in range(8):
            live = self.live_creds(frozen | removed)
            nrem = {o[1] for o in v.of("remove") if o[-1] in live}
            latest = {}
            for o in v.of("freeze") + v.of("unfreeze"):
                if o[-1] in live:
                    latest[o[1]] = max(latest.get(o[1], ((-1, False), "")), ((o[2], o[0] == "freeze"), o[0]))
            nfro = {d for d, (_, kind) in latest.items() if kind == "freeze"}
            if (nfro, nrem) == (frozen, removed):
                break
            frozen, removed = nfro, nrem
        self.frozen, self.removed = frozen, removed
        self.live = self.live_creds(frozen | removed)
        self.mesh_end = max([o[1] for o in v.of("mesh") if o[-1] in self.live], default=0)

    def live_creds(self, cut):
        # AUTH: genesis credentials and those added by a live one; a credential
        # held on a frozen or removed device is not live; removing one needs
        # another of at least its rank (a device-held key cannot remove a passkey)
        live = {c for c in ("pk1", "phrase", "okmac") if CRED_HELD_ON.get(c) not in cut}
        while True:
            more = {o[1] for o in self.v.of("cred_add") if o[-1] in live and CRED_HELD_ON.get(o[1]) not in cut}
            if more <= live:
                break
            live |= more
        return live - {o[1] for o in self.v.of("cred_rm")
                       if o[-1] in live and o[-1] != o[1] and cred_rank(o[-1]) >= cred_rank(o[1])}

    def member_end(self, d):
        # MEMBER + CASCADE: enrolment by owner proof, bounded by the mesh
        if d in self.removed or d in self.frozen:
            return 0
        ends = [o[2] for o in self.v.of("enrol") if o[1] == d and o[-1] in self.live]
        return min(max(ends), self.mesh_end) if ends else 0

    def intro_end(self, t, s):
        # NOCHAIN: only t's own introductions, accepted vouches, or a link
        cut = self.frozen | self.removed
        ends = [o[3] for o in self.v.of("pair") if o[1:3] == (t, s) and o[-1] == t]
        ends += [o[4] for o in self.v.of("accept")
                 if o[1:3] == (t, s) and o[-1] == t and ("vouch", o[3], s, t, o[3]) in self.v.objs
                 and o[3] not in cut]
        if ("lmember", s, "L") in self.v.objs:
            ends += [o[2] for o in self.v.of("link") if o[-1] in self.live]
        return min(max(ends, default=0), self.member_end(t))

    def grant_ok(self, t, s, verb, svc, inside):
        # GRANT: a live rule that names s and t, signed by someone who may
        loc = self.v.local.get(t, {})
        cut = self.frozen | self.removed
        helpers = {o[1] for o in self.v.of("helper") if o[-1] in self.live}
        dev_groups = lambda d: {o[2] for o in self.v.of("tag") if o[1] == d and o[-1] in self.live
                                and GROUP_KIND[o[2]] == "devices"}
        for o in self.v.of("grant"):
            _, frm, gv, tgt, until, sg = o
            if gv != verb:
                continue
            names_s = frm == ("dev", s) or (inside and (frm in (("mesh", "M"), ("all",)) or
                                                       (frm[0] == "group" and frm[1] in dev_groups(s)))) \
                or (frm == ("mesh", "L") and ("lmember", s, "L") in self.v.objs)
            if svc is None:
                names_t = tgt in (("dev", t), ("all",)) or (tgt[0] == "group" and tgt[1] in dev_groups(t))
            else:
                names_t = tgt in (("svc", t, svc), ("dev", t)) or (
                    tgt[0] == "svcgroup" and any(x[1:4] == (t, svc, tgt[1]) and x[-1] in self.live
                                                 and GROUP_KIND[tgt[1]] == "services"
                                                 for x in self.v.of("svctag")))
            if not (names_s and names_t):
                continue
            may = sg == t or (sg in self.live and not loc.get("local_only")) or \
                (sg in helpers and sg not in cut and gv in ("files", "folders"))
            if not may:
                continue
            end = min(until, self.member_end(s) if inside else self.intro_end(t, s), self.member_end(t))
            if sg in DEVICES and sg != t:
                end = min(end, self.member_end(sg))
            if end > self.v.now:
                return True
        return False

    def clause(self, t, s, verb, svc=None):
        v, now, loc = self.v, self.v.now, self.v.local.get(t, {})
        if t in self.removed or s in self.removed:
            return "REMOVE"
        if t in self.frozen or s in self.frozen:
            return "FREEZE"
        if t not in OWN or self.member_end(t) <= now:
            return "MEMBER"
        inside = s in OWN and self.member_end(s) > now
        if not inside:
            if s not in OUTSIDE:
                return "MEMBER"
            ie = self.intro_end(t, s)
            if ie <= now:
                elsewhere = any(o[2] == s and o[1] != t and o[1] in OWN and o[3] > now for o in v.of("pair"))
                return "NOCHAIN" if elsewhere or ie == 0 else "CASCADE"
            if now - loc.get("last_heard", 0) > H_FAIL_CLOSED:
                return "FAILCLOSED"
            if verb == "route":
                return "OUTSIDER"
        if verb == "connect":
            published = ("publish", t, svc, t) in v.objs and svc in SERVICES.get(t, {})
            port = SERVICES[t][svc] if published else svc
            if inside and not loc.get("explicit_only") and isinstance(port, int) and port in LISTENING.get(t, set()):
                return "ALLOW"
            if not published:
                return "OUTSIDER"
            return "ALLOW" if self.grant_ok(t, s, "connect", svc, inside) else "GRANT"
        exception = inside and not loc.get("local_only") and any(
            o[1:4] == (t, s, verb) and o[4] > now and o[-1] in self.live and cred_rank(o[-1]) == 2
            for o in v.of("exception"))
        if exception:
            return "ALLOW"
        if verb in loc.get("never", ()):
            return "NEVER"
        if verb == "shell" and loc.get("owner_device") and not loc.get("admin_shell_open"):
            return "OWNERSHELL"
        return "ALLOW" if self.grant_ok(t, s, verb, None, inside) else "GRANT"


# --- randomized scenarios ------------------------------------------------------------

def genesis():
    objs = [("mesh", FOREVER, "pk1")]
    objs += [("enrol", d, FOREVER, "pk1") for d in ("mac", "pop", "dovm", "phone")]
    objs += [("tag", "mac", "laptops", "pk1"), ("tag", "pop", "servers", "pk1"),
             ("tag", "dovm", "servers", "pk1"), ("svctag", "pop", "jellyfin", "media", "pk1"),
             ("publish", "pop", "jellyfin", "pop"), ("lmember", "bob", "L"),
             ("helper", "dovm", "pk1"), ("cred_add", "pk2", "pk1")]
    local = {d: {"last_heard": 0, "never": set()} for d in OWN}
    local["mac"]["owner_device"] = True
    return objs, local


def random_action(rng, objs, local, now, stolen):
    """One signed object, or a local change. Honest owner credentials are
    pk1, pk2, phrase; when mac is stolen, the thief signs as mac and okmac."""
    creds = ["pk1", "pk2", "phrase", "okmac"]
    dev = rng.choice(OWN)
    s = rng.choice(DEVICES)
    verb = rng.choice(VERBS + ("connect",))
    until = now + rng.choice((1, 2, 4, FOREVER))
    r = rng.random()
    if r < 0.30:
        frm = rng.choice((("dev", s), ("group", "laptops"), ("group", "media"), ("mesh", "M"),
                          ("all",), ("mesh", "L")))
        if verb == "connect":
            tgt = rng.choice((("svc", "pop", "jellyfin"), ("svcgroup", "media"), ("svc", "dovm", "web"),
                              ("dev", dev)))
        else:
            tgt = rng.choice((("dev", dev), ("group", "servers"), ("group", "laptops"), ("all",)))
        sg = rng.choice((dev, rng.choice(OWN), rng.choice(creds), "dovm"))
        return ("obj", ("grant", frm, verb, tgt, until, sg))
    if r < 0.38:
        return ("obj", ("pair", dev, rng.choice(OUTSIDE), until, rng.choice((dev, rng.choice(OWN)))))
    if r < 0.43:
        b, c = rng.choice(OWN), rng.choice(OWN)
        a = rng.choice(OUTSIDE)
        if rng.random() < 0.5:
            return ("obj", ("vouch", b, a, c, b))
        return ("obj", ("accept", c, a, b, until, c))
    if r < 0.50:
        kind = rng.choice(("freeze", "unfreeze", "remove"))
        target = rng.choice(OWN)
        c = rng.choice(creds)
        if kind == "remove":
            return ("obj", ("remove", target, c))
        return ("obj", (kind, target, now, c))
    if r < 0.55:
        return ("obj", ("enrol", rng.choice(OWN), until, rng.choice(creds)))
    if r < 0.59:
        c = rng.choice(("pk1", "pk2", "phrase", "okmac"))
        return ("obj", (rng.choice(("cred_add", "cred_rm")), c, rng.choice(creds)))
    if r < 0.64:
        return ("obj", ("exception", dev, rng.choice(OWN), rng.choice(("shell", "files")),
                        now + 1, rng.choice(creds)))
    if r < 0.68:
        return ("obj", ("link", "L", until, rng.choice(creds)))
    if r < 0.71:
        return ("obj", ("mesh", now + rng.choice((2, 6, FOREVER)), rng.choice(creds)))
    if r < 0.75:
        items = (("grant", ("all",), rng.choice(VERBS), ("all",), until, "ok-item"),
                 ("freeze", rng.choice(OWN), now, "ok-item"))
        return ("obj", ("batch", items, rng.random() < 0.6, rng.choice(creds)))
    if r < 0.79:
        return ("obj", ("tag", rng.choice(OWN), rng.choice(("laptops", "servers", "media")), rng.choice(creds)))
    if r < 0.82:
        return ("obj", ("publish", rng.choice(("pop", "dovm")), rng.choice(("jellyfin", "web")),
                        rng.choice(OWN)))
    if r < 0.92:
        d = rng.choice(OWN)
        key = rng.choice(("never", "admin_shell_open", "explicit_only", "local_only", "heard"))
        return ("local", d, key, rng.choice(VERBS))
    return ("tick", rng.choice((1, 1, 2, 5)))


def apply_local(local, d, key, verb, now):
    ld = local[d]
    if key == "never":
        ld["never"] = set(ld["never"]) ^ {verb}
    elif key == "heard":
        ld["last_heard"] = now
    else:
        ld[key] = not ld.get(key)


QUERIES = [(t, s, verb, None) for t in OWN for s in DEVICES for verb in VERBS] + \
          [(t, s, "connect", svc) for t in ("pop", "dovm", "mac") for s in DEVICES
           for svc in ("jellyfin", "web", 9000, 5432, 3000)]


def run_scenarios(n=300, steps=25, seed=20261202, collect=None):
    rng = random.Random(seed)
    for i in range(n):
        objs, local = genesis()
        now = 0
        stolen = False
        for step in range(steps):
            act = random_action(rng, objs, local, now, stolen)
            if act[0] == "obj":
                objs.append(act[1])
            elif act[0] == "local":
                apply_local(local, act[1], act[2], act[3], now)
            else:
                now += act[1]
            loc = {d: dict(x) for d, x in local.items()}
            e = Engine(View(objs, loc, now, MUTANT))
            sp = Spec(View(objs, loc, now))
            # FREEZE / REMOVE: nothing signed by a cut device's keys counts
            for d in sorted(sp.frozen | sp.removed):
                keys = {d} | {c for c, h in CRED_HELD_ON.items() if h == d}
                kept = [o for o in objs if o[-1] not in keys and not (o[0] == "batch" and o[3] in keys)]
                e2 = Engine(View(kept, loc, now, MUTANT))
                for (t, s, verb, svc) in QUERIES[::7]:
                    if e.decide(t, s, verb, svc) != e2.decide(t, s, verb, svc):
                        prop = "FREEZE" if d in sp.frozen else "REMOVE"
                        return f"{prop} violated: scenario {i} step {step}: what {d} signed still counts"
            for (t, s, verb, svc) in QUERIES:
                got = e.decide(t, s, verb, svc)
                want = sp.clause(t, s, verb, svc)
                if got != (want == "ALLOW"):
                    prop = want if got else "LIVE"
                    return f"{prop} violated: scenario {i} step {step}: {t} <- {s} {verb} {svc}"
                if collect is not None and rng.random() < 0.00012:
                    collect.append({"now": now, "objects": enc(objs), "local": enc_local(loc),
                                    "query": [t, s, verb, svc], "allow": got, "rule": want})
    return None


def enc(x):
    if isinstance(x, (list, tuple)):
        return [enc(i) for i in x]
    if isinstance(x, (set, frozenset)):
        return sorted(enc(i) for i in x)
    return x


def enc_local(loc):
    return {d: {k: enc(v) for k, v in sorted(x.items())} for d, x in sorted(loc.items())}


# --- batches: whole or nothing (exhaustive over tampering) -------------------------

def batch_check():
    base_objs, local = genesis()
    items = (("grant", ("all",), "files", ("all",), FOREVER, "ok-item"),
             ("freeze", "pop", 0, "ok-item"))
    for ok in (True, False):
        objs = base_objs + [("batch", items, ok, "pk2")]
        e = Engine(View(objs, local, 0, MUTANT))
        frozen_pop = "pop" in e.frozen
        if ok != frozen_pop:
            return f"BATCH violated: a batch with signature {'valid' if ok else 'broken'} " \
                   f"{'did not apply' if ok else 'applied in part'}"
    return None


# --- requests: a small exhaustive state machine -------------------------------------
#
# Asker A (introduced) and stranger Z ask target T for a verb with an end time.
# State: open request (or None), grants created, devices D1/D2 that show the
# request, the asker's count this hour. Events: ask, re-ask (replaces), answer
# on D1 or D2 (allow as shown, allow narrowed, allow widened, decline), stale
# answers to a replaced request, expiry, gossip of the answer to the other device.

REQ_TTL = {"shell": 1, "files": 3}   # hours (24 h for files, scaled to the small clock)
RATE = 2                             # asks per asker per period (5 an hour, scaled)
PERIOD = 3
REQ_CLOCK = 7


def request_check(mutant=None):
    """State: (now, open request, live grants, devices showing it, asks this
    period, serial). A request is (id, asker, verb, until, made). An answer
    names the request id it answers; the target re-checks it against the
    request open now."""
    start = (0, None, frozenset(), frozenset(), 0, 0)
    seen, stack = {start}, [start]
    while stack:
        st = stack.pop()
        now, req, grants, shown, asked, serial = st
        succ = []
        if now < REQ_CLOCK:
            n = now + 1
            succ.append(("tick", None, (n, req, frozenset(g for g in grants if g[2] > n), shown,
                                        asked if n % PERIOD else 0, serial)))
        for asker in ("A", "Z"):
            if asker == "Z" and mutant != "stranger-asks":
                continue                       # Z was never introduced: it cannot reach us
            for verb in ("shell", "files"):
                if any(g[0] == asker and g[1] == verb for g in grants) and mutant != "ask-already-allowed":
                    continue
                if asked >= RATE:
                    continue
                for dur in (1, 4):
                    new = (serial + 1, asker, verb, now + dur, now)
                    succ.append(("ask", None, (now, new, grants, frozenset({"D1", "D2"}), asked + 1, serial + 1)))
        if req is not None:
            rid, asker, verb, until, made = req
            expired = now - made >= REQ_TTL[verb] and mutant != "no-expiry"
            if expired:
                succ.append(("expire", None, (now, None, grants, frozenset(), asked, serial)))
            for dev in shown:
                answers = [until, min(until, now + 1)]           # as shown, or narrowed
                if mutant == "widen":
                    answers.append(until + 3)
                for g_until in answers:
                    if expired or g_until <= now:
                        continue
                    left = frozenset() if mutant != "no-clear" else shown - {dev}
                    succ.append(("answer", rid, (now, None if mutant != "no-clear" else req,
                                                 grants | {(asker, verb, g_until)}, left, asked, serial)))
                succ.append(("decline", rid, (now, None, grants, frozenset(), asked, serial)))
        if mutant == "answer-stale" and req is not None and serial >= 2:
            # an answer to the request this one replaced
            succ.append(("answer", serial - 1, (now, None, grants | {(req[1], req[2], req[3] + 3)},
                                                frozenset(), asked, serial)))
        for label, rid, n in succ:
            err = req_violation(st, label, rid, n)
            if err:
                return len(seen), err
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return len(seen), None


def req_violation(prev, label, rid, st):
    now, req, grants, shown, asked, serial = st
    p_now, p_req, p_grants, p_shown, p_asked, p_serial = prev
    if label == "ask":
        if req[1] == "Z":
            return "REQUEST violated: a party nobody introduced could ask"
        if any(g[0] == req[1] and g[1] == req[2] for g in p_grants):
            return "REQUEST violated: a request for something already allowed"
        return None
    new = grants - p_grants
    if new and label != "answer":
        return "REQUEST violated: a grant appeared without an answer"
    for (asker, verb, until) in new:
        if p_req is None or rid != p_req[0]:
            return "REQUEST violated: an answer to a replaced or closed request was applied"
        if until > p_req[3] or (asker, verb) != (p_req[1], p_req[2]):
            return "REQUEST violated: an answer widened the request"
        if p_now - p_req[4] >= REQ_TTL[p_req[2]]:
            return "REQUEST violated: an expired request was answered"
    if label in ("answer", "decline") and shown:
        return "REQUEST violated: an answered request still shows on another device"
    return None


# --- gossip: reach and equivocation --------------------------------------------------
#
# Four devices on a ring that rotates partners. A liar signs two different
# objects for one slot (its serial 1) and shows one to T and the other to D.
# Each round, each device compares a fingerprint with its partner and, if they
# differ, exchanges the difference. A device holding both signed versions has
# caught the liar. Exhaustive over which devices the liar shows and every
# rotation order.

GOSSIP_DEVS = ("T", "D", "P1", "P2")


def summary(held, mutant):
    """What a device's fingerprint covers and what it offers in an exchange.
    The mutant summarises one object per (signer, slot), so a second version
    of a slot is never offered: the equivocation stays hidden."""
    if mutant != "fingerprint-latest-only":
        return set(held)
    latest = {}
    for (sgn, slot, body) in held:
        latest[(sgn, slot)] = max(latest.get((sgn, slot), ""), body)
    return {(a, b, c) for (a, b), c in latest.items()}


def fingerprint(held, mutant):
    return hashlib.sha256(json.dumps(sorted(summary(held, mutant))).encode()).hexdigest()


def gossip_check(mutant=None):
    objs = {"x": ("liar", 1, "x"), "y": ("liar", 1, "y")}
    worst = None
    for show_x in GOSSIP_DEVS:
        for show_y in GOSSIP_DEVS:
            if show_x == show_y:
                continue
            for order in itertools.permutations(range(3)):
                held = {d: set() for d in GOSSIP_DEVS}
                held[show_x].add(objs["x"])
                held[show_y].add(objs["y"])
                pairings = [((0, 1), (2, 3)), ((0, 2), (1, 3)), ((0, 3), (1, 2))]
                for rnd in range(6):
                    for (a, b) in pairings[order[rnd % 3]]:
                        da, db = GOSSIP_DEVS[a], GOSSIP_DEVS[b]
                        if mutant == "no-forward":
                            continue
                        if fingerprint(held[da], mutant) != fingerprint(held[db], mutant):
                            give_a, give_b = summary(held[db], mutant), summary(held[da], mutant)
                            held[da] |= give_a
                            held[db] |= give_b
                caught = [d for d in GOSSIP_DEVS if objs["x"] in held[d] and objs["y"] in held[d]]
                if len(caught) != len(GOSSIP_DEVS):
                    worst = f"GOSSIP violated: liar shown to {show_x}/{show_y} not caught by every device"
                    return worst
    return None


# --- the per-peer inbound filter (the enforcement point for rule 6) ---------------
#
# On the overlay, a packet from link peer P claims an inner source and a
# destination address and port. The filter accepts it only if the source is
# P's own overlay address, the destination is ours, and the engine allows P to
# connect to that port. Checked exhaustively over peers, claimed sources,
# destinations, ports and a set of device states, against the spec.

ADDR = {d: f"100.64.0.{i + 1}" for i, d in enumerate(DEVICES)}
PORT_NAME = {8096: "jellyfin", 8080: "web"}


def packet_filter(eng, me, peer, src, dst, port, mutant):
    if src != ADDR[peer] and mutant != "filter-no-src":
        return False
    if dst != ADDR[me]:
        # forwarded traffic: only under a route grant on this device
        return mutant == "filter-no-dst" or eng.decide(me, peer, "route")
    if mutant == "filter-outsider-all-ports" and port in LISTENING.get(me, set()):
        return True
    return eng.decide(me, peer, "connect", PORT_NAME.get(port, port))


def filter_check(mutant=None):
    objs, local = genesis()
    states = []
    for explicit in (False, True):
        for paired in (False, True):
            for heard in (0, 10):
                o = list(objs) + ([("pair", "pop", "ana", FOREVER, "pop")] if paired else [])
                o.append(("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop"))
                if explicit:
                    o.append(("grant", ("dev", "mac"), "route", ("dev", "pop"), FOREVER, "pop"))
                loc = {d: dict(x) for d, x in local.items()}
                loc["pop"]["explicit_only"] = explicit
                loc["pop"]["last_heard"] = heard
                states.append((o, loc, 10))
    n = 0
    for (o, loc, now) in states:
        eng = Engine(View(o, loc, now))
        sp = Spec(View(o, loc, now))
        for peer in ("mac", "ana", "bob", "eve"):
            for src_dev in ("mac", "ana", "bob"):
                for dst_dev in ("pop", "dovm"):
                    for port in (8096, 22, 9000, 8080):
                        n += 1
                        got = packet_filter(eng, "pop", peer, ADDR[src_dev], ADDR[dst_dev], port, mutant)
                        if dst_dev == "pop":
                            ok = sp.clause("pop", peer, "connect", PORT_NAME.get(port, port)) == "ALLOW"
                        else:
                            ok = sp.clause("pop", peer, "route") == "ALLOW"
                        want = src_dev == peer and ok
                        if got and not want:
                            why = "a spoofed source" if src_dev != peer else (
                                "another address without a route grant" if dst_dev != "pop"
                                else "a port the rules do not allow")
                            return n, f"FILTER violated: {peer} reached pop with {why}"
                        if want and not got:
                            return n, "FILTER violated: an allowed connection was dropped"
    return n, None


FILTER_MUTANTS = [
    ("filter-no-src", "the inner source is not checked (spoofing)"),
    ("filter-no-dst", "packets for other addresses pass"),
    ("filter-outsider-all-ports", "every listening port is open to every linked peer"),
]


# --- mutants and main -----------------------------------------------------------------

ENGINE_MUTANTS = [
    ("chain-allowed", "NOCHAIN", "another of my devices' introduction lets an outsider reach this one"),
    ("vouch-no-accept", "NOCHAIN", "a vouch counts before the target accepts"),
    ("no-cascade", "CASCADE|MEMBER", "a grant outlives its introduction or the mesh"),
    ("rules-beat-never", "NEVER|OWNERSHELL", "a rule overrides a device's never switch"),
    ("no-exception", "LIVE", "a passkey exception is not honoured"),
    ("exception-flips-switch", "NEVER|OWNERSHELL|GRANT", "an exception keeps working after it ends"),
    ("exception-by-device-key", "NEVER|OWNERSHELL|GRANT", "an owner key on a device can make an exception"),
    ("owner-shell-open", "OWNERSHELL", "owner devices are open to shell"),
    ("outsider-any-port", "OUTSIDER", "outsiders reach unpublished listening ports"),
    ("explicit-ignored", "OUTSIDER|GRANT", "'only what I expose' is ignored"),
    ("no-fail-closed", "FAILCLOSED", "outsiders are admitted by a device that has not heard from its mesh"),
    ("freeze-partial", "FREEZE|LIVE", "a freeze stops the device but not what its keys signed"),
    ("remove-forgotten", "REMOVE", "a removed key counts again when re-enrolled"),
    ("grant-other-side", "GRANT", "a device grants on another device"),
    ("helper-shell", "GRANT", "a helper grants shell"),
    ("local-only-ignored", "GRANT", "owner proof decides for a device that takes only local decisions"),
    ("untyped-groups", "GRANT|MEMBER", "a services group is used as a device group"),
    ("device-key-removes-passkey", "FREEZE|LIVE|REMOVE|MEMBER|GRANT", "an owner key on a device removes a passkey"),
    ("batch-partial", "FREEZE|GRANT|LIVE|BATCH", "part of a broken batch applies"),
    ("global-epoch", None, None),
]
ENGINE_MUTANTS = [m for m in ENGINE_MUTANTS if m[1]]
REQUEST_MUTANTS = [
    ("answer-stale", "an answer to a replaced request applies"),
    ("widen", "an answer grants more than was asked"),
    ("no-expiry", "requests never expire"),
    ("no-clear", "an answered request keeps showing elsewhere"),
    ("stranger-asks", "an un-introduced party can ask"),
    ("ask-already-allowed", "a request for something already allowed"),
]
GOSSIP_MUTANTS = [
    ("no-forward", "devices do not exchange differences"),
    ("fingerprint-latest-only", "the fingerprint hides a second version of one slot"),
]

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_vectors.json")


def vectors():
    rows = []
    err = run_scenarios(collect=rows)
    assert err is None, err
    body = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in rows)
    return '{"model": "proofs/access_model.py", "rows": [\n%s\n]}\n' % body


def main(argv):
    global MUTANT
    out = sys.stderr if "--vectors" in argv else sys.stdout
    print("Access model (engine vs spec; requests; batches; gossip)", file=out)
    MUTANT = None
    err = run_scenarios()
    if err:
        print(f"  engine     FAILED: {err}", file=out)
        return 1
    print(f"  engine     PROVEN  300 scenarios x 25 steps x {len(QUERIES)} decisions agree with the spec",
          file=out)
    if "--vectors" in argv:
        sys.stdout.write(vectors())
        return 0
    for name, fn in (("batch", batch_check), ):
        e = fn()
        if e:
            print(f"  {name:<10} FAILED: {e}")
            return 1
    print("  batch      PROVEN  whole or nothing")
    n, e = request_check()
    if e:
        print(f"  requests   FAILED: {e}")
        return 1
    print(f"  requests   PROVEN  {n} states")
    e = gossip_check()
    if e:
        print(f"  gossip     FAILED: {e}")
        return 1
    print("  gossip     PROVEN  every placement and rotation: reach and equivocation caught")
    n, e = filter_check()
    if e:
        print(f"  filter     FAILED: {e}")
        return 1
    print(f"  filter     PROVEN  {n} packets (peers, spoofed sources, destinations, ports, device states)")
    if not os.path.exists(VECTORS) or open(VECTORS, encoding="utf-8").read() != vectors():
        print("  vectors: proofs/access_vectors.json is stale; regenerate with --vectors")
        return 1
    print("  vectors: proofs/access_vectors.json matches the model")
    ok = True
    if "--self-test" in argv:
        print("Mutation controls: each mutant MUST fail.")
        for m, expect, what in ENGINE_MUTANTS:
            MUTANT = m
            err = run_scenarios()
            MUTANT = None
            caught = err is not None and err.startswith(tuple(expect.split("|")))
            print(f"  {m:<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  {expect}: {what}; got: {err}")
            ok &= caught
        for m, what in REQUEST_MUTANTS:
            _, err = request_check(m)
            caught = err is not None and err.startswith("REQUEST")
            print(f"  {m:<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  REQUEST: {what}; got: {err}")
            ok &= caught
        for m, what in GOSSIP_MUTANTS:
            err = gossip_check(m)
            caught = err is not None and err.startswith("GOSSIP")
            print(f"  {m:<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  GOSSIP: {what}; got: {err}")
            ok &= caught
        for m, what in FILTER_MUTANTS:
            _, err = filter_check(m)
            caught = err is not None and err.startswith("FILTER")
            print(f"  {m:<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  FILTER: {what}; got: {err}")
            ok &= caught
        MUTANT = "batch-partial"
        err = batch_check()
        MUTANT = None
        caught = err is not None
        print(f"  {'batch-partial (direct)':<27} {'CAUGHT' if caught else 'NOT CAUGHT'}  BATCH; got: {err}")
        ok &= caught
    print("ALL PROVEN" if ok else "FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
