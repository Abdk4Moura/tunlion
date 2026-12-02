#!/usr/bin/env python3
"""Reference model of the tunlion access rules (design, not yet built).

Design: docs/design-access.md. Contract: CONTRACT.md "Access model (design
for, not yet implemented)". The Rust engine (`tunlion-access`) must reproduce
this model's decisions and reasons (proofs/access_vectors.json).

`Engine.decide(t, s, verb, svc)` is the reference decision: it returns
(allow, reason). Every mutant is a change to the engine or to the adversary's
reach. The checks are INVARIANTS stated from the rules and ground truth, not a
second copy of the engine:

  randomized  300 seeded scenarios x 25 steps; after every step every
              decision is checked against the per-decision invariants below
  adversarial exhaustive over every subset of what a thief holding mac (its
              device key and the owner key on it) can sign
  exhaustive  requests, batches, history chains, the inbound filter

Invariants:
  FREEZE      a frozen device is refused everywhere, and deleting everything its
              keys signed changes no decision; a passkey freeze of the stolen mac
              holds against every set of objects the thief can sign
  ESCALATE    nothing a thief signs with a device-held owner key adds or removes
              a passkey or the phrase, or lifts a passkey's freeze
  NEVER       a device's own never (or a remote never set with owner proof)
              refuses, unless a live passkey exception covers that subject
  OWNERSHELL  owner devices refuse shell unless admin opened it there
  EXPOSE      owner devices default to "only what I expose": no port reachable
              without a published service and a grant
  NOCHAIN     an outsider is allowed only through the target's own pair (direct
              or "introduced by") or a mesh link made with owner proof
  CASCADE     an allow rests on a grant, an introduction or enrolment, and (for
              owner-proof objects) a mesh, none of which has ended; a mesh ending
              does not end a device's own pairs
  FAILCLOSED  outsiders are refused by a mesh device that has not heard from its
              mesh within the window; devices in no mesh are exempt
  GRANT       an allow names a live, unrevoked grant whose signer may grant it:
              the target itself, or owner proof (unless the device takes only
              local decisions)
  REVOKE      deleting a revoked grant (and its revoke) changes no decision
  KEYJOIN     a device enrolled by an auth key is only in the key's groups,
              never in Everyone or the mesh, and only through a validated
              redemption recorded before the key expired or was revoked
  STOLEN      a device enrolled only by the stolen key, after the theft, is out
              once the key's device is frozen, unless the owner kept it
  LIVE        a direct live grant by the target to a live subject, with nothing
              refusing it, is allowed
  BATCH       a batch counts whole or not at all; it never carries credentials
  REQUEST     requests grant nothing until answered; answers are re-checked,
              narrow (time, verb, targets) and widen only what was shown; expiry;
              one open per thing; only introduced parties ask
  HISTORY     a peer holding a device's history head detects any rewrite or
              truncation below it
  FILTER      the inbound filter passes a packet only from the peer's overlay
              address or a prefix it routes for us, to one of our addresses or a
              prefix the peer may route through us, on a port the engine allows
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
VERBS = ("files", "folders", "shell", "route")
MUTANT = None

# The cast. Mesh M: mac (an owner device holding okmac), pop, dovm, phone, x1,
# ci1 (a CI runner joining by auth key). Credentials: pk1 (first passkey, the
# genesis credential), pk2, phrase (rank 2); okmac, okpop (owner keys held on
# devices, rank 1). Outsiders: ana (may be paired), bob (in mesh L, which may
# be linked), eve (never introduced). solo: a one-shot device in no mesh.

OWN = ("mac", "pop", "dovm", "phone", "x1", "ci1")
OUTSIDE = ("ana", "bob", "eve")
DEVICES = OWN + OUTSIDE + ("solo",)
HELD_ON = {"okmac": "mac", "okpop": "pop"}
CREDS = ("pk1", "pk2", "phrase", "okmac", "okpop")
GROUP_KIND = {"laptops": "devices", "servers": "devices", "ci": "devices", "media": "services"}
SERVICES = {"pop": {"jellyfin": 8096, "ssh": 22}, "dovm": {"web": 8080}, "mac": {"dev": 3000}}
LISTENING = {"pop": {8096, 22, 9000}, "dovm": {8080, 5432}, "mac": {3000, 22}}
OWNER_DEVICES = ("mac", "pop")


def H(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True, default=list).encode()).hexdigest()[:16]


def signer(o):
    return o[-1]


# --- objects ----------------------------------------------------------------------
#   ("cred_add", c, rank, s)   ("cred_rm", c, s)
#   ("mesh", until, s)   ("enrol", dev, until, s)   ("remove", dev, s)
#   ("freeze", dev, s)   ("unfreeze", freeze_obj, s)
#   ("tag", dev, group, s)   ("svctag", dev, svc, group, s)
#   ("link", "L", until, s)  ("lmember", dev, "L")  ("lenrol", dev, "L")
#   ("pair", T, S, until, introduced_by, T)        device layer
#   ("publish", T, svc, T)
#   ("grant", frm, verb, tgt, until, s)            frm: dev/group/mesh/all
#   ("revoke", grant_obj, s)                       signer, target, or owner proof
#   ("never", T, verb, s)                          remote never ON, owner proof
#   ("exception", T, S, verb, until, s)            passkey or phrase only
#   ("authkey", kid, groups, uses, expires, ephemeral, s)
#   ("redeem", kid, dev, at, validated, recorder)  recorded by a mesh member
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

    def __init__(self, objs, local, now, own_mesh="M"):
        self.now = now
        self.local = local
        self.objs = expand(objs, MUTANT)
        self.set = set(self.objs)
        self.by = {}
        for o in self.objs:
            self.by.setdefault(o[0], []).append(o)
        self._credentials()
        self._cuts()
        self.cut = self.frozen | self.removed
        self.revoked = {o[1] for o in self.of("revoke") if self.revoke_ok(o)}

    def of(self, k):
        return self.by.get(k, [])

    # --- credentials: rank 2 first, then rank 1, no circularity ---
    def _credentials(self):
        r2 = {"pk1"}                       # genesis: the first passkey
        changed = True
        while changed:
            changed = False
            for o in self.of("cred_add"):
                if o[2] == 2 and o[-1] in r2 and o[1] not in r2:
                    r2.add(o[1])
                    changed = True
                if MUTANT == "rank-uncapped" and o[2] == 2 and o[-1] in HELD_ON and o[1] not in r2:
                    r2.add(o[1])
                    changed = True
        gone = set()
        for o in self.of("cred_rm"):
            c, by = o[1], o[-1]
            if c in r2 and by != c and (by in r2 or MUTANT == "rank-uncapped"):
                gone.add(c)
        # the phrase goes only while another passkey remains
        if "phrase" in gone and not (r2 - gone - {"phrase"}):
            gone.discard("phrase")
        self.r2 = r2 - gone
        if not self.r2:                     # every rank-2 credential removed: refuse the last removal
            self.r2 = {"pk1"} & r2
        r1 = {"okmac"}                      # mac was set up as an owner device
        for o in self.of("cred_add"):
            if o[2] == 1 and (o[-1] in self.r2 or o[-1] in r1):
                r1.add(o[1])
        r1 -= {o[1] for o in self.of("cred_rm") if (o[-1] in self.r2 or o[-1] in r1) and o[-1] != o[1]}
        self.r1 = r1 - self.r2

    def rank(self, c):
        return 2 if c in self.r2 else 1 if c in self.r1 else 0

    # --- freezes and removals: monotone, rank 2 first, no timestamps ---
    def _cuts(self):
        """Rank 2 first: passkey and phrase freezes and removals stand
        unconditionally (a passkey freeze is final: the device comes back only
        as a new key). Then rank 1: an owner-device key's freezes, removals and
        unfreezes count unless its own device was cut at rank 2. Between two
        owner-device keys both stand; a passkey settles it. No timestamps."""
        rem2 = {o[1] for o in self.of("remove") if self.rank(o[-1]) == 2}
        f2 = {f[1] for f in self.of("freeze") if self.rank(f[-1]) == 2 and not (
            MUTANT == "unfreeze-any" and any(u[1] == f and self.rank(u[-1]) for u in self.of("unfreeze")))}
        cut2 = f2 | rem2

        def r1_ok(c):
            return self.rank(c) == 1 and (HELD_ON.get(c) not in cut2 or MUTANT == "freeze-partial")

        def unfrozen(f):
            # an unfreeze names the freeze; signed by a credential of at least its
            # rank that is not held on the frozen device (spite freezes only)
            return any(u[1] == f and HELD_ON.get(u[-1]) != f[1] and
                       (self.rank(u[-1]) == 2 or r1_ok(u[-1])) for u in self.of("unfreeze"))
        f1 = {f[1] for f in self.of("freeze") if r1_ok(f[-1]) and not unfrozen(f)}
        rem1 = {o[1] for o in self.of("remove") if r1_ok(o[-1])}
        self.frozen = f2 | f1
        self.f2, self.rem2 = f2, rem2
        self.removed = rem2 | rem1

    def cred_ok(self, c):
        """Does owner proof by c count? A credential held on a cut device signs nothing."""
        if not self.rank(c):
            return False
        held = HELD_ON.get(c)
        if held and (held in getattr(self, "frozen", set()) or held in getattr(self, "removed", set())):
            return MUTANT == "freeze-partial"
        return True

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

    def key_join(self, d):
        """(until, groups) for a device joined by auth key, or None."""
        for r in self.of("redeem"):
            _, kid, dev, at, validated, rec = r
            if dev != d or not (validated or MUTANT == "unvalidated-key"):
                continue
            if not self.device_ok(rec) or rec not in OWN:
                continue
            for k in self.of("authkey"):
                if k[1] != kid or not self.cred_ok(k[-1]):
                    continue
                if at >= k[4] and MUTANT != "key-no-expiry":
                    continue
                if any(x[1] == kid and x[2] <= at for x in self.of("keyrevoke") if self.cred_ok(x[-1])):
                    continue
                used = sorted({x[2] for x in self.of("redeem") if x[1] == kid and x[4]})
                if k[3] is not None and used.index(dev) >= k[3] if dev in used else False:
                    continue
                until = at + 2 if k[5] else FOREVER
                return until, set(k[2])
        return None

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
        """In Everyone (and the mesh as a group): enrolled with owner proof, not by key."""
        if MUTANT == "key-in-everyone" and self.key_join(d):
            return self.member_until(d) > self.now
        return any(o[1] == d and self.cred_ok(o[-1]) for o in self.of("enrol")) and \
            self.member_until(d) > self.now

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

    # --- introductions (device layer, not bounded by the mesh) ---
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
            links = [o[2] for o in self.of("link") if self.cred_ok(o[-1])]
            if links:
                best = max(best, min(max(links), self.mesh_until()))
        return best

    # --- grants ---
    def from_matches(self, frm, s, t):
        if frm == ("dev", s):
            return True
        if frm[0] == "group":
            return frm[1] in self.groups(s)
        if frm in (("all",), ("mesh", "M")):
            return self.everyone(s)
        if frm == ("mesh", "L"):
            return ("lmember", s, "L") in self.set
        return False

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

    def grant_end(self, g, t, s):
        _, frm, verb, tgt, until, sg = g
        if MUTANT == "no-cascade":
            return until
        inside = self.shares_mesh(t, s)
        base = self.member_until(s) if inside == "M" else FOREVER if inside == "L" else self.intro_until(t, s)
        end = min(until, base)
        if sg != t:                                  # owner proof lives within the mesh
            end = min(end, self.mesh_until())
        return end

    def refusal(self, t, s, verb, svc):
        """Why no grant applies: CASCADE when a matching grant is itself live
        but what it rests on has ended."""
        for g in self.of("grant"):
            if g[2] == verb and g not in self.revoked and g[4] > self.now and \
                    self.from_matches(g[1], s, t) and self.to_matches(g[3], t, svc) and \
                    self.signer_may(g[-1], t) and self.grant_end(g, t, s) <= self.now:
                return "CASCADE"
        return "NO-GRANT"

    def granted(self, t, s, verb, svc):
        for g in self.of("grant"):
            if g[2] != verb or (g in self.revoked and MUTANT != "revoke-ignored"):
                continue
            if not self.from_matches(g[1], s, t) or not self.to_matches(g[3], t, svc):
                continue
            if not self.signer_may(g[-1], t):
                continue
            if self.grant_end(g, t, s) > self.now:
                return True
        return False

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

    def decide(self, t, s, verb, svc=None):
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
        if verb == "connect":
            published = ("publish", t, svc, t) in self.set and svc in SERVICES.get(t, {})
            port = SERVICES[t][svc] if published else svc
            listening = isinstance(port, int) and port in LISTENING.get(t, set())
            if inside and listening and not self.explicit_only(t):
                return True, "LAN"
            if not published:
                return False, "EXPOSE"
            return (True, "GRANT") if self.granted(t, s, "connect", svc) else (False, self.refusal(t, s, "connect", svc))
        if inside and self.exception(t, s, verb) and MUTANT != "no-exception":
            return True, "EXCEPTION"
        if self.never(t, verb) and MUTANT != "rules-beat-never":
            return False, "NEVER"
        if verb == "shell" and t in OWNER_DEVICES and not loc.get("admin_shell_open") \
                and MUTANT not in ("owner-shell-open", "rules-beat-never"):
            return False, "OWNERSHELL"
        return (True, "GRANT") if self.granted(t, s, verb, None) else (False, self.refusal(t, s, verb, None))


# --- scenarios ------------------------------------------------------------------------

def genesis():
    objs = [("mesh", FOREVER, "pk1"), ("cred_add", "pk2", 2, "pk1"), ("cred_add", "phrase", 2, "pk1"),
            ("cred_add", "okpop", 1, "pk1")]
    objs += [("enrol", d, FOREVER, "pk1") for d in ("mac", "pop", "dovm", "phone")]
    objs += [("tag", "mac", "laptops", "pk1"), ("tag", "pop", "servers", "pk1"),
             ("tag", "dovm", "servers", "pk1"), ("svctag", "pop", "jellyfin", "media", "pk1"),
             ("publish", "pop", "jellyfin", "pop"), ("publish", "pop", "ssh", "pop"),
             ("lmember", "bob", "L"),
             ("grant", ("all",), "files", ("all",), FOREVER, "pk1")]
    local = {d: {"last_heard": 0, "never": set()} for d in OWN + ("solo",)}
    return objs, local


def rand_until(rng, now):
    return now + rng.choice((1, 2, 4, 30, FOREVER))


def random_action(rng, objs, now, thief):
    owner = ["pk1", "pk2", "phrase", "okpop"]
    creds = owner + (["okmac"] if thief else [])
    signers_dev = list(OWN) + ["solo"]
    t = rng.choice(OWN + ("solo",))
    s = rng.choice(DEVICES)
    verb = rng.choice(VERBS + ("connect",))
    until = rand_until(rng, now)
    r = rng.random()
    if r < 0.24:
        frm = rng.choice((("dev", s), ("group", "laptops"), ("group", "ci"), ("group", "media"),
                          ("mesh", "M"), ("all",), ("mesh", "L")))
        if verb == "connect":
            tgt = rng.choice((("svc", "pop", "jellyfin"), ("svc", "pop", "ssh"), ("svcgroup", "media"),
                              ("svc", "dovm", "web"), ("svc", "mac", "dev"), ("dev", t)))
        else:
            tgt = rng.choice((("dev", t), ("group", "servers"), ("group", "laptops"), ("all",)))
        sg = rng.choice((t, t, rng.choice(signers_dev), rng.choice(creds)))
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
    if r < 0.50:
        c = rng.choice(("pk2", "phrase", "okpop", "pkT"))
        if rng.random() < 0.5:
            return ("obj", ("cred_add", c, rng.choice((1, 2)), rng.choice(creds)))
        return ("obj", ("cred_rm", rng.choice(CREDS), rng.choice(creds)))
    if r < 0.55:
        return ("obj", ("exception", t, rng.choice(OWN), rng.choice(("shell", "files", "folders")),
                        now + 1, rng.choice(creds)))
    if r < 0.57:
        return ("obj", ("never", t, rng.choice(VERBS), rng.choice(creds)))
    if r < 0.60:
        return ("obj", ("link", "L", until, rng.choice(creds)))
    if r < 0.62:
        return ("obj", ("mesh", now + rng.choice((2, 6, FOREVER)), rng.choice(creds)))
    if r < 0.64:
        return ("obj", ("lenrol", "pop", "L"))
    if r < 0.69:
        kid = rng.choice(("k1", "k2"))
        if rng.random() < 0.4:
            return ("obj", ("authkey", kid, ("ci",), rng.choice((1, 2, None)), now + rng.choice((2, 30)),
                            rng.random() < 0.3, rng.choice(creds)))
        if rng.random() < 0.15:
            return ("obj", ("keyrevoke", kid, now, rng.choice(creds)))
        return ("obj", ("redeem", kid, rng.choice(("ci1", "x1")), now, rng.random() < 0.8,
                        rng.choice(OWN)))
    if r < 0.72:
        items = (("grant", ("all",), rng.choice(VERBS), ("all",), until, "-"),
                 rng.choice((("freeze", rng.choice(OWN), "-"), ("cred_add", "pkT", 2, "-"))))
        digest = H(items) if rng.random() < 0.6 else H(items[:1])
        return ("obj", ("batch", items, digest, rng.choice(creds)))
    if r < 0.75:
        return ("obj", ("tag", rng.choice(OWN), rng.choice(("laptops", "servers", "ci")), rng.choice(creds)))
    if r < 0.78:
        d = rng.choice(("pop", "dovm", "mac"))
        return ("obj", ("publish", d, rng.choice(list(SERVICES[d])), rng.choice((d, d, rng.choice(OWN)))))
    if r < 0.82:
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
          [(t, s, "connect", svc) for t in ("pop", "dovm", "mac") for s in DEVICES if t != s
           for svc in ("jellyfin", "ssh", "web", "dev", 9000, 5432, 3000, 22)]


# --- per-decision invariants --------------------------------------------------------

def strip(objs, pred):
    return [o for o in objs if not pred(o)]


def keys_of(d):
    return {d} | {c for c, h in HELD_ON.items() if h == d}


def check_decision(e, objs, local, now, q, got, world):
    t, s, verb, svc = q
    allow, reason = got
    loc = local.get(t, {})
    if not allow:
        # LIVE: a live passkey exception for a same-mesh subject always lets it through
        if e.device_ok(t) and e.device_ok(s) and e.shares_mesh(t, s) and svc is None \
                and not loc.get("local_only") and any(
                    o[0] == "exception" and o[1:4] == (t, s, verb) and o[4] > now and e.rank(o[-1]) == 2
                    and e.cred_ok(o[-1]) for o in e.objs):
            return f"LIVE violated: {t} refuses {s} {verb} despite a live passkey exception ({reason})"
        # LIVE: a direct live grant by t itself, nothing refusing it
        if verb in ("files", "folders") and svc is None and e.device_ok(t) and e.device_ok(s):
            inside = e.shares_mesh(t, s)
            if inside and not e.never(t, verb) and not loc.get("local_only"):
                for g in e.of("grant"):
                    if g[1] == ("dev", s) and g[2] == verb and g[3] == ("dev", t) and g[-1] == t \
                            and g[4] > now and g not in e.revoked and (inside != "M" or e.member_until(s) > now):
                        return f"LIVE violated: {t} refuses {s} {verb} despite its own live grant ({reason})"
        return None
    if t in world["frozen_truth"] or s in world["frozen_truth"]:
        return f"FREEZE violated: {t} allows {s} {verb} although one of them is frozen"
    inside = e.shares_mesh(t, s)
    if not inside:
        own_pair = any(o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t and o[3] > now for o in objs)
        link = ("lmember", s, "L") in e.set and any(
            o[0] == "link" and o[2] > now and e.cred_ok(o[-1]) for o in e.objs)
        if not (own_pair or link):
            ended = any(o[0] == "pair" and o[1:3] == (t, s) and o[-1] == t for o in objs)
            if ended:
                return f"CASCADE violated: {t} allows {s} after its introduction ended"
            return f"NOCHAIN violated: {t} allows outsider {s} without its own introduction"
        if t in OWN and e.in_mesh(t) and now - loc.get("last_heard", 0) > WINDOW:
            return f"FAILCLOSED violated: {t} admits outsider {s} after {now - loc.get('last_heard', 0)} h unheard"
    if verb == "connect":
        if reason == "LAN":
            if t in OWNER_DEVICES and loc.get("explicit_only", True):
                return f"EXPOSE violated: owner device {t} reached on port {svc} without exposing it"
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
    # GRANT + CASCADE + REVOKE: a witness grant, checked from the raw objects
    witnesses = []
    for g in e.of("grant"):
        if g[2] != verb or not e.to_matches(g[3], t, svc) or not e.from_matches(g[1], s, t):
            continue
        sg = g[-1]
        if not (sg == t or (e.cred_ok(sg) and not loc.get("local_only"))):
            continue
        witnesses.append(g)
    if not witnesses:
        return f"GRANT violated: {t} allows {s} {verb} {svc or ''} with no grant its signer could make"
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
    # KEYJOIN: a key-joined device matches only its key's groups, and only
    # through a validated redemption made in time
    enrolled = any(o[0] == "enrol" and o[1] == s and e.cred_ok(o[-1]) for o in e.objs)
    if inside == "M" and not enrolled:
        if not key_valid(objs, s):
            return f"KEYJOIN violated: {s} is treated as a member without a valid auth-key redemption"
        if all(g[1] in (("all",), ("mesh", "M")) for g in live):
            return f"KEYJOIN violated: key-joined {s} reached through Everyone"
    return None


def key_valid(objs, d):
    """Ground truth: d holds a validated redemption, recorded by an own device,
    of a key created with owner proof, before it expired or was revoked."""
    for r in objs:
        if r[0] != "redeem" or r[2] != d or not r[4] or r[-1] not in OWN:
            continue
        for k in objs:
            if k[0] == "authkey" and k[1] == r[1] and k[-1] in ("pk1", "pk2", "phrase", "okpop", "okmac") \
                    and r[3] < k[4] and not any(x[0] == "keyrevoke" and x[1] == r[1] and x[2] <= r[3] for x in objs):
                return True
    return False


def world_truth(e, objs, now):
    """Ground truth the invariants use: who is frozen (by owner credentials not
    held on the frozen device; the thief's freezes count only while its device
    is not frozen by a passkey), and which devices joined only by key."""
    f2 = {o[1] for o in objs if o[0] == "freeze" and o[-1] in e.r2 and not any(
        u[0] == "unfreeze" and u[1] == o and False for u in objs)}
    key_only = {d for d in OWN if e.key_join(d) and not any(
        o[0] == "enrol" and o[1] == d and e.cred_ok(o[-1]) for o in e.objs)}
    return {"frozen_truth": f2 & set(DEVICES), "key_only": key_only}


def run_scenarios(n=300, steps=25, seed=20261202, collect=None):
    rng = random.Random(seed)
    pick = random.Random(seed + 1)          # sampling for vectors never shifts the scenarios
    for i in range(n):
        objs, local = genesis()
        now, thief = 0, False
        for step in range(steps):
            act = random_action(rng, objs, now, thief)
            if act[0] == "obj":
                objs.append(act[1])
            elif act[0] == "steal":
                thief = True
            elif act[0] == "local":
                apply_local(local, act[1], act[2], act[3], now)
            else:
                now += act[1]
            loc = {d: dict(x) for d, x in local.items()}
            e = Engine(objs, loc, now)
            world = world_truth(e, objs, now)
            # FREEZE (strip): nothing signed by a cut device's keys counts
            for d in sorted(e.cut):
                keys = keys_of(d)
                # a device cut by a rank-1 key keeps its own freezes and removals
                # standing (mutual rank-1 freezes both hold); everything else goes
                keep_kinds = () if d in e.f2 or d in e.rem2 else ("freeze", "remove", "unfreeze")
                e2 = Engine(strip(expand(objs, MUTANT), lambda o: (o[-1] in keys and o[0] not in keep_kinds)
                                  or (o[0] == "redeem" and o[-1] == d)), loc, now)
                for q in QUERIES[::11]:
                    if q[0] == d or q[1] == d:
                        continue
                    if e.decide(*q) != e2.decide(*q):
                        return f"FREEZE violated: scenario {i} step {step}: what {d} signed still counts ({q})"
            # REVOKE (strip): a revoked grant is as if absent
            for g in sorted(e.revoked, key=repr)[:2]:
                e3 = Engine(strip(objs, lambda o: o == g or (o[0] == "revoke" and o[1] == g)), loc, now)
                for q in QUERIES[::9]:
                    if e.decide(*q) != e3.decide(*q):
                        return f"REVOKE violated: scenario {i} step {step}: a revoked grant still counts ({q})"
            # KEYJOIN: a device in the mesh without an owner-proof enrolment holds a
            # validated, timely auth-key redemption
            for d in OWN:
                if e.in_mesh(d) and not any(o[0] == "enrol" and o[1] == d and e.cred_ok(o[-1]) for o in e.objs) \
                        and not key_valid(objs, d):
                    return f"KEYJOIN violated: {d} is a member without a valid auth-key redemption [scenario {i} step {step}]"
            for q in QUERIES:
                got = e.decide(*q)
                err = check_decision(e, objs, loc, now, q, got, world)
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


# --- adversarial: everything the thief on mac can sign ------------------------------

THIEF_OBJECTS = [
    ("unfreeze", ("freeze", "mac", "pk1"), "okmac"),
    ("cred_add", "pkT", 2, "okmac"),
    ("cred_add", "okT", 1, "okmac"),
    ("cred_rm", "pk1", "okmac"),
    ("cred_rm", "phrase", "okmac"),
    ("freeze", "pop", "okmac"),
    ("freeze", "phone", "okmac"),
    ("enrol", "x1", FOREVER, "okmac"),
    ("grant", ("dev", "x1"), "shell", ("all",), FOREVER, "okmac"),
    ("grant", ("dev", "mac"), "files", ("dev", "pop"), FOREVER, "mac"),
    ("pair", "mac", "eve", FOREVER, None, "mac"),
]


def adversarial_check():
    objs, local = genesis()
    for d in local:
        local[d]["last_heard"] = 10
    base = objs + [("freeze", "mac", "pk1")]
    n = 0
    for k in range(len(THIEF_OBJECTS) + 1):
        for subset in itertools.combinations(THIEF_OBJECTS, k):
            n += 1
            e = Engine(base + list(subset), local, 10)
            if "mac" not in e.frozen:
                return n, "FREEZE violated: the thief lifted the owner's passkey freeze of mac"
            if not {"pk1", "pk2", "phrase"} <= e.r2 or "pkT" in e.r2:
                return n, "ESCALATE violated: the thief changed the passkeys or the phrase"
            if "pop" in e.frozen or "phone" in e.frozen:
                return n, "FREEZE violated: a frozen device's owner key froze another device"
            if e.member_until("x1") > 10:
                return n, "FREEZE violated: an enrolment by the frozen device's owner key counts"
            if e.decide("pop", "mac", "files")[0] or e.decide("dovm", "x1", "shell")[0]:
                return n, "FREEZE violated: the stolen device or its additions are still allowed"
    # before the owner acts: the thief can enrol (the honest risk) but never escalate
    for k in range(len(THIEF_OBJECTS) + 1):
        for subset in itertools.combinations(THIEF_OBJECTS, k):
            n += 1
            e = Engine(objs + list(subset), local, 10)
            if not {"pk1", "pk2", "phrase"} <= e.r2 or "pkT" in e.r2:
                return n, "ESCALATE violated: a device-held owner key changed the passkeys or the phrase"
    return n, None


# --- STOLEN: what the thief enrolled after the theft is cut; the owner may keep ------

def stolen_check():
    objs, local = genesis()
    for d in local:
        local[d]["last_heard"] = 10
    before = [("enrol", "ci1", FOREVER, "okmac")]        # the owner, on mac, before the theft
    after = [("enrol", "x1", FOREVER, "okmac")]          # the thief, after it
    for keep in (False, True):
        o = objs + before + after + [("freeze", "mac", "pk1")]
        if keep:
            o.append(("enrol", "ci1", FOREVER, "pk2"))   # the owner re-signs what they keep
        if MUTANT == "keep-all":
            o.append(("enrol", "x1", FOREVER, "pk2"))
        e = Engine(o, local, 10)
        if e.member_until("x1") > 10:
            return "STOLEN violated: a device the thief enrolled is still a member"
        if keep and e.member_until("ci1") <= 10:
            return "STOLEN violated: a device the owner kept was dropped"
        if not keep and e.member_until("ci1") > 10:
            return "STOLEN violated: the freeze did not cut the frozen key's enrolments provisionally"
    return None


# --- batches -----------------------------------------------------------------------------

def batch_check():
    objs, local = genesis()
    items = (("grant", ("all",), "folders", ("all",), FOREVER, "-"), ("freeze", "dovm", "-"))
    cases = [
        (items, H(items), True),                                 # signed as shown: applies whole
        (items, H(items[:1]), False),                            # a tampered list: nothing applies
        (items + (("cred_add", "pkT", 2, "-"),), None, False),   # a credential change: refused whole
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


# --- the inbound filter -------------------------------------------------------------------
# Allowed inner sources from peer P: P's overlay address, plus prefixes we
# accepted P routing for us (P is our exit node or subnet router: return
# traffic). Allowed destinations: our address, or a prefix P may route through
# us (P has a route grant on us). Ports: the engine's connect decision.

ADDR = {d: f"100.64.0.{i + 1}" for i, d in enumerate(DEVICES)}
PORT_NAME = {8096: "jellyfin", 8080: "web", 3000: "dev", 22: "ssh"}


def in_prefix(addr, prefix):
    return ipaddress.ip_address(addr) in ipaddress.ip_network(prefix)


def packet_filter(eng, me, peer, src, dst, port, routes_via, routes_through, mutant):
    src_ok = src == ADDR[peer] or any(in_prefix(src, p) for p in routes_via.get(peer, ()))
    if not src_ok and mutant != "filter-no-src":
        return False
    if dst == ADDR[me]:
        if src != ADDR[peer]:
            return True                    # return traffic from a prefix we route via P
        if mutant == "filter-outsider-all-ports" and port in LISTENING.get(me, set()):
            return True
        return eng.decide(me, peer, "connect", PORT_NAME.get(port, port))[0]
    if any(in_prefix(dst, p) for p in routes_through.get(peer, ())) and eng.decide(me, peer, "route")[0]:
        return True
    return mutant == "filter-no-dst"


def filter_check(mutant=None):
    objs, local = genesis()
    n = 0
    for explicit in (False, True):
        for paired in (False, True):
            for heard in (0, 30):
                o = list(objs) + ([("pair", "pop", "ana", FOREVER, None, "pop")] if paired else [])
                o.append(("grant", ("dev", "ana"), "connect", ("svc", "pop", "jellyfin"), FOREVER, "pop"))
                o.append(("grant", ("dev", "phone"), "route", ("dev", "pop"), FOREVER, "pop"))
                loc = {d: dict(x) for d, x in local.items()}
                loc["pop"]["explicit_only"] = explicit
                loc["pop"]["last_heard"] = heard
                eng = Engine(o, loc, 30)
                routes_via = {"dovm": ("192.168.7.0/24",)}            # pop uses dovm as a subnet router
                routes_through = {"phone": ("192.168.1.0/24",), "ana": ("192.168.1.0/24",)}
                for peer in ("phone", "dovm", "ana", "bob", "eve"):
                    for src in (ADDR[peer], ADDR["mac"], "192.168.7.20", "192.168.1.5"):
                        for dst in (ADDR["pop"], ADDR["dovm"], "192.168.1.9"):
                            for port in (8096, 22, 9000, 8080):
                                n += 1
                                got = packet_filter(eng, "pop", peer, src, dst, port, routes_via, routes_through, mutant)
                                src_ok = src == ADDR[peer] or (peer == "dovm" and src.startswith("192.168.7."))
                                if dst == ADDR["pop"]:
                                    want = src_ok and (src != ADDR[peer] or
                                                       eng.decide("pop", peer, "connect", PORT_NAME.get(port, port))[0])
                                elif dst == "192.168.1.9":
                                    want = src_ok and peer in ("phone", "ana") and eng.decide("pop", peer, "route")[0]
                                else:
                                    want = False
                                if got and not want:
                                    why = ("a spoofed source" if not src_ok else
                                           "a destination it may not route to" if dst != ADDR["pop"] else
                                           "a port the rules do not allow")
                                    return n, f"FILTER violated: {peer} reached pop with {why}"
                                if want and not got:
                                    return n, "FILTER violated: allowed traffic (or its return) was dropped"
    return n, None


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
    ("no-fail-closed", "FAILCLOSED", "outsiders are admitted by a device that has not heard from its mesh"),
    ("freeze-partial", "FREEZE", "a freeze stops the device but not what its keys sign"),
    ("grant-other-side", "GRANT", "a device grants on another device"),
    ("local-only-ignored", "GRANT", "owner proof decides for a device that takes only local decisions"),
    ("revoke-ignored", "REVOKE", "a revoked grant still counts"),
    ("key-in-everyone", "KEYJOIN", "a key-joined device is part of Everyone"),
    ("unvalidated-key", "KEYJOIN", "an unvalidated redemption enrols a device"),
    ("key-no-expiry", "KEYJOIN", "a key redeemed after expiry still enrols"),
]
ADVERSARIAL_MUTANTS = [
    ("unfreeze-any", "FREEZE", "the thief's owner key lifts the passkey freeze"),
    ("rank-uncapped", "ESCALATE", "a device-held key adds or removes passkeys"),
    ("freeze-partial", "FREEZE", "a frozen device's owner key keeps signing"),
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
    ("filter-no-src", "the inner source is not checked"),
    ("filter-no-dst", "packets for other addresses pass without a route grant"),
    ("filter-outsider-all-ports", "every listening port is open to every linked peer"),
]
BATCH_MUTANTS = [("batch-partial", "part of a tampered batch applies"),
                 ("batch-allows-cred", "a batch adds a credential")]

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "access_vectors.json")


def vectors():
    rows = {}
    err = run_scenarios(collect=rows)
    assert err is None, err
    flat = [r for k in sorted(rows) for r in rows[k]]
    body = ",\n".join("  " + json.dumps(r, sort_keys=True) for r in flat)
    return '{"model": "proofs/access_model.py", "rows": [\n%s\n]}\n' % body


def main(argv):
    global MUTANT
    out = sys.stderr if "--vectors" in argv else sys.stdout
    MUTANT = None
    print("Access model (reference engine; invariants; adversarial and exhaustive checks)", file=out)
    err = run_scenarios()
    if err:
        print(f"  scenarios  FAILED: {err}", file=out)
        return 1
    print(f"  scenarios  PROVEN  300 x 25 steps x {len(QUERIES)} decisions hold every invariant", file=out)
    if "--vectors" in argv:
        sys.stdout.write(vectors())
        return 0
    checks = [("adversary", lambda: adversarial_check()), ("stolen", lambda: (0, stolen_check())),
              ("batch", lambda: (0, batch_check())), ("requests", lambda: request_check()),
              ("history", lambda: (0, history_check())), ("filter", lambda: filter_check())]
    for name, fn in checks:
        n, e = fn()
        if e:
            print(f"  {name:<10} FAILED: {e}")
            return 1
        print(f"  {name:<10} PROVEN" + (f"  {n} cases" if n else ""))
    if not os.path.exists(VECTORS) or open(VECTORS, encoding="utf-8").read() != vectors():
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
        for m, expect, what in ENGINE_MUTANTS:
            MUTANT = m
            err = run_scenarios()
            MUTANT = None
            ok &= report(m, expect, what, err)
        for m, expect, what in ADVERSARIAL_MUTANTS:
            MUTANT = m
            _, err = adversarial_check()
            MUTANT = None
            ok &= report(m + " (adversary)", expect, what, err)
        MUTANT = "keep-all"
        ok &= report("keep-all", "STOLEN", "the removal keeps what the thief added", stolen_check())
        MUTANT = None
        for m, what in BATCH_MUTANTS:
            MUTANT = m
            err = batch_check()
            MUTANT = None
            ok &= report(m, "BATCH", what, err)
        for m, what in REQUEST_MUTANTS:
            ok &= report(m, "REQUEST", what, request_check(m)[1])
        ok &= report("length-only", "HISTORY", "peers compare only the history length", history_check("length-only"))
        for m, what in FILTER_MUTANTS:
            ok &= report(m, "FILTER", what, filter_check(m)[1])
    print("ALL PROVEN" if ok else "FAILURES ABOVE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
