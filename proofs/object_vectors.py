#!/usr/bin/env python3
"""Reference codec and golden vectors for the access objects (design section 14).

docs/design-access.md section 18: "one object format in one append-only store,
with one verify path". The Rust crate `crates/tunlion-objects` is the
implementation; this file is an independent second encoder whose only job is
to produce bytes the Rust side must reproduce exactly, and refusals it must
give for the same reasons. Same pattern as proofs/card_vectors.py, same CBOR
rules as the bootstrap card (CONTRACT.md "Bootstrap card (fc1)"): RFC 8949
section 4.2.1 core deterministic encoding, text keys sorted by their encoded
bytes, shortest integers, definite lengths, no tags, no floats, no unknown keys.

The object format, exactly:

  envelope   { v: 1, kind: text, body: map, signer: [alg, key], sig: bytes }
  signed     b"tunlion/object/v1\\0" || canonical CBOR of the envelope WITHOUT
             the `sig` key (absent, not zeroed)
  hash       SHA-256(signed): signature excluded, so a re-signed or malleated
             copy is the same object (dedupe, and what Revoke and Unfreeze name)
  owner fp   SHA-256(b"tunlion/owner-fp/v1\\0" || CBOR([alg, key])): the mesh ID

Usage:

    python3 proofs/object_vectors.py            # self-check, write the JSON
    python3 proofs/object_vectors.py --check    # self-check, fail on drift

Needs `cryptography` for real Ed25519 (CI installs it). Without it the vectors
cannot be produced and the script says so.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except Exception:  # pragma: no cover - environment dependent
    print("object_vectors.py needs `cryptography` (pip install 'cryptography>=42')")
    sys.exit(2)

OBJECT_DOMAIN = b"tunlion/object/v1\0"
REDEEM_DOMAIN = b"tunlion/redeem/v1\0"
AUTHKEY_SEED_DOMAIN = b"tunlion/authkey-seed/v1\0"
OWNER_FP_DOMAIN = b"tunlion/owner-fp/v1\0"
SET_FP_DOMAIN = b"tunlion/set-fp/v1\0"
ZERO = bytes(32)

# --- canonical CBOR (the subset the objects use) ------------------------------


def _head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([(major << 5) | ai]) + n.to_bytes(width, "big")
    raise ValueError("too large")


def enc(v, sort=True):
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        assert v >= 0
        return _head(0, v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(enc(x, sort) for x in v)
    if isinstance(v, dict):
        items = [(enc(k), enc(x, sort)) for k, x in v.items()]
        if sort:
            items.sort(key=lambda kv: kv[0])
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def dec(buf, off=0, depth=0):
    """Permissive on head width and key order (the canonical check re-encodes);
    strict on everything else."""
    if depth > 16 or off >= len(buf):
        raise Refused("malformed")
    ib = buf[off]
    major, ai = ib >> 5, ib & 31
    off += 1
    if major == 7:
        if ai == 20:
            return False, off
        if ai == 21:
            return True, off
        raise Refused("malformed")
    if ai < 24:
        n = ai
    elif ai <= 27:
        w = 1 << (ai - 24)
        if off + w > len(buf):
            raise Refused("malformed")
        n = int.from_bytes(buf[off:off + w], "big")
        off += w
    else:
        raise Refused("malformed")
    if major == 0:
        return n, off
    if major in (2, 3):
        if off + n > len(buf):
            raise Refused("malformed")
        raw = buf[off:off + n]
        if major == 3:
            try:
                raw = raw.decode()
            except UnicodeDecodeError:
                raise Refused("malformed")
        return raw, off + n
    if major == 4:
        out = []
        for _ in range(n):
            x, off = dec(buf, off, depth + 1)
            out.append(x)
        return out, off
    if major == 5:
        out = {}
        for _ in range(n):
            k, off = dec(buf, off, depth + 1)
            if not isinstance(k, str) or k in out:
                raise Refused("malformed")
            out[k], off = dec(buf, off, depth + 1)
        return out, off
    raise Refused("malformed")


# --- keys ---------------------------------------------------------------------


def key(seed_byte):
    sk = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)
    return sk, sk.public_key().public_bytes_raw()


def ed_verify(pub, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except Exception:
        return False


def owner_fp(pk):
    return hashlib.sha256(OWNER_FP_DOMAIN + enc(pk)).digest()


def authkey_seed(key_id, secret):
    return hashlib.sha256(AUTHKEY_SEED_DOMAIN + key_id + secret).digest()


def redeem_bytes(key_id, device, nonce, at):
    return REDEEM_DOMAIN + enc({"key_id": key_id, "device": device, "nonce": nonce, "at": at})


# --- envelope -----------------------------------------------------------------


def signed_bytes(kind, body, signer):
    return OBJECT_DOMAIN + enc({"v": 1, "kind": kind, "body": body, "signer": signer})


def obj_hash(kind, body, signer):
    return hashlib.sha256(signed_bytes(kind, body, signer)).digest()


def make(kind, body, sk, pub):
    signer = ["ed25519", pub]
    sig = sk.sign(signed_bytes(kind, body, signer))
    return enc({"v": 1, "kind": kind, "body": body, "signer": signer, "sig": sig})


# --- body schemas ---------------------------------------------------------------
# Each field: (name, type, required). Types: dev (bytes 32), hash (bytes 32),
# uint, text, bool, verb, grantee, target, gverb, cred, pk, keyid (bytes 8),
# sig64, groups (sorted unique text array), keep (a non-empty sorted unique pk
# array of at most 256), items, grantbody.

VERBS = ("files", "folders", "shell")
# Group ids (random in the product; fixed here).
LAPTOPS, SERVERS, CI, RUNNERS, MEDIA, GUESTS = (bytes([i] * 16) for i in (0x11, 0x22, 0x33, 0x44, 0x55, 0x66))
OWNER = {"mesh", "meshname", "cred_add", "cred_rm", "enrol", "client_enrol", "rename", "remove", "freeze", "unfreeze", "groupmake", "grouprename", "tag", "untag", "svctag", "link",
         "never", "exception", "authkey", "ownedkey", "keyrevoke", "batch"}
DEVICE = {"pair", "publish", "history", "request", "left", "redeem", "owner_ask"}
EITHER = {"grant", "revoke", "answer"}
CRED_KINDS = {"genesis", "cred_add", "cred_rm"}
RANK = {"phrase": 3, "passkey": 2, "device": 1}

GRANT_FIELDS = [("from", "grantee", 1), ("verb", "gverb", 1), ("target", "target", 1), ("until", "uint", 0)]
SCHEMA = {
    "genesis": [("cred", "cred", 1)],
    "mesh": [("window", "uint", 1), ("until", "uint", 0)],
    "meshname": [("name", "text", 1), ("at", "uint", 1)],
    "cred_add": [("cred", "cred", 1)],
    # keep: the keys the removed key added that keep counting; absent when none
    "cred_rm": [("key", "pk", 1), ("keep", "keep", 0)],
    # name: the owner's name for the device; absent when none
    "enrol": [("device", "dev", 1), ("until", "uint", 0), ("name", "text", 0)],
    # a CONNECT-IP client key, not a device: named `key`, never `device`; `name` is required
    "client_enrol": [("key", "dev", 1), ("until", "uint", 0), ("name", "text", 1)],
    "rename": [("device", "dev", 1), ("name", "text", 1), ("at", "uint", 1)],
    "remove": [("device", "dev", 1)],
    "freeze": [("device", "dev", 1)],
    "unfreeze": [("freeze", "hash", 1)],
    # a group membership as of `at`; per (device, group) the newest of a tag
    # and an untag decides
    # a group is its random 16-byte id; its name a label a rename changes by
    # naming every record it replaces (no clock decides)
    "groupmake": [("group", "gid", 1), ("name", "text", 1)],
    "grouprename": [("group", "gid", 1), ("prev", "hashes", 1), ("name", "text", 1)],
    # a membership: a tag (its own nonce) stands until an untag names it
    "tag": [("device", "dev", 1), ("group", "gid", 1), ("nonce", "gid", 1)],
    "untag": [("device", "dev", 1), ("group", "gid", 1), ("of", "ends", 1)],
    "svctag": [("device", "dev", 1), ("service", "text", 1), ("group", "gid", 1)],
    "link": [("mesh", "hash", 1), ("petname", "text", 1), ("until", "uint", 0)],
    "pair": [("subject", "dev", 1), ("until", "uint", 0), ("introduced_by", "dev", 0)],
    "publish": [("service", "text", 1), ("port", "port", 1)],
    # a grant made under a pair names it; a request's proposal never does
    "grant": GRANT_FIELDS + [("intro", "hash", 0)],
    "revoke": [("grant", "hash", 1)],
    # selectors on both sides, stored as structure; never on a service
    "never": [("who", "grantee", 1), ("verb", "verb", 1), ("on", "devtarget", 1)],
    "exception": [("device", "dev", 1), ("subject", "dev", 1), ("verb", "verb", 1), ("until", "uint", 0)],
    "authkey": [("key_id", "keyid", 1), ("public", "dev", 1), ("groups", "groups", 1), ("uses", "uint", 0),
                ("expires", "uint", 1), ("ephemeral", "bool", 1)],
    # a key that admits one device as an owner device, under `name`
    "ownedkey": [("key_id", "keyid", 1), ("public", "dev", 1), ("name", "text", 1), ("expires", "uint", 1)],
    "redeem": [("key_id", "keyid", 1), ("device", "dev", 1), ("nonce", "uint", 1), ("at", "uint", 1),
               ("proof", "sig64", 1)],
    "keyrevoke": [("key_id", "keyid", 1), ("at", "uint", 1)],
    "left": [("device", "dev", 1), ("at", "uint", 1)],
    "batch": [("items", "items", 1)],
    "request": [("grant", "grantbody", 1), ("at", "uint", 1), ("note", "text", 0)],
    # an answer's scope is the grant it makes, so it names the pair it is made under
    "answer": [("request", "hash", 1), ("scope", "grantmade", 0)],
    "history": [("seq", "uint", 1), ("at", "uint", 1), ("subject", "dev", 1), ("verb", "text", 1),
                ("outcome", "text", 1), ("prev", "hash", 1)],
    # an ask for the owner's phone: exactly one of the object it will publish,
    # as [kind, body] of a kind an owner credential signs, or lockdown off
    "owner_ask": [("at", "uint", 1), ("nonce", "nonce16", 1), ("object", "askobj", 0),
                  ("lockdown_off", "lockoff", 0)],
}


def pattern_ok(p):
    """1 to 64 of letters, digits, '-', '_', '.', '*', with at least one '*'."""
    return isinstance(p, str) and 0 < len(p) <= 64 and "*" in p and all(
        c.isascii() and (c.isalnum() or c in "-_.*") for c in p)


def check_fields(m, fields):
    if not isinstance(m, dict):
        raise Refused("malformed")
    names = {f[0] for f in fields}
    if set(m) - names:
        raise Refused("malformed")
    for name, ty, req in fields:
        if name not in m:
            if req:
                raise Refused("malformed")
            continue
        check_type(m[name], ty)


def is_bytes(v, n):
    return isinstance(v, bytes) and len(v) == n


def check_type(v, ty):
    ok = True
    if ty in ("dev", "hash"):
        ok = is_bytes(v, 32)
    elif ty == "keyid":
        ok = is_bytes(v, 8)
    elif ty == "sig64":
        ok = is_bytes(v, 64)
    elif ty == "nonce16":
        ok = is_bytes(v, 16)
    elif ty == "askobj":
        if not (isinstance(v, list) and len(v) == 2 and v[0] in SCHEMA and v[0] in OWNER | EITHER):
            raise Refused("malformed")
        check_fields(v[1], SCHEMA[v[0]])
        if v[0] == "cred_rm" and v[1]["key"] in v[1].get("keep", []):
            raise Refused("malformed")
    elif ty == "lockoff":
        check_fields(v, [("challenge", "hash", 1), ("device", "dev", 1)])
    elif ty == "uint":
        ok = isinstance(v, int) and not isinstance(v, bool) and v < 1 << 64
    elif ty == "port":
        ok = isinstance(v, int) and not isinstance(v, bool) and 0 < v < 65536
    elif ty == "text":
        ok = isinstance(v, str)
    elif ty == "bool":
        ok = isinstance(v, bool)
    elif ty == "verb":
        ok = v in VERBS
    elif ty == "pk":
        ok = isinstance(v, list) and len(v) == 2 and v[0] == "ed25519" and is_bytes(v[1], 32) or \
            isinstance(v, list) and len(v) == 2 and v[0] == "p256" and is_bytes(v[1], 33)
    elif ty == "cred":
        check_fields(v, [("kind", "text", 1), ("key", "pk", 1), ("label", "text", 1), ("held_on", "dev", 0)])
        if v["kind"] not in ("passkey", "phrase", "device"):
            raise Refused("malformed")
        # an owner-device key names its device; a passkey may (the
        # primary-device key, held in that device's secure hardware); the
        # phrase never does
        ok = v["kind"] == "passkey" or ("held_on" in v) == (v["kind"] == "device")
    elif ty == "gid":
        ok = is_bytes(v, 16)
    elif ty == "ends":
        ok = isinstance(v, list) and (v == ["key"] or len(v) == 2 and v[0] == "tag" and is_bytes(v[1], 16))
    elif ty == "hashes":
        if not isinstance(v, list) or not v or not all(is_bytes(h, 32) for h in v):
            raise Refused("malformed")
        if v != sorted(set(v)):
            raise Refused("noncanonical")
    elif ty == "groups":
        if not isinstance(v, list) or not all(is_bytes(g, 16) for g in v):
            raise Refused("malformed")
        if [enc(g) for g in v] != sorted({enc(g) for g in v}):
            raise Refused("noncanonical")
    elif ty == "keep":
        if not isinstance(v, list) or len(v) > 256:
            raise Refused("malformed")
        if not v or [enc(k) for k in v] != sorted({enc(k) for k in v}):
            raise Refused("noncanonical")
        for k in v:
            check_type(k, "pk")
    elif ty == "grantee":
        ok = isinstance(v, list) and (v in (["all"], ["default"]) or len(v) == 2 and (
            v[0] in ("device", "mesh") and is_bytes(v[1], 32) or v[0] == "group" and is_bytes(v[1], 16)
            or v[0] == "pattern" and pattern_ok(v[1])))
    elif ty in ("target", "devtarget"):
        ok = isinstance(v, list) and (
            v in (["all"], ["default"]) or len(v) == 2 and (v[0] == "device" and is_bytes(v[1], 32)
                                                            or v[0] == "group" and is_bytes(v[1], 16)
                                                            or v[0] == "pattern" and pattern_ok(v[1]))
            or ty == "target" and (len(v) == 2 and v[0] == "svcgroup" and is_bytes(v[1], 16)
                                   or len(v) == 3 and v[0] == "service" and is_bytes(v[1], 32) and isinstance(v[2], str)))
    elif ty == "gverb":
        if isinstance(v, list) and len(v) == 1 and v[0] in VERBS + ("connect",):
            return
        ok = isinstance(v, list) and len(v) == 3 and v[0] == "route" and isinstance(v[1], bytes) \
            and len(v[1]) in (4, 16) and isinstance(v[2], int) and v[2] <= 8 * len(v[1])
        if ok:
            bits = int.from_bytes(v[1], "big")
            host = (1 << (8 * len(v[1]) - v[2])) - 1
            ok = bits & host == 0
    elif ty == "grantbody":
        check_fields(v, GRANT_FIELDS)
    elif ty == "grantmade":
        check_fields(v, GRANT_FIELDS + [("intro", "hash", 0)])
    elif ty == "items":
        if not isinstance(v, list) or not v:
            raise Refused("malformed")
        for it in v:
            # [kind, queued_by, body]: each item signs the device that queued
            # it, so the confirming screen renders exactly what is signed
            if not (isinstance(it, list) and len(it) == 3 and it[0] in SCHEMA):
                raise Refused("malformed")
            if it[0] in CRED_KINDS:
                raise Refused("batch-credential")
            if it[0] not in OWNER | EITHER or it[0] == "batch":
                raise Refused("malformed")
            check_type(it[1], "dev")
            check_fields(it[2], SCHEMA[it[0]])
    else:
        raise AssertionError(ty)
    if not ok:
        raise Refused("malformed")


# --- the verify path and the store ----------------------------------------------


class Store:
    def __init__(self, root):
        self.root = root
        self.objs = {}
        self.creds = {}       # enc(pk) -> set of credential kinds it was added as
        self.authkeys = {}    # key_id -> [public]

    def insert(self, raw):
        """-> ("new"|"dup", hash), or raises Refused."""
        env, end = dec(raw)
        if end != len(raw) or not isinstance(env, dict):
            raise Refused("malformed")
        if enc(env) != raw:
            raise Refused("noncanonical")
        if set(env) != {"v", "kind", "body", "signer", "sig"}:
            raise Refused("malformed")
        if env["v"] != 1:
            raise Refused("version")
        kind, body, signer, sig = env["kind"], env["body"], env["signer"], env["sig"]
        if kind not in SCHEMA or not isinstance(sig, bytes):
            raise Refused("malformed")
        check_type(signer, "pk")
        check_fields(body, SCHEMA[kind])
        if kind == "cred_rm" and body["key"] in body.get("keep", []):
            raise Refused("malformed")
        if kind == "owner_ask" and ("object" in body) == ("lockdown_off" in body):
            raise Refused("malformed")
        h = obj_hash(kind, body, signer)
        if h in self.objs:
            return "dup", h
        if signer[0] != "ed25519" or not ed_verify(signer[1], sig, signed_bytes(kind, body, signer)):
            raise Refused("signature")
        self.credential_check(kind, body, signer)
        self.objs[h] = (kind, body, signer)
        if kind in ("genesis", "cred_add"):
            self.creds.setdefault(enc(body["cred"]["key"]), set()).add(body["cred"]["kind"])
        if kind in ("authkey", "ownedkey"):
            self.authkeys.setdefault(body["key_id"], []).append(body["public"])
        return "new", h

    def credential_check(self, kind, body, signer):
        # Every check here is monotone in what the store holds: a refusal may
        # turn into an acceptance once more objects arrive, never the reverse,
        # so every order of arrival converges on the same store.
        cred = self.creds.get(enc(signer))
        rank = max((RANK[k] for k in cred), default=0) if cred else 0
        if kind == "genesis":
            # the genesis is always the recovery phrase
            if body["cred"]["kind"] != "phrase" or body["cred"]["key"] != signer or owner_fp(signer) != self.root:
                raise Refused("signer-not-allowed")
        elif kind in OWNER:
            if cred is None:
                raise Refused("unknown-signer")
            # a credential is added only by a signer of at least its rank, the
            # phrase never; removing one or making an allowance takes rank 2
            if kind == "cred_add":
                needs = 99 if body["cred"]["kind"] == "phrase" else RANK[body["cred"]["kind"]]
            else:
                needs = 2 if kind in ("cred_rm", "exception") else 0
            if rank < needs:
                raise Refused("signer-not-allowed")
        elif kind in DEVICE:
            if signer[0] != "ed25519":
                raise Refused("signer-not-allowed")
        if kind == "redeem":
            pubs = self.authkeys.get(body["key_id"])
            if not pubs:
                raise Refused("unknown-authkey")
            msg = redeem_bytes(body["key_id"], body["device"], body["nonce"], body["at"])
            if not any(ed_verify(p, body["proof"], msg) for p in pubs):
                raise Refused("redeem-proof")


# --- history chain and the set fingerprint ------------------------------------------


def set_fingerprint(hashes):
    hs = sorted(hashes)
    return hashlib.sha256(SET_FP_DOMAIN + len(hs).to_bytes(8, "big") + b"".join(hs)).digest()


def buckets(hashes):
    return [set_fingerprint([h for h in hashes if h[0] >> 4 == b]) for b in range(16)]


# --- the samples ------------------------------------------------------------------

NOW = 1_795_000_000
DAY = 86_400
PHRASE, PHRASE_PUB = key(1)
PK1, PK1_PUB = key(2)          # stands in for a passkey; real passkeys are P-256 (owner-proof work)
OKMAC, OKMAC_PUB = key(3)
PKMAC, PKMAC_PUB = key(4)      # stands in for the Mac's primary-device key (P-256 in the product)
MAC, MAC_PUB = key(10)
POP, POP_PUB = key(11)
DVPS, DVPS_PUB = key(12)
X1, X1_PUB = key(13)
CI1, CI1_PUB = key(14)
ANA, ANA_PUB = key(20)
_, BOB_OWNER_PUB = key(30)
_, SPARE_PUB = key(40)     # named only by the second batch
KEY_ID = bytes.fromhex("0102030405060708")
KEY_SECRET = bytes(range(16))
OKEY_ID = bytes.fromhex("0807060504030201")
OKEY_SECRET = bytes(range(16, 32))
OK_PUB = None
AK, AK_PUB = None, None


def ed(pub):
    return ["ed25519", pub]


def samples():
    global AK, AK_PUB, OK_PUB
    OK_PUB = Ed25519PrivateKey.from_private_bytes(authkey_seed(OKEY_ID, OKEY_SECRET)).public_key().public_bytes_raw()
    AK = Ed25519PrivateKey.from_private_bytes(authkey_seed(KEY_ID, KEY_SECRET))
    AK_PUB = AK.public_key().public_bytes_raw()
    P = (PHRASE, PHRASE_PUB)
    out = []

    def add(name, kind, body, signer):
        raw = make(kind, body, *signer)
        out.append({"name": name, "kind": kind, "signer": signer[1].hex(), "bytes": raw.hex(),
                    "hash": obj_hash(kind, body, ed(signer[1])).hex()})
        return obj_hash(kind, body, ed(signer[1]))

    add("genesis-phrase", "genesis", {"cred": {"kind": "phrase", "key": ed(PHRASE_PUB), "label": "recovery phrase"}}, P)
    add("cred-add-passkey", "cred_add", {"cred": {"kind": "passkey", "key": ed(PK1_PUB), "label": "iPhone"}}, P)
    add("cred-add-device-key", "cred_add",
        {"cred": {"kind": "device", "key": ed(OKMAC_PUB), "label": "mac", "held_on": MAC_PUB}}, P)
    # the primary-device key: a passkey held in the Mac's secure hardware
    add("cred-add-primary-key", "cred_add",
        {"cred": {"kind": "passkey", "key": ed(PKMAC_PUB), "label": "Mac (Touch ID)", "held_on": MAC_PUB}}, P)
    add("mesh", "mesh", {"window": DAY}, P)
    add("meshname", "meshname", {"name": "home", "at": NOW}, P)
    add("enrol-forever", "enrol", {"device": POP_PUB}, P)
    add("enrol-named", "enrol", {"device": X1_PUB, "name": "dovm"}, P)
    add("client-enrol-forever", "client_enrol", {"key": ANA_PUB, "name": "laptop"}, P)
    add("client-enrol-until", "client_enrol", {"key": CI1_PUB, "name": "phone", "until": NOW + 30 * DAY}, (OKMAC, OKMAC_PUB))
    add("rename", "rename", {"device": X1_PUB, "name": "server", "at": NOW}, P)
    add("enrol-until", "enrol", {"device": X1_PUB, "until": NOW + 30 * DAY}, (OKMAC, OKMAC_PUB))
    add("remove", "remove", {"device": X1_PUB}, (PK1, PK1_PUB))
    fz = add("freeze", "freeze", {"device": MAC_PUB}, P)
    add("unfreeze", "unfreeze", {"freeze": fz}, (PK1, PK1_PUB))
    gm = add("groupmake", "groupmake", {"group": SERVERS, "name": "servers"}, P)
    add("grouprename", "grouprename", {"group": SERVERS, "prev": [gm], "name": "hosts"}, P)
    add("tag", "tag", {"device": POP_PUB, "group": SERVERS, "nonce": bytes([5] * 16)}, P)
    add("untag", "untag", {"device": POP_PUB, "group": SERVERS, "of": ["tag", bytes([5] * 16)]}, P)
    add("untag-key", "untag", {"device": CI1_PUB, "group": CI, "of": ["key"]}, P)
    add("svctag", "svctag", {"device": POP_PUB, "service": "jellyfin", "group": MEDIA}, P)
    add("link", "link", {"mesh": owner_fp(ed(BOB_OWNER_PUB)), "petname": "Parents", "until": NOW + 7 * DAY}, P)
    pr = add("pair-introduced", "pair", {"subject": ANA_PUB, "until": NOW + DAY, "introduced_by": DVPS_PUB},
        (POP, POP_PUB))
    add("publish", "publish", {"service": "jellyfin", "port": 8096}, (POP, POP_PUB))
    add("grant-under-pair", "grant", {"from": ["device", ANA_PUB], "verb": ["files"], "target": ["device", POP_PUB],
                                      "until": NOW + DAY, "intro": pr}, (POP, POP_PUB))
    g = add("grant-route-v4", "grant", {"from": ["device", MAC_PUB], "verb": ["route", bytes([192, 168, 1, 0]), 24],
                                        "target": ["device", POP_PUB]}, (POP, POP_PUB))
    add("grant-exit-v6", "grant", {"from": ["group", LAPTOPS], "verb": ["route", bytes(16), 0],
                                   "target": ["device", DVPS_PUB], "until": NOW + DAY}, P)
    add("grant-shell-group", "grant", {"from": ["group", LAPTOPS], "verb": ["shell"],
                                       "target": ["group", SERVERS]}, P)
    add("grant-mesh-service", "grant", {"from": ["mesh", owner_fp(ed(BOB_OWNER_PUB))], "verb": ["connect"],
                                        "target": ["service", POP_PUB, "jellyfin"], "until": NOW + 7 * DAY}, P)
    add("grant-all-svcgroup", "grant", {"from": ["all"], "verb": ["files"], "target": ["svcgroup", MEDIA]}, P)
    add("grant-folders-all", "grant", {"from": ["all"], "verb": ["folders"], "target": ["all"]}, P)
    add("revoke", "revoke", {"grant": g}, (POP, POP_PUB))
    add("never", "never", {"who": ["all"], "verb": "shell", "on": ["device", POP_PUB]}, P)
    add("never-selectors", "never", {"who": ["pattern", "web-*"], "verb": "files", "on": ["default"]}, P)
    add("never-group", "never", {"who": ["group", GUESTS], "verb": "shell", "on": ["group", SERVERS]}, P)
    add("grant-pattern-default", "grant", {"from": ["pattern", "web-*"], "verb": ["files"], "target": ["default"]}, P)
    add("exception", "exception", {"device": POP_PUB, "subject": MAC_PUB, "verb": "shell", "until": NOW + 3600}, P)
    add("exception-standing", "exception", {"device": MAC_PUB, "subject": POP_PUB, "verb": "shell"}, (PK1, PK1_PUB))
    add("authkey", "authkey", {"key_id": KEY_ID, "public": AK_PUB, "groups": sorted([CI, RUNNERS]), "uses": 1,
                               "expires": NOW + 30 * DAY, "ephemeral": True}, P)
    proof = AK.sign(redeem_bytes(KEY_ID, CI1_PUB, 77, NOW))
    add("redeem", "redeem", {"key_id": KEY_ID, "device": CI1_PUB, "nonce": 77, "at": NOW, "proof": proof},
        (DVPS, DVPS_PUB))
    add("ownedkey", "ownedkey", {"key_id": OKEY_ID, "public": OK_PUB, "name": "build-2", "expires": NOW + 3600}, P)
    add("keyrevoke", "keyrevoke", {"key_id": KEY_ID, "at": NOW + DAY}, P)
    add("left", "left", {"device": CI1_PUB, "at": NOW + 600}, (DVPS, DVPS_PUB))
    add("batch", "batch", {"items": [["freeze", MAC_PUB, {"device": X1_PUB}],
                                     ["grant", POP_PUB, {"from": ["group", LAPTOPS], "verb": ["files"],
                                                         "target": ["device", POP_PUB]}]]}, P)
    # A second batch by the same signer. It carries the first batch's grant
    # again (the same signed value, so the same name), and a grant and a
    # freeze for a device nothing else uses, which its revoke and unfreeze
    # name by item name. No other vector's outcome changes.
    bgrant = {"from": ["group", LAPTOPS], "verb": ["files"], "target": ["device", POP_PUB]}
    sgrant = {"from": ["device", SPARE_PUB], "verb": ["files"], "target": ["device", POP_PUB]}
    sfreeze = {"device": SPARE_PUB}
    add("batch-names-items", "batch", {"items": [
        ["grant", POP_PUB, bgrant],
        ["grant", MAC_PUB, sgrant],
        ["revoke", MAC_PUB, {"grant": obj_hash("grant", sgrant, ed(P[1]))}],
        ["freeze", MAC_PUB, sfreeze],
        ["unfreeze", MAC_PUB, {"freeze": obj_hash("freeze", sfreeze, ed(P[1]))}]]}, P)
    rq = add("request", "request", {"grant": {"from": ["device", ANA_PUB], "verb": ["connect"],
                                              "target": ["service", POP_PUB, "jellyfin"], "until": NOW + 4 * DAY},
                                    "at": NOW, "note": "for movie night"}, (ANA, ANA_PUB))
    add("answer-allow", "answer", {"request": rq, "scope": {"from": ["device", ANA_PUB], "verb": ["connect"],
                                                           "target": ["service", POP_PUB, "jellyfin"],
                                                           "until": NOW + 2 * DAY, "intro": pr}}, (POP, POP_PUB))
    add("answer-decline", "answer", {"request": rq}, (PK1, PK1_PUB))
    prev = ZERO
    for i, (subj, verb, outcome) in enumerate([(MAC_PUB, "shell", "allowed"), (ANA_PUB, "files", "allowed"),
                                                (X1_PUB, "shell", "refused")]):
        prev = add(f"history-{i}", "history", {"seq": i, "at": NOW + 60 * i, "subject": subj, "verb": verb,
                                               "outcome": outcome, "prev": prev}, (POP, POP_PUB))
    add("cred-rm", "cred_rm", {"key": ed(OKMAC_PUB)}, P)
    keep = sorted([ed(ANA_PUB), ed(X1_PUB)], key=enc)
    add("cred-rm-keep", "cred_rm", {"key": ed(OKMAC_PUB), "keep": keep}, P)
    # "Ask my phone": mac asks the owner's phone to sign adding x1, then to
    # turn lockdown off on mac; the phone's device key declines the first.
    ask = add("owner-ask-enrol", "owner_ask", {"at": NOW, "nonce": bytes(range(16)),
                                               "object": ["enrol", {"device": X1_PUB}]}, (MAC, MAC_PUB))
    add("owner-ask-lockdown-off", "owner_ask", {"at": NOW + 60, "nonce": bytes(range(16, 32)),
                                                "lockdown_off": {"challenge": bytes(range(32)), "device": MAC_PUB}},
        (MAC, MAC_PUB))
    add("owner-ask-declined", "answer", {"request": ask}, (POP, POP_PUB))
    return out


def refusals():
    """(name, bytes, reason), each checked against a store holding every sample."""
    P = (PHRASE, PHRASE_PUB)
    out = []

    def bad(name, raw, reason):
        out.append({"name": name, "bytes": raw.hex(), "reason": reason})

    good = make("freeze", {"device": X1_PUB}, *P)
    bad("trailing-byte", good + b"\x00", "malformed")
    env = {"v": 1, "kind": "freeze", "body": {"device": X1_PUB}, "signer": ed(PHRASE_PUB)}
    sig = PHRASE.sign(OBJECT_DOMAIN + enc(env))
    env["sig"] = sig
    bad("unsorted-keys", enc(env, sort=False), "noncanonical")
    bad("long-int-head", good.replace(b"\xa5\x61v\x01", b"\xa5\x61v\x18\x01", 1), "noncanonical")
    bad("version-2", make_v("freeze", {"device": X1_PUB}, P, 2), "version")
    bad("unknown-field", make("freeze", {"device": X1_PUB, "why": "lost"}, *P), "malformed")
    bad("unknown-kind", make("rotate", {"device": X1_PUB}, *P), "malformed")
    bad("never-on-service", make("never", {"who": ["all"], "verb": "shell", "on": ["svcgroup", MEDIA]}, *P),
        "malformed")
    bad("pattern-without-star", make("grant", {"from": ["pattern", "web"], "verb": ["files"], "target": ["all"]}, *P),
        "malformed")
    bad("tag-without-nonce", make("tag", {"device": POP_PUB, "group": SERVERS}, *P), "malformed")
    bad("group-by-name", make("tag", {"device": POP_PUB, "group": "servers", "nonce": bytes(16)}, *P), "malformed")
    bad("rename-of-nothing", make("grouprename", {"group": SERVERS, "prev": [], "name": "x"}, *P), "malformed")
    bad("route-host-bits", make("grant", {"from": ["all"], "verb": ["route", bytes([10, 0, 0, 1]), 8],
                                          "target": ["all"]}, *P), "malformed")
    bad("groups-unsorted", make("authkey", {"key_id": KEY_ID, "public": AK_PUB, "groups": sorted([CI, RUNNERS], reverse=True),
                                            "expires": NOW, "ephemeral": False}, *P), "noncanonical")
    forged = bytearray(good)
    forged[-1] ^= 1
    bad("forged-signature", bytes(forged), "signature")
    # the body signed by the Mac's device key, the envelope naming the phrase
    signer = ed(PHRASE_PUB)
    sig = MAC.sign(signed_bytes("freeze", {"device": X1_PUB}, signer))
    bad("wrong-signer-key", enc({"v": 1, "kind": "freeze", "body": {"device": X1_PUB}, "signer": signer,
                                 "sig": sig}), "signature")
    bad("enrol-by-stranger", make("enrol", {"device": X1_PUB}, ANA, ANA_PUB), "unknown-signer")
    bad("client-enrol-by-device", make("client_enrol", {"key": ANA_PUB, "name": "laptop"}, MAC, MAC_PUB), "unknown-signer")
    bad("device-key-adds-passkey", make("cred_add", {"cred": {"kind": "passkey", "key": ed(ANA_PUB),
                                                              "label": "x"}}, OKMAC, OKMAC_PUB),
        "signer-not-allowed")
    bad("device-key-removes", make("cred_rm", {"key": ed(PK1_PUB)}, OKMAC, OKMAC_PUB), "signer-not-allowed")
    # a removal's keep: absent when empty, sorted, distinct, never the removed key
    keep = sorted([ed(ANA_PUB), ed(X1_PUB)], key=enc)
    bad("keep-empty", make("cred_rm", {"key": ed(OKMAC_PUB), "keep": []}, *P), "noncanonical")
    bad("keep-unsorted", make("cred_rm", {"key": ed(OKMAC_PUB), "keep": keep[::-1]}, *P), "noncanonical")
    bad("keep-duplicate", make("cred_rm", {"key": ed(OKMAC_PUB), "keep": [keep[0], keep[0]]}, *P), "noncanonical")
    bad("keep-removed-key", make("cred_rm", {"key": ed(OKMAC_PUB), "keep": sorted([ed(OKMAC_PUB), ed(ANA_PUB)], key=enc)},
                                 *P), "malformed")
    bad("genesis-other-root", make("genesis", {"cred": {"kind": "passkey", "key": ed(ANA_PUB), "label": "x"}},
                                   ANA, ANA_PUB), "signer-not-allowed")
    # the genesis is always the phrase, even with the root's own key
    bad("genesis-not-phrase", make("genesis", {"cred": {"kind": "passkey", "key": ed(PHRASE_PUB), "label": "x"}},
                                   *P), "signer-not-allowed")
    # the phrase is only ever the genesis
    bad("cred-add-phrase", make("cred_add", {"cred": {"kind": "phrase", "key": ed(ANA_PUB), "label": "x"}}, *P),
        "signer-not-allowed")
    bad("phrase-held-on", make("cred_add", {"cred": {"kind": "phrase", "key": ed(ANA_PUB), "label": "x",
                                                     "held_on": MAC_PUB}}, *P), "malformed")
    wrong = Ed25519PrivateKey.from_private_bytes(authkey_seed(KEY_ID, bytes(16)))
    bad("redeem-wrong-secret", make("redeem", {"key_id": KEY_ID, "device": X1_PUB, "nonce": 1, "at": NOW,
                                               "proof": wrong.sign(redeem_bytes(KEY_ID, X1_PUB, 1, NOW))},
                                    DVPS, DVPS_PUB), "redeem-proof")
    bad("redeem-other-device", make("redeem", {"key_id": KEY_ID, "device": X1_PUB, "nonce": 77, "at": NOW,
                                               "proof": AK.sign(redeem_bytes(KEY_ID, CI1_PUB, 77, NOW))},
                                    DVPS, DVPS_PUB), "redeem-proof")
    bad("redeem-unknown-key", make("redeem", {"key_id": bytes(8), "device": X1_PUB, "nonce": 1, "at": NOW,
                                              "proof": bytes(64)}, DVPS, DVPS_PUB), "unknown-authkey")
    bad("batch-carries-credential", make("batch", {"items": [["cred_add", MAC_PUB, {"cred": {
        "kind": "passkey", "key": ed(ANA_PUB), "label": "x"}}]]}, *P), "batch-credential")
    bad("batch-item-without-queuer", make("batch", {"items": [["freeze", {"device": X1_PUB}]]}, *P), "malformed")
    bad("request-names-intro", make("request", {"grant": {"from": ["device", ANA_PUB], "verb": ["files"],
                                                          "target": ["device", POP_PUB], "intro": bytes(32)},
                                                "at": NOW}, ANA, ANA_PUB), "malformed")
    N16 = bytes(16)
    enrol = ["enrol", {"device": X1_PUB}]
    lock = {"challenge": bytes(32), "device": MAC_PUB}
    bad("owner-ask-both", make("owner_ask", {"at": NOW, "nonce": N16, "object": enrol, "lockdown_off": lock},
                               MAC, MAC_PUB), "malformed")
    bad("owner-ask-neither", make("owner_ask", {"at": NOW, "nonce": N16}, MAC, MAC_PUB), "malformed")
    bad("owner-ask-nested", make("owner_ask", {"at": NOW, "nonce": N16, "object": [
        "owner_ask", {"at": NOW, "nonce": N16, "object": enrol}]}, MAC, MAC_PUB), "malformed")
    bad("owner-ask-device-kind", make("owner_ask", {"at": NOW, "nonce": N16, "object": [
        "left", {"device": X1_PUB, "at": NOW}]}, MAC, MAC_PUB), "malformed")
    bad("owner-ask-genesis", make("owner_ask", {"at": NOW, "nonce": N16, "object": [
        "genesis", {"cred": {"kind": "phrase", "key": ed(MAC_PUB), "label": "x"}}]}, MAC, MAC_PUB), "malformed")
    bad("owner-ask-short-nonce", make("owner_ask", {"at": NOW, "nonce": bytes(15), "object": enrol},
                                      MAC, MAC_PUB), "malformed")
    bad("owner-ask-lockdown-extra", make("owner_ask", {"at": NOW, "nonce": N16, "lockdown_off": dict(lock, why=1)},
                                         MAC, MAC_PUB), "malformed")
    bad("route-v6-zero-host-bits", make("grant", {"from": ["all"], "verb": ["route", bytes(15) + b"\x01", 0],
                                                  "target": ["all"]}, *P), "malformed")
    return out


def make_v(kind, body, signer, v):
    sk, pub = signer
    env = {"v": v, "kind": kind, "body": body, "signer": ed(pub)}
    env["sig"] = sk.sign(OBJECT_DOMAIN + enc(env))
    return enc(env)


def build():
    objs = samples()
    refs = refusals()
    root = owner_fp(ed(PHRASE_PUB))
    st = Store(root)
    for o in objs:
        got = st.insert(bytes.fromhex(o["bytes"]))
        assert got == ("new", bytes.fromhex(o["hash"])), (o["name"], got)
        assert st.insert(bytes.fromhex(o["bytes"]))[0] == "dup"
    for r in refs:
        try:
            st.insert(bytes.fromhex(r["bytes"]))
            raise AssertionError(f"{r['name']}: accepted")
        except Refused as e:
            assert e.reason == r["reason"], (r["name"], e.reason)
    hashes = [bytes.fromhex(o["hash"]) for o in objs]
    hist = [o for o in objs if o["kind"] == "history"]
    # A batch item's name: the hash it would have signed on its own by the
    # batch's signer. Revoke and Unfreeze name batch items by it.
    item_names = []
    for o in objs:
        env = dec(bytes.fromhex(o["bytes"]))[0]
        if env["kind"] == "batch":
            for i, (kind, _queued_by, body) in enumerate(env["body"]["items"]):
                item_names.append({"batch": o["name"], "index": i, "kind": kind,
                                   "name": obj_hash(kind, body, env["signer"]).hex()})
    return {
        "generator": "proofs/object_vectors.py",
        "spec": "crates/tunlion-objects/src/lib.rs (format), docs/design-access.md sections 6, 14, 18",
        "signature_backend": "ed25519",
        "now": NOW,
        "seeds": "each Ed25519 key is the 32-byte seed of one repeated byte: phrase 1, passkey stand-in 2, "
                 "mac owner key 3, mac primary-device key 4, mac 10, pop 11, dvps 12, x1 13, ci1 14, ana 20, bob's owner 30",
        "owner_fp": root.hex(),
        "authkey": {"key_id": KEY_ID.hex(), "secret": KEY_SECRET.hex(), "public": AK_PUB.hex()},
        "ownedkey": {"key_id": OKEY_ID.hex(), "secret": OKEY_SECRET.hex(), "public": OK_PUB.hex()},
        "objects": objs,
        "refusals": refs,
        "history_heads": [{"len": i + 1, "hash": h["hash"]} for i, h in enumerate(hist)],
        "item_names": item_names,
        "set_fingerprint": set_fingerprint(hashes).hex(),
        "buckets": [b.hex() for b in buckets(hashes)],
    }


def self_check(doc):
    # every sample round-trips canonically
    for o in doc["objects"]:
        raw = bytes.fromhex(o["bytes"])
        v, end = dec(raw)
        assert end == len(raw) and enc(v) == raw, o["name"]
    # the history chain: each entry names the previous entry's hash
    hist = [dec(bytes.fromhex(o["bytes"]))[0] for o in doc["objects"] if o["kind"] == "history"]
    prev = ZERO
    for i, (e, h) in enumerate(zip(hist, doc["history_heads"])):
        assert e["body"]["seq"] == i and e["body"]["prev"] == prev
        prev = bytes.fromhex(h["hash"])
    # the fingerprint is order-independent and sensitive to one object
    hashes = [bytes.fromhex(o["hash"]) for o in doc["objects"]]
    assert set_fingerprint(list(reversed(hashes))) == set_fingerprint(hashes)
    assert set_fingerprint(hashes[1:]) != set_fingerprint(hashes)
    print(f"  ok      {len(doc['objects'])} objects, {len(doc['refusals'])} refusals, "
          f"{len(doc['history_heads'])} history heads")


def main():
    doc = build()
    self_check(doc)
    rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "object_vectors.json")
    if "--check" in sys.argv[1:]:
        if not os.path.exists(path) or open(path, encoding="utf-8").read() != rendered:
            print("FAIL: proofs/object_vectors.json differs; regenerate with python3 proofs/object_vectors.py")
            return 1
        print(f"  ok      {path} matches")
        return 0
    with open(path, "w", encoding="utf-8") as f:
        f.write(rendered)
    print(f"  wrote   {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
