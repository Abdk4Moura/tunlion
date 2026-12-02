#!/usr/bin/env python3
"""Reference implementation of tunlion owner-proof formats, in Python with the
standard library only, written from the crate docs (src/lib.rs, batch.rs,
phrase.rs) and NOT from the Rust code paths.

It writes vectors/v1.json. tests/conformance.rs checks the Rust crate against
that file, so the two agree byte for byte or CI fails:

  - the challenge (domain-separated SHA-256);
  - batch bytes, their challenge, and malformed or forbidden batches;
  - the recovery phrase: BIP39 seed, the derived P-256 key, and an RFC 6979
    low-S signature.

The phrases are the 12-word English vectors published by Trezor
(https://github.com/trezor/python-mnemonic/blob/master/vectors.json); the BIP39
seed step is self-checked against their published seeds (passphrase "TREZOR"),
and the RFC 6979 signer against RFC 6979 appendix A.2.5.

    python3 -I crates/tunlion-owner-proof/vectors/gen_vectors.py > crates/tunlion-owner-proof/vectors/v1.json
"""
import hashlib
import hmac
import json
import struct

CHALLENGE_DOMAIN = b"tunlion/owner-proof/challenge/v1\0"
BATCH_MAGIC = b"tunlion/batch/v1\0"
KEY_SALT = b"tunlion/owner-proof/phrase-key/v1"
KEY_INFO = b"p256 signing key"
SIG_DOMAIN = b"tunlion/owner-proof/phrase-sig/v1\0"
KIND = {"credential-add": 1, "credential-remove": 2, "mesh": 3, "enrol": 4, "remove": 5, "freeze": 6,
        "unfreeze": 7, "group-tag": 8, "link": 9, "auth-key": 10, "key-revoke": 11, "pair": 12,
        "publish": 13, "grant": 14, "revoke": 15, "never": 16, "exception": 17, "answer": 18}

# --- P-256 -------------------------------------------------------------------------

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
A = P - 3
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, pt=G):
    out = None
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def compressed(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def rfc6979_sign(d, msg):
    """ECDSA P-256 SHA-256 with the RFC 6979 section 3.2 nonce; low S."""
    h1 = hashlib.sha256(msg).digest()
    z = int.from_bytes(h1, "big")
    x = d.to_bytes(32, "big")
    h = (z % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            r = mul(k)[0] % N
            s = pow(k, -1, N) * (z + r * d) % N
            if r and s:
                return k, r, min(s, N - s)
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


# RFC 6979 A.2.5, P-256, SHA-256, message "sample" (S there is already low).
_k, _r, _s = rfc6979_sign(0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721, b"sample")
assert _k == 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
assert _r == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
assert _s == min(0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
                 N - 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)

# --- formats -----------------------------------------------------------------------


def challenge(message):
    return hashlib.sha256(CHALLENGE_DOMAIN + message).digest()


def batch_bytes(mesh, items):
    out = BATCH_MAGIC + bytes([len(mesh)]) + mesh.encode() + struct.pack(">H", len(items))
    for kind, dev, body in items:
        out += bytes([KIND[kind], len(dev)]) + dev.encode() + struct.pack(">I", len(body)) + body
    return out


def hkdf_sha256(salt, ikm, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def bip39_seed(words, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", words.encode(), b"mnemonic" + passphrase.encode(), 2048)


def phrase_scalar(words):
    seed = bip39_seed(words)
    for i in range(256):
        d = int.from_bytes(hkdf_sha256(KEY_SALT, seed, KEY_INFO + bytes([i]), 32), "big")
        if 0 < d < N:
            return d
    raise AssertionError("no scalar")


TREZOR = [
    ("00000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"),
    ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner thank yellow",
     "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"),
    ("80808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
     "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8"),
    ("ffffffffffffffffffffffffffffffff",
     "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
     "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069"),
    ("9e885d952ad362caeb4efe34a8e91bd2",
     "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
     "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028"),
]


def main():
    messages = [b"", b"freeze old-laptop", bytes(range(256))]
    out = {"challenge": [{"message": m.hex(), "challenge": challenge(m).hex()} for m in messages]}

    batches = [
        ("a1b2c3d4", [("freeze", "mac", b"\x01freeze:old-laptop")]),
        ("a1b2c3d4", [("freeze", "mac", b"freeze old-laptop"),
                      ("grant", "pop-os", b"grant shell from laptops"),
                      ("grant", "mac", b"share jellyfin with Parents until 31 Dec")]),
    ]
    out["batch"] = [{
        "mesh": mesh,
        "items": [{"kind": k, "code": KIND[k], "queued_by": d, "body": b.hex()} for k, d, b in items],
        "bytes": batch_bytes(mesh, items).hex(),
        "challenge": challenge(batch_bytes(mesh, items)).hex(),
    } for mesh, items in batches]

    good = batch_bytes("a1b2c3d4", [("freeze", "mac", b"x")])
    invalid = [
        ("empty", batch_bytes("a1b2c3d4", [])),
        ("credential", batch_bytes("a1b2c3d4", [("freeze", "mac", b"x"), ("credential-add", "mac", b"pk")])),
        ("credential", batch_bytes("a1b2c3d4", [("credential-remove", "mac", b"pk")])),
        ("duplicate", batch_bytes("a1b2c3d4", [("freeze", "mac", b"x"), ("freeze", "pop-os", b"x")])),
        ("malformed", good + b"\x00"),
        ("malformed", good[:-1]),
        ("malformed", b"tunlion/batch/v2\0" + good[len(BATCH_MAGIC):]),
        ("malformed", good.replace(bytes([KIND["freeze"]]) + b"\x03mac", b"\x63\x03mac")),
        ("malformed", batch_bytes("", [("freeze", "mac", b"x")])),
        ("malformed", batch_bytes("a1b2c3d4", [("freeze", "", b"x")])),
        ("malformed", batch_bytes("a1b2c3d4", [("freeze", "mac", b"")])),
        ("too-large", BATCH_MAGIC + b"\x01m" + struct.pack(">H", 257)),
    ]
    out["batch_invalid"] = [{"error": e, "bytes": b.hex()} for e, b in invalid]

    phrases = []
    for entropy, words, trezor_seed in TREZOR:
        assert bip39_seed(words, "TREZOR").hex() == trezor_seed, words
        d = phrase_scalar(words)
        msg = b"freeze old-laptop"
        _, r, s = rfc6979_sign(d, SIG_DOMAIN + challenge(msg))
        phrases.append({
            "entropy": entropy,
            "words": words,
            "seed": bip39_seed(words).hex(),
            "public_key": compressed(mul(d)).hex(),
            "message": msg.hex(),
            "signature": (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex(),
        })
    out["phrase"] = phrases
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
