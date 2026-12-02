#!/usr/bin/env python3
"""Reference implementation of tunlion owner-proof formats, in Python with the
standard library only, written from the crate docs (src/lib.rs, webauthn.rs,
phrase.rs) and NOT from the Rust code paths.

It writes vectors/v1.json. tests/conformance.rs checks the Rust crate against
that file, so the two agree byte for byte or CI fails:

  - the challenge (domain-separated SHA-256 of an object's signed bytes);
  - the passkey signature encoding: a WebAuthn assertion over that challenge,
    signed with the W3C WebAuthn L3 16.2 test credential (RFC 6979 nonces),
    in the `1 | u16 | authData | u16 | clientDataJSON | u8 | DER sig` layout;
  - the recovery phrase: BIP39 seed, the derived Ed25519 key and a signature;
  - a whole batch object (tunlion-objects' canonical CBOR, written here from
    its lib.rs format notes) whose items sign their queuing device, confirmed
    by a passkey: the signed bytes, the encoded object, and the assertion.

The phrases are the 12-word English vectors published by Trezor
(https://github.com/trezor/python-mnemonic/blob/master/vectors.json). Self
checks: the BIP39 seed step against their published seeds (passphrase
"TREZOR"), the RFC 6979 signer against RFC 6979 appendix A.2.5, and Ed25519
against RFC 8032 section 7.1 TEST 1.

    python3 -I crates/tunlion-owner-proof/vectors/gen_vectors.py > crates/tunlion-owner-proof/vectors/v1.json
"""
import base64
import hashlib
import hmac
import json
import struct

CHALLENGE_DOMAIN = b"tunlion/owner-proof/challenge/v1\0"
KEY_SALT = b"tunlion/owner-proof/phrase-key/v1"
KEY_INFO = b"ed25519 signing key"
RP_ID = "tunlion.autumated.com"
ORIGIN = "https://tunlion.autumated.com"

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

# --- Ed25519 (RFC 8032 section 5.1, affine, slow and plain) -------------------------

EQ = 2**255 - 19
EL = 2**252 + 27742317777372353535851937790883648493
ED = -121665 * pow(121666, -1, EQ) % EQ


def _xrecover(y):
    xx = (y * y - 1) * pow(ED * y * y + 1, -1, EQ)
    x = pow(xx, (EQ + 3) // 8, EQ)
    if (x * x - xx) % EQ:
        x = x * pow(2, (EQ - 1) // 4, EQ) % EQ
    return EQ - x if x % 2 else x


_BY = 4 * pow(5, -1, EQ) % EQ
EB = (_xrecover(_BY), _BY)


def _eadd(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    t = ED * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, EQ) % EQ, (y1 * y2 + x1 * x2) * pow(1 - t, -1, EQ) % EQ)


def _emul(k, pt=EB):
    out = (0, 1)
    while k:
        if k & 1:
            out = _eadd(out, pt)
        pt = _eadd(pt, pt)
        k >>= 1
    return out


def _eenc(pt):
    return (pt[1] | ((pt[0] & 1) << 255)).to_bytes(32, "little")


def _h(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519(seed, msg):
    """(public key, signature) for an RFC 8032 Ed25519 private key `seed`."""
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub = _eenc(_emul(a))
    r = _h(h[32:] + msg) % EL
    big_r = _eenc(_emul(r))
    s = (r + _h(big_r + pub + msg) * a) % EL
    return pub, big_r + s.to_bytes(32, "little")


# RFC 8032 section 7.1, TEST 1 (empty message).
assert ed25519(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), b"") == (
    bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"))

# --- formats -----------------------------------------------------------------------


def challenge(message):
    return hashlib.sha256(CHALLENGE_DOMAIN + message).digest()


def der_int(x):
    b = x.to_bytes(32, "big").lstrip(b"\0") or b"\0"
    if b[0] & 0x80:
        b = b"\0" + b
    return b"\x02" + bytes([len(b)]) + b


def der_sig(r, s):
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def encode_assertion(auth_data, client_data_json, sig):
    return (b"\x01" + struct.pack(">H", len(auth_data)) + auth_data + struct.pack(">H", len(client_data_json))
            + client_data_json + bytes([len(sig)]) + sig)


def passkey_vector(d, message, flags, count):
    """A WebAuthn assertion by P-256 key `d` over challenge(message), for RP_ID."""
    auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + struct.pack(">I", count)
    c = base64.urlsafe_b64encode(challenge(message)).rstrip(b"=").decode()
    cdj = json.dumps({"type": "webauthn.get", "challenge": c, "origin": ORIGIN, "crossOrigin": False},
                     separators=(",", ":")).encode()
    _, r, s = rfc6979_sign(d, auth_data + hashlib.sha256(cdj).digest())
    sig = der_sig(r, s)
    return {
        "message": message.hex(),
        "challenge": challenge(message).hex(),
        "public_key": compressed(mul(d)).hex(),
        "authenticator_data": auth_data.hex(),
        "client_data_json": cdj.hex(),
        "der_signature": sig.hex(),
        "signature": encode_assertion(auth_data, cdj, sig).hex(),
        "sign_count": count,
    }


# --- canonical CBOR, the subset the batch object uses -----------------------------------
# RFC 8949 4.2.1: definite lengths, shortest heads, map keys sorted by their
# encoded bytes.

OBJECT_DOMAIN = b"tunlion/object/v1\0"


def _cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def cbor(v):
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return _cbor_head(0, v)
    if isinstance(v, bytes):
        return _cbor_head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _cbor_head(3, len(b)) + b
    if isinstance(v, list):
        return _cbor_head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        items = sorted((cbor(k), cbor(x)) for k, x in v.items())
        return _cbor_head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


def batch_vector(d):
    """A batch of two items queued by two devices, signed by passkey `d`."""
    mac, pop, x1 = bytes([0x11]) * 32, bytes([0x22]) * 32, bytes([0x33]) * 32
    body = {"items": [["freeze", mac, {"device": x1}], ["remove", pop, {"device": x1}]]}
    signer = ["p256", compressed(mul(d))]
    message = OBJECT_DOMAIN + cbor({"v": 1, "kind": "batch", "body": body, "signer": signer})
    case = passkey_vector(d, message, 0x05, 7)
    raw = cbor({"v": 1, "kind": "batch", "body": body, "signer": signer, "sig": bytes.fromhex(case["signature"])})
    case.update({"queued_by": [mac.hex(), pop.hex()], "device": x1.hex(), "object": raw.hex()})
    return case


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


def phrase_key_seed(words):
    return hkdf_sha256(KEY_SALT, bip39_seed(words), KEY_INFO, 32)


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
    # Messages shaped like object signed bytes; the formats treat them as opaque.
    messages = [b"", b"tunlion/object/v1\0freeze old-laptop", bytes(range(256))]
    out = {"challenge": [{"message": m.hex(), "challenge": challenge(m).hex()} for m in messages]}

    # The W3C WebAuthn L3 16.2 (none.ES256) credential private key.
    w3c = 0x6e68e7a58484a3264f66b77f5d6dc5bc36a47085b615c9727ab334e8c369c2ee
    out["passkey"] = {
        "rp_id": RP_ID,
        "origin": ORIGIN,
        "cases": [
            passkey_vector(w3c, b"tunlion/object/v1\0freeze old-laptop", 0x05, 0),
            passkey_vector(w3c, b"tunlion/object/v1\0batch of three", 0x1d, 41),
        ],
    }

    out["batch"] = batch_vector(w3c)

    phrases = []
    for entropy, words, trezor_seed in TREZOR:
        assert bip39_seed(words, "TREZOR").hex() == trezor_seed, words
        msg = b"tunlion/object/v1\0freeze old-laptop"
        pub, sig = ed25519(phrase_key_seed(words), msg)
        phrases.append({
            "entropy": entropy,
            "words": words,
            "seed": bip39_seed(words).hex(),
            "public_key": pub.hex(),
            "message": msg.hex(),
            "signature": sig.hex(),
        })
    out["phrase"] = phrases
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
