#!/usr/bin/env python3
"""Independent check of the link key exchange vectors.

crates/filament-pair/vectors/channel_v2.json is produced by the Rust core
(crates/filament-pair/src/channel.rs) and opened by the browser test through
the wasm module. This recomputes, from the wire bytes and the ML-KEM shared
secret, everything the key schedule derives: the transcript hash (the link's
binding), both direction keys, every sealed message and the link identity. A
second implementation of the schedule, written from the module comment, so a
change on one side cannot pass by changing its own expected values.

The ML-KEM-768 step itself (seed to key pair, coins to ciphertext and shared
secret) is libcrux's, verified there; this file checks only that the offer and
answer carry it in the documented frames.

Run: python3 proofs/channel_kex_vectors.py   (needs `cryptography`)
"""
import hashlib
import json
import pathlib
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
import hmac

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "crates/filament-pair/vectors/channel_v2.json"
VERSION = 2

LABEL = b"tunlion-channel-kex-v1"
KEM_NAME = b"ML-KEM-768"
INFO_OFFERER = b"tunlion-channel-kex-v1 offerer to answerer"
INFO_ANSWERER = b"tunlion-channel-kex-v1 answerer to offerer"
# Reserved (channel.rs module comment), not yet derived by the code.
INFO_WIREGUARD_PSK = b"tunlion-channel-kex-v1 wireguard-psk"
MAGIC = b"TLKX"
EK_LEN, CT_LEN = 1184, 1088


def transcript(fp_o, fp_a, ek, ct):
    h = hashlib.sha256()
    for field in (LABEL, KEM_NAME, fp_o.encode(), fp_a.encode(), ek, ct):
        h.update(struct.pack(">I", len(field)))
        h.update(field)
    return h.digest()


def hkdf(salt, ikm, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(prk)


def seal(key, counter, kind, body):
    nonce = b"\0" * 4 + struct.pack(">Q", counter)
    return struct.pack(">Q", counter) + ChaCha20Poly1305(key).encrypt(nonce, bytes([kind]) + body, None)


def main():
    v = json.loads(VECTORS.read_text())
    offer, answer = bytes.fromhex(v["offer"]), bytes.fromhex(v["answer"])
    failures = []

    def check(label, ok):
        print(f"  {label}: {'OK' if ok else 'FAIL'}")
        if not ok:
            failures.append(label)

    check("offer frame", offer[:6] == MAGIC + bytes([VERSION, 1]) and len(offer) == 6 + EK_LEN)
    check("answer frame", answer[:6] == MAGIC + bytes([VERSION, 2]) and len(answer) == 6 + CT_LEN)
    ek, ct = offer[6:], answer[6:]
    binding = transcript(v["fp_offerer"], v["fp_answerer"], ek, ct)
    check("binding", binding.hex() == v["binding"])
    ss = bytes.fromhex(v["shared_secret"])
    o2a = hkdf(binding, ss, INFO_OFFERER)
    a2o = hkdf(binding, ss, INFO_ANSWERER)
    control = v["control"].encode()
    frame = bytes.fromhex(v["frame"])
    for side, key in (("offerer", o2a), ("answerer", a2o)):
        want = [seal(key, 0, 0, control).hex(), seal(key, 1, 1, frame).hex()]
        check(f"{side} sealed messages", want == v[f"{side}_sealed"])
    check(
        "link identity",
        v["link_identity_offerer"] == f"{v['fp_offerer']} KEX {binding.hex().upper()}",
    )
    check("reserved labels are distinct", len({INFO_OFFERER, INFO_ANSWERER, INFO_WIREGUARD_PSK}) == 3)
    # A check must be able to fail: one flipped bit of the shared secret.
    wrong = hkdf(binding, bytes([ss[0] ^ 1]) + ss[1:], INFO_OFFERER)
    check("mutation: a different secret seals differently", seal(wrong, 0, 0, control).hex() != v["offerer_sealed"][0])
    if failures:
        print(f"FAIL: {failures}")
        return 1
    print("channel key exchange vectors: all checks pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
