#!/usr/bin/env python3
"""Golden vectors for a browser device key proving itself on a link.

A browser holds an Ed25519 device key (WebCrypto, non-extractable, kept in
IndexedDB). It carries it as a self-certificate (userPub == devicePub): that
names the key, and grants nothing; access comes only from the engine, from a
Pair and the Grants made under it. On every link the daemon challenges it, and
it answers with a `0x03` (link-bound) possession proof: the possession message
of `filament_id::possession_msg`, whose binding value is

    link_binding = SHA-256("filament-identity-link-binding-v1\\0"
                           || u32be len(lo) || lo || u32be len(hi) || hi || nonce)

over the link's two DTLS fingerprints (uppercased, sorted) and the verifier's
nonce. The Rust side (`filament_id::link_binding`,
`recv::identity::link_possession_message`) and the browser
(`frontend/src/lib/deviceKey.js`) must both reproduce these bytes exactly.

Usage:
    python3 proofs/browser_key_vectors.py           # write the JSON
    python3 proofs/browser_key_vectors.py --check   # fail on drift
"""

import hashlib
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "browser_key_vectors.json")
CERT_SIGN_DOMAIN = b"filament/identity-device-cert/v1"
POSSESSION_TAG = b"filament-identity-possession-v1"
LINK_LABEL = b"filament-identity-link-binding-v1\0"
SCOPE_USER = 0x00


def lp(b):
    return struct.pack("<I", len(b)) + b


def key(seed_byte):
    sk = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk, pub


def cert_canonical(device_pub, user_pub, expires, issued):
    return CERT_SIGN_DOMAIN + device_pub + user_pub + struct.pack("<Q", expires) + struct.pack("<Q", issued)


def link_binding(fp_a, fp_b, nonce):
    a, b = fp_a.strip().upper(), fp_b.strip().upper()
    lo, hi = (a, b) if a <= b else (b, a)
    h = hashlib.sha256(LINK_LABEL)
    for s in (lo, hi):
        h.update(struct.pack(">I", len(s.encode())) + s.encode())
    h.update(nonce)
    return h.digest()


def possession(binding, value, cert_hash, sender, receiver):
    caps = hashlib.sha256(b"transfer").digest()
    return (lp(POSSESSION_TAG) + lp(bytes([binding])) + lp(value) + lp(bytes([SCOPE_USER])) + lp(caps)
            + lp(cert_hash) + lp(sender) + lp(receiver))


def build():
    sk, pub = key(0x42)
    _, receiver = key(0x07)
    issued, expires = 1_790_000_000, 4_102_444_800   # 2100: the vector never expires under a test
    canon = cert_canonical(pub, pub, expires, issued)
    cert = {"devicePub": pub.hex(), "userPub": pub.hex(), "expires": expires, "issued": issued,
            "sig": sk.sign(canon).hex()}
    nonce = bytes(range(32))
    # the form both ends bind: the SDP value, algorithm prefix included
    fp_daemon = "SHA-256 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
    fp_browser = "SHA-256 10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE"
    binding = link_binding(fp_browser.lower(), fp_daemon, nonce)
    msg = possession(0x03, binding, hashlib.sha256(canon).digest(), pub, receiver)
    pkcs8 = sk.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    return {
        "about": "proofs/browser_key_vectors.py",
        "seed": "42" * 32,
        "pkcs8": pkcs8.hex(),
        "device_pub": pub.hex(),
        "cert": cert,
        "cert_canonical": canon.hex(),
        "receiver_device_pub": receiver.hex(),
        "nonce": nonce.hex(),
        "fp_daemon": fp_daemon,
        "fp_browser": fp_browser,
        "link_binding": binding.hex(),
        "possession_message": msg.hex(),
        "possession_sig": sk.sign(msg).hex(),
    }


def main(argv):
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in argv:
        if not os.path.exists(OUT) or open(OUT, encoding="utf-8").read() != text:
            print("browser key vectors: proofs/browser_key_vectors.json is stale; regenerate")
            return 1
        print("browser key vectors: match")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print("browser key vectors: wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
