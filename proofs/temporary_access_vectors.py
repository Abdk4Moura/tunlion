#!/usr/bin/env python3
"""Golden vectors for temporary access redeemed by code, from either end.

A host makes a code with `tunlion add --allow shell --expires 10m` (or the
picker's "Temporary access"). The guest, a CLI (`tunlion join`) or a browser,
must reproduce these bytes exactly, all of them serde_json's compact encoding:

    binding        {"offer_id","revision","offer_digest","host_peer"}, the
                   value echoed in every pake-msg / pake-confirm as
                   `access_binding`, with purpose "temporary-access-v1" and
                   the sender's `access_role`
    offer_digest   SHA-256(["tunlion/temporary-offer/v1", offer_id, revision,
                   host_peer, spec, lifetime, claim_expires_at])
    caps           ["temporary-access-v1:" + hex SHA-256(binding)]
    confirm canon  caps_canon + "|roles:" + [host_fp, recipient_fp]
    session value  SHA-256("tunlion/temporary-session/v1\\0" || pinned secret),
                   the pinned secret being HKDF(K), which both the CLI and the
                   browser's PAKE session expose after confirmation
    possession     ["tunlion/temporary-possession/v1", binding, session,
                   role, sender, receiver], signed by the sender's device key
    review         "tunlion/access-review/v1\\0" + snapshot, signed by the host
    acceptance     "tunlion/access-accept/v1\\0" + [id, revision, peer,
                   host_peer, name, relationship, spec, lifetime,
                   claim_expires_at], signed by the guest

Rust replays them in `send::ceremony` tests; the web app in
`frontend/src/net/app/__tests__/temporaryAccess.test.mjs`.

Usage:
    python3 proofs/temporary_access_vectors.py           # write the JSON
    python3 proofs/temporary_access_vectors.py --check   # fail on drift
"""

import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "temporary_access_vectors.json")


def canon(value):
    """serde_json::to_vec: compact, fields in declaration order, no escaping of non-ASCII."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).digest()


def key(seed_byte):
    sk = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)
    return sk, sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def build():
    host_sk, host = key(0x11)
    guest_sk, guest = key(0x22)
    now = 1_790_000_000
    lifetime = {"ExpiresAt": now + 600}        # --expires 10m
    claim_expires_at = now + 600               # min(now + 600, the expiry)
    spec = {"folders": [], "services": [], "shell": True, "device_network": False, "shell_as_root": False}
    offer_id = "ab" * 32
    digest = sha(canon(["tunlion/temporary-offer/v1", offer_id, 1, list(host), spec, lifetime, claim_expires_at]))
    binding = {"offer_id": offer_id, "revision": 1, "offer_digest": list(digest), "host_peer": list(host)}
    caps = "temporary-access-v1:" + sha(canon(binding)).hex()
    host_fp = "SHA-256 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
    guest_fp = "SHA-256 10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE"
    confirm_canon = caps + "|roles:" + canon([host_fp, guest_fp]).decode()
    secret = bytes(range(0x40, 0x60))
    other_secret = bytes(range(0x60, 0x80))
    session = sha(b"tunlion/temporary-session/v1\0" + secret)
    guest_possession = canon(["tunlion/temporary-possession/v1", binding, list(session), "recipient", list(guest), list(host)])
    host_possession = canon(["tunlion/temporary-possession/v1", binding, list(session), "host", list(host), list(guest)])
    other_session = sha(b"tunlion/temporary-session/v1\0" + other_secret)
    other_possession = canon(["tunlion/temporary-possession/v1", binding, list(other_session), "recipient", list(guest), list(host)])
    snapshot = {
        "id": offer_id, "revision": 1, "peer": list(guest), "host_peer": list(host), "name": "guest",
        "relationship": "Temporary", "spec": spec, "lifetime": lifetime, "claim_expires_at": claim_expires_at,
        "state": "Offered", "accepted_revision": None,
    }
    review = b"tunlion/access-review/v1\0" + canon(snapshot)
    acceptance = b"tunlion/access-accept/v1\0" + canon(
        [offer_id, 1, list(guest), list(host), "guest", "Temporary", spec, lifetime, claim_expires_at])
    return {
        "about": "proofs/temporary_access_vectors.py",
        "now": now,
        "host_seed": "11" * 32,
        "host_pub": host.hex(),
        "guest_seed": "22" * 32,
        "guest_pub": guest.hex(),
        "spec": spec,
        "lifetime": lifetime,
        "claim_expires_at": claim_expires_at,
        "offer_digest": digest.hex(),
        "binding": binding,
        "binding_json": canon(binding).decode(),
        "caps": caps,
        "host_fp": host_fp,
        "guest_fp": guest_fp,
        "confirm_canon": confirm_canon,
        "secret": secret.hex(),
        "session_value": session.hex(),
        "guest_possession": guest_possession.hex(),
        "guest_possession_sig": guest_sk.sign(guest_possession).hex(),
        "host_possession": host_possession.hex(),
        "host_possession_sig": host_sk.sign(host_possession).hex(),
        "other_secret": other_secret.hex(),
        "other_session_possession_sig": guest_sk.sign(other_possession).hex(),
        "snapshot": snapshot,
        "review": review.hex(),
        "review_sig": host_sk.sign(review).hex(),
        "acceptance": acceptance.hex(),
        "acceptance_sig": guest_sk.sign(acceptance).hex(),
    }


def main(argv):
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in argv:
        if not os.path.exists(OUT) or open(OUT, encoding="utf-8").read() != text:
            print("temporary access vectors: proofs/temporary_access_vectors.json is stale; regenerate")
            return 1
        print("temporary access vectors: match")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print("temporary access vectors: wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
