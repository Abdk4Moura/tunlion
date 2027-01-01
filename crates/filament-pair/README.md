# filament-pair

Password-authenticated device pairing (PAKE, SPAKE2 over Ed25519) from a short
human-readable code. Two devices that both type the same few words derive the same
32-byte shared secret; a network attacker who does not know the code learns
nothing, and cannot silently substitute their own transport identity.

This is the pairing core (L1) of
[tunlion](https://github.com/Abdk4Moura/tunlion) — the same implementation runs
native and in the browser (wasm32).

## What's inside

- **A pairing `Session`**: symmetric SPAKE2 (both peers may initiate; both must
  pass the identical password and identity) combined with an ML-KEM-768
  exchange. Each side sends its 33-byte element and an encapsulation key; the
  side whose element sorts higher encapsulates and sends the ciphertext. The
  session key is HKDF-SHA256 over `K_spake2 || ss_mlkem`, salted with a hash of
  the transcript (both elements, the encapsulation key, the ciphertext). It is a
  combiner, not a post-quantum PAKE.
- **Key confirmation**: `confirm_mac(k, dir, fp_lo, fp_hi, caps, scope)` folds the
  **sorted transport fingerprints**, the **agreed capability set** and the scope
  into the confirmation MAC under the session key.
- **Secret derivation**: `secret_from_k(k)` HKDFs the session key to the 32-byte
  pinned secret (agreed, never transmitted).
- **Word lists**: the `words` module for rendering/parsing the human code.

Production randomness is `OsRng` (getrandom / `crypto.getRandomValues`).

## Status

Pre-1.0; API may change between minor versions. Security-reviewed, not independently
audited. See `docs/protocol/pake-pairing.md` in the tunlion repo for the protocol.

## License

MIT
