# Security Policy

## Trust model

Tunlion is designed so that you do not have to trust the signaling server or relay with your keys or data:

- **Client-held keys:** Device identity keys and pairing secrets are generated and stored locally on your devices. No central coordinator holds your keys or issues fleet-wide trust.
- **Blind signaling (PAKE v2):** Pairing uses SPAKE2 (`spake2` 0.4.0, shared between the Rust CLI and browser WebAssembly). The creator mints the secret words locally; only the numeric routing nameplate is sent to the signaling server. The signaling server cannot compute the shared session key or man-in-the-middle a pairing. The worst a malicious signaling server can do is refuse to introduce peers (denial of service).
- **End-to-end encrypted data plane:** File transfers, shell sessions, port forwards, and mounts travel end-to-end encrypted over WebRTC DataChannels (DTLS) in the browser or direct QUIC between terminals.
- **Encrypted relay fallback:** When NAT traversal fails and traffic routes through a TURN relay (`RELAY` badge), the relay forwards encrypted packets it cannot read. The UI marks relayed connections visibly so you always know when a middleman is on the wire.

## Short-code guessing bound

Spoken pairing codes have the form `<adjective>-<animal>-<nameplate>` (for example `clever-lynx-63`). Only the numeric `nameplate` is sent to the signaling server; the `<adjective>-<animal>` words stay client-side as the SPAKE2 password.

Exact bounds in the current implementation (`frontend/src/lib/words.js`, `pake/src/words.rs`, `backend/signaling.py`, `backend/ratelimit.py`):

- **PAKE password space:** `256` adjectives x `256` animals = `65,536` combinations (`16 bits`).
- **Nameplate space:** `3` to `5` digits (`_NAMEPLATE_RE = ^[0-9]{3,5}$`; `900` values for 3-digit nameplates, `9,000` values for 4-digit browser-created nameplates).
- **One guess per code (burn-on-claim):** `pair-claim` atomically deletes the nameplate on first claim (`GETDEL` in Redis). An attacker who claims an active nameplate gets **1 online PAKE guess** (`1 in 65,536` chance of matching the words) before the code is consumed and invalidated.
- **Code lifetime:** Unclaimed codes expire after `PAIR_TTL = 600` seconds (10 minutes).
- **Claim rate limit:** `CLAIM_LIMIT = 5` `pair-claim` attempts per `60` seconds per connection (`sid`) and per client IP (`IPv4` address or `IPv6 /64` prefix). `pair-create` is limited to `20` per `60` seconds (`4 * CLAIM_LIMIT`).
- **v2 enforcement:** Legacy non-PAKE pairing is rejected by the server with `update-required`.

## Supported versions

| Component | Supported | Notes |
|---|---|---|
| CLI (`cli-v0.9.4` / `0.9.x`) | Yes | Latest tagged release on GitHub Releases |
| Browser app (`tunlion.autumated.com`) | Yes | Served from `main` |
| Earlier `0.8.x` / `filament-cli` releases | No | Upgrade to `0.9.4` |

## Reporting a vulnerability

Please report security issues privately rather than opening a public GitHub issue:

- **Contact:** `agboolabdulkabir@gmail.com` (please use email for security vulnerabilities rather than public GitHub issues)
- **What to include:** affected component (CLI, browser client, signaling server, or deploy config), reproduction steps or proof of concept, and impact.
- **Process:** We aim to acknowledge reports within 72 hours, confirm severity and a fix plan, and coordinate disclosure once a patched release is available.
