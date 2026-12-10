# Tunlion Code Map

This guide maps the top-level directories, workspace crates, and common entry points so you can jump straight to the code you need.

## Workspace crates (`cli/` and `crates/*`)

The root `Cargo.toml` defines a single workspace covering `cli` and all crates under `crates/`:

| Path | Role |
|---|---|
| `cli/` | `tunlion-cli` binary: CLI parsing, daemon lifecycle, interactive commands (`send`, `shell`, `expose`, `forward`, `mount`, `add`, `join`, `up`, `status`), and `cli/tests/*-gates.sh` integration suites. |
| `crates/tunlion-core` | High-level embeddable library API (`Core`) used by desktop, Android, and E2E helpers (`receive-code`, `send-code`, `join-invitation`). |
| `crates/filament-peerloop` | Daemon event loop, peer connection state machine, link management, file transfer/shell/exec dispatch, and L3 gate integration. |
| `crates/filament-transport` | QUIC / WebRTC / LAN / relay transport plumbing, warm links, and NAT traversal. |
| `crates/filament-pair` | Pairing state machine and SPAKE2 key agreement between peers. |
| `crates/filament-signal` | Client-side signaling protocol and WebSocket/HTTP interaction with the introduction server. |
| `crates/filament-proto` | Wire protocol frame definitions and message codecs. |
| `crates/filament-overlay` | Overlay addressing and virtual network interface helpers. |
| `crates/filament-cap` | Capability grants, expiry, revocation, and delegation ceilings. |
| `crates/filament-fleet` | Fleet roster, peer records, and automesh coordination. |
| `crates/filament-id` | Device identities, keypairs, and recovery words. |
| `crates/filament-transfer` | Chunked file transfer, integrity hashing, and resume logic. |
| `crates/tunlion-access` | Network access filter engine, packet filtering, and policy enforcement. |
| `crates/tunlion-lan` | LAN discovery beacons, mDNS/local sweep, and LAN pairing records. |
| `crates/tunlion-objects` | Signed CBOR object model, chains, store, and gossip sync. |
| `crates/tunlion-owner-proof` | Owner identity proofs, phrase derivation, and WebAuthn helpers. |
| `crates/tunlion-client` | Client calls to the running daemon over its local control socket. |
| `crates/secret-write` | Safe atomic writes for private keys and secret material. |

## Top-level directories

| Directory | What lives here |
|---|---|
| `frontend/` | Browser web app (`React` + `Vite`), static pages (`frontend/public/about.html`, `demos.html`, `faq.html`), and browser networking (`frontend/src/lib/`). Excluded from the root Cargo workspace: `pake/` builds the browser WASM PAKE module into `frontend/src/pake/`. |
| `desktop/` | Desktop app (`Tauri` + `Slint` UI, system tray, popover, packaging). Has its own `desktop/Cargo.toml` excluded from the root workspace. |
| `android/` | Android app (`Gradle` / Kotlin) wrapping `tunlion-core` via JNI/FFI bindings. |
| `backend/` | AGPLv3 Flask + Socket.IO introduction/signaling server (`app.py`, `signaling.py`, `ratelimit.py`, `tests/`). |
| `edge/` | AGPLv3 edge signaling worker (`edge/signal/`). |
| `deploy/` | AGPLv3 self-hosting setup (`docker-compose.yml`, `api.Dockerfile`, `coturn/`, monitoring, and scale scripts). |
| `proofs/` | Executable Python state-machine models and test vectors (`establishment_model.py`, `access_model.py`, `link_manager_model.py`, `object_vectors.py`, etc.). |
| `scripts/` | Installers (`install.sh`, `install.ps1`), CI change classifiers (`ci_changes.py`, `ci_impact.py`, `check_ci_paths.py`, `check_artifact_registry.py`), and demo recording scripts (`scripts/demo/`). |
| `pake/` | Shared SPAKE2 pairing core compiled to native rlib and WebAssembly (`frontend/src/pake/`). |

## Entry points for common changes

- **Add or change a CLI flag or command:** `cli/src/` (command handlers) and `cli/tests/*-gates.sh` (gate tests).
- **Change browser UI, `/demos`, `/about`, or `/faq`:** `frontend/src/ui/Tunlion.jsx`, `frontend/src/App.jsx`, or `frontend/public/*.html`; unit tests in `frontend/test/` and `frontend/src/lib/__tests__/`.
- **Change pairing words or SPAKE2 handshake:** `pake/` (Rust/WASM) and `frontend/src/lib/words.js` + `crates/filament-pair/`.
- **Change signaling rate limits or room events:** `backend/signaling.py`, `backend/ratelimit.py`, and `CONTRACT.md` (requires the one-time server CLA).
- **Change access filter rules or capability grants:** `crates/tunlion-access/`, `crates/filament-cap/`, and `proofs/access_model.py`.
- **Change CI workflow triggers or test sharding:** `.github/workflows/`, `scripts/ci_changes.py`, `scripts/ci_impact.py`, and `scripts/check_ci_paths.py`.
