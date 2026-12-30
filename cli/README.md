# tunlion CLI

The terminal end of [Tunlion](https://tunlion.autumated.com): P2P file
transfer that works anywhere, where **a browser is a first-class peer**. Send from a headless
server straight to a phone with nothing installed on it, or between two
terminals, or terminal → browser → terminal. Same signaling, same WebRTC
wire protocol, same one-time codes as the web app.

```
# the croc-style flow, except the other end can be a browser
tunlion send video.mp4 --code
#   code: clever-lynx-63
# other machine:
tunlion receive clever-lynx-63
# or: open tunlion.autumated.com on any phone and claim the code there

# same network? no code needed: auto-discovery
tunlion receive -y --dir ~/Drops       # this terminal
tunlion send report.pdf                # any device on the same network

# directories tar on the fly; stdin works
tunlion send ./photos --code
tar c logs | tunlion send - --name logs.tar --code

# self-hosters
tunlion send x.bin --server https://your-instance.example
```

## Fleet devices and permissions

Use the [fleet usage and security guide](../docs/fleet.md) for enrollment,
automatic sibling connections, grants and removal. `add --for device` enrolls
one of your devices; ordinary pairing and `--for person` do not make the peer a
fleet member. Siblings get inbox transfer by default, not shell. Withdrawing an
owner grant does not terminate an already-open session; cutting off the device
and propagating its revocation is a different operation.

## CLI-specific transfer features

- **Resume across process restarts.** Receivers keep `<name>.part` +
  `<name>.part.meta`; a re-offer of the same file (name + size) continues
  from the bytes on disk. Browsers lose the file handle on reload: the CLI
  has a real filesystem, so it doesn't.
- **Headless.** `tunlion receive -y --dir` on a server is a drop target for
  any browser or CLI that can reach the signaling server.

## What it shares with the web app

- One-time pairing codes (burn on first claim, atomic, additive).
- Route transparency: prints `route: local | direct | relayed` from the
  selected ICE candidate pair, same taxonomy as the peer-tile badges.
- TURN fallback via the same `/api/config` ephemeral credentials.

## Install

```
# Linux / macOS: verifies checksums, installs to ~/.local/bin, no sudo
curl -fsSL https://tunlion.autumated.com/install | sh

# Windows
winget install Abdk4Moura.Tunlion

# Homebrew / npm
brew install abdk4moura/tap/tunlion
npm i -g tunlion
```

Already installed? `tunlion update` fetches and checksum-verifies the latest
release and swaps itself atomically. Shell completions: `tunlion completions
<bash|zsh|fish>` (the installer wires them up automatically). Releases carry
SHA256SUMS + GitHub build provenance attestations; the Linux binary is fully
static.

What the binary talks to: your peers; the signaling server you point it at
(`tunlion set server`) and the TURN relays it hands out; the STUN servers in
your list (`tunlion set stun`, Google's `stun.l.google.com` by default; setup
asks, and `tunlion set stun none` turns STUN off, leaving the relay for
connections without a direct path); GitHub, only when you run `tunlion
update`; and, when you name a mesh (`tunlion set mesh-name`), your system's
DNS resolvers, plus Cloudflare (1.1.1.1) and Quad9 (9.9.9.9) if those drop
the query, to check the name is not a real top-level domain. Connection
diagnostics (timings and failure reasons, no names or contents) are sent to
the signaling server only if you opt in (`tunlion set telemetry on`; setup
asks, default no).

## Build from source

```
cargo build --release                                          # -> target/release/tunlion
cargo build --release --target x86_64-unknown-linux-musl   # fully static (rustls-only tree)
```

For repeated functional experiments against a real binary, use the measurement
profile and a persistent target directory dedicated to the current worktree:

```
CARGO_TARGET_DIR=/root/.cargo-target-measure/<worktree-id> \
  cargo build --profile measure --features test-hooks -j2
```

The target directory is part of the mechanism. Keep it while its branch or PR is
active: a swept or newly allocated directory turns the warm build back into a
cold build. Never share one measurement target between active worktrees, and
record the source commit and binary SHA256 before a run whose output will be
cited. Merged and abandoned targets are sweepable. The live-target ceiling and
sweep procedure are in [`../docs/feedback-loop.md`](../docs/feedback-loop.md).

**Do not quote timing, throughput, resource-use, binary-size, or other
optimization-sensitive claims from the `measure` profile.** It uses
`opt-level=1` without LTO, so it measures a different binary. Use it to iterate
on functional and causal behavior, then repeat every performance or timing
claim with the release profile.

Every binary identifies its profile in `tunlion --version`, including
`profile=release`. Timing gates must carry that profile beside a number or fail
as unclassified. The profile removes warm compile waiting; it does not make cold
builds cheap or make a weak experiment trustworthy. The rule is: qualify the
question, then pay 7 seconds instead of 5 minutes to answer it.

Releasing (maintainer): `git tag cli-vX.Y.Z && git push origin cli-vX.Y.Z` -
CI builds the matrix, checksums, attests, and publishes; then
`packaging/release-followup.sh cli-vX.Y.Z --pr` refreshes the Homebrew tap and
opens the winget PR.

## Architecture notes

`net.rs` exposes a `Transport` trait (control JSON + sid-framed binary);
`DataChannelTransport` (webrtc-rs) is implementation #1. The transfer logic
in `main.rs` never touches WebRTC types: a QUIC transport for CLI↔CLI bulk
speed slots in behind the same trait without touching transfer logic.

Chunks are capped at 60 KiB payload + 4-byte stream-id header to stay under
SCTP's 65535-byte default max message size (webrtc-rs enforces it strictly).

Protocol reference: `../CONTRACT.md` and `../docs/resilience.md`.

## Failure modes & tests

Every known failure mode is tracked with a status in
[`../docs/cli-resilience.md`](../docs/cli-resilience.md); the standing test
suite is `tests/gates.sh` (13 checks: code pairing + burn, kill-mid-transfer
resume chaos, corruption guard, both browser directions via Playwright,
`--to` selection, consent, throughput floor, TURN relay via coturn).
Resilience now matches the browser: establishment watchdog, disconnect grace +
ICE restart, reconnect attempts with fresh TURN credentials, uid supersede, a
120 s rejoin window with partials parked on disk, and content-hash-guarded
resume (`head` of first 256 KiB in every offer).

Remaining by design: persistent device identity (pairing layer), QUIC bulk
transport, PAKE: roadmap items, tracked in the ledger.

```
cd tests && npm i playwright          # once; chromium fetched on first run
./gates.sh                            # gates 0-9
./gates.sh --with-relay               # + gate 10 (needs docker)
```
