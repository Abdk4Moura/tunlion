# Tunlion

> Tunlion grew out of an earlier project called filament. It is a separate tool now, with its own config, service, and command names, so the two can be installed side by side.

**Temporary access to your machine from any browser.** A guest joins in one step with a spoken code, access ends by itself and can be frozen, and no outside company can lock you out or hold your keys.

Reachability, introductions, and expiring access, for `ssh` and everything else.

**Live:** [tunlion.autumated.com](https://tunlion.autumated.com) | **Demos:** [tunlion.autumated.com/demos](https://tunlion.autumated.com/demos)

## 15-second demo

On your machine:

```sh
tunlion add --for device --name guest --allow transfer,shell --via code
# prints a one-time spoken code, e.g. clever-lynx-630
# grant temporary shell access:
tunlion grant guest shell --for 10m
```

On any phone or laptop browser:

1. Open [tunlion.autumated.com](https://tunlion.autumated.com) (nothing to install).
2. Enter the code `clever-lynx-630`.
3. Open a live shell or send files directly peer to peer. When the 10-minute timer ends, access closes.

## For homelabs and self-hosters

- **Reach your lab without port forwarding:** connects machines behind NAT and CGNAT with no public IP.
- **No dependence on a third-party coordination service:** no outside company outages or account lockouts; the signaling and TURN relay stack self-hosts in Docker Compose.
- **A shell or files from any device's browser:** reach a machine from a family member's device, a TV, or a borrowed work laptop.
- **Temporary access for a friend:** grant access that expires automatically (`--for` / `--expires`), and revoke or freeze a device at any time.

## Tunlion and plain SSH

Tunlion does not replace OpenSSH. `tunlion shell --ssh <peer>` runs your real `ssh` over the encrypted data channel via `ProxyCommand` (reusing your keys, `known_hosts`, and `~/.ssh/config`).

| Need | Plain SSH | Tunlion |
|---|---|---|
| Behind NAT / CGNAT, no public IP | Needs port forwarding or a jump host | Direct P2P with encrypted TURN fallback |
| First introduction | Copy public keys / `authorized_keys` | Spoken one-time PAKE code |
| Guest without an SSH client | Must install a client | Browser tab as a full peer |
| Temporary access | Manual key cleanup | Expiring grants (`--for`, `--expires`) and revocation |
| Access policy | Per-host `sshd_config` + keys | One rule set across devices |

## Install

Runs on Linux (`x86_64`), macOS (Apple Silicon and Intel), and Windows (`x86_64`), or use it with nothing installed in a browser.

```sh
# Linux / macOS
curl -fsSL https://tunlion.autumated.com/install | sh

# Windows (PowerShell)
irm https://tunlion.autumated.com/install.ps1 | iex
```

Or via a package manager:

| Manager | Command |
|---|---|
| **Homebrew** (macOS / Linux) | `brew install abdk4moura/tap/tunlion` |
| **Cargo** (crates.io, builds from source) | `cargo install --locked tunlion` |
| **npm** (Node) | `npm i -g tunlion` |

Homebrew and npm install `tl` too. Homebrew reports a link conflict and leaves
an existing `tl` in its bin directory in place; npm writes both shims into its
global prefix and can replace an existing `tl` there. Only the curl/PowerShell
installers check your `PATH` and leave a pre-existing `tl` untouched. Cargo and
winget expose only `tunlion`: winget can carry several portable aliases, but a
`.cmd` cannot be a portable nested file, so `tl` comes from the Windows release
ZIP or PowerShell installer instead.

Prebuilt binaries for `cli-v0.9.4` (`tunlion-x86_64-unknown-linux-musl.tar.gz`, `tunlion-aarch64-apple-darwin.tar.gz`, `tunlion-x86_64-apple-darwin.tar.gz`, `tunlion-x86_64-pc-windows-msvc.zip`) are published on [GitHub Releases](https://github.com/Abdk4Moura/tunlion/releases/tag/cli-v0.9.4) with `SHA256SUMS` and build-provenance attestations. `tunlion update` self-updates a direct install and defers to your package manager when it manages the binary.

## Common commands

```sh
# Pair and grant scoped, expiring access
tunlion add --name phone
tunlion add --for runner --allow transfer,shell --expires 10m --out runner.key
tunlion grant phone shell --for 1h

# Reach your paired machines (no inbound ports)
tunlion shell my-box                # interactive native PTY
tunlion shell --ssh my-box          # real OpenSSH over the data channel
tunlion reach my-box                # check route (LAN, P2P, or RELAY)
tunlion expose 5432                 # publish a local port on the mesh
tunlion forward my-box:5432         # forward a remote port locally
tunlion mount my-box /srv/data ./data

# Transfer files directly
tunlion send video.mp4 --code       # speak the code aloud
tunlion receive clever-lynx-630     # or open the browser app

# Run as an always-on background service
tunlion up --install

# Guided local tour (nothing leaves your machine)
tunlion demo
```

Every command that matters to a script supports `--json` and documented exit codes (`tunlion --help`). Install the bundled agent skill with `tunlion skill install`.

## What is shipped, maturity, and what is coming

**Shipped today:**
- **Spoken-code PAKE pairing:** the signaling server only introduces peers and cannot man-in-the-middle the exchange or hold your keys.
- **Direct QUIC and WebRTC links with relay fallback:** route badges (`LAN`, `P2P`, `RELAY`) show how bytes actually travel.
- **Files, SSH (`tunlion shell --ssh`), native PTY, port forwarding, and folder mounts:** CLI to CLI over direct QUIC and L3 subnet/exit routes, plus browser WebRTC file transfer and a live WebTerminal shell.
- **Scoped, expiring grants and revocation:** `--expires` / `--for` on grants and invitations, plus fleet-wide revocation.
- **Desktop app:** Tauri window, native tray, and Slint popover with actionable notifications.
- **Self-hostable stack:** Flask-SocketIO signaling, optional Redis, and coturn in [deploy/](deploy/README.md).

**Coming (in progress):**
- **Two-layer access with passkey owner proof:** keep device-layer access frictionless while requiring passkeys or security keys for fleet-wide owner actions and instant freeze.
- **Mesh-backed auth keys:** short (~35 character) enrollment keys with no central server.
- **Groups, fleet posture, and access requests:** per-group rules, a stateful inbound network filter, and one-tap temporary access requests.
- **Native desktop window:** unified desktop UI for devices, rules, and requests.

**Honest maturity and limits:**
- The browser shell and transport are new code. See [docs/design-access.md](docs/design-access.md) for the access design and [proofs/](proofs/) for the model-checked reference proofs; an independent security audit is planned.
- Both ends must be online during a transfer or shell session (nothing is stored on a server).
- Browser transfer resume requires keeping the sender tab open.
- iOS Safari backgrounding remains a constrained environment.

## How this is built

Tunlion is designed and specified by a solo author; implementation code is written with AI coding agents under the author's review. The access rules and connection establishment are backed by public Python reference models and exhaustive state checks in [proofs/](proofs/), unit and Playwright browser gates in CI, and automated two-machine tests.

## How it works

```
browser ── REST /api/* ─────────► Flask ── serves React build (dist/)
   │       Socket.IO /socket.io ► signaling relay (blind pipe; never sees content)
   └────── WebRTC DataChannel ──► other browser / CLI (files + WebTerminal)

CLI ─────► direct QUIC ─────────► other CLI (files + shell + ssh + ports + L3 overlay)
```

The signaling relay only introduces peers; all traffic is end-to-end encrypted (DTLS in the browser, QUIC between terminals). Self-host everything with `docker compose` using [deploy/README.md](deploy/README.md).

## Layout

```
backend/        Flask app (REST + SPA serving + Socket.IO signaling)
frontend/       React app (Vite); src/lib/ is the networking layer
cli/            Rust CLI (direct QUIC transport + L3 overlay)
pake/           shared SPAKE2 pairing core (native rlib + wasm)
deploy/         docker compose: api + redis + coturn + cloudflared
scripts/        install.sh + install.ps1
proofs/         model-checked reference models
CONTRACT.md     shared REST + event + hook specification
```

## Run it yourself

```bash
# Backend (:5000)
cd backend && pip install -r requirements.txt && python app.py

# Frontend (:5173)
cd frontend && npm install && npm run dev
```

License: MIT ([LICENSE](LICENSE)).
