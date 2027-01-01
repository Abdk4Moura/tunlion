# Tunlion

> Tunlion grew out of an earlier project called filament. It is a separate tool now, with its own config, service, and command names, so the two can be installed side by side.

**Your own private network, like Tailscale, but with no account and no company in the middle.** And the easiest way to let someone else in: they open a browser, you say a code, and access ends by itself.

- **Guests need nothing installed and no account:** a browser and a spoken one-time code are enough.
- **Access ends on its own:** grants carry an expiry, and you can revoke any device. Freezing a lost device is coming (see below).
- **Keys for AI agents and CI:** `tunlion add --for runner` gives a short-lived box its own scoped, expiring key instead of your SSH key.
- **No account, self-hostable, MIT-licensed clients.**

**Live:** [tunlion.autumated.com](https://tunlion.autumated.com)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/Abdk4Moura/tunlion?quickstart=1)

## 15-second demo

On your machine:

```sh
tunlion add --allow shell --expires 10m
# prints a one-time spoken code, e.g. clever-lynx-63
```

On any phone or laptop browser:

1. Open [tunlion.autumated.com](https://tunlion.autumated.com) (no signup, nothing to install).
2. Enter the code `clever-lynx-63`.
3. Accept the shared scope and use the live shell, peer to peer. When the 10-minute timer ends, access closes.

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
| **npm** (Node) | `npm i -g tunlion` |

Homebrew and npm install `tl` too. Homebrew reports a link conflict and leaves
an existing `tl` in its bin directory in place; npm writes both shims into its
global prefix and can replace an existing `tl` there. Only the curl/PowerShell
installers check your `PATH` and leave a pre-existing `tl` untouched. winget
exposes only `tunlion`: winget can carry several portable aliases, but a
`.cmd` cannot be a portable nested file, so `tl` comes from the Windows release
ZIP or PowerShell installer instead.

### Debian, Ubuntu, Fedora, RHEL: signed apt and rpm repositories

The repositories and every package in them are signed with the key in
[`packaging/repo/tunlion-archive-key.asc`](packaging/repo/tunlion-archive-key.asc),
fingerprint `D40A 2872 FF46 8DE5 3BD2  3530 9572 FB8F 8039 15D0`. After
downloading it, `gpg --show-keys /etc/apt/keyrings/tunlion.asc` prints the
fingerprint to compare.

Debian and Ubuntu (apt; the key goes in its own keyring, no `apt-key`):

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/tunlion.asc \
  https://raw.githubusercontent.com/Abdk4Moura/tunlion/main/packaging/repo/tunlion-archive-key.asc
sudo tee /etc/apt/sources.list.d/tunlion.sources >/dev/null <<'EOF'
Types: deb
URIs: https://pkg.tunlion.autumated.com/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/tunlion.asc
EOF
sudo apt update && sudo apt install tunlion
```

Fedora, RHEL, Rocky, Alma (dnf; package and repository signatures both checked):

```sh
sudo tee /etc/yum.repos.d/tunlion.repo >/dev/null <<'EOF'
[tunlion]
name=Tunlion CLI (stable)
baseurl=https://pkg.tunlion.autumated.com/rpm/stable
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=1h
gpgkey=https://raw.githubusercontent.com/Abdk4Moura/tunlion/main/packaging/repo/tunlion-archive-key.asc
EOF
sudo dnf install tunlion
```

Builds from main are in the `edge` suite: `Suites: edge` for apt, or
`baseurl=https://pkg.tunlion.autumated.com/rpm/edge` for dnf. These packages
install only `tunlion`, not `tl`. Upgrade with your package manager (`tunlion
update` prints the command and leaves the file alone).

Prebuilt binaries for each CLI release (`tunlion-x86_64-unknown-linux-musl.tar.gz`, `tunlion-aarch64-apple-darwin.tar.gz`, `tunlion-x86_64-apple-darwin.tar.gz`, `tunlion-x86_64-pc-windows-msvc.zip`) are published on [GitHub Releases](https://github.com/Abdk4Moura/tunlion/releases) with `SHA256SUMS` and build-provenance attestations. `tunlion update` self-updates a direct install and defers to your package manager when it manages the binary.

## Common commands

```sh
# Pair and grant scoped, expiring access
tunlion add --name phone
tunlion add guest --allow shell --expires 10m

# Reach your paired machines (no inbound ports)
tunlion shell my-box                # interactive shell (or: tunlion my-box)
tunlion reach my-box                # check route (LAN, P2P, or RELAY)
tunlion expose 5432                 # publish a local port on the mesh
tunlion forward my-box:5432         # forward a remote port locally
tunlion mount my-box /srv/data ./data

# Transfer files directly
tunlion send video.mp4 --code       # speak the code aloud
tunlion receive clever-lynx-63      # or open the browser app

# Reach a home network, or use a device as an exit node (one grant, from any device)
tunlion grant phone                           # pick "Use studio's network ..." or "Use studio as exit node"
tunlion grant phone route:192.168.1.0/24 --on studio

# Run as an always-on background service
tunlion up --install
tunlion restart                    # after replacing the binary: same mode, new pid and version

# Guided local tour (nothing leaves your machine)
tunlion demo
```

Routes and exit nodes, with the rules that guard them, are in the [CLI guide](cli/README.md#reach-a-home-network).

Every command that matters to a script supports `--json` and documented exit codes (`tunlion --help`). Install the bundled agent skill with `tunlion skill install`.

## What is shipped and what is coming

**Shipped today:**
- **Spoken-code PAKE pairing:** the signaling server only introduces peers and cannot man-in-the-middle the exchange or hold your keys.
- **Direct QUIC and WebRTC links with relay fallback:** route badges (`LAN`, `P2P`, `RELAY`) show how bytes actually travel.
- **Files, SSH/shell, port forwarding, and folder mounts:** CLI to CLI over direct QUIC and L3 subnet/exit routes, plus browser WebRTC file transfer and a live WebTerminal shell.
- **Scoped, expiring grants and revocation:** `--expires` on pairing grants and fleet-wide revocation.
- **Desktop app:** Tauri window, native tray, and Slint popover with actionable notifications.
- **Self-hostable stack:** Flask-SocketIO signaling, optional Redis, and coturn in [deploy/](deploy/README.md).

**Coming (in progress):**
- **Two-layer access with passkey owner proof:** keep device-layer access frictionless while requiring passkeys or security keys for fleet-wide owner actions such as freezing a lost device.
- **Mesh-backed join keys:** short (~35 character) enrollment keys with no central server.
- **Groups, fleet posture, and access requests:** per-group rules, a stateful inbound network filter, and one-tap temporary access requests.
- **Native desktop window:** unified desktop UI for devices, rules, and requests.

**Honest limits:**
- Both ends must be online during a transfer or shell session (nothing is stored on a server).
- Browser transfer resume requires keeping the sender tab open.
- iOS Safari backgrounding remains a constrained environment.
- Adoption is early and the access redesign above is still being built.

## How it works

```
browser ── REST /api/* ─────────► Flask ── serves React build (dist/)
   │       Socket.IO /socket.io ► signaling relay (blind pipe; never sees content)
   └────── WebRTC DataChannel ──► other browser / CLI (files + WebTerminal)

CLI ─────► direct QUIC ─────────► other CLI (files + shell + ports + L3 overlay)
```

The signaling relay only introduces peers; all traffic is end-to-end encrypted (DTLS in the browser, QUIC between terminals). Self-host everything with `docker compose` using [deploy/README.md](deploy/README.md). Check live hosted signaling and relay status at [status.tunlion.autumated.com](https://status.tunlion.autumated.com).

### Checked, not only tested

The two parts that are easiest to get subtly wrong have a reference model, run in CI on every push ([proof.yml](.github/workflows/proof.yml)):

- **Access rules.** Every allow or deny comes from one engine, `tunlion-access`. [proofs/access_model.py](proofs/access_model.py) is the reference: seeded random scenarios and an exhaustive adversarial search check its invariants, and the Rust engine replays its decisions and reasons from [proofs/access_vectors.json](proofs/access_vectors.json).
- **Link establishment.** [proofs/establishment_model.py](proofs/establishment_model.py) explores the entire reachable state space of the connection protocol for two and three peers, with and without network faults: no invalid state, no deadlock, and it heals to connected once faults stop. See [proofs/README.md](proofs/README.md).

## Layout

```
backend/        Flask app (REST + SPA serving + Socket.IO signaling)
frontend/       React app (Vite); src/lib/ is the networking layer
cli/            Rust CLI (direct QUIC transport + L3 overlay)
pake/           shared SPAKE2 pairing core (native rlib + wasm)
deploy/         docker compose: api + redis + coturn + cloudflared
scripts/        install.sh + install.ps1
CONTRACT.md     shared REST + event + hook specification
docs/           user, protocol, design, security, contributing and operations docs
```

## Run it yourself

```bash
# Backend (:5000)
cd backend && pip install -r requirements.txt && python app.py

# Frontend (:5173)
cd frontend && npm install && npm run dev
```

## Documentation

- [CLI guide](cli/README.md): every command, routes and exit nodes, temporary access.
- [Fleet](docs/user/fleet.md) and [environment variables](docs/user/env-vars.md).
- [Self-hosting](deploy/README.md) and the [desktop app](desktop/README.md).
- [Protocol contract](CONTRACT.md) and the [protocol specs](docs/protocol/).
- [Design documents](docs/design/) and [security reviews](docs/security/); [proofs](proofs/README.md) for the model checks CI runs.
- [Contributing](CONTRIBUTING.md), [code map](docs/contributing/code-map.md), [dev loop](docs/contributing/dev-loop.md), [testing](docs/contributing/testing/).
- [Privacy](PRIVACY.md), [security policy](SECURITY.md), [changelog](CHANGELOG.md).

The full index is [docs/README.md](docs/README.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for quick-start steps, how to run tests for only the crate or area you changed, DCO/CLA rules, and where to ask questions ([GitHub Discussions](https://github.com/Abdk4Moura/tunlion/discussions)). See [docs/contributing/code-map.md](docs/contributing/code-map.md) for a map of crates, directories, and entry points.

To work on the code, open the repo in GitHub Codespaces (badge above) or in a VS Code dev container: the Rust toolchain, mold, Node 22 and Python come preinstalled and the CLI's dependencies are prebuilt. See [docs/contributing/devcontainer.md](docs/contributing/devcontainer.md).

**How this is built:** The project owner designs the architecture, threat model, and specifications; code is written with AI agents under the owner's review, and the formal models (`proofs/`), unit tests, and two-machine integration gates (`cli/tests/`) are public in this repository.

## Privacy

There are no accounts. [PRIVACY.md](PRIVACY.md) says what the signaling server and relays see, what is kept and for how long, and how to run your own servers.

## License

- **MIT License** ([LICENSE](LICENSE)): CLI (`cli/`), shared Rust crates (`crates/`, `pake/`), browser UI (`frontend/`), desktop app (`desktop/`), Android bindings (`android/`), and install/packaging scripts.
- **GNU Affero General Public License v3.0 (AGPLv3)**: server components (`backend/LICENSE`, `deploy/LICENSE`, `edge/LICENSE`, and any future `hub/` server components). Every version of the server components is released under AGPLv3, and the AGPLv3 version will remain available. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md) for contributor terms.
