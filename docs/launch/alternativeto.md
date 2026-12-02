# AlternativeTo listing

**Name:** `Tunlion`
**URL:** `https://tunlion.autumated.com`
**Category:** Remote Access / File Sharing / Mesh Networking
**License:** Open Source (MIT), `https://github.com/Abdk4Moura/tunlion`
**Platforms:** Web (any browser), Linux, macOS, Windows

**Short description (tagline):**
Give anyone access to your machine by saying a code. Browser peer, no account, expiring grants, no central keys.

**Full description:**
Tunlion connects your devices peer to peer without a central coordinator holding your keys. Pair two machines, or a machine and a browser, by saying a one-time spoken code. The receiving side needs only a browser and no account.

Shipped today:
- Browser peer over WebRTC: send files or open a live shell into a paired machine with nothing installed.
- Native CLI for Linux, macOS, and Windows over direct QUIC: remote shell, port forwarding, port exposure, and folder mounts without inbound firewall ports.
- Scoped, expiring access (`--expires`) and instant device revocation.
- Route visibility on every peer (`LAN`, `P2P`, or encrypted `RELAY`).
- Self-hostable end to end with Docker Compose (Flask signaling, optional Redis, coturn).

Honest limits: both devices must stay online during a session or transfer, and browser transfer resume requires keeping the sender tab open.

**Mark as alternative to:**
Tailscale, magic-wormhole, croc, ngrok, PairDrop, LocalSend, Headscale

**Features to tick:**
No registration, Peer-to-peer, End-to-end encrypted, Self-hostable, Open source, Cross-platform, Web-based, Command line, Resumable transfers
