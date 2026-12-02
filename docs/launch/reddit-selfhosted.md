# r/selfhosted draft (flair: Release)

**Title:**
`Tunlion: self-hostable P2P mesh access and file drop to any browser, by spoken code, no central keys`

**Body:**

I have been building Tunlion and running it on my own machines, and the whole stack self-hosts, so I am sharing it here.

The idea is simple: give someone (or another device of yours) access to a machine by saying a one-time code. They only need a browser, not an account. You can send files, open a live shell, forward a port, or mount a folder without opening inbound ports or trusting a central coordinator with your keys.

What is shipped today:

- **Browser as a peer (WebRTC):** open the web app on any phone or laptop, enter a spoken code like `clever-lynx-63`, and send files or open a terminal shell with nothing installed on the browser side.
- **Native CLI (QUIC + L3 overlay):** `tunlion shell`, `tunlion expose`, `tunlion forward`, and `tunlion mount` on Linux, macOS, and Windows, plus `tunlion up --install` for an always-on service.
- **Expiring guest access:** `tunlion add guest --allow transfer,shell --expires 10m` scopes access and ends it automatically; revoking a device closes its open sessions across your mesh.
- **Route transparency:** every peer shows whether bytes are going `LAN`, `P2P`, or `RELAY` through your TURN server.
- **Self-hosting:** one Docker Compose stack (Flask-SocketIO signaling, optional Redis, coturn for TURN fallback, optional cloudflared). Point the CLI and web app at your own instance with one setting.

Compared to Tailscale / Headscale: Tunlion has no central coordinator that holds trust or ACLs; pairing uses PAKE so the signaling server cannot MITM the exchange. Tailscale is far more mature for large corporate fleets; Tunlion is aimed at account-free pairing, browser access, and temporary grants.

Honest limits: both ends must be online (nothing is stored on a server), browser resume needs the sender tab to stay open, and iOS Safari backgrounding is still a rough edge. Passkey-backed fleet rules and in-band access requests are in the works, not shipped yet.

Live instance (free, no signup): https://tunlion.autumated.com
Code and self-host guide (MIT): https://github.com/Abdk4Moura/tunlion
