# Show HN outline (owner writes by hand)

HN asks for human-written launch text. Do not paste AI-generated prose. Use this outline and fact sheet to write the post in your own voice.

## Title options

1. **Demo-led (recommended for first Show HN):**
   `Show HN: tunlion - say a code, get a shell on your machine from any browser`
2. **Milestone-led (hold for 1.0 or Hub release):**
   `Show HN: tunlion - an open-source mesh VPN with no coordinator to trust`

## URL

`https://tunlion.autumated.com`

## Key points to cover in your own words

1. **One-line demo (free, no signup):**
   Run `tunlion add` on a Linux/macOS/Windows box, say the spoken code (e.g. `clever-lynx-63`), open `tunlion.autumated.com` in any browser, and get a live shell or file transfer with no account.
2. **Why I built it (first principles):**
   Started as a P2P file tool, then asked what Tailscale looks like without a coordination server you have to trust. The signaling server runs a PAKE ritual so it cannot MITM the pairing or hold your keys.
3. **What works today:**
   - Browser as a peer: WebRTC files + live WebTerminal shell.
   - CLI mesh over direct QUIC: `tunlion shell`, `tunlion expose`, `tunlion forward`, `tunlion mount`.
   - Scoped, expiring guest grants (`--expires`) and immediate revocation.
   - Route visibility (`LAN`, `P2P`, `RELAY`) so you always know when a TURN relay is on the wire.
4. **Familiar comparisons:**
   - Like `magic-wormhole` / `croc` for the spoken-code PAKE ritual, except the other end can be a browser and the pairing persists.
   - Unlike Tailscale, there is no central coordinator holding keys or ACLs (though Tailscale is far ahead on corporate fleet features).
   - Unlike ngrok / Cloudflare Tunnel, it shares to a person with a code, not to the public internet.
5. **Honest limits:**
   - Both ends must be online (no server storage).
   - Browser transfer resume needs the sender tab open; iOS Safari backgrounding is still rough.
   - Adoption is early. The passkey-backed fleet rules and access-request redesign are in progress, not shipped yet.
   - Short spoken codes have a real guessing bound against an active server; state it plainly.
6. **Business model (be explicit):**
   - Free P2P core + capped free hosted relay + self-hostable stack (Flask + Redis + coturn).
   - Paid Hub plan (always-on hosted node, higher relay bandwidth, inbox) to fund the infrastructure.

## Posting notes

- Best window: Tue to Thu, 8 to 10am US Eastern.
- Stay free for 3+ hours after posting to reply as the author.
- First comment: link the ECQV post and the WebRTC failure-modes post (`https://abdk4moura.github.io/...`).
