# Tunlion launch pack (outline and drafts)

Positioning line:
"Give anyone access to your machine by saying a code. They need a browser, not an account. Access expires when you say. No company in the middle holds the keys."

Every section below follows the section 5 patterns from the launch research:
- one demo you can state in a line;
- free to try with no signup;
- a familiar comparison;
- honesty about limits.

Note on HN: Hacker News asks for human-written launch text. The Show HN and launch-essay sections below are outlines and factual notes for the owner to write by hand, not paste-ready copy.

---

## 1. Show HN (owner writes by hand from this outline)

**Headline options:**
- Primary (demo-led):
  `Show HN: tunlion - say a code, get a shell on your machine from any browser`
- Secondary (hold for a later milestone such as 1.0 or Hub):
  `Show HN: tunlion - an open-source mesh VPN with no coordinator to trust`

**URL:** `https://tunlion.autumated.com`

**Outline for the Show HN text:**
1. **One-line demo:** Run `tunlion add` on a machine, say the spoken code (like `clever-lynx-63`), open `tunlion.autumated.com` in any phone or laptop browser, and get a file drop or live shell into that machine with no account and no client install on the browser side.
2. **Backstory (first principles):** Started as a P2P file tool, then asked what Tailscale looks like if you remove the *dependence* on a trusted coordination server. The signaling server only performs the PAKE introduction; it cannot MITM the link or hold your keys.
3. **What is different today:**
   - **Browser as a peer:** WebRTC data channel for files and a live WebTerminal shell, with zero signup.
   - **Expiring guest access:** `tunlion add guest --allow transfer,shell --expires 10m` scopes what someone can do and when it ends. Revoking a device cuts its sessions across your mesh.
   - **Route transparency:** Every peer shows whether bytes went `LAN`, `P2P`, or `RELAY` (encrypted TURN fallback).
   - **CLI mesh:** `tunlion shell`, `tunlion expose`, `tunlion forward`, `tunlion mount` over direct QUIC between terminals.
4. **Familiar comparisons (honest):**
   - **vs magic-wormhole / croc:** Same PAKE spoken-code idea, except the other end can be a browser with nothing installed, and the link persists into a device mesh.
   - **vs Tailscale:** No account and no central coordinator holding keys or ACLs. Tailscale is far more mature for full-fleet corporate VPNs; tunlion is for account-free pairing and scoped, expiring access.
   - **vs ngrok / Cloudflare Tunnel:** For sharing access to a *person* (code + browser), not exposing a public URL to the whole internet.
5. **Honest limits:**
   - Both ends must be online (no central storage).
   - Browser resume requires the sender tab to stay open.
   - iOS Safari backgrounding is still a hard environment.
   - Early adoption; access-redesign features (passkey-backed fleet rules, in-band access requests, mesh bridges) are still in progress and not shipped yet.
   - State the PAKE guessing bound on short codes honestly.
6. **How it makes money (HN asks for this):**
   - Free P2P core (CLI, browser client, pairing, shell, files, self-hosting).
   - Free hosted signaling + rate-limited/capped relay fallback.
   - Paid Hub plan (always-on hosted node, higher relay bandwidth, inbox, and later custom public names) plus self-hostable everything.
7. **Install / Try:**
   - Browser: `https://tunlion.autumated.com`
   - Linux/macOS: `curl -fsSL https://tunlion.autumated.com/install | sh`
   - Windows: `irm https://tunlion.autumated.com/install.ps1 | iex`
   - Package managers: `npm i -g tunlion`, `brew install abdk4moura/tap/tunlion`, `cargo install --locked tunlion`
   - Repo (MIT): `https://github.com/Abdk4Moura/tunlion`

**First comment (links to technical writing):**
- Link the launch essay and the ECQV / WebRTC failure modes posts (once the "filament is now tunlion" note is live on each).

---

## 2. r/selfhosted

**Title:**
`Tunlion: self-hostable P2P mesh access and file drop to any browser, by spoken code, no central keys`

**Flair:** Release (or Self-Hosted Alternative)

**Body:**
See [reddit-selfhosted.md](reddit-selfhosted.md).

---

## 3. AlternativeTo

See [alternativeto.md](alternativeto.md).

---

## 4. awesome-selfhosted

See [awesome-selfhosted.md](awesome-selfhosted.md).

---

## 5. Posting rules and cadence

- Do not post HN and r/selfhosted on the same week if you want separate feedback cycles, or coordinate them only when the day-one checklist is completely green.
- Never post anything in the owner's name automatically. All drafts above are for the owner to review, edit in his own voice, and submit manually.
- Stay available for 3+ hours after posting HN to answer comments directly.
