# Tunlion contract

The one document that pins how the pieces talk. The backend, the frontend
networking layer, the CLI, and any UI all depend on this and nothing else.

```
              one origin (Flask, :5000 prod / Vite :5173 dev)
   browser ──────────── REST /api/* ─────────────► Flask
      │                 Socket.IO /socket.io ─────► signaling relay
      │
      └────────── WebRTC DataChannel (P2P) ───────► other browser
                  (files travel here; server never sees file bytes)
```

## REST (Flask → browser)

| Method | Path                | Returns |
|--------|---------------------|---------|
| GET    | `/api/config`       | `{ signaling: "socketio"\|"firebase", iceServers: RTCIceServer[], firebase: object\|null, chunkSize: number }` |
| GET    | `/api/room`         | `{ room: string }` — stable default room derived from caller IP |
| GET    | `/api/health`       | `{ ok: true }`, process liveness only (never consults Redis) |
| GET    | `/health`           | readiness for monitors: 200 `{ ok: true, redis: "up"\|"not-configured" }`, 503 `{ ok: false, redis: "down" }` when the configured Redis does not answer a PING. An explicit route, never the SPA fallback |
| GET    | `/` and `/rooms/:id`| the SPA (`index.html`) |

## Signaling events (browser ↔ Flask, Socket.IO)

A dumb relay. It tracks room membership and forwards opaque WebRTC payloads.
Firebase mode mirrors these exact events client-side via Firestore.

Two servers implement this section: the Flask relay (`backend/signaling.py`)
and its Cloudflare Durable Object port (`edge/signal`, the failover duplicate,
see `docs/cf-signaling.md`). `backend/conformance` runs one wire-level suite
against both; a change here lands in both, with a conformance test.

**client → server**
- `join`   `{ room, name }`
- `signal` `{ to, data }`  — relay `data` to peer whose id == `to`
- `leave`  `{}`
- `subscribe` `{ channels: [sha256hex] }` — C12: raise known-device presence
  channels. A channel id is `sha256("filament-pair:" + secret)` — the server
  never sees a secret, only meeting points. Re-send on every reconnect (a
  fresh sid loses its subscriptions). Implemented by the CLI AND the browser
  (`lib/devices.js`): acknowledgement is mutual by construction — presence
  only lights up when both holders raise the same channel.
- `sync` `{ v:1, room, name, uid, channels: [sha256hex] }` — C30: the
  convergent session's ONE idempotent emit, carrying the client's full
  desired session state. The server ensures membership (join flow only if
  the room changed), unions subscriptions, refreshes the lease, and replies
  with its digest `{ v:1, ok, room, channels, lease }` BOTH as the socket.io
  ack and as a `synced` event (the Rust client consumes events only). The
  old events above remain the fast path; clients re-sync whenever desired ≠
  confirmed or confirmed is stale (30 s) — no single emit is load-bearing.
  Phase 2: the digest also carries `peers` (welcome-shaped roster of the
  caller's room, excluding self, sorted by sid, capped 32; only on ok:true)
  — clients reconcile it so missed peer-joined/left self-correct.

  **This reconciliation carries a TRANSPORT-RECOVERY obligation it was not
  designed for. Read this before changing its cadence or its adopt path.**

  The *designed* transport fallback is `expired_direct` → `establish()`. That
  path buys exactly ONE fallible, unretried attempt: `establish()` performs a
  `fetch_config` network round trip, and on failure `main.rs` logs it and the
  loop moves on. `expired_direct` has already reaped the pending, so the
  trigger is consumed and no successor exists. What actually recovers the
  transfer at that point is roster re-adoption — a mechanism added to fix a
  *signaling* defect (a client discarding this digest roster), never tuned,
  measured or documented as transport recovery.

  Two ways to break transport recovery without touching transport code:
  tune the sync interval for signaling reasons and you silently change
  transport-recovery latency; optimise the adopt path to skip redundant work
  and you can delete transport recovery outright. Neither change would have
  any reason to look at the transport layer.

  So: changes here must be evaluated against **I-GAP** (*no live path, and no
  armed successor*) in `proofs/transport_upgrade_model.py`, not only against
  signaling correctness. That model scores the current design clean in 4 of 8
  environments, and all four of the broken ones are precisely the ones where
  this reconciliation is unavailable.

  Note that re-adoption is gated on the link being ABSENT, so it cannot fire
  for a peer whose link was never dropped, and it cannot fire at all for a
  peer known only via `channel` unless the digest's `channel_peers` reaches
  the adopt path. Both gaps are load-bearing, not incidental.
- DataChannel control `{ type:"state", v:1, transfers:{id:bytes}, trusted,
  away }` — C30 phase 3, sent every ~10 s per open link by both ends.
  Receivers correct divergence: re-offer (resume) a "complete" transfer the
  peer holds short; re-prove once on trusted:false; clear away-marks on any
  state ping (frozen peers can't ping). Additive — unknown types ignored.

**server → client**
- `welcome`     `{ id, peers: [{ id, name }] }` — your id + who's already here.
  `id` is mandatory. The Flask relay always emits the Socket.IO sid at
  `backend/signaling.py:391`, and the Firebase adapter always emits its local
  id at `frontend/src/lib/signaling.js:161`; there is no supported welcome
  variant without it. Rust's `as_str().map(...)` handling in
  `cli/src/l2.rs:1247` and the browser's destructuring in
  `frontend/src/lib/useTunlion.js:586` are defensive tolerance for malformed
  input, not protocol permission to omit the field. Implementations must send
  the id and clients may treat a welcome without one as malformed.
- `peer-joined` `{ id, name }`
- `peer-left`   `{ id }`
- `signal`      `{ from, data }`
- `known-peer`  `{ id, name, uid, channel }` — C12: a fellow subscriber of
  `channel` is online (sent to BOTH sides, regardless of rooms). Signals to
  that sid relay normally — links form room-lessly.
- `known-peer-left` `{ id, channel }`

Convention: the **newer** peer always initiates the WebRTC offer.

### Rooms / discovery (REST)
- `GET /api/room` → `{ room, network: "ipv4"|"ipv6"|"raw", scope: "auto" }` —
  the **auto** room: everyone on the same network lands here automatically
  ("people near you"). IPv6 is grouped by /64 prefix, IPv4 by public address.
- `GET /api/room/code` → `{ code, room, scope: "code" }` — a short human code to
  pair **across** networks (different WiFi / mobile data).

## UI contract — `useTunlion()`

The UI imports `useTunlion()` and renders from its return value. It must not
touch the socket, Firestore, or RTCPeerConnection directly.

```ts
{
  me: { id: string, name: string, color: string } | null,
  deviceName: string,                // this browser's name, available before welcome
  superseded: string | null,         // a newer tab/load owns this device; show + offer reload
  connected: boolean,
  signalingKind: "socketio" | "firebase" | null,

  // room / discovery
  roomId: string | null,
  roomUrl: string | null,            // share this to pair
  roomScope: "auto" | "code" | "link" | "pair" | null,  // how you got into this room
  roomCode: string | null,           // the 6-char code when scope === "code"
  network: "ipv4" | "ipv6" | "raw" | null,     // how the auto room was grouped

  peers: Array<{
    id: string,
    name: string,
    color: string,                   // stable hsl() per peer
    status: "connecting" | "ready" | "failed" | "away",  // away = declared brb (C21)
    route: "local" | "direct" | "relayed" | null,  // PATH the data takes (Part A)
    uid: string | null,              // stable per-tab identity (survives reconnects)
  }>,

  transfers: Array<{
    id: string,
    peerId: string,
    peerName: string,
    direction: "send" | "receive",
    name: string,                    // file name
    size: number,                    // bytes
    mime: string,
    progress: number,                // 0..1
    status: "offered" | "transferring" | "paused" | "complete" | "declined" | "failed",
    url?: string,                    // present on completed RECEIVES → download
  }>,

  // optional native LAN-discovery helper (Part C); available:false when absent
  localHelper: { available: boolean, peers: Array<{ id, name, addr }> },

  // actions
  sendFiles(peerId: string, files: FileList | File[]): void,
  acceptTransfer(transferId: string): void,   // receiver accepts an "offered"
  declineTransfer(transferId: string): void,
  saveTransfer(transferId: string): void,     // download a completed receive
  clearTransfer(transferId: string): void,    // dismiss from the list
  pairWithCode(code: string): void,           // claim a ONE-TIME code (burned on use)
  generateCode(keyword?: string): Promise<string>, // mint a speakable one-time code
  useAutoRoom(): Promise<void>,               // back to the "people near you" room
  renameSelf(name: string): string,           // relabel THIS device; same uid/pairing
}
```

### State rules the UI should honor
- A peer is only a valid send target when `status === "ready"`.
- A `receive` transfer starts as `offered` → show **accept / decline**.
- After accept it goes `transferring` (watch `progress`) → `complete`.
- A completed `receive` exposes `url` → show **save**.
- A `send` transfer is `offered` until the peer accepts, then `transferring` → `complete`, or `declined`.
- `paused` = the link dropped mid-transfer but it CAN resume (the sender still
  holds the file / the receiver still holds the partial bytes). It resumes
  automatically on re-pair — show a frozen progress bar + "resumes on
  reconnect"; allow **clear** to abandon it.

### Signaling additions for resume
- `join` carries a `uid` (stable per-tab id) and a `gen` (fresh per page load);
  `welcome` peers and `peer-joined` include the uid. Transfer control messages:
  `file-offer` may carry `resume: true`; `file-accept` carries `offset` (bytes
  already received).

### Generation-safe reload (web)
- Every page load mints a new `gen`. Sessions are keyed by a server-minted
  opaque `token`; uid/name are display attributes only. `join`/`sync` carry
  `{uid, gen, token}`. A tokenless join creates a NEW session and returns its
  token (`welcome`/sync ack, never a roster). A valid token reattaches that
  session and may replace its previous sid; an unknown/expired token becomes a
  new independent session. A uid alone is never authority and can neither
  evict nor close another session.
- A token-bearing `gen` different from that token's current generation
  supersedes its old sid and retires the old generation. A late `sync` from a
  retired generation is refused (`{ok:false, superseded:true}`). Retired
  generations are one global 24h TTL set with a hard total cap; oldest are
  evicted first, never refusing a valid current owner. Token records have a cardinality cap: expired/closed records are evicted
  first, and if all are live a new tokenless session is refused with a clear
  capacity error (never superseding a live sid). One sliding 24h TTL covers
  sid/gen/token together (one Redis hash/Lua).
- A client that sends neither `token` nor `gen` (the CLI daemon) gets a session
  on its first claim, and later claims on the SAME socket continue that
  session instead of minting a new one each time. A new socket is a new
  session.
- Claims are rate-limited per socket and per client IP
  (`FIL_SESSION_CLAIM_LIMIT`, 600/min). A `sync` that only refreshes a session
  the same socket already holds (same token, same `gen`, same room) is charged
  to the socket only, so the per-IP budget bounds new sessions, takeovers and
  generation bumps, not the number of devices behind one address. Over budget,
  the claim is refused with `session-superseded {reason: "rate-limited"}`.
- `pagehide` closes local PeerConnections synchronously, stops link/session/
  pairing/config timers, and `sendBeacon`s `{token, gen}` to
  `POST /api/session/close`. The endpoint requires the token, honors the
  configured origin allowlist, is rate-limited, and only drops that token's
  current generation. `pageshow` revalidates/reconnects; a BFCache restore (or
  any pagehide/pageshow return) rotates to a fresh generation first.
- A rename is an in-place `sync` on the same token. The relay updates that sid
  and emits `peer-updated {id,name,uid}`; open tabs relabel via `storage`. A
  superseded tab stays suspended across `pageshow`/BFCache/storage events; only
  an explicit full reload may take over.
- The token is a bearer in localStorage: no per-session rotation/revocation,
  expires 24h after the last successful claim; a live tab refreshes it on sync.
- Names are human labels, not identities: duplicates are allowed; ownership
  and pairing are keyed by the token/uid (and pairing secrets), not the name.

### Part A — `peer.route` (the privacy/trust signal)
Once a peer connects, `route` tells you the **physical path** ICE chose:
- `"local"` — host↔host, straight across the LAN; **bytes never hit the internet**.
- `"direct"` — peer-to-peer over the internet (NAT-traversed, no relay).
- `"relayed"` — falling back through a TURN relay.
Surface it on the peer tile (e.g. a small badge: `⟶ local` / `⟶ direct` / `⟶ relayed`).

### Declared absences — `brb` / `back` (C21)
Control messages over the DataChannel (additive; unknown types are ignored):
- `{ type: "brb", ttl: 120 }` — "I'm stepping away; hold the line for ttl
  seconds." The browser broadcasts it on `visibilitychange → hidden` (a
  mobile file picker hides the whole tab). Receivers extend their disconnect
  grace / rejoin window to the declared ttl (capped 300 s) and suppress
  failure-path messaging.
- `{ type: "back" }` — absence over; any other traffic implies it too.
Waits become *informed*: longer when promised, shorter (45 s default) when a
peer vanishes without a word.

### Known devices — `pair-keep` / `pair-proof` (C12/C20)
Control messages over the DataChannel; the browser implements both sides
(`lib/devices.js`), mirroring the CLI byte-for-byte:
- `{ type: "pair-keep", secret }` — "remember me." Sent by a `--remember`
  sender after connect. The receiver persists `{name, secret}` (browser:
  localStorage `filament-known-devices`) and immediately `subscribe`s the
  derived channel — from then on either side coming online finds the other
  through `known-peer`, no rooms, no codes. Acknowledgement is MUTUAL:
  a stored-but-unreciprocated secret does nothing (one-sided waving was the
  iPad↔CLI reconnect failure observed live 2026-06-07).
- `{ type: "pair-proof", mac }` — trust, asserted per link.
  `mac = HMAC-SHA256(secret, "filament-proof2:{proverUid}|{loUid}|{hiUid}|{loFp}|{hiFp}")`
  where uids and the two DTLS `a=fingerprint:` values (trimmed, uppercased)
  are sorted lexicographically. Binding to fingerprints means a channel
  MITM'd by anyone — including the signaling server — fails verification.
  Both sides prove; each verifies against every stored secret. Cross-impl
  parity is pinned by test vectors (cli `proof_matches_browser`, gate 16).
- `{ type: "pair-keep-ack", ok }` — C27: the HUMAN's answer to pair-keep.
  Remembering is a trust grant, so the browser asks (consent banner) instead
  of auto-storing; the CLI answers from its `--remember` flag. On `ok:false`
  the offering sender DISCARDS its stored half ("declined to be remembered")
  — a kept-but-unreciprocated secret is exactly the one-sided dead weight
  C12 cured. Silence (old clients) keeps legacy sender-stores behavior.
- `{ type: "pair-proof-ack", ok }` — C27: the verifier's verdict on a proof.
  `ok:false` means "never met you" — the prover drops its expectation for
  that link and tells the user to re-pair, instead of forever claiming an
  acquaintance the other side has no memory of.

#### The `tunlion pair` ceremony
A dedicated pairing-only flow (`tunlion pair [code] [--name X]`) that runs the
`pair-keep`/`pair-keep-ack` exchange and exits — no file moves. One side mints a
one-time code (the **creator**); the other **claims** it. On connect exactly one
fresh 64-hex secret crosses the link, by a single rule layered on the line-50
WebRTC convention:
- the **creator** sends `{type:"pair-keep", secret}` the moment the peer is
  ready — it is always the one that hands the secret over;
- the **claimer** waits **3 s** and only then hands over ITS secret as a
  fallback, because browsers (and legacy peers) never initiate the keep. So a
  CLI↔CLI pair settles on the creator's secret; a browser-creator pair settles
  on the claimer's after the 3 s window.
Consent is mutual per C27: the browser asks (banner); a running `tunlion pair`
IS consent and acks `{type:"pair-keep-ack", ok:true}` automatically. On `ok`
both sides store `{name, secret}` (CLI: `devices.json`; browser: localStorage
`filament-known-devices`) and subscribe the derived channel — "mutually
remembered". `--name` sets the local petname (a local alias; the secret is the
identity).

#### Storing a received secret never re-keys an existing device
A secret that arrives over the wire (`pair-keep`, `pair-intro`) is stored as
a NEW record. If its proposed name is taken, the name is suffixed (`laptop-2`);
a secret that some record already holds is refused. The device store refuses
any write that would replace an existing record's secret (or pin a different
certificate to it) unless the write carries an explicit owner decision: the
owner-run `tunlion add` ceremony, joining under an owner-signed invitation,
or the same key re-enrolling. A name is presentation; grants follow the
record, so re-keying a record in place would hand its grants to whoever sent
the secret.

- `pair-keep` is honoured only from the peer whose code ceremony (SPAKE2)
  confirmed in this receive, on the link that ceremony covers (see
  "One code, one link" below), and only with `--remember`.
- `pair-intro` is honoured only from a link that resolved to one of our
  records by pair-proof (`verified_name`), and only if that record was paired
  directly: a record created by `pair-intro` carries `introducedBy` and may not
  vouch in turn.
- The interactive `tunlion up` console no longer pairs in-session (it ran a v1
  code and handed a secret over a DataChannel the signaling server could MITM);
  it points at `tunlion add <device>` / `tunlion join <code>`.

### Link channel binding (`l3-nonce`, `fleet-hello`, `l3-announce`)
`fleet-hello` and `l3-announce` sign `DOMAIN || addr || seq || cb`, where `cb`
is the link's channel binding:

- **direct QUIC**: the RFC-5705 TLS exporter (unchanged).
- **WebRTC DataChannel** (no exporter): each side sends a fresh 32-byte
  `{type:"l3-nonce", nonce}`; the signer uses the PEER's nonce, the verifier its
  OWN, and on both sides
  `cb = SHA-256("filament/dtls-link-binding/v1\0" || len32(fp_lo) || fp_lo || len32(fp_hi) || fp_hi || nonce)`
  where `fp_lo`/`fp_hi` are the two DTLS `a=fingerprint:` values (trimmed,
  uppercased, sorted), exactly the pair `pair-proof` binds. A party in two
  WebRTC sessions sees a different fingerprint pair on each leg, so it cannot
  relay one sibling's challenge and response to be admitted as that sibling;
  the nonce keeps the binding fresh across reconnects of the same pair. Until
  both fingerprints are known no binding exists and nothing is signed or
  verified (never a fallback to the bare nonce).
- **same-host `local-tcp`** (no DTLS): the bare nonce, as before.

Challenge lifecycle (no exporter):

- **Epoch.** A challenge belongs to the installed link's (generation, source).
  When a different transport is installed for the same peer id, the verifier
  retires its nonce and mints a fresh one, and the signer drops the peer's nonce
  it held for the previous transport. A `ChannelReady` from a transport that is
  not the installed one changes neither.
- **Retry.** While the peer is unverified on the installed link, the verifier
  re-sends the SAME nonce on a bounded backoff (2, 4, 8, 16 s; four retries).
  A peer answers every `l3-nonce` with a `fleet-hello` signed over that nonce.
- **Retired nonces.** A retired nonce stays acceptable for VERIFYING only, for
  10 s, at most two per peer, and only combined with the CURRENT link's
  fingerprint pair. It is never used to sign.
- **Signing.** Every outgoing `fleet-hello` and `l3-announce` is signed over the
  peer's challenge for the installed transport; with none held, nothing is
  signed.
- **Reflected challenges.** A received `l3-nonce` equal to a nonce this side
  issued (current or retired; a daemon checks every link, a one-shot its own) is refused: it is not stored and
  nothing is signed over it. The refusal is logged with the stable reason
  `reflected-challenge`.
- **Own key.** A verified `fleet-hello` or `l3-announce` whose device key is
  this device's own key is refused before admission or routing, reason
  `own-device-key` (`announce-own-device-key` on the step line for an
  announce). Carried on the paths listed here: the daemon's `fleet-hello`
  arm, the daemon's `l3-announce` arm, the daemon's replay of an announce held
  until `ChannelReady`, the one-shot `FleetSession` hello verdict, and the
  fleet dialer used by `exec` and l2 (`verify_fleet_identity`). A CLI test
  pins every `verify_hello` call and every `Announce::from_json` parse in the
  workspace members' sources (its roots come from the root `Cargo.toml`), each
  production one with its own-key refusal; the peerloop source-order tests pin
  the announce replay at `ChannelReady`. Blind spots: a site that verifies an
  already-parsed announce (`.verify(&cb)`) without either call, and source
  outside a member's scanned root.
  - The comparison uses the local overlay key (`overlay_pubkey()`). When that
    key is unavailable the refusal is inert: in the daemon only when built with
    `fleet` and without `mesh` (no shipped build; the peerloop feature graph
    does not itself make `fleet` imply `mesh`, the CLI default and
    tunlion-core's `fleet` enable both). The one-shot send and the fleet dialer
    read the key once at the start and fail with exit 9 (`no_identity`), naming
    the key file, when it cannot be read; the send fails before any fleet
    handshake or file byte, the dial before any command payload. `FleetSession` takes the key in its
    constructor (no `Default`); passing `None` leaves its refusal inert.
  - That this device's certificate key equals `overlay_pubkey()` is a host
    obligation; no type enforces it.
  - Residual risk: on exporter links, where both ends compute the same binding,
    fleet admission rests on this comparison being present on every path that
    accepts a verified hello or announce with the key known. A new path that
    omits it accepts an echoed proof. Source-order tests pin the paths above.
- **Announces.** An `l3-announce` is verified against the current nonce only,
  not a retired one. One signed over a retired nonce is dropped; the peer
  re-announces after the next verified hello. (Known limitation.)

What a verified binding establishes: that the message was signed for THIS link
(its exporter, or its DTLS fingerprint pair, recomputed from the link it
arrived on) and over a nonce the verifier chose (current, or retired within its
10 s TTL). It does not by itself establish that the PEER produced the message.

- **Hello admission** additionally requires that the peer produced the hello,
  enforced by the reflected-challenge refusal and the own-key refusal (on
  exporter links, the own-key refusal alone).
- **Announce route installation** additionally requires that the announced
  key is not this device's own, enforced by the own-key refusal on both
  announce verification sites; the key must also not be revoked here.

Retrying re-sends a value already sent in the clear on the same link. Challenge
roles are not yet domain-separated in the binding hash; that is a planned
change and will alter the bytes signed on WebRTC links.

This changed what a `fleet-hello` / `l3-announce` signs on WebRTC links (it was
the bare nonce). Pre-launch, so a mixed-version pair over WebRTC simply fails
fleet verification until both ends upgrade; direct-QUIC links are unaffected.

### Transport eligibility and first contact

Direct QUIC is an authenticated transport, not discovery or trust bootstrap.
Its key is derived from the mutually remembered pair secret. The signaling relay
may carry direct candidates, but it never supplies that secret.

- An unknown peer, including a one-time code pairing, has no shared secret before
  the connection. WebRTC therefore carries the PAKE ceremony and its DTLS-bound
  confirmation first. After confirmation, the newly derived secret may promote
  the link to direct QUIC where both peers are CLIs.
- A known CLI peer already has a stored pair secret. Known-peer discovery can
  start the authenticated direct-QUIC race before WebRTC, with WebRTC retained as
  the fallback. This is the normal second-and-later contact path, even when it is
  the first connection in a fresh process session.
- If either peer is a browser, WebRTC remains the transport because browser peers
  cannot participate in the CLI direct-QUIC handshake. The browser's first
  signal is `transport-hint`, which names its kind: `{type:"transport-hint",
  v:1, direct:false, client:"browser", uid}`. `client:"browser"` is the explicit
  device-kind marker; `direct:false` alone is only a transport capability, and
  a native peer may run without direct. Like `direct`, the marker is advisory
  and unauthenticated, so it is never admission authority: a CLI uses the hint
  from its exact PAKE partner only to explain a completed pairing. A certificate
  or a key offer always decides fleet enrolment, and an offer that fails its
  possession proof remains a failure. A browser that predates the marker (an
  older cached page) sends no kind, so it keeps the old native classification
  and warning until it reloads; `direct:false` is never used as a substitute.
- A browser has no device key, so it cannot join a fleet. A CLI `add` that asked
  for "another device I own" and completes with a browser is a successful
  pairing for files and shell, not a failed enrolment: it exits 0 and says that
  a browser cannot join the fleet. A native peer that offers no key, or offers
  one that does not prove possession, still fails.

Thus "first contact rides WebRTC" is correct for first contact with an unknown
peer, and is required by the authentication order. It is not a statement that
every connection or every platform always starts on WebRTC.

### Code ceremony frames (`pake-msg`, `pake-confirm`)
The SPAKE2 code ceremony rides the opaque `signal` relay for a server-backed
pairing, and the same frames ride a local QUIC stream (`filament-pair/1`,
`docs/protocol/local-discovery.md` section 7.1) when both peers are on the
same link. The frame bodies, re-send rules and confirmation MAC are identical;
the local carrier's stream is reliable, so each frame is sent once. The
carrier adds a post-confirmation `pair-name` frame for the display name only.
The `signal` relay may lose a
frame (a relay drop, a socket reconnect mid-ceremony) or deliver one twice. No
single emit is load-bearing (C30):

- `{ type:"pake-msg", v:2, msg, np, direct? }` carries our 33-byte element.
  `{ type:"pake-confirm", v:2, mac, msg, caps, scope, np, answer? }` carries the
  confirmation MAC and ALSO our element (`msg`): a peer whose copy of the
  element was lost derives K from it instead of refusing a confirmation that
  arrived before key exchange. A confirmation with no K and no `msg` is still
  refused.
- **Re-send.** Each side re-sends its current message (the element until it
  sends its confirmation, then the confirmation) at 250 ms, 500 ms, 1 s, then
  every 2 s, until the peer's confirmation verifies or the ceremony is refused.
  The caller's ceremony budget still bounds the whole exchange.
- **Same bytes.** Every copy is the same element and the same MAC. One SPAKE2
  session per ceremony: K comes from the first element received, so a re-sent
  (or different) element after K changes nothing, and a re-send is never
  another password guess.
- **Duplicates.** A confirmation that arrives before this link's DTLS
  fingerprints are known is dropped unverified (a later copy is checked). After
  a side has verified the peer's confirmation, a further copy that verifies is
  answered once with our same confirmation marked `answer:true` (the peer is
  still waiting for ours); an `answer` is never answered, so two confirmed
  sides do not ping-pong. A copy that does not verify after confirmation (an
  old link's) is ignored. Neither is a second attempt: the outcome is fixed by
  the first verification, and only that one can refuse the ceremony.
- A receiver that has authenticated its sender keeps that one ceremony to
  answer re-sends; it still ignores PAKE traffic from every other peer.
- **One code, one link.** A one-time code authorizes exactly one link, on both
  sides: the ceremony peer's exact signaling sid and either the WebRTC link
  whose DTLS fingerprint pair the confirmation MAC verified, or the direct QUIC
  link published by the promotion attempt that ceremony armed with its secret.
  A new sid, a matching install uid, or a rebuilt PeerConnection is never
  covered, and an answered duplicate confirmation over other fingerprints adds
  no link. On the receiver, file-offer acceptance, code consent,
  identity-unavailable consent and `pair-keep` all require it. On the sender,
  offering files, acting on a `file-accept` and offering `pair-keep` require
  it. The covered session is recorded once at confirmation and never moves; a
  rebuilt link needs a fresh code. Continuation of an accepted transfer
  (chunks, `file-end`, completion) and the sender's handling of
  `delivery-ack`, `file-decline`, `file-pending` and `pair-keep-ack` are bound
  to the same link; losing it ends the transfer on both sides.

### Pairing certificates (`identity-expose`, `identity-expose-ack`)
After a code pairing's key confirmation, a side that holds a device
certificate sends it to the other, sealed under the ceremony key with a
possession signature over this session's confirmation MAC:
`{ type:"identity-expose", v:2, nonce, sealed }`. Through 0.9.1 it went out
once, unacknowledged, and the other side waited 5 s for it, so one lost frame
left the device paired but uncertified while both sides reported success. The
same lost-message class as the ceremony frames above, fixed the same way:

- **Advertisement.** Every `pake-msg` and `pake-confirm` of a standing pairing
  carries `expose_ack: 1` (this side acknowledges identity-expose) and, when
  this side holds a certificate at the start, `exposes: true`. The
  confirmation carries it too, so it is known by the time the peer's
  confirmation verifies even if every element copy was lost. A temporary-access
  ceremony carries neither (it refuses identity frames).
- **Re-send.** Facing a peer that advertised `expose_ack`, the sender re-sends
  the SAME frame (built once) at 250 ms, 500 ms, 1 s, then every 2 s until it
  is acknowledged or the ceremony budget ends.
- **Acknowledgement.** `{ type:"identity-expose-ack", v:1, nonce, sealed }`,
  sealed under the ceremony key (`tunlion-identity-expose-ack-v1:` + the
  acknowledged frame's nonce), so the relay can neither read which frame it
  answers nor make one up. The receiver acknowledges every copy it ACCEPTED
  (opened and verified), with the same acknowledgement: a duplicate is
  harmless. A copy that could not be checked yet (no K, fingerprints unknown) is
  not acknowledged; a later copy is checked. An acknowledgement is never
  answered, and is sent only to a peer that advertised `expose_ack`.
- **No success without it.** A side whose peer advertised `exposes: true` does
  not report success until that certificate arrived and verified; a side that
  sent its certificate to a peer that acknowledges does not report success until
  it was acknowledged. Otherwise the pairing fails on that side, stores nothing
  there, and says which: the certificate never arrived, did not verify (at once:
  every copy is the same bytes), or was never confirmed received. With every
  frame lost, both sides fail.
- **Linger.** A side that acknowledged the peer's frame keeps answering re-sent
  copies after it succeeded, until the peer leaves the room or no copy came for
  2.2 s (wider than the largest re-send gap). The one outcome left: a copy lost
  during that linger can leave the receiver paired with the certificate and the
  sender reporting failure (it cannot know the certificate landed), never the
  reverse.
- A peer that does not advertise `expose_ack` (0.9.1, the browser) gets exactly
  the old behaviour: one send, the 5 s window, never an acknowledgement. Against
  a peer that does, a device certified during the ceremony (enrolment) does not
  send its new certificate: the peer issued it and holds it.
- The fields are advisory and ride the opaque relay like `handoff`; a relay that
  strips them selects the old behaviour, which is no more than a relay that drops
  the frame could always do. The certificate itself is authenticated by the seal
  and the possession signature, never by these fields.
- Model: `proofs/identity_expose_v1_model.py` (every version mix, including
  the browser's non-acknowledging path, bounded loss, with mutants including
  send-once, ack-to-old and no-promise), until step 4 deletes this exchange.
  `proofs/identity_expose_model.py` checks the delivery that replaces it (the
  signed `Enrol` and `Pair` objects of docs/design-access.md).

### Post-PAKE promotion is make-before-break (`path-promote`)

After the code ceremony confirms, both CLI ends race direct QUIC keyed by the
ceremony secret, **beside** the authenticated WebRTC link. The WebRTC link is
never torn down to make room for the race: the transfer is offered and starts
on it immediately, and it keeps serving if QUIC never comes up (no rebuild, no
gap). This replaces "Option A", which dropped the WebRTC link at confirmation
and made every cross-network code transfer wait the 1.35 to 1.5 s QUIC took to
come up before its first byte.

A race that wins yields a verified (authenticated, MAC-checked) direct link
held as a standby. The two ends move to it at a frame boundary with one round
trip on the **serving** channel, led by the sender (the end whose frames must
stop):

- `{ type:"path-promote", v:1 }` sender → receiver, on the serving channel,
  written only after the last data frame the sender puts on that channel. The
  sender sends no further frames anywhere until it has an answer; its control
  messages keep riding the serving channel.
- `{ type:"path-promoted", v:1 }` receiver → sender, on the serving channel.
  Sent only when the receiver holds its own verified direct link. Because the
  serving channel is one ordered channel, the receiver has processed every
  frame that preceded the ask when it answers. It then installs the direct link
  in place of the WebRTC one in a single step.
- `{ type:"path-declined", v:1 }` receiver → sender: no direct link here (none
  armed, or its race lost at its deadline). Nothing moves.
- `{ type:"path-stay", v:1 }` sender → receiver: the sender stopped waiting for
  an answer (a backstop longer than the receiver's own race budget). The
  receiver must not move after it.

On `path-promoted` the sender's frames resume on the direct link from the next
chunk, at their absolute offsets: nothing is re-offered and nothing is resent,
and `file-end` follows the remaining frames on the direct link. The ordering
guarantee is the point of the round trip: no frame and no `file-end` can reach
the receiver on the direct link before every byte the WebRTC link carried has
been dispatched (receivers write at absolute offsets, so this is the only
property the move needs). Both ends keep reading the retired WebRTC channel for
a short grace (the drop-close grace, 2 s) so a message the peer queued on it
just before moving is still delivered, then close it.

Invariants this preserves: the direct link is adopted exactly as before
(born untrusted, keyed by the ephemeral ceremony secret, never owner-equivalent);
the race's pending is never reaped while its winner waits for the handoff, so
the adoption always sees it; nothing is ever destroyed without an armed
successor (`proofs/transport_upgrade_model.py`, design `PATHSET`). When the
serving link dies while the race runs, the winner is adopted at once, as before.
A browser peer never races (it announces `direct:false`), so it never sees these
messages.

**Mixed versions.** Each CLI's `pake-msg` carries `handoff: 1` beside
`direct: true`. The make-before-break promotion runs only when the peer's
`pake-msg` carried it. A peer without it (0.9.1 and earlier) tears its own
WebRTC link down at confirm and never answers `path-promote`, so against such a
peer the promotion behaves exactly as before: the WebRTC link is replaced at
confirm and the direct link is adopted when the race wins. No frame gate is
ever closed toward a peer that cannot answer it. The field is advisory and rides
the opaque relay like `direct`; stripping it only selects the old behaviour.

### One-time pairing (#11)
`generateCode()` mints a **speakable, single-use** code (`clever-lynx-63`; or
pass a custom keyword — collisions are rejected). Say it aloud; the other side
claims it via `pairWithCode()`. The claim is **atomic and additive**: the code
burns on first use, the claimer joins the *creator's current room*
(`roomScope === "pair"` on the claimer), and the creator never moves — nearby
detection stays intact. To add another person, mint another code. A second
claim, or an eavesdropper after the fact, gets `invalid`. Unclaimed codes
evaporate after 10 minutes.

### Part B — discovery modes
- `roomScope === "auto"` → "people near you"; show the `network` and that it's automatic.
- `roomScope === "code"` → show the big `roomCode` to read aloud; offer "back to nearby" (`useAutoRoom`).
- Provide a "pair with code" entry (calls `pairWithCode`) and a "create code" button (`generateCode`).

### Part C — `localHelper`
When `localHelper.available`, optionally show its `peers` as "found on your LAN
(offline)". It's a presence hint from the native helper; absent by default.

### Local discovery (`lan-hello`, beacons, the lan listener)

Normative spec: `docs/protocol/local-discovery.md`; vectors:
`crates/tunlion-lan/vectors/v1.json` (any client conforms by reproducing
them). What a client must honour on the link and on the network:

- **`lan-hello`** is a control frame sent once on every new link to a paired
  device, by any route: `{"type":"lan-hello","v":1,"pk":<64 hex>,"port":<u16>,
  "addrs":[{"ip","class"}]}`. A receiver accepts it only on a link whose
  identity is proven by the pair secret, ignores unknown fields, skips entries
  with an unknown class or a non-advertisable address, and treats an older
  peer that never sends one as "nothing to remember". A daemon that does not
  know the type drops it (unknown control types are ignored), so mixed builds
  link as before.
- **Beacons** are 34-byte datagrams on UDP 47820 (multicast `239.255.84.76` /
  `ff02::7475:6e6c`, subnet broadcast, unicast replies) and the same bytes in
  the `b=` TXT string of `_tunlion._udp.local`. They carry no name, key or
  stable id. A recognized beacon is an address hint only.
- **The lan listener** (UDP 47821 by default) is the direct-QUIC endpoint of
  `direct.rs` (ALPN `filament-direct/1`, exporter MAC over the pair secret).
  The dialer writes its tag first; the listener finds the secret by trying
  each it holds and then answers. No identifier precedes the tag. The
  observed-address exchange of the signaled path is not run on it.
- **Authority**: that MAC is the pair proof, so a lan link to a paired device
  IS the pair: it carries the same trust, petname and grants as that pair's
  link by any other route, for as long as the record is live (not revoked,
  not forgotten, not re-paired). Pairwise trust never depends on the route.
  A link authenticated by the fleet secret keeps fleet rules.
- **Route word**: a link made this way reports `route: "lan"` in `ping`/`reach`
  and `devices --json`; the human forms are `lan, direct` and `online lan`.
- **Off switch**: `network.transports` without `lan` means no datagram, no
  listener, no remembered dial. Discovery is silent on an interface the user
  listed in `network.lan-skip` and on a Windows Public network.
- **Guard**: an address carried by our own link to X is never dialed for X
  (route ownership, not interface name).

## Relationship frames

Wire-visible pieces of the relationship model designed in
`docs/design-relationship-ux.md`. Only what crosses a link or a signaling
socket is here; the state model, the verbs and their prompts are not wire and
live in that document.

### One-shot verb codes (`serve <verb>` / `<verb> <code>`)

A speakable code scoped to ONE verb and ONE session. It reuses the existing
pairing code machinery unchanged and adds exactly one thing: the verb is bound
into the key-confirmation MAC.

- **Grammar.** `adjective-animal-NNNN`, the four-digit pairing nameplate
  (`mint_words` / `mint_pair_nameplate`). The two words are the SPAKE2
  password and NEVER leave the machine; the nameplate is the only part
  registered with the signaling server. Splitting is `norm_code` then
  `split_code`, identical to `add`/`join`.
- **Registration.** Unchanged: the server sees `pair-create {nameplate, v:2}`
  from the serving side and `pair-claim {nameplate, v:2}` from the claimer. The
  verb is NOT sent. A server that learns the nameplate learns that a code
  exists, not what it opens.
- **Burn on use.** Unchanged and server-side. A second claim, or a claim after
  the 10-minute TTL, yields `pair-error` and the claimer is told the code is
  spent, never served.
- **The scope byte.** `pake-confirm` already carries `scope`
  (`{ type:"pake-confirm", v:2, mac, caps, scope }`), and the MAC is computed
  over `K`, the two sorted DTLS fingerprints, the canonical caps and that byte.
  Values `0x00`/`0x01` keep their present meaning (`IntroScope::Device` /
  `User`). Verb scopes occupy a reserved range, one byte per verb:

  | byte | scope |
  |---|---|
  | `0x00` | intro, device (existing) |
  | `0x01` | intro, user (existing) |
  | `0x10` | verb `shell` |
  | `0x11` | verb `exec` |
  | `0x12` | verb `forward` |
  | `0x13` | verb `mount` |
  | `0x14`-`0x1f` | reserved for future verb scopes |

  Unknown scope bytes are REFUSED, not ignored: a confirmation whose scope byte
  the receiver does not know must abort the ceremony. Skipping an unknown scope
  would let a future verb be served by an older peer that has no idea what it
  agreed to.
- **Session, not relationship.** A verb-code ceremony persists NOTHING. The
  derived secret (`secret_from_k`) is held for the life of the session and
  discarded, exactly as `send`'s ephemeral ceremony does today. No
  `devices.json` record is created and no capability op is written.

Invariants:

- The code is PAKE-protected and therefore **low-entropy-safe**: the words never
  cross the wire, so there is no transcript to attack offline. An attacker gets
  ONE online guess per nameplate, and a wrong guess fails key confirmation and
  burns nothing on the honest side; a right guess burns the code for everyone.
- **A code scoped to one verb cannot open another.** The verb is inside the
  confirmation MAC, so a `shell` code presented to `mount` fails key
  confirmation. This is a cryptographic property, not a policy check the
  receiver could forget to make.
- **The code authorizes a session, and `serve` authorizes the verb.** A peer
  that completes the ceremony gets the one verb the serving side chose to serve.
  It does not get a capability, a grant, a role, or the right to come back.

### Remember offer and accept

Promoting a session to a remembered relationship. This extends the existing
`pair-keep` / `pair-keep-ack` control messages (see *Known devices*); v:1
messages keep their present behaviour exactly.

- `{ type:"pair-keep", v:2, offer_id, secret, name }` — the offer. `offer_id` is
  a fresh 16-hex nonce. `name` is the OFFERER's proposed display name for
  itself; it is a suggestion, never authoritative, and the receiver's petname
  stays local (C12: names are local aliases for secrets).
- `{ type:"pair-keep-ack", v:2, offer_id, ok }` — the answer. It MUST echo the
  `offer_id` it answers. An ack whose `offer_id` matches no outstanding offer is
  ignored. A v:1 ack (no `offer_id`) answers the single most recent outstanding
  offer, which is the legacy behaviour.
- Either side may send `pair-keep` at any point in a session, and either side
  may send it first. The 3-second creator/claimer tie-break in the `tunlion
  pair` ceremony applies to that ceremony only, not here.

Invariants:

- **Remembering is mutual or it does not happen.** On `ok:false`, and on a v:2
  offer that receives no ack before the session ends, the offerer discards its
  half. A kept-but-unreciprocated secret is the exact defect C12/C27 cured, and
  v:2 closes the remaining hole by making silence a refusal rather than a
  legacy sender-store.
- **Silence is not consent.** This is the one behavioural difference from v:1,
  and it is why the version bumped.
- **`pair-keep` carries no grant and no role.** The secret makes two devices
  findable and mutually authenticated. It authorizes nothing. A receiver that
  infers any capability from having been remembered is non-conformant.

### `pass` — a Grant to a person key with a device budget

A pass is a widening op in the capability ledger, governed by exactly the L5
rules that govern `Grant`, plus two restrictions of its own.

```
Pass { id, author: key, subject: person_key,
       capability: (action, resource),     // resource-scoped, see below
       way: In | Out | Both,
       devices: u16,                       // device budget, 1..=n
       interval: [not_before, not_after),  // half-open, UTC seconds
       version: u64, sig }
```

- **Effective only while accepted.** Like any widening op, a `Pass` authorizes
  nothing until a live subject-signed `Accept` naming its `id` exists (L5, L13).
- **Attenuation only.** A `Pass` whose `(action, resource)` is not covered by
  EVERY live `Ceiling` on its author is refused at ingest (L6), not merely
  denied at evaluation. The refusal is at the boundary because a pass that the
  author could not have honoured should never enter the log.
- **No re-delegation.** An author whose own authority for that capability comes
  from a `Pass` may not author a `Pass` for it. Ingest refuses it. A pass is a
  leaf.
- **The device budget.** Each distinct `device_pub` appearing in a live `Accept`
  that names this pass consumes one slot. An `Accept` that would take the count
  past `devices` is refused at ingest, with reason `budget` — distinct from
  `denied` and from `paused`, because the remedy is "the grantor raises the
  count", not "ask again".
- **The card is a carrier, not an authority.** The card handed to a person
  carries the signed `Pass` and nothing that authorizes by itself. Claiming a
  card produces an `Accept` that the author must ingest before anything is
  allowed. The same pass may also be delivered as a one-shot code, in which case
  the code is a verb code for `join` and burns on first use.

Invariant: **no frame carries a grant or a role the receiver did not sign for.**
A card, a code, or an inbound `Pass` frame confers nothing until the holder's
own `Accept` is signed and the author has ingested it. Arriving with a valid
signed pass is not arriving with access.

### The direction bit on grants

`way` is a field on `Grant` and `Pass`. It is defined relative to the AUTHOR's
resource.

| `way` | meaning | authorizes the subject? |
|---|---|---|
| `In` | the subject may act on the author's resource | yes |
| `Out` | the author may act on the subject's resource | **no** |
| `Both` | both statements, together | only the `In` half |

Invariants:

- **`Out` grants the counterpart NOTHING.** An `Out` entry is a statement about
  the author's own side. It does not authorize the subject, and it is not by
  itself sufficient for the author either: the author may act on the subject's
  resource only when the SUBJECT has authored a live, accepted `In` grant for
  it. The reverse direction never exists unless it is separately granted.
- `Both` is shorthand for the pair, and it widens nothing beyond its `In` half.
  An implementation that treats `Both` as mutual authorization from one
  signature is non-conformant.
- `way` is a field on the op and part of the signed blob. It is never inferred
  from the verb, the transport, or which side opened the connection.

### Resource-scoped capabilities and the lattice

Today a capability is `action` or, for `route` alone, `action:resource`; every
other action resolves to the fixed resource `self`. Resource scoping generalizes
that. The wire form is a canonical string in `CapOp.resource`.

```
capability := action [ ":" target [ ":" detail ] ]

target     := device-key | "tag" ":" tag-id | "fleet" ":" owner-key | "*"
detail     := port | port-range | path-prefix | cidr | "*"
```

| example (as the CLI renders it) | action | target | detail |
|---|---|---|---|
| `shell` | shell | self | — |
| `forward:ws:8080` | forward | device `ws` | port 8080 |
| `forward:ws:8000-8099` | forward | device `ws` | port range |
| `receive:nas:~/share` | receive | device `nas` | path prefix |
| `see:tag:lab` | see | tag `lab` | — |
| `route:10.0.0.0/24` | route | self | CIDR (existing, unchanged) |
| `shell:fleet:<owner>` | shell | every live-certified device of that owner | — |

**Keys on the wire, names in the CLI.** A `device` target is the device's
32-byte public key, and a `fleet` target is the owner's. Petnames appear only in
the CLI's rendering. This is ledger law L2: renaming a device must change no
verdict, and re-pairing one must change every verdict about it.

**The lattice.** `covers(claim, pattern)` is supplied by the caller, never by
the ledger (L8). It is component-wise, with `*` as top at each level:

- action: exact, or `*`.
- target: exact key, or `*`. `tag:X` covers every principal or resource bearing
  a live binding for `X`; `fleet:O` covers every device with a live cert
  chaining to `O`. A tag or fleet pattern NEVER covers another tag or fleet.
- port: exact, a closed range, or `*`.
- path: prefix match, boundary-aligned on `/`. `~/share` covers `~/share` and
  `~/share/a`, and does NOT cover `~/shared`. A pattern containing `..` is
  refused at ingest, not normalized.
- cidr: containment, as today.

A claim with a component the pattern does not mention is NOT covered: a pattern
of `forward:ws` does not cover `forward:ws:8080`. Widening to "unspecified means
any" is the single most attractive shortcut here and it is forbidden, because it
turns every under-specified grant into a wildcard.

Invariants:

- **The request is daemon-derived, never peer-supplied.** The resource in a
  `Request` is named by the receiving daemon from the connection it actually
  accepted — the port it is listening on, the path the open named after
  canonicalization. A peer asking for `forward:ws:8080` does not get to say what
  it is asking for.
- **A ceiling can only narrow.** An allow must lie within every live `Ceiling`
  on that subject, and no wildcard in a grant can escape one (L4).
- Unknown actions and unknown target forms are REFUSED at ingest. A capability
  string the boundary cannot parse is not a capability it may store and skip.

## Exec streams (`tunlion exec`)

Remote command execution over an established link, as a session-stream kind
beside `mount-open` / `pty-open`: same sid-keyed streams table, same
`send_control` framing, same `*-ack` open handshake. Additive -- unknown
stream kinds are refused, never misinterpreted.

- `exec-open` `{ type: "exec-open", sid, err_sid, argv: [...], cwd, env, tty }` --
  open an exec stream. `argv` is carried EXACTLY, element by element: the
  initiator must send the argument vector as an array and the receiver must
  spawn exactly those elements, with no joining, no splitting, no quoting
  pass, and no shell in between. Spaces, quotes and glob characters survive
  because they are never re-parsed -- that property is load-bearing, not
  incidental, and the spaces/quotes/glob e2e gates pin it on the platforms
  they run on. `err_sid` is REQUIRED: the initiator-allocated stderr stream
  id, announced so both ends use one value (same discipline as `sid`); an
  open with it missing, unparseable, or outside the L2 sid half is refused
  rather than served with a second locally-allocated sid nobody listens on.
  `cwd` is the requested working directory. When absent it defaults to the
  account the command runs as: the target account's home for `--shell-user`,
  the daemon account's home otherwise, with `/` as the documented fallback
  when a dropped account's passwd home is not a directory.
  `env` carries ONLY explicit `--env KEY=VALUE` pairs on the wire. The receiver
  starts the child from the account's OWN default environment, the one the OS
  gives a new process of that account (as sshd does), never from the daemon's
  process environment, and never sends it:
  - Windows: the account's environment block (`CreateEnvironmentBlock` on the
    daemon's token, not inheriting the daemon's block), read per spawn, so
    PATH and user variables are current. With none (the daemon runs as
    SYSTEM, LocalService or NetworkService, or the call failed) the child
    keeps the filtered non-secret baseline that predates the block; that
    account's profile is never handed out.
  - Unix: the system defaults pam_env gives an ssh session
    (`/etc/environment`, `/etc/default/locale`), then `HOME`, `USER`,
    `LOGNAME`, `SHELL` from the password database for the account the child
    runs as, and `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
    when the system sets no PATH.
  Layered on top, and nothing else from the daemon: `TERM`/`COLORTERM`/`LANG`
  and `LC_*`, the daemon's `TUNLION_CONFIG_DIR` for a same-account child, and
  the explicit `--env` pairs, which win. `argv[0]` resolves on the child's PATH (an explicit
  `--env PATH` when sent, else the account default). An interactive `pty-open`
  shell gets the same environment and is the account's login shell (Unix: the
  passwd shell with `-l`; Windows: OpenSSH's `DefaultShell` when configured,
  else `pwsh`, else Windows PowerShell, profiles loaded), so the account's
  profile files build the rest. On Unix, `--shell-user` identity values come
  from the password database. On Windows, `--shell-user` is refused because
  deriving another account's environment requires its token. Names are
  case-insensitive and de-duplicated on Windows.
  Secrets the daemon was started with (`TUNLION_AUTHKEY`, proxy credentials,
  `SSH_AUTH_SOCK`, tokens) cannot reach the child by construction: it reaches
  the child only if the account's own default environment defines it.
  `--env` is the explicit opt-in. Nothing from either side's environment
  otherwise crosses
  the link. `tty` requests a pty instead of pipes.
- `exec-open-ack` `{ type: "exec-open-ack", sid, out, err }` -- the
  receiver's acceptance: `out` (== `sid`) names the stdout stream, `err`
  (== the open's `err_sid`) the stderr stream. Informational: both pipes
  are registered before the open goes out, so bytes racing the ack are
  already routable.
- Standard output and standard error travel on SEPARATE streams (`out` for
  stdout, `err` for stderr -- two distinct sids, not two channels under
  one), never interleaved into one byte stream. A receiver that merges
  them is non-conformant: exit-status attribution and error triage depend
  on the split.
- Close payload `{ type: "exec-close", sid, status, out_bytes, err_bytes }` --
  `status` is the raw process exit code. Death by signal is reported as
  `128 + signal number` (the shell convention: 137 for SIGKILL, 143 for
  SIGTERM), never as 0 and never as a bare code that collides with one.
  No exit-status payload means the process did not exit cleanly; clients
  must not render that as success. The byte counts let the initiator drain
  stragglers deterministically: close travels control while bytes travel
  frames, so a fast-exiting child can beat its own tail.
- HALF-CLOSE: stdin EOF is non-terminal. An empty stdin frame shuts the
  child's write-half (it may still produce output -- EOF ends input, not
  the session); only the exec-close frame ends the stream. The receiver
  serves each accepted open as a detached task, so one session's lifetime
  never blocks the daemon's event loop or another stream.
- LIFETIME: a served command never outlives its initiator. The receiver
  spawns it as the leader of a process group of its own and ends the WHOLE
  group (SIGHUP, then SIGTERM, then SIGKILL, ~1.5 s apart; taskkill /T on
  Windows) when the initiator closes the stream (`l2-close` for `sid`), when
  the link carrying it dies, or when an initiator that announced heartbeats
  stops sending them. The output read ends are closed first, so a command
  still writing gets EPIPE/SIGPIPE at once, as under a closed local pipe.
  After an initiator-requested close the receiver answers with
  `exec-close { sid, status, ended: "initiator-closed" }`.
- `exec-open` MAY carry `alive_ms` (the initiator sends 2000): a promise of
  `{ type: "exec-alive", sid }` at that interval. Silence for six beats
  (bounded to 10..60 s) ends the session as above. An open without it is
  held to its link alone (older initiators).
- `{ type: "exec-signal", sid, signal: "INT" | "TERM" | "HUP" | "KILL" }` --
  the initiator was interrupted: the receiver delivers that signal to the
  whole group at once. The initiator's `l2-close` follows and ends whatever
  ignores it. Unknown signal names are ignored. Both frames are routed only
  through the sending peer's own streams, by sid.
- SHELL GATE: an exec stream is allowed exactly where a shell is allowed.
  The receiver enforces the same gate as `up --shell`, and `--shell-only
a,b` scopes it to the listed peers/devices identically: a peer outside the
  scope gets the open refused, the same verdict an out-of-scope shell
  attempt receives. Exec adds no new trust -- it rides the shell grant.
- WARM EXEC (initiator side, Unix): a CLI process MAY ask a local `up` daemon
  to carry the exec over a link it already holds, via the control socket's
  `exec` op. The daemon sends the SAME `exec-open` over that link, so every
  receiving-side rule above (serving switch, shell gate, ceiling, revocation,
  identity) runs unchanged at request time. The daemon MUST use the existing
  link and its existing per-peer mux: opening a second link defeats the point
  and is non-conformant. If no live, identity-proven link exists, the daemon
  answers `no warm path`; that is the ONLY answer that lets the client
  cold-establish. Once `exec-open` has been sent, any failure is final: the
  command MUST NOT be replayed on a fresh link, because it may already have
  run. The control socket bridges the session with the binary framing in
  `filament_peerloop::exec_frame`: stdin/EOF/signal one way,
  stdout/stderr/exit-status the other. Those three surfaces stay separate and
  byte-exact, including a nonzero or signal-derived status. Windows has no
  control socket yet, so it has no warm exec; the absence is explicit, not a
  named-pipe claim.
- WARM EXEC STANDBY: the daemon, not each CLI, owns warm-link lifetime. A warm
  exec feeds the daemon's existing warm-hold LRU (`note_warm_use`); the
  default `auto-warm` tier and `warm-max` cap remain the only pool, so exec
  never creates an unbounded background fleet. A per-exec idle TTL/drop is a
  follow-up, not part of this rule.
- WARM SEND (sender side, Unix): `send --to <paired device>` first asks the
  local `up` daemon, via the control socket's `send-link` op naming the
  transfer ids it will offer, to carry the send over the live DIRECT link the
  daemon already holds to that device. The daemon answers `no warm path` when
  it has none (or the link does not answer one liveness ping); nothing has
  been offered at that point, so the client builds its own link exactly as
  before. Otherwise the daemon reserves the session a range of file sids
  (low half, never shared with another session) and bridges the socket with
  the `exec_frame` framing: the client's `file-offer`/`file-end`/`file-cancel`
  for its own ids and sids and its data frames go out on the link, a flush is
  answered, and the receiver's answers that name one of those ids
  (`file-accept`, `file-decline`, `file-pending`, `delivery-ack`) come back to
  the client and are NOT acted on by the daemon; `state`, `link-revoked`,
  `brb` and `back` on that link are copied to the client and still handled by
  the daemon. The receiver sees the same offer from the same device and runs
  the same admission. The client never finishes or closes the shared link.
  When the link dies, or moves no bytes for 15 s mid-transfer, the client
  drops it, builds its own link and re-offers everything unfinished; the
  whole-file `delivery-ack` still decides what is done.
- `{ type: "file-park", id }` -- the sender stopped streaming that transfer on
  THIS link and will resume it on another: the receiver keeps the partial and
  releases the stream (a daemon sends it for a warm send that ended with
  transfers unfinished while the link is still up). An offer of the same
  transfer id from the same proven device over a different link replaces a
  lingering stream for that file, resume or not.

## Capability ledger (append-only signed ops)

Authorization is a **log**, not a mutable store. Every authorization fact is an
append-only signed operation; the decision is a **pure function** of the log,
the request, and the current instant. This replaces today's destructive model
(`CapOpKind::Revoke` deletes the grant row, `apply_cap_op` -> `store.remove`),
where the reason an action is refused stops existing the moment it takes
effect. The ops below (`Deny`, `Pause`, `Accept`) are new primitives, not
renamings of anything in `crates/filament-cap`: there is no deny object, no
pause, and no subject counter-signature in the engine today.

```
Op      { id, author: key, subject: key, capability: (action, resource),
          interval: [not_before, not_after),   // half-open, UTC seconds
          kind: Grant | Deny | Ceiling | Pass | Pause | Accept,
          min_binding: Proven | Inferred,       // author-signed, like kind
          version: u64,                        // per author, monotone
          sig }
Facts   { now, subject: key, binding: None|Inferred|Proven,
          cert: Option<{ device_pub, user_pub, expires, revoked }>,
          held_author_key: Option<key>, ops: verified ops }
Request { action, resource }                   // DAEMON-derived, never peer-supplied
// Facts.subject is DAEMON-derived too: the daemon resolves it from the verified
// link identity, never from a frame field, so a peer cannot name its own subject.
Verdict { decision: Allow | Deny(reason), valid_until: Option<u64>,
          because: [op id] }
```

`decide(facts, request) -> Verdict`. A `ResourceLattice::covers(claim, pattern)`
supplied by the caller decides "within" for device / port / path / tag
patterns; the library itself knows no verbs. **Forget is a STORAGE action** --
it removes a record and every op about it from the log, and it is not an op:
nothing in the log can describe its own erasure.

### The laws

**L1 -- Pure and deterministic.** `decide` reads no clock, no store, no
network, no environment. `now` is an argument; UTC seconds at the boundary.
Two calls with equal arguments return equal verdicts, byte for byte. A
`decide` that consults `SystemTime::now()`, a file, or an env var is
non-conformant however correct its answer.

**L2 -- Keys are identity, names are presentation.** The library never sees a
name: every op, fact and request is keyed by public key, and display names move
no verdict. Facts the DECISION does read -- `binding`, `cert` and
`held_author_key` -- are read by name here on purpose (L15-L17 depend on them),
so this law says what it means: a name is never an input, and the facts that are
inputs are listed rather than implied.

**L3 -- Time is first-class.** Every op carries a half-open interval
`[not_before, not_after)`; an op is live at `t` iff `not_before <= t <
not_after`. Every verdict returns `valid_until`: the next instant at which the
verdict could change if nothing else does. ONE generic re-evaluation scheduled
at `valid_until` replaces every per-path revoke ticker; a subsystem that wants
its own expiry timer is duplicating this and will drift from it.

**L4 -- Composition.** `Deny` is absolute over any overlapping `Grant` /
`Pass` / `Accept`. `Ceiling` only ever narrows: an allow must lie within EVERY
live ceiling on that subject, and a ceiling can never make an otherwise-denied
request allowed. Newest version per author wins -- for a given op id, only the
highest version is effective and older versions by the same author are
ignored entirely, never merged. A widening op **never** erases an earlier
`Deny`.

**L5 -- Widening needs two signatures.** A `Grant` (and a `Pass`) is effective
only while a subject-signed `Accept` naming that op's id is itself live.
Narrowing needs only the author's signature: `Deny`, `Pause`, a `Ceiling` that
narrows, and a newer version of the author's own op with a shorter interval
all take effect unilaterally. The asymmetry is the point -- you can always
reduce what you have handed out, and you can never hand out more alone.

**L6 -- Verification at the boundary.** Ops enter the log only after signature
and version checks. Ingest refuses an op whose signature does not verify,
whose id is already held under a DIFFERENT author, or whose version is not
strictly greater than the highest version already recorded for that author.
A refused op is refused, not silently sorted to the back of the log: the
evaluator trusts the log completely and has no second line of defence.
Revisions SHARE an op id, and the highest version recorded for an id is the
one that decides. An id names one author for its whole life: a revision whose
author differs from the id's first author is refused, because otherwise a
foreign author could take over an id whose interval the subject already
accepted.

**L7 -- Explainable.** `because` is a MINIMAL SUFFICIENT CAUSE of the decision
and its reason: evaluating the request against only the ops in `because`
yields the same decision and reason, and removing any one of them does not.
It explains the decision, not `valid_until`, which is derived from the whole
log. The selection is canonical, so the same log always produces the same
`because`.

**L8 -- Verb-agnostic, with a lattice.** Capabilities are opaque
`(action, resource)` pairs. Containment is `covers(claim, pattern)`, supplied
by the caller: exact match, `*`, and prefix patterns for paths and ports.
Mapping a verb onto another (exec riding the shell grant, `ssh-sign` riding
the same gate -- see `cli/src/shell_gate.rs`) happens at the BOUNDARY, before
`decide` is called. The ledger does not know that `exec` and `pty` are the
same thing; the gate does.

**L9 -- `valid_until` soundness.** Given unchanged facts, the verdict for the
same request cannot change at any instant strictly between `now` and
`valid_until`. At `valid_until` it may. `None` means it can never change
again for those facts. A `valid_until` later than the first instant of change
is a correctness bug, not a performance tuning knob.

**L10 -- No widening by combination.** No combination of ops other than a
`Grant` with its referenced `Accept` (L5) may turn denials into an allow.
`Deny` is a TOMBSTONE: only its own author can lift it, and only by
publishing a newer version of that same op with a shorter interval. No other
author, no accumulation of grants, and no ceiling can retire someone else's
deny. The single deliberate exception is the L5 pair: a `Grant` alone denies
(unaccepted) and its `Accept` alone denies (nothing to accept), and together
they allow. That pair is the ONLY combination of individually-denying ops
that may allow, and an implementation that admits a second one is
non-conformant. The model enumerates every pair of individually-denying ops
that allows together and fails unless each one is a grant or pass together
with its own accept.

**L11 -- Idempotence and order independence.** Replaying the same op set in
any arrival order, with any duplicates, yields the same verdict and the same
`because`. The log is a set with versions, not a sequence: nothing about a
decision may depend on which op arrived first.

**L12 -- Pause.** Author-only, subject is the counterpart key,
interval-bounded. A live `Pause` suppresses every allow its author would
otherwise give for that subject during its interval, and the refusal carries
reason `paused`, DISTINCT from `denied`. A pause is not a deny: it needs no
lifting op, it expires on its own, and it leaves the author's grants intact
underneath. A pause is PATTERN-SCOPED: its capability pattern is matched with
the same `covers` rule as everything else, so the lattice top is the wholesale
form ("pause everything I could otherwise allow") and a narrower pattern
pauses exactly what it covers. Narrower pauses compose by intersection: an
allow survives only while no live pause covers the request.

**L13 -- Accept.** An `Accept` references exactly one `Grant` or `Pass` op id,
is signed by that op's subject, and is meaningful only while both it and the
referenced op are live. An `Accept` naming an op that does not exist, or
signed by anyone but the subject, authorizes nothing.

**L14 -- `Pass` is attenuated delegation.** A `Pass` is a `Grant` whose
SUBJECT is a person key with a device budget: the subject may re-issue it, for
its own device keys, strictly within what the author's own ceiling toward that
resource allows. Attenuation-only is the whole law -- a `Pass` wider than its
author's ceiling is inert, it can never be narrowed back into a widening, and
it is governed by the same L5 pair rule as any other widening op. WHO may pass
is anyone who already holds the capability being passed, so no separate
authority is required and none can be manufactured: you cannot pass what you
do not hold.

**L15 -- Certificate facts are absolute.** A `Facts.cert` whose `revoked` is
set, or whose `expires` is not after `now`, denies every request about that
subject: like a tombstone, no grant, ceiling, pass, or combination outranks it.
The reasons are DISTINCT -- `revoked` and `expired` -- because an operator
debugging a lockout must be able to tell a deliberate revocation from a lapse.
`Certify` is NOT an op kind: minting a certificate is an identity-lifecycle
event whose only ledger-visible result is this `Facts.cert`.

**L16 -- Binding is a precondition of every allow.** Every allow requires
`Facts.binding` to be at least the op's `min_binding`, which is `Proven` by
default; `None` and `Inferred` are below it. `Inferred` is accepted for exactly
one population -- a `Grant` over a pair secret, which is today's legacy path --
so the migration has a home and nothing else silently inherits the weaker bar.
An `Inferred` binding is never enough on its own: `unproven` is a distinct
denial reason, so a caller can tell "no proof yet" from "refused".

**L17 -- The held author key is the trust root.** Ops authored by
`Facts.held_author_key` ARE the subject's own policy and decide on their own.
WIDENING ops by any other author (a `Grant` or a `Pass`) are effective only
within a ceiling that the held key granted them: a delegated op can never
exceed the local policy that admitted its author, and no chain of foreign
authors can walk the boundary outward. `Accept`, `Deny`, `Pause` and a
narrowing `Ceiling` are exempt from that filtering: L13 defines an `Accept` as
the countersignature of the referenced op's subject, a `Deny` and a `Pause`
refuse (L4, L12) and a `Ceiling` only narrows (L4, L8), so none of them asserts
new authority and each takes effect on its author's signature alone. Filtering
is therefore never allowed to turn a `Deny` into an `Allow`. The model keys
this as `own-policy-is-trust-root`, `delegated-ops-need-ceiling` and
`filter-never-turns-deny-into-allow`.

**L18 -- Compaction preserves verdicts.** Compaction may drop ops that cannot
affect any verdict, and nothing else: for every request and instant, `decide`
on the compacted log returns the same decision, the same reason, and the same
`because` as on the full log. This is what makes the migration from today's
store safe. `Revoke` currently DELETES the grant row (`store.remove`), so the
reason a device lost access stops existing the moment it takes effect; in the
ledger the same act is a `Deny` tombstone (or a shorter-interval revision of
the `Grant` by its author), and the reason survives the operation that removed
the access. Compaction must not be allowed to quietly recreate the old
behaviour by discarding it.

### Tiers are views, not state

`external` / `paired` / `fleet` / `dormant` / `paused` are **computed by the
CLI** from verdicts plus `Facts` (binding, cert, whether any op exists at
all). They are never stored, never signed, and never an input to `decide`. A
tier is a way of describing the answer to a human; a change in vocabulary is a
change to the CLI, never a migration of the log. This matches the engine today
(`PrincipalKind`, `BindingStrength` and `same_owner` are all derived per call
and nothing persists a tier field) and the ledger must not regress it.

### Deliberately unresolved

Three points are recorded here rather than resolved, because resolving them
silently would be worse than naming them:

- `Pass`'s device budget is NAMED but not pinned. L14 fixes the shape
  (person-key subject, re-issuable to its own device keys, attenuation-only,
  never wider than the author's ceiling) and fixes who may pass (anyone holding
  what is passed). Whether the budget is a count, an explicit list of device
  keys, or a scope, and how it is decremented, is a product decision that must
  be made before `Pass` is implemented -- resolving it silently here would
  invent policy.
- L10's plain-English form ("ops that each deny never combine into an allow")
  is contradicted by L5, whose whole mechanism is two individually-denying ops
  combining into an allow. L10 above states the restriction WITH its single
  exception named, and the model enforces the enumeration rather than the
  prose.
- `Facts.binding` for a foreign author is not pinned: L17 says a foreign op is
  effective only inside a ceiling the held key granted it, and L16 says every
  allow needs binding >= `min_binding`, but whether a FOREIGN grant may carry
  `Inferred` (a pair secret the subject's own key never proved) is left to the
  migration, because today's fleet links reach `Proven` only on direct-link
  adoption and a hard `Proven`-only rule for foreign ops would be a behaviour
  change smuggled in by a contract.

The model checker for all eighteen laws (L14-L18 are the review rulings above; the
model implements them and keys each check against these numbers) is
`proofs/capability_ledger_model.py`,
a required gate in `.github/workflows/proof.yml`.
## Bootstrap card (fc1)

A bootstrap card is a short self-describing string that says "this key,
reachable maybe at these addresses, until this instant", signed by the
key it names. It is what `tunlion addr --card` prints, what an auth key
or code exchange carries, what a pair QR encodes, and what a DNS TXT record
publishes. It exists so a peer can be reached when the signaling server
is unreachable, untrusted, or unwanted. It is also the ONLY artifact in
tunlion a stranger may hand you before any link exists, which is why
every rule below is about what it is not allowed to do.

- WIRE FORMAT: `fc1` followed immediately by base64url (RFC 4648 §5,
  NO padding, no line breaks) of a CBOR map:

  ```
  { v: 1,                      ; uint, wire version
    device_pub: bytes(32),     ; Ed25519 public key, the identity
    endpoints: [ { ip, port, proto } ... ],   ; 0..4 entries
    relay:  { addr, mechanism },              ; optional
    psk:    bytes(32),                        ; optional, PRIVATE cards only
    expires: uint,                            ; UTC seconds since epoch
    sig:    bytes(64) }                       ; Ed25519 over the rest
  ```

  There is no other envelope: no JSON, no hex, no compression. A string
  that does not start with `fc1` is not a card and must not be guessed
  at.
- CANONICAL CBOR (RFC 8949 §4.2.1 core deterministic encoding):
  definite lengths everywhere, map keys sorted by their ENCODED bytes,
  integers in their shortest form, no indefinite-length strings, no
  tags, no duplicate keys, no unknown keys. Key order in the top map is
  therefore `v`, `psk`, `sig`, `relay`, `expires`, `endpoints`,
  `device_pub`; in an endpoint `ip`, `port`, `proto`; in a relay `addr`,
  `mechanism`. An encoder that emits any other byte sequence for the
  same fields is non-conformant, because the signature is over bytes.
- SIGNATURE DOMAIN: `sig` is `Ed25519(device_privkey)` over the
  canonical CBOR encoding of the SAME map with the `sig` key absent
  (not present-and-zeroed). The card is self-signed: the key that
  signs is the key the card names, so a card proves possession of
  `device_pub` and nothing else about who holds it.
- VERIFY ORDER, in this order, refusing at the first failure, before
  any packet is sent anywhere:
  1. parse: strip `fc1`, base64url-decode, CBOR-decode, and re-encode
     canonically -- a card whose bytes are not already canonical is
     REFUSED as malformed, never silently re-normalized;
  2. check `v`: `1` is the only accepted value (see UNKNOWN VERSION);
  3. check `expires > now`, where `now` is a PARAMETER in UTC seconds
     supplied by the caller, never read from the clock inside the
     verifier -- so the check is testable and a skewed host is a
     caller-visible fact;
  4. DERIVE the overlay address from `device_pub`
     (`fdf1:1af7:c30d::/48` prefix ||
     `SHA256(b"tunlion/overlay-addr/v1\0" || device_pub)[..10]`, the
     same function the L3 overlay uses) and REFUSE on mismatch with the
     record the card claims to be about;
  5. verify `sig` over the canonical re-encoding from step 1;
  6. only now may the dial path use the card, subject to DIAL GUARD.

  The order is load-bearing. Signature verification is the expensive
  step and derivation is free, so a mismatched address costs an attacker
  nothing to have checked; and a verifier that dials before step 6 has
  turned an unauthenticated string into a network action.
- DERIVATION IS THE IDENTITY CHECK, not a convenience. Step 4 is what
  stops a card from relabelling a known peer: an attacker with a valid
  self-signed card for their OWN key can always produce a card that
  verifies, and the only thing that stops it from being accepted as
  peer B is that it does not derive to B's address. A verifier that
  skips step 4 because it "already verified the signature" has verified
  nothing about WHO.
- TWO CLASSES, distinguished by `psk`:
  - PUBLIC card -- no `psk`. This is what `addr --card` prints and what
    DNS publishes. It may be copied, logged, indexed, and handed to
    anyone; it grants nothing.
  - PRIVATE card -- `psk` present. It lives only inside an invitation,
    a pair QR, or a file handed to one named recipient, and it is a
    secret for exactly as long as its `expires`. It must never be
    printed to a shared terminal transcript, written to DNS, or logged.
- PSK IN A PUBLIC CARD IS MALFORMED: a card that arrives over a public
  channel (a DNS answer, a web page, a broadcast) and carries `psk` is
  REFUSED, not stripped and not used. Refusing rather than degrading is
  the point: a psk on a public channel is either a leaked secret or an
  attacker's, and both deserve the same verdict. NOTE that "public
  channel" is a property of the retrieval, not of the bytes; the caller
  supplies it, and a caller that cannot say must pass "public".
- AUTHENTICATES, AUTHORIZES NOTHING. The card AUTHENTICATES a peer and
  AUTHORIZES nothing. Capability gates are unchanged: a verified card
  gets a dial, not a grant, not a shell, not a mount, not a route. It
  is not a bearer credential, unlike tailcat's token -- possession of a
  card confers no ability its holder did not already have, which is why
  a public card can be published at all.
- HINTS NEVER IDENTITY: `endpoints` and `relay` are HINTS. They say
  where the key MIGHT answer; they never say who answered. Whoever is
  found at an endpoint still has to prove possession of `device_pub`
  through the normal handshake, and a peer that proves it at an
  endpoint the card did not list is equally acceptable. Corollary: a
  stale, wrong, or hostile endpoint list costs connect time, never
  trust.
- DIAL GUARD, enforced by the dial path on every card:
  - REFUSE loopback, link-local, and multicast endpoints outright
    (127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10, 224.0.0.0/4, ff00::/8,
    0.0.0.0, ::): a card must never be able to make a host dial itself
    or its own link-local neighbours.
  - REFUSE RFC1918 and ULA endpoints (10/8, 172.16/12, 192.168/16,
    fc00::/7) UNLESS the card came from an already-paired device or the
    operator passed `--allow-private`. An unpaired card that names
    private space is asking a host to port-scan its own LAN.
  - CAP the endpoint list at 4 entries; a card carrying more is
    malformed, refused at parse, not truncated.
  - CAP dial attempts at N per card per minute (N is a settings key;
    see Deliberately unresolved).
  - LOG the endpoint tried, one line per attempt, so an unexpected dial
    is visible after the fact without a packet capture.
- PSK SEMANTICS, stated exactly: the psk adds harvest-now-decrypt-later
  resistance to the session key exchange for privately exchanged cards;
  identity remains Ed25519; this is not a post-quantum signature. It
  mixes into the key schedule, it does not replace or re-anchor the
  identity check, and an attacker who later breaks Ed25519 still cannot
  read a session that used a psk they never saw.
- EXPIRY IS MANDATORY: `expires` is never absent and never zero. A
  pairing card rides its invitation's expiry and must not outlive it
  (`min(invitation.expires, card.expires)` when both are present; the
  card may be shorter, never longer). A card published in DNS carries
  at most 30 days and is rotated before then. A verifier refuses an
  expired card, and refuses one whose expiry is implausibly far in the
  future for its class rather than trusting the number.
- UNKNOWN VERSION REFUSED: a `v` other than 1 is refused with a clear
  "newer card, upgrade tunlion" error. No field-by-field best effort,
  no ignoring unknown keys: a card the verifier does not fully
  understand is one it cannot safely dial.
- SHORT FORM IS A REFERENCE, NEVER A CARRIER. The speakable short form
  is `version + 64-bit device_pub fingerprint + checksum`, 8 to 10
  words from tunlion's pairing wordlists (8 bits per word, so 64 to 80
  bits of payload). It is a RENDEZVOUS / FINGERPRINT REFERENCE: it
  names which key to expect, it does not carry the card. The floor is
  arithmetic, not taste -- `device_pub` (32 B) plus `sig` (64 B) alone
  is 768 bits before any expiry, endpoint, or CBOR framing, and a
  minimal one-endpoint card is about 169 B = 1352 bits, roughly 169
  words at 8 bits each and still about 123 words on a 2048-word list.
  No word code that a human will read aloud can carry a card, and any
  proposal to shorten the card until it fits is a proposal to remove
  the signature or the key. VERIFICATION: after the rendezvous
  completes and a key is actually met, the met key's fingerprint MUST
  equal the one in the short form, else REFUSE. The short form is
  therefore an out-of-band integrity check on a card obtained some
  other way, exactly like a pairing SAS.
- DNS PUBLICATION: one TXT record at `_tunlion.<name>`, whose value is
  `fc1:<base64url>` (the `fc1:` here is the record's own tag; the
  card's own prefix form is `fc1` with no colon, and a publisher emits
  exactly one of the two shapes per channel). ONE record: a name with
  two `_tunlion` TXT values is ambiguous and is refused rather than
  merged or raced. The published card is always PUBLIC class, always
  `expires <= 30 days`, and rotation is the publisher's job -- an
  expired record is a refusal, not a fallback.
- DNS TRUST, honestly: DNSSEC where it is present gives the record an
  authenticated origin, and that is the only case where the card's
  endpoints inherit any authority. Without DNSSEC the record is
  TOFU-pinned: the first card seen for a name pins `device_pub`, and a
  later record that derives to a different address is refused and
  surfaced as a conflict, not accepted as a rotation. DNS never
  confers trust by itself; it is a faster way to learn a key you then
  verify exactly as you would verify a key from anywhere else.
- CLI SURFACE (shape, not implementation): `tunlion addr --card`
  prints this machine's PUBLIC card; `--private` adds the psk and
  prints the PRIVATE form with a "do not publish this" banner.
  `tunlion addr --parse <card>` is fully OFFLINE: it decodes, runs
  steps 1 to 5, and prints the field summary the dial path logs
  (version, derived address, expiry with remaining time, endpoint list
  with the guard verdict per endpoint, relay, class, signature
  verdict). It never dials. `tunlion reach --until-direct` uses a
  card's hints to keep trying for a direct path instead of settling for
  the first relayed one.

### Deliberately unresolved

Stated so nobody implements a guess and calls it the contract:

- RELAY MECHANISM ENUM: `relay.mechanism` has no fixed value set. What
  strings are legal, and what an unknown mechanism does (refuse the
  card, or ignore the relay hint and keep the endpoints) is undecided.
- ENDPOINT PROTO ENUM: same for `endpoints[].proto`. Whether `quic`,
  `udp`, `tcp`, and a future transport are the closed set, and whether
  an unknown proto is a parse refusal or a skipped hint, is undecided.
- ENDPOINT `ip` TYPE: text ("192.0.2.1", "2001:db8::1") versus a 4/16
  byte bstr. The reference codec in `proofs/card_vectors.py` uses text
  PROVISIONALLY so the vectors exist; this is not yet a decision.
- NO DOMAIN-SEPARATION PREFIX. Every other signed tunlion struct tags
  its signed bytes (`filament-auth-key-v2`, `INV_FORMAT`,
  `tunlion/overlay-addr/v1\0`). The card as designed signs bare
  canonical CBOR, so the same key signing a card and signing some other
  bare-CBOR structure has overlapping domains. Whether to add a prefix
  before v1 ships is open.
- MAXIMUM ENCODED LENGTH: no cap on the base64url body is fixed, so a
  decoder has no stated input bound. The 4-endpoint cap bounds a WELL
  FORMED card, not a hostile string.
- DIAL RATE N: the "N dial attempts per card per minute" bound has no
  number and no settings key name yet.
- UNCLAIMED CARDS: step 4 compares against "the record it claims". A
  bare card read from a file claims nothing, so there is nothing to
  mismatch. Whether such a card is refused, or accepted as a
  first-contact TOFU pin, is undecided.
- ROTATION: expiry is the only revocation mechanism (as with SSH
  certificates above). There is no revocation list and no rotation
  signal inside the card, so a compromised device key is reachable
  until every published card expires.

## SSH certificates (`tunlion shell --ssh` via local CA)

Passwordless ssh between fleet devices without installed keys: the
initiator A mints a fresh ephemeral ed25519 key per invocation, asks the
target daemon B to sign it, and logs into B's sshd with the returned
certificate. The CA key is B's own permanent key (0600 beside the
identity key, passed by path); v1 shells out to `ssh-keygen -s`. Both
frames ride L2 control on the established link (request/response, no
bulk -- the Bootstrap precedent); all lifetimes are seconds on the wire.

- `ssh-sign-request` `{ type: "ssh-sign-request", sid, device_id,
  ephemeral_pubkey, ttl_secs }` -- A asks B to certify a key.
  `device_id` is A's device id (verified name); `ephemeral_pubkey` is the
  OpenSSH wire form of an ed25519 key; `ttl_secs` is A's requested
  lifetime (may be clamped down, never up).
- `ssh-sign-response` `{ type: "ssh-sign-response", sid, cert }` -- B's
  answer: the OpenSSH certificate string, or (on refusal) an `l2-close`
  carrying the reason instead of a cert. No cert, clear error, and NEVER
  an authorized_keys fallback: a failed signing reports failure, it does
  not silently downgrade the auth.
- INVARIANT: a certificate is B's statement about A, issued ONLY against
  B's LOCAL grant store; no capability crosses the wire. The request
  carries no grant, no ceiling, no role -- B resolves everything from its
  own store at sign time, through the same shell gate as pty/exec.
- REFUSAL WITHOUT GRANT: no shell grant for A on B means no cert, with
  the gate's reason on the wire. A grievance-free `ssh` that falls back
  to installed keys on refusal is non-conformant.
- REVOCATION WINDOW: revoke stops NEW issuance immediately, but already-
  issued certs stay valid until their expiry (bounded above by 24h, in
  practice by the grant window they were clamped to). There is no live
  revocation list; expiry IS the revocation mechanism, which is why the
  clamp keeps lifetimes short.
- EXPIRY CLAMP: validity `-V` is `min(grant expiry, requested ttl,
  ssh.cert_ttl)` where `ssh.cert_ttl` comes through the settings
  registry (default 1h, hard max 24h). No expiry source may extend
  another: the cert always dies with the first of them.
- PINNING (passed to `ssh-keygen -s` verbatim): `-I` A's device id and
  nothing else; `-n` B's daemon user and nothing else; `-z` a monotonic
  serial (reused serials are refused); `-O clear` plus `-O permit-pty`
  and no other options; ed25519 keys only. A pubkey already signed for a
  DIFFERENT device id is refused, never re-signed.
- ISSUANCE LOG: B logs one line per signing (who/device id, principal,
  serial, expiry) so cert issuance is auditable without sniffing the link.
- CLIENT HYGIENE: the ephemeral key lives in a 0700 tmpdir, fresh per
  invocation, removed by a scope guard on exit AND on signal. A reused
  or surviving ephemeral key is non-conformant.
- DAEMON SSHD: B's sshd trusts the CA via `TrustedUserCAKeys` plus
  `AuthorizedPrincipalsFile`/`AuthorizedPrincipalsCommand` restricted to
  the daemon user. When those lines are unwritable the daemon prints
  both lines plus the reload step instead of silently serving plaintext
  auth; `tunlion doctor` checks their presence. sshd integration (config
  lines, `sshd -t` validation, reload) targets unix OpenSSH: a bad config
  rolls back before any reload, and on Windows the writer prints the lines
  for manual application (no system sshd to drive there).

## Warm forward + ssh session reuse (`forward --stdio`, `shell --ssh`)

Every `shell --ssh` invocation today pays the full price: fresh ephemeral
key, fresh cert issuance over a fresh link, fresh ssh handshake. These rules
make the second invocation cost milliseconds. Additive: a peer that does not
implement them behaves exactly as before, only slower.

- WARM FIRST: `forward --stdio` (the ssh ProxyCommand shape) asks the local
  daemon for a stream first (control socket, unix). On a hit, stdio bridges
  the daemon-opened stream with no new signaling and no new establishment;
  on a miss it falls back to a fresh establish with the existing clear
  errors. The fallback order (warm, then fresh) is load-bearing: callers
  must never skip the warm attempt, and a warm miss must never read as a
  refusal.
- CERT REUSE (amends the "fresh per invocation" rule in SSH certificates
  above, deliberately): the issued cert plus its ephemeral key are cached
  per peer in a 0700 dir and reused while the cert is valid (bounds read
  from the cert itself via `ssh-keygen -L`, never from wall-clock
  arithmetic on issuance time). Reissue happens only when no cached cert
  exists or the cached one is expired or within 5 minutes of expiry. The
  cache dir is wiped on `revoke`, on `--ssh` refusal, and when the shell
  grant disappears. Rationale for the amendment: a cached key is usable
  exactly as long as the cert the CA already bounded, so reuse adds no
  window theft of a live session does not already have; minting a fresh
  key per keystroke-typing human is ceremony, minting one per daemon
  restart or expiry is hygiene. A surviving cache past cert expiry, or a
  cache shared between peers, is non-conformant.
- MULTIPLEXING: `shell --ssh` passes `-o ControlMaster=auto`,
  `-o ControlPath=<sockdir>/cm-%C`, `-o ControlPersist=<min(cert ttl,
  10m)>` (`%C` hashes the connection parameters so long or odd peer
  names cannot break socket paths). The first invocation establishes and
  later ones ride the same connection. The control socket lives beside
  the cert cache (0700) and dies with it: on expiry, revoke, or grant
  loss the master is stopped (`ssh -O exit`) before the cache is wiped,
  so no multiplexed session outlives its authorization.
  `TUNLION_NO_SSH_MUX=1` opts out to one-connection-per-invocation for
  debugging.
- B-SIDE ENFORCEMENT, as implemented (the security property; A's cleanup
  above is hygiene, not enforcement). Revocation happens in B's store and
  A may never learn of it, so the guarantee lives on B. What ends an
  established `shell --ssh` session:
  - Forgetting A, revoking A's device certificate, and A's delegated
    deadline passing all close it. B's L2 revoke ticker calls
    `live_session_cut` for every daemon-served stream, including the one
    `forward --stdio B:22` opens, and that check covers exactly these
    three.
  - Revoking A's shell grant (`tunlion revoke <A> shell`) also closes it:
    the same ticker calls `live_capability_cut` for the stream's shell
    capability, so an established ssh stream ends once B no longer grants
    A shell.
  - Live PTY and exec sessions end through their own rechecks.
  - `shell --ssh` prefers L3, so this L2 ticker governs only the tunnel
    fallback.
  The MULTIPLEXING and cert-cache bullets in this section describe a
  design that is not implemented: there is no ControlMaster or
  ControlPersist use and no cert cache, so no multiplexed session exists
  to outlive its authorization.
- CACHE KEYS: by peer IDENTITY (device_pub fingerprint), never by name;
  a re-paired or renamed device gets a cold cache. Also keyed by B's CA
  public key: a rotated CA deadens the cached cert and the miss reads as
  "reissue", never as refusal.
- CACHE LIFECYCLE, explicit: one dir per peer identity, 0600 files
  inside the 0700 dir; wiped on daemon start (per-restart minting is
  hygiene), on `revoke`, on refusal, on grant loss, and on `reset`.
  Setting `ssh.cert_cache` (registry, `on`|`off`, default on) and
  `--fresh` on `shell --ssh` force reissue.
- REUSE VALIDATION: before offering a cached cert, check its `-I`
  equals our device id and its principal equals the expected user. A
  cache poisoned or swapped by another local process must never be
  used.
- WARM IDENTITY: a warm hit must reach the same verified peer identity
  a fresh establish would reach -- no reuse of a warm link to a device
  re-paired under the same name. The peer-side gate on a warm-opened
  stream is identical to the gate on a fresh one.
- HONEST WIDENING: caching extends A-local credential lifetime from
  "while the session is open" to "until cert expiry" against a
  same-user attacker on A. The bound is `ssh.cert_ttl`, and the cache
  lifecycle plus B-side teardown above exist to hold it.

## Capability ceilings (who may write them)

The persisted per-device ceiling (the record field `principal_ceiling_for`
reads) is owner-signed policy, and only three paths may write it -- all of
them local consequences of owner-signed artifacts, never network input:

- `join` writes the ceiling from the invitation, and only after the
  invitation's owner signature verifies;
- `certify --scope` (planned; not yet built) will write it as an
  owner-signed CapOp through the grant path on the owner side -- until
  then, only renewal_lifecycle's post-verify ceiling write does;
- renewal writes the CERTIFICATE only, never the ceiling.

In particular: `identity-cert-delivery` and cert renewal persist the cert
and must not touch the ceiling field (pinned by test); no UNSIGNED frame
carries a ceiling, a grant, or a role -- `fleet-policy` push carries
owner-signed ops verified against the held owner key, and every other
frame's receiver resolves everything from its local stores. The shell/exec gate reads the ceiling fresh at
gate time and on every revoke tick (never cached at link open), keyed by
the peer's verified device identity, and checks the requested action
against it (`ceiling_covers_action`). Anything outside the ceiling needs
an explicit grant exactly as before.

## Pair grants count in both modes (pairwise-first)

Any device may pair with any other, and the only restrictions on a pair come
from fleet-wide rules. A grant one device gives its pair (`tunlion grant <peer>
<cap>` on THIS device, written into its own `devices.json` record, no owner key
involved) is an explicit grant for that action in shadow AND in authoritative
mode (`TUNLION_CAP_AUTHORITATIVE=1`). Authoritative mode does not additionally
require an owner-signed grant for a pair peer.

- A pair is a link that proved the pair secret and carries no delegated
  ceiling. A delegated or invited device is not a pair for this rule: its
  record caps are its ceiling, and the ceiling stays its bound.
- The record's STORED caps are what count, including the pairing default
  `["transfer"]` and a v1 record with no `caps` key, which reads as
  `["transfer"]`: a pairing itself grants transfer, so in authoritative mode a
  trusted, Proven, unexpired pair with default caps is admitted for
  file-offer and sync, as shadow mode already admits it. That default grants
  no other action (shell, forward, mount each need their own grant).
  `device_allows`' implied transfer answer is NOT used: a record with
  `caps: []`, or whose `capExpires` entry for the action has lapsed, grants
  nothing.
- A record revoked on disk (`certRevoked` or a terminal `principalState`)
  never counts as a pair grant, even before the revocation sweep reaches the
  live link.
- A local deny for the action, a revoked device, a delegated ceiling that
  lacks the action, an expired certificate and a non-Proven binding each
  refuse it exactly as they refuse an owner-signed grant, and the shell
  identity requirement (a resolved device identity) is unchanged.
- Fleet siblings keep their own rule (`fleet_sibling_inputs` below); this rule
  neither widens nor narrows it. Shadow decisions are unchanged: shadow
  already decides on the legacy fold, which read the record grant.

The rule is `filament_cap::capability::pair_grant_inputs`, applied by every
gate that reads a record grant: shell, pty, exec, ssh-sign and forward
(`gather_shell_gate_inputs`, and the terminal recheck), mount, file-offer
transfer and sync. Both hosts answer the record grant from the caps their own
device views read: the CLI daemon from `device_caps`, Core from
`devices::record_caps` (Core serves the transfer gate only).

## Owner-signed fleet grant sets (`fleet-grants`) and `fleet.owner_grants`

`{"type": "fleet-grants", owner_pub, target_pub, epoch, valid_until, grants:
[{subject_pub, cap, expires}], sig}`, pushed by the owner daemon to one target
over an authenticated link (domain `tunlion/fleet-grants/v1`). The target
accepts it only if the signature verifies against the owner key it already
holds, `target_pub` is its own device key, it is unexpired, and it is strictly
newer in `(epoch, valid_until)` than the held set. It is kept whole in
`fleet-grants-held.json`, never merged into the capability store. A peer that
does not know the type (0.9.1) ignores it.

What applies is capped by the TARGET's local setting `fleet.owner_grants`
(`config` key `fleet_owner_grants`):

- `off`: the set is refused and not kept; a fleet sibling gets only what its
  kind implies (file transfer into the inbox).
- `files` (default): only `transfer` and `mount` entries apply; `shell` is held
  but not applied.
- `all`: `transfer`, `mount` and `shell` apply.

The setting is read at accept time and at every gate decision, so narrowing it
applies at once to a set already held (new sessions are refused; a session
already open is not re-judged). No frame sets or widens it: extra fields on a
`fleet-grants` message are ignored and outside the signature, and `fleet-policy`
carries revocations only. Local deny, revocation and certificate expiry outrank
every mode. Threat statement: under the default a stolen owner key can grant
transfer and mount, which it could already reach by enrolling a device; shell
only on devices whose own owner chose `all`.

## Access model (design for, not yet implemented)

**Status: DESIGN FOR. Nothing below is implemented.** It is normative for the
implementation PRs in `docs/design-access.md` (section 19), which also has the
user flows and formats. The Python reference model `proofs/access_model.py`
(a required Proof step) states the same rules; the Rust engine must reproduce
`proofs/access_vectors.json`. When it lands it **retires**, with no
compatibility kept: the capability store and CapOps (section "Capability
ledger" and the cap header), owner-signed fleet grant sets and
`fleet.owner_grants`, pair secrets as access, invitation files, roster v1,
DeviceCert v1, and the requests store. Until then the sections above govern.

Kept from today: every signed object is verified locally before it counts; a
uid alone is never authority; nothing received over the network changes a
device's local settings or switches.

- A1 **Two layers.** A device grants access to itself from itself (device
  layer), including pairing people by a short or long code. Any device mints
  a long code with its device key: it offers grants on that device only, asks
  for grants on the guest, carries the minter's device-key fingerprint (which
  the guest checks against its PAKE), a lifetime and an expiry (at most 7
  days), lives in the minter's memory only, and works once (marked used before
  anything is signed); each side signs only about itself, the guest only what
  it accepted, and a service the guest opens is published under the code's
  own service ID (minter key, code, service), which the guest refuses if it
  already publishes it. Every live grant the engine would match for the
  other party applies with the new pair (whoever signed it), and the
  redemption shows them.
  Fleet-wide actions (enrol, auth keys, remove, freeze, groups, fleet rules,
  links, owner keys, remote nevers) need owner proof.
- A2 **Credentials by rank.** Passkeys and the phrase are rank 2, owner-device
  keys rank 1. The phrase is required until a passkey exists; genesis is the
  phrase, else the first passkey. A credential's rank is capped at its adder's;
  only rank 2 adds rank 2, and only rank 2 removes any credential; ranks are
  evaluated rank 2 first; the phrase is removable only while another passkey
  remains. A rank-1 key is cut when its device, or its adder or the adder's
  device, is cut, back to rank 2. Rank-2 freezes and removals never lapse; a
  rank-1 key's lapse when it is cut or removed, unless re-signed at rank 2.
  Credential changes are never batched.
- A3 **Freeze is monotone.** No timestamp decides it. Rank-2 freezes and
  removals stand first; a rank-1 key's freezes, removals and unfreezes count
  unless its device was cut at rank 2. An unfreeze names the freeze's hash and
  is signed by a credential of at least its rank not held on the frozen device;
  a passkey freeze is final (the device returns only as a new key). Nothing a
  cut device's keys sign counts otherwise.
- A4 **Grants only allow.** Yes if any live, unrevoked grant allows it, unless
  the target's never switch is on. A grant counts when signed by the target for
  itself, or with owner proof for a device of that mesh (unless the device
  takes only local decisions). A connect grant names a service by ID and counts
  while the latest publish of that service by its device is live; names
  decide nothing. The inbound filter allows a packet to a port when any live
  service on that port allows it (else it asks for the bare port).
  A `Revoke` names a grant's hash and is signed by its signer, the target, or
  owner proof.
- A5 **Lifetimes cascade.** A grant ends with the introduction or enrolment it
  rests on; owner-proof objects end with the mesh (enrolments, key joins,
  grants, links, group and service tags); only rank 2 signs a `Mesh`; a
  device's own pairs and grants do not end with the mesh, and freezes,
  removals, revokes and remote nevers stand. A linked mesh's members are
  inside only while a live `Link` and our mesh both are.
- A6 **No automatic chaining.** An outsider reaches a device only through a
  pair that device signed (direct or `introduced_by`), or a mesh link made with
  owner proof.
- A7 **Never switch.** A device's never (or a remote never set with owner
  proof, which only narrows) wins over every rule. Owner devices are closed to
  shell unless admin opens it there. A passkey's temporary exception (same
  mesh) lets one subject through for its lifetime and never changes the switch.
- A8 **Exposure.** Outsiders reach only published services and granted verbs,
  and route nothing. Inside the mesh any listening port is
  reachable by devices enrolled with owner proof, unless the device chose
  "only what I expose", the default on owner devices; key-joined devices reach
  only what grants name. The stateful per-peer inbound filter enforces this: a
  foreign source passes only as the return of a flow we opened through that
  peer, or a related ICMP/ICMPv6 error embedding such a flow; all our interface
  addresses (enumerated live, both families) get the engine's port decision;
  other overlay addresses are dropped; anything else needs a route grant held
  by one of our devices, and nothing is routed to our own addresses, the
  overlay (v4, v6), loopback, link-local, multicast or broadcast; strict
  parsing; drops counted.
- A9 **Fail closed for outsiders.** A mesh device that has not heard from its
  mesh (a verified object or gossip exchange from a current member enrolled
  with owner proof) within the
  window (default 24 h, per mesh) refuses outsiders. Devices in no mesh are
  exempt. A device without a real-time clock uses the latest signed time it
  holds as a floor.
- A10 **Auth keys** enrol a presenting device into the key's groups only (not
  Everyone), within uses and expiry. The token is `tlk_` + key ID + secret; the
  signed record lives in the mesh. A redemption is the joiner's signature, with
  the key derived from the secret, over (key ID, its device key, the admitting
  member's nonce, time), re-verified by every receiver, and recorded by a device
  enrolled with owner proof that is not cut. Use counts are settled by recorder
  time. Key-joined devices are explicit-only peers and never count as hearing
  from the mesh. A key never carries owner powers.
- A11 **Batches** are confirmed on a separate screen that renders the exact
  bytes it signs; they count whole or not at all and never carry credentials.
- A12 **Requests** grant nothing until answered; the signed answer is
  re-checked, grants exactly what it shows (narrower, or wider only when shown),
  and clears everywhere. Only introduced parties ask, and not for what is
  already allowed. Expiry 24 h (1 h for shell); a re-ask replaces; rate-limited.
- A13 **Gossip and history.** Every device passes on every object it accepts.
  Each device's history is a hash chain whose head is gossiped; a rewrite below
  a held head is reported to every device that can confirm owner actions.
  Detection is made by receivers.
- A14 **Non-interactive parity.** Every prompt has a flag; a non-TTY never
  blocks on a prompt and fails with the flag to pass; `--json` output and exit
  codes are stable. Agents queue owner actions; only a human confirms them.
- A15 **Auto-mesh.** An auto-mesh link between two devices enrolled with owner
  proof opens only when each end's engine, over the objects that end holds,
  counts the other as enrolled with owner proof. After each insert a device
  closes, for both ends, every link whose peer its engine no longer counts
  (not only peers a Freeze or Remove names). A device whose own objects no
  longer enrol it still links with a device whose engine enrols it and which
  its own engine enrols. Key-joined devices are not auto-meshed. Model:
  `proofs/fleet_automesh_model.py` (mutants `one-sided`, `sweep-named-only`,
  `self-lapsed-refuses`).

## Shadow accounting classes

Shadow mode decides on the legacy fold and records what the flip WOULD do, so
the classes must be separated or a stricter flip reads as a broken one. Four,
each with its own counter and its own verdict text:

- **BREAKAGE** -- legacy ALLOWED, the capability layer DENIES, and the subject
  IS covered (ceiling or explicit grant). Counted `la_denied`, logged
  `CAP-SHADOW CRITICAL`, and it is the only class that blocks the flip. A
  CRITICAL means "a covered, legitimate population would lose access".
- **cap-narrows-legacy** -- legacy ALLOWED, the capability layer DENIES, and the
  subject is NOT covered by anything (no ceiling, no grant). Counted
  `la_narrowed` (never `la_denied`), logged at Info. This is the flip CLOSING a
  legacy hole where mere pairing sufficed -- e.g. a peer that hellos as a
  ceilinged device's name -- so it is intended, and it must not pollute the
  breakage signal. Deliberately excluded from `flip_ready`.
- **pending-proof** -- legacy ALLOWED, the layer DENIES, and the only obstacle is
  that the link's possession proof has not settled. Logged at Info. The flip
  admits the open once the link is Proven, so a transient reconnect is not
  breakage; the settle path above exists to wait exactly that transient out.
- **WIDENING** -- legacy DENIED, the layer AUTHORIZES: opens the flip will newly
  permit. Counted `ld_authorized`, never gated (a hard zero would forbid the
  point of the migration), but it MUST be enumerated in the flip commit.

`ceiling_admitted` is informational alongside them: opens admitted by the
enrolment ceiling without an explicit grant, i.e. the population the flip newly
permits. Reviewed, not gated.

## Settle-then-evaluate for shell-class opens

DECIDE FIRST, park second. Every shell-class open runs the live gate before
anything else; the settle layer only ever sees an open the gate ALREADY
denied. An allow is never parked, so every existing allow -- including a
secret-paired, shell-granted peer with no resolved certificate, which the
capability layer admits in shadow mode -- behaves exactly as it did before
this feature existed. What parks is a DENY that may have been caused by an
unproven binding: the open is held up to `gate.settle_ms` (registry,
default 2000, hard max 5000) and re-decided on the settled state.

Parking is conditioned, not automatic. A denied open parks only when ALL of:
the binding is not Proven; the link carries a resolved device key that
maps to a local device record (an unknown key cannot become Proven and must
not occupy budget); the device is not certificate-revoked; the peer is not
explicitly denied; and budget remains. Otherwise the live verdict stands
and the caller emits it (with its usual access-request tell). A denied open
with no resolved key at all also keeps its live verdict -- there is nothing
for a hold to bind to.

- A parked open carries (pid, device key, link GENERATION, kind, frame,
  sid, settle deadline). Release requires the SAME generation proven for
  the SAME device key. The generation check is load-bearing: a reconnect or
  repair swaps the transport under an existing link (and its sids restart
  per mux), so a hold keyed by pid+key alone could fire into a transport
  that never carried the challenge, or answer a parked sid that now belongs
  to an unrelated stream.
- Three stale outcomes, each denied with its own reason: the peer re-keyed
  (device key changed), the link was replaced (newer generation, even for
  the same key), or the link dropped. A close is sent only when the live
  generation still matches the parked one; otherwise the denial is local
  only, because the peer's stream died with its old link and the parked sid
  may now name somebody else's stream.
- Bounds: at most 2 parked opens per link, 32 per daemon; excess denies
  immediately with "identity settling, retry".
- Timeout denies with "identity not proven within N ms; retry" (never
  silently, never as success). One log line per outcome (parked with the
  gate's own reason, proven-in-N-ms re-drive, timed-out, replaced, dropped,
  bound-hit). While anything is parked the loop ticks at 100ms instead of
  2s, so a proof dispatched this iteration is acted on promptly rather than
  up to two seconds late.
- Applies to exec-open, pty-open, ssh-sign-request and l2-open (forward).
  Forward parses and validates its port range BEFORE the gate, so an
  out-of-range port keeps its own immediate denial instead of parking.
- AUTO-TRUST CLASSES, DISTINCT ON PURPOSE: `scoped_in_bounds` is the
  SCOPE DEFAULT class (a transfer into the drop dir, a forward to an exposed
  port) and has always auto-authorized a same-owner Proven device in BOTH
  modes. The enrolment CEILING is a separate input and authorizes a
  deliberate-tier action (shell/exec/pty/ssh-sign) only in authoritative
  mode. It still counts as *would-allow* in shadow accounting, because the
  flip PERMITS those opens rather than breaking them: classifying them as
  denials produced a false BREAKAGE alarm on a population the flip is meant
  to admit. Shadow decisions are unchanged by construction -- shadow always
  decides on the legacy fold. The ceiling class needs no LINK trust: it is
  owner-signed policy plus a Proven possession proof (and the identity may
  never be revoked), so a fleet sibling admitted without the legacy
  `trusted` flag is exactly the case it exists for.
- KNOWN DEVIATION, deliberate: for ssh-sign the settle denials use their
  own retryable reasons rather than the intentionally-generic "ssh-sign
  refused". The generic wording exists so a denied peer cannot oracle which
  check failed; the settle reasons reveal only that the link was not
  identity-proven, which the peer already knows about itself, and they are
  what lets a client retry cheaply on the warm link instead of re-running
  the full ceremony.
- Re-drive calls the SAME handler the live path uses, which re-gathers
  every input fresh (identity, denied, ceiling, certificate revocation,
  liveness), so a revoke that lands during the hold denies at re-drive.
- FUTURE WORK, not built: the cleaner shape is client-side (the client
  waits for a "proven" acknowledgement before sending the open), which
  would remove the server-side hold entirely.
## L3 overlay state (`addr --json`, `devices --json`, `expose`)

A derived overlay address is an identity, not a route. Every machine-readable
command that mentions one now carries the LIVE endpoint state:

```json
"l3": {"state": "ready|down|starting", "mode": "kernel|userspace|none", "reason": "..."}
```

- `ready` is emitted only after the daemon's `MeshTunnel` endpoint exists, so
  `dial` and `bind` can actually work. It is never inferred from a stored or
  key-derived address.
- `down` means no endpoint exists; `reason` is a short operator-facing cause.
- `starting` is a transient startup state and must not be treated as `ready`.
- `mode` distinguishes the kernel TUN/Wintun path from the userspace smoltcp
  netstack, and `none` when there is no endpoint.
- `addr --json` puts the object at the top level. `devices --json` puts it at
  `data.l3` (it describes the LOCAL machine, shared by every row).
- Text `addr` prints the address but explicitly says it is identity-only when
  the state is not `ready`. `addr --v4` still prints the bare address, with the
  same warning on stderr.
- `expose <port>` exits zero only after the daemon records that exact port as
  BOUND (the port accepts on the overlay). A saved-but-unbound request exits
  nonzero with the bind failure or the missing-endpoint reason. `expose --list`
  marks each port `[bound]` or `[NOT bound: ...]`.
- The userspace path binds through the same `MeshTunnel::bind` and needs no TUN.
  It has NO kernel route: native tools reach `<peer>.mesh` only via
  `tunlion forward <peer>:<port> --socks` or `L3::dial`.
- The daemon reconciles `expose.json` on a short tick even where there is no
  unix control socket (Windows), so `expose` is verified on every platform.

## `filament-peerloop::l3` — the overlay library (embedding)

The CLI daemon is now a caller of this library, not the owner of a second copy.
Enable Cargo feature `l3` (it implies `mesh`). The public API is:

```rust
use filament_peerloop::l3::{L3, L3Mode, L3Options, PeerLink};

let tunnel = L3::start(cidr, mtu, Some(identity), L3Mode::Userspace)?; // no TUN
let listener = tunnel.bind(9110).await?;       // overlay listener (kernel or netstack)
let stream   = tunnel.dial(peer_addr, 9110).await?;
let addr     = tunnel.addr_of("bob").await;    // verified peer only
let verified = tunnel.is_verified_peer(src).await;

let link = PeerLink::new(tunnel.clone());
let stream = link.open_overlay("bob", 9110).await?; // resolve + verify + dial
```

- `L3::start(cidr, mtu, identity, mode)` is the whole surface an embedder needs.
  `L3::start_with(..., L3Options)` additionally supplies advertised prefixes,
  signaling carve-outs, a `LogSink` and the PERSISTED announce-sequence counter
  (the CLI passes its file-backed counter; the default is in-process and honest
  about it).
- `L3Mode::Userspace` needs NO TUN, no CAP_NET_ADMIN and no `/dev/net/tun`; it
  runs the in-process smoltcp netstack behind the same `bind`/`dial`. `Auto`
  tries the kernel TUN then falls back; `Kernel` fails rather than silently
  switching planes.
- `PeerLink::open_overlay(name, port)` resolves a petname through the verified
  route table, refuses an unknown/unverified name, and only then dials. It never
  accepts a caller-asserted address.
- The host trait boundary is unchanged: the receive loop still asks
  `HostServices::l3_start`, and `l3_state_report` publishes the live
  `{state,mode,reason}` record. The library never calls back into the CLI.
- Kernel TUN backends remain per-OS (Linux `/dev/net/tun`, macOS utun, Windows
  Wintun, Android) and are selected only in `Kernel`/`Auto`; the userspace path
  gates on no OS device at all.

## Certify (`tunlion certify <device>` -- NeedsReview exit)

A NeedsReview device has a record but no stored certificate and is trusted
in full. `certify` ends that state atomically: it re-proves identity AND
writes a capability ceiling in one owner-side transaction, then tells the
owner exactly what changed in one plain sentence.

- CONTINUITY (load-bearing, not incidental): the minted cert's `device_pub`
  MUST equal the pairwise-known key from the device's existing record.
  Mismatch refuses with "this is not the device you paired with" and
  demands a fresh pairing code. There is deliberately no `--force` and no
  `--trust-new-key` in v1: a name-squatting impostor is exactly the case
  this command exists for, and any override would be the attack.
- ONE SIGNER: the DeviceCert is minted through `DeviceCert::certify` with
  the owner key -- the same call enrollment and renewal use. No second
  signing path may exist; a new signer is a defect, not a feature.
- NO WINDOW: the tier change (uncertified-full-trust to certified-with-
  ceiling) and the ceiling write happen under one lock on the owner side.
  Any failure leaves the record byte-identical to before (pinned by a
  test that injects a store-write failure between the two steps).
- DEFAULT SCOPE IS EMPTY AND SAID PLAINLY: with no `--scope` the command
  prints "<name> certified; can do nothing until you grant". Scoping goes
  through owner-signed CapOps only; nothing in this command writes to the
  cap store from the network.
- DELIVERY: the certified device receives its cert over the authenticated
  link as `identity-cert-delivery { cert }`. The receiver accepts it ONLY
  if (a) the cert's subject device_pub equals the receiver's OWN
  device_pub, (b) the signature verifies against the owner public key the
  receiver already trusts from pairing/enrolment, (c) the cert is not
  expired, and (d) it does not downgrade: a replayed OLDER cert (lower
  serial/issued-at than the stored one) is refused. Otherwise the frame
  is dropped with a logged reason and NOTHING is written. This is the
  same validation the renewal-ack persist path performs, so the frame
  adds no new network write into the identity store beyond one the
  contract already permits.
- PENDING DELIVERY: the owner keeps a "cert issued, not yet delivered"
  flag on the device record. Redelivery is idempotent (the receiver
  applies (a)-(d) and treats an identical cert as a no-op), and the
  pending state is visible in `devices` ("certified, cert not yet
  delivered") so the owner is never confused by a device that still
  presents as uncertified elsewhere. If the device is offline,
  certification still completes locally and the cert is delivered on
  next contact; until then the owner-side ceiling already governs what
  it can do to us.
- AUDIT: one issuance line (name, device_pub fingerprint, scope, expiry).
  `devices` drops the NEEDS REVIEW tier immediately; `doctor` stops
  nagging for it.
