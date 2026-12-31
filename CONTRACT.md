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

### Link protocol version

Two builds link only when they run the same link protocol, on every path:
direct QUIC (ALPN `filament-direct/2`, one value offered and accepted) and
WebRTC (the channel key exchange, `filament_pair::channel::VERSION` 2, one
value accepted). There is no compatibility mode (owner decision 2026-12-24:
the fleet is migrated, not mixed). A peer of another version is refused at the
handshake, visibly: the direct handshake fails with `no_application_protocol`
(`DIRECT-VERSION-REFUSED`, said on the end that detects it), and the end of
the channel key exchange that reads the other version's message refuses with
"the other device runs version N of the link key exchange, this one runs 2;
update both devices" and holds that refusal under the peer's name. An
answerer that refuses an offer of another version first writes an answer
header carrying its own version, so the offerer says the same sentence. A
pairing ceremony refuses a peer of another build at its first frame: PAKE
frames carry `v: 4` (`filament_pair::WIRE_VERSION`), and any other is
refused with "the other device runs a tunlion version without the current
pairing key exchange; update both devices, then pair again".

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
- A browser is a device with a key (below, "Browser device keys"), but it
  cannot join a fleet. A CLI `add` that asked for "another device I own" and
  completes with a browser is a successful pairing, not a failed enrolment: it
  exits 0 and says that a browser cannot join the fleet. A native peer that
  offers no key, or offers one that does not prove possession, still fails.

### Browser device keys

- A browser holds one Ed25519 device key, made with WebCrypto as
  non-extractable and kept in IndexedDB (`frontend/src/lib/deviceKey.js`). It
  travels as a self-certificate (`userPub == devicePub`), which names the key
  and grants nothing: what the browser may do on a device is that device's
  engine decision, from the `Pair` and grants a pairing by code made for the
  key. Clearing site data makes a new key, a new device that starts with
  nothing. Ed25519 only (Chrome and Edge 137+, Firefox 129+, Safari 17+); a
  browser without it holds no key, answers `identity-unavailable`, and is
  refused by every device.
- **Proof on every link, bound to the link.** To `identity-nonce-challenge`
  `{nonce, receiver_device_pub}` the browser answers `identity-expose`
  `{v:2, binding_type:3, nonce, cert, possession_sig}`: a signature over
  `filament_id::possession_msg(0x03, link_binding, scope User, caps "transfer",
  cert hash, its key, receiver key)`, where `link_binding =
  SHA-256("filament-identity-link-binding-v1\0" || u32be len(lo) || lo ||
  u32be len(hi) || hi || nonce)` over both DTLS fingerprints of the link
  (uppercased, sorted, as the SDP gives them, algorithm prefix included). A
  proof verifies on no other link and for no other challenge. Vectors:
  `proofs/browser_key_vectors.json`. The DEVICE end anchors the binding: it
  takes exactly one fingerprint per description and checks the peer's DTLS
  certificate against it, so the fingerprint it binds is the certificate of
  whoever ran DTLS with it. The browser binds nothing when a description
  carries more than one distinct fingerprint (it answers
  `identity-unavailable`).
- **Every identity proof is bound to its link.** Devices answer the same
  way (`binding_type:3`), under their owner's or joined certificate, or a
  self-certificate when they have no owner. The binding is the link's DTLS
  fingerprints, or on a direct link `EXPORTER <HEX>` (twice), where HEX is
  SHA-256("tunlion-identity-link-v1\0" || the RFC 5705 exporter both ends
  derive). A frame with any other binding type is refused. A proof holds only
  while the link rides the transport it was made on: an adoption onto another
  transport proves again, and on a link a pair record authenticates, a proof
  of a key other than the record's is refused.
- **Sending to a browser.** A send to a record marked `provesKey` challenges
  the link the same way and offers only on a link that proved the recorded
  key; a link that holds the pair secret but not the key receives nothing.
- **Linkability, accepted.** The browser proves the same key to every device
  that challenges it, so those devices can tell its visits apart from other
  browsers'. They already can by the pair secret; the key adds no new reach.
- **Pairing.** After the PAKE confirmation (which binds the same two
  fingerprints), `add`/`pair` challenges its browser partner over signaling and
  does not complete until the key is proven (15 s), else it fails and stores
  nothing. It then records the browser's certificate with `provesKey: true`
  and signs a `Pair` for the key and, made under it, a grant for each verb of
  `--allow` (default files; any other value is refused before a code is
  shown), all ending together: `--expires`, else 24 h. Pairing the same key
  again revokes what earlier pairings of it granted, so the new pairing
  starts with only its own grants. A native outsider pair is recorded the
  same way (default 24 h). An owner-proof grant names no pair, so `pending
  add grant --from device:K` is refused unless K is a member of the mesh (or
  its enrolment is queued in the same batch); an approved request is made
  under the asker's live pair, and refused when it has none.
- **Never inferred.** A record marked `provesKey` is never resolved from its
  stored certificate after a pair proof: the pair secret is readable by the
  page and the key is not, so only a link that proved the key has it.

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
  `direct.rs` (ALPN `filament-direct/2` only; exporter MAC over the pair
  secret). On a primary link, data frames and the control frame that ends a
  stream ride a second, lower-priority unidirectional stream. There is no
  one-stream mode: a build of `filament-direct/1` offers no ALPN in common and
  fails the handshake (`no_application_protocol`), said as a version refusal
  on this end (see "Link protocol version").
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
  Secrets the daemon was started with (`TUNLION_JOIN_KEY`, proxy credentials,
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
- SHELL GATE: an exec stream is allowed exactly where a shell is allowed:
  the receiver asks the access engine `Use(Shell)` for the link's
  authenticated device key, and a peer the engine refuses gets the open
  refused, the same verdict a shell attempt receives. Exec adds no new trust
  -- it rides the shell grant.
- WARM EXEC (initiator side, Unix): a CLI process MAY ask a local `up` daemon
  to carry the exec over a link it already holds, via the control socket's
  `exec` op. The daemon sends the SAME `exec-open` over that link, so every
  receiving-side rule above (shell gate, revocation, identity) runs unchanged at request time. The daemon MUST use the existing
  link and its existing per-peer mux: opening a second link defeats the point
  and is non-conformant. LINK KIND: a link carries a warm exec only when this
  daemon holds it, its far end said it is the target device's daemon (its
  `caps` carry `"daemon": true`), and the target device's identity is proven
  on that link's current transport (a pair proof, a fleet hello verified
  against that transport's channel binding, an exact authenticated LAN
  reservation, or a key-name match on the device key that transport
  authenticated; a transport adopted later is
  proven again before it carries one). The transport kind is not a
  criterion: a direct QUIC, LAN, WebRTC or relayed link that meets this
  carries the exec, so a device reached only over WebRTC is reached warm. A
  link to a command process of the device (`shell`, `exec`, `send`, whose
  far end sends no daemon `caps`) and a link whose identity is not proven
  never carry one. If no such live link exists, the daemon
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
  auto tier and `warm-max` cap remain the only pool, so exec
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

## Access decisions

Every daemon access decision (shell, exec, ssh-sign, folders and mount, files
and sync, forwards, installing an advertised route) is one question to the
access engine (`tunlion-access`) over the verified objects this device holds
(docs/design-access.md sections 3, 17 and 18). The daemon's adapter is
`filament_peerloop::access_gate`. The peer is named only by the device key its
link authenticated; a user id is never a device key. No capability file, grant
set, pair secret, launch flag or setting allows anything. A device with no
access store refuses every daemon open. A terminal, an exec, a forwarded
stream, a mount and a sync each ask the same question again on every recheck
(the shared revoke-recheck cadence) and end when the answer turns to no: a
revoked grant, a grant whose end has passed, a freeze or the never switch ends
them. Sending files asks `files`; mounting asks `folders`; a sync asks `files`,
or `folders` when it may delete on the receiver.

A link is not authority. A frozen or removed peer's fleet hello is refused
from a cut snapshot refreshed on the overlay input cadence (seconds); a hello
inside that window is admitted to the link only, and every open on it still
asks the engine, which already counts the freeze.

An access request is filed under the asker's authenticated device key, and an
approval grants exactly that key; the name the owner is shown is never
resolved again.

## MASQUE CONNECT-IP for enrolled clients (feature `connect-ip`, setting `connect-ip`, off by default)

A standard CONNECT-IP client (RFC 9484 over HTTP/3, RFC 9297 datagrams) joins a device's overlay. Built only
with the cargo feature `connect-ip`; the listener runs only while the setting `connect-ip` is on. Details:
docs/design/masque-connect-ip.md.

- **Endpoint.** Its own UDP socket, default port 4437, ALPN `h3`. Separate from the direct link: the
  `filament-direct/3` and `filament-pair/1` ALPNs and their listener are not touched.
- **TLS.** TLS 1.3 only, key exchange `X25519MLKEM768` only (a classical-only client cannot complete the
  handshake). The server's identity is a listener key of its own (`connect-ip-tls.pk8` in the config
  directory, mode 0600, never overwritten), separate from the device key. The client MUST present a
  certificate with an Ed25519 key; it is proved (CertificateVerify) and not trusted: whose key it is, and
  what it may do, is the access engine's answer for that key. A client pins the server key by the SHA-256 of
  its SPKI, read on the serving device (`status --json`, `datagrams.connect_ip.server_pin_sha256`).
- **Object.** `client_enrol` (owner-signed; body `key`, `until`, `name`), made by `add <name> --for
  connect-ip`. A client is a subject of `connect` and `route` grants and of nothing else: no files, folders
  or shell, not in any selector (all, group, default, pattern), never a router.
- **Session.** One CONNECT-IP request per connection (`:protocol connect-ip`, `capsule-protocol: ?1`). The
  server answers 200, sends ADDRESS_ASSIGN with the client's overlay address (IPv6, derived from its key; an
  ADDRESS_REQUEST is answered with that address) and ROUTE_ADVERTISEMENT with this device's address and the
  prefixes the engine says the client may route (IPv6 only; an exit needs an owner key of rank 2 or more).
  The advertisement is re-sent when that changes and the session ends when the enrolment does. IP packets are
  datagram context 0; every one goes through the same per-packet gate as an overlay peer's. A key that is
  no client of this mesh gets its connection closed after the handshake. A new session of a key replaces the
  old. Capsules over 64 KiB, header sections over 16 KiB and more than 128 connections at once are refused.
- **Status.** `status --json` lists clients under `datagrams.clients`, never among the devices.

## Bootstrap card (fc1)

A bootstrap card is a short self-describing string that says "this key,
reachable maybe at these addresses, until this instant", signed by the
key it names. It is what `tunlion addr --card` prints, what a join key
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
- ROTATION: expiry is the only revocation mechanism. There is no revocation list and no rotation
  signal inside the card, so a compromised device key is reachable
  until every published card expires.

## ssh (`tunlion ssh`): no system ssh changes

tunlion never modifies the system ssh setup on any device: no write under
`/etc/ssh`, no `sshd_config`, `TrustedUserCAKeys` or principals edit, no
line in any `authorized_keys`, and no sshd reload or restart.

- `shell-bootstrap` `{ type: "shell-bootstrap", v: 1, ssh_port }` -- A asks
  B, through the shell gate, for B's PUBLIC ssh host keys, the account B
  serves as, and whether an sshd listens on `ssh_port`. B answers
  `shell-bootstrap-ack { hostkeys, user, sshd, ssh_port }` or
  `shell-bootstrap-deny { reason }`. B writes nothing.
- A pins the host keys in its own tunlion known_hosts and runs the user's
  own ssh client over the tunnel, with the user's own keys. A key must
  already be authorized on B; tunlion does not put one there.
- `ssh-sign-request` is retired: B refuses it with an `l2-close` naming the
  removal. No ssh certificate is issued.

## Warm forward + ssh session reuse (`nc`, `ssh`)

Every `tunlion ssh` invocation pays for a link and an ssh handshake. These
rules make the second invocation cheaper. Additive: a peer that does not
implement them behaves exactly as before, only slower.

- WARM FIRST: `tunlion nc` (the ssh ProxyCommand shape) asks the local
  daemon for a stream first (control socket, unix). On a hit, stdio bridges
  the daemon-opened stream with no new signaling and no new establishment;
  on a miss it falls back to a fresh establish with the existing clear
  errors. The fallback order (warm, then fresh) is load-bearing: callers
  must never skip the warm attempt, and a warm miss must never read as a
  refusal.
- B-SIDE ENFORCEMENT, as implemented (the security property). Revocation
  happens in B's store and A may never learn of it, so the guarantee lives on B. What ends an
  established `tunlion ssh` session:
  - Forgetting A, revoking A's device certificate, and A's delegated
    deadline passing all close it. B's L2 revoke ticker calls
    `live_session_cut` for every daemon-served stream, including the one
    `tunlion nc B 22` opens, and that check covers exactly these
    three.
  - Revoking A's shell grant (`tunlion revoke <A> shell`) also closes it:
    the same ticker calls `live_capability_cut` for the stream's shell
    capability, so an established ssh stream ends once B no longer grants
    A shell.
  - Live PTY and exec sessions end through their own rechecks.
  - `tunlion ssh` prefers L3, so this L2 ticker governs only the tunnel
    fallback.
  There is no ControlMaster or ControlPersist use, so no multiplexed
  session exists to outlive its authorization.
- WARM IDENTITY: a warm hit must reach the same verified peer identity
  a fresh establish would reach -- no reuse of a warm link to a device
  re-paired under the same name. The peer-side gate on a warm-opened
  stream is identical to the gate on a fresh one.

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
  layer), including pairing people by a short or long code.
  Fleet-wide actions (enrol, join keys, remove, freeze, groups, fleet rules,
  links, owner keys, remote nevers) need owner proof.
- A2 **Credentials by rank.** A credential's rank is its kind's, never what an
  object states and never where the key is held: the recovery phrase is rank 3,
  passkeys rank 2 (a primary-device key is a passkey held in one device's
  secure hardware, unlocked by Touch ID or the OS password; "primary" is a
  word for people, not a rule), owner keys rank 1. On macOS the CLI
  creates that key with `owner add --passkey` (no key argument) in the Secure
  Enclave behind Touch ID, and the assertion it produces verifies like any
  passkey's: the hosted origin and the presence flags are a convention the CLI
  writes, not an attestation (docs/design-access.md section 4). A key held on a
  device counts for nothing while that device is cut, at any rank: a rank-1
  freeze of the primary suspends its key until its rank-2 counter-freeze of
  the freezing key's device ends that freeze. The genesis is always the
  phrase, and the phrase is never removed and never added. A credential is
  added only by a signer of at least its rank. Only rank 3 removes a rank-2
  key; rank 2 or 3 removes a rank-1 key; nothing removes itself. Ranks are
  evaluated rank 3, then 2, then 1. A key is cut when its device, or every key
  that added it, is cut, back to the genesis. A removal names the keys,
  among those the removed key added, that keep counting (keep); nothing else
  the removed key declared counts, whenever it was signed, and so the keys
  that count only through those stop counting too, with what they did:
  freezes, device removals, enrolments and grants. A declaration by a removed
  key counts only when every removal of that key by a signer that may remove
  it keeps the declared key, so a second removal cannot add to what the first
  kept. A kept key's own declaration still needs its removed adder's
  agreeing one, and a freeze still cuts it. A removal goes by key: adding the
  same key again does not bring it back; the remedy is a new key. `owner
  remove` lists the keys the removed key added that this device knows; at a
  terminal it keeps each unless the person drops it, and with `--yes`,
  `--json` or no terminal it keeps none. It lists the freezes, device
  removals and credential removals that lift with the keys it does not
  keep, all before signing
  (model: REMOVE, REMOVED). The phrase's freezes and removals
  never lapse; a rank-2 key's lapse when a rank-3 cut removes it (its removal,
  or a freeze or removal of the device holding it or of its adder; model:
  RECOVER), and a
  rank-1 key's when it is cut or removed, unless re-signed at a higher rank.
  A key's rank and holder come from its live declarations by tier (the
  phrase's, the key's own, others'); differing declarations in the deciding
  tier poison the key, a key only other keys declared counts once it
  declares itself (its own declaration decides only where it agrees with a
  live key that added it), and only live declarations make a primary device.
  An owner key added by another key before keys declared themselves
  counts again once the device holding it declares it, agreeing with a live
  key that added it: the device does so when it next opens its access store
  (any `tunlion owner` command) and at `tunlion up`, so the daemon path
  records it too; `owner list` shows the key as waiting for its own
  declaration until then.
  Credential changes are never batched (model: RANKS, ESCALATE, KIND, HELD,
  KEYDECL).
- A3 **Freeze is monotone.** No timestamp decides it. The phrase's freezes and
  removals stand first and nothing lifts them; then rank 2's, which only the
  phrase lifts; a rank-2 key's freezes and removals count unless a rank-3 cut
  removed the key, so two rank-2 freezes of each other both hold until the
  phrase settles them; a rank-1 key's freezes, removals and unfreezes count
  unless its device was cut at rank 2 or 3. An unfreeze names the freeze's hash
  and is signed by a credential of a higher rank than the freeze's (rank 3 for
  a rank-2 freeze) or, for a rank-1 freeze, of rank 1 or more not held on the
  frozen device. Nothing a cut device's keys sign counts otherwise.
- A4 **Grants only allow.** Yes if any live, unrevoked grant allows it, unless
  the target's never switch is on. A grant counts when signed by the target for
  itself, or with owner proof (unless the device takes only local decisions).
  A `Revoke` names a grant's hash and is signed by its signer, the target, or
  owner proof; or it names an allowance's hash and is signed by the device the
  allowance opens or owner proof.
- A5 **Lifetimes cascade.** A grant ends with the introduction or enrolment it
  rests on; owner-proof objects end with the mesh; a device's own pairs and
  grants do not end with the mesh. A grant belongs to the introduction it was
  made under: a `Grant` names that `Pair` by hash (`intro`) and ends with it,
  and an outsider is allowed by a grant only when the grant names a live pair,
  signed by the target, of that subject. A new introduction (pairing again,
  same key or new) starts with only the grants made under it and never revives
  an older one; a grant naming a pair the store does not hold is not a grant
  (model: INTRO, mutant `grant-any-intro`).
- A6 **No automatic chaining.** An outsider reaches a device only through a
  pair that device signed (direct or `introduced_by`), or a mesh link made with
  owner proof.
- A7 **Never switch.** A device's never (or a remote never set with owner
  proof, which only narrows) wins over every rule. A shell into a device that
  holds an owner key is an ordinary grant, like any other verb: closed by
  default, opened by a live grant the target signed (or one made with owner
  proof, per A4), and the grant says once in prose that a shell there acts as
  its owner. An allowance (an `Exception`, made with owner proof of rank 2 or
  more) lets one named subject, an owner-enrolled member of the same mesh,
  through for one verb on one device; its end is optional (none: it stands
  until revoked). It ends when revoked, when its
  subject is frozen, or when a rank-3 cut ends the key that signed it, and it
  never changes the switch (model: ALLOWANCE).
- A8 **Exposure.** Outsiders reach only published services and granted verbs,
  and route nothing. Inside the mesh any listening port is
  reachable by devices enrolled with owner proof, unless the device chose
  "only what I expose", the default on primary devices; key-joined devices reach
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
  exempt. A device without a real-time clock uses as a floor the latest
  time signed by a live credential; no device's signed time moves it.
- A10 **Join keys** enrol a presenting device into the key's groups only (not
  Everyone), within uses and expiry. The token is `tlk_` + key ID + secret; the
  signed record lives in the mesh. A redemption is the joiner's signature, with
  the key derived from the secret, over (key ID, its device key, the admitting
  member's nonce, time), re-verified by every receiver, and recorded by a device
  enrolled with owner proof that is not cut. `join-key create` without a terminal
  (`--json`, the desktop app) and with no proof named on the command line
  signs only through the Secure Enclave key (Touch ID or the Mac password),
  the prompt naming the key: "make a join key for <groups>: <n> devices,
  until <date>" (the words inform; the touch is the boundary); with no such
  key it is refused. A proof named on the command line still signs without
  a terminal: `--phrase-file -` (the phrase piped in) and
  `--assertion-file`. On every path `join-key create` refuses a process
  carrying the served-session marker before any prompt (the same accident
  guard). The token is printed once, in that command's result. Use counts are settled by when the
  judging device first held each redemption, then by recorder time.
  Key-joined devices are explicit-only peers and never count as hearing
  from the mesh. An ephemeral membership ends on the device's departure, or
  after 30 minutes unheard. A `Left` is a member's claim about another device
  and is advisory: it counts only at a device that has not heard the lease since
  the record's time and has itself gone the window without hearing it, by its
  own evidence (model: DEPARTURE, LIVE-LINK, SINGLE-MEMBER). It never
  counts in the lease's own view (NO-SELF-EVICT): a device loses its
  membership only by its own departure, its key's expiry or revocation, or an
  owner-signed cut, and a runtime guard refuses any other path. A refused
  link on which the device proved its key is not silence (REFUSAL); a
  claim is never contact; a member signs only after a whole window awake
  and online (SLEEP-SAFE); a `Left` dated ahead of the receiver's clock is
  refused, and no device's signed time moves the trusted floor
  (NO-TIME-WARP). A departure record ends only the membership of the device
  it names: another device's departure changes nothing about this one
  (NO-COLLATERAL). A device without a working clock that is held at its floor
  does not age a stamp kept at that floor, so its departures wait until the
  floor moves (liveness only). Use counts are settled in the order each device first held
  the redemptions, so a redemption held later never displaces a device already
  admitted there (FIRST-SIGHT). Cross-member liveness is not gossiped yet. A group
  key never carries owner powers: a device that joined with one stays a
  temporary member, and there is no ask to become more. The one way a key makes
  an own device is an OWNED key, an owner-signed `OwnedKey` (own devices, the
  name, the expiry, all signed at creation): exactly one device, the earliest
  valid redemption before the expiry and any revoke, becomes one of the owner's
  devices under that name, with no owner online; an owner device then signs its
  `Enrol` on its own, with no prompt (model: OWNEDKEY, WITNESS). Every device
  lists the owner's devices from their signed `Enrol`s, record or not.
- A11 **Batches** are confirmed on a separate screen that renders the exact
  bytes it signs; they count whole or not at all and never carry credentials.
- A12 **Requests** grant nothing until answered; the signed answer is
  re-checked, grants exactly what it shows (narrower, or wider only when shown),
  and clears everywhere. Only introduced parties ask, and not for what is
  already allowed. Expiry 24 h (1 h for shell) from when that request was
  made; a re-ask replaces it and restarts the clock; rate-limited. Routing,
  the one-touch card, the owner override, lockdown, withdraw and the temporary
  guest's end are in "Requests: two kinds today, one model to come" below.
- A13 **Gossip and history.** Every device passes on every object it accepts.
  Each device's history is a hash chain whose head is gossiped; a rewrite below
  a held head is reported to every device that can confirm owner actions. Only
  the contiguous prefix is judged: a gap above the held head (entries still
  arriving after a restart) is incomplete, not a rewrite, while a gap at or
  below it, a fork, or a mismatch at the held head is still reported. A
  duplicate sequence number is a fork wherever it sits. Alerts are evidence,
  display-only: they withdraw when the alerted sequence later verifies
  contiguously under a held head. Two limits are accepted: a gap that never
  fills stays silent (the held head does not advance, so withheld
  entries are never credited), and a rewrite that is reverted before the next
  exchange, or a fork branch deleted after the fact, cannot be told apart from
  a transient gap and leaves no alert. Detection is made by receivers.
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

## Requests: two kinds today, one model to come

Two kinds of request exist in this release. Both are listed by `tunlion
requests` (and shown in the window and the tray) and answered with `requests
approve|deny <id>`; the id picks the kind.

- **Signed requests** (`Request` objects, the model this section describes):
  filed today for the use of another device's network or exit node (route
  asks, `signed_requests::file_route_ask`). Who asks, for what, which device,
  how long and a note are signed by the asker and gossiped like every object.
  The id is the request's hash, a hex prefix of at least 8 digits. Approving
  grants exactly what was asked; `--for` picks a length the card offers.
  `--allow` picks nothing here, so `requests approve <id> --allow <cap>` on a
  signed request is refused with a usage error rather than ignored.
- **Consent asks** (the target daemon's consent store, `requests.json`,
  `list-pending`; filed by `cli/src/access_ask.rs` when a refused `shell` or
  `exec` asks from the menu or with `--request`). They are not signed objects
  and live only on the target daemon. The id is 1 to 20 decimal digits.
  `--allow` names the capability granted (it must match the ask; the daemon
  checks) and `--for` the window. The routing, the one touch and the owner
  override below do not apply to them.

`requests approve|deny <id>` takes the signed request when the id has a signed
id's shape and a held signed request matches it, else the consent ask
(`signed_requests::answers_signed`, the one function that decides it). After
this release the consent asks move to signed requests and the consent store
is deleted: then one model serves the CLI, the window, the popover, the browser
and the phone, a client differs only in how it waits, and a refusal creates
the same signed request everywhere. Until then the rules below are the signed
requests'.

- **Routing picks the shortest path to yes; tunlion chooses, never the asker.**
  (a) When the asker can authorize right there, the target owner's primary key
  on that primary or a passkey at hand on any device, the card is shown at once
  and the one touch signs it; the action continues, with no "do it yourself?"
  question. (b) Otherwise the target device's person gets the card (window,
  tray, notification, `tunlion requests`). (c) A headless target has no
  registered acceptance UI, and unknown liveness counts as headless, so the
  target owner's primary gets the card; an owner with no primary leaves it
  with the target's person. The asker sees one waiting line naming who has the
  request; Esc withdraws it, and the action resumes on accept.
- **The one touch is the card.** The signed answer equals what the card showed:
  its verbs within the ask, a length the card offers, and the end it signs is
  the end it shows. The card offers 1 hour, today, 7 days and 30 days; a plain
  length the ask named is offered first when it is at most a year, and today
  ends at the next local midnight. One click grants the asked length when it is
  at most 30 days, and 1 hour when the ask named none or no end; otherwise the
  owner picks. No end is never offered. The signer is the target device (its
  local person accepted on it) or the target owner's person; the asker, the
  asker's own device and any other person count for nothing.
- **Owner override.** The owner approves from anywhere for the owner's own
  devices and so overrides the local person; other people's devices decide for
  themselves. A local decline closes that request, and a re-ask is a new card.
- **The use of a device's network is asked like any access.** A device that
  wants another device's network (a subnet the router reaches) or wants it as
  its exit node asks with the same signed request: its grant is the route grant
  from the asker on the router, with exactly the asked prefix, and the card
  says "phone asks to use studio's network 192.168.1.0/24" or "phone asks to
  use studio as exit node". Only the owner approves it, from any device with
  owner proof; the router's own device key never does, since what a router says
  it reaches proves nothing (it may decline). An exit ask (`0.0.0.0/0` or
  `::/0`) is approved only at rank 2 or more (a passkey, Touch ID or the
  recovery phrase): an answer signed with the owner key held in a file counts
  for nothing, that key is never an exit's one touch, and the approve question
  defaults to no. A route ask lives 24 hours, and lockdown refuses it with no
  card. Its answer becomes the router's route grant only while the request is
  accepted by it, decided from the set of signed objects in any order. Model:
  REQ-ROUTER and REQ-EXIT (mutants `router-key-grants`, `exit-rank1-grants`,
  `exit-one-touch-primary`).
- **Lockdown** is the target's own state and is checked before any route. For a
  request it refuses the request verbs that are not files: shell and folders get
  no card, while files are allowed, and an answer made meanwhile is recorded and
  usable when lockdown ends. No incoming answer and no remote approval switches
  it off.
- **Lockdown in the engine** (LOCKDOWN). `tunlion set lockdown on` is a device's
  own setting: local only, never synced, and no signed object sets or clears
  it. While it is on, the device refuses every inbound ask but files, as
  LOCKDOWN, whatever it granted or a passkey signed elsewhere: shell and exec
  (and so ssh), folders and every folder sync, every connect (port forwards,
  published services, the LAN rule, loopback) and every route through it,
  refused packet by packet at its own filter (a device installing a route
  through it cannot know its lockdown). Temporary access is refused too, with or
  without an access store. `tunlion set lockdown on` ends every served
  session (shells attached or detached, exec, forwarded streams, syncs,
  temporary access) before it returns, and, best effort, every process those
  sessions started, including ones that left their session (`setsid`,
  `nohup`): every process in a session or process group recorded at spawn,
  and their descendants (Linux and macOS; on Linux also a process that started
  with the served-session marker). Temporary access served outside the daemon
  ends within about a second. Files to it, relay transit and its own outbound
  asks are unaffected.
- **Lockdown off takes the owner's approval** (the guarantee; the sweep above
  is best effort). Turning it on takes nothing. Turning it off takes a person
  at the device: `tunlion set lockdown off` signs a fresh, single-use
  challenge the daemon issued (purpose, challenge, device key) with an owner
  credential that needs a person (a passkey: Touch ID, Windows Hello, a
  security key or a phone; or the recovery phrase), and the daemon verifies it
  before it clears lockdown. The owner key held in a file does not count: any
  process running as the user can read it. A settings-file edit to off, or a
  removed latch, is ignored and logged; a replayed approval is refused.
  The owner may also start it from another of their own devices: `tunlion set
  lockdown off --device <name>` (or the menu's "Turn lockdown off on <name>")
  asks the target, over the authenticated link, for a challenge; the target
  issues one only to a proven same-owner sibling, the owner approves at their
  own device (the prompt names "turn lockdown off on <name>"), and the target
  verifies the approval against its own owner credentials, as above. The
  frames carry `v: 2` and a request `id` the answer echoes; an answer with no
  id, an id nobody on that link asked for, or another version is dropped. A
  challenge is bound to the link that drew it, and an approval uses it up only
  once its signature verified. Success is the target's own answer naming the
  key the link proved and its lockdown now off, never the mere absence of a
  refusal. Each device tells its proven same-owner siblings, and nobody else,
  whether it is locked down; `tunlion devices` shows it while the link to
  that sibling lasts, and no access decision reads it.
  Without a terminal (`--json`, as the desktop app runs it), both forms
  are approved only through the Secure Enclave key, which asks a person at
  every signature: Touch ID, or the Mac login password (the key's
  user-presence check accepts either). The system prompt names the action
  ("turn lockdown off on <name>", or "on this Mac"), with the name as this
  device resolved it. There is no recovery-phrase prompt and never a key
  held in a file on that path; with no such key it is refused as before. A
  process carrying the served-session marker is refused before any prompt:
  an accident guard only (a process can drop the marker with `env -u`, or
  as a `setsid` orphan). The boundary is the person's touch (or password)
  at every signature, and only that: the prompt's words come from the
  caller (the helper shows the reason it is handed), so they inform the
  person and protect nothing. Limit, as with the terminal path: any process
  running as the user can raise that prompt, with any words.
  Without a terminal and without Touch ID it is refused with prose. A restart finds the latch, or
  failing that the lockdown journal's last "on" with no approved "off" after
  it, and starts in lockdown. Limit: a process running as the user that stops
  the daemon and removes the latch, the journal and the settings line before a
  restart is not stopped by this, and neither is one that replaces the tunlion
  binary itself; full protection needs the daemon running under its own
  account. On Windows the recovery phrase approves for now (Windows Hello signing
  is not in the CLI yet).
- **Withdraw** closes the request: Esc on the asker's waiting line leaves nothing
  that can be accepted later, and an answer to it counts for nothing. The client
  sends Esc as a withdraw; an asker's own decline is not an answer (the model
  accepts a decline only from the target or its owner), so a client that offers
  the asker a decline must send the withdraw.
- **Expiry.** A request lives 24 h, 1 h for a shell ask, counted from when that
  request was made; a re-ask supersedes the old one and restarts the clock, and
  an answer after its TTL counts for nothing.
- **The temporary guest's card** shows the end its temporary access allows; its
  request ends with that access and its grant never outlives it.
- One open request per thing, notes one short line. Model:
  `proofs/access_model.py` (the REQ-* invariants and a mutant for each); the
  engine's replay of its `--request-route-vectors` table lands with the engine
  port in M2. Not modelled here (client work, M3 to M5): the waiting line and
  auto-resume, the rate limit, note text, the phrase prompt as a one-touch
  fallback, and the target carried in the answer.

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
  It has NO kernel route: native tools reach a device by name only via
  `tunlion forward <device>:<port> --socks` or `L3::dial`.
- Device names (kernel overlay): a device answers to its bare name and to
  `<device>.<mesh label>` (the mesh root's 10-character base32 label, for
  local resolution only), and `<device>.<local mesh name>` when the owner set
  one (`tunlion set mesh-name`). The daemon answers them at
  `fdf1:1af7:c30d::53` from the TUN loop, and the OS routes only those domains
  there, searching `b.<mesh label>` (Linux: systemd-resolved per link, from a
  root daemon only; Windows: NRPT rules and the adapter suffix; macOS: the
  network helper's key). A name two devices share resolves to nothing; a bare
  name that resolves elsewhere on the host (hosts file, upstream DNS) is not
  served bare. Nothing is written to /etc/hosts or resolv.conf.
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
