# WireGuard link: the second implementation of tunlion's link interface

Status: DESIGN for owner approval. No product code. Written 2026-12-19
against origin/work/fresh-mesh at 638fb2378.
Companions: docs/design/quic-link-extraction.md (the QUIC implementation of
the same interface, branch work/quic-link-extraction-doc; its section 2.3 is
the interface draft this document implements), docs/design/quic-over-turn.md
(the TURN relay socket), docs/design/wireguard-edge.md (WireGuard peers that
are not tunlion devices; independent of this document).

Paths: `transport/` is `crates/filament-transport/src/`, `peerloop/` is
`crates/filament-peerloop/src/`.

---

## 0. Summary

The owner wants tunlion's link pluggable: the same tunlion (verbs, access,
pairing, roster, L3) over either a QUIC link or a WireGuard link. This
document is the WireGuard side.

| Question | Answer |
|---|---|
| What is shared | One link interface (section 1), one candidate exchange, one race and `path_rank`, one TURN relay socket, one liveness verdict (`LinkLiveness`), one control lane above the link |
| WireGuard engine | kernel WireGuard where tunlion has network-admin rights (Linux module, Windows WireGuardNT); boringtun in userspace elsewhere (macOS, Android, no-privilege Linux) |
| Streams | one TCP connection per stream inside the tunnel, between the two overlay addresses: kernel TCP in kernel mode, smoltcp (already a dependency) in userspace mode. QUIC inside WireGuard is a measured alternative, not the default |
| Identity | the WireGuard static key and a static ML-KEM key are derived from the device seed; the device key stays the only identity |
| Post-quantum | PSK0 from a static-key ML-KEM-768 exchange carried in the offer, then ephemeral ML-KEM over the in-tunnel control stream every 120 s, chained |
| Access in kernel mode | the engine compiles its decisions into an nftables ruleset (Linux) or WFP filters (Windows); unknown first packets go to userspace once (Linux); one producer; a differential test against `Engine::decide`. It is also why kernel WireGuard is safe to run at all |
| NAT and relay | the same candidates, punch, TURN socket and race. Kernel WireGuard supports only Lan and Direct paths; Punched and Relayed paths run boringtun over the shared PathSocket, so every path-class change is a new generation (make before break) |
| Deleted | the tunlion-to-tunlion kernel carrier of today (cli/src/wg.rs, peerloop/wg_exchange.rs, transport/direct/wg_psk.rs, the `wireguard` setting's current meaning) and ADR-0001 |

---

## 1. The link interface (agreed with the QUIC lane)

This text is the shared interface as merged by the QUIC lane
(docs/design/quic-link-extraction.md holds the same text; if they ever
differ, that file wins and this one is corrected). The WireGuard lane asked
for two changes: a per-kind setup blob in the offer (accepted as
`Offer.setup` / `offer_setup`), and an in-place path move for kernel
WireGuard (withdrawn in favour of the split in 5.3, which keeps one upgrade
mechanism).


One small trait crate, `tunlion-link` (working name), that both
implementations depend on and that depends on neither quinn nor any WireGuard
library: only `bytes`, `tokio::io` traits and `std::net`. Everything above it
(verbs, access, pairing, roster, the L3 pump, the link manager and its
verdict) sees only this. It replaces `trait Transport`
(`crates/filament-transport/src/net.rs:701-929`), whose QUIC leaks
(`open_stream` returning quinn types at `:859`, `quic_connection` at `:905`,
`as_any` downcasts at `:838`) go.

### 1.1 Types

```rust
/// The peer's Ed25519 device key: the only identity a caller sees.
pub struct PeerKey(pub [u8; 32]);

/// How the link proves the peer. Mesh: device keys under owner enrolment.
/// Pair: the pair secret (today's MAC over the TLS exporter,
/// transport/direct.rs:27-29, :290).
pub enum Auth { Mesh, Pair([u8; 32]) }

/// One way to reach a peer, as gathered and exchanged today
/// (transport/direct/candidates.rs).
pub enum Candidate {
    Host(SocketAddr),
    Reflexive(SocketAddr),
    Relay { server: String, addr: SocketAddr },
}

pub enum PathKind { Lan, Direct, Punched, Relayed { server: String } }
pub struct PathInfo { pub kind: PathKind, pub local: SocketAddr, pub remote: SocketAddr, pub rtt_ms: Option<u64> }

/// THE rank of a path, best first. The race and the link manager's
/// link_order both call this and nothing else ranks paths.
pub fn path_rank(kind: &PathKind) -> u8;

pub struct Generation(pub u64); // one per Link object; LinkLiveness is per generation
pub struct Binding(pub [u8; 32]); // unique to this link; not reproducible by a relay or a MITM
```

### 1.2 The path seam (shared, below both kinds)

```rust
/// A UDP-like socket. Plain, punched and TURN-relayed sockets implement it once.
/// Batch-shaped (the shape of quinn's AsyncUdpSocket, but our own types) so a
/// fast implementation can use sendmmsg/recvmmsg and UDP GSO/GRO.
pub trait PathSocket: Send + Sync {
    fn poll_send(&self, cx: &mut Context, batch: &[Transmit]) -> Poll<io::Result<usize>>;
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>>;
    fn max_segments(&self) -> (usize, usize); // (send, recv) GSO/GRO segments; 1 = none
    fn may_fragment(&self) -> bool;           // false only when DF holds end to end (gates PMTUD)
    fn kind(&self) -> PathKind;
    fn local_addr(&self) -> SocketAddr;
    fn lost(&self) -> bool;                   // latched: the path is gone (relay allocation lost)
}
pub struct Transmit<'a> { pub to: SocketAddr, pub contents: &'a [u8], pub segment_size: Option<usize>, pub ecn: Option<u8> }
pub struct RecvMeta { pub from: SocketAddr, pub len: usize, pub stride: usize, pub ecn: Option<u8> }
```

Candidate gathering, STUN, the punch (peerloop/holepunch.rs) and the TURN
relay pool (transport/relay/) produce PathSockets. A kind that cannot run on a
PathSocket (kernel WireGuard owns its own socket) declares which PathKinds it
supports; the race offers it only those.

### 1.3 Opening a link

```rust
#[async_trait]
pub trait LinkKind: Send + Sync {
    /// The only per-kind step of the race: handshake and prove the peer over one
    /// socket to one remote within a budget. Returns only a PROVEN link.
    async fn connect_on(&self, sock: Arc<dyn PathSocket>, remote: SocketAddr,
                        req: &OpenReq, budget: Duration) -> Result<Arc<dyn Link>, OpenError>;
    /// Links peers opened to us, already proven against an expected peer.
    async fn accept(&self) -> Result<Arc<dyn Link>, OpenError>;
    fn supports(&self, kind: &PathKind) -> bool;
    /// Per-kind setup bytes for OUR offer to `peer`, carried opaquely by the
    /// caller's signaling next to the shared candidates. QUIC: empty. WireGuard:
    /// an ML-KEM-768 ciphertext to the peer's published static ML-KEM key, so the
    /// first handshake already has a post-quantum PSK.
    async fn offer_setup(&self, peer: &PeerKey, allowed: &PathSet) -> Result<Bytes, OpenError>;
}

/// What one end signals to the other. `candidates` come from the shared
/// gatherer; `setup` from the kind. The caller never reads `setup`.
pub struct Offer { pub candidates: Vec<Candidate>, pub setup: Bytes }

/// Shared: gather our candidates for the allowed path set (host, srflx, our
/// relay allocation), add the kind's setup bytes.
pub async fn local_offer(kind: &dyn LinkKind, peer: &PeerKey, allowed: PathSet) -> Result<Offer, OpenError>;

pub struct OpenReq {
    pub peer: PeerKey,
    pub auth: Auth,
    pub remote: Offer,                     // theirs, from signaling (the link never signals)
    pub allowed: PathSet,                  // e.g. relay-only under --relay, no relay under --no-relay
    pub sockets: Vec<Arc<dyn PathSocket>>, // ours: host, punched, relay
    pub role: Role,                        // Initiator | Responder, from the polite rule
    pub budget: Duration,
}

/// Shared, one function for every kind (today's race_connect_legs + pick_preferred):
/// try every (socket, candidate) pair the kind supports, rank by path_rank,
/// take rank 0 at once, else the best at the end of the grace.
pub async fn open(kind: &dyn LinkKind, req: OpenReq) -> Result<Arc<dyn Link>, OpenError>;
```

### 1.4 The link (one generation)

```rust
#[async_trait]
pub trait Link: Send + Sync {
    fn peer(&self) -> PeerKey;
    fn generation(&self) -> Generation;
    fn binding(&self) -> Binding;  // what l3-announce and fleet-hello sign over
    fn path(&self) -> PathInfo;

    // Reliable ordered byte streams, one per sid; the send_frame sid mux goes.
    async fn open_stream(&self) -> Result<Stream, LinkError>;
    async fn accept_stream(&self) -> Result<Stream, LinkError>;

    // Unreliable datagrams: one IP packet each. Never blocks, drops under pressure.
    fn send_datagram(&self, pkt: &[u8]) -> Result<(), DatagramError>; // TooBig{max} | Closed
    async fn recv_datagram(&self) -> Result<Bytes, LinkError>;
    fn max_datagram(&self) -> usize; // current value; may change with PMTU

    // Heartbeat lane: separate from streams AND datagrams; the peer answers only
    // while its receive loop makes progress (transport/heartbeat.rs).
    fn send_probe(&self, nonce: u64) -> Result<(), LinkError>;
    fn take_ack(&self) -> Option<HeartbeatAck>;
    fn note_loop_progress(&self, now_ms: u64);

    fn events(&self) -> EventStream; // LinkEvent, in order, this generation only
    fn close(&self, why: CloseReason); // chosen close: the peer sees Closed, not Lost
}

pub struct Stream { pub send: Box<dyn StreamSend>, pub recv: Box<dyn StreamRecv> }
pub trait StreamSend: AsyncWrite + Send + Unpin {
    /// End the send direction; resolve when the peer's LINK LAYER acked every
    /// byte (today's drain_finish). Application delivery acks stay above the link.
    fn finish(&mut self) -> BoxFuture<'_, Result<(), LinkError>>;
    fn reset(&mut self, code: u32);
}
pub trait StreamRecv: AsyncRead + Send + Unpin { fn stop(&mut self, code: u32); }

pub enum LinkEvent {
    Ready,                                   // transport up, peer proven
    Roamed(PathInfo),                        // same generation, peer's address moved (NAT rebind)
    Lost { reason: LossReason, lived_ms: u64 }, // the network ended it (feeds flap memory)
    Closed { by_peer: bool },                // an end chose to close
}
pub enum LinkError { Lost, Closed, Refused, TooBig { max: usize } }
```

### 1.5 Rules every implementation keeps

1. `open`/`accept` return only a proven link: the peer holds the private key of
   `PeerKey` (and the pair secret for `Auth::Pair`), bound to `binding()`.
2. A link reports what happened (events), never a verdict. `LinkLiveness`
   (crates/filament-proto/src/link_liveness.rs) stays the one verdict, fed by
   events and heartbeat acks: `usable_for_continuity()` and `answering()` mean
   the same on every kind. `is_alive`, `is_dead`, `heard_ms`,
   `keepalive_silence_ms`, `idle_ms`, `sever`, `quic_connection`, `as_any` go.
3. Changing path CLASS (relay to direct, direct to relay, one relay allocation
   to another) is ALWAYS a new generation opened beside the old one, make
   before break, driven by the link manager (as #1352/#1353/#1357 shipped).
   The only in-place change is `Roamed`: the same path class, the peer's
   address moved (NAT rebinding, QUIC migration of the client, WireGuard
   endpoint roaming). Roamed never changes `path_rank`.
4. Relay is a PathSocket, never a link kind.
5. Streams carry no framing of the link's; a verb writes its own header.
6. Heartbeats never share the datagram queue; a datagram is an IP packet.
7. Errors are typed; never a timeout reported as a refusal.

### 1.6 Why these choices

- **Separate trait crate.** WireGuard must not depend on quinn, and tunlion
  must be able to compile with either kind alone.
- **New generation for every path-class change, in-place only for roaming.**
  QUIC v1 cannot do the upgrade in place: only the client migrates, quinn
  migrates by rebinding the whole shared endpoint, and quinn 0.11 has no
  multipath (docs/design/quic-over-turn.md 4.3). Make before break is already
  the shipped mechanism and the one the verdict is built around (one
  LinkLiveness per generation). Allowing two forms of upgrade would give the
  link manager two code paths for one decision. Roaming is different: it is
  not an upgrade, the caller does not drive it, and both kinds get it free.
- **Events, not an is_dead latch.** A latch is a second verdict; the owner of
  the verdict should hear facts. The latch's one use (warm reuse must not pick a
  dead link) reads the verdict instead.
- **PathSocket below, not a LinkStack per kind.** The race, gathering and the
  TURN pool are written once; a kind supplies `connect_on` only. The socket is
  batch-shaped so the fast path (GSO, sendmmsg) is not designed out.
- **Offer = shared candidates + opaque per-kind setup.** Lets the WireGuard kind
  put a post-quantum PSK ciphertext in the first message without the caller or
  the QUIC kind knowing about it. The QUIC kind leaves it empty: its PQ
  exchange is in the TLS handshake (X25519MLKEM768).
- **No export_secret.** The WG PSK export from a QUIC session (wg_psk.rs)
  exists only because WireGuard rides beside QUIC today; once WireGuard is a
  link kind it has its own PSK input and the export goes.

### 1.7 Agreed with the WireGuard side

- `binding()` for WireGuard: link_secret = the PSK derived from the offer's
  ML-KEM exchange (plus the pair secret when `Auth::Pair`); binding =
  HKDF(link_secret, label || transcript)[..32], new per generation. The Noise
  hash is not used (the kernel does not expose it).
- Streams over WireGuard: one TCP connection per stream inside the tunnel
  (kernel TCP in kernel mode, smoltcp in userspace), with a pre-opened pool.
- Heartbeats over WireGuard: a reserved UDP port on the overlay address, gated
  by loop progress, same framing. Not ICMP, which the kernel answers while the
  daemon is wedged.
- WireGuard consumes the same TURN allocation through PathSocket.
- Kernel WireGuard `supports()` only Lan and Direct; Punched and Relayed use
  userspace WireGuard (boringtun) over the shared PathSocket, so a path-class
  change stays a new generation (rule 3). Section 5.3 shows how the two
  engines coexist for one peer during the overlap, and the conditions.

---

## 2. WireGuard as a link

### 2.1 Two modes

```
  KERNEL MODE (Linux with CAP_NET_ADMIN, Windows admin)

   tunlion daemon (userspace)                       kernel
   +-----------------------------------+            +---------------------------+
   | control lane, verbs               |  TCP       | tunlion0 / wg iface       |
   |   -> kernel TCP sockets ----------+----------> |  WireGuard (module/NT)    |
   | probe UDP socket on overlay addr -+----------> |  nftables / WFP (compiled |
   | rule compiler (one producer) -----+--rules---> |   from Engine::decide)    |
   | NFQUEUE reader (first packets) <--+--queue---- |                           |
   +-----------------------------------+            +---------------------------+
   L3 packets: kernel to kernel, no userspace hop. Lan and Direct paths only.

  USERSPACE MODE (macOS, Android, Linux without privilege; and, on every
  host, any Punched or Relayed path)

   tunlion daemon
   +-------------------------------------------------------------------+
   | boringtun Tunn per peer (per path while moving)                   |
   |   <- PathSocket (host / punched / TURN relay socket)               |
   | decrypted IP packets -> gate.inbound -> Engine::decide (today's)  |
   |   -> smoltcp (streams, probe port)  or  -> TUN (L3)               |
   +-------------------------------------------------------------------+
```

The mode is chosen per generation, never from a flag: kernel mode when the
process can run kernel WireGuard (the same runtime check style as
cli/src/wg.rs:38 `usable`) AND the path is Lan or Direct (`supports()`);
userspace mode otherwise. A kernel-capable host therefore runs userspace
generations on punched and relayed paths, which is where the extra hop
already is.

### 2.2 Kernel versus userspace engines

| | Kernel (Linux module, WireGuardNT) | boringtun | wireguard-go |
|---|---|---|---|
| Throughput | multi-Gbps, GSO/GRO, multi-core | single session single-threaded; to be measured (P3) | multi-Gbps with GSO/GRO |
| Fits our pump | no pump: the kernel moves packets | sans-IO `noise::Tunn` (encapsulate, decapsulate, timers) over our `PathSocket` | owns its TUN and socket; per-packet FFI to reach our gate |
| Language and build | none (a netlink/`wg` call) | Rust crate | cgo archive: a second runtime and GC in the daemon |
| Access enforcement | compiled rules in the kernel (section 4) | today's userspace gate, unchanged | would need its tun.Device to call our gate |
| Platforms | Linux, Windows (WireGuardNT), FreeBSD | all | all |
| Maintenance | upstream kernel | slow upstream releases; Mullvad maintains a fork (GotaTun, 2025), to be evaluated | active |

Recommendation: kernel where available, boringtun elsewhere, wireguard-go not
used. macOS has no kernel WireGuard, so macOS is always userspace mode.

### 2.3 Addressing inside the tunnel

The tunnel carries the overlay. Each end's inner addresses are its existing
overlay addresses (crates/filament-overlay/src/lib.rs:86 v6, :134 v4), and
`AllowedIPs` for a peer is exactly its own /128 (and /32), plus any prefixes
a route rule lets it carry (the existing signed `routes`, lib.rs:608). So a
WireGuard link carries, on one session:

- streams: TCP between `[self overlay]:any` and `[peer overlay]:STREAM_PORT`;
- probes: UDP to `[peer overlay]:PROBE_PORT`;
- L3: every other packet between the two overlay addresses (and routes).

`STREAM_PORT` and `PROBE_PORT` are two reserved ports on the overlay
address, owned by the daemon. They are the control plane: no access rule
gates them (as today, where no rule gates the link's own control path), and
the compiled kernel rules always accept them for a proven peer's address.

### 2.4 Streams

| Option | Stream open | Flow control | Costs | Verdict |
|---|---|---|---|---|
| One TCP connection per stream (kernel TCP or smoltcp) | 1 RTT (SYN) | per stream, by construction | a handshake per stream; kernel TCP is excellent, smoltcp has no SACK and a basic congestion controller | default |
| One TCP connection, our own mux (yamux-like) | 0 RTT after the first | needs a credit scheme of our own | head-of-line blocking across verbs: one stalled transfer delays a keystroke | rejected |
| QUIC (quinn) inside the tunnel, over a UDP flow between the overlay addresses | 0 RTT for a new stream on a live connection | per stream | encryption twice, two congestion controllers stacked, and the QUIC link's code inside the WireGuard link | measured alternative (P2) |
| gVisor netstack | 1 RTT | per stream | Go | rejected for the same reason as wireguard-go |

Mitigation for the stream-open round trip: the stack keeps a small pool of
pre-opened, idle TCP connections per link (two by default) so `exec` and
`shell` do not pay the SYN. Whether the pool is needed is decided by P1
(exec latency); it is not built unless P1 shows the cost.

`finish()` (resolve when the peer's link layer acknowledged every byte):

| Where | How |
|---|---|
| Linux, kernel TCP | `shutdown(SHUT_WR)`, then wait until `SIOCOUTQ` (unsent plus unacknowledged bytes) reads 0 |
| smoltcp | send queue empty and every byte acknowledged (`send_queue() == 0` after close) |
| Windows, kernel TCP | no exact equivalent; `shutdown` then wait for the peer's FIN (an approximation) |

The app-level delivery-ack that `send` already uses stays the truth above the
link, as it is for QUIC (`drain_after_delivery_ack`, net.rs:729).

Who listens: in kernel mode the daemon binds `[own overlay]:STREAM_PORT` and
`:PROBE_PORT` on the kernel stack; in userspace mode the smoltcp interface
(peerloop/l3/tun/netstack.rs) terminates only those two ports and hands every
other packet to the L3 gate.

### 2.5 Datagrams

`send_datagram(pkt)` writes one IP packet: in kernel mode to the TUN, from
which the kernel routes it into WireGuard (no userspace on the data path for
the peer; `send_datagram` is only used by the userspace L3 pump, which in
kernel mode is replaced by kernel routing); in userspace mode to the peer's
`Tunn`. `max_datagram_size` is the tunnel MTU (1420 on a 1500 path, lower on
the relay: section 5). WireGuard drops a packet whose inner source is not in
the sender's `AllowedIPs`, which is the same check the overlay's
address-is-key rule makes.

### 2.6 Probes

A UDP datagram to `[peer overlay]:PROBE_PORT` carrying the existing
heartbeat framing (transport/heartbeat.rs; the version-15 frame QUIC uses).
The peer's daemon answers only while its receive loop makes progress
(`LOOP_ANSWER_BOUND_MS`, heartbeat.rs:16). Not ICMP echo: the kernel answers
ICMP while the daemon is wedged. WireGuard carries only IP packets, so a
reserved non-IP datagram type is not possible.

### 2.7 Identity: one source

The device seed is the only identity secret. From it:

```
  device seed (Ed25519)  ---- device key (PeerKey), signs everything, as today
        |
        +-- HKDF("tunlion/wg-static/v1")  -> X25519 secret -> WireGuard static key
        +-- HKDF("tunlion/mlkem-static/v1") -> 64-byte seed -> ML-KEM-768 keypair (deterministic keygen)
```

The two public keys are published in the device's own signed record (a
device is believed about itself, so no owner proof is needed) and in its
fleet-hello. A peer's WireGuard key is therefore looked up from the roster
by its device key, and a WireGuard handshake from a static key that is not
in a verified record is dropped before it costs anything.

Considered: the Ed25519-to-X25519 birational map (one scalar for signing and
DH, no published WireGuard key needed). Rejected: it uses one secret scalar
in two protocols, and the derived-key form costs only one more field in a
record we already sign. Both keep a single identity source.

### 2.8 Proof of peer and channel binding

```
  link_secret  = PSK0                        (section 3.2: both ML-KEM secrets, plus the pair secret for Auth::Pair)
  binding      = HKDF(link_secret, "tunlion/wg-link-binding/v1" || transcript)[..32]
  transcript   = both device keys, both WireGuard keys, both ML-KEM ciphertexts, generation
```

- The WireGuard handshake completes only when both ends hold their static
  key (Noise IK) and the same PSK0, so a completed handshake proves the peer
  holds the WireGuard key derived from `peer()` and knows `link_secret`.
- `link_secret` needs both ML-KEM secret keys (and the pair secret when
  there is one): a relay or a signaling MITM never has it. Tampering with an
  offer makes the two PSK0s differ, so no handshake completes (denial, not
  impersonation).
- Each generation runs fresh encapsulations, so `binding` is new per link.
- This replaces `WgPsk`'s dependence on a QUIC connection.

---

## 3. Post-quantum

### 3.1 The threat

WireGuard's handshake is X25519 only. A recorded handshake can be decrypted
later by an attacker with a quantum computer unless the PSK is secret to
that attacker. QUIC links already negotiate X25519MLKEM768
(transport/direct/wg_psk.rs:12). ML-KEM-768 is already a dependency
(libcrux-ml-kem 0.0.12, crates/filament-pair/Cargo.toml:40).

### 3.2 Bootstrap: the first handshake is already post-quantum

```
  A                                   signaling                         B
  local_offer:                                                local_offer:
   (ct_ab, ss_ab) = Encap(B.mlkem_pub)                         (ct_ba, ss_ba) = Encap(A.mlkem_pub)
   Offer{candidates, setup: ct_ab} ------------------------->  ss_ab = Decap(B.mlkem_sec, ct_ab)
   ss_ba = Decap(A.mlkem_sec, ct_ba) <-----------------------  Offer{candidates, setup: ct_ba}

  both: PSK0 = HKDF(sort(ss_ab, ss_ba) || pair_secret?, "tunlion/wg-psk0/v1" || transcript)
  both: install PSK0 for the peer, then WireGuard handshake (Noise IKpsk2)
```

Each side sends one ciphertext, independently, so simultaneous open needs no
ordering. The ML-KEM keys here are static, so PSK0 alone has no
post-quantum forward secrecy against a later theft of an ML-KEM secret; the
rotation below adds it, and WireGuard's ephemeral X25519 keeps classical
forward secrecy throughout.

### 3.3 Rotation, Rosenpass-like

Over the in-tunnel control stream, the initiator role (`polite`) runs an
ephemeral ML-KEM-768 exchange; both ends set

```
  PSK(n+1) = HKDF(PSK(n) || ss_ephemeral(n+1), "tunlion/wg-psk-rotate/v1" || n+1 || transcript)
```

Timing:

| Event | When |
|---|---|
| Rotation starts | every 120 s (WireGuard's REKEY_AFTER_TIME), offset by 10 s from the last handshake so it lands before the next rekey |
| New PSK installed | both ends, on the confirm message of the exchange |
| First use | the next WireGuard handshake; the initiator triggers one at once after installing |
| Overlap | WireGuard keeps the previous session keypair until the new one is confirmed, so data flows through the switch |
| A handshake fails on a PSK mismatch (one end installed, the other did not) | the initiator retries after REKEY_TIMEOUT (5 s) with the previous PSK, kept for one period; a second failure ends the generation (`Lost`) and the link manager redials with a fresh offer |
| Old PSKs | zeroed after the next successful handshake |

Rosenpass itself is not used: it is a separate daemon with its own UDP
port and its own key distribution, all of which tunlion already has.

---

## 4. Access enforced in the kernel

### 4.1 Why

In kernel mode, packets from a peer arrive on the WireGuard interface and
are delivered by the kernel. The userspace gate (peerloop/l3/gate.rs:339,
`inbound`) never sees them. So in kernel mode the engine's decisions must be in the
kernel, or the mode does not ship.

### 4.2 One producer, renderers with no logic

```
  signed store + local state + world
             |
             v
     Engine (tunlion-access)  -- decide(t, s, ask) is still the only evaluator
             |
             v
     compile(view) -> RuleSet           ONE producer, in tunlion-access
       { per subject address: any-port | ports | routes(prefixes) | none,
         until (earliest end), control ports always,
         unknown: queue }
             |
     +-------+-----------+--------------------+
     v                   v                    v
  nft renderer       WFP renderer        (userspace mode: no renderer;
  (Linux)            (Windows)            the gate asks decide per packet)
```

- `compile` enumerates what `decide` answers for every known subject
  address against this device: for each, any-port, a port list (published
  services, loopback relays excluded), routed prefixes, or nothing. Each
  element carries the earliest end of the rule it rests on.
- Renderers translate the `RuleSet`; they contain no decisions (a
  source-scan guard: no module but the renderers writes nft or WFP, and the
  renderers read only `RuleSet`).
- Nothing unknown is allowed by default: a subject the store does not know,
  or a question `compile` cannot enumerate, renders as `queue` (Linux) or
  `drop` (Windows).

### 4.3 Linux: nftables

```
table inet tunlion {
  set any   { type ipv6_addr; flags timeout; }                 # subject may reach any port
  set port  { type ipv6_addr . inet_service; flags timeout; }  # subject . port
  set route { type ipv6_addr . ipv4_addr; flags interval,timeout; } # subject . routed dst (v6 twin too)
  chain input {
    type filter hook input priority -10; policy accept;
    iifname != "tunlion-wg" accept
    ct state established,related accept
    udp dport $PROBE_PORT accept ; tcp dport $STREAM_PORT accept   # control plane
    ip6 saddr @any accept
    ip6 saddr . th dport @port accept
    queue num $Q
  }
  chain forward { ... the same for routed packets, against @route ... }
}
```

- Element timeouts are the rule ends, so expiry acts in the kernel at the
  second it is due, with no userspace action.
- A view change (rule, revoke, freeze, lockdown) re-renders the whole table
  in one `nft -f` transaction (atomic), then deletes conntrack entries of
  flows the new view refuses (`conntrack -D` by source and port). This also
  closes, for kernel mode, the "an admitted flow outlives its rule" gap
  noted in the WireGuard edge doc.
- First packet of an unknown flow: NFQUEUE to the daemon, which asks
  `Engine::decide` once, issues the verdict, and if allowed adds the element
  so later flows stay in the kernel. Bounded queue; on overflow the packet
  drops (fail closed).
- Lockdown renders as the table with only the control ports and established
  flows of this device's own making.

### 4.4 Windows: WFP

WireGuardNT exposes an interface LUID; the renderer installs WFP filters at
the inbound transport layer matching that interface with remote-address and
local-port conditions, in one WFP transaction per view change, under a
dynamic session so they vanish if the daemon dies. There is no first-packet
queue without a callout driver, so anything `compile` cannot enumerate is
dropped. Expiry is a daemon timer re-rendering at each `until`.

### 4.5 macOS

No kernel WireGuard exists on macOS, so macOS always runs userspace mode and
the existing userspace gate enforces. pf is not needed. Listed so nobody
builds a pf renderer for a mode that cannot occur.

### 4.6 The differential test

The claim to prove: for every packet, the kernel's verdict equals
`Engine::decide`.

1. Pure tier (fast, in CI): a model of the rendered ruleset's semantics
   (`RuleSet` evaluated as nft would: set membership, timeouts, the queue
   fallthrough answered by `decide`) against `decide` over generated stores,
   subjects, ports, routes and times. The rulebook fuzzer's stores
   (proofs/rulebook) feed it.
2. Kernel tier (build-1 netns, nightly): the same generated cases rendered
   into a real nftables in a namespace; packets crafted from a peer
   namespace through a real WireGuard interface; observed delivery (a
   listener per port) compared with `decide`. Every disagreement is a red.
3. Mutants that must be killed: an element without its timeout, a missing
   conntrack flush, a renderer that orders the queue rule before the sets, a
   control-port rule widened to all ports.

### 4.7 The existing carrier

The existing opt-in carrier is not built on 4.2 to 4.6 and is deleted in
stage 0 (section 7). Kernel mode ships only with the compiler, the renderers
and both tiers of the differential test in place.

---

## 5. NAT traversal and relay

### 5.1 Reused unchanged

Candidate gathering and filtering (transport/direct/candidates.rs), STUN and
the punch (peerloop/holepunch.rs), the TURN relay socket
(transport/relay/socket.rs from the QUIC-over-TURN work), the allocation pool
and its rotation, the race and `path_rank`. WireGuard is a consumer of
`PathSocket`s like QUIC.

### 5.2 Per path, per mode

| Path | Userspace mode | Kernel mode |
|---|---|---|
| LAN / direct (a host candidate answers) | boringtun over the host socket | kernel WireGuard: its own socket talks to the candidate; `connect_on` sets the endpoint and waits for a handshake and a probe ack within the budget |
| Punched | boringtun over the punched socket, exactly as QUIC uses it | not supported (`supports(Punched)` is false): userspace generation |
| Relayed (TURN) | boringtun over the relay socket | not supported: userspace generation |

The cost of this split, stated: a cross-NAT pair that only ever punches never
gets kernel speed. In exchange there is no loopback TURN shim, no raw-socket
STUN tap on the kernel's WireGuard port, and one upgrade mechanism for both
kinds.

WireGuard packets over TURN are plain UDP, so ChannelData carries them
unchanged. The tunnel MTU over a relay is reduced by the ChannelData header
(4 bytes) and the TURN leg's own overhead (TCP or TLS when UDP to the server
is blocked: section 5 of quic-over-turn.md); `max_datagram_size` reports it.

### 5.3 Path changes, roaming, and two engines for one peer

Every path-class change is a new generation opened beside the old one (rule
3 of section 1.5). Roaming (same class, the peer's address moved) is the only
in-place change, reported as `Roamed`.

| Change | What happens |
|---|---|
| Relay or punched to direct | generation N (boringtun) keeps carrying; generation N+1 (kernel WireGuard) is opened, verified with a handshake and probe acks, adopted, then N is closed |
| Direct to relay (the direct path died) | N+1 is a boringtun generation on the relay socket; N is closed when it is `Lost` |
| Relay rotation | a new boringtun generation on the new allocation, make before break |
| Lan to Direct, or Direct to Lan, on a kernel-capable pair | two kernel generations at once: see condition 3 below |
| NAT rebinding on the same path | WireGuard roaming heals it; the stack emits `Roamed` |
| Path lost | the probe lane's verdict decides (REKEY_ATTEMPT_TIME, 90 s, is far too slow); the stack emits `Lost { lived_ms }` |

**Can kernel WireGuard (N+1) and boringtun (N) coexist for one peer key
during the overlap?** Yes, under four conditions, each checked in the
prototype (P6):

1. **Handshakes do not collide.** The two engines hold the same static key
   pair but are separate responders on separate sockets (the kernel's
   WireGuard port, and boringtun's PathSocket). Each keeps its own per-peer
   state (handshake timestamp replay check, sessions, counters); a packet
   reaches only the engine whose socket it was sent to. Nothing in the Noise
   protocol needs the static key to be unique to one responder.
2. **Inner packets are routed per generation, not only by destination.**
   Both tunnels carry the same inner addresses (the two overlay /128s), and
   the kernel routes by destination. So:
   - the new generation's verification traffic (its probe socket and its
     control stream) is marked (`SO_MARK`), and an `ip rule fwmark` selects a
     table whose overlay route is the WireGuard interface;
   - on the responder, replies leave by the interface the flow arrived on:
     an nftables rule copies the input interface into the conntrack mark and
     back to the packet mark on output (the usual reply-by-same-interface
     pattern), so the probe ack proves the NEW path;
   - generation N's streams and probes stay inside the daemon (smoltcp),
     never on the kernel stack, so they never meet the kernel's routing;
   - adoption is one atomic `ip route replace` of the peer's /128 (and v4
     /32) from `tunlion0` to the WireGuard interface: the "move sends at a
     frame boundary" step for L3. Release closes N.
3. **Two kernel generations to one peer need two interfaces.** A Lan to
   Direct change between two kernel-capable ends is a class change, so it is
   a new generation, and one WireGuard interface holds one peer entry per
   key. The stack keeps two interfaces (`tunlion-wg0`, `tunlion-wg1`, each
   with its own UDP port advertised in the offer) and alternates generations
   between them, blue/green. The same private key on two interfaces is
   allowed by the kernel.
4. **Reverse-path filtering.** IPv4 strict `rp_filter` would drop a packet
   arriving on the WireGuard interface while the main route to its source
   still points at `tunlion0`. The stack sets loose mode (2) on the tunlion
   interfaces only; IPv6 has no `rp_filter` sysctl.

If any of these fails in P6, the fallback is the in-place move this lane first
proposed (one kernel peer entry, the endpoint switched, `PathMoving` events),
and the interface would need it back.

Access during the overlap: generation N's packets pass the userspace gate
(`Engine::decide` per packet), generation N+1's the compiled kernel rules
(section 4). Both come from the one engine and one compiler.

---

## 6. The control channel

| What | Where it lives | Notes |
|---|---|---|
| Discovery, offers (candidates plus `setup`), relay credentials | the signaling server, as today (transport/net/signaling.rs) | the offer gains the opaque `setup` blob (CHANGE A) |
| Identity proof of the link | the link itself (section 2.8): Noise IK with static keys bound to device keys in signed records, plus PSK0 | `peer()` is proven before the link is returned |
| fleet-hello (membership, names), l3-announce (overlay routes) | the control stream: the first stream on every link, any kind, signed over `channel_binding()` | unchanged messages; they move from `send_control` to a stream |
| PSK rotation | the control stream, WireGuard only | section 3.3 |
| Heartbeats | the probe lane | section 2.6 |

The control stream is opened by the `polite` initiator right after the link
is returned, and is the stream the link manager watches for the peer's
hello; everything after it (verbs) opens its own stream.

---

## 7. What is deleted, kept and reused

| Item | Fate |
|---|---|
| cli/src/wg.rs (kernel carrier: `usable`, `create_iface`, `configure_peer`, `adopt_peer`, stale withdrawal) | deleted as a carrier. The pieces that are not carrier logic move into the WireGuard stack's kernel backend: the runtime capability probe (`usable`, :38, including the 15-character name lesson), interface create and teardown, the dump parser, the stale-peer rules (`withdraw_stale`, :508) |
| peerloop/wg_exchange.rs (key and port swap over an established QUIC link) | deleted: keys come from signed records, ports from the offer |
| transport/direct/wg_psk.rs (PSK from a QUIC exporter) | deleted: PSK0 and rotation replace it |
| The `wireguard` setting (cli/src/settings.rs:204) and its handlers (recv/dispatch/handlers/control_identity.rs:246, :338; phases/upkeep.rs:236) | the meaning "carry overlay traffic to direct peers over kernel WireGuard" is deleted. Which link kind runs is a separate owner decision (Q1) |
| ADR-0001 | superseded by this document and quic-link-extraction.md |
| proofs/wg_psk_model.py | kept as the starting point for the rotation model (P5 there: a new key must not inherit a route before its own handshake) |
| peerloop/l3/tun/netstack.rs (smoltcp) | reused for userspace-mode streams and the probe port |
| l3/gate.rs, tunlion-access filter and engine | reused unchanged in userspace mode; the engine gains `compile` for kernel mode |
| candidates, holepunch, relay socket, race, `path_rank`, `LinkLiveness`, heartbeat framing | reused unchanged |

---

## 8. Prototype, measurements, and stages

### 8.1 The measured prototype

On build-1 under /var/tmp, in the same netns rig the QUIC agent uses for its
baseline (two namespaces on a bridge, optional netem delay and loss, the
rulebook harness's signaling server). Both links measured in the same run
on the same binary.

| # | Measurement | How | Compared |
|---|---|---|---|
| P1 | exec latency: `tunlion exec peer -- true`, p50/p95 over 200 runs, cold link and warm link | the CLI, timed | QUIC link vs WG kernel vs WG userspace; with and without the pre-opened stream pool |
| P2 | keystroke echo: one byte through `tunlion shell`, round trip, p50/p95/p99 under a parallel 1 GB transfer on the same link | a pty driver timing echo | same three, plus QUIC-inside-WG |
| P3 | throughput: one `send` of 4 GB, and iperf3 over L3 | wall time, Gbps | same three; at 0 ms and 40 ms RTT, 0 % and 1 % loss |
| P4 | CPU per GB: user plus system CPU seconds on both ends per GB moved | `/proc/<pid>/stat` and the kernel's softirq time (`/proc/stat`) | same three |
| P5 | relay path: P1 to P3 over the in-process TURN server | the QUIC-over-TURN fixture | QUIC over TURN vs WG userspace (kernel WG does not run relayed paths) |
| P6 | move: relay to direct upgrade (boringtun generation N to kernel generation N+1), stall seen by a running shell; and the four overlap conditions of 5.3 one by one | echo gaps during the move; packet captures per interface | WG vs QUIC, both make before break |
| P7 | kernel access: the differential test's kernel tier, 10 000 cases | section 4.6 | 0 disagreements |

The prototype is throwaway code behind the interface (a `wireguard-link`
crate on a branch); its only product is the table, written into this doc.

### 8.2 Stages

Each stage ships on its own and has a gate.

| Stage | Ships | Gate |
|---|---|---|
| 0 | Delete the old kernel carrier (section 7) | existing L3 and mesh-matrix gates green; no `tunlion-wg` interface after `up` |
| 1 | The shared interface lands with the QUIC implementation (the QUIC lane's stage) | that lane's gates |
| 2 | Prototype and measurements P1 to P7 | the table filled; owner decides Q1 on numbers |
| 3 | `wireguard-link` userspace mode (boringtun, smoltcp streams, probe port, PSK0 and rotation, direct and punched and relayed paths) | rulebook journeys and mesh-matrix on WG userspace links, both ends; rotation model checked; a mixed fleet (one end QUIC-only) falls back to QUIC |
| 4 | The rule compiler and the nft renderer; differential test tiers 1 and 2 | 0 disagreements over the nightly corpus; mutants killed |
| 5 | Kernel mode on Linux for Lan and Direct paths: kernel WireGuard, kernel TCP streams, the overlap routing of 5.3 (marks, reply-by-interface, blue/green interfaces, loose rp_filter) | stage 3 gates in kernel mode; P7 green |
| 6 | Kernel mode on Windows (WireGuardNT, WFP renderer) | stage 5 gates on a Windows lease |

---

## 9. Risks

| # | Risk | Bound |
|---|---|---|
| R1 | A compiled rule set disagrees with `decide` | one producer; differential test in CI and nightly; kernel mode ships only after stage 4 |
| R2 | A stream open costs one round trip (exec and shell feel slower than QUIC) | measured in P1; the pre-opened pool if it shows |
| R3 | smoltcp throughput and loss recovery | measured in P3 at 1 % loss; kernel mode where it matters |
| R4 | The kernel/userspace overlap (5.3) fails one of its four conditions | P6 checks each; the fallback is an in-place move, which would come back into the interface |
| R8 | Punched pairs never get kernel speed | stated; measured in P3 on a punched path; revisit only if numbers demand it |
| R5 | PSK rotation mismatch drops a session | keep the previous PSK one period; model the rotation before code |
| R6 | Two links kinds in one fleet diverge in behaviour | one interface, one verdict, one race; the rulebook runs on both kinds |
| R7 | boringtun maintenance | one wrapper; evaluate the maintained fork |

---

## 10. Open questions for the owner

| # | Question | Recommendation |
|---|---|---|
| Q1 | How is the link kind chosen per pair: a fleet-wide choice, per device, or automatic by capability (kernel WireGuard where both ends can, else QUIC)? | Decide after the measurements (stage 2). My expectation: automatic, kernel WireGuard between two Linux machines with admin rights, QUIC otherwise; no user-visible setting unless the numbers say the choice is not obvious |
| Q2 | Kernel WireGuard only on Lan and Direct paths, userspace on Punched and Relayed, so every path-class change is a make-before-break generation (the coordinator's proposal, agreed by both lanes)? | Yes, provided P6 confirms the four overlap conditions of 5.3 |
| Q3 | Derived keys (HKDF from the device seed) and both public keys in the device's signed record, rather than the Ed25519-to-X25519 map? | Yes |
| Q4 | Kernel mode only with the compiled rules and the differential test in place, never before? | Yes |
| Q5 | Windows kernel mode drops anything the compiler cannot enumerate (no first-packet queue without a driver)? | Yes; userspace mode stays available on Windows if that ever refuses something real |
| Q6 | Streams as TCP per stream by default, QUIC-inside-WireGuard only if P1/P2 show TCP's cost? | Yes |
