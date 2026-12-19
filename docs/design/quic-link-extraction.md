# Extracting tunlion's QUIC link into a standalone link layer

> Status: proposal for discussion (2026-12-19). No product change. Technical
> design only. Its companion is `docs/design/wireguard-link.md`, the WireGuard
> implementation of the same link interface (section 4.3); the two documents
> share that section word for word.

Paths are relative to the repository. `transport/` is
`crates/filament-transport/src/`, `peerloop/` is `crates/filament-peerloop/src/`.
Line numbers name `origin/work/fresh-mesh` at `638fb2378`. The QUIC-over-TURN
code (`transport/relay/`, `race_connect_legs`, `path_rank`) is not on
`work/fresh-mesh` yet; it is cited as `relay-grace:` and names
`origin/work/relay-grace` at `f0735a3c6`, which contains `work/relay-race`,
`work/relay-upgrade` and `work/relay-rotate`. Its design is
`docs/design/quic-over-turn.md` (PR #1341, `origin/work/quic-over-turn-doc`).

## 1. Summary

tunlion already has most of a general purpose encrypted link: a QUIC link
(quinn 0.11) with a hybrid post-quantum handshake, a channel-bound pair-secret
MAC, a race over direct, punched and TURN-relayed paths, a heartbeat lane and one
liveness verdict, make-before-break path changes, reliable streams and unreliable
datagrams. Everything identity-specific (access, pairing, roster, verbs) sits
above it. The proposal is to cut it out along that line into a project of its
own, behind a link interface that a WireGuard implementation also satisfies, and
then to spend the performance work on the one place where it is far behind
kernel WireGuard: the L3 packet path.

The measured baseline (section 9) says where the gap is. On one host, two
namespaces on a veth, one TCP stream: kernel WireGuard carries 2,951 Mbit/s with
no added delay and 1,332 Mbit/s at 20 ms RTT. Two tunlion daemons over their
kernel L3 overlay carry 1,453 and 96 Mbit/s, at 1.6 times WireGuard's CPU per GB
at 0 ms. A bare quinn stream with the same handshake and configuration carries
2,558 and 1,494 Mbit/s. So the gap is not QUIC's ceiling: it is the L3 packet
path (per-packet TUN I/O, datagrams dropped without a signal at three places, a
single-core connection), and at 20 ms it was a collapse. Both the collapse
(five causes, 3 to 747 Mbit/s, 5.4.1) and the MTU black hole (5.3) are now
fixed in tunlion, ahead of the extraction. Section 3 is honest about what cannot be matched: kernel
WireGuard's size of trusted code, its formal analysis, its silence when idle,
and wire interop with WireGuard peers (which the WireGuard link kind gives
instead).

## 2. The stack today

| Piece | Where | What it does |
| --- | --- | --- |
| Link seam | `transport/net.rs:701-930` (`trait Transport`) | send/recv control and frames, datagrams, heartbeat lane, channel binding, liveness hints. Leaks quinn: `open_stream` returns quinn streams and a `quinn::Connection` (`:859`), `quic_connection()` (`:905`), `as_any` downcasts (`:838`). |
| QUIC config | `transport/direct/handshake.rs:65-67` (`provider`), `:124-152` (`direct_transport_config`) | TLS 1.3 offering and accepting only X25519MLKEM768; 7 s keepalive, 21 s idle timeout, 16/32 MiB windows, BBR (CUBIC by env), DATAGRAM enabled with 1 MiB send and receive buffers. |
| Socket | `transport/direct/handshake.rs:213-246` (`bind_endpoint`) | One shared endpoint per daemon, large `SO_RCVBUF`/`SO_SNDBUF`. quinn-udp 0.5.14 does `sendmsg` with UDP GSO and `recvmmsg`/GRO on Linux. |
| Authentication | `transport/direct.rs:22-31`, `:290` (`transport_key`), `transport/direct/handshake.rs:286-335` (`auth_tag`, `authenticate`) | Self-signed certificates give an encrypted pipe; trust comes from an HMAC under an HKDF of the pair secret over the RFC 5705 exporter, direction-tagged, constant-time compared. A relay terminating TLS gets different keying material and fails the MAC. |
| Direct transport | `transport/direct.rs:514-1110` (`DirectTransport`, `impl Transport` at `:750`) | Frame mux on one stream (`send_frame`), datagrams (`:1008-1027`, one `Bytes::copy_from_slice` per packet at `:1013`), channel binding from the exporter (`:1028`), heartbeat lane (`:953`). |
| Datagram lane | `transport/direct/datagrams.rs:16-48` | One reader owns `read_datagram`: heartbeat frames (first nibble 15, `transport/heartbeat.rs:1-3`) are answered or queued; IPv4/IPv6 (nibble 4/6) go to a 256-slot channel; anything else is dropped. |
| Race | `transport/direct.rs:1716` (`pick_preferred`), `:1791-1851` (`race_connect*`); `relay-grace:transport/direct.rs:1760-1800` (`RacePath`, `race_rank`, `RELAY_GRACE` 250 ms), `:2043` (`race_connect_legs`) | Every leg's connections go through one `pick_preferred`; rank 0 taken at once, else best at the end of the grace. |
| Punch | `peerloop/holepunch.rs` (rung 2 leg), `transport/direct/candidates.rs` | Candidate gathering, srflx, the punched socket. |
| Relay | `relay-grace:transport/relay/socket.rs:108` (`RelaySocket`), `:494-533` (`impl AsyncUdpSocket for RelayView`), `:199` (`lost`); `relay-grace:transport/relay/leg.rs:105` (`race_legs`); `pool.rs` | A TURN allocation as a UDP socket (ChannelData only), one segment per syscall, allocation pool with rotation at 80 % of credential life. |
| Path order | `relay-grace:peerloop/link_manager.rs:235` (`path_rank`), `:249` (`link_order`); `peerloop/link_manager.rs:120` (`eligible`), `:250` (`route_link`) | One ranking for the race and for link choice; route selection over several links per device. |
| Verdict | `crates/filament-proto/src/link_liveness.rs:5-45` | `Dialing / Proving / Up{rtt} / Suspect / Down`; 2 s beat, Suspect at 6 s, Down at 9 s. `usable_for_continuity()` (everything but Down) and `answering()` (Up). |
| Upgrade and rotation | #1352, #1353 (relay to direct), #1356 (relay-only rescue), #1357 (rotation) | A new path is a new link beside the old, verified, adopted, sends moved at a frame boundary, old one released when quiet (`docs/design/quic-over-turn.md` 4.3, 13). |
| L3 | `peerloop/l3/mod.rs:1-23`, `:615-650` (TUN to datagram), `:955-1000` (datagram to TUN, per link), `:1508-1550` (`open_kernel`), `:1553-1600` (`run_point_to_point`) | One TUN for the node, a route table from overlay IP to link, one reader for the TUN, one pump per link. Each inbound packet passes the access gate (`peerloop/l3/gate.rs:379`), each outbound is recorded for conntrack (`:355`). |
| L3 TUN | `peerloop/l3/tun/linux.rs:144-146` | `TUNSETIFF` with `IFF_TUN | IFF_NO_PI`: no `IFF_VNET_HDR`, no `IFF_MULTI_QUEUE`, one `read`/`write` per packet. Userspace mode is a netstack with no kernel interface (`peerloop/l3/tun/netstack.rs`). MTU 1280 (`peerloop/recv/dispatch.rs:924`). |
| Overlay identity | `crates/filament-overlay/src/lib.rs:1-21` | Ed25519 overlay key, address = hash of the key in `fdf1:1af7:c30d::/48`, signed `l3-announce` bound to the link's channel binding. |
| WireGuard today | `cli/src/wg.rs`, `peerloop/wg_exchange.rs`, `transport/direct/wg_psk.rs`, `docs/adr-0001-wireguard-as-l3-data-plane.md` | Opt-in kernel WireGuard beside the QUIC link, PSK exported from the QUIC session, keys exchanged on the control channel. |

Size of what would be extracted (non-blank, non-comment lines, tests included
where they are inline): direct QUIC, handshake, candidates, datagrams, heartbeat
and the verdict 2,592; the relay (`relay-grace:transport/relay/`, eight files)
2,215; the punch 393. Below it: quinn 3,016, quinn-proto 18,100, quinn-udp 1,683,
rustls 33,788, ring (Rust part) 15,902, plus ring's C and assembly.

## 3. What WireGuard has, and where we stand

Each row says match, beat or cannot, for the QUIC link after the plan in
section 6, not for today's code.

| Property | Kernel WireGuard | QUIC link | Verdict |
| --- | --- | --- | --- |
| Throughput | In-kernel, crypto parallel across all CPUs per peer, GSO/GRO, no copies to userspace. Baseline, one TCP stream: 2,951 Mbit/s (0 ms), 1,332 Mbit/s (20 ms). | Userspace. Today the daemons' L3: 1,453 and 96 Mbit/s; a bare quinn stream: 2,558 and 1,494 Mbit/s. | Approach, not match, in userspace. A single QUIC flow already reaches 87 % of WireGuard at 0 ms and more at 20 ms; the L3 path is what is behind. Section 6 targets 50 % then 80 % of kernel WireGuard through the L3 path. Matching needs a kernel data path (6.8), which is not available today. |
| Latency | One kernel pass each way, no queue of its own beyond the device's. Baseline ping 0.39 ms. | Two user/kernel crossings per packet each way plus the datagram queue. Baseline ping 0.30 ms idle, no worse than WireGuard on this host; under load the 1 MiB datagram send buffer is a standing queue (5.4). | Match at idle (measured); under load, match only once the datagram queue is bounded by time (5.4). |
| CPU per GB | ChaCha20-Poly1305 with SIMD, in kernel. Baseline 13.8 CPU s/GB (0 ms), on a loaded host. | Baseline: the daemons' L3 22.7 CPU s/GB; a bare quinn stream 5.5. AES-128-GCM with AES-NI is cheaper per byte than ChaCha20 on x86, plus header protection per packet. | Match is plausible: the QUIC flow itself is cheaper per GB than kernel WireGuard on this host, and the excess is the TUN path. Treat the WireGuard figure with care: its work is spread over kworkers on a host shared with other builds. |
| Trusted code base | About 4,000 lines in the kernel (the WireGuard paper's figure), one cipher suite, no negotiation. | quinn-proto 18,100 + rustls 33,788 + ring + ours (about 5,200). TLS negotiation, certificates (unused for trust), two transports in one connection (streams and datagrams). | Cannot match. Mitigations: one cipher suite and one group allowed (already one group), no certificate trust, a fuzzed and model-checked state machine of our own, a pinned dependency set. |
| Audit and formal analysis | Noise IK, symbolic and computational proofs (Tamarin, CryptoVerif) of the protocol, verified implementations of its primitives. | TLS 1.3 has published proofs; QUIC-TLS has analyses; the hybrid group is new. Our MAC over the exporter is our own construction and has no proof beyond our model (`proofs/`). | Cannot match today. Worth doing: a Tamarin or ProVerif model of the exporter MAC binding and the WireGuard PSK export. |
| Roaming | Either end may change address; the peer learns the new endpoint from the next authenticated packet. | QUIC v1 lets only the client migrate; quinn rebinds the whole endpoint; our role is whoever won the race (`docs/design/quic-over-turn.md` 4.3). A move the link cannot follow is a new generation through the race. | Partial match. NAT rebinding of the client end is followed in place (`Roamed`); everything else costs a re-race (about one RTT plus the handshake, `quic-over-turn.md` 14: relayed cold send within 250 ms of direct). |
| Silence when idle | Sends nothing when idle unless persistent keepalive is set; no timers run. | 7 s QUIC keepalive (`transport/direct/handshake.rs:126`) and a 2 s heartbeat (`link_liveness.rs:5`), always. | Cannot match while the verdict needs a heartbeat. An idle mode is possible (5.6) and is an owner decision: on a NATed path WireGuard also needs a keepalive (25 s is the usual value), so the gap is the heartbeat, not the NAT. |
| Interop with WireGuard | Native. | None at the wire. | Cannot: the QUIC link is not WireGuard. Interop is the WireGuard link kind's job, behind the same interface (4.3). The QUIC link offers MASQUE CONNECT-IP interop instead, as a first-class mode (5.2). |
| NAT traversal and relay | None of its own: a fixed endpoint or a third party (Tailscale's DERP and wireguard-go). | The race over direct, punched and relayed paths, make before break. | Beat. This is the extraction's reason to exist. |
| Post-quantum | Optional PSK only; no PQ key exchange in the protocol. | X25519MLKEM768 on every handshake, refused otherwise (`transport/direct/handshake.rs:62-67`). | Beat. |
| Streams | None. | Reliable multiplexed streams on the same link. | Beat. |

## 4. The extraction boundary

### 4.1 What moves to the standalone project

An identity-agnostic link: it knows a peer by a public key and a secret, never
by a name, a roster entry or a rule.

| Moves | From |
| --- | --- |
| The link interface crate (4.3) | new; replaces `trait Transport` for links |
| QUIC link kind: handshake, provider, transport config, exporter MAC, channel binding | `transport/direct/handshake.rs`, `transport/direct.rs` (`DirectTransport`, auth, workers) |
| Datagram lane and heartbeat lane | `transport/direct/datagrams.rs`, `transport/heartbeat.rs` |
| The verdict, as a library the caller runs | `crates/filament-proto/src/link_liveness.rs` (pure, owner-supplied time) |
| Candidates, STUN, punch | `transport/direct/candidates.rs`, `peerloop/holepunch.rs` (its socket and leg; not its signaling) |
| The race and the path order | `pick_preferred`, `relay-grace:race_connect_legs`, `race_rank`, `path_rank` |
| TURN client, relay socket, allocation pool, rotation | `relay-grace:transport/relay/` |
| L3 packet engine: TUN devices, datagram pumps, MTU handling | `peerloop/l3/tun/`, the pump halves of `peerloop/l3/mod.rs:615-650` and `:955-1000` |
| Clock and test hooks the above use | `transport/clock.rs`, the fault-injection hooks in `transport/direct.rs:58-230` |

### 4.2 What stays tunlion

Signaling and its messages (`transport/net/signaling.rs`), WebRTC for browsers
(`transport/net.rs`), pairing and the PAKE, the roster and enrolment, the access
engine and the L3 gate's decisions (`tunlion_access`, `peerloop/l3/gate.rs`),
the overlay identity and announces (`crates/filament-overlay`), names and DNS,
verbs, the link manager's policy (which link carries a route, the switch and
handoff: `peerloop/link_manager.rs`, `peerloop/handoff.rs`), the stall ladder's
decisions, and the WireGuard key exchange's policy (`peerloop/wg_exchange.rs`).

The rule for the line: the link layer may hold a key and a secret, and may say
what happened on the wire; it may not decide who is allowed, who a peer is
called, or which link a route should use.

### 4.3 The link interface (shared with `docs/design/wireguard-link.md`)

One small trait crate, `tunlion-link` (working name), that both
implementations depend on and that depends on neither quinn nor any WireGuard
library: only `bytes`, `tokio::io` traits and `std::net`. Everything above it
(verbs, access, pairing, roster, the L3 pump, the link manager and its
verdict) sees only this. It replaces `trait Transport`
(`crates/filament-transport/src/net.rs:701-929`), whose QUIC leaks
(`open_stream` returning quinn types at `:859`, `quic_connection` at `:905`,
`as_any` downcasts at `:838`) go.

#### Types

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

#### The path seam (shared, below both kinds)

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

#### Opening a link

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

#### The link (one generation)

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

#### Rules every implementation keeps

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

#### Why these choices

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

#### Settled with the WireGuard side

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
- Proposed, to be settled in `docs/design/wireguard-link.md`: kernel WireGuard
  `supports()` only Lan and Direct; Punched and Relayed use userspace
  WireGuard, so a path-class change stays a new generation (rule 3).

### 4.4 How tunlion consumes it with no behaviour change

Three steps, each its own PR, each with every existing gate green before the next.

1. **Adapter, nothing moves.** Add the interface crate. Implement `Link` for
   `DirectTransport` in place (it already has every capability; the work is
   naming), and implement today's `trait Transport` on top of `dyn Link` for the
   callers not yet moved. The WebRTC transport stays a `Transport` only: it is
   the browser path and is not a link kind. Gate: the full gate suite, the relay
   gates (`runner/sim/relay_upgrade_test.sh`, relay-quic-gates T2/T3/R4/R5/U1)
   and this document's bench, within run-to-run noise of `origin/work/fresh-mesh`.
2. **Callers move.** The L3 pump, warm reuse, the heartbeat registry, the
   WireGuard exchange and the link manager read the link interface instead of
   `Transport`, and the quinn leaks are deleted (`open_stream` returning quinn
   types, `quic_connection`, `as_any`). The sid mux on one stream
   (`send_frame`) becomes one stream per sid (`docs/design-l2-perstream-quic.md`
   already argues for it). A source guard (the pattern in
   `crates/tunlion-source-guards`) asserts that no crate above the link layer
   names `quinn`. Gate as in 1, plus the guard.
3. **The files move.** The crates in 4.1 move to the new repository; tunlion
   depends on it by version. Nothing in tunlion's behaviour changes because
   nothing in the code changed in this step; the gate is a byte-identical wire
   trace of one establish, one upgrade and one rotation against step 2.

Behaviour that must survive, each with a named gate: the hybrid-only handshake
(`DIRECT-KX-REFUSED`), the pair-secret MAC (`DIRECT-AUTH-FAIL`), the race ranks
and grace (T3: relayed cold send within 750 ms of direct), make before break on
upgrade and rotation (U1, R4), allocation loss noticed in under a second (R5),
the verdict's timings (`link_liveness.rs` tests), routes kept across a repair
(`usable_for_continuity`), and the L3 announce binding.

## 5. L3 over QUIC

### 5.1 Framing: CONNECT-IP's, everywhere

Today an IP packet is a QUIC DATAGRAM frame (RFC 9221) whose payload is the bare
packet; the receiver tells IP from a heartbeat by the first nibble (4, 6 or 15;
`transport/direct/datagrams.rs:21-38`, `transport/heartbeat.rs:1-3`).

Interop with standard MASQUE clients and proxies is a goal (owner decision,
2026-12-19), so the overlay's datagram framing becomes CONNECT-IP's (RFC 9484
over HTTP Datagrams, RFC 9297) on every link, native or not:

```
QUIC DATAGRAM payload = Quarter Stream ID (varint) || Context ID (varint) || payload
  Quarter Stream ID: the CONNECT-IP request stream's ID divided by 4
  Context ID 0:      payload is one full IP packet (RFC 9484 section 6)
  Context ID 2:      payload is one heartbeat frame (our extension, below)
```

One parser in the L3 engine, one format on the wire, whichever peer is on the
other end. The cost is 2 bytes per packet (both varints are one byte for the
first request stream and context IDs under 64), which `DATAGRAM_OVERHEAD` and
the link's starting MTU absorb (5.3).

Heartbeats move from the version-nibble trick to their own context ID. RFC 9297
says a receiver drops a datagram whose context ID it does not know, so a
standard client that never negotiated context 2 never sees one, and a tunlion
peer registers it with a capsule (below). The nibble discriminator goes away;
nothing on the wire depends on IP's version field anymore.

### 5.2 CONNECT-IP as a first-class mode

A link runs in one of two modes, chosen by ALPN in the QUIC handshake. Both
carry the same datagram framing into the same L3 engine.

| | Native mode (ALPN `tunlion/1`) | CONNECT-IP mode (ALPN `h3`) |
| --- | --- | --- |
| Peer | another tunlion node | any RFC 9484 client or proxy |
| Request stream | one bidirectional stream opened at link start, carrying the capsules below; tunlion's own streams (verbs, control) beside it | a real HTTP/3 extended CONNECT (`:protocol = connect-ip`), with `SETTINGS_H3_DATAGRAM` and `SETTINGS_ENABLE_CONNECT_PROTOCOL`; QPACK with the static table only |
| Datagrams | 5.1 | 5.1 |
| Addressing | `ADDRESS_ASSIGN` with the peer's key-derived overlay address; `ROUTE_ADVERTISEMENT` with the prefixes it may reach | the same capsules, the same meaning |
| Extra capsules | tunlion extension capsule types: the signed `l3-announce`, the heartbeat context registration | none sent unless the client signalled support; a standard client skips unknown capsule types (RFC 9297 section 3.2) |
| Server authentication | none by certificate: the exporter MAC (7.1) | a certificate (next section) |
| Client authentication | the exporter MAC and the signed announce | next section |

Why not make native links real HTTP/3: tunlion's verbs are QUIC streams with
their own framing (4.4); expressing them as HTTP requests would touch every verb
for no interop gain. Sharing the datagram framing and the capsules is what lets
one L3 engine serve both.

### 5.2.1 How a standard client proves who it is, and gets its scope

A standard CONNECT-IP client knows TLS and HTTP, not tunlion's handshake. So in
CONNECT-IP mode:

- **The node proves itself with a certificate.** Either a WebPKI certificate for
  a name the owner controls, or a self-signed one whose SPKI hash the client is
  configured with (the enrolment output carries it). The TLS handshake still
  offers and requires X25519MLKEM768 (7.1); a client that cannot do it is
  refused, as a peer is.
- **The client proves itself bound to this TLS session.** Two standard options,
  both enrolled the same way:
  1. a TLS client certificate (mutual TLS), whose public key is the client's
     identity; or
  2. the Concealed HTTP Authentication Scheme (RFC 9729): the client signs a
     value derived from the TLS exporter with its key and sends it in the
     `Authorization` header of the CONNECT request. It is the same idea as the
     exporter MAC: a relay that terminates TLS cannot replay it.
  Bearer tokens are not accepted: they are not bound to the session.
- **Enrolment.** The owner adds a client the way a device is added: an
  invitation names it, and the enrolment records its public key (Ed25519 or
  ECDSA P-256, the keys standard clients hold) in the access store as a device
  of kind `connect-ip-client`. Its overlay address is derived from that key by
  the same hash (`crates/filament-overlay/src/lib.rs:86`), so address = key holds
  for it too.
- **Scope.** The access engine decides for it exactly as for any device: the
  grants that name it say which addresses, ports and prefixes it may reach.
  `ROUTE_ADVERTISEMENT` advertises only granted prefixes, and the L3 gate
  enforces them per packet (7.2), keyed by the identity the handshake proved.
  A client with no grant gets an address and no routes, and every packet it
  sends that needs a decision is dropped and counted.
- **What it cannot do.** It has no tunlion verbs (no streams beyond the
  CONNECT request), signs no announce, and cannot act as an owner or a
  relay for others. It is a leaf.

The same applies to a standard MASQUE proxy used as a relay: the node is then
the client, and the proxy's own auth rules decide.

### 5.3 MTU and path MTU

Per-packet overhead on the wire for a QUIC DATAGRAM on a 1-RTT packet:
short header (1 byte) plus the destination connection ID (quinn's default 8
bytes) plus a packet number (1 to 4), the AEAD tag (16), and the DATAGRAM frame
type (1; the length is omitted for the last frame). That is 27 to 30 bytes, the
same as WireGuard's 32 (type, receiver index, counter, tag). So QUIC is not
structurally limited to a smaller inner MTU than WireGuard: on a 1500-byte path
with IPv6 outer headers (48 bytes) the inner packet can be 1422 bytes against
WireGuard's 1420.

What limits it today is configuration and timing:

- quinn starts every connection at a 1200-byte UDP payload and raises it by
  path MTU discovery (upper bound 1452 by default; `quic-over-turn.md` 4.2 sets
  1448 for the relay). At 1200 the largest datagram is 1162 bytes. The bench
  printed exactly that on connect (`max_datagram_size` 1162 on one end, 1351 on
  the other mid-discovery). The TUN MTU is fixed at 1280
  (`peerloop/recv/dispatch.rs:924`), so **until discovery finishes, every
  full-size packet is dropped**, silently: the pump ignores the send error
  (`peerloop/l3/mod.rs:647`).
- On a path where discovery never runs, a relay that refuses DONT-FRAGMENT
  (Cloudflare, `quic-over-turn.md` 4.2 and section 10) keeps the link at 1200
  bytes. Full-size inner packets never fit, and no ICMP Packet Too Big tells the
  inner TCP to shrink. Small packets (ping, DNS, SSH keystrokes) pass, bulk
  transfers stall: the classic MTU black hole.

As fixed in tunlion (branch `work/l3-mtu-ptb`, 2026-12-19):

1. **One MTU source.** `L3_MTU` (1280) is the TUN MTU and the size every link
   starts able to carry: quinn's `initial_mtu` is `L3_MTU + DATAGRAM_OVERHEAD`
   (1280 + 38 = 1318 bytes of UDP payload, 1366 on the wire over IPv6), in
   `transport/direct/handshake.rs`. Path MTU discovery still raises it, and
   black-hole detection still lowers it to 1200 on a path that cannot carry
   1366.
2. **The relay that refuses DONT-FRAGMENT.** quinn turns discovery off on such a
   socket and keeps the size it started with, which is now 1318. Fragmenting on
   the relay's far leg is permitted there, which is what refusing DF means.
3. **Never drop silently.** `peerloop/l3/too_big.rs` decides each packet
   against its link's current `max_datagram_size`, as a router would:
   - IPv6: ICMPv6 Packet Too Big with the link's size;
   - IPv4 with DF set: ICMP fragmentation needed;
   - IPv4 without DF: fragmented here;
   - IPv6 over a link that fell below 1280: dropped and counted, since IPv6
     has no answer a host may act on there.
   The counts are in `addr --json`, at `l3.access.too_big`.

Gates: two transport tests (a full-size datagram at handshake completion on a
direct link and over an in-process TURN server that refuses DF; red at 1162
bytes), and `runner/sim/l3/mtu_gate.sh` at 0 and 20 ms. Before the fix a
1400-byte DF ping got no answer (0 of 3, no error); after it the sender gets
"Packet too big".

### 5.4 Congestion control for tunneled traffic

The inner traffic has its own congestion control (TCP, QUIC). Carrying it on a
reliable stream would be TCP over TCP: two retransmission loops and two
windows fighting. Today's choice of DATAGRAM frames is right and stays
(`transport/direct/handshake.rs:146-150` says why).

But datagrams are still congestion controlled by the outer connection: RFC 9221
section 5.4 requires it, and quinn counts them against the congestion window.
When the window is full, quinn holds datagrams in a send buffer
(`datagram_send_buffer_size`, 1 MiB here) and drops the oldest on overflow. That
is a standing queue of up to 1 MiB in front of the inner TCP: 8 ms at 1 Gbit/s,
130 ms at the 8 MB/s a relay gives (`quic-over-turn.md` 2.3), 800 ms at 10
Mbit/s. The inner TCP sees that queue as path delay and fills it.

The design:

- **Bound the datagram queue by time, not bytes.** Drop at the head when a
  packet has waited longer than a target (5 ms, CoDel's default), measured from
  enqueue. That keeps the outer controller's pacing and RFC 9221 compliance, and
  removes the standing queue. quinn 0.11 has no sojourn-time drop; it is a small
  upstream change (or a queue in front of `send_datagram` that only hands quinn
  what fits the current window).
- **Outer controller.** CUBIC, since 2026-12-19: quinn 0.11's BBR held a tunnel
  link's window at its initial size (5.4.1). Revisit BBR, and a delay-based
  controller for datagram-dominated links, once the BBR defect is fixed
  upstream (a fix would ride our quinn fork until then). Do not turn
  congestion control off for datagrams: on a shared bottleneck that is unfair
  to everything else, and RFC 9221 does not allow it.
- **ECN.** Propagate the inner packet's ECN codepoint to the outer packet and
  CE marks back (RFC 6040 style), on direct paths where quinn validated ECN.
  Not on relayed paths (`quic-over-turn.md` 4.2: coturn does not carry marks).

### 5.4.1 The 20 ms collapse: what it was, and what was fixed

Found with per-link drop counters (`addr --json`, `l3.datagrams`: what was
handed to quinn, dropped inside quinn either way, dropped at the pump's queue,
stale there, failed at the TUN, the TUN's own queue drops, quinn's path loss
and window) and the kernel's UDP and softnet counters, on the section 9 rig
(branch `work/l3-datagram-drops`, gate `runner/sim/l3/throughput_gate.sh`).
Five causes, each found once the one before it was removed:

| # | Cause | Evidence | Fix |
| --- | --- | --- | --- |
| 1 | quinn 0.11's BBR kept the window of a tunnel link at about its initial window | sender window 11 to 16 KB for whole transfers while datagrams queued behind it; 3 to 5 Mbit/s at 20 ms | CUBIC (quinn's, unchanged). BBR's defect is to be reported upstream with this repro |
| 2 | the pump's 256-slot queue overflowed on bursts | `rx_queue_full` equal to the inner retransmits, run for run | a queue bounded by time (25 ms sojourn, counted as `rx_stale`), 8192 packets as a memory backstop |
| 3 | the TUN's 500-packet queue overflowed while the reader was behind | TUN `tx_dropped` 352 in one run | 2000 packets |
| 4 | the UDP socket buffer was 416 KiB, not the 8 MiB asked for: Linux caps `SO_RCVBUF` at `net.core.rmem_max` without saying so | receiver UDP `RcvbufErrors` matching quinn's lost packets | `SO_RCVBUFFORCE` (the daemon has CAP_NET_ADMIN), said once when it cannot |
| 5 | the pump woke, locked and armed a new timer per packet | `rx_stale` drops under host load after 1 to 4 | one wake and one lock per burst of up to 64, one timer for the pump's life |

Result on the netns rig at 20 ms (median of 3, same-run kernel WireGuard):
3 Mbit/s before, 747 Mbit/s after, against WireGuard's 1,278 (58 %). The
gate asks for 50 %. build-1 was heavily shared during these runs (load
average 40 to 150 on 20 threads), so absolute numbers moved between runs;
each gate run measures WireGuard and the overlay in the same minutes.

What remains, by the same counters: at 0 ms the pump's one-packet TUN writes
are the ceiling (`rx_stale` under load), and quinn's own datagram receive
buffer drops when its reader falls behind (`rx_dropped_in_quinn`). Both are
section 6's batching and offload work (vnet header coalescing, a batch
datagram API in our quinn fork).

### 5.5 The kernel interface

Linux TUN, extended in three ways (section 6 for the expected effect):
`IFF_VNET_HDR` with `TUNSETOFFLOAD` (TSO4/TSO6 and, since Linux 6.2, USO) so a
read returns up to 64 KB of one flow with a virtio-net header and a write can
hand the kernel a coalesced super-packet; `IFF_MULTI_QUEUE` so several threads
read and write in parallel; and batched reads. The userspace netstack mode stays
for unprivileged hosts and keeps the same packet interface. macOS (utun) and
Windows (Wintun) keep their devices; the offloads are Linux-only.

### 5.6 Idle

Two timers run on every link: the QUIC keepalive (7 s) and the heartbeat (2 s).
Decision (2026-12-19): the heartbeat stays on idle links. The 6 s detection of a
silent loss is worth more than silence; this is the one property in section 3
the QUIC link knowingly does not match.

## 6. The performance plan

The baseline (section 9) and the code say where time goes per packet today:

1. `read()` on the TUN, one packet (`peerloop/l3/tun/linux.rs`).
2. A route lookup under an async mutex (`peerloop/l3/mod.rs:643`) and the
   outbound conntrack record (`:646`).
3. `Bytes::copy_from_slice` (`transport/direct.rs:1013`): an allocation and a
   copy.
4. `send_datagram` takes quinn's connection lock, queues the frame; the
   connection driver task builds and encrypts the packet; quinn-udp sends,
   batching with GSO when several packets are ready.
5. On receive, quinn-udp reads with `recvmmsg`/GRO; the connection decrypts
   under its lock; the datagram reader task (`transport/direct/datagrams.rs:21`)
   moves it through a 256-slot channel to the pump, which passes the gate and
   calls `write()` on the TUN, one packet.

Every packet crosses three tokio tasks and two locks, and all of one
connection's crypto runs on one core.

### 6.1 Batching and offloads on the TUN

`IFF_VNET_HDR` plus TSO/USO offload: one read returns a super-packet of up to
64 KB; segment it in userspace into MTU-sized packets only at the QUIC boundary,
and on receive coalesce consecutive segments of one flow into one write with a
GSO header. This is what took wireguard-go past kernel WireGuard on some hosts:
Tailscale reported throughput above 10 Gbit/s on bare metal after adding TUN
offloads and UDP GSO/GRO (their 2022 and 2023 engineering posts). Expected
effect: the per-packet syscall cost of steps 1 and 5 drops by the coalescing
factor (up to about 40 at 1420-byte segments).

### 6.2 sendmmsg, recvmmsg, GSO, GRO on UDP

Already present: quinn-udp 0.5 uses `sendmsg` with `UDP_SEGMENT` and
`recvmmsg` with `UDP_GRO` on Linux. The gap is upstream of it: one datagram per
`send_datagram` call. Batch: drain the TUN batch, hand quinn every packet for one
connection under one lock acquisition, then let the driver emit a GSO train.
This needs a batch datagram API in quinn (small) or a fork.

### 6.3 io_uring

Possible for the TUN and UDP sockets. Its gain over a batched `read`/`writev`
plus GSO/GRO is not established for this workload: the syscall count is already
divided by the batch size after 6.1 and 6.2. Treat it as a measured experiment
after 6.1 and 6.2, not a plan item. (tokio does not use io_uring; it would mean a
dedicated I/O thread.)

### 6.4 Crypto

rustls with ring offers AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 for
QUIC. On x86 with AES-NI and PCLMULQDQ (build-1: i5-13500, `aes` and `avx2`
present) AES-128-GCM is the cheaper per byte; on ARM cores without the crypto
extension ChaCha20-Poly1305 is. QUIC adds header protection: one extra AES (or
ChaCha) block per packet. Choose the suite per host from CPU features (the
server's preference order decides in TLS 1.3), measure ring against aws-lc-rs
for AES-GCM throughput on build-1 before switching providers, and keep the key
exchange group pinned to X25519MLKEM768 whatever the suite.

### 6.5 Copies

Target: one copy per direction, the one the AEAD needs (encrypt in place into
the packet buffer). Read the TUN into pooled buffers and pass `Bytes` without
`copy_from_slice`; on receive, quinn hands a `Bytes` that can be written to the
TUN directly. True zero copy (encrypting from the TUN buffer into the UDP
socket's memory) needs a kernel path.

### 6.6 Multiple cores

One quinn connection is one state machine under one lock, so one core encrypts
for a peer. Kernel WireGuard spreads one peer's packets over all CPUs and
restores order. Options, in order of cost:

1. **Several connections per peer** (the worker connections already exist for
   streams, `transport/direct.rs:1545-1606`), with packets assigned by a hash of
   the inner 5-tuple so one inner flow stays on one connection and in order.
   Scales with the number of inner flows, not for one flow.
2. **Crypto off the state lock**: build packets under the lock, seal them on a
   pool of threads, send in order. A change inside quinn-proto, large.
3. **Multi-queue TUN** feeding 1, so the read side scales too.

### 6.7 Expected ceiling

After 6.1 to 6.6, a userspace QUIC data path does the same work per byte as
wireguard-go with offloads, plus header protection and a heavier packet format.
A reasonable target on this rig is 50 % of kernel WireGuard on one inner flow and
80 % on four. Matching it needs the crypto and the TUN-to-UDP path in the kernel.

### 6.8 In-kernel QUIC on Linux

What is known: an in-kernel QUIC implementation by Xin Long (Red Hat) exists
(github.com/lxin/quic). It was posted to the netdev list as patch series in 2024
and 2025, with the TLS handshake done in userspace and the data path in the
kernel behind an `IPPROTO_QUIC` socket, the same split kTLS uses; its stated
first users are in-kernel consumers such as SMB and NFS. build-1's kernel
(6.8.0-149-generic) has no QUIC module.

What is not known (to this document, as of writing): whether the series has
been merged into a mainline release; whether it supports RFC 9221 datagrams; and
whether it would let a tunnel device hand packets to a QUIC socket inside the
kernel without a userspace hop. Without all three, it does not give a kernel L3
path for this design. Plan around userspace; re-check upstream before step 6 of
section 8.

## 7. Security

### 7.1 What stays exactly as it is

- **X25519MLKEM768 only.** Offered and accepted alone; a peer without it fails
  the handshake with `DIRECT-KX-REFUSED` (`transport/direct/handshake.rs:62-100`).
  The standalone project keeps this as its only group; a build without ML-KEM
  is not a configuration.
- **Trust from the secret and the binding, never from a certificate.** The
  exporter MAC (`transport/direct/handshake.rs:286-335`) and the channel binding
  signed by L3 announces and fleet-hello (`crates/filament-overlay/src/lib.rs:1-21`).
- **The verdict cannot be forged by the transport.** Heartbeats are answered
  only while the owner's loop makes progress (`transport/heartbeat.rs:10-16`).

### 7.2 Access enforcement for datagrams

Every inbound packet must pass the access decision before it reaches the host:
`gate.inbound` (`peerloop/l3/gate.rs:379`) evaluates `tunlion_access`'s filter
with conntrack for return traffic recorded by `gate.outbound` (`:355`). Two
options for a faster data plane:

1. **Userspace check, kept.** The packet is in userspace anyway in a userspace
   data plane. Cost per packet is a hash lookup in conntrack plus a rule match on
   a miss. With batching it is amortised. Section 9 measures the daemons (with
   the gate) and the bare pump (without); the gate is not what separates them.
2. **Compiled kernel filter.** Needed for any kernel data path (kernel WireGuard
   today, a kernel QUIC path later), because packets never reach userspace.
   Compile the rules into an nftables table on the overlay interface (per-peer
   source address sets, which the overlay already has since address = hash of
   key, plus port and direction rules and `ct state established`), or an eBPF
   program on tc ingress of the device.

If both exist, they must never disagree. The rule book principle applies: one
decision function, and the kernel filter is a compilation of it, not a second
rule set. Test it as a differential: generate packets and access states, run
`tunlion_access::filter` and the compiled filter (nftables in a namespace, or
the eBPF program under `BPF_PROG_TEST_RUN`), assert identical verdicts.

Source address binding is the other half: a packet from peer P must carry P's
overlay address (or a prefix P advertised and was granted). WireGuard calls this
cryptokey routing and does it in its receive path. Ours is in the gate today; in
the extracted L3 engine it is the engine's own check, before the access filter,
keyed by the link's proven peer.

### 7.3 New exposure from extraction

- A public API invites use without the access layer. The engine must default to
  drop when no filter is installed (the gate already fails closed with no store,
  `peerloop/l3/gate.rs:10-13`).
- CONNECT-IP mode (5.2) is a new authentication surface (certificates,
  client certificates or RFC 9729 signatures, enrolment of standard clients)
  and gets its own security review before it ships.

## 8. Staged plan

Every gate is measured on the rig in section 9 (build-1, two namespaces on a
veth, no netem and 20 ms), against the same day's kernel WireGuard run, three
runs each, median reported. "WG" below means that same-day number.

| Step | Work | Gate (all must hold) |
| --- | --- | --- |
| 0 | This document and its bench (`qlbench`, `qle-bench.sh`, section 9) | Baseline recorded. |
| 1 | Link interface crate and the adapter (4.4 step 1) | Every existing gate green; bench within noise of step 0; no wire change. |
| 2 | Callers on the interface, quinn leaks deleted, one stream per sid (4.4 step 2) | As 1, plus the source guard that nothing above the link names quinn. |
| 3 (done in tunlion, 2026-12-19: 5.3, 5.4.1) | L3 correctness: first find the 20 ms collapse (9.3, point 2) by counting drops at each of the three points; then MTU from the link, ICMP Packet Too Big instead of a silent drop, `initial_mtu` from the known path, time-bounded datagram queue, no silent drop anywhere (5.3, 5.4) | The daemons at 20 ms carry at least 50 % of WG's one-stream rate (today 7 %); No full-size packet dropped silently (counted); a 1200-byte-only relay path carries a bulk TCP transfer to completion; on the 20 ms rig, ping under a saturating TCP flow within 5 ms of idle ping; single-stream TCP retransmits per GB at most a tenth of step 0. |
| 4 | Packet path: vnet header offloads, batched TUN I/O, batch datagram send, pooled buffers, suite by CPU (6.1, 6.2, 6.4, 6.5) | One-stream TCP at least 50 % of WG; CPU per GB at most 2x WG; idle ping within 0.1 ms of WG. |
| 5 | Multi-core: flow-hashed connections per peer, multi-queue TUN (6.6) | Four-stream TCP at least 80 % of WG; no inner-flow reordering (retransmits per GB not above step 4). |
| 6 | The move: the crates in 4.1 go to their own repository; tunlion pins a version (4.4 step 3) | Byte-identical wire trace of establish, upgrade and rotation against step 5; the new repository builds and tests alone. |
| 7 | CONNECT-IP framing on every link (5.1), then CONNECT-IP mode with enrolment and scope for standard clients (5.2) | Native links unchanged in behaviour after the framing switch (all gates); one independent CONNECT-IP client and one independent proxy interoperate; a client with no grant reaches nothing; its own security review first. |
| 8 | Optional: kernel data path, if upstream in-kernel QUIC answers 6.8's three questions | One-stream TCP at least 90 % of WG. |

Throughout: relay gates (T2/T3, R4/R5, U1) green; the verdict's timings
unchanged; the WireGuard link kind (its own document) runs the same bench.

## 9. Baseline

### 9.1 Rig

build-1 (Intel i5-13500, 20 threads, AES-NI and AVX2; Linux 6.8.0-149-generic;
wireguard module in tree; iperf3 3.16), 2026-12-19. Two network namespaces
joined by one veth pair (the daemon pair: two veths onto a bridge in a third
namespace, which also runs a local signaling server). No netem, then 20 ms RTT
(netem `delay 10ms` on each end's egress, `limit 200000` because netem's
default 1000-packet queue caps a 10 ms leg near 1.2 Gbit/s). Binaries from
`origin/work/fresh-mesh` at `638fb2378`, built with the `gate` profile (release
optimisation, thin LTO).

Configurations:

- **underlay**: the veth itself, no tunnel.
- **kernel WG**: `wireguard` interfaces in both namespaces, MTU 1420 (default),
  endpoints on the veth.
- **tunlion daemons**: two `tunlion up` daemons, owner and joined peer, `l3-mode
  kernel` (TUN `tunlion0`, MTU 1280), link `route=direct-quic`, traffic between
  their overlay IPv6 addresses through the access gate. The userspace overlay
  mode exists (`L3Mode::Userspace`) but has no kernel interface, so iperf3
  cannot run over it; it is not measured.
- **L3 pump**: `serve_tun_listen`/`serve_tun_connect` plus `run_point_to_point`
  (`transport/direct.rs:376-436`, `peerloop/l3/mod.rs:1553-1600`): the same
  handshake, transport config and datagram-to-TUN pump with no daemon, route
  table or gate. Its endpoint uses quinn's default socket buffers, not
  `bind_endpoint`'s large ones.
- **quinn stream / quinn datagrams**: the same handshake and transport config,
  one unidirectional stream written in 1 MiB chunks, or a blast of
  `max_datagram_size`-byte datagrams, no TUN.

Per configuration and RTT: three runs of iperf3 TCP for 10 s with 1 and 4
streams, and `ping -c 50 -i 0.05`. Medians reported.

**CPU per GB** is CPU seconds per GB delivered, summed over: the processes in
the two namespaces (iperf3's own rusage, the tunlion or bench processes), plus
the kernel threads that do network and crypto work (`kworker*`, `ksoftirqd*`;
kernel WireGuard encrypts and decrypts in kworkers), minus those threads' rate
in the 5 s before each run. build-1 is shared and was loaded (load average 15
to 57 during the runs, from other users' builds), so host-wide CPU is not
usable; this attribution is. It is noisy where the kernel-thread share is small
(the underlay at 20 ms gave negative values when kworkers exited mid-run; shown
as n/a).

Bench sources: `experiments/quic-link-baseline/` (the `qlbench` crate, the
namespace script `qle-bench.sh`, the daemon-pair script `dpair.sh`).

### 9.2 Results

| Configuration | RTT | TCP 1 stream (Mbit/s) | TCP 4 streams (Mbit/s) | Retransmits, 1 stream | Ping avg (ms) | CPU s per GB, 1 stream |
| --- | --- | --- | --- | --- | --- | --- |
| underlay (veth) | 0 | 27,949 | 73,549 | 0 to 1 | 0.030 | 0.36 |
| kernel WG | 0 | 2,951 | 2,984 | 0 | 0.390 | 13.8 |
| tunlion daemons, kernel L3 | 0 | 1,453 | 1,541 | 105 to 309 | 0.303 | 22.7 |
| L3 pump (no daemon) | 0 | 748 | 891 | 577 to 922 | 0.557 | 15.3 |
| quinn stream | 0 | 2,558 | n/a | n/a | n/a | 5.5 |
| quinn datagrams | 0 | 2,408 delivered | n/a | n/a | n/a | 5.3 |
| underlay (veth) | 20 | 1,565 | 6,327 | 0 | 20.07 | n/a |
| kernel WG | 20 | 1,332 | 2,477 | 0 | 20.68 | 7.9 |
| tunlion daemons, kernel L3 | 20 | 96 | 98 | 17 to 49 | 20.55 | 37.2 |
| L3 pump (no daemon) | 20 | 138 (109 to 504) | 215 | 661 to 1,253 | 20.96 | 30.0 |
| quinn stream | 20 | 1,494 | n/a | n/a | n/a | 5.6 |
| quinn datagrams | 20 | 1,226 delivered | n/a | n/a | n/a | 7.7 |

Raw per-run lines are in `experiments/quic-link-baseline/results/`.

### 9.3 Reading

1. **QUIC is not the ceiling.** On the same handshake and config, a quinn
   stream carries 2.6 Gbit/s at 0 ms and 1.5 Gbit/s at 20 ms (the latter is the
   inner window limit: the bare veth carries 1.57 Gbit/s on one TCP stream at
   20 ms), at 5.5 CPU s/GB. Kernel WireGuard on this loaded host: 3.0 and 1.3
   Gbit/s at 13.8 and 7.9 CPU s/GB. A bare QUIC flow is within 15 % of kernel
   WireGuard at 0 ms and ahead of it at 20 ms.
2. **The L3 path is the gap.** The daemons' kernel L3 reaches half of kernel
   WireGuard at 0 ms and costs 1.6 times its CPU per GB, with 100 to 300 inner
   retransmits per run where WireGuard has none. At 20 ms it collapses to 96
   Mbit/s, 7 % of kernel WireGuard, flat across runs and stream counts. QUIC at
   the same RTT is not the cause (point 1), nor is the outer congestion
   controller: the pump with CUBIC (`TUNLION_CUBIC=1`) measured 118 and 214
   Mbit/s, no better than BBR. The cause is not isolated here. The candidates
   are the three places a datagram is dropped or delayed without a signal:
   quinn's datagram send buffer (drop-oldest at 1 MiB; the datagram blast
   "sent" 59 million datagrams for 1.9 million delivered, every `send_datagram`
   returning Ok), the 256-slot `try_send` in `transport/direct/datagrams.rs:37`,
   and one TUN write per packet. Section 8 step 3 starts by counting each.
3. **Latency at idle is a match.** Ping over the daemons' L3 (0.30 ms) is no
   worse than over kernel WireGuard (0.39 ms) on this host; both are dominated
   by scheduling on a loaded machine, not by the data path.
4. **The daemon beat the bare pump at 0 ms** (1.45 against 0.75 Gbit/s). The
   likely reason is the socket: the daemon's endpoint gets large
   `SO_RCVBUF`/`SO_SNDBUF` (`transport/direct/handshake.rs:238-246`) and
   `serve_tun_*` uses quinn's defaults. Not verified separately.
5. **Datagram size at connect.** Both ends printed `max_datagram_size` on
   connect: 1162 and 1351. Below 1280 until path MTU discovery has run, which is
   5.3's black hole, observed.

An earlier measurement on a 4-core rig (`docs/adr-0001-wireguard-as-l3-data-plane.md`,
2026-07-25) found 479 against 1218 Mbit/s at MTU 1280. Today's 0 ms numbers
agree in shape (about half); the 20 ms collapse was not measured then.

## 10. Decisions and open questions

Decided by the owner (2026-12-19):

1. **CONNECT-IP interop is a goal.** The datagram framing is CONNECT-IP's on
   every link, and CONNECT-IP mode is first-class (5.1, 5.2).
2. **quinn changes go upstream**, with our fork carried meanwhile, as with the
   WebRTC fork (the time-bounded datagram queue, the batch datagram send, and
   any crypto-off-the-lock work in 6.6).
3. **The idle heartbeat stays** (5.6).
4. **The default link kind for L3** is decided after the WireGuard prototype's
   numbers on this document's rig.
5. **The MTU black hole and the 20 ms collapse are fixed in tunlion now**,
   ahead of the extraction (section 8 step 3).

Open:

1. **Formal analysis.** Commission a Tamarin or ProVerif model of the exporter
   MAC binding (and the WireGuard PSK derivation, and the RFC 9729 binding in
   CONNECT-IP mode) before the standalone project is published?
2. **The server certificate in CONNECT-IP mode**: a WebPKI name the owner holds,
   or a pinned self-signed key per node (5.2.1)?
