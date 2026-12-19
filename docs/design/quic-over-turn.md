# QUIC over TURN: one link kind between tunlion devices

> Status: approved design (2026-12-18). The owner decided every question in
> section 8; the decisions are recorded there. Implementation follows the plan
> in section 9, one PR per step. Steps 1 to 4 have shipped (#1343 to #1346,
> #1349 to #1353, #1356, #1357) and the relay grace was shortened (#1358);
> sections 11 to 14 record what changed and what was measured. Steps 5 (the
> real fleet) and 6 (deleting WebRTC for CLI links) wait for the owner.

Paths are relative to the repository. `transport/` is
`crates/filament-transport/src/`, `peerloop/` is `crates/filament-peerloop/src/`.
Line numbers name `origin/work/fresh-mesh` at `28268bf23`, not the
implementation. `fork/` is the webrtc fork at tag `tunlion-webrtc-0.17.1-p1.3`
(rev `a99021bf`), whose `turn/` crate is byte-identical to crates.io `turn`
0.17.1 (`Cargo.toml:161-174`).

## 1. Summary

Today a link between two tunlion devices is one of two different machines. If a
UDP path between them works it is direct QUIC (quinn), and if it does not it is
WebRTC: ICE, DTLS and SCTP through a TURN server. The second machine exists only
because the browser needs it, and it has cost us a second lifecycle, a second
liveness model, an ICE restart bug, an SCTP backoff that turned a 2 to 5 s gap
into 14 to 23 s, and a string of dead-channel and mux bugs.

The proposal: a relayed link between two tunlion devices is the same QUIC link as
a direct one, carried over a TURN allocation (RFC 8656) that quinn sees as a UDP
socket. Same handshake (X25519MLKEM768 plus the pair-secret channel binding),
same streams and datagrams, same heartbeat lane, same verdict. The relay is one
more candidate in the existing direct race, ranked by the one ordering function
that already ranks links. WebRTC stays only for browser peers.

| | Today (CLI to CLI, relayed) | Proposed |
| --- | --- | --- |
| Stack on the relay path | ICE + DTLS + SCTP over TURN (`transport/net.rs:1037`) | QUIC over TURN ChannelData |
| Handshake | DTLS fingerprint proof (C20) | the direct handshake verbatim (`transport/direct/handshake.rs:63`) |
| L2 streams | one ordered SCTP stream, sid-muxed | one QUIC stream per sid (`docs/design-l2-perstream-quic.md`) |
| L3 packets | reliable ordered sid `u32::MAX` (`transport/net.rs:953`) | QUIC datagrams |
| Liveness | 5 s DC keepalive, `heard_ms`, `DC_PEER_SILENT`, `WARM_RELAY_STALE_MS` | heartbeat lane on QUIC datagrams, same as direct |
| Repair after a path loss | ICE restart inside one SCTP association | a new QUIC link, make before break |
| Who it is for | everyone | browsers only |

## 2. Problem and evidence

### 2.1 Why the relay path is WebRTC today

Direct QUIC was added beside WebRTC, not instead of it. `transport/direct.rs:9-21`
says so: WebRTC/ICE/STUN/TURN is browser machinery, and `DirectTransport` is a
second `impl Transport` that rides the same trait. Everything that cannot win the
direct race falls back to WebRTC: `race_connect` returns `None` and "caller then
falls back to WebRTC" (`transport/direct.rs:1786-1791`), bounded by
`DIRECT_BUDGET` (5 s) or `DIRECT_ANSWERED_BUDGET` (15 s) (`transport/direct.rs:247-260`).
The stall ladder's last rung re-establishes over "relay-only ICE"
(`peerloop/conn/stall.rs:756-770`, `Rung::Relayed` at `:260`), latching
`relay_only` and calling `establish_relay_rescue` (`peerloop/conn/builds.rs:519`).
The only way tunlion knows how to reach a TURN server is through webrtc-ice, so
the only relayed link is a WebRTC one.

The comment on `direct_enabled` records why direct became the default:
"WebRTC is too flaky cross-machine (it gets 'stuck while connecting' even over
TURN), while direct-QUIC to a reachable peer is rock-solid"
(`transport/direct.rs:52-57`). The relay path is the part of that flaky stack we
still run between our own devices.

### 2.2 What the second machine costs

**A second lifecycle.** A WebRTC link has states QUIC does not: ICE gathering and
checking, the peer connection's own state, the data channel opening, an
establish that has "no transport or workers YET" but counts as live because "its
ICE agent is working" (`peerloop/liveness.rs:20-39`). `link_dead_for`,
`link_has_live_for` and `link_carries_for` (`peerloop/liveness.rs:29-53`) each
exist to reconcile the two lifecycles. Builds, held signals, ICE config caching
(`peerloop/conn/builds.rs:555-596`) and the make-before-break promotion from
WebRTC to QUIC (`peerloop/handoff.rs:1-30`, `peerloop/conn/promote.rs:16-47`) are
all there because two kinds of link exist for one pair.

**A second liveness model.** A DataChannel has no QUIC keepalive, so it needs a
5 s application keepalive, `heard_ms` (`transport/net.rs:757-767`),
`keepalive_silence_ms` and `DC_PEER_SILENT` (20 s, `transport/net.rs:134`),
`DC_WRITE_STALL` and `DC_FLUSH_STALL` (15 s, `transport/net.rs:66,84`), a
`dc_heartbeat` sidecar (`transport/net/dc_heartbeat.rs`), and the placement
exemption that refuses a non-direct link idle past `WARM_RELAY_STALE_MS`
(`peerloop/link_manager.rs:24-33,120-125`). `peer_present` and `relay_peer_live`
(`peerloop/link_manager.rs:281-302`) exist to read that model.

**SCTP backoff on a gap.** The relay stall fixed today on `work/relay-stall`
(PR #1338, commit `d3d8b042b`, fork tag `tunlion-webrtc-0.17.1-p1.3`): an ICE
restart closed the working generation at once, so a relayed link carried
nothing through re-gathering and re-checking, and SCTP's backed-off
retransmission timer (T3-rtx) stretched a 2 to 5 s gap into 14 to 23 s without
a byte on both ends (turn-stream gates C8/C9). The fix makes the restart make
before break inside webrtc-ice. It is the right fix for browsers. Between our own
devices it is a fourth patch to a fork we carry only to keep a stack we do not
need there.

**The ICE restart and fork patches.** `Cargo.toml:161-174` records them: webrtc-ice
0.17.1 sent on an unvalidated pair while a restart re-converged and the failed
send ended the SCTP association (#1016); the restart dropped the old generation
(#1338). Four commits on v0.17.1 now, and webrtc-ice still gathers no TCP or TLS
relay candidates, which is why `transport/turn_bridge.rs:1-40` exists.

**Dead-channel and mux bugs.** A sample, all specific to the DataChannel:

| Bug | Where |
| --- | --- |
| Two concurrent writes stamped with the same SSN; the peer merged two controls into one frame and dropped both | `transport/net.rs:1069-1077`, #639 (`581d67a36`) |
| A latched-dead channel read `is_dead() == false`, so reconcile and re-dial gates treated it as serving | `transport/net.rs:1360-1369` |
| `force_close` was a no-op; a closed data-channel link stayed Up at the peer | `transport/net.rs:1380-1393` |
| Warm opens went into the closed mux of a link replaced under the same peer id | `17c7d53bb` |
| All L2 sids share one ordered stream, so one undrained sid blocks the rest | `docs/design-l2-perstream-quic.md` (QUIC fixed it per stream; the DataChannel cannot) |
| L3 packets ride a reliable ordered sid, TCP over a reliable transport | `transport/net.rs:800,953`, `docs/design-l3-over-relay.md` |
| Relay keepalive writes stamped `idle_ms`, so a relay link to a stopped peer read "online" forever | `transport/net.rs:757-769`, `peerloop/link_manager.rs:268-285` |

Every one of these is a property of the WebRTC transport, not of relaying.

### 2.3 Today's numbers

| Measurement | Value | Source |
| --- | --- | --- |
| Relay gap after an ICE restart, before #1338 | 14 to 23 s with no byte either way (network gap 2 to 5 s) | turn-stream C8/C9, `d3d8b042b` |
| coturn on dovm (162.35.114.254), with the per-second policer | 0.01 to 0.8 MB/s | today's runs, before the fix |
| coturn on dovm, policer removed | 7.97 to 8.00 MB/s, 0 % loss, raw TURN client | PR #1340 (`work/coturn-no-policer`), applied live 2026-12-18 |
| Cloudflare TURN | 2.5 to 11 MB/s | today's runs |
| coturn bandwidth limits before the fix | `max-bps=1250000`, `bps-capacity=12500000` | `deploy/coturn/turnserver.conf:37-41`, removed by #1340 |
| coturn allocations per username | `user-quota=12` | `deploy/coturn/turnserver.conf:35` |
| SCTP on a lossy relay | "a few hundred bytes a second", against 50 to 80 KiB/s for direct QUIC on the same path | `transport/direct.rs:256-258` |

The coturn crawl was its bandwidth policer (`max-bps`/`bps-capacity`), which
dropped packets every second instead of shaping them. PR #1340 removes it, and a
raw TURN client then measured 7.97 to 8.00 MB/s with no loss. Our coturn is
therefore first in the server order (4.6).

## 3. Goals and non-goals

Goals:

- A relayed link between two tunlion devices is a `DirectTransport`: one QUIC
  connection, the same code above the socket.
- One ordering decides lan, direct and relay, for the race and for placement.
- One liveness verdict for a link, whatever its path.
- Delete the WebRTC path for CLI-to-CLI links: no fallback to it.
- A lost relay allocation is repaired make before break, with a gap bounded by
  the verdict, not by a transport's internal backoff.

Non-goals:

- Browsers. They keep WebRTC; nothing in `frontend/` changes. WebTransport for
  browsers is a separate question.
- Fixing coturn throughput (done separately in #1340).
- Multipath QUIC.
- New CLI verbs or flags. None are needed (section 6).

## 4. Design

### 4.1 A TURN allocation as a UDP socket

A TURN allocation (RFC 8656) gives the client a relayed transport address on the
server. The client talks to the server over one 5-tuple; the server forwards to
and from peers on the relayed address. That is a UDP socket with a fixed first
hop. quinn needs exactly a UDP socket.

**Allocation.** `Allocate` with `REQUESTED-TRANSPORT=UDP`, the 401 nonce and
realm dance, then the long-term credential from `/api/config` (4.6). Request
`DONT-FRAGMENT` so path MTU discovery is honest (4.2); if the server refuses it
(420), allocate without it and cap the MTU (4.2). Requested lifetime 600 s (the
RFC default); `Refresh` at half the granted lifetime, as the turn crate does
(`fork/turn/src/client/relay_conn.rs:85`).

**Permissions.** A permission is per peer IP (no port) and lasts 300 s. The
socket installs one for each IP it will send to: the peer's relayed address IP
(relay to relay) and nothing else. Permissions are refreshed by the channel
binding refresh below, which installs the same permission.

**Channel bindings, not Send/Data indications.** Every QUIC packet goes as
ChannelData: a 4-byte header (channel number, length) in front of the QUIC
datagram. A Send indication costs about 36 bytes per packet (STUN header,
XOR-PEER-ADDRESS, DATA, FINGERPRINT) and breaks the MTU budget in 4.2 on IPv6.
So the socket binds a channel (`ChannelBind`, one round trip, which also
installs the permission) to the peer's relayed address BEFORE the first QUIC
packet to that peer, and never sends data as a Send indication. A binding lasts
600 s; refresh at 300 s (the turn crate refreshes at 5 minutes,
`fork/turn/src/client/relay_conn.rs:314-319`). The socket accepts inbound Data
indications as well as ChannelData, because the peer's server may deliver a
packet that arrives before its own binding as a Data indication.

**Which pairs.** (Decided in one place, `relay::leg::race_legs`, as shipped
in 2b.) Each side holds one allocation and advertises its relayed
address. Two pair shapes are dialed, and step 0 (section 10) decides why both
are needed:

- **Half relay:** the peer's plain direct endpoint to our relayed address (and
  ours to the peer's). Needs the dialing side's UDP egress, which every side
  that is not UDP-blocked has. The allocation installs a permission for the
  peer's server-reflexive IP from the `transport-offer`, and binds a channel to
  the exact address the first packet arrives from (a symmetric NAT's port need
  not be the one STUN saw), so the first packets may arrive as Data indications.
- **Relay to relay:** our relayed address to the peer's. Works whatever either
  side's NAT or firewall does, but only on a server that forwards a sustained
  flow between two of its own allocations. Our coturn does (19.7 MB/s, no
  loss); Cloudflare does not: it forwards relay to relay for about one second
  (2 to 24 MB, at every rate from 1 to 20 MB/s) and then drops everything until
  the flow pauses, while relay to a plain peer holds 19.9 MB/s. So relay to relay
  is dialed only when both relayed addresses are on a server marked
  relay-to-relay capable, a per-server fact in the one server-order function.

As shipped:

- The relay candidate in the offer carries `addr`, `via` (the route label)
  and `r2r` (whether that relay forwards between its own allocations).
- Our allocation accepts the peer's one relay connection, whichever shape
  the peer dialed.
- Before the race, our allocation installs one permission per peer IP from
  the offer (host, server-reflexive, server-asserted). They go one per
  request because a relay refuses a whole request for one address it will
  not relay to.
- A relay view receives by those IPs and pins the first address it hears
  from (`RelaySocket::view_from`).
- Each end dials one relay connection: from its allocation to the peer's
  relayed address when both relays have `r2r` (relay to relay), else from
  its shared endpoint (half relay).

Both shapes are one class in the race (4.4), ranked by direction only, so
there is at most one relay connection per direction and the winner is
unique (#1358). #1350 first ranked the half relay above relay to relay and
dialed both. The accepting end then had to tell the shapes apart by source
address, which it cannot do before the peer's candidate arrives, and the two
ends could take different connections. Both are `relay` to `path_rank`.

**One allocation per daemon, not per link.** An allocation can serve many peers
through many channels (channel numbers 0x4000 to 0x4FFF). The daemon holds one
allocation per TURN server it uses, for its lifetime, the way it holds one shared
direct endpoint (`transport/direct.rs:211-230`). Its relayed address is known
before any race starts, so a relay candidate costs no allocation round trips at
establish time, and coturn's `user-quota=12` and port range are spent once per
daemon instead of once per link. A one-shot command process (`exec`, `send`)
normally rides the daemon's warm link; when it must dial itself, it allocates on
demand and releases (`Refresh` lifetime 0) on exit.

As shipped (`relay::pool`), every process holds one allocation, started by its
first direct attempt that may relay. Relays are tried in config order, one
relay at a time (`servers::relay_groups`): our coturn first, and Cloudflare
only when coturn allocated nothing (8.2). An offer never waits for the
allocation. If the allocation is not ready when the offer goes out, it is
re-sent the moment it is (trickle), because the peer's race is already
running and its relay legs wait for it.

**Reuse of the turn crate.** The fork's `turn` crate has a full client
(`fork/turn/src/client/mod.rs:624`, `Client::allocate`) returning a `RelayConn`
that does permissions, binding and refresh for us. Its data path is not fit for
quinn: `send_to` is async and takes a tokio `Mutex` per packet
(`fork/turn/src/client/relay_conn.rs:158-163`), sends Send indications until a
binding is ready (`:294-308`), and inbound packets cross an mpsc queue of 1024
behind another lock (`fork/turn/src/client/mod.rs:46,429-440`). quinn's
`try_send` must not await. So:

- Control (Allocate, Refresh, CreatePermission, ChannelBind and their error
  handling) uses the turn crate's message types (`turn::proto`, `stun`), as
  transactions on the socket we own. The crate's client is acceptable for the
  first step if it saves time, but not as the shipped data path.
- Data is ours: ChannelData encode and decode (`turn::proto::chandata`,
  `fork/turn/src/proto/chandata.rs:45-93`) on a socket we own, synchronously,
  inside `try_send` and `poll_recv`.

No fork change is needed for this. The `turn` crate's in-process server
(`turn::server`) is a ready test fixture (section 7).

**UDP, TCP and TLS to the TURN server.** The allocation is always a UDP relay on
the server; only the client-to-server leg varies. `transport/turn_bridge.rs`
already carries TURN over TCP and TLS as a loopback UDP endpoint, ordered UDP,
then TCP after `TCP_AFTER` (1.5 s), then TLS after `TLS_AFTER_TCP`
(`transport/turn_bridge.rs:24-38,56-61`). The relay socket uses the same bridge,
so TCP and TLS live in one place. The bridge's ordering today waits on ICE
candidate events; it needs a trigger that is not ICE (the relay socket reporting
"UDP allocation answered" or "failed"), which is a small change in that module.

What QUIC over TURN-TCP or TURN-TLS costs:

| Effect | How bad | Mitigation |
| --- | --- | --- |
| Head-of-line blocking: one lost TCP segment holds every QUIC stream and datagram behind it, heartbeats included | One RTT to the TURN server per loss (fast retransmit), 200 ms or more for a tail loss (RTO) | Bounded send buffer, below |
| Two congestion controllers: TCP's under QUIC's (BBR here, `transport/direct/handshake.rs:136-140`) | TCP repairs the loss QUIC would react to, so QUIC sees delay instead; while TCP stalls, QUIC's PTO fires and resends data still queued in TCP, spending the narrow pipe twice | The bridge's 128 KiB send buffer and 64-packet queue drop excess like a UDP relay (`transport/turn_bridge.rs:70-79`), which bounds queueing delay at 128 KiB over the rate (about 50 ms at 2.5 MB/s) and keeps QUIC's controller in charge |
| Throughput ceiling of the TCP leg | Roughly MSS / (RTT x sqrt(loss)): at 50 ms and 1 % loss about 0.35 MB/s; at 0.1 % about 1.1 MB/s; on a clean path, line rate | None; it is the TCP leg's ceiling |
| L3 datagrams lose "lossy, unordered" on the TCP leg | Inner TCP over a reliable leg; delay spikes, not loss | Accept: it is the last resort |

Acceptable when UDP to the TURN server is blocked outright (corporate, hotel and
some mobile networks), because the alternative is no link. The networks that
block UDP are usually clean, where the TCP leg costs little. Not acceptable as a
preference: the bridge's ordering already makes TCP and TLS the last resort, and
the route label says so (section 6).

### 4.2 How quinn sees it

quinn 0.11.9 (`crates/filament-transport/Cargo.toml:69`) takes any
`quinn::AsyncUdpSocket` through `Endpoint::new_with_abstract_socket`. The relay
socket implements it:

| `AsyncUdpSocket` | Relay socket |
| --- | --- |
| `try_send(&Transmit)` | Look up the channel for `transmit.destination`; prepend the ChannelData header; send on the socket to the TURN server (or into the bridge). No channel yet: return `WouldBlock` and wake when the bind completes. Never a Send indication. |
| `poll_recv` | Read from the TURN server socket; ChannelData or a Data indication becomes a datagram from the peer's relayed address; STUN responses go to the control transactions; anything else is dropped. |
| `local_addr` | Our relayed address (what the peer sees; shown by `doctor`). |
| `max_transmit_segments` | 1 (see GSO below). |
| `max_receive_segments` | 1. |
| `may_fragment` | `false` when the allocation granted `DONT-FRAGMENT`, else `true`. |

**Path MTU.** QUIC requires 1200 bytes of UDP payload. On the relay path the
outer packet is the QUIC datagram plus 4 (ChannelData) plus 8 (UDP) plus 20 or 40
(IPv4 or IPv6): 1232 or 1252 at the minimum, under 1280. With a Send indication
instead (about 36 bytes) IPv6 would be 1284, over 1280: one more reason ChannelData
is the only data form. quinn's MTU discovery probes upward and detects black
holes; the relay endpoint sets its upper bound to 1500 minus 48 (IPv6 plus UDP)
minus 4, that is 1448, instead of quinn's default 1452, so a probe never needs
fragmentation on the client leg. The server-to-peer leg is the server's to
fragment or drop; with `DONT-FRAGMENT` granted it drops, and quinn's discovery
backs off.

**ECN.** A TURN server does not reliably carry ECN marks between its two legs
(coturn does not), so ECN validation would fail anyway. The relay socket reports
no ECN on receive and ignores the requested codepoint on send. quinn then runs
without ECN on this path.

**GSO and GRO.** Not on the relay path at first: one QUIC datagram per ChannelData
message per syscall. ChannelData over UDP is not padded, so equal-size QUIC
segments stay equal-size with the 4-byte header and GSO is possible later. At
TURN rates (2.5 to 11 MB/s, about 2k to 9k packets a second) syscalls are not the
bottleneck. Revisit only if the throughput gate says so.

quinn itself ties the two together: it runs path MTU discovery only on a socket
that says it does not fragment (`allow_mtud = !may_fragment`). So on a server
that refuses `DONT-FRAGMENT` (Cloudflare, section 10) a relayed link stays at
1200-byte packets, which costs a few percent of goodput and never black-holes.

**Socket buffers.** The socket to the TURN server gets the same large
`SO_RCVBUF`/`SO_SNDBUF` as the direct endpoint
(`transport/direct/handshake.rs:213-246`).

**Transport config.** The relay endpoint uses `direct_transport_config` verbatim
(`transport/direct/handshake.rs:124-145`): 7 s keepalive (which also keeps the
client-to-server NAT mapping alive), 21 s idle timeout, the same windows, BBR.
The keepalive does not refresh TURN state; the socket's own timers do.

**Workers.** A direct link may dial extra worker connections on their own
ephemeral endpoints for throughput (`transport/direct.rs:1545-1571`). A relayed
link does not: its rate is the TURN server's, not one connection's window, and
each worker would need its own allocation and channel. The worker count is zero
for a relay route, decided where the worker count is decided today.

### 4.3 Connection migration or a new link

Can one QUIC connection move between a direct path and a relayed one? Not in a
way we can use:

1. **QUIC v1 lets only the client migrate.** The server cannot change the
   address it sends from (beyond `preferred_address` during the handshake). A
   relay-to-relay pair needs BOTH ends to change their 5-tuple: the server too
   must start sending through its allocation. That is not expressible.
2. **quinn migrates by rebinding the whole endpoint.** `Endpoint::rebind` moves
   every connection on the endpoint, and the direct endpoint is shared by all of
   a daemon's links (`transport/direct.rs:211-230`). Moving one peer to relay
   would move all of them.
3. **Roles are not ours to choose.** The race is a simultaneous open
   (`transport/direct.rs:1786-1791`); which end is the QUIC client is whichever
   dial won, so "the client migrates" would hold for half the links.
4. **No multipath in quinn 0.11.** The multipath extension
   (draft-ietf-quic-multipath) would make a relay path a second path of one
   connection. It is not in quinn 0.11; revisit if upstream ships it.
5. **We already have the right mechanism.** A device may hold more than one link;
   `link_order` picks among them (`peerloop/link_manager.rs:230-237`),
   `route_link` moves the overlay route (`:250-264`), and the handoff moves a
   transfer at a frame boundary with nothing resent (`peerloop/handoff.rs:1-30`).
   `usable_for_continuity` keeps routes over a link while its repair swaps a
   fresh transport under them (`crates/filament-proto/src/link_liveness.rs:19-28`).
   The stall ladder already switches a live session between a direct link and a
   relayed one (`peerloop/conn/stall.rs:770-830`), and the upgrade prober moves
   it back (`peerloop/conn/stall.rs:177`, `:837`).

**Recommendation: a relayed path is a new link.** Moving between direct and
relay, or between two allocations, is a new QUIC connection built beside the old
one, installed when proven, then the old one retired: make before break, through
the machinery that exists. This also fixes the backoff problem at its root: a
repaired path starts a fresh connection with fresh timers. quinn's PTO backs off
exponentially inside one connection just as SCTP's T3-rtx does; we never ask one
connection to heal across a long gap, the verdict replaces it (4.7).

### 4.4 The candidate and the race

The relay is one candidate in the existing direct race, the way hole-punching is
(`peerloop/holepunch.rs:1-18`): its own socket, wrapped in a quinn endpoint, the
handshake and MAC run by `race_connect_labeled` verbatim (`peerloop/holepunch.rs:397`,
`transport/direct.rs:1826`).

**Offer.** The `transport-offer` carries `(candidates, srflx, server_public,
proto, ch)` today (`peerloop/conn/direct.rs:283-313`). It gains `relay`: our
relayed address and the TURN server's name for display. No compatibility shim
(no users): both ends change together.

**Race.** (As shipped in 2b, #1349 to #1351. Step 2 first shipped the relay
as rung 3, raced only after rung 1 and rung 2 had failed.) One race,
`direct::race_connect_legs`: the direct candidates from the shared endpoint,
plus legs that each bring their own endpoint when ready. The legs are the
punched socket (rung 2, `holepunch::leg`) and the relay shapes
(`relay::leg::race_legs`, 4.1). Every connection of every leg goes through
the one `pick_preferred`, ranked by `race_rank(path, preferred direction)`,
best first:

| Path (`RacePath`) | Route label |
| --- | --- |
| Direct: rung 1's candidates | `direct-quic` |
| Punched | `holepunched` |
| Relay: relay to relay when both relays carry it, else the half relay; one per end | `relay via <relay>` |

A connection of rank 0 (direct, preferred direction) is taken at once.
Otherwise the race holds the best so far and takes it at the end of its grace,
which restarts whenever a better one is taken into hand. For a relayed
connection the grace is `RELAY_GRACE` (1 s, one lost direct Initial: quinn's
first PTO at its 333 ms initial RTT estimate) or 4 RTT if that is longer,
counted from the relayed connection's authentication. The race waits past the
grace for any better connection whose QUIC handshake has completed
(`best_answered`). An end cannot finish authenticating a connection the other
end gave up on before its own handshake completed, so the two ends never take
different connections. On a network where direct works, direct wins. Where it
does not, the link is up over the relay about one grace after the relay
handshake, instead of after `DIRECT_BUDGET` and then a whole WebRTC establish.
The grace can shrink once a relayed link upgrades itself to direct (step 3b).

**One decision.** Today the preference lives in two places that can disagree:
the race's `is_preferred` closure, and `link_order`'s `direct` bool
(`peerloop/link_manager.rs:230-237`). They become one function:

```rust
/// THE rank of a path, best first: lan, direct, relay. Used by the race
/// (`pick_preferred`'s is_preferred and grace) and by `link_order`. Pure.
pub fn path_rank(kind: RouteKind) -> u8
```

`LinkObs::direct` (`peerloop/link_manager.rs:74-76`) is replaced by
`route: RouteKind`, and `link_order` ranks by `path_rank(route)`, then age, then
pid, as now. A guard test asserts the race and `link_order` call `path_rank` and
nothing else ranks paths (the source-scan pattern already used for one-place
decisions).

**`--relay` keeps its meaning.** `direct_permitted` exists because a relay-mode
session promised to hide this machine's address and direct cannot keep that
promise (`peerloop/liveness.rs:59-71`). QUIC over TURN can: under `--relay` the
offer carries only `relay`, and the race dials only from the relay endpoint, so
the peer sees our relayed address and nothing else. `direct_permitted` becomes
"which candidates may be offered", still decided once at `Conn` construction.
`--no-relay` (`peerloop/host.rs:438-439`) offers no `relay` candidate.

**Upgrade back to direct.** (As shipped in 3b, #1352 and #1353; section 12.)
On a relayed link the existing upgrade prober keeps
trying direct (`peerloop/conn/stall.rs:177,837`) and a direct winner is installed
beside it; `link_order` prefers it, and the handoff or `route_link` moves the
work. Nothing new.

### 4.5 Identity and keys

The relay path runs the direct handshake unchanged:

- TLS 1.3 offering and accepting only `X25519MLKEM768`
  (`transport/direct/handshake.rs:60-66`); a peer without it fails the handshake
  (`kx_refusal`, `:86-93`).
- The pair-secret channel binding: an RFC 5705 exporter over the session, HKDF of
  the pair secret, an HMAC over (keying material, direction) both ways, constant
  time compare (`transport/direct.rs:23-30`). A relay that terminated TLS on each
  side would get different keying material and fail the MAC.
- The device certificate and proven identity, exactly as on a direct link.

The TURN server sees ChannelData whose payload is QUIC. What it learns: both
ends' public IPs, timing and volume, and what anyone can read from a QUIC
Initial (Initial keys derive from the public connection ID): the ALPN
`filament-direct/1` and SNI `filament-direct` (`transport/direct.rs:264`,
`:2064`). It learns no key, no identity and no content. That is the same exposure
as today's DTLS through TURN, and the same as any on-path observer of a direct
link. It is honest to say so in `doctor` (section 6); hiding the ALPN would be
security theatre, since IPs and timing already identify the pair.

A malicious relay can drop, delay or reorder, which QUIC treats as a bad path. It
cannot inject: every packet is authenticated by the connection keys.

### 4.6 Credentials

**Where they come from.** `/api/config`, as today, cached by the daemon
(`peerloop/conn/builds.rs:555-596`). Two kinds of entry:

| Server | Credential | Lifetime | Source |
| --- | --- | --- | --- |
| coturn on dovm (`turn:` 3478, `turns:` 443) | REST-API: username is the expiry timestamp, password HMAC-SHA1 of it with `static-auth-secret` | `FIL_TURN_TTL`, 1 h default | `backend/config.py:91-116`, `edge/signal/src/config.ts:20-34` |
| Cloudflare Realtime TURN | minted by Cloudflare's API with `ttl = FIL_TURN_TTL`, shared until half the TTL passed | 1 h | `backend/config.py:119-163`, `edge/signal/src/config.ts:54-81` |

**Server order.** One function picks the order to try servers in, from the
config: our coturn first (8 MB/s with no loss since #1340), then Cloudflare
(owner decision 8.2). UDP before TCP before TLS within a server, by the bridge.
The daemon allocates on the first server that answers and keeps no second
allocation (8.4).

**Lifetime and refresh.** A credential matters at every authenticated request:
Allocate, Refresh, CreatePermission, ChannelBind, and the allocation must keep
using the username it was created with (RFC 8656). Step 0 (section 10) measured
what happens once that username has expired: our coturn keeps granting Refresh
and ChannelBind (the expiry is checked at Allocate only), while Cloudflare
refuses both with `400`, so a Cloudflare allocation cannot outlive its credential
by more than one refresh interval. One rule covers both: a relay allocation is
rotated before its credential expires: at 80 % of the
credential's life the daemon fetches a fresh config, allocates anew, advertises
the new relayed address, builds the new links beside the old ones, and releases
the old allocation once nothing rides it. This is the same make-before-break path
as an allocation lost by surprise (4.7), so the path we must test anyway runs
every 48 minutes on every relayed daemon.

**Failure handling.**

| Failure | Response |
| --- | --- |
| `401` with a stale nonce | Retry with the new nonce (normal STUN auth) |
| `400` (Cloudflare) or `401` after retry, or `441` wrong credentials | Cloudflare answers `400` once the credential has expired under a live allocation (section 10). Fetch config off the loop (`refresh_ice_config_off_loop`, `peerloop/conn/builds.rs:598`), retry once with the fresh credential, then the next server |
| `437` allocation mismatch | The server lost our allocation: make a new one (4.7) |
| `486` quota reached | The next server; log the quota (coturn `user-quota=12`) |
| `508` insufficient capacity | The next server |
| UDP to the server unanswered | The bridge moves to TCP, then TLS (`transport/turn_bridge.rs:24-38`) |
| Config unreachable | No relay candidate; direct still races; `doctor` says why. Under `--relay` the establish fails with that reason, as `ice_fallback_allowed` does today (`peerloop/liveness.rs:55-58`) |
| Every server refused | No relay candidate, said once per episode, not per attempt |

`/api/config` is public: any client can mint relay credentials today
(`deploy/coturn/turnserver.conf:37-38` says so; the limits there are the abuse
bound). This design does not change that (8.5). Cloudflare, which bills by
volume, carries CLI relay traffic only when coturn is unreachable or refuses.

### 4.7 Liveness

**One verdict per link, whatever its path.** A relayed QUIC link is a
`DirectTransport` with `heartbeat_ready()` true (`transport/direct.rs:953-960`),
so the heartbeat registry drives one `LinkLiveness` per transport generation
(`crates/filament-proto/src/link_liveness.rs:5-8`: 2 s beat, Suspect at 6 s, Down
at 9 s; `peerloop/link_manager/liveness/registry.rs:12-60`). `answering()` and
`usable_for_continuity()` (`link_liveness.rs:19-37`) mean the same thing on every
path. RTT comes from `Up { rtt_ms }` and includes the relay hop, which is what a
person should see.

**What changes for heartbeats.** Nothing on the wire: they ride QUIC datagrams on
the relay path as on the direct one. What goes away for CLI links is the DataChannel
model: the 5 s keepalive, `heard_ms`, `keepalive_silence_ms`, `DC_PEER_SILENT`,
and the `WARM_RELAY_STALE_MS` idle rule in `eligible` and `route_link`
(`peerloop/link_manager.rs:120-125,250-264`). Those rules exist for a transport
without a heartbeat lane; they stay for browser links only, and are keyed on
`heartbeat_ready() == false`, not on "not direct".

**Allocation loss.** A TURN server does not tell a client it dropped an
allocation. The relay socket knows it in three ways: a Refresh or ChannelBind
answered `437` or not at all, the socket to the server erroring (or the bridge's
stream closing), and the verdict. The first two latch a `lost` flag that
`DirectTransport::is_dead()` reads, so the link is dead at once instead of at the
21 s idle timeout. The third catches the silent case: the server stops forwarding
and the verdict goes Suspect at 6 s. Either way the response is the stall
ladder's repair: a new allocation (or the other server), a new link beside the
old one, installed when proven. Budget for an unplanned loss: Suspect (6 s) plus
an allocation (2 RTT) plus a QUIC handshake and MAC (about 3 RTT), under 8 s at
100 ms to the relay, against 14 to 23 s today. A planned rotation has no gap.

### 4.8 What is deleted, what stays

Deleted for CLI-to-CLI links (step 6):

| Code | Why it goes |
| --- | --- |
| Building a WebRTC link to a peer that did not say `direct:false` | The relay candidate replaces it |
| Rung (d)'s WebRTC escalation: `establish_relay_rescue` for CLI peers and the `relay_only` latch that forces relay-only ICE (`peerloop/conn/stall.rs:770-800`, `peerloop/conn/builds.rs:514-537,749`) | Rung (d) becomes "re-race with only the relay candidate", inside the same QUIC machinery |
| The WebRTC-to-QUIC promotion for CLI pairs (`peerloop/handoff.rs`, `peerloop/conn/promote.rs`), where it exists only because a CLI pair could start on WebRTC | A CLI pair starts on QUIC. The handoff stays wherever it moves work between two QUIC links |
| `DIRECT_BUDGET` as "time before WebRTC" (`transport/direct.rs:247`) | It becomes the race's budget only |
| `TUNLION_DIRECT=0` (`transport/direct.rs:58-61`) and `TUNLION_DIRECT_TEST_BLOCK` | No other CLI transport to fall back to. Test hooks that force relay replace them (section 7) |
| DataChannel-only liveness readers on CLI links (4.7) | One verdict |

Stays, for browser peers only:

- `DataChannelTransport` (`transport/net.rs:1037`), webrtc-ice and the fork patches
  including #1338, `turn_bridge` for the browser's relay, `/api/config` ICE servers.
- The DataChannel liveness model, keyed on `heartbeat_ready() == false`.
- `webrtc_only`, the one place a peer is known to be a browser
  (`peerloop/conn.rs:3826-3834`, `peerloop/conn/builds.rs:1374-1429`). A guard test
  asserts no WebRTC build is ever started for a peer not in it.

## 5. Where each decision lives

| Decision | One place | Guard |
| --- | --- | --- |
| Rank of a path (race and placement) | `path_rank` in `peerloop/link_manager.rs` | source scan: no other ranking; `lm_p6_prefer_direct` sim assertion generalised to rank (`peerloop/link_manager.rs:179-188`) |
| What a route label means | `RouteKind` (`peerloop/route_kind.rs:8-65`), gains `relay via <server>` and `relay via <server> over tls` labels | the existing `every_label_the_daemon_makes_has_one_kind` test |
| Which candidates are offered (`--relay`, `--no-relay`) | `direct_permitted` successor in `peerloop/liveness.rs` | the existing relay-mode test (`peerloop/conn.rs:3975-4009`) extended: under `--relay` the offer has only `relay` |
| Server order and transport order | one function in the relay socket module; TCP/TLS ordering stays in `turn_bridge` | unit test over configs |
| Whether a peer gets WebRTC | `webrtc_only` | guard test (4.8) |
| Link liveness | `LinkLiveness` per generation | unchanged |
| Worker count | where it is decided today, zero for relay | unit test |

## 6. Ergonomics and observability

No new verbs, no new flags. `--relay` and `--no-relay` keep their meanings
(4.4). `doctor <device> --relay` (`cli/src/doctor.rs:40-88`) already exists and
now probes a QUIC relay link.

| Surface | Relayed QUIC link shows |
| --- | --- |
| `reach <device>` | `pong via relay (cloudflare) 84 ms`; over a stream leg, `pong via relay (cloudflare, tls) 120 ms` (`cli/src/ping.rs:60`, words from `RouteKind::reach_words`) |
| `devices` | the route column says `relayed` as today (`RouteKind::shown`), with RTT from the verdict; `--json` adds `relay: "<server name>"` |
| `doctor <device>` | `relay · TURN cloudflare (udp)   our 104.30.x.x:51234 ↔ peer 104.30.y.y:61022` in place of today's `relay · TURN (encrypted, no direct 5-tuple)` (`cli/src/doctor.rs:278-283`), plus the line "the relay sees both IPs and volume, not content or keys" |
| `doctor` preflight | per TURN server: Allocate and release (`Refresh` lifetime 0), over which leg, the round trip, or the error code. Replaces the ICE relay-candidate gather as the relay check (`cli/src/doctor.rs:817-877`) |
| relay banner | unchanged words, same trigger (`peerloop/host.rs:437`, `transport/net.rs:154`) |

The relay's name is the TURN URL's host, shortened for the two we run:
`cloudflare` for Cloudflare's host, `tunlion` for ours. `describe_path`
(`transport/net.rs:2904`) gets `relay`, `relay_server` and `relay_leg`
(udp, tcp, tls) from the transport instead of from an ICE pair.

## 7. Testing

### 7.1 Unit and in-process

- ChannelData framing, the control transactions and every error row of 4.6
  against `turn::server` in process (the fork's own server, no coturn needed).
- quinn over the relay socket on loopback through `turn::server`: handshake,
  MAC, streams, datagrams, heartbeat Up.
- The sim backend (`BoundEndpoint::Sim`, `transport/direct.rs:332-336`) gains a
  relay path so the model-checked link manager (`proofs/link_manager_model.py`)
  covers `path_rank` and relay-to-direct moves.

### 7.2 Forced-relay fleet

Two network namespaces, A and B, and a third, T, with the TURN server. nftables
drops all UDP and TCP between A and B; each reaches only T. Cells:

| Cell | Setup | Must hold |
| --- | --- | --- |
| R1 relay over UDP | coturn in T, UDP 3478 open | link up, route `relay via ...`, verdict Up |
| R2 over TCP | UDP to T dropped | link up over the TCP leg, label says `tcp` |
| R3 over TLS | only TCP 443 to T | link up over TLS |
| R4 direct wins | A-B UDP allowed | route `direct`; the relay candidate lost the race; no data via T |
| R5 upgrade | start as R1, then allow A-B UDP | moves to direct with a live shell intact |
| R6 `--relay` | A-B open, `--relay` on A | route relay; B never sees A's address (capture on B) |
| R7 `--no-relay` | as R1 with `--no-relay` | fails with the reason, no hang |
| R8 credential expiry | `FIL_TURN_TTL=120` | rotation every ~96 s with a live transfer and shell, no gap |

Run against coturn and against `turn::server`. These run on build-1 or a CI
runner, not dovm.

### 7.3 Gates on the relay path

| Gate | Measured | Pass |
| --- | --- | --- |
| Exec latency | `exec true` over a warm relayed link, 50 runs | p50 within relay RTT + 30 ms; p95 within 2 x relay RTT + 50 ms |
| Throughput | 256 MiB send over R1, against a raw UDP flood through the same server in the same run (the server's ceiling, not a constant) | at least 80 % of that ceiling |
| Throughput, stream leg | the same over R3 on a clean path | at least 60 % of the UDP-leg result |
| Lossy relay | R1 with 2 % loss and 200 ms RTT by netem | a send completes; at least the direct-QUIC rate on the same netem (`transport/direct.rs:256-258` gives the reference) |
| Liveness | stop B's daemon (SIGSTOP) | Suspect within 6 s, Down within 9 s, as direct |

### 7.4 The ICE-restart equivalent

The case #1338 fixed for WebRTC, on the new path:

- **Lost mid-transfer.** During a 256 MiB send and an open shell, T drops A's
  allocation (restart `turn::server`, or nftables drops A's 5-tuple to T then lets
  a new one through). Pass: no restart from zero (resume by offset), the shell
  survives, the longest gap with no byte delivered is under 10 s, exit 0. Today's
  equivalent is 14 to 23 s.
- **Planned rotation.** R8 with a transfer running: the longest gap is under 1 s.
- **Server failover.** Two TURN servers in T; the first dies mid-transfer. Pass as
  for the lost allocation, on the second server.

### 7.5 Real fleet

Two owner machines (the Mac and pop-os) with an outbound rule on one that drops
UDP and TCP to the other's addresses, so only relay works, first through
coturn, then through Cloudflare. Check `reach`, `devices`, `doctor`, an `exec`
loop, a 1 GiB send, a shell left open for an hour (one credential rotation), and
the move back to direct when the rule is lifted. Owner rule: the rule is set by a
self-reverting script with a deadline, never by hand, so it cannot lock the owner
out.

## 8. Risks and decisions

The owner decided every row on 2026-12-18: 8.1, 8.2 and 8.10 as written in the
decision column, the rest by accepting the recommendation.

| # | Question or risk | Decision |
| --- | --- | --- |
| 8.1 | Delete WebRTC for CLI-to-CLI completely, with no fallback if QUIC over TURN fails? | **Decided: delete, no fallback**, after the real-fleet check (step 5). A fallback is a second lifecycle kept forever, which is the thing this design removes. Both fail only when no TURN server is reachable, and then WebRTC fails too. |
| 8.2 | Relay order? | **Decided: our coturn first, Cloudflare second.** coturn is fixed (#1340, 7.97 to 8.00 MB/s, 0 % loss). The order is one function. |
| 8.3 | Credential TTL: keep 1 h and rotate, or raise `FIL_TURN_TTL`? | **Keep 1 h.** Rotation is the same make-before-break path as an unplanned loss, so running it hourly keeps that path tested in production. |
| 8.4 | A second, warm allocation on the other server (rung (b) warm redundancy for relay)? | **Not at first.** The unplanned-loss gap is bounded by the verdict (under 8 s). Add it only if the real fleet shows allocation loss is common. |
| 8.5 | `/api/config` is public, and Cloudflare, the second relay, bills by volume. | **Keep it public** (browsers need it, coturn has abuse caps) and **set a Cloudflare spend alert and cap**. Gating credentials behind the signaling session is possible later; it is not needed to ship this. |
| 8.6 | coturn `user-quota=12` per username, with one cached credential shared by a daemon. | With one allocation per daemon (4.1) this is not hit. Keep 12. |
| 8.7 | TURN over TCP/TLS on by default as the last resort? | **Yes**, labeled `relay ... over tcp/tls` so the person knows why it is slow. |
| 8.8 | Cloudflare TURN behaviour unverified: ChannelBind, relay to a relayed address on the same service, `DONT-FRAGMENT`, credential expiry at Refresh. | **Answered by step 0 (section 10).** ChannelBind works on both. Relay to relay does not sustain on Cloudflare, so Cloudflare serves the half-relay shape only (4.1). Cloudflare refuses `DONT-FRAGMENT` (420), coturn grants it. Cloudflare refuses an expired username with `400`, coturn does not. |
| 8.9 | quinn's `AsyncUdpSocket` is a public but less-travelled API; quinn upgrades may change it. | Accept. The adapter is small and covered by the loopback tests. |
| 8.10 | Hole-punching is still opt-in (`TUNLION_HOLEPUNCH=1`, `peerloop/holepunch.rs:31-34`). With a fast relay candidate, a pair that could punch rides the relay instead. **Decided: hole-punching on by default when this lands** (step 2), in the same race and ranked by `path_rank`. Shipped in 2b (#1351): on unless `TUNLION_HOLEPUNCH=0`, a leg of rung 1's race ranked between rung 1's candidates and the relay; the offer waits for its STUN at most 200 ms past the candidates. |
| 8.11 | The TURN operator learns both IPs, timing, volume and that it is tunlion (ALPN in the Initial). | Accept and say so in `doctor`. No padding or ALPN hiding: theatre against an observer that already has the IPs. |

## 9. Plan

Sizes: S is up to a day, M two to four days, L a week or more. Each step is
shippable on its own and lands only with its gate green. No build on dovm; every
step builds and tests on build-1 or CI.

| Step | Contents | Size | Gate |
| --- | --- | --- | --- |
| 0. Verify (done, section 10) | `transport/relay/probe.rs` and its gate, run on build-1: allocate, ChannelBind, relay to relay, `DONT-FRAGMENT`, Refresh after credential expiry, on coturn and Cloudflare, plus the same checks against the in-process `turn::server` as the test fixture; raw UDP rate through each. Written up as a table in this doc. | S | Every row of 8.8 answered with a measurement |
| 1. Relay socket (#1344) | `transport/relay/socket.rs`: control transactions on `turn::proto`, ChannelData data path, `AsyncUdpSocket`, `lost` latch, over the UDP leg. Not wired to any link. | M | 7.1 green; quinn loopback over `turn::server` at least 80 % of the raw rate |
| 2. Candidate and race | server and leg order (coturn first), TCP/TLS legs through `turn_bridge` with a non-ICE trigger; a per-attempt allocation offered as a `relay` candidate and raced as rung 3 after rung 1 and rung 2 (relay to relay on a capable server); `path_rank`; route words. Split out to 2b: hole-punching on by default with the gates it changes, the Cloudflare half-relay shape, and the daemon-wide allocation; `relay` in `transport-offer`; relay endpoint in `race_connect_labeled`; `path_rank`; `LinkObs.route` replaces `direct`; worker count zero on relay; route labels and `doctor`/`reach`/`devices` (section 6). Hole-punching on by default (8.10). WebRTC still exists behind it. | M | 7.2 R1 to R7 and 7.3 green; existing direct and LAN gates unchanged |
| 2b. Beside rung 1 (done, section 11) | The relay raced beside rung 1 with a grace (#1349); the half-relay shape and relay order (#1350); hole-punching on by default as a leg of the same race, with the gates it changes (#1351). | M | relay-quic-gates T3 (relayed cold send within 1.5 s of direct), P1, T4; the half-relay Rust gate |
| 3b. Relayed to direct (done, section 12) | A relayed QUIC link upgrades itself to direct when a direct path appears, make before break, one link at a time (#1352). A send riding it moves at a frame boundary through the handoff, and no end releases the relay under a send (#1353). Then `RELAY_GRACE` can shrink. | M | relay-quic-gates U1: direct blocked then unblocked, the link is direct within 30 s, mid-send, no cut, no resume, byte-exact |
| 3. Rung (d) on QUIC (done, section 13) | The stall ladder's relay rung re-races with only the relay candidate; `--relay` becomes relay-candidate-only; the relay-fallback sim (`TUNLION_TEST_FREEZE_PERSIST`, `transport/direct.rs:122-137`) completes over QUIC relay. As shipped (#1356): a relay-only probe beside the wedged link, through the upgrade's make-before-break; `--relay` is unchanged so far. | M | relay-fallback gate and stall sims green with no WebRTC build for CLI peers |
| 4. Loss and rotation (done, section 13) | Allocation-loss detection (4.7), make-before-break re-allocation, credential rotation at 80 %, server failover. As shipped (#1357): rotation and loss detection; server failover is the pool's relay order on a fresh allocation. | M | 7.4 green; R8 green |
| 5. Real fleet | Section 7.5 on the Mac and pop-os, coturn then Cloudflare. | S | Every check in 7.5 passes |
| 6. Delete WebRTC for CLI links | The rows of 4.8: no WebRTC build for a peer not in `webrtc_only`, `establish_relay_rescue` and the relay-only ICE latch for CLI peers, `TUNLION_DIRECT`, CLI-only promotion paths, DataChannel liveness readers on CLI links; the guard tests of section 5. | L | Full gate suite green; guard tests in; browser gates (turn-stream, web shell) unchanged |
| 7. Proof and sim | `proofs/link_manager_model.py` and the sim gain the relay path and `path_rank`. | S | Model check green |

Steps 1 and 7 can run in parallel with step 0's write-up. Step 6 follows step 5
directly (8.1 is decided).

## 10. Step 0 results

Measured 2026-12-18 from build-1 (46.62.187.220) with `relay::probe`
(`transport/relay/probe.rs`; gate `relay::tests::probe_answers_every_row_against_the_in_process_server`,
live run `relay::tests::live_probe`). Each paced row sends 1200-byte ChannelData
for 6 s at a 20 MB/s target while the receiver sends a 48-byte answer every 20 ms,
as QUIC acks would. Credentials came from `/api/config`; the short ones were
minted for the expiry rows (coturn: the REST rule, 50 s; Cloudflare: its API,
`ttl` 60 s).

| Question | coturn (162.35.114.254:3478) | Cloudflare (turn.cloudflare.com:3478) | `turn::server` in process (the gate) |
| --- | --- | --- | --- |
| DONT-FRAGMENT | granted | refused 420; allocated without it | refused 420; allocated without it |
| ChannelBind | both ends bound | both ends bound | both ends bound |
| Relay to relay, 20 pings each way | 20 of 20 both ways, all as ChannelData | 20 of 20 both ways, all as ChannelData | 20 of 20 both ways, all as ChannelData |
| Paced, relay to relay | 19.65 MB/s, 0.01 % loss (24.5 MB/s, 0.24 % at a 25 MB/s target) | forwarded for 1.2 s (23.9 MB), then nothing: 80 % loss | 4.0 MB/s at a 4 MB/s target, no loss |
| Relay to relay after a 2 s pause | 20 of 20 | 20 of 20 (forwarding resumes after a pause) | 20 of 20 |
| Paced, relay to a plain UDP peer | 19.66 MB/s, no loss | 19.90 MB/s, 0.40 % loss | 4.0 MB/s, no loss |
| Refresh after the credential expired | granted 600 s | refused 400 | refused 400 |
| ChannelBind after the credential expired | bound | refused 400 | refused 400 |
| Release (Refresh lifetime 0) | released | released | released |

Cloudflare relay to relay at other target rates (each a fresh pair of
allocations): 0.25 MB/s held for 8 s (2.0 MB, no loss); 0.5 MB/s stopped at
11.6 s (5.4 MB); 1 MB/s at 2.4 s (2.4 MB); 4 MB/s at 0.9 to 1.4 s (3.7 to 5.6
MB); 15 MB/s at 0.7 s (10.6 MB); 20 MB/s at 1.1 to 1.2 s (22.4 to 23.9 MB). No
socket errors at either end in any run. It is a cut, not a rate limit, and it
is specific to traffic between two Cloudflare relayed addresses: the same
allocations to a plain peer carry the full rate.

What changed in the design because of it:

- 4.1: the half-relay shape is a candidate, and relay to relay is dialed only on
  a server marked capable (coturn yes, Cloudflare no).
- 4.1 and 4.2: `DONT-FRAGMENT` is granted on coturn and refused on Cloudflare;
  the 420 fallback is exercised by the gate.
- 4.6: the expiry behaviour differs by server, and Cloudflare's refusal code is
  `400`, which the failure table now names. Rotation (8.3) stays the one rule.

## 11. Step 2b results

Measured 2026-12-19 on build-1 with `cli/tests/relay-quic-gates.sh`, release
builds. The TURN fixture is `turn::server` in process, and it is also listed
as a STUN server, so punching needs no network beyond the host. A cold send
is 64 KiB to a running daemon (median of 3).

| | #1346 (rung 3) | #1349 (beside rung 1) | #1351 (2b complete) |
| --- | --- | --- | --- |
| Cold send, direct blocked (relayed) | 5521 ms | 1576 ms | 1478 ms |
| Cold send, direct | 540 ms | 574 ms | 435 ms |
| Direct, TURN configured vs `--no-relay` (T1) | 540 vs 592 ms | 574 vs 574 ms | 435 vs 468 ms |
| Direct, hole-punching on vs off (T4) | | | 449 vs 462 ms |
| Direct blocked, defaults (P1) | relay | relay | `holepunched` |

Most of what remains over direct is `RELAY_GRACE` (1 s). It covers a direct
path whose first flight was lost. It can shrink once step 3b upgrades a
relayed link to direct, so that a lost Initial no longer leaves a link on the
relay for its lifetime.

The Cloudflare shape is gated in Rust
(`relay::race_tests::a_relay_that_cannot_relay_to_itself_carries_the_half_relay_shape`).
Both ends allocate on the in-process server named as a relay that cannot
carry relay to relay. The link comes out on one relay hop. Before #1350 it
rode relay to relay.

Gates whose expectations changed with hole-punching on by default each now
set `TUNLION_HOLEPUNCH=0` where they need every QUIC path to fail, with the
reason in the gate:

- transport-gates GATE 3
- lan-discovery natrtc
- loop-stall and loop-stall-hold
- promote-mbb M3
- whoami-candidate

Before, `TUNLION_DIRECT_TEST_BLOCK=1` alone left only WebRTC.

## 12. Step 3b results

What shipped (#1352, #1353):

- **Arming.** A link the relay leg won is armed for the upgrade prober at adoption, and when answering a peer's probe. It gets no `relay_committed`: a re-dial of that pid still races direct first. One predicate, `served_on_relay`, says which pids the prober serves: committed to WebRTC's relay, on a relayed QUIC link, or holding the relay it is switching away from until the proven edge. A probe race runs no relay legs.
- **Moving a send.** A send riding the link (a warm send through the daemon) rides a frame gate (`handoff::HandoffTransport`) registered per link. At the proven edge it moves by the promotion's barrier: `path-promote` on the relay after its last frame, then frames continue on direct once the peer answers `path-promoted`.
- **The peer's answer.** The peer answers when it reads the direct link: at once, or at its own adoption if it is still verifying. The relay stays a valid source for that link's frames and controls until released (`ResilienceState::draining`). Before that, the exact-source gate dropped the relay's in-flight frames and the ask once an end had adopted direct.
- **Release.** Each end releases its held relay once nothing has crossed it for 500 ms, or at 30 s.

Measured 2026-12-19 on build-1 with `relay-quic-gates.sh` U1 (ci-test builds). Two daemons link over the relay with direct blocked, a 2 GB send rides the daemon link, then direct is unblocked:

| | Before #1352 | #1352 | #1353 |
| --- | --- | --- | --- |
| Link upgraded to direct | never | 5.6 to 6.5 s after direct opened | 5.9 s after direct opened |
| The send across the switch | stays on the relay | cut, resumed at the acked offset (676 to 702 MiB), nothing resent | moved at a frame boundary, no cut, no resume |
| Send result | byte-exact | byte-exact | byte-exact |

The 6 s is the prober's first probe (`TUNLION_UPGRADE_FIRST_MS`, 5 s) plus the 2.5 s verify window. With the upgrade in place, `RELAY_GRACE` (4.4) can shrink: a direct path whose first flight was lost no longer leaves a link on the relay for its lifetime, only until the next probe.

## 13. Steps 3 and 4 results

**Step 3 (#1356).** Rung (d) for a CLI-to-CLI link no longer builds WebRTC.
- It arms a probe that races only the relay (`UpgradeProbe::relay_only`) and dials beside the wedged link. The link's heartbeat may keep it Up, so a plain re-dial would yield to it.
- The probe's offer carries only the relay candidate and says `relay_only`. The peer answers with a relay-only probe of its own.
- The winner goes through the upgrade's switch: verify, adopt, move sends at a frame boundary, release once quiet. Then it is armed for the upgrade back to direct.
- With no allocation the WebRTC escalation runs as before.

Gate: `runner/sim/relay_upgrade_test.sh` (capability-ci, real coturn) gained (a2), "the relay route is relayed QUIC, no WebRTC link built". Red: `quic_relay=0 webrtc_build=1`. Green: 21 of 21 over two rounds, no re-seats.

**Step 4 (#1357).**
- **Rotation, no cut.** The pool rotates at 80 % of a credential's life (a REST username is its expiry; otherwise an hour) and publishes the fresh allocation while the old one carries. Links riding the old one move by the same relay-only switch, and the old allocation is released once none rides it.
- **Loss.** A link riding an allocation of ours is dead the moment the allocation is lost. A link going Suspect asks the server about its allocation. Allocation retries start at 1 s and double to 20 s.

Measured on build-1 (relay-quic-gates R4, R5):

| | Before | #1357 |
| --- | --- | --- |
| Rotation (8 s credentials, mid-send) | never rotated | link moved mid-send, no cut, old allocation released (3 full runs, 3 R4-only runs) |
| Loss noticed by the end whose allocation the link rides | 27 ms (port refused) | 30 to 60 ms (port refused); at the verdict's Suspect when the server is silent |
| New allocation after the relay is back | 20 s retry | 33 to 1015 ms |
| Link replaced after the loss | 14 s | 14 to 36 s (not relay-bound, see below) |
| The send | byte-exact | byte-exact, resumed at the acked offset, never from zero |

Two findings changed the switch for every path:
- **The answer.** An end answers `path-promoted` once it is draining the path the ask came on, whatever the new path is.
- **The release.** A held path is released only after nothing crosses it for longer than a move may pause the sender (the verify window plus 6 s). A 500 ms quiet read the barrier's own pause as idle.

Open after step 4:
- **A sudden loss resumes the send rather than moving it.** Packets in flight on the lost allocation are gone, and connection migration (4.3) stays out.
- **The link's replacement after a one-sided loss waits on warm-hold**, so it took 14 to 36 s. The end that sees the loss drops the link, and its close goes out over the dead path. Then both ends buffer each other's re-dial offers ("no pending yet") until warm-hold starts one. A daemon that buffers a re-dial offer on a meeting place it holds a binding for should answer it at once. That is general link lifecycle, and the next fix.

## 14. Relay grace

`RELAY_GRACE` (4.4) only decides a direct path whose first flight was lost and not yet resent; a direct handshake that completed is waited for in any case. quinn resends at about 1 s (333 ms initial RTT estimate). So 1 s covered one lost flight, and any grace under that does not. 250 ms and 500 ms behave the same.

A model of the race (both ends dial, three flights each, quinn's PTO schedule; a model, not a field measurement) gives the share of pairs where the relay wins over a working but lossy direct path:

| Direct-path loss | Grace 250 ms | Grace 1000 ms |
| --- | --- | --- |
| 1 % | 0.10 % | 0.000 % |
| 2 % | 0.36 % | 0.001 % |
| 5 % | 2.1 % | 0.02 % |
| 10 % | 7.4 % | 0.29 % |

Such a pair rides the relay until the upgrade moves it to direct, about 6 s later (U1: 5.6 to 6.5 s), with no cut.

Measured on build-1 (relay-quic-gates T2/T3, ci-test builds), with the grace at 250 ms (#1358; three timing runs, then two full runs):

| | Grace 1 s | Grace 250 ms |
| --- | --- | --- |
| Relayed cold send (direct blocked) | 1526, 1535, 1989 ms | 792, 726, 723, 778, 767 ms |
| Direct cold send | 502, 541, 524 ms | 531, 533, 487, 510, 503 ms |
| Relayed minus direct | 1024, 994, 1465 ms | 261, 193, 236, 268, 264 ms |

T3 now asserts a relayed cold send within 750 ms of direct.
