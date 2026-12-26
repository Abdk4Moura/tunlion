# Durable peer session: one session per device, paths underneath

> Status: approved by the owner (2026-12-23, section 8). Follows the approved
> first step (delay-tolerant verdict, Down builds beside the incumbent, no
> dropped probes on a busy SCTP queue), which ships separately.
>
> Built (branch `fix/durable-session-step1`): the path table of 6.2 and 6.3,
> `direct::path_socket`, under every direct endpoint and every relay view's
> endpoint. A peer that changes address is accepted at once by connection ID,
> validated by a MACed probe under a key exported from the session, and sent
> bulk only once validated (copies within 3x before); a pinned local address
> the host lost is replaced by the routed one; a relay allocation whose local
> address went is allocated anew under the same views.
>
> Built (branch `fix/durable-session-step2`): the warm relay as the second
> path of a direct link, under the same QUIC connection. Each end announces
> its relayed address in a probe MACed under the session key; the other end
> makes a view of its own allocation to it, one more socket under the path
> socket. Every path is challenged every 2 s and an answer, however late,
> trusts it for 6.5 s (`path_trusted`); `best_path` sends direct while it is
> trusted, relay when only the relay is, both when neither is, and returns
> to direct when it answers again. At a switch the newest small datagrams go
> again on the new path. Path MTU discovery stops at 1448, what the relay
> carries. Remaining: deleting the upgrade prober and relay handoff for CLI
> peers (6.5), a relayed link gaining a direct path (step 4's probe-learned
> addresses), `peer_reach`, `session_end`.

tunlion line numbers name `fix/slow-link-liveness` at `4d14cb61a` unless said
otherwise. `transport/` is `crates/filament-transport/src/`, `peerloop/` is
`crates/filament-peerloop/src/`. Tailscale pointers name `tailscale/tailscale`
`main` at `71dd0c84`, fetched 2026-12-23.

## 1. Summary

Today a tunlion link is one transport generation: one QUIC connection or one
WebRTC peer connection, with its own key exchange and its own liveness verdict.
When the verdict says Down, the link is retired and a new one is built from
scratch, and every session riding it (L2 mux, warm exec, L3 route, the kernel
WireGuard preshared key) dies or is rebound.

Tailscale separates the two things tunlion fuses. The WireGuard session between
two nodes is keyed once and keyed by the peer's public key; the path its packets
take (a direct UDP address, a peer relay, DERP) is chosen per packet by
magicsock underneath it. A bad path loses trust and traffic falls back to DERP;
the session never notices.

This document proposes the same split for tunlion: one durable session per peer
device, carried by one QUIC connection that never sees a path change, over a
path socket that holds a direct path and a warm relay path and picks between
them by probing. Path loss becomes a path event. Only the peer going away, being
cut, or restarting ends a session.

## 2. Problem

A heartbeat verdict of Down retires the link (`peerloop/conn/heartbeat.rs:228-246`,
`DropReason::VerdictDown`) and redials. The rebuild is the full stack: signaling,
ICE/TURN, DTLS, SCTP, the ML-KEM channel key exchange (`transport/net.rs:3265`
`key_channel`, `:3359` `open_keyed`), the fleet nonce and hello identity proof,
under the 15 s WebRTC watchdog (`transport/net.rs:62` `WATCHDOG_SECS`), whose
expiry drives the stuck ladder (`peerloop/conn/builds.rs:2128` `on_stuck`,
`:2357` `on_retry_due`).

On the owner's Mac (battery Wi-Fi, WebRTC over TURN) a 400 KB upload pushed
overlay RTT to 4.2 s. Heartbeat answers over 2 s were discarded, both ends said
Down, retired the link and rebuilt it over the same congested path, and the
builds ran past the watchdog: 325 rebuilds of the mac link in 19 h. Each rebuild
cut what rode the link (`peerloop/l2/mod.rs:96`, "the mux ... rode a replaced
link"; `peerloop/l2/warm_exec.rs:755` `link_ended_for_exec`).

The first step stops this incident. It does not change the model: a slow path is
still the same object as the peer's session, so any future misjudgement of a path
still costs a session.

## 3. Tailscale's model

**The session is keyed by the peer, not the path.** magicsock's `endpoint`
(`wgengine/magicsock/endpoint.go:60`) is the per-peer object WireGuard sends to.
Its `DstToString` returns the peer's public key (`endpoint.go:623`), so
wireguard-go sees one stable endpoint per peer. Upstream wireguard-go roams by
replacing a peer's endpoint with the source of any authenticated packet
(`WireGuard/wireguard-go` `device/peer.go:279` `SetEndpointFromPacket`, called
from `device/receive.go`); Tailscale's fork (`tailscale/wireguard-go`, branch
`tailscale`) has no such call in `device/receive.go`, because magicsock owns the
address. WireGuard session keys come from its handshake, are bound to the two
static keys and not to any address, and are rotated by time
(`device/constants.go`: `RekeyAfterTime` 120 s, `RejectAfterTime` 180 s,
`KeepaliveTimeout` 10 s). A path change needs no handshake.

**Path choice is trust with an expiry.** `endpoint.bestAddr` (`endpoint.go:93`)
is the best non-DERP path; `trustBestAddrUntil` (`:95`) is when it stops being
believed. `addrForSendLocked` (`:636`) sends on `bestAddr` alone while it is
trusted, and otherwise returns both the UDP address and `derpAddr`, so `send`
(`:1113`) writes to both: data keeps flowing over DERP while the UDP path is
unproven. (There is no function named `sendBoth` on `main`; the behaviour is
`addrForSendLocked` plus `send`.) An untrusted or missing direct path also
starts discovery pings from `send` (`sendDiscoPingsLocked`, `:1429`).

**Probing is separate from data.** Disco pings are their own packets, sealed with
disco keys, not WireGuard traffic. `heartbeat` (`:875`) runs every
`heartbeatInterval` (3 s, `magicsock.go:4398`), pings the current best path
(`startDiscoPingLocked`, `:1362`; `sendDiscoPing`, `:1315`), runs a full ping of
all candidates when `wantFullPingLocked` (`:1007`) says so (best untrusted, or
`upgradeUDPDirectInterval` of 1 min since the last full ping, unless latency is
under `goodEnoughLatency` 5 ms), and stops when the session has been idle for
`sessionActiveTimeout` (45 s, `magicsock.go:4382`).

**A pong extends trust; silence lets it lapse.** `handlePongConnLocked`
(`endpoint.go:1979`) promotes the ponged path if `betterAddr` (`:2110`) prefers
it or the current best is untrusted, and on the best path sets
`trustBestAddrUntil = now + trustUDPAddrDuration` (6.5 s, `magicsock.go:4402`).
`betterAddr` scores relative latency (points per percent faster) with bonuses for
loopback and private addresses, and ranks Geneve relay paths below direct ones.
A ping unanswered for `pingTimeoutDuration` (5 s, `tsconst/ping.go`
`DefaultPingTimeout`) clears `bestAddr` only if trust has also lapsed
(`discoPingTimeout`, `:1250`). A hard send error clears it at once
(`noteBadEndpoint`, `:1910`). `changedActiveDiscoLocked` (`:1744`) invalidates
trust "but keeps the bestAddr so data keeps flowing until a new path is
confirmed". Nothing in this machinery ends the WireGuard session.

**The relay is always there.** DERP is a TCP relay keyed by node public key. The
home region connection stays open; others connect on demand (`derp.go:309`
`goDerpConnect`, `:339` `derpWriteChanForRegion`, `:537` `runDerpReader`) and
close after `derpInactiveCleanupTime` (60 s, `derp.go:1096`, `cleanStaleDerp`
`:1014`). Because the relay is always connected, falling back costs no setup.

**Peer presence is not a path verdict.** Whether a node is online comes from the
control plane (`tailcfg/tailcfg.go:471` `Node.Online`), not from a path's
pongs. Not verified: how the client UI combines `Online` with handshake age.

## 4. tunlion today

- **Link = transport generation.** `LinkLiveness` is "end-to-end reachability
  for one transport generation" (`crates/filament-proto/src/link_liveness.rs:1`):
  2 s beat, Suspect at 6 s, Down at 9 s (`:5-8`). The registry keeps one per
  generation (`peerloop/link_manager/liveness/registry.rs`, `Generation = (u64,
  Option<SourceId>)`). Answers held past `LOOP_ANSWER_BOUND_MS` (4 s,
  `transport/heartbeat.rs:16`) are withheld.
- **Down retires.** `redial_for_verdict` (`peerloop/conn/heartbeat.rs:208`):
  Suspect builds a direct candidate beside the link; Down drops it
  (`VerdictDown`) and redials.
- **Keys per link.** WebRTC links key over the DataChannel bound to DTLS
  fingerprints (`net.rs:3265`). QUIC links run TLS 1.3 with `X25519MLKEM768`
  and a pair-secret MAC over the exporter (`transport/direct/handshake.rs`). The
  kernel WireGuard PSK is exported from the QUIC connection and "rotated by a
  new connection" (`transport/direct/wg_psk.rs:13-15`), so every rebuild
  reconfigures L3.
- **Sessions are per pid.** Links are keyed by signaling peer id. The L2 mux is
  rebound when its transport changes (`peerloop/l2/mod.rs:85-100`). Warm exec
  ends when `VerdictBoard::lost` reads Down (`peerloop/conn/heartbeat.rs`,
  `warm_exec.rs:755`).
- **The pluggable link** is `trait Transport` (`transport/net.rs:702`): control
  and frame sends, flush/drain, `is_alive`, `heard_ms`, the heartbeat lane
  (`heartbeat_ready`, `send_heartbeat`, `take_heartbeat_ack`),
  `channel_binding`. `DataChannelTransport` and `DirectTransport` implement it.
- **Choosing among links.** `path_rank`, `link_order`, `route_link`
  (`peerloop/link_manager.rs:235,249,269`) rank a device's links: direct QUIC 2,
  relayed QUIC 1, WebRTC 0. The link arbiter (`peerloop/link_arbiter.rs`, as
  restored on `origin/fix/arbiter-link-rotation` at `c5cef890`) makes one
  decision both ends share: `keep` (Up, then rank, then lowest binding),
  `is_keeper` (lower device key), and a `link-keep`/ack exchange before the
  keeper closes the rest; `superseded_daemon_links` retires a restarted
  daemon's old links.
- **QUIC over TURN** (`docs/design/quic-over-turn.md`, branch
  `origin/work/quic-over-turn-doc` at `9ad861f50`): steps 1 to 4 shipped. Its
  section 4.3 rejected connection migration and chose "a relayed path is a new
  link": moving between direct and relay builds a new QUIC connection beside the
  old one, then hands sends over at a frame boundary (#1352, #1353, #1356,
  #1357). Steps 5 (real fleet) and 6 (no WebRTC for CLI pairs) are not done; the
  incident link was WebRTC over TURN.

## 5. The structural difference

Tailscale has two layers: a session keyed by the peer and a path chosen per
packet underneath it. Path trouble changes the path. tunlion has one layer: the
link is both the session and the path. Path trouble can only be answered by
replacing the link, and replacing the link replaces the session, its keys, its
mux and its L3 key. Every misread of a path (a slow path read as a dead one, a
busy queue read as silence) is therefore paid for by a full rebuild and by
everything that rode the link. QUIC over TURN removed the second stack but kept
the fusion: a move between direct and relay is still a new connection.

## 6. Design

### 6.1 The session

One `PeerSession` per peer device, keyed by the device key, created by one
authenticated key exchange: the existing QUIC handshake (`X25519MLKEM768`, the
pair-secret MAC, the device certificate and hello). It ends only for these
reasons, decided by one function, `session_end`:

| End | Cause |
| --- | --- |
| `Closed` | the peer closed it (daemon stop, explicit close) |
| `OwnerCut` | revocation, freeze, membership end |
| `Superseded` | a new session proved the same device key (a restarted daemon), per `superseded_daemon_links` |
| `Expired` | no authenticated packet from the peer on any path for the session timeout (section 8) |

A path's state is never an input to `session_end` except through `Expired`.
The kernel WireGuard PSK lives as long as the session, so L3 is configured once
per session.

### 6.2 Paths under one QUIC connection

QUIC over TURN 4.3 was right that quinn cannot migrate a connection the way we
need. The answer is to make sure quinn never sees a move. This is what magicsock
does for WireGuard.

- **`PathSocket`**, a quinn `AsyncUdpSocket`, is the one socket of the daemon's
  quinn endpoint. Each session gets a synthetic remote address that never goes
  on the wire (magicsock's `DstToString` = public key). quinn sends to it; the
  socket writes the datagram to the session's chosen path.
- **Paths**: direct UDP (LAN, public, hole-punched), and QUIC over TURN through
  the relay socket already built in step 1 of QUIC over TURN
  (`transport/relay/socket.rs`). A path is a socket and a remote address, not a
  connection: adding or dropping one has no handshake.
- **Receive** accepts a datagram for a session from any of its paths, and maps
  an unknown source to a session by destination connection ID (our endpoint
  issues CIDs through a `ConnectionIdGenerator` that tags the session). quinn
  authenticates every packet, so a forged one is dropped there. A NAT rebind is
  then just packets from a new port. To verify in step 4: the CID generator hook
  in quinn 0.11.
- **Send** goes only to a path that a probe validated (below), so a spoofed
  source can never redirect our traffic. Same split as Tailscale: receive from
  anywhere, send to the trusted path.
- **MTU**: the session's maximum UDP payload is the smallest of its paths' (the
  relay's ChannelData overhead included), so a switch never needs a new MTU
  search. Throughput cost on direct paths to measure in step 2.

### 6.3 Probing and choice

Path probes are their own datagrams, written by `PathSocket` itself, outside
quinn's congestion window and send queue, MACed with a key exported from the
session (`tunlion-path-probe-v1`). They carry the sender's view of its candidate
addresses, so a peer learns a rebound address from the first probe (the
call-me-maybe role).

- Each path has `trusted_until`. A probe answer sets it to now plus the trust
  window, and records RTT. An answer arriving late still counts: a slow path is
  slow, not dead. A hard send error clears trust at once.
- `best_path` is the one function that picks the send path: trusted paths only,
  direct over relay unless the relay is much faster, by relative RTT with a
  margin (in the spirit of `betterAddr`), so two similar paths do not flap.
- While no path is trusted, `PathSocket` sends on the last best path and the
  relay path both, as `addrForSendLocked` does.
- The relay path is kept warm for every session with traffic in the last
  session-active window: allocation refreshed, ChannelBind live, probed at a
  slower interval. Falling back costs no allocation round trip.
- A full probe of all candidates runs when the best path loses trust and every
  60 s on an active session, to find a better direct path. This replaces the
  upgrade prober and the relayed-to-direct handoff.

### 6.4 Path liveness and peer liveness

Two separate answers:

- **Path liveness** (`trusted_until` per path) decides only which path carries
  the next datagram. It is never shown as the peer's state and never closes
  anything.
- **Peer liveness** is the age of the last authenticated packet from the peer on
  the session, any path, data or probe: `Answering` (recent), `Slow` (answering,
  RTT over a threshold), `Unreachable` (nothing within the unreachable window
  while probes went out on every path, relay included). This is what `devices`,
  presence and "last seen" read (decision `link_online`).

exec, shell and L3 see only the session. A path switch is invisible to them.
`Unreachable` pauses them; they resume on the next packet. They end only when
`session_end` ends the session.

### 6.5 What is replaced

| Today | After |
| --- | --- |
| `LinkLiveness` Down retires the link (`VerdictDown`) | path trust lapses; `best_path` switches; peer `Unreachable` pauses; only `Expired` ends |
| `redial_for_verdict` | deleted for CLI peers |
| stuck ladder (`on_stuck`, `on_retry_due`, `DropReason::StuckLadder`) | deleted for CLI peers: no connected session is ever "stuck"; establishing a session is the existing race, retried on presence |
| `WATCHDOG_SECS` (15 s) | WebRTC builds only, so browsers only |
| upgrade prober, relayed-to-direct handoff, `path-promoted`, relay grace on switch | a path change inside `PathSocket` |
| relay rotation as a link move (#1357) | a new allocation added as a path, the old one removed |
| `ReplacementProven`, `Replaced` for CLI peers | `Superseded` only |
| `VerdictBoard::lost` in warm exec | the session's end |

`WedgedLink` and `StallTeardown` are audited in step 3: a wedged path is a path
problem; a wedged stream on a live session is a bug, not a reason to rebuild.

### 6.6 The link arbiter

The arbiter is kept, narrowed to sessions, and does not choose paths.

Path choice needs no agreement: each end sends on its own best path and accepts
on all, so asymmetric choices are harmless (Tailscale works the same way). An
agreement protocol for paths would add a round trip to every switch and a way to
disagree.

What still needs one answer from both ends is which session survives when two
exist for one device: simultaneous dials, and a restarted daemon. That is what
`keep`, `is_keeper` and the keep/ack exchange already decide correctly, named by
channel binding. `Held.rank` goes (every session is the same kind), and
`path_rank`, `link_order` and `route_link` collapse: the route rides the
session, and `path_rank` becomes an input to `best_path`.

### 6.7 The Transport interface

`trait Transport` stays the interface upper layers use, and `PeerSession`
implements it for CLI peers. The heartbeat lane methods leave the trait for
sessions (probing is inside `PathSocket`); peer liveness is one method reading
the last authenticated receive. `DirectTransport` stops being a per-path object
and becomes the session's QUIC connection.

### 6.8 Browsers

A browser cannot run `PathSocket`. A browser peer keeps one WebRTC
`DataChannelTransport` as its session, with ICE restart as its only path repair,
the DataChannel liveness model, `WATCHDOG_SECS`, and the first step's
delay-tolerant verdict. `webrtc_only` stays the one place a peer is known to be
a browser.

### 6.9 Decisions and guards

New rows in `proofs/rulebook/MAPPING.json`, each one function plus a guard test:

| Decision | Function | Guard |
| --- | --- | --- |
| which path carries a send | `best_path` | source scan: nothing else reads path RTT or trust to route |
| whether a path is trusted | `path_trusted` | unit: a late answer extends trust; only a send error clears it at once |
| peer liveness | `peer_reach` | `link_online` guard extended: no consumer reads path state for presence |
| a session ends | `session_end` | source scan: no session close outside it; unit: no path input ends it |
| which session survives | `link_arbiter::keep` (renamed `session_keep`) | existing `two_arbiters_converge_on_one_link` |

The `link_verdict` row moves from `link_manager/liveness.rs` to `peer_reach`
for CLI peers.

## 7. Migration

Every step builds and tests on build-1 or CI and ships alone.

**The rig.** `runner/sim/durable_session.sh`, on the netns pattern of
`runner/sim/l3/pair.sh`: two peers each behind a NAT namespace, a coturn
namespace, `tc netem` adding 400 ms and a token-bucket uplink of 1 Mbit with a
2 s FIFO (bufferbloat), then a NAT rebind (SNAT port change plus conntrack
flush), then direct blocked for 30 s and unblocked. Load: a 400 KB upload loop,
a warm exec shell echoing a keystroke every 200 ms, L3 ping. Pass: one session
established per end for the whole run, zero session ends, no exec or shell sees
a link end, keystroke echo resumes within 3 s of each path event, no handshake
after the first.

**A rebind on either end.** The rig rebinds each end in turn, because today's
gap is one-sided. A direct link's QUIC client is the end the race prefers to
dial, the impolite one (`direct.rs` `preferred_connection(is_dialer, answerer)`
is `is_dialer == !answerer`, and `net.rs` `polite_role` makes the end with the
greater `(uid, sid)` the polite answerer, so the lower tuple dials and is the
client). QUIC (RFC 9000 section 9) migrates only the client's address: when
the client rebinds, the server sees its packets from the new address, validates
it and carries on; when the server's address changes, the client keeps sending
to the old one and the connection is lost until a new link. The slow-link gate
showed the second case (256 kbit/s, S2: m2's address moved from 10.77.2.2 to
10.77.2.3 with a new port; m1's verdict went Suspect, then Down, the transport
ended 16 s later and a new link came Up 7 s after that, on a new sid). The
acceptance is that a rebind on the server end is as invisible as one on the
client end: the session survives it through its path probes (the peer learns
the new address from a probe that authenticates, decision 5), not through QUIC
migration alone.

**A rebind under the relay.** A TURN allocation belongs to the client's
5-tuple (RFC 8656): when an end behind the relay changes address or port, its
allocation, its permissions and every relayed candidate on it are gone, and the
relayed WebRTC link of today drops until an ICE restart gathers a new one (the
slow-link gate's relayed S2 at every rate: the verdict went Down and the shell
never echoed again). The warm relay path must re-allocate on a local address
change (an OS network change, or a refresh refused for the old 5-tuple) and the
session must ride the new allocation without a link end; the rig's relayed
variant rebinds the relayed end under load.

**A replacement both ends hold.** Today one end can replace a link while the
other keeps sending on the old one (CI run 51459722300, gate RESTART-B: the
owner closed spoke2's link as "replaced by a proven build" and rebuilt it at
23:32:32; spoke2 kept its old link Up, placed a warm exec on it at 23:32:33,
read it Suspect at 23:32:40 and replaced it at 23:32:41, and the exec died). A
build installing over a link is a decision of one end. Inside a session a path
switch is never visible, so this cannot happen there; until then the link
arbiter (`fix/arbiter-link-rotation`: one keeper end announces the kept link,
the follower switches and acks, only then the keeper closes the rest) is the
rule that closes it. Acceptance for step 1: a link replaced by either end is
retired on both ends together, and no exec is placed on a link its peer has
already retired.

| Step | Contents | Acceptance |
| --- | --- | --- |
| 1 | `PathSocket` with one direct path under the shared endpoint; synthetic addresses; no behaviour change | all direct and LAN gates green; quinn loopback rate within 5 % of today |
| 2 | relay path added to the same session, kept warm; probes, `path_trusted`, `best_path`; delete the upgrade prober and relay handoff for CLI peers | rig minus rebind: direct blocked mid-upload, the upload continues over relay byte-exact with no resume; unblocked, back to direct |
| 3 | `peer_reach` and `session_end`; delete `VerdictDown`, `redial_for_verdict`, the stuck ladder for CLI peers; warm exec and the L2 mux bound to the session; L3 PSK per session | full rig without the rebind; the 19 h Mac soak shape replayed for 1 h: zero rebuilds |
| 4 | CID-tagged receive and probe-learned addresses | full rig, with the rebind |
| 5 | arbiter narrowed to sessions; `path_rank`, `link_order`, `route_link` collapsed | arbiter tests and the mesh-matrix gates green |
| 6 | QUIC over TURN step 6: no WebRTC for CLI peers | browser gates (turn-stream, web shell) unchanged; guard: no WebRTC build for a peer not in `webrtc_only` |
| 7 | `proofs/link_manager_model.py` and `stall_ladder_model.py` replaced by a session and path model | model check green |
| 8 | Mac and pop-os on the fleet for 24 h | zero session ends other than `Superseded`; rebuild count in the journal 0 |

Each step lands red first: the rig assertion it makes pass fails on the step
before.

## 8. Owner's decisions

Decided by the owner on 2026-12-23.

1. **Session timeout: never while both daemons run.** A session ends only by
   `Closed`, `OwnerCut` or `Superseded`. A session that is idle may release its
   relay allocation; the session itself stays.
2. **A paused shell shows a status line** (as mosh does) while the peer is
   unreachable, and clears it when the session resumes.
3. **The relay is kept warm for every active session**: one refreshed TURN
   allocation per active device pair.
4. **Fresh ML-KEM keys periodically**, by replacing the session make-before-break
   (for example every 24 h). The replacement is invisible to shells and
   transfers; quinn's key updates alone are not enough.
5. **Packets from a new address are accepted at once**, and the path is
   validated before bulk data is sent there (RFC 9000 connection migration).
6. **Tailscale's order**: probes on all candidates, then one handshake on the
   best path. This replaces the handshake racing of #1349 to #1351.
7. **QUIC over TURN is folded into this design as the warm relay path.**
   "A relayed path is a new link" is never built.
