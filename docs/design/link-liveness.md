# Link liveness: one verdict per link

## Audit of the starting tree

Paths below are relative to the repository; `peerloop/` and `transport/`
abbreviate `crates/filament-peerloop/src/` and `crates/filament-transport/src/`.
Line numbers name the starting tree, not the implementation.

| Site | Current signal and readers |
| --- | --- |
| `peerloop/conn.rs:2081,2625,2729`, `link_manager.rs:281,339`, `warm.rs:85` | Warm-hold treats an open transport, live worker or in-flight establishment as live/progress. This suppresses redial. `conn/builds.rs:635,1160` and `conn/direct.rs:1438` also use it to arbitrate competing attempts. Progress is legitimate for deduplication, not proof of reachability. |
| `peerloop/conn.rs:1385,1647,1875`, `link_manager.rs:55,155,247` | Placement, warm carry/retention, and warm route selection mix open/dead flags, 8 s of inbound activity (or local idle if untracked), and identity/daemon eligibility. Direct QUIC without inbound tracking counts as present until closed. |
| `peerloop/daemon_ctl.rs:478,557` | `list-warm` filters with `peer_present`, then exposes route and held-link information. The name gate allows pair-proved names or a proven device-key fallback but excludes a proved sibling name without a pair secret. |
| `peerloop/recv/dispatch/phases/upkeep.rs:44,109,363,483,1178` | Reap closed handles; independently refresh persistent lastSeen every 8 s via `peer_present`; open-handle checks also feed control broadcasts. `recv/ports.rs:432`, `cli/src/recv_ports.rs:803`, `crates/tunlion-core/src/host.rs:950` bridge the presence rule. |
| `peerloop/conn/digest.rs:265,515,563`, `recv/dispatch/handlers/signaling.rs:525,631,820`, `recv/dispatch/phases/upkeep.rs:784,811` | Roster reconcile mixes signaling absence, in-flight establishment, live/open, and the same 8 s inbound rule. Signaling is a hint, not a sighting. Known paired peers already have an eager dial path; the 10 s scan provides retry. Repeated roster replays must not cancel backoff or revive retired SIDs. |
| `cli/src/dispatch/devices_view.rs:19,43,77,185,294`, `cli/src/device_view.rs:506`, `cli/src/dispatch.rs:1720`, `cli/src/status_cmd.rs:256` | CLI devices/requests can actively ping each listed name again and remove failed probes. Device rows merge warm membership, known records, and historical timestamps. Status reads warm separately. `cli/src/main.rs:1510` derives route from the warm list. |
| `peerloop/daemon_ctl.rs:216,265,323,588,825`, `recv/dispatch/phases/ctl.rs:179,345`, `l2/warm_exec.rs:63,107,126` | Warm reach actively sends a nonce probe; exec also runs an extra probe before opening. Control handlers build candidate lists from open transports. Keep an explicit diagnostic probe if needed, not another status or routing oracle. |
| `peerloop/l2/warm_send.rs:346,576,611`, `cli/src/send_warm.rs:133,301,315`, `cli/src/send_cmd.rs:1390,1453,1829`, `cli/src/send_cmd/policy.rs:130` | Warm sends export transport activity/closed samples; the sender reconstructs quiet durations and may sever a link waiting for an offer answer. `peerloop/send/liveness.rs:321,410` also uses progress/quietness in transfer diagnostics. Operation timeouts stay separate from link availability. |
| `cli/src/l2.rs:619`, `cli/src/l2/proxy.rs:772,784,1104`, `cli/src/l2/terminal.rs:786,807`, `peerloop/l2/warm.rs:306`, `l2/mux.rs:1227`, `shell/exec_server.rs:689` | Initiators and forwarding proxies reuse open transports; already-open session loops also check for terminal I/O closure. New route selection moves to `Up`; existing session closure is an I/O lifecycle event, not a dot. |
| `peerloop/lan_glue.rs:124,401,431`, `l3/mod.rs:927,1034`, `conn/stall.rs:265,277,464`, `handoff.rs:192` | LAN dedup and packet-route selection use open transport; stream/packet tasks use closure for cleanup. The stall ladder sends an operation-specific control probe. Handoff delegates activity/closure to the incumbent transport. |
| `cli/src/membership.rs:94`, `cli/src/temporary_session.rs:542`, `peerloop/recv/dispatch.rs:1878`, `recv/dispatch/handlers/control_links.rs:214` | Other open-handle checks: membership, temporary client connected state, and receiver control routing. Move reachability checks; leave resources and protocol servicing independent. |
| `crates/tunlion-core/src/devices.rs:220`, `android/app/src/main/java/com/tunlion/android/NativeTunlionCore.kt:77,567`, `Home.kt:61,146,262`, `DevicePage.kt:66` | Embedded core device snapshot feeds Android dots and counts. Keep lastSeen as history and expose core state and RTT through the snapshot. Android must not run a separate status timer per link. |
| `desktop/popover/src/window_model.rs:195,216`, `desktop/popover/ui/window.slint:385,2323`, `desktop/tray/src/model.rs` | Desktop projects CLI answers into rows and counts. Display state and RTT from the same snapshot used for routing. |
| `frontend/src/lib/webrtc.js:548,558,752,833,1087`, `frontend/src/lib/useTunlion.js:500`, `frontend/src/ui/Tunlion.jsx:519,822,922,1225` | Browser maintains its own native WebRTC endpoint. Its `ready` state comes from channel/PC events, not an ACK. Keep browser transport readiness distinct; feed observations to the same manager logic (shared build or checked transition vectors), then project its verdict onto device dots. The daemon cannot be the browser's clock. |

### Existing wire traffic

* DataChannel, including ICE direct, TURN and relay: `transport/net.rs:134,3362`
  sends a 5 s one-way `ping` on a separate task, using the same write gate as
  application data; waits past the 15 s `DC_WRITE_STALL` (`net.rs:82`) are
  bounded/skipped. With no application ACK, a successful local write is not
  proof of the far endpoint. `net.rs:1271,1316,3261` tracks received traffic
  for browser and native peers, but exposes keepalive silence only for known
  senders. `net.rs:97,120,1106,1254` combines the 20 s silence bound with an
  outstanding data write/flush stall; it deliberately does not kill idle
  links for silence. The default application channel is created at
  `net.rs:1915` and `frontend/src/lib/webrtc.js:604`.
* Browser sends no native 5 s keepalive. It sends a 10 s state frame
  (`frontend/src/lib/webrtc.js:839`); the native receiver sends its own 10 s
  C30 state frame (`peerloop/recv/dispatch/phases/upkeep.rs:1206`), off-loop
  (`recv/dispatch/tasks.rs:42`). These are state exchange, not ACKs.
* Native direct QUIC (including LAN): `transport/direct/handshake.rs:124`
  configures 7 s QUIC keepalive and 21 s idle timeout. `transport/direct.rs`
  uses the default `heard_ms = None`. QUIC's own path maintenance is not an
  application heartbeat. Local control sockets are a bridge, not a peer.
* On-demand `reach-ping`/`reach-pong`: `peerloop/daemon_ctl.rs:216,227` and
  `recv/dispatch/handlers/control_links.rs:73,98`. This is a useful precedent
  for a nonce exchange, not a periodic signal. Bind to the exact transport
  generation, not merely the SID.

### Naming and authorization

`peerloop/recv/dispatch/handlers/control_fleet.rs:446` resolves the proven
certificate key with `device_name_for_pub`; `recv/dispatch/fleet_link.rs:193`
installs that verified identity. `identity.rs:137` applies the stored name
after pair proof. `recv/revocation.rs:34` copies the proven broker identity,
and `recv/enrollment.rs:438` plus `recv/dispatch/phases/store_done.rs:130`
use the enrolled record. `conn/direct.rs:2295,2316` clears evidence on
changed identity. Never source the projected name from the roster/display
name. `trusted`, `fleet_admitted`, delegation, scope and capabilities are
authorization inputs, not evidence that a path works. A heartbeat cannot
confer any access. Code/temporary and anonymous transfers may use a
transport before a named identity is available; they cannot create a named
online device. Preserve existing ceremony and authorization behavior.

PR #1232 and #1234 were read for context only. The first fixes naming in
one consumer; the second adds a redial-specific silence timer. Neither is
used as a branch base. The self-listener fix is out of scope.

## Target machine

There is one manager state per link generation. A slot can retain an
incumbent and independently dial a candidate; all consumers read the same
selected generation and verdict. Never replace or reset the incumbent on
signaling alone. Report the verified name/key and route for that generation,
plus RTT only when `Up`.

| State | Entry and next transitions |
| --- | --- |
| Dialing | Eligible signaling arrival or reconnect starts/joins an attempt immediately. Transport ready enters Proving. Failure closes that attempt. An attempt isn't an online link. |
| Proving | Send a probe immediately. `Up` requires verified, current-generation identity and a fresh ACK. Either prerequisite can arrive first. Transport loss ends the generation; no ACK means it never appears online. Establishment and identity deadlines remain separate. |
| Up | Send a fresh probe every 2 s with a 2 s response window. A matching ACK updates RTT from a monotonic clock. If neither of the next two probes answers by its deadline (6 s after the last successful challenge was sent), enter Suspect. Hard closure/revocation cannot leave an Up projection. |
| Suspect | Emit a redial intent on entry, independent of the periodic scan. Coalesce with any existing attempt; keep access policy, capacity and retry limits. Keep probing the incumbent. A fresh same-generation ACK can recover it; a verified, answering candidate can replace it. |
| Down | At 9 s from the send time of the last acknowledged challenge (plus at most 1 s dispatch budget), report Down and emit a second redial intent. An ACK still in flight at peer death cannot restart the full allowance. Only at Down may the incumbent be retired before a candidate answers; at Suspect it stays serving while a candidate builds alongside. Continue recovery until hard close, policy retirement or safe handoff. Late/duplicate ACKs for expired challenges or another generation cannot revive it. |

Each endpoint echoes a small nonce on the same path; only the requester
interprets the ACK. Use distinct wire framing and generation-scoped bounded
pending probes. Do not send through the reliable application queue: use a
separate unordered, expiry-limited DataChannel and a dedicated QUIC datagram
frame, distinct from IP payloads. Demux before application writes/read
holds. This avoids application head-of-line and retransmission backoff of
individual heartbeat frames, but cannot eliminate path or association loss.
Negotiate the heartbeat lane as part of establishing the path. There is no
legacy compatibility mode and no fallback reachability signal. An open
transport without a fresh ACK cannot be Up.

Carrier integration constraints:

* The current native and browser key exchange both refuse a second ordinary
  DataChannel. Negotiate the sidecar over the keyed primary channel before
  creating it. Bind sidecar frames to the primary channel's authenticated
  generation, with a separate framing/cryptographic domain, rather than
  relying on the channel label or capability advertised by signaling.
* The direct transport's `recv_datagram` serves the L3 pump. Move incoming
  datagrams behind one primary demultiplexer; do not race a second receiver
  against L3 or start a reader per reused QUIC stream. Keep raw IP packets
  and heartbeat frames distinct and do not let an unconsumed L3 queue block
  a heartbeat. The standalone point-to-point TUN mode owns a separate
  connection and does not share the mesh reader.
* Stamp ACK arrival at the carrier. RTT uses the arrival time; current
  reachability evaluates freshness using manager dispatch time. A queued
  ACK must not move the manager's clock backwards.

### Parallel recovery rendezvous

Never call the existing generic WebRTC rebuild on Suspect: it replaces the
only PC indexed by the remote SID. Allocate a separate signaling session for
the candidate with its own generation and an expiring rendezvous bound to
the incumbent peer key. The invite is sent over signaling, since the current
path may be mute. An invite must be authenticated independently of the
server's asserted name and SID. Only the expected peer may consume it;
duplicate invites for the same attempt coalesce, and old invites cannot
overwrite a newer generation. Reusing the incumbent session's token would
retire its SID on a new join and is forbidden.

A queued redial carries the exact peer and generation that requested it.
Revalidate it against the current registry when the dial starts and before
starting any fallback. A newer session or explicit retirement invalidates
the queued work, even if a stale roster entry still exists. Do not select a
redial target by scanning historical SIDs for the same display name.
Only a newer session authenticated as the same peer can supersede an
incumbent by identity. A signaling departure can retire a SID as a dial
target without closing a still-answering transport. An unsolicited roster
entry cannot retire another peer's transport by claiming its name or UID.

L3 currently stores the transport in the destination route
(`peerloop/l3/mod.rs:634,913,931,1546`). Its reader can finish while the
route stays pointed at that transport, until a fresh announce calls
`add_peer`. Old PID teardown can also remove the host address after a new
PID installed it (`l3/mod.rs:1228`). Keep verified overlay destinations and
subnet grants separate from the selected transport. An Up replacement for
the same peer must publish its generation to the route and start its
datagram pump as one update. Only that exact generation can detach its
route. An explicit device revocation is different: revoke by verified peer
key, across all generations, before removing its destination or grants.
The first packet to a verified destination with no selected Up route
requests the same coalesced redial, without selecting a stale transport.
Keep the overlay destination while the path is unavailable; loss of a path
does not revoke the address or change overlay identity. No TUN or daemon
restart is necessary. Test primary loss during traffic, a new Up within
the recovery bound, and late cleanup from the old generation. As for exec,
the recovery bound assumes the replacement can establish and prove itself;
a heartbeat cannot guarantee network availability.

The candidate does not become a routing target after signaling, open, or
identity proof alone. Require its own same-generation ACK and the expected
verified identity. Change the selected generation as one manager transition;
then retire the old path without interrupting already-pinned streams. If
the candidate fails, discard it without changing incumbent selection. A
fresh ACK can also recover the incumbent while the candidate is in flight.
`proofs/transport_upgrade_model.py` checks separate slots, no premature
teardown, and no reuse of ACKs across generations.

### What the bounds mean

No protocol can distinguish a dead peer from a healthy peer whose traffic
and responses are delayed for 10 s. The no-false-Down invariant is conditional:
an idle healthy endpoint with clock/dispatch progress and at least one fresh
round trip inside the deadline remains out of Down; one lost probe must not
even enter Suspect. The no-timeout-teardown invariant is unconditional.
SCTP association-wide stalls, browser timer suspension, and actual outages
may report a logically Down link, but must not trigger the historical
idle-link teardown/reconnect flap. Sub-3 s online is a target conditional
on signaling, establishment, proof, heartbeat RTT and snapshot delivery,
not an unconditional property of signaling alone.

### Consumer contract and rollout

Warm-hold subscribes to transitions and uses dialing/proving only for
deduplication; it skips a held link for reachability only when Up. `list-warm`
and the embedded core serialize the manager snapshot; CLI devices/status,
requests counts, and GUI dots only project it. A non-Up device can separately
display `lastSeen` as history. Exec, forward and other new work pick an Up
link and then check authorization independently. Do not retry already sent
operations solely because a dot changed. Presence records refresh from Up
only; roster absence still drives discovery bookkeeping. Keep transfer
progress watches, hard I/O closure and authorization separate from liveness.
Replace the old derivations only after producers exist for every route;
check both protocol compatibility and per-generation handoff in simulation.
