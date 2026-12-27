macro_rules! dlog {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-logs")]
        eprintln!($($arg)*);
    };
}
// Networking plumbing: /api config fetch, Socket.IO signaling, the WebRTC
// peer, and the Transport abstraction the transfer logic rides on.
//
// Transport is a trait on purpose: the control protocol (JSON text + sid-framed
// binary) is transport-agnostic. DataChannelTransport is implementation #1;
// a QUIC transport for CLI<->CLI bulk speed slots in later without touching
// the transfer logic.
//
// Resilience parity with the browser (docs/cli-resilience.md):
//   C3 establishment watchdog  -> Peer::connect spawns a 15s timer -> Ev::Stuck
//   C4 transient 'disconnected'-> surfaced as PcState; main loop graces + retries
//   C8a backpressure           -> event-driven via on_buffered_amount_low

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::FutureExt;
use quinn::{Connection, RecvStream, SendStream};
use filament_pair::channel::{self as kex, Kind, Sealer};
use filament_signal::Client;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "test-hooks")]
static STALL_WATCHDOG_ARMED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
use tokio::sync::{mpsc, Mutex, Notify};
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::data::data_channel::DataChannel as RawDataChannel;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::{RTCIceCandidate, RTCIceCandidateInit};
use webrtc::ice_transport::ice_candidate_type::RTCIceCandidateType;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;
use webrtc::ice_transport::ice_gathering_state::RTCIceGatheringState;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;

mod dc_heartbeat;
use webrtc::peer_connection::sdp::sdp_type::RTCSdpType;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::signaling_state::RTCSignalingState;
use webrtc::peer_connection::RTCPeerConnection;

/// The largest payload of one data channel message: a sealed data frame (its
/// 12-byte sid and offset header plus the seal) is at most `lane::BULK_FRAME`.
pub const MAX_DC_PAYLOAD: usize = crate::lane::BULK_FRAME - 12 - kex::SEAL_OVERHEAD;
/// Where a parked bulk writer is woken: a channel's unacknowledged bytes
/// falling under this leave room for a whole frame (`lane::bulk_has_room`).
const BULK_LOW_WATER: usize = crate::lane::BULK_QUEUE_SHARE - crate::lane::BULK_FRAME;
/// How often a writer parked for bulk room re-reads the buffered amount
/// when no low-water event comes (`wait_for_bulk_room`).
const BULK_ROOM_RECHECK: std::time::Duration = std::time::Duration::from_millis(100);
pub const WATCHDOG_SECS: u64 = 15;
/// How long `DataChannelTransport::flush` waits with bytes still buffered and
/// NOT ONE of them acknowledged before it declares the peer gone. Progress, not
/// throughput: any acknowledged byte restarts it (see `flush`).
pub const DC_FLUSH_STALL: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a DataChannel write may wait while the SCTP association
/// acknowledges NOTHING before the channel is declared dead.
///
/// A write does not return until the association takes the message, and the
/// association only takes more once the peer acknowledges what is already
/// queued (webrtc-sctp's pending queue is a 128 KiB semaphore whose permits come
/// back only on SACK). A peer that was SIGKILLed never acknowledges again, and
/// nothing closes that semaphore when the association dies, so an unbounded
/// write parks for the life of the process. Measured in CI (gate 2, kill-resume):
/// the sender's event loop parked inside its periodic `state` control send for
/// 330 s and only the job timeout ended it.
///
/// The rule is on PROGRESS, never on throughput: any acknowledged byte (a drop
/// in `buffered_amount`) restarts the clock, so a slow link that still moves is
/// never cut off. 15 s with zero acknowledged bytes is well past the 6 s stall
/// threshold the transfer ladder already acts on.
pub const DC_WRITE_STALL: std::time::Duration = std::time::Duration::from_secs(15);

/// The longest a DataChannel write or flush waits with nothing acknowledged
/// while the peer is still heard from. webrtc-sctp backs its retransmit timer
/// off exponentially up to a 60 s RTO_MAX, so on a lossy, high-RTT path an
/// association that is alive and delivering can go well past `DC_WRITE_STALL`
/// between acknowledgements (chaos finding 83e2d5588e: 20 % loss and 400 ms
/// each way on one end, sends latched dead at 15 s while the receiver was
/// still getting their bytes, and every rebuild over that path lost the
/// progress). Past this, a peer we hear but that acknowledges nothing (a
/// one-way path) is gone whatever it says.
pub const DC_ACK_CEILING: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether a write or flush that has seen no acknowledgement for `no_ack`
/// must declare the channel dead. `silence_ms` is how long the peer has been
/// silent when it is known to send the keepalive (`keepalive_silence_ms`),
/// None when its silence says nothing (a browser end).
///
/// Progress, never throughput, as before: an acknowledged byte restarts
/// `no_ack`. What changed is the evidence for "the peer is gone": past
/// `DC_WRITE_STALL` with nothing acknowledged, a peer that sends keepalives
/// and was heard within that same bound is alive and its acknowledgements
/// are in SCTP's retransmit backoff, so the wait goes on up to
/// `DC_ACK_CEILING`. A killed peer sends nothing, so it still ends at
/// `DC_WRITE_STALL`. Pure.
pub fn ack_stall_is_dead(no_ack: std::time::Duration, silence_ms: Option<u64>) -> bool {
    if no_ack < DC_WRITE_STALL {
        return false;
    }
    if no_ack >= DC_ACK_CEILING {
        return true;
    }
    match silence_ms {
        Some(ms) => ms >= DC_WRITE_STALL.as_millis() as u64,
        None => true,
    }
}

/// How long a peer that sends the 5 s DataChannel keepalive may be silent
/// while it owes us an answer before the link is judged half-open: our writes
/// still drain (its SCTP stack outlives its channel), but nothing it sends
/// reaches us. Its channel latched dead on a write the association never
/// acknowledged, so its keepalive stopped, or it dropped the link and the close
/// never arrived. Waited out, only the transfer's minute-long bounds ended it.
///
/// Four keepalive periods, past `DC_WRITE_STALL`: the peer's own write-stall
/// latch fires first. Not applied to an idle link: a channel under heavy loss
/// can go this long between deliveries (SCTP's retransmit backoff) and still
/// recover, so only a caller that is waiting on the peer acts on it
/// (`Transport::keepalive_silence_ms`, `Transport::sever`).
pub const DC_PEER_SILENT: std::time::Duration = std::time::Duration::from_secs(20);
/// The keepalive period (see the keepalive task in `wire_data_channel`).
const DC_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a peer last heard `heard_ms` ago has gone silent past
/// `DC_PEER_SILENT`. `None` (a transport whose peer sends no keepalive, so its
/// silence says nothing) is never silent. Pure.
pub fn peer_silent(keepalive_silence_ms: Option<u64>) -> bool {
    keepalive_silence_ms.is_some_and(|ms| ms >= DC_PEER_SILENT.as_millis() as u64)
}

/// Whether a decoded control is the peer's periodic keepalive. Pure.
fn is_keepalive(v: &Value) -> bool {
    v["type"] == "ping" && v["reason"] == "keepalive"
}
/// The label `Peer::route` gives a path through a TURN relay. Callers that
/// must react to a relayed path (the relay-honesty banner) compare against
/// THIS, not a literal of their own: the CLI compared against "relayed" while
/// this returned "relay", so the banner it promises on every relayed transfer
/// never printed once.
pub const ROUTE_RELAY: &str = "relay";

/// A link whose path could not be read (its ICE pair was not available in
/// time). Shown as is: never mapped to relay or to direct.
pub const ROUTE_UNKNOWN: &str = "unknown";

/// A link riding a WebRTC peer connection, named where its selected ICE pair
/// is not read (a log line): what it rides, never the direct route it tried.
pub const ROUTE_WEBRTC: &str = "webrtc";

/// P0 (GAP-1): default no-progress threshold (ms) for the bytes-moved stall
/// watchdog. An in-flight transfer whose link's `idle_ms()` exceeds this, while
/// the control channel is still alive, is declared STALLED (the 0% hang). 6 s
/// sits well above a slow-but-moving link's inter-chunk gap on a bad mobile
/// uplink (the threshold is on *time since the last byte*, never on throughput,
/// so a slow link that still advances resets it) and well below human patience.
/// Overridable via `TUNLION_STALL_MS`, mirroring the `TUNLION_ADOPT_ACTIVE_MS`
/// / `TUNLION_REJOIN_SECS` knob style.
pub const STALL_MS_DEFAULT: u64 = 6_000;

/// Read the configured stall threshold (`TUNLION_STALL_MS`, default 6 s).
/// The key a WebRTC offer from a relay-only peer connection carries
/// ([`relay_only_offer`]).
pub const RELAY_ONLY_OFFER: &str = "relay_only";

/// Was this offer made by a relay-only peer connection: the peer committing
/// the pair to the relay (its stall ladder's rescue), not an ordinary
/// establishment? The one reader of [`RELAY_ONLY_OFFER`]. Pure.
pub fn relay_only_offer(data: &serde_json::Value) -> bool {
    data[RELAY_ONLY_OFFER].as_bool() == Some(true)
}

pub fn stall_ms() -> u64 {
    std::env::var("TUNLION_STALL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(STALL_MS_DEFAULT)
}

/// P0 (GAP-1) FOLLOW-UP: the BEFORE-FIRST-BYTE grace (ms). The 6 s stall
/// threshold is calibrated for a *flowing* transfer's inter-chunk gap, but a
/// link that has not yet delivered its first data byte is still ESTABLISHING:
/// over a TURN relay at a high RTT (e.g. a phone on a slow mobile uplink, ~700 ms
/// RTT) the TURN allocation + ICE checks + DTLS/SCTP handshake + the first
/// chunk's round trip routinely exceed 6 s. Charging that one-time setup cost as
/// a "stall" makes the watchdog tear the link down and rebuild it, and the
/// rebuild's setup ALSO exceeds 6 s, so it loops forever and zero bytes ever
/// land (the exact "stuck at N%" the watchdog was meant to PREVENT). So until a
/// link moves its first data byte (`Transport::has_flowed`) we give it this much
/// larger grace; once bytes flow, the tight `stall_ms` applies. Each fresh
/// transport (e.g. after a repair) re-earns the grace. Overridable via
/// `TUNLION_ESTABLISH_GRACE_MS`.
pub const ESTABLISH_GRACE_MS_DEFAULT: u64 = 45_000;

/// Read the before-first-byte establishment grace (`TUNLION_ESTABLISH_GRACE_MS`,
/// default 45 s). Never below `stall_ms()` (a smaller grace would defeat itself).
pub fn establish_grace_ms() -> u64 {
    std::env::var("TUNLION_ESTABLISH_GRACE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(ESTABLISH_GRACE_MS_DEFAULT)
        .max(stall_ms())
}

/// Multi-streaming concurrency for the direct-QUIC transport: how many parallel
/// worker connections to dial (or accept) for a single file transfer.  The
/// sender stripes each file into K equal-size ranges and fans them out over K
/// authenticated QUIC connections, each writing to its own file region on disk
/// at the receiver.  Defaults to `min(max(1, available_parallelism - 1), 4)` —
/// i.e. one less than the CPU count, at least 1, capped at 4 (diminishing
/// returns beyond 4 for a single flow over the same bottleneck).  Overridable
/// via `TUNLION_DIRECT_STREAMS`; setting it to 1 gives today's single-stream
/// behaviour.
/// Default K=1 (single-stream) — K>1 is disabled by default until the
/// cross-machine primary-death bug is fixed. Set TUNLION_DIRECT_STREAMS=n
/// to override. Once fixed, this reverts to 0 (auto-calc = min(cpus-1,4)).
pub const DIRECT_STREAMS_DEFAULT: usize = 1; // K=1 single-stream (safe default, no striping risk)

/// Read the configured number of direct-QUIC worker streams
/// (`TUNLION_DIRECT_STREAMS`). Defaults to 1 (single-stream safe default).
/// Set `TUNLION_DIRECT_STREAMS=n` to enable K>1 mesh streaming.
pub fn direct_streams() -> usize {
    std::env::var("TUNLION_DIRECT_STREAMS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(DIRECT_STREAMS_DEFAULT)
}

/// P2 (GAP-2): how long a long-lived acceptor's signaling link may go SILENT
/// (no inbound socket.io event AND no successful `sync` ack) before the outer
/// reconnect loop declares it dead and re-dials. The session ticks a `sync`
/// every ≤5 s and the server acks it with `synced`, so a healthy link is never
/// silent this long; a severed TCP (the flaky proxy) produces no events at all,
/// so the silence climbs past this and trips the re-announce. Well above the 5 s
/// sync cadence (so a single slow ack never false-trips) and well below the
/// minute-scale rediscovery latency the supervisor's cadence imposed.
/// Overridable via `TUNLION_SIGNALING_SILENCE_MS`.
pub const SIGNALING_SILENCE_MS_DEFAULT: u64 = 15_000;

/// Read the configured signaling-silence threshold (`TUNLION_SIGNALING_SILENCE_MS`).
pub fn signaling_silence_ms() -> u64 {
    std::env::var("TUNLION_SIGNALING_SILENCE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(SIGNALING_SILENCE_MS_DEFAULT)
}

/// P3 (GAP-3): is the WARM redundant transport opt-in override set?
///
/// Warm redundancy keeps one alternate transport READY so a detected stall cuts
/// over INSTANTLY (rung b) instead of paying the cold re-establish latency of
/// the direct-repair rungs (a)/(c). It costs a second live path, so it is
/// SELECTIVE: ON only for long-lived / interactive sessions (PTY, L2 tunnels,
/// `up --shell` acceptors), OFF for one-shot file `send` (the P0/P1 ladder is
/// already fine there, the on-disk partial + resume make a cold repair correct
/// and bounded, and a warm standby isn't worth a second socket for a single
/// transfer).
///
/// The session kind decides the default (set on `Conn::warm_standby` at
/// construction). This knob is the explicit override:
///   `TUNLION_WARM_STANDBY=1` forces it ON  (e.g. a sustained transfer standing
///                                            in for an interactive session in a
///                                            test / power-user case),
///   `TUNLION_WARM_STANDBY=0` forces it OFF (kill switch / A-B baseline).
/// Returns `None` when unset, so the session-kind default stands.
pub fn warm_standby_override() -> Option<bool> {
    match std::env::var("TUNLION_WARM_STANDBY").ok().as_deref() {
        Some("1") | Some("true") | Some("on") => Some(true),
        Some("0") | Some("false") | Some("off") => Some(false),
        _ => None,
    }
}

// --- P5 (GAP-6): relay->direct auto-upgrade prober knobs ---------------------
//
// P1 makes a peer FALL to relay when direct stalls; `relay_committed` then stops
// the known-bad direct path from re-winning the race during cutover. But that
// makes relay a ONE-WAY TRAPDOOR: once on relay the peer STAYS there even after
// the network heals and direct would work again. P5 fixes that: a background
// prober keeps probing for a direct path while serving on relay and SEAMLESSLY
// upgrades back when one is confirmed STABLE (verify-before-upgrade). Relay
// becomes a way-station, not a destination.

/// Is the relay->direct upgrade prober ENABLED? (`TUNLION_UPGRADE_PROBE=0`
/// disables it, the kill switch the resilience plan calls for. Default ON.)
/// A no-op under `--no-relay` (that path never reaches relay) regardless of
/// this knob, the caller also gates on `relay_forbidden()`.
pub fn upgrade_prober_enabled() -> bool {
    match std::env::var("TUNLION_UPGRADE_PROBE").ok().as_deref() {
        Some("0") | Some("false") | Some("off") => false,
        _ => true,
    }
}

/// FIRST direct re-probe delay after a peer falls to relay (ms). Soon, because
/// the cause is often transient (a momentary NAT/path hiccup that heals in
/// seconds). `TUNLION_UPGRADE_FIRST_MS`, default ~5 s.
pub const UPGRADE_FIRST_MS_DEFAULT: u64 = 5_000;
pub fn upgrade_first_ms() -> u64 {
    std::env::var("TUNLION_UPGRADE_FIRST_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(UPGRADE_FIRST_MS_DEFAULT)
}

/// STEADY re-probe cadence once direct keeps failing (ms). Backs off from the
/// eager first probe to a calm cadence so a symmetric-NAT peer that will NEVER
/// get direct doesn't get hammered (CPU/battery). `TUNLION_UPGRADE_STEADY_MS`,
/// default ~25 s. The schedule is: first probe at `first_ms`, then each failed
/// probe doubles the interval toward this cap.
pub const UPGRADE_STEADY_MS_DEFAULT: u64 = 25_000;
pub fn upgrade_steady_ms() -> u64 {
    std::env::var("TUNLION_UPGRADE_STEADY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(UPGRADE_STEADY_MS_DEFAULT)
}

/// VERIFY-before-upgrade window (ms): once a direct standby CONNECTS alongside
/// the live relay link, it must move real data CONTINUOUSLY for at least this
/// long before we cut over. Prevents thrash on a flaky direct path that
/// connects then immediately re-stalls. `TUNLION_UPGRADE_VERIFY_MS`, default
/// ~2.5 s of sustained progress.
pub const UPGRADE_VERIFY_MS_DEFAULT: u64 = 2_500;
pub fn upgrade_verify_ms() -> u64 {
    std::env::var("TUNLION_UPGRADE_VERIFY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(UPGRADE_VERIFY_MS_DEFAULT)
}

/// VERIFY-before-upgrade idle guard (ms): during the verify window, if the
/// direct standby goes idle for this long it is judged regressed and DISCARDED
/// (we stay on relay). Tighter than `stall_ms` so a flaky standby fails fast.
/// `TUNLION_UPGRADE_VERIFY_IDLE_MS`, default ~1.2 s.
pub const UPGRADE_VERIFY_IDLE_MS_DEFAULT: u64 = 1_200;
pub fn upgrade_verify_idle_ms() -> u64 {
    std::env::var("TUNLION_UPGRADE_VERIFY_IDLE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(UPGRADE_VERIFY_IDLE_MS_DEFAULT)
}

// ------------------------------------------------------------------ events --

/// Immutable identity of the transport attempt that produced an event. Allocated
/// before the first event is enqueued and carried through every queue hop so the
/// final handler can reject a callback from a replaced link.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SourceId(u64);

/// Deterministic id spaces for the simulation (`--features sim`).
///
/// `SourceId` and `AttemptId` come from process-wide counters, so their values
/// depend on every other run in the process (and on parallel workers), and
/// they appear in the daemon's logs. A sim run turns on a per-thread id space
/// starting at 1 ([`sim_ids::begin`]); each run is one thread, so its ids are
/// the same on every replay. Ids taken on any other thread (a blocking pool
/// thread) still come from the global counter, which starts far above the
/// per-run space so the two never meet.
#[cfg(feature = "sim")]
pub mod sim_ids {
    use std::cell::Cell;

    pub(crate) enum Kind {
        SourceId,
        AttemptId,
    }

    thread_local! {
        static SPACE: Cell<Option<(u64, u64)>> = const { Cell::new(None) };
    }

    /// Start a fresh id space on this thread (a sim run begins).
    pub fn begin() {
        SPACE.with(|c| c.set(Some((1, 1))));
    }

    /// Leave the per-thread space (a sim run ends).
    pub fn end() {
        SPACE.with(|c| c.set(None));
    }

    pub(crate) fn next(kind: Kind) -> Option<u64> {
        SPACE.with(|c| {
            let (mut s, mut a) = c.get()?;
            let v = match kind {
                Kind::SourceId => {
                    s += 1;
                    s - 1
                }
                Kind::AttemptId => {
                    a += 1;
                    a - 1
                }
            };
            c.set(Some((s, a)));
            Some(v)
        })
    }
}

impl SourceId {
    /// Placeholder for test fixtures and non-transport events. Never current.
    pub const UNASSIGNED: Self = SourceId(0);

    /// Monotonic, checked allocation: exhaustion fails loud instead of wrapping
    /// onto an id that may still have queued events.
    pub fn next() -> Self {
        #[cfg(feature = "sim")]
        if let Some(v) = sim_ids::next(sim_ids::Kind::SourceId) {
            return SourceId(v);
        }
        static NEXT: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(if cfg!(feature = "sim") { 1 << 40 } else { 1 });
        let value = NEXT
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |v| v.checked_add(1),
            )
            .expect("SourceId space exhausted; refusing to reuse an id");
        SourceId(value)
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

impl Default for SourceId {
    fn default() -> Self {
        Self::UNASSIGNED
    }
}

/// Authorization identity of one direct readiness attempt. Distinct from
/// SourceId: SourceId tags events, AttemptId says who is allowed to publish a
/// link. Allocated checked, never reused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AttemptId(u64);

impl AttemptId {
    pub fn next() -> Self {
        #[cfg(feature = "sim")]
        if let Some(v) = sim_ids::next(sim_ids::Kind::AttemptId) {
            return AttemptId(v);
        }
        static NEXT: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(if cfg!(feature = "sim") { 1 << 40 } else { 1 });
        let value = NEXT
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |v| v.checked_add(1),
            )
            .expect("AttemptId space exhausted; refusing to reuse an id");
        AttemptId(value)
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug)]
pub enum Ev {
    /// Local discovery (`crate::lan`): a found peer, or an authenticated
    /// server-free link. The loop decides what to do with it.
    Lan(crate::lan::LanEvent),
    Welcome(Value),
    PeerJoined(Value),
    PeerLeft(Value),
    Signal(Value),
    PairCode(Value),
    /// L1-a: v2 nameplate-allocation ack (server allocated our nameplate; it
    /// echoes NO words, the creator displays its own locally-minted code).
    PairOk(Value),
    PairMatched(Value),
    #[allow(dead_code)] // payload is {code}; senders only need the wake-up
    PairUsed(Value),
    PairError(Value),
    /// C12: a mutually-known device appeared on a shared presence channel.
    KnownPeer(Value),
    #[allow(dead_code)] // payload is {id,channel}; presence UIs will want it
    KnownPeerLeft(Value),
    /// C30: the server's session digest (mirror of the sync ack)
    Synced(Value),
    /// The silence-watchdog heartbeat's ACK came back: the signaling socket is
    /// alive even though no application event has flowed. A room-less idle
    /// acceptor (`up`) gets no `synced` EVENT (the server emits that only for a
    /// room) and this loop is events-only, so without an ack-driven liveness
    /// signal the watchdog falsely declared a healthy idle link dead every ~30 s
    /// and reconnected, churning presence for every known device.
    SignalingAlive,
    /// Internal wake for an off-loop build completion. Drivers pump completions
    /// on receipt; it carries no protocol meaning and is never sent on a wire.
    BuildWake,
    /// (peer sid, ...), every channel event is attributed to its link so
    /// the loops can hold many links at once (C18 multi-link).
    ChannelReady(String, Arc<dyn Transport>),
    /// rung-1 direct path (TUNLION_DIRECT): an AUTHENTICATED QUIC transport for
    /// (peer sid) won the simultaneous-open race and passed the pair-secret MAC.
    /// Handled like ChannelReady but the link is pre-trusted (the MAC already
    /// proved the secret, stronger than the post-DC pair-proof), so the
    /// DTLS-bound pair-proof dance is skipped.
    /// (peer sid, transport, route label). The route label is `direct-quic`
    /// (rung-1) or `holepunched` (rung-2), a direct link has no WebRTC
    /// `route()` to query, so the winning rung tells us which path it used.
    DirectReady(String, Arc<dyn Transport>, &'static str),
    /// P5 (GAP-6): a relay->direct UPGRADE probe's fresh authenticated direct
    /// transport CONNECTED alongside the live relay link (peer sid, transport,
    /// route label). Unlike `DirectReady` this MUST NOT clobber the serving relay
    /// link: the handler stashes it as a warm DIRECT standby and runs the
    /// verify-before-upgrade dance, only cutting over once it is confirmed moving
    /// data. Distinct event so the normal `adopt_direct` path is never reached for
    /// a probe.
    DirectUpgradeReady(String, Arc<dyn Transport>, &'static str),
    /// Async completion: K-1 worker transports connected and ready for
    /// multi-stream striping. Carries (peer sid, workers, originating primary
    /// source) so a stale ready from a replaced primary cannot authorize old
    /// worker sources on the new link.
    DirectWorkersReady(String, Vec<Arc<dyn Transport>>, SourceId),
    /// Loop-owned token to drain one buffered event after source adoption.
    ReplaySource(SourceId),
    /// Loop-owned, source-bound room departure deferred behind replay.
    ReplayDeparture(String, SourceId, Value),
    Control(String, Value),
    /// A transport-origin event with immutable provenance. `pid` must match the
    /// inner Control/PcState/ChannelReady/Chunk pid; nested Sourced is invalid. The
    /// handler gate checks `source` against the current link immediately before
    /// dispatch.
    Sourced {
        pid: String,
        source: SourceId,
        inner: Box<Ev>,
    },
    /// A Control authored by THIS loop (offer replay, consent re-entry). Not a
    /// transport callback. Transport emitters must never construct this; the
    /// transport-source audit test enforces the inventory.
    LocalControl(String, Value),
    /// A PcState authored by THIS loop. Transport callbacks use Sourced.
    LocalPcState(String, String),
    /// `Chunk(peer_id, stream_sid, abs_offset, payload)`.
    /// `abs_offset` is `None` for transports without offset info (DataChannel).
    /// `Some(pos)` for direct-QUIC which embeds the absolute byte offset in
    /// every data frame, enabling out-of-order multi-stream writes.
    Chunk(String, u32, Option<u64>, Bytes),
    PcState(String, String),
    /// A local outgoing stream finished (sent by the streaming task so the
    /// main loop re-evaluates its all-done exit condition).
    #[allow(dead_code)] // id kept for symmetry with TransferFailed
    TransferDone(String),
    /// A local outgoing stream failed; the transfer stays pending so it can
    /// be re-offered (resume) on the next channel (C10: no process::exit).
    TransferFailed { id: String, err: String },
    /// The last inflight background writer task for a received stream finished
    /// (all bytes written to disk) and end_seen was already set. The event
    /// loop should finalize: verify SHA256, rename .part, send delivery-ack.
    MaybeComplete(String, u32),
    /// C3: the establishment watchdog fired for (peer sid, attempt generation).
    Stuck(String, u32),
    /// P0 (GAP-1): the bytes-moved watchdog declared an in-flight transfer
    /// STALLED, the link is open and its control channel is alive (liveness
    /// probe passed) but `idle_ms()` crossed the stall threshold, i.e. the data
    /// path is moving zero bytes (the "stuck at 0%" hang). Carries (peer sid,
    /// link_idle_ms) and drives the least-disruptive correction ladder in the
    /// main loop, never the establishment retry path. Distinct from `Stuck`
    /// (establishment never completed) and `GraceExpired` (the link itself died).
    TransferStalled(String, u64),
    /// C4: the 6s disconnected-grace timer expired for (peer sid, generation).
    GraceExpired(String, u32),
    /// The retry ladder's backoff for (peer sid, generation of the stuck
    /// attempt) has elapsed. `on_stuck` used to SLEEP the backoff (1,2,4,8s)
    /// inline, which froze the whole event loop: control requests waited up to
    /// 4s and peer exec stalled. It now schedules this event from a timer task
    /// and returns at once; the handler re-validates the generation, so a
    /// retry for a link that was replaced or recovered meanwhile is ignored.
    RetryLink(String, u32),
    /// P2 (GAP-2): the signaling socket reported a clean close/error (the
    /// socket.io `close`/`error` callbacks). A FAST-PATH hint that the link is
    /// gone, the long-lived acceptor's outer reconnect loop re-dials signaling
    /// and re-announces. NOTE this fires only on a server-sent disconnect or a
    /// protocol error; a hard TCP sever (the flaky-proxy case) produces NO
    /// callback at all, so the silence watchdog (`signaling_silence_ms`) is the
    /// authoritative trigger and this is purely an accelerant.
    ///
    /// The `u64` is the id of the connection that ended
    /// (`filament_signal::Client::id`). Every connection a re-dialing daemon
    /// opens shares one event channel, so a close can arrive after the loop has
    /// already replaced that connection; only a close whose id matches the
    /// CURRENT client means the link is down. Acting on a stale one tore down
    /// each fresh connection in turn: the post-SIGSTOP reconnect storm.
    SignalingDown(String, u64),
    /// Warm-reuse opened a stream over this held link and it black-holed (no
    /// response within the verify window) - the link is a zombie (alive at the
    /// QUIC layer but dead for new streams). The loop drops it so the daemon
    /// re-forms a healthy one and warm-reuse goes back to instant. Carries the pid.
    DropLink(String),
    /// Ctrl-C: park state, print the resume hint, leave cleanly.
    Interrupted,
    /// A line typed into a listening recv (claim-a-code convenience).
    StdinLine(String),
    /// Internal terminal-drain barrier for a retired direct attempt. Producers
    /// already terminated before this is enqueued; handling it clears the
    /// tombstone. Never protocol/wire.
    AttemptDrained(AttemptId),
}

impl std::fmt::Debug for dyn Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Transport")
    }
}

// --------------------------------------------------------------- transport --

impl Ev {
    /// The variant's name, for labelling which handler the daemon loop is
    /// running (the test-hooks loop budget). A `Sourced` event is named by
    /// what it carries, which is what the handler dispatches on. Exhaustive on
    /// purpose: a new variant must name itself.
    pub fn kind(&self) -> &'static str {
        match self {
            Ev::Lan(..) => "Lan",
            Ev::Welcome(..) => "Welcome",
            Ev::PeerJoined(..) => "PeerJoined",
            Ev::PeerLeft(..) => "PeerLeft",
            Ev::Signal(..) => "Signal",
            Ev::PairCode(..) => "PairCode",
            Ev::PairOk(..) => "PairOk",
            Ev::PairMatched(..) => "PairMatched",
            Ev::PairUsed(..) => "PairUsed",
            Ev::PairError(..) => "PairError",
            Ev::KnownPeer(..) => "KnownPeer",
            Ev::KnownPeerLeft(..) => "KnownPeerLeft",
            Ev::Synced(..) => "Synced",
            Ev::SignalingAlive => "SignalingAlive",
            Ev::BuildWake => "BuildWake",
            Ev::ChannelReady(..) => "ChannelReady",
            Ev::DirectReady(..) => "DirectReady",
            Ev::DirectUpgradeReady(..) => "DirectUpgradeReady",
            Ev::DirectWorkersReady(..) => "DirectWorkersReady",
            Ev::ReplaySource(..) => "ReplaySource",
            Ev::ReplayDeparture(..) => "ReplayDeparture",
            Ev::Control(..) => "Control",
            Ev::Sourced { inner, .. } => inner.kind(),
            Ev::LocalControl(..) => "LocalControl",
            Ev::LocalPcState(..) => "LocalPcState",
            Ev::Chunk(..) => "Chunk",
            Ev::PcState(..) => "PcState",
            Ev::TransferDone(..) => "TransferDone",
            Ev::TransferFailed { .. } => "TransferFailed",
            Ev::MaybeComplete(..) => "MaybeComplete",
            Ev::Stuck(..) => "Stuck",
            Ev::TransferStalled(..) => "TransferStalled",
            Ev::GraceExpired(..) => "GraceExpired",
            Ev::RetryLink(..) => "RetryLink",
            Ev::SignalingDown(..) => "SignalingDown",
            Ev::DropLink(..) => "DropLink",
            Ev::Interrupted => "Interrupted",
            Ev::StdinLine(..) => "StdinLine",
            Ev::AttemptDrained(..) => "AttemptDrained",
        }
    }

    /// Build a ChannelReady event that carries the transport's immutable
    /// source. A transport without one produces an untagged readiness event,
    /// which the handler gate rejects (fail closed).
    pub fn sourced_channel_ready(pid: String, transport: Arc<dyn Transport>) -> Ev {
        match transport.source_id() {
            Some(source) => Ev::Sourced {
                pid: pid.clone(),
                source,
                inner: Box::new(Ev::ChannelReady(pid, transport)),
            },
            None => Ev::ChannelReady(pid, transport),
        }
    }
}

/// How long a transport's network path has lived, and whether the network
/// ended it (see `Transport::path_life`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathLife {
    /// Milliseconds from the transport's birth to the loss when `lost`, else
    /// to now.
    pub lived_ms: u64,
    /// The path was lost to the network: QUIC idle timeout (no keepalive
    /// answered for the idle window), a reset, or a read error. A close that
    /// either end chose (a one-shot finishing, a supersede) is not a loss.
    pub lost: bool,
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn send_control(&self, msg: &Value) -> Result<()>;
    /// Send one control frame, waiting for the transport's own write capacity
    /// (backpressure or a shared send lock) instead of returning a "busy, link
    /// kept" error. The daemon's ordered control writer uses this so a frame is
    /// either delivered or the transport reports it cannot carry it. Transports
    /// whose `send_control` already awaits capacity keep the default.
    async fn send_control_wait(&self, msg: &Value) -> Result<()> {
        self.send_control(msg).await
    }
    /// Frame and send one chunk: [u32 BE sid][u64 BE abs_offset][payload].
    /// Applies backpressure.  `offset` is the byte position in the file (0 for
    /// non-file streams such as L2 pty/ssh transport).
    async fn send_frame(&self, sid: u32, offset: u64, payload: &[u8]) -> Result<()>;
    /// `send_frame` for a transfer's bytes (a file's): a direct link sends
    /// them on its bulk lane, below every session's bytes and the access
    /// gossip (`lane::DataClass::Bulk`), so a keystroke never waits behind
    /// them. A transport with one data lane keeps the default.
    async fn send_bulk_frame(&self, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        self.send_frame(sid, offset, payload).await
    }
    /// Resolve once all queued bytes are flushed to the wire.
    async fn flush(&self) -> Result<()>;
    /// FINAL-teardown drain: block until the peer has acknowledged *all* written
    /// bytes, then end the send direction. Distinct from `flush()`, which is
    /// called per-file (after each `file-end`) and must NOT end the stream.
    /// Default delegates to `flush()`, correct for the DataChannel transport,
    /// whose `flush()` already polls `buffered_amount` to zero before exit. The
    /// direct-QUIC transport overrides this: dropping a quinn connection discards
    /// un-acked send-buffer bytes, so a no-op here truncates the tail of the last
    /// file on any link slower than loopback (the cross-machine bug).
    async fn drain_finish(&self) -> Result<()> {
        self.flush().await
    }
    /// Must the final teardown still run `drain_finish()` once the receiver has
    /// delivery-acked every file? The app-level ack is sent only after the
    /// receiver hashed every byte and matched the offered digest, so for a
    /// transport whose drain only waits for the transport-level ack of bytes
    /// already sent (the DataChannel's SCTP SACK of its tail, which the
    /// cross-network D harness measured holding the exit about 1 s after the
    /// delivery-ack) the drain adds nothing and the default is `false`. The
    /// direct-QUIC transport returns `true`: its drain also ends the stream
    /// (`finish()`), which the receiver reads as the clean end of the link.
    fn drain_after_delivery_ack(&self) -> bool {
        false
    }
    fn max_payload(&self) -> usize;
    /// Which half of the L2 sid space THIS end allocates from. Both ends of a
    /// link MUST return opposite values (derived from the deterministic `polite`
    /// role) so a sid this end allocates can never equal one the peer allocated -
    /// otherwise, when BOTH ends open L2 streams on one link (e.g. a pty plus a
    /// warm-reuse forward sharing the up-daemon's link), their sids collide and
    /// frames cross between unrelated tunnels. Default `false` (the low half);
    /// real transports return the role-derived bit.
    fn sid_answerer(&self) -> bool {
        false
    }
    /// Milliseconds since this link last moved a byte. `u64::MAX` means "no
    /// activity tracked / idle forever", the safe default, so an untracked
    /// transport never blocks a supersede. Backs the #28 data-flow guard.
    fn idle_ms(&self) -> u64 {
        u64::MAX
    }
    /// Idle time when the transport tracks activity. `None` means the value is
    /// unknown; liveness is checked separately with `is_alive()`.
    fn idle_ms_tracked(&self) -> Option<u64> {
        #[cfg(feature = "test-hooks")]
        if !STALL_WATCHDOG_ARMED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("[test] STALL_WATCHDOG_ARMED idle_ms_tracked");
        }
        let idle_ms = self.idle_ms();
        (idle_ms != u64::MAX).then_some(idle_ms)
    }
    /// Milliseconds since the PEER last sent us anything at all (data, control,
    /// or its keepalive), or `None` when this transport does not track it.
    ///
    /// Not `idle_ms`: that is stamped when OUR writes succeed too, and the relay
    /// keepalive writes every 5 s whether or not anyone is listening, so a relay
    /// link to a stopped or wiped peer kept `idle_ms` near zero forever and was
    /// shown as "online (last seen just now)". A healthy relay peer sends its own
    /// keepalive every 5 s, so silence here past a few seconds means it is gone.
    fn heard_ms(&self) -> Option<u64> {
        None
    }
    /// When the peer last delivered stream data to us (`clock::now_ms`), or
    /// None when it never has or this transport does not track it. Liveness
    /// evidence (`LinkLiveness::data_received`): a link carrying the peer's
    /// bytes is alive, whatever its heartbeats meet on the way.
    fn data_received_at_ms(&self) -> Option<u64> {
        None
    }
    /// Best-effort liveness: `false` if the underlying connection is known closed.
    /// Default `true` (untracked transports are assumed live). Warm-link reuse
    /// consults this so it never opens a stream over a dead/zombie link (and falls
    /// back to a fresh establish instead). A direct-QUIC link reports its real
    /// state; with keepalive a dead peer is detected and this flips within ~30s.
    fn is_alive(&self) -> bool {
        true
    }
    /// The carrier can accept requests on a negotiated heartbeat lane.
    fn heartbeat_ready(&self) -> bool {
        false
    }
    /// Send a challenge on the heartbeat lane, never the application write
    /// queue. This is I/O only; failure does not decide reachability.
    fn send_heartbeat(&self, _nonce: u64) -> Result<()> {
        anyhow::bail!("transport has no heartbeat lane")
    }
    /// Take an ACK stamped at the carrier. The link manager validates its
    /// nonce, freshness and transport generation.
    fn take_heartbeat_ack(&self) -> Option<crate::heartbeat::HeartbeatAck> {
        None
    }
    /// The receive loop that owns this link made a pass. The carrier answers
    /// a peer's heartbeat only while this keeps happening, so an ack from this
    /// side means its daemon is alive, not just its transport. A carrier with
    /// no heartbeat lane has nothing to gate.
    fn note_loop_progress(&self) {}
    // --- L3 data plane (serve_tun): IP packets over unreliable datagrams ---
    /// Whether this transport can carry L3 datagrams. Direct-QUIC links use real
    /// QUIC datagrams; relay/DataChannel links carry them on a reserved sid (see
    /// `L3_DATAGRAM_SID`). A transport with neither returns false and the daemon
    /// does not start an L3 pump over it.
    fn supports_datagrams(&self) -> bool {
        false
    }
    /// Whether this transport has been permanently severed (spawn_reader saw
    /// ConnectionLost or I/O error). Dead transports can't carry bytes; the
    /// caller should drop the link and re-establish.
    fn is_dead(&self) -> bool {
        false
    }
    /// Milliseconds since the peer last sent anything, ONLY when the peer is
    /// known to send a periodic keepalive (a CLI end of a DataChannel), so
    /// that silence means it is not reaching us. `None` otherwise: a browser
    /// end sends no keepalive, and direct QUIC has its own keepalive verdict
    /// in `is_alive`. See `DC_PEER_SILENT`.
    fn keepalive_silence_ms(&self) -> Option<u64> {
        None
    }
    /// The life of this transport's network PATH, for the per-device direct
    /// flap memory (`link_manager::DirectFlap`): how long it has lived, and
    /// whether it ended because the network lost it (an idle timeout, a
    /// reset, a read error) rather than by a close either end chose. `None`
    /// for a transport that does not track it; only direct QUIC does, since
    /// only direct QUIC is chosen over a path the flap memory can steer away
    /// from.
    fn path_life(&self) -> Option<PathLife> {
        None
    }
    /// Latch this transport dead from outside: a caller judged it unable to
    /// carry the answer it waits for (a half-open link, see `DC_PEER_SILENT`).
    /// Afterwards `is_dead()` is true and writes fail. Default no-op for
    /// transports with their own liveness verdict.
    fn sever(&self) {}
    /// Downcast to a concrete type so the caller can extract transport-specific
    /// fields (e.g. the quinn::Connection from DirectTransport) without coupling
    /// the trait interface to every transport implementation. Each concrete
    /// impl returns `self` as `&dyn std::any::Any`.
    fn as_any(&self) -> &dyn std::any::Any;
    /// Immutable identity of this transport attempt. `None` is only legitimate
    /// for a transport that emits no provenance-bearing Control/PcState/
    /// ChannelReady; a required direct adoption with None fails closed.
    fn source_id(&self) -> Option<SourceId> {
        None
    }
    /// Authorization identity of the direct readiness attempt that created this
    /// transport. None for non-direct transports.
    fn attempt_id(&self) -> Option<AttemptId> {
        None
    }
    /// Close the underlying QUIC connection immediately. On quinn transports
    /// this sends ApplicationClose(0,"") to the peer, triggering ConnectionLost
    /// so the peer can clean up its link. Called before drop_link purges the
    /// corpse, preventing the keepalive from leaking a zombie connection.
    fn force_close(&self) {}
    /// If the transport rides an existing QUIC connection, open a new
    /// bidirectional stream on it (mesh reuse) and return the streams plus
    /// a clone of the underlying connection handle. Returns None when the
    /// transport doesn't support stream-opening or the connection is dead.
    async fn open_stream(&self) -> Option<(SendStream, RecvStream, quinn::Connection)> {
        None
    }
    /// Send one IP packet as an unreliable datagram (non-blocking). Default errors
    /// for transports without datagram support.
    fn send_datagram(&self, _packet: &[u8]) -> Result<()> {
        anyhow::bail!("transport has no L3 datagram support")
    }
    /// Await the next inbound IP packet. Default errors immediately so a pump
    /// mistakenly started on a non-datagram link exits at once.
    async fn recv_datagram(&self) -> Result<bytes::Bytes> {
        anyhow::bail!("transport has no L3 datagram support")
    }
    /// Where this link's datagrams went: handed over, refused, dropped inside
    /// the QUIC stack, dropped at the pump's queue. `None` for a transport
    /// that does not count them.
    fn datagram_report(&self) -> Option<serde_json::Value> {
        None
    }
    /// Await at least one inbound IP packet and append it, with any others
    /// already waiting, up to `max` in all, to `out`. One wake and one lock
    /// for a burst instead of one per packet. Default: one `recv_datagram`.
    async fn recv_datagrams(&self, out: &mut Vec<bytes::Bytes>, max: usize) -> Result<()> {
        let _ = max;
        out.push(self.recv_datagram().await?);
        Ok(())
    }
    /// Largest packet that fits in one datagram now (`None` = unsupported).
    fn max_datagram_size(&self) -> Option<usize> {
        None
    }
    /// This link's channel binding: a value unique to THIS end-to-end connection
    /// that both ends hold alike and no other connection shares. The link
    /// arbiter names a link by it. `None` for transports that expose none.
    fn channel_binding(&self) -> Option<Vec<u8>> {
        None
    }
    /// This link's exporter for proofs both ends derive from the transport
    /// session (`fleet-hello`, `l3-announce`, identity proofs): the RFC-5705
    /// TLS exporter on direct-QUIC. A WebRTC DataChannel answers `None`: its
    /// proof binding is the DTLS fingerprint pair plus the per-link nonce
    /// challenge, never its key-exchange transcript.
    fn proof_exporter(&self) -> Option<Vec<u8>> {
        self.channel_binding()
    }
    /// Is this transport currently gathering ICE candidates (an ICE
    /// restart in flight)? Deferred peer-left reaping must not discharge
    /// on flow-idle while gathering: no frames move then by construction,
    /// on a live pc (the C9 restart stall). Default false.
    fn is_gathering(&self) -> bool {
        false
    }
    /// The literal remote socket address the underlying connection is pinned to
    /// (the `IP:port` `tunlion ping` shows for a direct link). `None` for a
    /// transport with no single socket endpoint (a relay/DataChannel link, whose
    /// path is the ICE-selected candidate pair, not one UDP 5-tuple).
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    /// Does this transport ride a TURN relay? A relayed QUIC link says so
    /// here (its socket is an allocation); a WebRTC link's relay is read from
    /// its ICE pair instead (`describe_path`).
    fn relayed(&self) -> bool {
        false
    }

    /// Our relayed address, when this link rides an allocation of ours (the
    /// leg won on our relay endpoint): it moves when that allocation rotates.
    fn relay_allocation(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// The link went quiet: check what it rides, off the caller. A link on
    /// an allocation of ours asks the TURN server whether the allocation is
    /// still there, and a refusal or no answer makes the link dead
    /// (`is_dead`). Nothing for any other path.
    fn check_path(&self) {}
    /// The underlying QUIC connection, when this transport has one.
    ///
    /// Exists so a caller can run its own authenticated exchange over the SAME
    /// connection tunlion already established, rather than opening a second
    /// path with its own trust story. `None` for a relay/DataChannel transport,
    /// which has no QUIC connection: callers must treat that as "not available
    /// here" and fall back, never as a reason to build an unauthenticated one.
    fn quic_connection(&self) -> Option<quinn::Connection> {
        None
    }
    /// Smoothed round-trip time of the underlying connection in ms, when the
    /// transport measures one. Direct-QUIC reports quinn's estimate (free, no peer
    /// cooperation); `None` for transports that don't measure RTT themselves.
    fn rtt_ms(&self) -> Option<u64> {
        None
    }
    /// Local IP this transport's socket is bound to (so `tunlion ping` can name
    /// the network INTERFACE the path uses - tailscale0 / eth0 / docker0). Direct-
    /// QUIC reports quinn's local_ip; `None` for transports that don't expose it
    /// (a relay/DataChannel link's local candidate is read from the ICE pair).
    fn local_ip(&self) -> Option<std::net::IpAddr> {
        None
    }
    /// Has this transport ever moved a DATA byte (not just control)? Backs the
    /// before-first-byte establishment grace (`establish_grace_ms`): a link still
    /// awaiting its first chunk is establishing, not stalled. Default `true`
    /// (untracked transports use the normal threshold); the DataChannel transport
    /// reports its real first-data flag.
    fn has_flowed(&self) -> bool {
        true
    }
}

// The channel is DETACHED (SettingEngine::detach_data_channels): webrtc-rs's
// managed read loop has a hardcoded 65535-byte buffer (DATA_CHANNEL_BUFFER_SIZE)
// that an inbound browser frame of 64 KiB + 4 overflows, killing the channel
// (ledger C1). Detaching lets us read with our own 1 MiB buffer, matching the
// `a=max-message-size` we advertise.
const READ_BUF: usize = 1 << 20;

/// Milliseconds since a process-wide monotonic epoch. Backs data-flow recency:
/// it lets `maybe_adopt`/`on_peer_left` tell an actively-transferring link from
/// a frozen-alive one (gate 11's SIGSTOP'd receiver vs #28's live reconnect).
/// Monotonic on purpose, an NTP wall-clock step must not flip a recency check.
use crate::clock::now_ms;

/// Sid reserved for L3 IP packets on a relay/DataChannel link.
///
/// The channel already distinguishes text (control JSON) from binary
/// (`[u32 sid][u64 offset][payload]`). L3 rides the binary shape with a sid no
/// L2 stream can allocate, so the wire format is unchanged and a peer that does
/// not know about it simply sees an unknown stream. That is exactly why the
/// SENDER gates on the peer advertising support (`Announce::relay_datagrams`):
/// silently shipping packets into a peer that drops them would look like a route
/// that exists and black-holes.
pub const L3_DATAGRAM_SID: u32 = u32::MAX;

/// Bound on queued L3 packets in either direction. IP packets are droppable by
/// definition, so both ends `try_send` and DROP on a full queue rather than
/// applying backpressure: blocking the tunnel to wait for a stale packet is
/// strictly worse than losing it.
const L3_QUEUE: usize = 256;

/// Serialize the writes of ONE ordered data channel, and seal each one.
///
/// `webrtc-sctp` 0.17 stamps each fragment of an ordered message with
/// `Stream::sequence_number` via a `load()` and a separate `fetch_add()`, with
/// no lock between them. Two overlapping `write_data_channel` calls can
/// therefore be stamped with the SAME stream sequence number, and the peer's
/// reassembly queue, which keys chunk sets by SSN, merges both user messages
/// into one. For control frames that merge arrives as `{...}{...}`; a
/// single-document decoder rejects it, so BOTH controls vanish and the sender
/// waits out a timeout that looks like an unresponsive peer. Holding this gate
/// across the whole awaited write gives every message its own SSN. It is per
/// channel, so separate links keep writing in parallel.
///
/// The gate also owns the link's sealing direction (`filament_pair::channel`):
/// a message is sealed only once the gate is held, so counters reach the wire
/// in order. A write abandoned after sealing leaves a gap, which the peer
/// accepts (counters only have to rise).
struct WriteGate(tokio::sync::Mutex<Sealer>);

impl WriteGate {
    fn new(sealer: Sealer) -> Self {
        Self(tokio::sync::Mutex::new(sealer))
    }

    /// Seal `body` as `kind` and hand it to `write` as one message, with the
    /// gate held across the write.
    async fn send<W, F>(&self, kind: Kind, body: &[u8], write: W) -> Result<()>
    where
        W: FnOnce(Bytes) -> F,
        F: std::future::Future<Output = Result<()>>,
    {
        let mut sealer = self.0.lock().await;
        let sealed = Bytes::from(sealer.seal(kind, body));
        write(sealed).await
    }
}

/// Refuse a control message no peer would accept, before it is sealed: a
/// receiver drops one larger than `MAX_CONTROL_BYTES` unread. Smaller ones are
/// sent; the data channel itself refuses one above the size the peer
/// advertised, with its own error. A sender of a larger reply splits it
/// (`authkey_access::split_redeem_ack`).
fn control_fits(len: usize) -> Result<()> {
    if len > crate::control_limits::MAX_CONTROL_BYTES {
        bail!(
            "control message of {len} bytes is larger than the {} bytes a peer accepts; split it",
            crate::control_limits::MAX_CONTROL_BYTES
        );
    }
    Ok(())
}

/// Write one already sealed message to the channel.
async fn write_raw(raw: &RawDataChannel, message: Bytes) -> Result<()> {
    raw.write_data_channel(&message, false).await?;
    Ok(())
}

/// Run one gated write with acquisition and the write itself under `stall`.
/// A wedged producer holding the gate must not park every later write: after
/// `stall` this returns `None` and the caller tears its producer down, the same
/// outcome the flat `DC_WRITE_STALL` timeout already gives a stuck write.
async fn write_within<W, F>(
    gate: &WriteGate,
    stall: std::time::Duration,
    kind: Kind,
    body: &[u8],
    write: W,
) -> Option<Result<()>>
where
    W: FnOnce(Bytes) -> F,
    F: std::future::Future<Output = Result<()>>,
{
    tokio::time::timeout(stall, gate.send(kind, body, write)).await.ok()
}

pub struct DataChannelTransport {
    raw: Arc<RawDataChannel>,
    /// The link key exchange's transcript hash: the same on both ends of this
    /// connection, and on no other (`kex::Keys::binding`).
    binding: [u8; 32],
    /// The peer connection, for ICE gathering state (`is_gathering`).
    pc: std::sync::Weak<RTCPeerConnection>,
    heartbeat: Option<Arc<dc_heartbeat::Sidecar>>,
    // The immutable SourceId allocated for this build, before its first event
    // was enqueued. Re-armed readiness must carry THIS id, never a fresh one:
    // the exact-source gate accepts a transport only while its build source is
    // still the link's current source.
    source: SourceId,
    drained: Arc<Notify>,
    dead: Arc<std::sync::atomic::AtomicBool>, // set by the read loop on EOF/error
    // Monotonic ms-stamp of the last byte that actually moved (send_frame write
    // returned Ok, or the read loop delivered a frame). #28: a same-uid
    // signaling reconnect must not supersede a link whose data channel, which
    // is independent of the socket, is still flowing.
    last_activity: Arc<std::sync::atomic::AtomicU64>,
    // Monotonic ms-stamp of the last message the PEER sent, of any kind (see
    // `Transport::heard_ms`). Never stamped by our own writes.
    last_heard: Arc<std::sync::atomic::AtomicU64>,
    // Flips true the first time a DATA frame moves in either direction. Backs the
    // before-first-byte establishment grace (a link awaiting its first chunk over
    // a high-RTT relay is establishing, not stalled).
    first_data: Arc<std::sync::atomic::AtomicBool>,
    /// When the peer last delivered a data frame (`data_received_at_ms`), 0 never.
    data_heard: Arc<std::sync::atomic::AtomicU64>,
    // Whether the peer sends the 5 s keepalive, so its silence past
    // `DC_PEER_SILENT` while it owes us an answer means the link is half-open
    // (`Transport::keepalive_silence_ms`).
    peer_keepalives: Arc<std::sync::atomic::AtomicBool>,
    // The `polite` role for this link (opposite on the two ends). Selects which
    // half of the L2 sid space this end allocates from, so the two ends never
    // collide (Transport::sid_answerer).
    answerer: bool,
    // Every `write_data_channel` is one SCTP user message, and webrtc-sctp
    // 0.17 allocates the ordered stream sequence number with a `load()` then
    // `fetch_add()` pair that is not atomic across tasks. Two writes started
    // together can therefore be stamped with the SAME SSN, and the peer's
    // reassembly queue merges both into one message: two JSON controls arrive
    // as `{...}{...}`, the single-document decoder rejects the frame, and both
    // controls are silently lost. This gate makes one message per write
    // without changing what is written. It covers control, frame, keepalive
    // and L3 writes because they all share this one ordered stream.
    write_gate: Arc<WriteGate>,
    // L3-over-relay: inbound IP packets the read loop pulled off the sentinel
    // sid, and the outbound queue drained by a writer task. `send_datagram` is
    // SYNCHRONOUS in the trait (quinn's is non-blocking) while the DataChannel
    // write is async, so the queue is what bridges the two.
    l3_in: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Bytes>>,
    l3_out: tokio::sync::mpsc::Sender<Bytes>,
}

impl DataChannelTransport {
    fn is_dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The peer's keepalive silence for the ack-stall verdict: None when the
    /// peer sends no keepalive. Read before the channel is latched, so it is
    /// never the `u64::MAX` a dead channel reports.
    fn keepalive_silence_ms_live(&self) -> Option<u64> {
        self.peer_keepalives
            .load(std::sync::atomic::Ordering::Relaxed)
            .then(|| now_ms().saturating_sub(self.last_heard.load(std::sync::atomic::Ordering::Relaxed)))
    }

    /// Mark the channel dead and wake every sender parked on it.
    fn declare_dead(&self) {
        self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
        self.drained.notify_waiters();
    }

    /// Wait until a bulk write of `len` bytes fits in the bulk share
    /// (`lane::bulk_has_room`), or the channel dies. THE ONE place a writer
    /// waits for room, and it waits on the LEVEL: it re-reads the buffered
    /// amount whenever the low-water event fires (on an acknowledgement) and
    /// on its own `BULK_ROOM_RECHECK` timer. The event is an edge and is not
    /// enough alone: it can be missed (webrtc-sctp judged it from a stale
    /// amount when a write landed during a release) or never come (the
    /// amount fell under the threshold and stayed there). Parked on the edge,
    /// a frame stayed parked on a healthy, drained channel while the peer's
    /// keepalives kept extending the deadline: on the Mac, eleven
    /// `exec -- echo ok` outputs held for ten minutes.
    async fn wait_for_bulk_room(&self, len: usize) -> Result<()> {
        loop {
            if self.is_dead() {
                return Err(anyhow!("channel closed"));
            }
            // Registered before the check, so an event between the check and
            // the wait is never lost; the timer covers an event never sent.
            let drained = self.drained.notified();
            if crate::lane::bulk_has_room(self.raw.buffered_amount(), len) {
                return Ok(());
            }
            tokio::select! {
                _ = drained => {}
                _ = tokio::time::sleep(BULK_ROOM_RECHECK) => {}
            }
        }
    }

    /// Wait for `ready` (a write, or the backpressure condition), but never past
    /// [`DC_WRITE_STALL`] without the association acknowledging a byte, and
    /// never past the channel's death. Polls once a second so progress (a drop
    /// in `buffered_amount`) can extend the deadline.
    async fn bounded<T>(
        &self,
        what: &str,
        ready: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::pin!(ready);
        let mut last = self.raw.buffered_amount();
        let mut acked_at = tokio::time::Instant::now();
        loop {
            if self.is_dead() {
                return Err(anyhow!("channel closed"));
            }
            // Created before the select, so a death notified while we wait is
            // never missed (notify_waiters reaches every Notified that exists).
            let died = self.drained.notified();
            tokio::select! {
                r = &mut ready => return r,
                _ = died => continue,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
            let now = self.raw.buffered_amount();
            if now < last {
                acked_at = tokio::time::Instant::now();
            }
            last = now;
            let no_ack = acked_at.elapsed();
            if ack_stall_is_dead(no_ack, self.keepalive_silence_ms_live()) {
                self.declare_dead();
                return Err(anyhow!(
                    "data channel {what} got no acknowledgement for {}s, the peer is gone",
                    no_ack.as_secs()
                ));
            }
        }
    }
}

#[async_trait]
impl Transport for DataChannelTransport {
    /// The key exchange's transcript hash, which both ends hold alike: the
    /// link's name for the arbiter.
    fn channel_binding(&self) -> Option<Vec<u8>> {
        Some(self.binding.to_vec())
    }

    /// A DataChannel proves with the DTLS fingerprint pair plus the per-link
    /// nonce challenge, not with its key-exchange transcript.
    fn proof_exporter(&self) -> Option<Vec<u8>> {
        None
    }

    fn heartbeat_ready(&self) -> bool {
        self.heartbeat.as_ref().is_some_and(|lane| lane.ready())
    }

    fn note_loop_progress(&self) {
        if let Some(lane) = self.heartbeat.as_ref() {
            lane.note_progress();
        }
    }

    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        self.heartbeat.as_ref().context("missing heartbeat lane")?.send(nonce)
    }

    fn take_heartbeat_ack(&self) -> Option<crate::heartbeat::HeartbeatAck> {
        self.heartbeat.as_ref()?.take_ack()
    }

    async fn send_control(&self, msg: &Value) -> Result<()> {
        if self.is_dead() {
            return Err(anyhow!("channel closed"));
        }
        let data = msg.to_string();
        control_fits(data.len())?;
        // The gate is INSIDE `bounded`: a wait for another writer is covered by
        // the same no-acknowledgement deadline as the write itself, so a wedged
        // producer cannot park this control forever.
        self.bounded("control write", self.write_gate.send(Kind::Control, data.as_bytes(), |m| write_raw(&self.raw, m)))
            .await
    }

    async fn send_frame(&self, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        let trace = cfg!(feature = "debug-logs") && std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok();
        let t_frame = if trace { Some(crate::clock::Instant::now()) } else { None };
        let mut framed = Vec::with_capacity(4 + 8 + payload.len());
        framed.extend_from_slice(&sid.to_be_bytes());
        framed.extend_from_slice(&offset.to_be_bytes());
        framed.extend_from_slice(payload);
        let frame_us = t_frame.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        // Backpressure (C8a): a data frame is bulk on an association
        // (`lane::bulk_has_room`), so it waits here, outside the write gate,
        // until it fits in its share of the association's send queue, and
        // control never waits behind it. The wait is `wait_for_bulk_room`,
        // bounded by `bounded` (DC_WRITE_STALL with no acknowledged byte): a
        // peer that died without closing the association never drains the
        // buffer, and an unbounded park is a sender that never learns its
        // receiver is gone.
        let t_bp = if trace { Some(crate::clock::Instant::now()) } else { None };
        let waited = !crate::lane::bulk_has_room(self.raw.buffered_amount(), framed.len());
        let _ = &waited; // read only by the trace line below
        if waited {
            self.bounded("backpressure", self.wait_for_bulk_room(framed.len())).await?;
        }
        let bp_us = t_bp.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        let t_write = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.bounded("write", self.write_gate.send(Kind::Frame, &framed, |m| write_raw(&self.raw, m))).await?;
        let write_us = t_write.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        if trace {
            static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let c = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if c % 20 == 0 || bp_us > 1000 || write_us > 5000 {
                dlog!("[TRACE dc send_frame] sid={} len={} frame={}us bp_wait={}us waited={} buf_amt={} write={}us", sid, payload.len(), frame_us, bp_us, waited, self.raw.buffered_amount(), write_us);
            }
        }
        // Stamp at the unambiguous "bytes moved" point: the write returned Ok.
        // A frozen receiver (gate 11) stalls send_frame in the backpressure park
        // above, so this never fires and the link goes idle, exactly the signal
        // that lets the supersede proceed for frozen-alive but not for flowing.
        self.last_activity
            .store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        self.first_data
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    // --- L3 over relay ---
    // A DataChannel is reliable and ordered, which IP does not need and pays for:
    // a lost packet head-of-line blocks the ones behind it, and the tunnel shares
    // the channel with file transfer. It is still much better than no route at
    // all, which is what a relayed pair had before. A direct link is always
    // preferred and the transport ladder already races for one.
    fn supports_datagrams(&self) -> bool {
        !self.is_dead()
    }

    fn send_datagram(&self, packet: &[u8]) -> Result<()> {
        if self.is_dead() {
            return Err(anyhow!("channel closed"));
        }
        // Drop, never block: see L3_QUEUE. A full queue means the channel is
        // already behind, and delaying the tunnel to deliver a stale packet is
        // worse than losing it.
        match self.l3_out.try_send(Bytes::copy_from_slice(packet)) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err(anyhow!("datagram writer stopped"))
            }
        }
    }

    async fn recv_datagram(&self) -> Result<Bytes> {
        self.l3_in
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("datagram channel closed"))
    }

    async fn flush(&self) -> Result<()> {
        // Tail-drain only; polling is fine for the final few buffers.
        //
        // BOUNDED ON PROGRESS. `buffered_amount` only falls when the peer's SCTP
        // stack acknowledges (SACK) what we wrote. A peer that exits or is
        // killed right after reading our last message never acknowledges it,
        // and nothing closes the association, so the read loop never marks the
        // channel dead either: an unbounded poll here waited forever. That was
        // the receiver that kept running after it had the whole verified file
        // (gate 11c, G-k): its event loop sat in this loop behind the
        // delivery-ack the sender had already read before exiting. Any drop in
        // `buffered_amount` restarts the clock, so a slow link that still moves
        // is never cut off; only a peer that acknowledges nothing at all is.
        // The same verdict as a write (`ack_stall_is_dead`): a peer still
        // heard from extends the wait up to `DC_ACK_CEILING`.
        let mut last = self.raw.buffered_amount();
        let mut acked_at = tokio::time::Instant::now();
        while self.raw.buffered_amount() > 0 {
            if self.is_dead() {
                return Err(anyhow!("channel closed while flushing"));
            }
            let now = self.raw.buffered_amount();
            if now < last {
                acked_at = tokio::time::Instant::now();
            }
            last = now;
            let no_ack = acked_at.elapsed();
            if no_ack >= DC_FLUSH_STALL && ack_stall_is_dead(no_ack, self.keepalive_silence_ms_live()) {
                self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
                self.drained.notify_waiters();
                return Err(anyhow!(
                    "data channel flush got no acknowledgement for {}s, the peer is gone",
                    no_ack.as_secs()
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok(())
    }

    fn max_payload(&self) -> usize {
        MAX_DC_PAYLOAD
    }

    fn is_gathering(&self) -> bool {
        self.pc
            .upgrade()
            .is_some_and(|pc| pc.ice_gathering_state() == RTCIceGatheringState::Gathering)
    }

    fn heard_ms(&self) -> Option<u64> {
        if self.is_dead() {
            return Some(u64::MAX);
        }
        Some(now_ms().saturating_sub(self.last_heard.load(std::sync::atomic::Ordering::Relaxed)))
    }

    fn data_received_at_ms(&self) -> Option<u64> {
        Some(self.data_heard.load(std::sync::atomic::Ordering::Relaxed)).filter(|at| *at > 0)
    }

    fn idle_ms(&self) -> u64 {
        // A dead channel has been idle forever, never let a recent-but-now-dead
        // stamp keep a link reading as "flowing". Without this, a same-uid
        // supersede could be skipped for an old link that just died (its last
        // stamp still fresh), keeping a dead link instead of swapping to the new
        // sid. The `dead` flag is the unambiguous "channel gone" signal.
        if self.is_dead() {
            return u64::MAX;
        }
        now_ms().saturating_sub(self.last_activity.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn has_flowed(&self) -> bool {
        self.first_data.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Real liveness for a DataChannel/relay link (the base trait defaults to
    /// `true`, which let warm-reuse open a stream over a dead relay link and hang).
    /// The read loop already sets `dead` on EOF/error, so expose it: unlike
    /// direct-QUIC there is no keepalive here, so this `dead` flag plus the
    /// idle-staleness gate in `warm_link_for` are what keep warm-reuse off a
    /// silently-evicted relay path.
    fn is_alive(&self) -> bool {
        !self.is_dead()
    }

    /// The same latch `is_alive` reads. A channel only exists once it opened,
    /// so dead here always means it came up and then died: EOF or a read
    /// error, a write or flush the association never acknowledged
    /// (`DC_WRITE_STALL`, `DC_FLUSH_STALL`), or a caller's `sever`. Left at
    /// the trait default, a latched channel read `is_dead() == false` and every
    /// caller that asked the strict question (reconcile, re-dial gates, a fresh
    /// responder for a re-dialed peer) treated a channel that will never carry
    /// a byte as serving.
    fn is_dead(&self) -> bool {
        DataChannelTransport::is_dead(self)
    }

    fn keepalive_silence_ms(&self) -> Option<u64> {
        if !self.peer_keepalives.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        self.heard_ms()
    }

    fn sever(&self) {
        self.declare_dead();
    }

    /// End the link for real: dead here at once, and the peer connection
    /// closed so the other end sees the link go. The trait default does
    /// nothing, which left a data-channel link open and Up at the peer after a
    /// caller meant to close it. The close runs in a task: it awaits, and
    /// this is called from the daemon's loop.
    fn force_close(&self) {
        self.declare_dead();
        if let Some(pc) = self.pc.upgrade() {
            tokio::spawn(async move {
                let _ = pc.close().await;
            });
        }
    }

    fn sid_answerer(&self) -> bool {
        self.answerer
    }
    /// The build's immutable SourceId. A re-armed `ChannelReady` on this
    /// transport (e.g. `rearm_channel_ready`) must be tagged with this exact
    /// id; the untagged default would be rejected by `Conn::stage_event`.
    /// `attempt_id` deliberately stays the trait default `None`: a WebRTC
    /// data-channel build has no direct attempt identity.
    fn source_id(&self) -> Option<SourceId> {
        Some(self.source)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

mod resolve;
pub use resolve::{SIGNALING_DNS_CACHE_FILE, signaling_dns_cache_path};
mod signaling;
use resolve::{host_port_from_url, resolve_warm};
pub use resolve::{fetch_auto_room, fetch_config, http_get_json, is_stun_only, ServerConfig};
pub use signaling::{
    connect_signaling, connect_signaling_owned, heartbeat, reconnect_signaling, reconnect_signaling_owned,
    subscribe_with_ack, Signaling,
};

// --------------------------------------------------------------------- peer --

/// Compare one shared identity tuple. UIDs must be ASCII because Rust and JS
/// order non-ASCII strings differently. Session IDs must differ whenever UIDs
/// tie; an equal tuple is a protocol error, not a quiet role decision.
pub fn polite_role(my_uid: &str, peer_uid: &str, my_id: &str, peer_id: &str) -> Result<bool> {
    ensure_ascii_uid(my_uid)?;
    ensure_ascii_uid(peer_uid)?;
    ensure_ascii_session_id(my_id)?;
    ensure_ascii_session_id(peer_id)?;
    if my_uid == peer_uid && my_id == peer_id {
        bail!("polite-role identity tuple collision: uid={my_uid:?} sid={my_id:?}");
    }
    // The native CLI is the polite answerer against a browser: the browser's
    // ICE controller re-nominates from the relay pair to its server-reflexive
    // pair, while the CLI controller keeps the relay-to-relay pair.
    let cli_me = my_uid.starts_with("cli-");
    if cli_me != peer_uid.starts_with("cli-") {
        return Ok(cli_me);
    }
    Ok((my_uid, my_id) > (peer_uid, peer_id))
}

pub fn ensure_ascii_uid(uid: &str) -> Result<()> {
    if uid.is_ascii() { Ok(()) } else { bail!("UID must be ASCII") }
}

pub fn ensure_ascii_session_id(id: &str) -> Result<()> {
    if id.is_ascii() { Ok(()) } else { bail!("session ID must be ASCII") }
}

/// Phase-1 compatibility path. It remains knowingly non-antisymmetric until
/// phase 2 removes old-client skew; every use is attributed for measurement.
pub fn polite_role_legacy(my_uid: &str, peer_uid: Option<&str>, my_id: &str, peer_id: &str, source: &str, peer_present: bool) -> Result<bool> {
    ensure_ascii_uid(my_uid)?;
    if let Some(peer_uid) = peer_uid {
        ensure_ascii_uid(peer_uid)?;
    }
    ensure_ascii_session_id(my_id)?;
    ensure_ascii_session_id(peer_id)?;
    // Debug builds only: at the default verbosity this printed one line per
    // decision into a user's `receive` (five of them before a failure message).
    let _ = (source, peer_present);
    dlog!("polite-role: legacy path source={source} peer_present={peer_present} uid_available={} my_id={my_id:?} peer_id={peer_id:?}", peer_uid.is_some());
    Ok(match peer_uid {
        Some(p) if p != my_uid => my_uid > p,
        _ => my_id > peer_id,
    })
}


#[cfg(feature = "sim")]
#[derive(Clone)]
pub struct SimPeerConnectReq {
    pub peer_id: String,
    pub my_uid: String,
    pub polite: bool,
    pub relay_only: bool,
    pub sio: Client,
    pub tx: EvSink,
    pub generation: u32,
    pub source: SourceId,
}

#[cfg(feature = "sim")]
#[async_trait]
pub trait PeerBackend: Send + Sync {
    fn is_connected(&self) -> bool;
    fn is_live(&self) -> bool;
    async fn remote_pc(&self) -> Option<u64>;
    async fn establishing_progress(&self) -> bool;
    fn restart_ice(&self);
    fn negotiation_backlog(&self) -> usize;
    fn mark_closed(&self);
    async fn close(&self);
    async fn handle_signal(&self, data: Value) -> Result<SignalOutcome>;
    async fn fingerprints(&self) -> Option<(String, String)>;
    async fn route(&self) -> Option<String>;
    async fn local_relay_transport(&self) -> Option<&'static str>;
    async fn route_shown(&self, route: &str) -> String;
    async fn path_detail(&self) -> Option<PathPair>;
}

#[cfg(feature = "sim")]
#[async_trait]
pub trait PeerFactory: Send + Sync {
    async fn connect(&self, req: SimPeerConnectReq) -> Result<Arc<dyn PeerBackend>>;
}

struct RealPeer {
    id: String,
    pc: Arc<RTCPeerConnection>,
    state: Arc<Mutex<PeerSignalState>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    /// C20: DTLS cert fingerprints (ours, theirs) parsed from the SDP we
    /// exchange, pair-proofs are bound to them so a MITM'd channel (even by
    /// the signaling server) fails verification.
    fps: Arc<Mutex<(Option<String>, Option<String>)>>,
    /// The data channel's link key exchange: its binding once keyed, or why
    /// it refused the link.
    kex: Arc<std::sync::Mutex<LinkKex>>,
    /// Negotiation operations (signals, ICE restarts) run in order on this
    /// peer's own task, never on the caller's: see [`PcOp`].
    ops: mpsc::UnboundedSender<PcOp>,
    /// Operations queued or running on that task.
    ops_busy: Arc<std::sync::atomic::AtomicUsize>,
    /// TURN over TCP/TLS bridges for this connection (`turn_bridge`); `None`
    /// when the config had no TCP or TLS TURN URL.
    turn_bridges: Option<Arc<crate::turn_bridge::TurnBridges>>,
    /// Set once the peer connection and its bridges were handed to
    /// [`teardown`], by [`Peer::close`] or by this peer's drop.
    torn_down: std::sync::atomic::AtomicBool,
    /// The runtime the peer was built on. A drop can happen on any thread
    /// (a blocking task, a plain thread, a runtime's own teardown), and the
    /// close has to be spawned somewhere that is not this thread's context.
    rt: tokio::runtime::Handle,
    /// Test seam: while held, the negotiation task cannot start an operation,
    /// standing in for a webrtc-rs lock held across an SCTP handshake.
    #[cfg(test)]
    hold: Arc<Mutex<()>>,
}

/// A peer dropped without [`Peer::close`] still releases what it holds.
///
/// webrtc-rs does not stop a peer connection on drop: its ICE agent, the
/// gathering and connectivity tasks and every socket they bound (one per
/// interface and address family, the mDNS sockets, the TURN client sockets)
/// stay alive until `close()` runs. A daemon serving short exec links lost a
/// whole connection's worth of descriptors each time a peer went away by a
/// path that only dropped it, until spawning a command failed with EMFILE.
impl Drop for RealPeer {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.closed.store(true, Ordering::Relaxed);
        if self.torn_down.swap(true, Ordering::SeqCst) {
            return;
        }
        // On the runtime the peer was built on, from whatever thread this
        // drop runs on. A runtime already shut down cancels the task at once:
        // then the process is ending and its sockets go with it (and the
        // bridges stop when their last reference, here, drops).
        self.rt.spawn(teardown(self.pc.clone(), self.turn_bridges.clone()));
    }
}

/// Once ICE settled on a pair that does not ride a TURN bridge, the bridges
/// have nothing left to carry: their streams to the TURN servers close and
/// they refuse further allocations at once ([`TurnBridges::settle`]). A pair
/// whose local candidate IS a bridged relay keeps them (the relay runs through
/// them). The loopback listeners stay until the link ends: webrtc-ice keeps
/// their URLs for every later gathering, so an ICE restart allocates through
/// them again and must get its answer at once (see `settle`). A restart on a
/// network that now needs a TCP/TLS relay therefore gets none on this link;
/// the link is rebuilt when the C3 watchdog or the stall ladder gives up on
/// it, and the rebuilt peer connection installs fresh bridges.
async fn trim_settled_bridges(
    pc: std::sync::Weak<RTCPeerConnection>,
    bridges: std::sync::Weak<crate::turn_bridge::TurnBridges>,
) {
    let Some(pc) = pc.upgrade() else { return };
    let sctp = pc.sctp();
    let dtls = sctp.transport();
    let ice = dtls.ice_transport();
    let pair = match tokio::time::timeout(PC_OP_INLINE_BUDGET, ice.get_selected_candidate_pair()).await {
        Ok(Some(pair)) => pair,
        // Not known yet: keep them; the link's own teardown stops them.
        _ => return,
    };
    let Some(bridges) = bridges.upgrade() else { return };
    if pair.local.typ == RTCIceCandidateType::Relay && bridges.kind_for_port(pair.local.related_port).is_some() {
        return;
    }
    crate::hooks::debug("tunlion: link settled off the TURN bridges; closing their streams");
    bridges.settle();
}

/// A peer connection under construction: torn down, on the runtime it was
/// built on, if `connect` returns early or its future is dropped.
struct UnfinishedPc(
    tokio::runtime::Handle,
    Option<(Arc<RTCPeerConnection>, Option<Arc<crate::turn_bridge::TurnBridges>>)>,
);

impl Drop for UnfinishedPc {
    fn drop(&mut self) {
        if let Some((pc, bridges)) = self.1.take() {
            self.0.spawn(teardown(pc, bridges));
        }
    }
}

/// How long [`teardown`] waits for `pc.close()` before it stops the TURN
/// bridges anyway. The close keeps running on its own task after that.
const PC_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// Close a peer connection, then its TURN bridges.
///
/// The bridges go after the close so its TURN deallocations still reach the
/// server through them, but never wait on it without bound: `pc.close()` can
/// block on network teardown against a peer that is gone, and a close that
/// never returned kept every bridge socket open for the life of the daemon.
/// The close runs on a task of its own, so giving up the wait never cancels it
/// half way (a dropped close future would leave the ICE transport running).
async fn teardown(pc: Arc<RTCPeerConnection>, bridges: Option<Arc<crate::turn_bridge::TurnBridges>>) {
    let closing = tokio::spawn(async move {
        let _ = pc.close().await;
    });
    if tokio::time::timeout(PC_CLOSE_WAIT, closing).await.is_err() {
        crate::hooks::debug("tunlion: peer connection close still running; stopping its TURN bridges");
    }
    if let Some(b) = bridges {
        b.shutdown();
    }
}

#[cfg(feature = "sim")]
enum PeerInner {
    Real(Box<RealPeer>),
    Sim(Arc<dyn PeerBackend>),
}

pub struct Peer {
    pub id: String,
    pub polite: bool,
    #[cfg(not(feature = "sim"))]
    pub pc: Arc<RTCPeerConnection>,
    /// Immutable source identity captured before any callback is enqueued.
    source: SourceId,
    #[cfg(not(feature = "sim"))]
    real: Box<RealPeer>,
    #[cfg(feature = "sim")]
    inner: PeerInner,
}

/// The remote DTLS fingerprint a live connection may record next. A
/// connection's DTLS certificate is fixed for its life (an ICE restart keeps
/// it, a rebuild is a new connection), so once one is recorded, a description
/// that names a different one, or none, is refused.
fn next_remote_fingerprint(recorded: Option<&str>, offered: Option<String>) -> Result<Option<String>> {
    match (recorded, offered.as_deref()) {
        (Some(old), Some(new)) if old != new => Err(anyhow::Error::new(DescriptionRefused(
            "remote DTLS fingerprint changed on a live connection; description refused",
        ))),
        (Some(_), None) => Err(anyhow::Error::new(DescriptionRefused(
            "remote description names no DTLS fingerprint on a live connection; description refused",
        ))),
        _ => Ok(offered),
    }
}

/// A remote description this peer connection refused by rule (the guard in
/// `next_remote_fingerprint`), not because it failed to parse or apply. The
/// caller can tell it apart (`downcast_ref`) and answer the sender instead of
/// leaving it waiting: a description from another DTLS endpoint can never be
/// taken by this connection, only by a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptionRefused(pub &'static str);

impl std::fmt::Display for DescriptionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DescriptionRefused {}

/// Extract `a=fingerprint:...` from an SDP (normalized uppercase hex).
fn sdp_fingerprint(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|l| l.strip_prefix("a=fingerprint:"))
        .map(|v| v.trim().to_uppercase())
}

struct PeerSignalState {
    pending_candidates: Vec<RTCIceCandidateInit>,
    has_remote: bool,
    /// The `pc` tag of the remote description applied last (the sender's
    /// peer-connection generation), `None` from a sender that does not tag.
    remote_pc: Option<u64>,
}

/// How long a caller (the daemon event loop) waits for a negotiation
/// operation before leaving it to finish on the peer's task.
///
/// webrtc-rs holds internal locks across network waits: `start_sctp` holds the
/// local-description lock while the SCTP association handshake runs, and under
/// loss or a partition that handshake takes tens of seconds. `create_offer`,
/// `set_remote_description` and friends wait on the same locks. Awaited from
/// the event loop, one such call parked the whole daemon (48 s, then 120 s and
/// the stall exit) while every other peer went unserved. A healthy operation
/// finishes in milliseconds, so the caller still sees its result; a wedged one
/// keeps its place in the peer's queue and the loop moves on.
///
/// The bound is a quarter of the daemon loop's one-second iteration budget,
/// not equal to it. At one second a single wedged operation used the whole
/// budget by itself (chaos finding d6e0cd7c93: 1001 ms in handler/PcState),
/// and a handler that makes two such calls in sequence (`fingerprints` reads
/// both descriptions; a glare rebuild applies a signal twice) could wait two.
/// 250 ms is still two orders of magnitude above a healthy operation, and an
/// operation that outlives it loses nothing: it keeps its place in the queue
/// and applies in order (`handle_signal`). Operations whose outcome no caller
/// needs (`restart_ice`) are not waited for at all.
pub const PC_OP_INLINE_BUDGET: Duration = Duration::from_millis(250);

/// One negotiation operation on a peer connection, run by the peer's own
/// task in arrival order. Order matters: a description must land before the
/// candidates that follow it, and an answer must follow its offer.
enum PcOp {
    Signal(Value, Option<tokio::sync::oneshot::Sender<Result<SignalOutcome>>>),
    RestartIce,
    /// Create the heartbeat sidecar channel and drive its offer, serialized
    /// with signals and ICE restarts so the three never glare.
    HeartbeatChannel(Arc<dc_heartbeat::Sidecar>),
}

/// What the peer's negotiation task needs: shared handles only, so no
/// operation borrows the `Peer` and none runs on its caller's task.
///
/// The peer connection is held weakly. The task lives as long as a sender of
/// its queue does, and the peer connection's own callbacks hold senders (the
/// answering side's `on_data_channel`, every wired channel). A strong
/// reference here closed that loop: the peer connection kept the task alive
/// and the task kept the peer connection alive, so a link's peer connection
/// outlived its `close()`, and with it the ICE agent and every UDP socket it
/// bound (its DTLS transport still reaches the selected candidate pair). A
/// daemon answering a peer that reconnected all day held hundreds of them.
#[derive(Clone)]
struct PcWorker {
    id: String,
    polite: bool,
    pc: std::sync::Weak<RTCPeerConnection>,
    state: Arc<Mutex<PeerSignalState>>,
    fps: Arc<Mutex<(Option<String>, Option<String>)>>,
    /// The connection's link key exchange state: a description of another
    /// link version is refused into it (`kex::description_version`).
    kex: Arc<std::sync::Mutex<LinkKex>>,
    sio: Client,
    generation: u32,
    #[cfg(test)]
    hold: Arc<Mutex<()>>,
}

/// What `handle_signal` did with a relayed signal.
#[derive(Debug)]
pub enum SignalOutcome {
    Handled,
    /// Polite-side offer collision webrtc-rs can't roll back from: the owner
    /// must drop this Peer, rebuild the link as a responder (polite, no local
    /// offer), and re-apply the carried offer signal.
    Glare(Value),
}

impl Peer {
    #[inline]
    fn as_real(&self) -> Option<&RealPeer> {
        #[cfg(not(feature = "sim"))]
        {
            Some(&self.real)
        }
        #[cfg(feature = "sim")]
        match &self.inner {
            PeerInner::Real(r) => Some(r),
            PeerInner::Sim(_) => None,
        }
    }

    #[cfg(feature = "sim")]
    #[inline]
    fn as_sim(&self) -> Option<&Arc<dyn PeerBackend>> {
        match &self.inner {
            PeerInner::Sim(s) => Some(s),
            PeerInner::Real(_) => None,
        }
    }

    /// Underlying `RTCPeerConnection` for unit tests. Panics on a sim peer.
    #[doc(hidden)]
    pub fn raw_pc(&self) -> &Arc<RTCPeerConnection> {
        &self.as_real().expect("raw_pc called on sim Peer").pc
    }

    /// Context-aware constructor: delegates to `context.peer_factory()` under
    /// `--features sim` when configured, otherwise falls through to `Peer::connect`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_context(
        context: &crate::TransportContext,
        peer_id: String,
        my_uid: String,
        polite: bool,
        ice_servers: Vec<RTCIceServer>,
        relay_only: bool,
        sio: Client,
        tx: impl Into<EvSink>,
        generation: u32,
    ) -> Result<Arc<Peer>> {
        #[cfg(feature = "sim")]
        if let Some(factory) = context.peer_factory() {
            let tx: EvSink = tx.into();
            let source = SourceId::next();
            let backend = factory
                .connect(SimPeerConnectReq {
                    peer_id: peer_id.clone(),
                    my_uid,
                    polite,
                    relay_only,
                    sio,
                    tx: tx.clone(),
                    generation,
                    source,
                })
                .await?;
            // C3, as the real stack runs it below: a peer connection that has
            // not connected `WATCHDOG_SECS` after it was made is reported
            // stuck, so its link is retried or retired. (No handoff grace: a
            // sim ICE never reaches Connected.)
            {
                let backend = backend.clone();
                let tx = tx.clone();
                let pid = peer_id.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(WATCHDOG_SECS)).await;
                    if backend.is_live() && !backend.is_connected() {
                        let _ = tx.send(Ev::Stuck(pid, generation));
                    }
                });
            }
            return Ok(Arc::new(Peer {
                id: peer_id,
                polite,
                source,
                inner: PeerInner::Sim(backend),
            }));
        }
        #[cfg(not(feature = "sim"))]
        let _ = context;
        Self::connect(peer_id, my_uid, polite, ice_servers, relay_only, sio, tx, generation).await
    }

    /// Build the RTCPeerConnection, wire callbacks into `tx`, and (if impolite)
    /// create the data channel + offer, exactly the browser's PeerLink dance.
    /// `generation` tags watchdog events so stale timers from torn-down attempts are
    /// ignored by the main loop (C3).
    pub async fn connect(
        peer_id: String,
        my_uid: String,
        polite: bool,
        ice_servers: Vec<RTCIceServer>,
        relay_only: bool,
        sio: Client,
        tx: impl Into<EvSink>,
        generation: u32,
    ) -> Result<Arc<Peer>> {
        let tx: EvSink = tx.into();
        let source = SourceId::next();
        crate::hooks::debug(&format!(
            "tunlion: ICE-CONFIG peer={peer_id} servers={} urls={:?}",
            ice_servers.len(),
            ice_servers.iter().flat_map(|s| s.urls.clone()).collect::<Vec<_>>()
        ));
        // webrtc-ice only relays over UDP; route TCP and TLS TURN URLs through
        // loopback bridges so a UDP-blocked network still gets a relay.
        let (ice_servers, turn_bridges) = crate::turn_bridge::install(ice_servers).await;
        let mut m = MediaEngine::default();
        m.register_default_codecs()?;
        let mut registry = Registry::new();
        registry = register_default_interceptors(registry, &mut m)?;
        let mut se = SettingEngine::default();
        // Test-only: pin ICE candidates to loopback (same machine harness, no
        // routable interfaces on CI). Mirrors direct.rs's loopback_only().
        // Also disable mDNS (.local) candidate gathering — macOS ARM64 CI
        // runners cannot bind multicast sockets for mDNS resolution, and a
        // stuck mDNS gather blocks ALL ICE candidate gathering.
        #[cfg(feature = "test-hooks")]
        if std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").map(|v| v == "1").unwrap_or(false) {
            se.set_ip_filter(Box::new(|ip: std::net::IpAddr| ip.is_loopback()));
            // THE FILTER ALONE YIELDS ZERO HOST CANDIDATES. webrtc-rs excludes
            // loopback from host gathering unless told otherwise (default off,
            // per RFC 8445 5.1.1.1; see SettingEngine::set_include_loopback_candidate).
            // So "admit only loopback" composed with "never gather loopback"
            // left nothing but the srflx candidate STUN returns -- the runner's
            // own public address -- and two processes on one machine cannot
            // reach each other through that, because the cloud NAT does not
            // hairpin. ICE went checking -> failed, and every establishment that
            // rides WebRTC failed with it. Before enrolment that is all of them,
            // which is why Capability CI's join and pairing cells timed out while
            // the gate suite (a plain release build, no test-hooks, so no filter)
            // passed the same joins. Test-hooks only: production never runs this.
            se.set_include_loopback_candidate(true);
            se.set_ice_multicast_dns_mode(webrtc::ice::mdns::MulticastDnsMode::Disabled);
        }
        se.detach_data_channels(); // C1: we run our own read loop (see READ_BUF)
        se.set_answering_dtls_role(answering_dtls_role(polite))?;
        let api = APIBuilder::new()
            .with_media_engine(m)
            .with_interceptor_registry(registry)
            .with_setting_engine(se)
            .build();
        let pc = Arc::new(
            api.new_peer_connection(RTCConfiguration {
                ice_servers,
                ice_transport_policy: if relay_only {
                    RTCIceTransportPolicy::Relay
                } else {
                    RTCIceTransportPolicy::All
                },
                ..Default::default()
            })
            .await?,
        );
        // Until the RealPeer below owns it, an early return (a failed offer)
        // must still stop this pc: it may already be gathering.
        let rt = tokio::runtime::Handle::current();
        let mut unfinished = UnfinishedPc(rt.clone(), Some((pc.clone(), turn_bridges.clone())));

        // P2P ICE diagnostic: log gathering state changes to see when/if
        // complete fires vs stalls (used for CI capability-harness debugging).
        // Counted for as long as the peer connection exists (`live`); its
        // handlers go when it does.
        crate::live::install_ice_census();
        let census = crate::live::AgentToken::new(&peer_id);
        pc.on_ice_gathering_state_change(Box::new(move |s| {
            let _ = &census;
            crate::hooks::trace(&format!("[ice-gathering] state={}", s));
            Box::pin(async {})
        }));
        pc.on_ice_connection_state_change(Box::new(move |s| {
            crate::hooks::trace(&format!("[ice-connection] state={}", s));
            Box::pin(async {})
        }));

        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Rig hook: this end's first connection to the peer stays silent (no
        // offer, no candidates), as if signaling lost it. Decided once here,
        // before gathering can start. Always false outside test-hooks builds.
        let silent_first = !polite && drop_first_offer_to(&peer_id);
        // Trickle ICE -> relay each candidate.
        {
            let sio = sio.clone();
            let to = peer_id.clone();
            let uid = my_uid.clone();
            // Weak: the pc owns this closure, and a strong reference here
            // kept the bridges (and their sockets) alive for as long as the
            // pc itself, whoever had dropped the Peer.
            let bridges = turn_bridges.as_ref().map(Arc::downgrade);
            pc.on_ice_candidate(Box::new(move |c: Option<RTCIceCandidate>| {
                let sio = sio.clone();
                let to = to.clone();
                let uid = uid.clone();
                if let (Some(b), Some(c)) = (bridges.as_ref().and_then(|b| b.upgrade()), &c) {
                    b.note_candidate(c);
                }
                Box::pin(async move {
                    if let Some(ref c) = c {
                        let typ = c.typ.to_string();
                        let addr = c.address.clone();
                        let port = c.port;
                        crate::hooks::trace(&format!("[ice-candidate] type={} addr={} port={}", typ, addr, port));
                        // Which ICE socket this candidate rides (its census
                        // line says "ice socket bound port="): a host
                        // candidate's own port, any other's local base.
                        let socket = if c.typ == RTCIceCandidateType::Host { port } else { c.related_port };
                        crate::hooks::debug(&format!("tunlion: peer connection socket peer={to} port={socket}"));
                        if silent_first {
                            return;
                        }
                        if let Ok(init) = c.to_json() {
                            let _ = sio
                                .emit(
                                    "signal",
                                    json!({ "to": to, "data": { "type": "candidate", "uid": uid.clone(), "pc": generation, "candidate": init } }),
                                )
                                .await;
                        }
                    } else {
                        crate::hooks::trace(&format!("[ice-candidate] gathering complete (null candidate)"));
                    }
                })
            }));
        }

        // Latched on the first Connected: the C3 watchdog below judges
        // establishment, not a later ICE restart that is re-converging.
        let established = Arc::new(EstablishLatch::default());
        let mut on_state = pc_state_handler(
            peer_id.clone(),
            source,
            tx.clone(),
            closed.clone(),
            established.clone(),
        );
        match turn_bridges.as_ref().map(Arc::downgrade) {
            None => pc.on_peer_connection_state_change(on_state),
            Some(bridges) => {
                let weak_pc = Arc::downgrade(&pc);
                pc.on_peer_connection_state_change(Box::new(move |s| {
                    if s == RTCPeerConnectionState::Connected {
                        tokio::spawn(trim_settled_bridges(weak_pc.clone(), bridges.clone()));
                    }
                    on_state(s)
                }));
            }
        }

        let state = Arc::new(Mutex::new(PeerSignalState {
            pending_candidates: Vec::new(),
            has_remote: false,
            remote_pc: None,
        }));
        let kex = Arc::new(std::sync::Mutex::new(LinkKex::default()));
        // The negotiation task starts before any channel is wired, so a
        // late channel creation (the heartbeat sidecar) can queue its
        // offer behind signals and ICE restarts instead of racing them.
        let fps = Arc::new(Mutex::new((None, None)));
        let worker = PcWorker {
            id: peer_id.clone(),
            polite,
            pc: Arc::downgrade(&pc),
            state: state.clone(),
            fps: fps.clone(),
            kex: kex.clone(),
            sio: sio.clone(),
            generation,
            #[cfg(test)]
            hold: Arc::new(Mutex::new(())),
        };
        let ops_busy = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ops = worker.clone().spawn(ops_busy.clone());
        if !polite {
            let dc = pc.create_data_channel("filament", None).await?;
            wire_channel(
                peer_id.clone(), dc, tx.clone(), closed.clone(), polite, source, state.clone(),
                Arc::downgrade(&pc), kex.clone(), Some(ops.clone()),
            )
            .await;
            let offer = pc.create_offer(None).await?;
            pc.set_local_description(offer).await?;
            let ld = pc
                .local_description()
                .await
                .ok_or_else(|| anyhow!("no local description"))?;
            if silent_first {
                crate::hooks::debug(&format!("tunlion: first offer to {peer_id} dropped (test hook)"));
            } else {
                let mut data = json!({ "type": "description", "link": kex::VERSION, "uid": my_uid.clone(), "pc": generation, "description": advertise_max_message_size(&ld) });
                // A relay-only connection says so: the peer reads it as this
                // end committing the pair to the relay (`relay_only_offer`),
                // never as an ordinary establishment's offer that a direct
                // connection overtook.
                if relay_only {
                    data[RELAY_ONLY_OFFER] = json!(true);
                }
                sio.emit("signal", json!({ "to": peer_id, "data": data })).await.ok();
            }
        } else {
            let tx = tx.clone();
            let closed = closed.clone();
            let pid = peer_id.clone();
            let state = state.clone();
            let weak_pc = Arc::downgrade(&pc);
            let kex = kex.clone();
            let ops = ops.clone();
            pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
                let tx = tx.clone();
                let closed = closed.clone();
                let pid = pid.clone();
                let state = state.clone();
                let weak_pc = weak_pc.clone();
                let kex = kex.clone();
                let ops = ops.clone();
                Box::pin(async move {
                    if dc.label() == dc_heartbeat::LABEL {
                        let sidecar = kex.lock().expect("kex state").heartbeat.clone();
                        if let Some(sidecar) = sidecar.filter(|s| s.accept_incoming()) {
                            sidecar.wire(dc).await;
                        } else {
                            let _ = dc.close().await;
                        }
                        return;
                    }
                    wire_channel(pid, dc, tx, closed, polite, source, state, weak_pc, kex, Some(ops)).await;
                })
            }));
        }

        // C3: establishment watchdog. ICE only times out once descriptions are
        // exchanged; a lost offer would otherwise mean 'connecting' forever.
        // If ICE is already connected, defer exactly once for the PC/DTLS/SCTP
        // handoff: 31 transfer-link samples in the remapping-NAT lab at 100ms
        // delay and 3% loss measured 403-1611ms, so 2s leaves 389ms headroom.
        // Recheck after that one grace; a watchdog must still fire for a PC
        // whose data-channel handshake never completes. A PC that connected
        // once is out of its scope: a remote ICE restart in progress at the
        // deadline reads Connecting, and dropping it killed a healthy link.
        {
            // Weak: a timer must not keep an ended link's peer connection (and
            // its sockets) for the rest of its sleep.
            let pc = Arc::downgrade(&pc);
            let tx = tx.clone();
            let pid = peer_id.clone();
            let closed = closed.clone();
            let established = established.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(WATCHDOG_SECS)).await;
                let Some(pc) = pc.upgrade() else { return };
                if !closed.load(std::sync::atomic::Ordering::Relaxed)
                    && !established.ever()
                    && c3_needs_handoff_grace(pc.connection_state(), pc.ice_connection_state())
                {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                if !closed.load(std::sync::atomic::Ordering::Relaxed)
                    && established.stuck(pc.connection_state())
                {
                    let _ = tx.send(Ev::Stuck(pid, generation));
                }
            });
        }

        unfinished.1 = None;
        let real = Box::new(RealPeer {
            id: peer_id.clone(),
            pc: pc.clone(),
            state,
            closed,
            fps,
            kex,
            ops,
            ops_busy,
            turn_bridges,
            torn_down: std::sync::atomic::AtomicBool::new(false),
            rt,
            #[cfg(test)]
            hold: worker.hold,
        });
        // local fingerprint from whatever description we already sent (offer
        // path emits before Peer exists; capture lazily on first access too)
        if let Some(ld) = real.pc.local_description().await {
            real.fps.lock().await.0 = sdp_fingerprint(&ld.sdp);
        }
        #[cfg(not(feature = "sim"))]
        let peer = Arc::new(Peer {
            id: peer_id,
            polite,
            pc,
            source,
            real,
        });
        #[cfg(feature = "sim")]
        let peer = Arc::new(Peer {
            id: peer_id,
            polite,
            source,
            inner: PeerInner::Real(real),
        });
        Ok(peer)
    }

    pub fn is_connected(&self) -> bool {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.is_connected();
        }
        self.as_real().expect("real peer").pc.connection_state() == RTCPeerConnectionState::Connected
    }

    /// Immutable identity assigned before any event was enqueued.
    pub fn source(&self) -> SourceId {
        self.source
    }

    /// #246: a peer connection is "live" while it is establishing or serving.
    /// `is_connected` is the serving-state test (the data path is up); this is
    /// the narrower PROGRESS test. New/Connecting/Connected have a concrete
    /// operation in flight, so a re-dial must not displace them.
    ///
    /// Disconnected is deliberately NOT live. Only an impolite, non-away peer
    /// restarts ICE in `on_pc_state`; a polite peer otherwise has no recovery
    /// in flight. Calling both states live suppressed that polite peer's sole
    /// recovery, the re-dial, until its grace expired. This also means a re-dial
    /// may displace an impolite peer's ICE restart, restoring pre-#246 behavior
    /// for that bounded state rather than silently changing recovery semantics.
    /// New/Connecting remain bounded by the C3 establishment watchdog
    /// (`WATCHDOG_SECS`, 15s, sent Ev::Stuck when the pc is not Connected).
    pub fn is_live(&self) -> bool {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.is_live();
        }
        is_live_state(self.as_real().expect("real peer").pc.connection_state())
    }

    /// The far end's peer-connection tag from the remote description applied
    /// last; `None` before one is applied or from a sender that does not tag.
    pub async fn remote_pc(&self) -> Option<u64> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.remote_pc().await;
        }
        self.as_real().expect("real peer").state.lock().await.remote_pc
    }

    /// Has this establish heard back from the far end: a remote description
    /// applied, or ICE checking or connected? An establish timer should leave
    /// such a connection to the C3 watchdog rather than abandon it.
    pub async fn establishing_progress(&self) -> bool {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.establishing_progress().await;
        }
        let real = self.as_real().expect("real peer");
        let has_remote = real.state.lock().await.has_remote;
        has_remote || ice_progressing(real.pc.ice_connection_state())
    }

    /// C4: nudge ICE recovery after a transient 'disconnected' (impolite side
    /// only, mirroring the browser). Queued on the peer's negotiation task and
    /// never waited for: no caller uses its outcome (the restart's offer goes
    /// out on signaling and the answer comes back as a signal), and the moment
    /// it is asked for is exactly when webrtc-rs is likeliest to be holding its
    /// locks across a stalled network. Waited for, even under
    /// [`PC_OP_INLINE_BUDGET`], it parked the daemon loop for that whole budget
    /// in the `disconnected` PcState handler (chaos finding d6e0cd7c93).
    pub fn restart_ice(&self) {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            sim.restart_ice();
            return;
        }
        let _ = self.enqueue(PcOp::RestartIce);
    }

    /// Queue one negotiation operation. True when the caller should wait for
    /// it: the queue was idle, so this operation is next and a healthy one
    /// answers at once. Behind a queued or wedged operation it would only wait
    /// out the budget again, one budget per signal, so the caller does not.
    fn enqueue(&self, op: PcOp) -> bool {
        use std::sync::atomic::Ordering;
        let real = self.as_real().expect("real peer");
        let idle = real.ops_busy.fetch_add(1, Ordering::SeqCst) == 0;
        if real.ops.send(op).is_err() {
            real.ops_busy.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        idle
    }

    /// Operations queued or running on this peer's negotiation task.
    pub fn negotiation_backlog(&self) -> usize {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.negotiation_backlog();
        }
        self.as_real()
            .expect("real peer")
            .ops_busy
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Silence callbacks immediately (synchronous, atomic) so a dying pc
    /// can't spam the event loop (browser fix #3, the CLI flavor).
    pub fn mark_closed(&self) {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            sim.mark_closed();
            return;
        }
        self.as_real()
            .expect("real peer")
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Tear down. May block on network teardown against an unreachable peer,
    /// callers in the event loop must mark_closed() and spawn this, never
    /// await it inline (gate 11 deadlock).
    pub async fn close(&self) {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            sim.close().await;
            return;
        }
        self.mark_closed();
        let real = self.as_real().expect("real peer");
        if real.torn_down.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        teardown(real.pc.clone(), real.turn_bridges.clone()).await;
    }

    /// Apply one relayed signal (description or candidate), browser-equivalent
    /// ordering rules: candidates buffer until a remote description lands.
    ///
    /// Offer-collision (glare) rules, mirroring webrtc.js perfect negotiation:
    /// the impolite side IGNORES a colliding offer (its own offer stands; the
    /// polite peer answers it), the polite side yields. webrtc-rs 0.17 cannot
    /// SetLocal(rollback) out of have-local-offer (the transition table has no
    /// arm for it), so the polite side can't recover in-place, it returns
    /// `Glare(offer)` and the OWNER of this Peer must rebuild the link as a
    /// pure responder and re-apply that offer.
    ///
    /// The operation runs on the peer's negotiation task, in arrival order. The
    /// caller gets its outcome when it finishes within [`PC_OP_INLINE_BUDGET`]
    /// (every healthy case); otherwise `Handled`, and the signal still applies,
    /// in order, once webrtc-rs lets go. A glare found that late cannot be
    /// handed back, so it is logged and the C3 watchdog rebuilds the link.
    pub async fn handle_signal(&self, data: Value) -> Result<SignalOutcome> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.handle_signal(data).await;
        }
        let real = self.as_real().expect("real peer");
        let (done, wait) = tokio::sync::oneshot::channel();
        if !self.enqueue(PcOp::Signal(data, Some(done))) {
            return Ok(SignalOutcome::Handled);
        }
        match tokio::time::timeout(PC_OP_INLINE_BUDGET, wait).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Ok(SignalOutcome::Handled),
            Err(_) => {
                crate::hooks::debug(&format!(
                    "tunlion: signal for {} still applying after {PC_OP_INLINE_BUDGET:?}; it continues off the event loop",
                    real.id
                ));
                Ok(SignalOutcome::Handled)
            }
        }
    }

    /// C20: the link identities (ours, theirs) every link proof binds: each
    /// DTLS fingerprint followed by the binding of the channel's ML-KEM-768
    /// key exchange (`filament_pair::channel::link_identity`). `None` until
    /// the channel is keyed, so nothing can prove or confirm on a link that
    /// has not run the exchange, and a proof made on another exchange (a man
    /// in the middle of DTLS running one with each end) does not verify.
    pub async fn fingerprints(&self) -> Option<(String, String)> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.fingerprints().await;
        }
        let binding = self.as_real().expect("real peer").kex.lock().expect("kex state").binding?;
        let (mine, theirs) = self.dtls_fingerprints().await?;
        Some((kex::link_identity(&mine, &binding), kex::link_identity(&theirs, &binding)))
    }

    /// Why the link key exchange refused this connection's channel, if it did.
    pub fn refusal(&self) -> Option<String> {
        self.as_real()?.kex.lock().expect("kex state").refusal.clone()
    }

    /// (our fp, their fp) once the handshake exchanged descriptions.
    ///
    /// Both are normally recorded by the negotiation already. The fallback
    /// reads the descriptions from webrtc-rs, whose description locks can be
    /// held across an SCTP handshake (see [`PC_OP_INLINE_BUDGET`]), so it is
    /// bounded and never holds `fps` while it waits.
    async fn dtls_fingerprints(&self) -> Option<(String, String)> {
        let real = self.as_real().expect("real peer");
        let (mine, theirs) = real.fps.lock().await.clone();
        let mine = match mine {
            Some(fp) => Some(fp),
            None => tokio::time::timeout(PC_OP_INLINE_BUDGET, real.pc.local_description())
                .await
                .ok()
                .flatten()
                .and_then(|ld| sdp_fingerprint(&ld.sdp)),
        };
        let theirs = match theirs {
            Some(fp) => Some(fp),
            None => tokio::time::timeout(PC_OP_INLINE_BUDGET, real.pc.remote_description())
                .await
                .ok()
                .flatten()
                .and_then(|rd| sdp_fingerprint(&rd.sdp)),
        };
        let mut f = real.fps.lock().await;
        if f.0.is_none() {
            f.0 = mine;
        }
        if f.1.is_none() {
            f.1 = theirs;
        }
        match (&f.0, &f.1) {
            (Some(a), Some(b)) => Some((a.clone(), b.clone())),
            _ => None,
        }
    }

    /// The selected ICE pair, read under the same bound as every other
    /// webrtc-rs call made from the event loop (see [`PC_OP_INLINE_BUDGET`]):
    /// a reading that cannot be had at once is reported as unknown.
    async fn selected_pair(&self) -> Option<webrtc::ice_transport::ice_candidate_pair::RTCIceCandidatePair> {
        let real = self.as_real()?;
        let sctp = real.pc.sctp();
        let dtls = sctp.transport();
        let ice = dtls.ice_transport();
        tokio::time::timeout(PC_OP_INLINE_BUDGET, ice.get_selected_candidate_pair())
            .await
            .ok()
            .flatten()
    }

    /// Which physical path did ICE pick? Same taxonomy as the browser badge.
    /// C2 fix: read the agent's actual selected pair, and classify
    /// local-vs-direct by ADDRESS rather than candidate type, the answering
    /// side often sees its peer as prflx even on the same LAN, and what the
    /// badge promises is "bytes never leave your network", which is an
    /// address property.
    pub async fn route(&self) -> Option<String> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.route().await;
        }
        let pair = self.selected_pair().await?;
        if pair.local.typ == RTCIceCandidateType::Relay
            || pair.remote.typ == RTCIceCandidateType::Relay
        {
            return Some(ROUTE_RELAY.into());
        }
        let same_host =
            pair.local.address == pair.remote.address || is_own_addr(&pair.remote.address);
        if same_host {
            return Some("direct over lo".into());
        }
        let iface_addr = carrying_iface_addr(
            pair.local.typ,
            &pair.local.address,
            &pair.local.related_address,
            routed_source(&pair.remote.address, pair.remote.port),
        );
        let iface = resolve_iface_name(&iface_addr);
        if is_tailscale_addr(&pair.local.address) || is_tailscale_addr(&pair.remote.address) {
            return Some(format!("direct over {iface}"));
        }
        let both_private = is_private_addr(&pair.local.address) && is_private_addr(&pair.remote.address);
        if both_private {
            return Some(format!("direct over {iface}"));
        }
        Some(format!("direct over {iface}"))
    }

    /// What carries OUR side of a relayed path to the TURN server: "udp", "tcp"
    /// or "tls". `None` when the selected pair's local candidate is not a relay
    /// (a direct path, or only the peer relays).
    pub async fn local_relay_transport(&self) -> Option<&'static str> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.local_relay_transport().await;
        }
        let real = self.as_real()?;
        let pair = self.selected_pair().await?;
        if pair.local.typ != RTCIceCandidateType::Relay {
            return None;
        }
        Some(
            real.turn_bridges
                .as_ref()
                .and_then(|b| b.kind_for_port(pair.local.related_port))
                .map(|k| k.label())
                .unwrap_or("udp"),
        )
    }

    /// `route()` for people: a relay route says what it rides on, e.g.
    /// "relay (TURN over tcp)", so a UDP-blocked network is visible. Callers
    /// that compare against [`ROUTE_RELAY`] keep using `route()`.
    pub async fn route_shown(&self, route: &str) -> String {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.route_shown(route).await;
        }
        if route != ROUTE_RELAY {
            return route.to_string();
        }
        match self.local_relay_transport().await {
            Some(t) => format!("{route} (TURN over {t})"),
            None => format!("{route} (the other side's TURN)"),
        }
    }

    /// The selected ICE pair's concrete endpoints, for `tunlion ping`/`doctor`
    /// to render the exact path (local↔remote address + candidate type + whether
    /// it's relayed). `route()` answers the policy question ("does it leave the
    /// network?"); this hands back the raw 5-tuple so the UI can name the
    /// interface and show the addresses instead of guessing.
    pub async fn path_detail(&self) -> Option<PathPair> {
        #[cfg(feature = "sim")]
        if let Some(sim) = self.as_sim() {
            return sim.path_detail().await;
        }
        let pair = self.selected_pair().await?;
        let typ = |t: RTCIceCandidateType| {
            match t {
                RTCIceCandidateType::Host => "host",
                RTCIceCandidateType::Srflx => "srflx",
                RTCIceCandidateType::Prflx => "prflx",
                RTCIceCandidateType::Relay => "relay",
                _ => "?",
            }
            .to_string()
        };
        Some(PathPair {
            local_ip: pair.local.address.clone(),
            local_typ: typ(pair.local.typ),
            remote_ip: pair.remote.address.clone(),
            remote_port: pair.remote.port,
            remote_typ: typ(pair.remote.typ),
            relayed: pair.local.typ == RTCIceCandidateType::Relay
                || pair.remote.typ == RTCIceCandidateType::Relay,
        })
    }
}

impl PcWorker {
    /// Start the negotiation task. It ends when its peer connection is gone,
    /// or when every sender is dropped and the queue is drained. An operation
    /// holds the peer connection only while it runs.
    fn spawn(self, busy: Arc<std::sync::atomic::AtomicUsize>) -> mpsc::UnboundedSender<PcOp> {
        let (tx, mut rx) = mpsc::unbounded_channel::<PcOp>();
        tokio::spawn(async move {
            while let Some(op) = rx.recv().await {
                #[cfg(test)]
                drop(self.hold.lock().await);
                let Some(pc) = self.pc.upgrade() else {
                    // Its reply drops unanswered: the caller reads `Handled`.
                    busy.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    break;
                };
                match op {
                    PcOp::Signal(data, reply) => {
                        let outcome = self.handle_signal(&pc, data).await;
                        let unheard = match reply {
                            Some(reply) => reply.send(outcome).err(),
                            None => Some(outcome),
                        };
                        // The caller moved on: say what it did not hear.
                        match unheard {
                            Some(Err(e)) => crate::hooks::trace(&format!(
                                "tunlion: late signal for {} failed to apply: {e} (recovering)",
                                self.id
                            )),
                            Some(Ok(SignalOutcome::Glare(_))) => crate::hooks::debug(&format!(
                                "tunlion: late offer for {} collided with ours; left to the watchdog rebuild",
                                self.id
                            )),
                            _ => {}
                        }
                    }
                    PcOp::RestartIce => self.restart_ice(&pc).await,
                    PcOp::HeartbeatChannel(sidecar) => {
                        sidecar.create(pc.clone()).await;
                        self.emit_offer(&pc).await;
                    }
                }
                busy.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        tx
    }

    async fn restart_ice(&self, pc: &RTCPeerConnection) {
        let _ = pc.restart_ice().await;
        self.emit_offer(pc).await;
    }

    /// Drive one offer ourselves and emit it: restart_ice and a late
    /// data-channel creation both mark negotiation needed, and webrtc-rs
    /// has no negotiationneeded auto-loop in this setup.
    async fn emit_offer(&self, pc: &RTCPeerConnection) {
        if let Ok(offer) = pc.create_offer(None).await {
            if pc.set_local_description(offer).await.is_ok() {
                if let Some(ld) = pc.local_description().await {
                    let _ = self
                        .sio
                        .emit(
                            "signal",
                            json!({ "to": self.id, "data": { "type": "description", "link": kex::VERSION, "pc": self.generation, "description": advertise_max_message_size(&ld) } }),
                        )
                        .await;
                }
            }
        }
    }

    async fn handle_signal(&self, pc: &RTCPeerConnection, data: Value) -> Result<SignalOutcome> {
        match data["type"].as_str() {
            Some("description") => {
                let desc: RTCSessionDescription =
                    serde_json::from_value(data["description"].clone())
                        .context("parse remote description")?;
                // The answer of a peer of another link version: this end
                // offered the key exchange, and that peer refuses the offer
                // and closes the channel without a word. Its answer names its
                // version (or, from a build before the field, does not), so
                // the refusal is said and held here. The answer is still
                // applied: the old end must read the offer to say why on its
                // side. An offer needs no check: this end answers the key
                // exchange, refuses another version there, and tells the
                // offerer which (`kex::version_reply`).
                if desc.sdp_type == RTCSdpType::Answer {
                    if let Err(why) = kex::description_version(data["link"].as_u64()) {
                        note_refusal(&self.id, &KexFailure::Refused(why), &self.kex);
                    }
                }
                let is_offer = desc.sdp_type.to_string() == "offer";
                let state = pc.signaling_state();
                if desc.sdp_type == RTCSdpType::Offer && state != RTCSignalingState::Stable {
                    if !self.polite {
                        return Ok(SignalOutcome::Handled); // their polite side yields
                    }
                    return Ok(SignalOutcome::Glare(data));
                }
                if desc.sdp_type == RTCSdpType::Answer
                    && state != RTCSignalingState::HaveLocalOffer
                {
                    // Stale answer (e.g. to an offer this side abandoned).
                    return Ok(SignalOutcome::Handled);
                }
                let remote_fp = {
                    let fps = self.fps.lock().await;
                    next_remote_fingerprint(fps.1.as_deref(), sdp_fingerprint(&desc.sdp))?
                };
                // webrtc-ice refuses an ICE restart while it is still gathering,
                // and a refused restart is never answered: the offerer stays in
                // have-local-offer and can restart ICE no more. Hold a
                // renegotiation offer until our gathering is done (this is the
                // peer's negotiation task, off the event loop; bounded).
                let renegotiation = self.state.lock().await.has_remote;
                if hold_offer_for_gathering(desc.sdp_type, renegotiation, pc.ice_gathering_state()) {
                    let t0 = std::time::Instant::now();
                    while pc.ice_gathering_state() == RTCIceGatheringState::Gathering
                        && pc.connection_state() != RTCPeerConnectionState::Closed
                        && t0.elapsed() < OFFER_GATHER_HOLD
                    {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    crate::hooks::trace(&format!(
                        "tunlion: held a renegotiation offer from {} {} ms until local ICE gathering finished",
                        self.id,
                        t0.elapsed().as_millis()
                    ));
                }
                pc.set_remote_description(desc).await?;
                // Recorded only once the description is in force.
                self.fps.lock().await.1 = remote_fp;
                let pending = {
                    let mut st = self.state.lock().await;
                    st.has_remote = true;
                    st.remote_pc = data["pc"].as_u64();
                    std::mem::take(&mut st.pending_candidates)
                };
                for c in pending {
                    if let Err(e) = pc.add_ice_candidate(c).await {
                        crate::hooks::trace(&format!("tunlion: queued candidate failed: {e}"));
                    }
                }
                if is_offer {
                    let answer = pc.create_answer(None).await?;
                    pc.set_local_description(answer).await?;
                    let ld = pc
                        .local_description()
                        .await
                        .ok_or_else(|| anyhow!("no local description"))?;
                    self.fps.lock().await.0 = sdp_fingerprint(&ld.sdp);
                    self.sio
                        .emit(
                            "signal",
                            json!({ "to": self.id, "data": { "type": "description", "link": kex::VERSION, "pc": self.generation, "description": advertise_max_message_size(&ld) } }),
                        )
                        .await
                        .ok();
                }
            }
            Some("candidate") => {
                let init: RTCIceCandidateInit =
                    serde_json::from_value(data["candidate"].clone()).context("parse candidate")?;
                let buffered = {
                    let mut st = self.state.lock().await;
                    if st.has_remote {
                        false
                    } else {
                        st.pending_candidates.push(init.clone());
                        true
                    }
                };
                if !buffered {
                    if let Err(e) = pc.add_ice_candidate(init).await {
                        crate::hooks::trace(&format!("tunlion: addIceCandidate failed: {e}"));
                    }
                }
            }
            _ => {}
        }
        Ok(SignalOutcome::Handled)
    }
}

/// The peer connection's state callback: trace it, feed the C3 latch, and
/// report it to the link's consumer unless the link is closed.
fn pc_state_handler(
    pid: String,
    source: SourceId,
    tx: EvSink,
    closed: Arc<std::sync::atomic::AtomicBool>,
    established: Arc<EstablishLatch>,
) -> webrtc::peer_connection::OnPeerConnectionStateChangeHdlrFn {
    Box::new(move |s| {
        crate::hooks::trace(&format!("[pc-state] {} -> {}", pid, s));
        established.observe(s);
        if !closed.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = tx.send(Ev::Sourced {
                pid: pid.clone(),
                source,
                inner: Box::new(Ev::PcState(pid.clone(), s.to_string())),
            });
        }
        Box::pin(async {})
    })
}

/// Rig hook (`TUNLION_TEST_DROP_FIRST_OFFER=1`, test-hooks builds only): the
/// first initial offer to each peer, and that connection's candidates, are
/// never sent, as if signaling lost them, so the answering end hears nothing
/// until this end's own ladder rebuilds.
#[cfg(feature = "test-hooks")]
fn drop_first_offer_to(peer_id: &str) -> bool {
    if std::env::var("TUNLION_TEST_DROP_FIRST_OFFER").map(|v| v == "1").unwrap_or(false) {
        static SENT_ONCE: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
            std::sync::Mutex::new(None);
        let mut seen = SENT_ONCE.lock().unwrap_or_else(|e| e.into_inner());
        return seen.get_or_insert_with(Default::default).insert(peer_id.to_string());
    }
    false
}

#[cfg(not(feature = "test-hooks"))]
#[inline]
fn drop_first_offer_to(_peer_id: &str) -> bool {
    false
}

/// The DTLS role this end states when it ANSWERS (a=setup). webrtc-rs answers
/// `active` (client) by default, which is right for the polite end, whose
/// first act is answering. The impolite end offers first (`actpass`) and its
/// peer answers `active` (Chrome and webrtc-rs both do), so it is the DTLS
/// SERVER; when it later answers the peer's renegotiation (an ICE restart),
/// the default `active` contradicts the transport's role and the peer refuses
/// the answer ("Failed to set SSL role"), which ends the restart and the link.
fn answering_dtls_role(polite: bool) -> webrtc::dtls_transport::dtls_role::DTLSRole {
    use webrtc::dtls_transport::dtls_role::DTLSRole;
    if polite { DTLSRole::Client } else { DTLSRole::Server }
}

/// The longest a renegotiation offer waits for local ICE gathering to finish
/// (the TURN stream dials bound gathering well inside it).
const OFFER_GATHER_HOLD: Duration = Duration::from_secs(30);

/// Whether a remote description must wait for local gathering: only a
/// renegotiation offer (which may restart ICE) that arrives mid-gathering.
fn hold_offer_for_gathering(kind: RTCSdpType, renegotiation: bool, gathering: RTCIceGatheringState) -> bool {
    kind == RTCSdpType::Offer && renegotiation && gathering == RTCIceGatheringState::Gathering
}

/// What the C3 watchdog knows about one peer connection: whether it ever
/// reached Connected. Fed every state change; read at the deadline.
#[derive(Default)]
struct EstablishLatch(std::sync::atomic::AtomicBool);

impl EstablishLatch {
    fn observe(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn ever(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The verdict at the deadline: stuck only if the PC never reached
    /// Connected, so a restart re-converging then (Connecting again) is not.
    fn stuck(&self, state: RTCPeerConnectionState) -> bool {
        !self.ever() && state != RTCPeerConnectionState::Connected
    }
}

fn c3_needs_handoff_grace(
    pc_state: RTCPeerConnectionState,
    ice_state: RTCIceConnectionState,
) -> bool {
    pc_state != RTCPeerConnectionState::Connected
        && matches!(ice_state, RTCIceConnectionState::Connected | RTCIceConnectionState::Completed)
}

/// The state-only portion of `Peer::is_live`, exposed so #246's executable
/// invariant can pin the disconnected recovery boundary without a live PC.
pub fn is_live_state(state: RTCPeerConnectionState) -> bool {
    matches!(
        state,
        RTCPeerConnectionState::New
            | RTCPeerConnectionState::Connecting
            | RTCPeerConnectionState::Connected
    )
}

/// ICE states that mean the far end has answered and pairs are being checked
/// or have succeeded: the state-only part of `Peer::establishing_progress`.
pub fn ice_progressing(state: RTCIceConnectionState) -> bool {
    matches!(
        state,
        RTCIceConnectionState::Checking
            | RTCIceConnectionState::Connected
            | RTCIceConnectionState::Completed
    )
}

/// The address whose interface carries a selected local candidate. A server-
/// or peer-reflexive candidate's own address is the NAT's public mapping,
/// which no local interface owns (that read "direct over ?"); its base, the
/// related address, is the local socket it was learned from. Falls back to
/// the candidate's own address when the base is absent or unspecified.
pub fn local_iface_addr(typ: RTCIceCandidateType, address: &str, related: &str) -> String {
    let reflexive = matches!(typ, RTCIceCandidateType::Srflx | RTCIceCandidateType::Prflx);
    let base_usable = related
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| !ip.is_unspecified());
    if reflexive && base_usable {
        related.to_string()
    } else {
        address.to_string()
    }
}

/// The address whose interface CARRIES a selected pair (#926): the source the
/// OS routes to the remote from (`routed`), which is the interface packets
/// leave by. The local candidate's own address names where the socket is
/// bound, which is not always where the packets go: a host candidate on a
/// Docker bridge (172.17.0.1) reaches a peer on another host through eth0,
/// masqueraded, and was shown as "direct over docker0" while the direct QUIC
/// path to the same peer said eth0. Without a routed source (the remote is
/// not an address, or the lookup failed) the candidate's interface address
/// stands in. Pure: the caller does the lookup.
pub fn carrying_iface_addr(
    typ: RTCIceCandidateType,
    address: &str,
    related: &str,
    routed: Option<std::net::IpAddr>,
) -> String {
    routed.map_or_else(|| local_iface_addr(typ, address, related), |ip| ip.to_string())
}

/// The source address the OS routes to `remote_address:remote_port` from.
pub fn routed_source(remote_address: &str, remote_port: u16) -> Option<std::net::IpAddr> {
    remote_address
        .parse::<std::net::IpAddr>()
        .ok()
        .and_then(|ip| source_ip_for(std::net::SocketAddr::new(ip, remote_port)))
}

/// The concrete endpoints of a selected ICE candidate pair, for path display.
#[derive(Debug, Clone)]
pub struct PathPair {
    pub local_ip: String,
    pub local_typ: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub remote_typ: String,
    pub relayed: bool,
}

/// A rendered description of a link's path, shared by `tunlion ping` (warm) and
/// `tunlion doctor` (probe) so both name the path identically: the local
/// INTERFACE, the address class, the concrete endpoints, and whether it's
/// relayed. Fields are `Option` because a relay/webrtc link exposes less than a
/// direct one.
#[derive(Debug, Clone, Default)]
pub struct PathInfo {
    pub iface: Option<String>,
    pub vpn: bool,
    pub class: Option<String>,
    pub local: Option<String>,
    pub remote: Option<String>,
    pub cand: Option<String>,
    pub relay: bool,
    /// The link's key exchange: the group the QUIC handshake negotiated (read
    /// from rustls), or the channel key exchange for a WebRTC link.
    pub key_exchange: Option<String>,
}

/// How `doctor` names a WebRTC link's key exchange: the channel's ML-KEM-768
/// exchange over its DTLS. A channel exists only once that exchange keyed it.
/// "hybrid" here means two layers, both needed to read a recording: the link
/// keys come from the ML-KEM secret and the transcript (bound to both DTLS
/// fingerprints) and seal inside DTLS, whose own secret is not a KDF input.
/// It is a fixed label, not read from the link, because a WebRTC link has no
/// other way to be keyed: an unkeyed channel never becomes a transport.
pub const WEBRTC_KEY_EXCHANGE: &str = "ML-KEM-768 + DTLS (hybrid)";

impl PathInfo {
    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        if let Some(i) = &self.iface {
            m.insert("iface".into(), json!(i));
            m.insert("vpn".into(), json!(self.vpn));
        }
        if let Some(c) = &self.class {
            m.insert("class".into(), json!(c));
        }
        if let Some(l) = &self.local {
            m.insert("local".into(), json!(l));
        }
        if let Some(r) = &self.remote {
            m.insert("remote".into(), json!(r));
        }
        if let Some(c) = &self.cand {
            m.insert("cand".into(), json!(c));
        }
        m.insert("relay".into(), json!(self.relay));
        if let Some(k) = &self.key_exchange {
            m.insert("key_exchange".into(), json!(k));
        }
        Value::Object(m)
    }
}

/// Describe a link's path. Transport-FIRST: a direct-QUIC transport knows its
/// own 5-tuple (`remote_addr`), so that's authoritative even if a stale webrtc
/// `peer` Arc rode along on the guard; only when the transport has no address (a
/// relay/DataChannel link) do we read the ICE candidate pair off the peer. The
/// local interface comes from quinn's `local_ip` when available, else from the
/// kernel's route to the remote (`source_ip_for`) - so the interface name shows
/// even for holepunched sockets.
pub async fn describe_path(t: &dyn Transport, peer: Option<&Peer>) -> PathInfo {
    let mut info = PathInfo::default();
    if let Some(c) = t.quic_connection() {
        info.key_exchange = crate::direct::negotiated_group(&c).map(filament_signal::hybrid_kx::group_label);
    } else if peer.is_some() {
        info.key_exchange = Some(WEBRTC_KEY_EXCHANGE.to_string());
    }
    info.relay = t.relayed();
    if let Some(ra) = t.remote_addr() {
        info.remote = Some(ra.to_string());
        info.class = Some(crate::hooks::ip_class(ra.ip()));
        if let Some(la) = t.local_ip().or_else(|| source_ip_for(ra)) {
            info.local = Some(la.to_string());
            if let Some((n, v)) = crate::hooks::iface_for_ip(la) {
                info.iface = Some(n);
                info.vpn = v;
            }
        }
    } else if let Some(p) = peer {
        if let Some(pp) = p.path_detail().await {
            info.remote = Some(format!("{}:{}", pp.remote_ip, pp.remote_port));
            info.local = Some(pp.local_ip.clone());
            info.cand = Some(format!("{}\u{2194}{}", pp.local_typ, pp.remote_typ));
            info.relay = pp.relayed;
            if let Ok(rip) = pp.remote_ip.parse::<std::net::IpAddr>() {
                info.class = Some(crate::hooks::ip_class(rip));
            }
            let carrying = routed_source(&pp.remote_ip, pp.remote_port)
                .or_else(|| pp.local_ip.parse::<std::net::IpAddr>().ok());
            if let Some(lip) = carrying {
                if let Some((n, v)) = crate::hooks::iface_for_ip(lip) {
                    info.iface = Some(n);
                    info.vpn = v;
                }
            }
        }
    }
    info
}

/// C1: webrtc-rs never writes `a=max-message-size` into its SDP, so browsers
/// assume the RFC 8841 default of 64K (65536), and the browser's frame is
/// 64 KiB payload + 4-byte header = 65540, four bytes over, making Chrome's
/// send() throw against a CLI peer. Advertise a roomy limit in the
/// application m-section of every description we relay; datachannel-only SDP
/// has exactly one m-section, so appending is safe. Our own sends stay at
/// 60 KiB regardless.
pub const ADVERTISED_MAX_MESSAGE: u32 = 262144;

fn advertise_max_message_size(desc: &RTCSessionDescription) -> Value {
    let mut sdp = desc.sdp.clone();
    if !sdp.contains("max-message-size") && sdp.contains("m=application") {
        if !sdp.ends_with('\n') {
            sdp.push_str("\r\n");
        }
        sdp.push_str(&format!("a=max-message-size:{ADVERTISED_MAX_MESSAGE}\r\n"));
    }
    json!({ "type": desc.sdp_type.to_string(), "sdp": sdp })
}

/// Is this address one of this host's own? Std-only trick: a UDP socket
/// "connected" to one of our own IPs reports that same IP as its local
/// address (the kernel routes it locally); a genuinely remote IP yields our
/// interface address instead. No packets are sent.
pub fn is_own_addr(addr: &str) -> bool {
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    std::net::UdpSocket::bind(bind)
        .and_then(|s| {
            s.connect((ip, 9))?;
            s.local_addr()
        })
        .map(|la| la.ip() == ip)
        .unwrap_or(false)
}

/// The route a person reads for a direct-QUIC link pinned to `remote`, in the
/// same words [`Peer::route`] uses for a WebRTC one: "direct over lo" when the
/// peer is this host, else "direct over <interface>". The link's own label
/// ("direct-quic") is an internal name: printed as the route, it left a
/// same-host code transfer saying neither local nor direct-over-anything on
/// either end, once code transfers moved to QUIC after the ceremony.
pub fn direct_route_label(remote: std::net::SocketAddr) -> String {
    let ip = remote.ip();
    if ip.is_loopback() || is_own_addr(&ip.to_string()) {
        return "direct over lo".into();
    }
    match source_ip_for(remote) {
        Some(local) => format!("direct over {}", resolve_iface_name(&local.to_string())),
        None => "direct".into(),
    }
}

/// The local source IP the kernel would use to reach `remote`. Same no-packets
/// UDP-connect trick as `is_own_addr`: after `connect()`, `local_addr()` reports
/// the source the routing table picked. Lets `tunlion ping` name the outbound
/// interface even when quinn's `local_ip()` is `None` (holepunched / specifically
/// bound sockets don't carry per-packet dst info). `None` only if the bind fails.
pub fn source_ip_for(remote: std::net::SocketAddr) -> Option<std::net::IpAddr> {
    let bind = if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    std::net::UdpSocket::bind(bind)
        .and_then(|s| {
            s.connect(remote)?;
            s.local_addr()
        })
        .ok()
        .map(|la| la.ip())
        .filter(|ip| !ip.is_unspecified())
}

/// RFC1918/4193 + loopback + link-local, "on your network" for the route badge.
pub fn is_private_addr(addr: &str) -> bool {
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // 100.64/10 (RFC6598 shared/CGNAT): in practice these are
                // overlay networks like Tailscale, bytes stay on your wire.
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
        Err(_) => false,
    }
}

/// True when the address is in the Tailscale overlay range (100.64.0.0/10,
/// shared CGNAT space). Used to give the route a useful label.
pub fn is_tailscale_addr(addr: &str) -> bool {
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64
        }
        _ => false,
    }
}

/// Resolve a local IP address to an interface name.
///
/// Enumerating interfaces shells out on Linux, which is host business, so the
/// whole lookup is a hook rather than dragging the interface type in here.
fn resolve_iface_name(addr: &str) -> String {
    crate::hooks::resolve_iface_name(addr)
}

/// Where a WebRTC peer's events go. A plain sink is the bare channel. A waking
/// sink also wakes the consumer's loop once per batch: it queues one
/// `Ev::BuildWake` on `wake` when `pending` was clear, and the consumer clears
/// `pending` before it drains. The event itself goes straight onto `tx`, with
/// no intermediate queue or task, so whatever drains `tx` on departure or
/// replacement sees every event that was sent.
///
/// The peerloop needs the waking form: an installed link's events land on a
/// candidate-local channel that only `pump_builds` drains, once per loop turn,
/// and without a wake they waited for an unrelated event (the 1200 ms
/// DIRECT-OFFER re-emit, in practice).
#[derive(Clone)]
pub struct EvSink {
    tx: mpsc::UnboundedSender<Ev>,
    wake: Option<(mpsc::UnboundedSender<Ev>, Arc<std::sync::atomic::AtomicBool>)>,
}

impl EvSink {
    pub fn waking(
        tx: mpsc::UnboundedSender<Ev>,
        wake: mpsc::UnboundedSender<Ev>,
        pending: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        EvSink { tx, wake: Some((wake, pending)) }
    }

    /// Queue `ev`, then wake the consumer unless a wake is already pending. A
    /// closed receiver (the link was dropped or replaced) gets nothing and
    /// wakes nothing.
    pub fn send(&self, ev: Ev) -> Result<(), mpsc::error::SendError<Ev>> {
        self.tx.send(ev)?;
        if let Some((wake, pending)) = &self.wake {
            if !pending.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = wake.send(Ev::BuildWake);
            }
        }
        Ok(())
    }
}

impl From<mpsc::UnboundedSender<Ev>> for EvSink {
    fn from(tx: mpsc::UnboundedSender<Ev>) -> Self {
        EvSink { tx, wake: None }
    }
}

/// What the link key exchange left on a connection: the binding every link
/// proof covers once it completed, or the reason it refused the link.
#[derive(Default)]
struct LinkKex {
    binding: Option<[u8; 32]>,
    refusal: Option<String>,
    /// Data channels seen on this connection. Both ends open exactly one.
    channels: u32,
    heartbeat: Option<Arc<dc_heartbeat::Sidecar>>,
}

/// Admit a data channel onto a connection, or refuse it. A connection carries
/// ONE channel, keyed once: a second channel, or keying a connection that
/// already has a binding, is refused (the connection then closes), so a link
/// that proved itself on one exchange can never move to another without a
/// new proof. Pure.
fn admit_channel(state: &mut LinkKex) -> Result<(), KexFailure> {
    state.channels = state.channels.saturating_add(1);
    if state.channels > 1 || state.binding.is_some() {
        return Err(KexFailure::SecondChannel);
    }
    Ok(())
}

/// How long the link key exchange may take once the channel is open. It is
/// one round trip of about 2.3 KB; this leaves a lossy relay ample time, and
/// a peer that never answers is refused rather than waited on.
const KEX_DEADLINE: Duration = Duration::from_secs(20);

/// Why a channel was not keyed.
#[derive(Debug)]
enum KexFailure {
    /// The peer's message was refused (a peer without the exchange, another
    /// version, a malformed message, or a sealed message that did not open).
    Refused(kex::ChannelError),
    /// The peer sent nothing within [`KEX_DEADLINE`].
    TimedOut,
    /// The channel or the connection ended first.
    Closed,
    /// A second data channel on a connection that already has one.
    SecondChannel,
}

impl std::fmt::Display for KexFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KexFailure::Refused(e) => write!(f, "{e}"),
            KexFailure::TimedOut => write!(
                f,
                "the other device did not answer the ML-KEM-768 link key exchange within {}s",
                KEX_DEADLINE.as_secs()
            ),
            KexFailure::Closed => f.write_str("the channel closed during the link key exchange"),
            KexFailure::SecondChannel => {
                f.write_str("the other device opened a second data channel on a connection that already has one")
            }
        }
    }
}

/// Both DTLS fingerprints (ours, theirs) as the descriptions name them.
async fn sdp_fingerprints(pc: &RTCPeerConnection) -> Option<(String, String)> {
    let mine = sdp_fingerprint(&pc.local_description().await?.sdp)?;
    let theirs = sdp_fingerprint(&pc.remote_description().await?.sdp)?;
    Some((mine, theirs))
}

/// One whole message of the key exchange. Text is a control message: a peer
/// that sends one first runs no exchange.
async fn read_kex_message(raw: &RawDataChannel, buf: &mut [u8]) -> Result<Vec<u8>, KexFailure> {
    match raw.read_data_channel(buf).await {
        Ok((0, _)) | Err(_) => Err(KexFailure::Closed),
        Ok((_, true)) => Err(KexFailure::Refused(kex::ChannelError::NotKeyExchange)),
        Ok((n, false)) => Ok(buf[..n].to_vec()),
    }
}

/// Run the link key exchange on a freshly opened channel. Nothing else is
/// written to it or read from it before this returns.
async fn key_channel(
    raw: &RawDataChannel,
    offerer: bool,
    fp_offerer: &str,
    fp_answerer: &str,
    buf: &mut [u8],
) -> Result<kex::Keys, KexFailure> {
    if offerer {
        let (o, offer) = kex::Offerer::start();
        raw.write_data_channel(&Bytes::from(offer), false).await.map_err(|_| KexFailure::Closed)?;
        let answer = read_kex_message(raw, buf).await?;
        o.finish(&answer, fp_offerer, fp_answerer).map_err(KexFailure::Refused)
    } else {
        let offer = read_kex_message(raw, buf).await?;
        let (answer, keys) = match kex::answer(&offer, fp_offerer, fp_answerer) {
            Ok(v) => v,
            Err(why @ kex::ChannelError::Version(_)) => {
                // A peer of another version is told so before the link
                // closes: it reads this end's version and says why, as this
                // end does (the offerer of a build before VERSION 2 otherwise
                // saw only a closed channel and called the device offline).
                let _ = raw.write_data_channel(&Bytes::from(kex::version_reply()), false).await;
                return Err(KexFailure::Refused(why));
            }
            Err(why) => return Err(KexFailure::Refused(why)),
        };
        raw.write_data_channel(&Bytes::from(answer), false).await.map_err(|_| KexFailure::Closed)?;
        Ok(keys)
    }
}

/// End a link the key exchange refused, visibly: the person sees why, the
/// connection records it (`Peer::refusal`, for `doctor`), and the connection
/// closes, so its owner sees it end instead of waiting on a channel that will
/// never be ready. A channel that closed under us is not a refusal (nothing
/// is said or recorded), but its connection still closes: it can never be
/// keyed now, and left open it would wait with no deadline.
fn refuse_link(
    peer_id: &str,
    why: &KexFailure,
    state: &std::sync::Mutex<LinkKex>,
    pc: &std::sync::Weak<RTCPeerConnection>,
) {
    note_refusal(peer_id, why, state);
    if let Some(pc) = pc.upgrade() {
        tokio::spawn(async move {
            let _ = pc.close().await;
        });
    }
}

/// Say and record why a link is refused (`Peer::refusal`, for `doctor` and
/// the commands addressed to the peer), without closing it: a closed channel
/// is not a refusal (nothing is said or recorded).
fn note_refusal(peer_id: &str, why: &KexFailure, state: &std::sync::Mutex<LinkKex>) {
    let line = why.to_string();
    crate::hooks::trace(&format!("tunlion: CHANNEL-KX-REFUSED ({peer_id}: {line})"));
    if !matches!(why, KexFailure::Closed) {
        crate::hooks::say(&format!("tunlion: a link was refused: {line}"));
        state.lock().expect("kex state").refusal = Some(line);
    }
}

async fn wire_channel(
    peer_id: String,
    dc: Arc<RTCDataChannel>,
    tx: EvSink,
    closed: Arc<std::sync::atomic::AtomicBool>,
    polite: bool,
    source: SourceId,
    signal: Arc<Mutex<PeerSignalState>>,
    pc: std::sync::Weak<RTCPeerConnection>,
    kex_state: Arc<std::sync::Mutex<LinkKex>>,
    ops: Option<mpsc::UnboundedSender<PcOp>>,
) {
    let admitted = admit_channel(&mut kex_state.lock().expect("kex state"));
    if let Err(why) = admitted {
        refuse_link(&peer_id, &why, &kex_state, &pc);
        let _ = dc.close().await;
        return;
    }
    // With detach_data_channels(), on_open still fires but webrtc-rs's
    // managed (65535-byte-buffer) read loop never starts, we detach and run
    // our own with a buffer matching the max-message-size we advertise (C1).
    let dc2 = dc.clone();
    dc.on_open(Box::new(move || {
        let dc2 = dc2.clone();
        let tx = tx.clone();
        let closed = closed.clone();
        let signal = signal.clone();
        let pc = pc.clone();
        let kex_state = kex_state.clone();
        let peer_id = peer_id.clone();
        let ops = ops.clone();
        Box::pin(async move {
            let raw = match dc2.detach().await {
                Ok(raw) => raw,
                Err(e) => {
                    crate::hooks::trace(&format!("tunlion: data channel detach failed: {e}"));
                    return;
                }
            };
            // The link carries nothing but the key exchange until it is keyed,
            // and no ChannelReady exists before then, so no caller can write.
            tokio::spawn(open_keyed(peer_id, raw, tx, closed, polite, source, signal, pc, kex_state, ops));
        })
    }));
}

/// The rest of a channel's opening, once detached: the link key exchange, then
/// the transport, its writers and its reader.
#[allow(clippy::too_many_arguments)]
async fn open_keyed(
    peer_id: String,
    raw: Arc<RawDataChannel>,
    tx: EvSink,
    closed: Arc<std::sync::atomic::AtomicBool>,
    polite: bool,
    source: SourceId,
    signal: Arc<Mutex<PeerSignalState>>,
    pc: std::sync::Weak<RTCPeerConnection>,
    kex_state: Arc<std::sync::Mutex<LinkKex>>,
    ops: Option<mpsc::UnboundedSender<PcOp>>,
) {
    {
        {
            let mut buf = vec![0u8; READ_BUF];
            // The side that created the channel (the impolite one) offers.
            let keyed = tokio::time::timeout(KEX_DEADLINE, async {
                let (mine, theirs) = match pc.upgrade() {
                    Some(pc) => sdp_fingerprints(&pc).await.ok_or(KexFailure::Closed)?,
                    None => return Err(KexFailure::Closed),
                };
                let offerer = !polite;
                let (fp_o, fp_a) = if offerer { (mine, theirs) } else { (theirs, mine) };
                key_channel(&raw, offerer, &fp_o, &fp_a, &mut buf).await
            })
            .await
            .unwrap_or(Err(KexFailure::TimedOut));
            let (sealer, mut opener, heartbeat, link_binding) = match keyed {
                Ok(keys) => {
                    let binding = keys.binding();
                    crate::hooks::trace(&format!(
                        "tunlion: CHANNEL-KEYED ({peer_id}: binding {})",
                        binding[..8].iter().map(|b| format!("{b:02x}")).collect::<String>()
                    ));
                    let (sealer, opener, keys) = keys.split_with_heartbeat();
                    let heartbeat = Arc::new(dc_heartbeat::Sidecar::new(keys, polite));
                    {
                        // Never re-key: a binding is set once per connection.
                        let mut st = kex_state.lock().expect("kex state");
                        if st.binding.is_some() {
                            drop(st);
                            refuse_link(&peer_id, &KexFailure::SecondChannel, &kex_state, &pc);
                            return;
                        }
                        st.binding = Some(binding);
                        st.heartbeat = Some(heartbeat.clone());
                    }
                    (sealer, opener, heartbeat, binding)
                }
                Err(why) => {
                    refuse_link(&peer_id, &why, &kex_state, &pc);
                    return;
                }
            };
            let drained = Arc::new(Notify::new());
            let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
            // Seed activity at open so a link mid-handshake (no bytes yet) is
            // never falsely treated as idle/supersedable (#28 guard).
            let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(now_ms()));
            // Seeded at open too: a link that just came up has just heard its peer.
            let last_heard = Arc::new(std::sync::atomic::AtomicU64::new(now_ms()));
            let first_data = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let data_heard = Arc::new(std::sync::atomic::AtomicU64::new(0));
            // Whether this peer sends the keepalive, so its silence means
            // something (see `DC_PEER_SILENT`). Known at open when its
            // description carried a `pc` tag: every CLI end tags and
            // keepalives, a browser does neither. A keepalive that arrives
            // also sets it. Knowing it up front matters: a channel whose
            // reverse direction never worked hears NOTHING, and that is the
            // half-open link this exists for.
            let peer_cli = signal.lock().await.remote_pc.is_some();
            let keepalives_heard = Arc::new(std::sync::atomic::AtomicBool::new(peer_cli));
            // L3-over-relay queues, created BEFORE the read loop so the reader
            // owns the inbound sender and the transport owns the receiver.
            let (l3_in_tx, l3_in_rx) = tokio::sync::mpsc::channel::<Bytes>(L3_QUEUE);
            let (l3_out_tx, mut l3_out_rx) = tokio::sync::mpsc::channel::<Bytes>(L3_QUEUE);

            // C8a: one persistent buffered-amount-low subscription wakes all
            // parked senders.
            raw.set_buffered_amount_low_threshold(BULK_LOW_WATER);
            {
                let drained = drained.clone();
                raw.on_buffered_amount_low(Box::new(move || {
                    let drained = drained.clone();
                    Box::pin(async move {
                        drained.notify_waiters();
                    })
                }));
            }

            // Our read loop: text -> Control, binary -> [u32 sid][payload].
            //
            // BUILT here, SPAWNED last (after ChannelReady is queued, below). A
            // future does nothing until it is spawned, so this only fixes WHEN
            // reading starts. See `announce_then_read` for why that matters.
            let reader = {
                let raw = raw.clone();
                let tx = tx.clone();
                let closed = closed.clone();
                let dead = dead.clone();
                let drained = drained.clone();
                let last_activity = last_activity.clone();
                let last_heard = last_heard.clone();
                let first_data = first_data.clone();
                let data_heard = data_heard.clone();
                let keepalives_heard = keepalives_heard.clone();
                let peer_id = peer_id.clone();
                let kex_state = kex_state.clone();
                let heartbeat = heartbeat.clone();
                let pc = pc.clone();
                let ops = ops.clone();
                async move {
                    loop {
                        let read = raw.read_data_channel(&mut buf).await;
                        if matches!(read, Ok((n, _)) if n > 0) {
                            // Anything the peer sent, its keepalive included,
                            // proves it is there (Transport::heard_ms).
                            last_heard.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                        }
                        match read {
                            // A read error while this pc is gathering ICE
                            // candidates (restart in flight) is transient:
                            // the SCTP association survives the restart and
                            // later reads succeed (C8/C12 evidence). Latching
                            // dead here made the transport deaf for the rest
                            // of the transfer and let deferred-leave reaping
                            // tear down a live link (C9). Retry instead;
                            // gathering always ends (complete or failed), so
                            // a truly closed channel still breaks below.
                            Err(_)
                                if pc.upgrade().is_some_and(|pc| {
                                    pc.ice_gathering_state() == RTCIceGatheringState::Gathering
                                }) =>
                            {
                                tokio::task::yield_now().await;
                            }
                            Ok((0, _)) | Err(_) => {
                                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                                drained.notify_waiters(); // wake parked senders
                                break;
                            }
                            // A keyed link carries only sealed binary messages.
                            Ok((_, true)) => {
                                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                                drained.notify_waiters();
                                refuse_link(&peer_id, &KexFailure::Refused(kex::ChannelError::Unsealed), &kex_state, &pc);
                                break;
                            }
                            Ok((n, false)) => {
                                let (kind, body) = match opener.open(&buf[..n]) {
                                    Ok(opened) => opened,
                                    Err(e) => {
                                        dead.store(true, std::sync::atomic::Ordering::Relaxed);
                                        drained.notify_waiters();
                                        refuse_link(&peer_id, &KexFailure::Refused(e), &kex_state, &pc);
                                        break;
                                    }
                                };
                                match kind {
                            Kind::Control => {
                                if !closed.load(std::sync::atomic::Ordering::Relaxed) {
                                    if let Some(v) = crate::control_limits::decode_control(&body) {
                                        if v["type"] == dc_heartbeat::CAPABILITY {
                                            if !polite && heartbeat.claim() {
                                                match &ops {
                                                    // Serialized with signals and ICE restarts, with
                                                    // its offer driven by the negotiation task.
                                                    Some(ops) => {
                                                        let _ = ops.send(PcOp::HeartbeatChannel(
                                                            heartbeat.clone(),
                                                        ));
                                                    }
                                                    // No negotiation task (manual wiring in tests):
                                                    // create directly; the caller drives SDP itself.
                                                    None => {
                                                        let heartbeat = heartbeat.clone();
                                                        let pc = pc.clone();
                                                        tokio::spawn(async move {
                                                            if let Some(pc) = pc.upgrade() {
                                                                heartbeat.create(pc).await;
                                                            }
                                                        });
                                                    }
                                                }
                                            }
                                            continue;
                                        }
                                        if is_keepalive(&v) {
                                            keepalives_heard.store(true, std::sync::atomic::Ordering::Relaxed);
                                        }
                                        let _ = tx.send(Ev::Sourced {
                                            pid: peer_id.clone(),
                                            source,
                                            inner: Box::new(Ev::Control(peer_id.clone(), v)),
                                        });
                                    }
                                }
                            }
                            Kind::Frame => {
                                if body.len() >= 12 && !closed.load(std::sync::atomic::Ordering::Relaxed) {
                                    // Inbound transfer bytes = link is flowing (#28
                                    // guard). Only data frames count, not control,
                                    // periodic acks/state pings must not keep an
                                    // otherwise-idle link looking active.
                                    last_activity
                                        .store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                                    first_data
                                        .store(true, std::sync::atomic::Ordering::Relaxed);
                                    data_heard.store(now_ms().max(1), std::sync::atomic::Ordering::Relaxed);
                                    let body = Bytes::from(body);
                                    let sid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                    if sid == L3_DATAGRAM_SID {
                                        // An IP packet, not a transfer frame. Never
                                        // goes to Ev::Chunk: the L2 layer would look
                                        // up a stream that does not exist. try_send
                                        // so a slow tunnel drops packets instead of
                                        // stalling the whole read loop, which also
                                        // serves file transfer.
                                        let _ = l3_in_tx.try_send(body.slice(12..));
                                        continue;
                                    }
                                    let offset = u64::from_be_bytes([
                                        body[4], body[5], body[6], body[7],
                                        body[8], body[9], body[10], body[11],
                                    ]);
                                    let _ = tx.send(Ev::Sourced {
                                        pid: peer_id.clone(),
                                        source,
                                        inner: Box::new(Ev::Chunk(
                                            peer_id.clone(), sid, Some(offset),
                                            body.slice(12..),
                                        )),
                                    });
                                }
                            }
                                }
                            }
                        }
                    }
                }
            };

            let mut ready = None;
            let write_gate = Arc::new(WriteGate::new(sealer));
            if !closed.load(std::sync::atomic::Ordering::Relaxed) {
                if polite {
                    let raw = raw.clone();
                    let gate = write_gate.clone();
                    tokio::spawn(async move {
                        let cap = json!({ "type": dc_heartbeat::CAPABILITY }).to_string();
                        let _ = write_within(&gate, DC_WRITE_STALL, Kind::Control, cap.as_bytes(), |m| write_raw(&raw, m)).await;
                    });
                }
                // Relay/DataChannel links have NO QUIC keepalive, so an idle one
                // on a container/DERP path is silently evicted in ~10s, after which
                // warm-reuse refuses it (the 8s staleness gate) and falls back to a
                // slow cold establish. Send a tiny keepalive every 5s (under that
                // window) so the path stays alive AND idle_ms stays low, keeping the
                // link instantly warm-reusable across idle gaps. The peer ignores an
                // unknown control type, and receiving it stamps ITS activity too, so
                // the reverse direction stays warm symmetrically.
                {
                    let raw_k = raw.clone();
                    let dead_k = dead.clone();
                    let act_k = last_activity.clone();
                    let gate_k = write_gate.clone();
                    tokio::spawn(async move {
                        let frame = json!({ "type": "ping", "reason": "keepalive" }).to_string();
                        loop {
                            tokio::time::sleep(DC_KEEPALIVE).await;
                            if dead_k.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            // Bounded: on a peer that died without closing the
                            // association this write never returns (see
                            // DC_WRITE_STALL), and a parked keepalive is a task
                            // that outlives its link.
                            // A keepalive that could not go out within the
                            // bound (the gate held by a data write parked on a
                            // slow association) is skipped, not the end of
                            // keepalives: stopping here made a slow but live
                            // link read as a silent peer on the other end,
                            // which then severed it (finding 83e2d5588e). The
                            // dead check above still ends the task with its link.
                            match write_within(&gate_k, DC_WRITE_STALL, Kind::Control, frame.as_bytes(), |m| write_raw(&raw_k, m)).await {
                                Some(Ok(_)) => {}
                                Some(Err(_)) => break,
                                None => continue,
                            }
                            act_k.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                        }
                    });
                }
                // L3 outbound pump: the trait's send_datagram is sync, the
                // channel write is async, so one task drains the queue. It exits
                // when the channel dies or the transport (and its sender) drops.
                {
                    let raw_d = raw.clone();
                    let dead_d = dead.clone();
                    let gate_d = write_gate.clone();
                    tokio::spawn(async move {
                        while let Some(pkt) = l3_out_rx.recv().await {
                            if dead_d.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            let mut framed = Vec::with_capacity(12 + pkt.len());
                            framed.extend_from_slice(&L3_DATAGRAM_SID.to_be_bytes());
                            framed.extend_from_slice(&0u64.to_be_bytes());
                            framed.extend_from_slice(&pkt);
                            // Deliberately NO backpressure park here: an IP packet
                            // that cannot go now is dropped by the queue bound, and
                            // parking would let the tunnel stall file transfer.
                            // It is bulk too (`lane::bulk_has_room`): one that does
                            // not fit in the bulk share of the queue is dropped.
                            if !crate::lane::bulk_has_room(raw_d.buffered_amount(), framed.len()) {
                                continue;
                            }
                            if !matches!(
                                write_within(&gate_d, DC_WRITE_STALL, Kind::Frame, &framed, |m| write_raw(&raw_d, m)).await,
                                Some(Ok(_))
                            ) {
                                break;
                            }
                        }
                    });
                }
                let transport: Arc<dyn Transport> =
                    Arc::new(DataChannelTransport {
                        binding: link_binding,
                        heartbeat: Some(heartbeat),
                        raw, source, drained, dead, last_activity, last_heard, first_data, data_heard,
                        peer_keepalives: keepalives_heard, pc: pc.clone(), answerer: polite,
                        write_gate,
                        l3_in: tokio::sync::Mutex::new(l3_in_rx),
                        l3_out: l3_out_tx,
                    });
                ready = Some(Ev::Sourced {
                    pid: peer_id.clone(),
                    source,
                    inner: Box::new(Ev::ChannelReady(peer_id.clone(), transport)),
                });
            }
            announce_then_read(&tx, ready, reader);
        }
    }
}

/// Queue the channel's `ChannelReady`, THEN start the task that reads it.
///
/// Both go into the same unbounded FIFO, so this order is what guarantees a
/// consumer sees `ChannelReady` for a peer before any `Control` from it. The
/// reader used to be spawned first. A peer that writes the moment ITS side
/// opens (the joiner sends `identity-auth-key-enroll-request` from its own
/// ChannelReady) has that frame buffered by the time ours opens, so the reader
/// could queue it before ChannelReady was sent. The daemon then handled the
/// request on a link with no transport attached yet, `transport_of` was None,
/// and the request was dropped without a word: `tunlion join` printed "sent
/// enrollment request" and waited out its 60s deadline. That is the shape of
/// both CI wedges seen (`join --name delta` in revocation-live, `join --name
/// bravo` in forward-refusal): owner shows the link up, no challenge ever sent.
///
/// Reading later loses nothing: unread frames stay buffered in the SCTP
/// stream until the reader takes them. `ready` is None when the link was
/// closed while opening; the reader still runs so the channel is drained and
/// marked dead, and it forwards nothing for a closed link.
fn announce_then_read<F>(tx: &EvSink, ready: Option<Ev>, reader: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Some(ev) = ready {
        let _ = tx.send(ev);
    }
    tokio::spawn(reader);
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod direct_route_label_tests {
    use super::direct_route_label;

    /// A same-host direct-QUIC link reads as the same-host WebRTC route does,
    /// never as the internal "direct-quic" label (gates.sh gate 1).
    #[test]
    fn a_same_host_direct_link_is_direct_over_lo() {
        assert_eq!(direct_route_label("127.0.0.1:52986".parse().unwrap()), "direct over lo");
        assert_eq!(direct_route_label("[::1]:4000".parse().unwrap()), "direct over lo");
    }
}

/// An ICE restart after the bridges settled gathers at once. webrtc-ice keeps
/// the bridged relay URLs for every gathering, so the restart allocates
/// through the bridges again; a settled bridge must answer that at once. A
/// closed bridge port instead left each allocation retransmitting for about
/// 25 s, holding gathering-complete (and any offer waiting on it).
#[cfg(test)]
mod bridge_settle_tests {
    use super::*;

    async fn gathered(pc: &RTCPeerConnection, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if pc.ice_gathering_state() == RTCIceGatheringState::Complete {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn an_ice_restart_after_the_bridges_settle_gathers_at_once() {
        let sio = Client::offline().await.expect("offline signaling client");
        let (tx, _rx) = mpsc::unbounded_channel();
        // A closed loopback port: the first allocations are refused fast.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let servers = vec![RTCIceServer {
            urls: vec![
                format!("turn:127.0.0.1:{dead}?transport=tcp"),
                format!("turns:127.0.0.1:{dead}?transport=tcp"),
            ],
            username: "u".into(),
            credential: "p".into(),
        }];
        let p = Peer::connect("sid-far".into(), "uid-far".into(), false, servers, false, sio, tx, 1)
            .await
            .expect("peer");
        let pc = p.raw_pc().clone();
        assert!(gathered(&pc, Duration::from_secs(20)).await, "the first gathering completes");
        p.as_real().unwrap().turn_bridges.as_ref().expect("bridges installed").settle();
        let t0 = std::time::Instant::now();
        pc.restart_ice().await.expect("restart");
        assert!(
            gathered(&pc, Duration::from_secs(4)).await,
            "the restart's gathering is still running after {:?}",
            t0.elapsed()
        );
        p.close().await;
    }
}

/// Negotiation on a WebRTC peer must never park its caller. The daemon event
/// loop calls `handle_signal` and `restart_ice` inline; webrtc-rs holds its
/// description lock across the SCTP handshake, which under loss took 48 s and
/// then 120 s (the stall exit). `hold` stands in for that lock.
#[cfg(test)]
mod negotiation_off_loop_tests {
    use super::*;

    async fn peer(polite: bool) -> Arc<Peer> {
        let sio = Client::offline().await.expect("offline signaling client");
        let (tx, _rx) = mpsc::unbounded_channel();
        Peer::connect("sid-far".into(), "uid-far".into(), polite, Vec::new(), false, sio, tx, 1)
            .await
            .expect("peer")
    }

    fn candidate(n: u8) -> Value {
        json!({ "type": "candidate", "candidate": {
            "candidate": format!("candidate:{n} 1 udp 1 10.0.0.{n} 9 typ host") } })
    }

    /// Chaos finding d6e0cd7c93: the `disconnected` PcState handler asked for
    /// an ICE restart while the negotiation task was wedged and the queue was
    /// otherwise idle, and waited out the whole inline budget (1001 ms against
    /// the loop's 1000 ms). Nothing uses a restart's outcome, so the caller
    /// must not wait for it at all, not even on an idle queue.
    #[tokio::test]
    async fn an_ice_restart_never_waits_for_a_wedged_negotiation() {
        let p = peer(false).await;
        let guard = p.as_real().unwrap().hold.lock().await;
        assert_eq!(p.negotiation_backlog(), 0, "the queue starts idle");
        let started = std::time::Instant::now();
        p.restart_ice();
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_millis(50),
            "an ICE restart on an idle queue waited {waited:?} for a wedged negotiation"
        );
        assert_eq!(p.negotiation_backlog(), 1, "the restart was not queued");
        // Released, the queued restart still runs.
        drop(guard);
        tokio::time::timeout(Duration::from_secs(10), async {
            while p.negotiation_backlog() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the queued restart runs once released");
    }

    /// A heartbeat sidecar created mid-session drives its offer through
    /// the negotiation task: creating the channel alone never negotiates
    /// (webrtc-rs has no negotiationneeded auto-loop here), which wedged
    /// the signaling state against later ICE restarts on relay links.
    #[tokio::test]
    async fn a_heartbeat_channel_op_drives_its_offer() {
        let p = peer(false).await;
        let fp_o = "SHA-256 0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29";
        let fp_a = "SHA-256 F1:F2:F3:F4:F5:F6:F7:F8:F9:FA:FB:FC:FD:FE:E0:E1:E2:E3:E4:E5:E6:E7:E8:E9:EA:EB:EC:ED:EE:EF:D0:D1";
        let (o, offer) = kex::Offerer::start();
        let (answer, _a) = kex::answer(&offer, fp_o, fp_a).expect("an honest offer");
        let (_sealer, _opener, beat) = o
            .finish(&answer, fp_o, fp_a)
            .expect("an honest answer")
            .split_with_heartbeat();
        let sidecar = Arc::new(dc_heartbeat::Sidecar::new(beat, false));
        let real = p.as_real().expect("a real peer");
        real.ops
            .send(PcOp::HeartbeatChannel(sidecar))
            .expect("queue the heartbeat channel op");
        tokio::time::timeout(Duration::from_secs(10), async {
            while p.negotiation_backlog() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the heartbeat op runs");
        assert_eq!(
            real.pc.signaling_state(),
            RTCSignalingState::HaveLocalOffer,
            "the op created the channel but never drove its offer"
        );
        p.close().await;
    }

    /// The inline bound leaves the event loop most of its iteration budget even
    /// when a handler meets a wedged negotiation twice in a row.
    #[tokio::test]
    async fn two_wedged_inline_operations_stay_well_inside_the_loop_budget() {
        // Behind its own wedge a second call returns at once, so the worst
        // case for one handler is two wedged operations on idle queues (two
        // descriptions read, or a signal applied to two connections).
        let (p, q) = (peer(true).await, peer(true).await);
        let (guard_p, guard_q) = (p.as_real().unwrap().hold.lock().await, q.as_real().unwrap().hold.lock().await);
        let started = std::time::Instant::now();
        assert!(matches!(p.handle_signal(candidate(1)).await, Ok(SignalOutcome::Handled)));
        assert!(matches!(q.handle_signal(candidate(2)).await, Ok(SignalOutcome::Handled)));
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_millis(700),
            "two wedged inline operations held the caller {waited:?}"
        );
        drop((guard_p, guard_q));
    }

    #[tokio::test]
    async fn a_wedged_negotiation_does_not_park_the_caller() {
        let p = peer(true).await;
        let guard = p.as_real().unwrap().hold.lock().await;
        let started = crate::clock::Instant::now();
        assert!(matches!(p.handle_signal(candidate(1)).await, Ok(SignalOutcome::Handled)));
        let first = started.elapsed();
        assert!(
            first < PC_OP_INLINE_BUDGET + Duration::from_millis(500),
            "the first signal behind a wedged negotiation waited {first:?}"
        );
        // Behind a wedged operation every later caller returns at once: one
        // budget per wedge, not one per signal.
        let started = crate::clock::Instant::now();
        for n in 2..=20 {
            p.handle_signal(candidate(n)).await.expect("queued");
        }
        p.restart_ice();
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "queued negotiation operations waited {:?}",
            started.elapsed()
        );
        assert_eq!(p.negotiation_backlog(), 21);
        // Nothing was applied out of order or dropped: released, the queue
        // drains in arrival order (no remote description yet, so the
        // candidates buffer).
        drop(guard);
        tokio::time::timeout(Duration::from_secs(10), async {
            while p.negotiation_backlog() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the queue drains once released");
        let st = p.as_real().unwrap().state.lock().await;
        let order: Vec<String> = st
            .pending_candidates
            .iter()
            .map(|c| c.candidate.clone())
            .collect();
        let want: Vec<String> =
            (1..=20).map(|n| format!("candidate:{n} 1 udp 1 10.0.0.{n} 9 typ host")).collect();
        assert_eq!(order, want);
    }

    #[tokio::test]
    async fn a_healthy_negotiation_still_answers_before_the_caller_returns() {
        let offerer = peer(false).await;
        let answerer = peer(true).await;
        let offer = offerer.raw_pc().local_description().await.expect("offer");
        let signal = json!({ "type": "description", "link": kex::VERSION, "pc": 1, "description": offer });
        assert!(matches!(answerer.handle_signal(signal).await, Ok(SignalOutcome::Handled)));
        // Synchronous to the caller on the happy path: the answer is in force
        // when handle_signal returns, as it was when it ran inline.
        let local = answerer.raw_pc().local_description().await.expect("answer applied");
        assert_eq!(local.sdp_type, RTCSdpType::Answer);
        assert!(answerer.dtls_fingerprints().await.is_some());
        // No channel has been keyed, so there is no link identity to prove
        // over yet: every proof waits for the link key exchange.
        assert!(answerer.fingerprints().await.is_none(), "an unkeyed connection offered a link identity");
        assert_eq!(answerer.negotiation_backlog(), 0);
    }

    /// The answer of a build before the link version field (it ran version
    /// 1) is held as a version refusal by the end that offered, and still
    /// applied, so the old end reads the offer and says why on its side.
    /// Without it the offerer learned nothing: the old end closed the channel
    /// on the version 2 key exchange offer, and `add` said "the other device
    /// disconnected" (mesh-matrix fleet_mixed, cross_join). An offer of the
    /// build before is not refused here: the key exchange answers it.
    #[tokio::test]
    async fn an_answer_of_the_build_before_is_held_as_a_version_refusal() {
        let offerer = peer(false).await;
        let answerer = peer(true).await;
        let offer = offerer.raw_pc().local_description().await.expect("offer");
        let old_offer = json!({ "type": "description", "pc": 1, "description": offer });
        assert!(matches!(answerer.handle_signal(old_offer).await, Ok(SignalOutcome::Handled)));
        assert!(answerer.refusal().is_none(), "an offer is the key exchange's to refuse");
        let answer = answerer.raw_pc().local_description().await.expect("the offer was answered");
        let old_answer = json!({ "type": "description", "pc": 1, "description": answer });
        assert!(matches!(offerer.handle_signal(old_answer).await, Ok(SignalOutcome::Handled)));
        assert_eq!(
            offerer.refusal().as_deref(),
            Some("the other device runs version 1 of the link key exchange, this one runs 2; update both devices")
        );
        assert!(offerer.raw_pc().remote_description().await.is_some(), "the old answer is applied: the old end reads the offer");
    }

    #[tokio::test]
    async fn glare_is_still_reported_to_the_caller() {
        // A polite peer holding its own local offer must hand a colliding
        // offer back to its owner, who rebuilds it as a responder.
        let other = peer(false).await;
        let offer = other.raw_pc().local_description().await.expect("offer");
        let signal = json!({ "type": "description", "link": kex::VERSION, "pc": 1, "description": offer });
        let p = peer(true).await;
        let own = p.raw_pc().create_offer(None).await.expect("own offer");
        p.raw_pc().set_local_description(own).await.expect("have-local-offer");
        assert!(matches!(p.handle_signal(signal).await, Ok(SignalOutcome::Glare(_))));
    }
}
