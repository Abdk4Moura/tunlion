use crate::link_manager::liveness::carries;
use super::builds::{MAX_BUILD_SIGNALS, MAX_BUILD_SIGNAL_BYTES};
use super::{
    Conn, DROP_CLOSE_GRACE, DirectIntent, DropReason, LanBinding, Link, MAX_LINKS, Presence,
    authenticated_lan_device_name, link_dead_for,
};
use crate::holepunch;
use crate::host::LogSink;
use crate::identity::resolve_peer_identity;
use crate::limits::FLEET_LINK_NAME;
use crate::sim_rt::{SimHashMap, SimHashSet};
use crate::test_hooks;
use anyhow::Result;
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
use filament_transport::clock::Instant;
use filament_transport::direct;
use filament_transport::net::{self, Ev, Transport};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

/// What `Conn::start_upgrade_probe` did. `fire_upgrade_probe` sets the
/// prober's schedule from it.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeArm {
    /// A probe dial is now in flight.
    Armed,
    /// A probe dial was already in flight.
    InFlight,
    /// A standby is connected and in its verify window.
    Verifying,
    /// No record holds the pairing's secret: nothing to name the dial by.
    NoRecord,
    /// The binding was dropped or the pid's authorization revoked; the probe
    /// is disarmed.
    Blocked,
    /// The dial path armed nothing.
    Refused,
}

impl ProbeArm {
    /// A probe is running for the pid: armed now or before, or verifying.
    pub(crate) fn running(self) -> bool {
        matches!(self, ProbeArm::Armed | ProbeArm::InFlight | ProbeArm::Verifying)
    }
}

/// Is the binding named `name` a fleet binding (the fleet label over the
/// fleet rendezvous secret) rather than a pairing? Decided by the binding's
/// name, the one part that says so: no record holds a rendezvous secret, so
/// the secret alone cannot. The one place a held binding is told apart; every
/// dial of one asks this.
pub(crate) fn is_fleet_binding(name: &str) -> bool {
    name == FLEET_LINK_NAME
}

/// Grouped direct-QUIC race, offer buffering, and candidate gathering state on `Conn`.
pub struct DirectRaceState {
    /// rung-1 (TUNLION_DIRECT): retired direct attempts awaiting terminal-drain
    /// barriers.
    pub retired_attempts: SimHashMap<net::AttemptId, RetiredAttempt>,
    /// Peers that explicitly announced `direct:false` (WebRTC-only, e.g. the
    /// browser). Kept OUT of the roster because presence pushes replace roster
    /// entries; this fact must survive every KnownPeer/sync refresh for the
    /// lifetime of the peer's sid.
    pub webrtc_only: SimHashSet<String>,
    /// The subset of `webrtc_only` whose hint said `cooldown: true`: a native
    /// peer in its #892 flap cooldown, which will probe for direct again when
    /// the cooldown ends. Only these may race an upgrade probe despite the
    /// hint; a browser's (or any plain) `direct:false` is honoured in full.
    /// Kept per sid like the hint, dropped when the sid leaves.
    pub cooldown_hinted: SimHashSet<String>,
    /// Bug 2: transport-offers that arrived before the receiver's DirectPending
    /// was created (peer's re-dial after a mid-transfer death).
    pub buffered_offers: SimHashMap<String, StagedOffer>,
    /// WebRTC offers (and their candidates) held while a direct attempt for the
    /// same sid is pending; replayed into the fallback responder's build. Insert
    /// only through `hold_for_direct`.
    pub held_signals: SimHashMap<String, HeldSignals>,
    /// Direct attempts whose candidates are still being gathered off the
    /// loop, keyed by pid (`start_direct_inner`, `apply_direct_gathered`).
    pub direct_gathering: HashMap<String, DirectGathering>,
    /// Finished gatherings, drained by `pump_builds`.
    pub direct_gathered: Arc<std::sync::Mutex<Vec<DirectGathered>>>,
    /// The relay leg's TURN allocation, one per process, kept ahead of time
    /// (`relay::pool`). Started by the first direct attempt that may relay.
    pub relay_pool: filament_transport::relay::pool::RelayPool,
    /// Why each peer's link rides the relay when the cause is known
    /// (`relay_cause::relay_cause`), by pid: written when a race ends,
    /// read by the fallback's log line and `list-warm`.
    pub relay_causes: Arc<std::sync::Mutex<HashMap<String, crate::relay_cause::RelayCause>>>,
    /// What each peer's latest transport-offer said beyond its candidates
    /// (`PeerOffer`), by pid.
    pub peer_offers: HashMap<String, PeerOffer>,
    /// Each racing attempt's claim on the daemon's direct listener, so
    /// `retire_attempt` can withdraw it while the race still runs.
    pub claims: HashMap<net::AttemptId, RaceClaim>,
}

impl Default for DirectRaceState {
    fn default() -> Self {
        Self {
            retired_attempts: SimHashMap::default(),
            webrtc_only: SimHashSet::default(),
            relay_pool: Default::default(),
            cooldown_hinted: SimHashSet::default(),
            buffered_offers: SimHashMap::default(),
            held_signals: SimHashMap::default(),
            direct_gathering: HashMap::new(),
            direct_gathered: Arc::new(std::sync::Mutex::new(Vec::new())),
            relay_causes: Default::default(),
            peer_offers: HashMap::new(),
            claims: HashMap::new(),
        }
    }
}

/// The address a relay-cause sentence names the device by: the pairing's
/// name (what a verb addresses it by), or for a fleet binding, whose name is
/// the fleet label and names no device, the name the roster gives it. Pure.
fn relay_cause_address(binding: &str, roster_name: Option<&str>) -> String {
    match roster_name {
        Some(n) if is_fleet_binding(binding) => n.to_string(),
        _ => binding.to_string(),
    }
}

/// What a peer's transport-offer said beyond its candidates: whether its
/// port is its fixed direct port, and its attempt's nonce, which the race's
/// auth tags bind (`direct::race_connect_legs` `nonces`) so a connection from
/// the peer's earlier attempt never authenticates for this one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerOffer {
    pub port_fixed: bool,
    pub nonce: Option<String>,
    /// The direct link protocol the offer states (`"v"`), when it states one.
    pub version: Option<u64>,
}

impl PeerOffer {
    /// Read from a transport-offer's `data`. Pure.
    pub fn of(offer: &Value) -> PeerOffer {
        PeerOffer {
            port_fixed: crate::relay_cause::offer_port_fixed(offer),
            nonce: offer["nonce"].as_str().filter(|n| !n.is_empty() && n.len() <= 64).map(str::to_string),
            version: offer["v"].as_u64(),
        }
    }

    /// Whether the peer speaks another direct link protocol than this build
    /// (`direct::protocol`): its offer stated another version. An offer
    /// with no version is from a build older than every numbered one.
    pub fn other_protocol(&self) -> bool {
        self.version != Some(u64::from(direct::LINK_PROTOCOL))
    }

    /// Put these facts back on a rebuilt offer (a buffered offer's replay),
    /// so the replay says what the original did.
    pub fn stamp(&self, data: &mut Value) {
        if self.port_fixed {
            data["port_fixed"] = json!(true);
        }
        if let Some(n) = &self.nonce {
            data["nonce"] = json!(n);
        }
        // The original's version, or none when it stated none: a replay
        // never claims a protocol its original did not.
        match self.version {
            Some(v) => data["v"] = json!(v),
            None => {
                if let Some(o) = data.as_object_mut() {
                    o.remove("v");
                }
            }
        }
    }
}

/// A racing attempt's claim on the direct listener, and the peer offer's
/// nonce it was keyed with (`on_transport_offer` re-keys it when a newer
/// offer of the peer's carries another).
pub struct RaceClaim {
    pub handle: direct::listener::ClaimHandle,
    pub peer_nonce: Option<String>,
}

/// A fresh attempt nonce for this end's transport-offer: 16 random bytes,
/// hex. Empty if the system has no randomness, which binds no nonce (both
/// ends then agree on none). Never reused.
fn fresh_offer_nonce() -> String {
    let mut b = [0u8; 16];
    match getrandom::getrandom(&mut b) {
        Ok(()) => hex::encode(b),
        Err(_) => String::new(),
    }
}

/// The nonces a race binds: this attempt's and the peer's offer's, both or
/// neither. An end that sent none, or a peer whose offer carried none (a
/// one-shot command), binds none, and the other end decides the same from
/// the same two offers. Pure.
pub fn race_nonces(mine: &str, peer: Option<&str>) -> Option<(String, String)> {
    match peer {
        Some(p) if !mine.is_empty() && !p.is_empty() => Some((mine.to_string(), p.to_string())),
        _ => None,
    }
}

/// Record why `pid`'s link rides the relay (`None`: no cause known, or the
/// direct path works). Bounded: a daemon meets many sids over its life.
fn note_relay_cause(
    causes: &std::sync::Mutex<HashMap<String, crate::relay_cause::RelayCause>>,
    pid: &str,
    cause: Option<crate::relay_cause::RelayCause>,
) {
    const MAX_CAUSES: usize = 256;
    let mut m = causes.lock().unwrap_or_else(|p| p.into_inner());
    match cause {
        Some(c) => {
            if m.len() >= MAX_CAUSES && !m.contains_key(pid) {
                m.clear();
            }
            m.insert(pid.to_string(), c);
        }
        None => {
            m.remove(pid);
        }
    }
}

/// Peers whose WebRTC offer may be held while our direct attempt for them is
/// pending (`hold_for_direct`). Beyond this a new peer's offer is not held.
const MAX_HELD_PEERS: usize = 32;
/// How long a held offer stays answerable: the direct budget plus the time the
/// initiator keeps that peer connection alive while it is making progress.
pub(super) fn held_signal_ttl() -> Duration {
    direct::DIRECT_BUDGET + Duration::from_secs(10)
}

/// A peer's WebRTC offer and trickled candidates that arrived while our direct
/// attempt for that sid was still pending, when no responder may be built yet
/// (`prepare_build` refuses during a pending). Without this hold the offer was
/// discarded, and an initiator that sends one offer per peer connection could
/// never be answered on its first attempt. `pc` is the sender's peer-connection
/// tag (`None` from builds that do not send one); a different tag, or a second
/// offer, starts a new hold because it belongs to a newer attempt.
pub struct HeldSignals {
    pub(super) since: Instant,
    pub(super) pc: Option<u64>,
    pub(super) has_offer: bool,
    pub(super) signals: std::collections::VecDeque<Value>,
    pub(super) bytes: usize,
}

/// Is this signal payload (the envelope's `data`) a WebRTC offer?
pub(super) fn is_offer_data(data: &Value) -> bool {
    data["type"].as_str() == Some("description")
        && data["description"]["type"].as_str() == Some("offer")
}

/// Does this signal payload belong to a newer attempt than the one `held`
/// captured (aged out, another peer-connection tag, or a second offer)?
pub(super) fn supersedes_held(held: &HeldSignals, data: &Value) -> bool {
    held.since.elapsed() >= held_signal_ttl()
        || held.pc != data["pc"].as_u64()
        || (held.has_offer && is_offer_data(data))
}

/// Terminal-drain tombstones and inbound registrations are bounded. New direct
/// attempts fail closed when full.
pub(super) const MAX_RETIRED_ATTEMPTS: usize = 16;
/// A candidate that never completes is reaped, not left to a detached timer.
pub(super) const BUILD_REAP_GRACE: Duration = Duration::from_secs(30);
/// A retired attempt's readiness producer must be terminal before its drain
/// barrier is enqueued. That producer can itself hang on a socket that never
/// answers; waiting forever left 16 tombstones in place and every later direct
/// attempt was refused ("retirement drain capacity full"), which turns one
/// stuck build into a permanent direct-path outage. Abort and drain after this.
const RETIRED_DRAIN_BUDGET: Duration = Duration::from_secs(30);
/// Backstop for a lost drain event, applied ONLY to a tombstone whose producer
/// is known terminal (its drain task set [`RetiredAttempt::drained`]). Age
/// alone proves nothing: the abort above takes effect only at the producer's
/// next await, so a producer stuck elsewhere can outlive any budget, and
/// reaping its tombstone would let its late ready be adopted. A live, undrained
/// producer therefore keeps its slot, and new attempts fail closed against
/// [`MAX_RETIRED_ATTEMPTS`]. A drained tombstone still waits out this TTL
/// because its `AttemptDrained` barrier may be queued behind the old attempt's
/// own events; past it, the event was lost and the slot is reaped.
pub(super) const RETIRED_TOMBSTONE_TTL: Duration = Duration::from_secs(60);
/// Direct attempts that expired at the same time are handed to the caller one
/// per call, not as a batch. The fallback caller awaits a full WebRTC establish
/// for each entry, and that establish can take up to the ICE config budget plus
/// [`builds::PEER_BUILD_BUDGET`](crate::conn::builds::PEER_BUILD_BUDGET). A fleet join starts one attempt per sibling, so they
/// expire together; draining the batch in one daemon-loop iteration made N
/// joins add up to a stall longer than the 20 s loop watchdog. The caller runs
/// this once per iteration, so the remaining peers fall back on later ticks.
const DIRECT_FALLBACKS_PER_CALL: usize = 1;

/// Which authority an immutable direct attempt was authorized by. A fleet
/// rendezvous secret proves membership, and a ceremony secret proves only the
/// code holder; neither is a device binding and neither may enter
/// `revoked_bindings`. Keeping the domain explicit prevents a shared string
/// from being compared as if it named a device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DirectAuthDomain {
    Device,
    Ephemeral,
    Fleet,
    /// A LAN-origin primary whose ownership was established by the local
    /// discovery handshake. It keeps the exact device reservation for
    /// revocation.
    Lan,
}

/// Immutable authorization snapshot for one direct attempt. `generation` is
/// allocated from `Conn::next_gen` before any async work. `device_binding` is
/// populated ONLY for `Device`; it is the exact (name, secret) held by the
/// current device store when the attempt was armed.
#[derive(Clone, Debug)]
pub struct DirectAuth {
    pub generation: u32,
    pub domain: DirectAuthDomain,
    pub device_binding: Option<(String, String)>,
}

impl DirectAuth {
    pub(super) fn device(generation: u32, name: &str, secret: &str) -> Self {
        DirectAuth {
            generation,
            domain: DirectAuthDomain::Device,
            device_binding: Some((name.to_string(), secret.to_string())),
        }
    }

    pub(super) fn ephemeral(generation: u32) -> Self {
        DirectAuth { generation, domain: DirectAuthDomain::Ephemeral, device_binding: None }
    }

    pub(super) fn fleet(generation: u32) -> Self {
        DirectAuth { generation, domain: DirectAuthDomain::Fleet, device_binding: None }
    }

    /// LAN reservation for a device-domain secret authenticated by the local
    /// handshake. The exact binding is retained so revocation/store checks use
    /// the real secret, never the fresh LAN pid alone.
    pub(crate) fn lan_device(generation: u32, name: &str, secret: &str) -> Self {
        DirectAuth {
            generation,
            domain: DirectAuthDomain::Lan,
            device_binding: Some((name.to_string(), secret.to_string())),
        }
    }

    /// LAN reservation authenticated by the shared fleet rendezvous secret.
    pub(crate) fn lan_fleet(generation: u32) -> Self {
        DirectAuth { generation, domain: DirectAuthDomain::Fleet, device_binding: None }
    }
}

/// rung-1: state for one in-flight direct-QUIC attempt.
pub struct DirectPending {
    /// This attempt's nonce: its transport-offer carries it and its race's
    /// auth tags bind it with the peer's (`race_nonces`). Empty binds none.
    pub offer_nonce: String,
    /// Authorization token for this attempt, allocated before any async work.
    pub attempt: net::AttemptId,    /// The single outer task that can publish primary readiness for this
    /// attempt. Awaited by retirement cleanup before the drain barrier.
    pub race_task: Option<tokio::task::JoinHandle<()>>,
    /// Immutable authorization context captured when this attempt was armed.
    pub auth: DirectAuth,
    /// (name, secret) for the known device, gates the attempt and keys the MAC.
    pub secret: (String, String),
    /// This dial used the FLEET rendezvous secret, so the link it produces must
    /// NOT be born trusted / owner-equivalent. See `DirectIntent::Fleet`.
    pub fleet: bool,
    /// Seeded by local discovery (`seed_lan`). A LAN reservation has no
    /// signaling pid/path to fall back to, so expiry retires it instead of
    /// handing it to the WebRTC establish.
    pub lan: bool,
    /// This dial is a post-PAKE PROMOTION on the one-time-code path, keyed by
    /// the EPHEMERAL ceremony secret. Its MAC proves "the peer that typed this
    /// code", not "a device we remember", so the link it produces must not be
    /// born trusted either. See `adopt_direct`.
    pub ephemeral: bool,
    /// budget deadline; on expiry with no DirectReady we fall back to WebRTC.
    pub deadline: Instant,
    /// set once the peer's transport-offer arrived and we spawned the racer, so
    /// a duplicate offer doesn't spawn a second race.
    pub racing: bool,
    /// kept alive so the bound UDP port stays ours until the race consumes it;
    /// in a daemon, the direct listener's endpoint and this attempt's claim on
    /// its inbound connection (`direct::bind_endpoint_with_context`).
    pub endpoint: Option<direct::AttemptEndpoint>,
    /// rung-2 (TUNLION_HOLEPUNCH): a SECOND raw UDP socket, already STUN'd, kept
    /// raw (not connected) so its NAT mapping is the one we punch + run QUIC on.
    /// Consumed by the chained ladder in `on_transport_offer` only if rung-1
    /// fails. None when hole-punch is off or STUN discovery failed.
    pub punch_sock: Option<std::net::UdpSocket>,
    /// rung-2: our advertised srflx (logged at offer time; kept for diagnostics).
    #[allow(dead_code)]
    pub my_srflx: Option<std::net::SocketAddr>,
    /// #237: the server-asserted (whoami) public candidate the PEER advertised in
    /// its transport-offer, when the peer adopted one (None when the peer had
    /// already observed OUR address, suppressed whoami, or was answered a local
    /// address). This is the candidate OUR race actually dialed, so it is the one
    /// the relay-fallback attribution may honestly name as "never answered".
    pub peer_server_public: Option<String>,
    /// #237: set true at the dial site exactly when the race dialed THE PEER'S
    /// CLAIMED server-asserted address (see `dials_claimed`), never for a dial
    /// of any other candidate and never for a knob that skips the dials. The
    /// attribution says "dialed and never answered" only when this is true, so
    /// the sentence is bound to the address it names.
    pub server_public_dialed: Arc<AtomicBool>,
    /// Set by the rung-1 race once a QUIC handshake with the peer completed
    /// (the path works and only the authentication is in flight; the race
    /// then runs to `direct::DIRECT_ANSWERED_BUDGET`), cleared when the race
    /// loses. Set with the race task finished means it won and its
    /// `DirectReady` is queued. See `direct_race_still_owed`.
    pub answered: Arc<AtomicBool>,
    /// Set by the rung-1 race when the peer refused a handshake (another link
    /// protocol version, no hybrid key exchange): the sentence, held as that
    /// peer's refusal by `hold_direct_refusals`, so a command addressed to it
    /// says why instead of "offline".
    pub refused: direct::RefusalSlot,
    /// P5 (GAP-6): this is a relay->direct UPGRADE probe, a direct dial run
    /// ALONGSIDE a live relay link (not the cold establishment path). When the
    /// race wins, `on_transport_offer` posts `Ev::DirectUpgradeReady` (verify-
    /// before-upgrade) instead of `Ev::DirectReady` (which would clobber the
    /// serving relay link). When the budget expires with no winner, `expired_direct`
    /// just DROPS the pending (no WebRTC fallback, the relay link is still serving)
    /// and the prober schedules the next backoff.
    pub probe: bool,
    /// Stop flag for the 6-shot `transport-offer` re-emitter spawned by
    /// `start_direct_inner`. Cancelling the pending (a browser hint, adoption,
    /// expiry, replacement) must also stop that task; otherwise it keeps
    /// advertising a direct dial we have already abandoned for several seconds.
    pub cancel: Arc<AtomicBool>,
    /// The relay leg: the peer's relayed address, from its offer's `relay`
    /// candidate. A re-emitted offer can carry it after the first one did not
    /// (trickle), so the race's relay leg reads it when it comes.
    pub peer_relay: filament_transport::relay::leg::PeerRelay,
    /// Rung (d) over QUIC (design step 3): this attempt races only the relay.
    /// The direct path connected but carried nothing through every repair, so
    /// it must not win again: the offer carries only the relay candidate (and
    /// says so), and the race dials no direct candidate and punches nothing.
    /// Always a probe (`UpgradeProbe::relay_only`): it dials beside the
    /// wedged link and replaces it through the upgrade's make-before-break.
    pub relay_only: bool,
}

/// A transport-offer held until its peer has a pending or a link:
/// (candidates, srflx, server_public, ch). `ch` is the meeting place
/// the offer named (absent from a one-shot dialer), kept so a replay goes
/// through the same forgotten-channel and fleet checks as the original.
pub type BufferedOffer = (Vec<String>, Option<String>, Option<String>, Option<String>);

/// A buffered transport-offer together with what this end knew about its peer
/// at the moment it was buffered. The install-time replay (`install_built`)
/// reads these to tell the one offer it exists for (the peer's dial that
/// arrived before ANY link for it, while its first candidate was building)
/// from the offers it must never replay: a re-emit of an offer an earlier link
/// already answered, or an offer staged under an older build generation.
#[derive(Clone, Debug)]
pub struct StagedOffer {
    pub offer: BufferedOffer,
    /// `current_intent` for the pid when the offer was buffered: the build
    /// generation that was in flight (or the installed link's), `None` when no
    /// intent existed yet.
    pub intent: Option<u32>,
    /// A link (live or not) already existed for the pid when the offer was
    /// buffered, so the offer belongs to that link's incarnation.
    pub linked: bool,
}

/// Rebuild the server envelope of a buffered transport-offer so a replay is
/// handled by the driver's ordinary `Ev::Signal` transport-offer arm. `from`
/// is the pid the offer was buffered under, never a payload field, so a replay
/// cannot be attributed to another peer. `probe` is deliberately not carried:
/// the upgrade-probe answer already ran when the offer first arrived.
pub(super) fn buffered_offer_signal(pid: &str, offer: BufferedOffer) -> Value {
    let (cands, srflx, server_public, ch) = offer;
    // The version is the original's when the replay is stamped
    // (`PeerOffer::stamp`); this build's until then.
    let mut data = direct::protocol::offer(cands);
    if let Some(s) = srflx {
        data["srflx"] = json!(s);
    }
    if let Some(s) = server_public {
        data["server_public"] = json!(s);
    }
    if let Some(c) = ch {
        data["ch"] = json!(c);
    }
    json!({ "from": pid, "data": data })
}

/// The SDP payloads a building WebRTC candidate consumes: a session
/// description or an ICE candidate. `envelope` is the server-stamped signal
/// (`{from, data}`); only these kinds are ever staged for a build.
pub(super) fn is_candidate_sdp_signal(envelope: &Value) -> bool {
    matches!(
        envelope["data"]["type"].as_str(),
        Some("description") | Some("candidate")
    )
}

/// How long a pending direct attempt may spend gathering its candidates
/// before the fallback reaper gives up on it. Gathering is bounded by its own
/// timeouts (whoami 3 s; with hole-punching the config fetch's retries and
/// STUN), so this is a backstop for a gathering task that never reports, not
/// a budget a healthy attempt comes near.
const DIRECT_GATHER_GRACE: Duration = Duration::from_secs(10);

/// The direct ladder's budget, counted from the moment our transport-offer
/// goes out. The WebRTC fallback reaper (`expired_direct`) fires at its end.
/// The hole-punch and the relay race beside rung 1 in one race bounded by
/// `DIRECT_BUDGET` (extended only on a path that answered, which the reaper
/// waits for through `answered`), so the ladder is that one budget. It was
/// `DIRECT_BUDGET + PUNCH_BUDGET + 3 s` while the punch ran after rung 1.
pub(super) fn direct_ladder_budget() -> Duration {
    direct::DIRECT_BUDGET
}

/// How long past its deadline the fallback reaper waits for a rung-1 race
/// that is still running, or that won and whose `DirectReady` is still in the
/// queue. The race bounds itself (`DIRECT_BUDGET` from ITS start, or
/// `DIRECT_ANSWERED_BUDGET` on a path that answered), and it starts later
/// than the deadline's clock: the deadline counts from our transport-offer,
/// the race from the peer's, which arrives over signaling. This covers the
/// answered extension plus that delay. A backstop: the race normally ends
/// first, and the reaper falls back the tick after it loses.
pub(super) const DIRECT_ANSWERED_BACKSTOP: Duration =
    Duration::from_secs(direct::DIRECT_ANSWERED_BUDGET.as_secs() - direct::DIRECT_BUDGET.as_secs() + 5);

/// Whether an expired direct pending is still owed its race: the race task
/// is still running (it ends itself at its own budget), or it won (`answered`
/// stays set; a lost race clears it) and the adoption has not run yet, and the
/// backstop has not passed. Retiring the attempt under a race that had not
/// had its budget, or under a win waiting in the queue, threw away a
/// connection that authenticated a moment later (`DIRECT-FALLBACK` then
/// `DIRECT-ADOPT-REFUSED ... attempt retired` on send-slow-lossy-link, 800 ms
/// RTT with 20 % loss), and the link fell to a WebRTC data channel whose SCTP
/// moved a few hundred bytes a second on that path.
fn direct_race_still_owed(p: &DirectPending, now: Instant) -> bool {
    let running = p.race_task.as_ref().is_some_and(|h| !h.is_finished());
    (running || p.answered.load(Ordering::Relaxed)) && now < p.deadline + DIRECT_ANSWERED_BACKSTOP
}

/// A pending direct attempt whose candidates are still being gathered off the
/// event loop (`gather_and_offer`). A peer's transport-offer that arrives in
/// that window is held here and raced once gathering reports.
pub struct DirectGathering {
    pub attempt: net::AttemptId,
    pub offer: Option<BufferedOffer>,
}

/// What a finished gathering task hands back to the loop (`pump_builds`).
pub struct DirectGathered {
    pub pid: String,
    pub attempt: net::AttemptId,
    /// rung-2 (TUNLION_HOLEPUNCH): the STUN'd raw socket and its srflx.
    pub punch_sock: Option<std::net::UdpSocket>,
    pub my_srflx: Option<std::net::SocketAddr>,
}

/// The `relay` candidate in a transport-offer's `addrs`: a JSON entry, like
/// the same-machine `tcp-localhost` one, so rung-1 (which dials only
/// `ip:port` entries) never dials it as a direct candidate. `r2r` says the
/// relay forwards between two of its own allocations (relay to relay).
pub(super) fn relay_candidate(path: &filament_transport::relay::path::RelayPath) -> String {
    json!({
        "type": "relay",
        "addr": path.relayed().to_string(),
        "via": path.route_label(),
        "r2r": path.server.name.relays_to_itself(),
    })
    .to_string()
}

/// The peer's relay candidate from its offer, if it names one of our relay
/// labels.
pub(super) fn peer_relay_cand(cands: &[String]) -> Option<filament_transport::relay::leg::PeerRelayCand> {
    cands.iter().find_map(|c| {
        let v: Value = serde_json::from_str(c).ok()?;
        if v["type"] != "relay" {
            return None;
        }
        Some(filament_transport::relay::leg::PeerRelayCand {
            addr: v["addr"].as_str()?.parse().ok()?,
            label: filament_transport::relay::servers::parse_route_label(v["via"].as_str()?)?,
            to_relay: v["r2r"].as_bool().unwrap_or(false),
        })
    })
}

/// The IPs a peer's plain socket may reach our relayed address from: its
/// offer's host candidates, server-reflexive and server-asserted addresses.
/// Our allocation permits them (the half-relay shape). Wire data, but a
/// permission only lets that IP's packets reach a QUIC endpoint that still
/// authenticates them.
fn peer_ips(cands: &[String], srflx: Option<&str>, server_public: Option<&str>) -> Vec<std::net::IpAddr> {
    cands
        .iter()
        .map(String::as_str)
        .chain(srflx)
        .chain(server_public)
        .filter_map(|a| a.parse::<std::net::SocketAddr>().ok())
        .map(|a| a.ip())
        .collect()
}

/// Everything `gather_and_offer` needs, owned, so it runs off the loop.
struct GatherJob {
    context: filament_transport::TransportContext,
    server: String,
    sio: filament_signal::Client,
    log: Arc<dyn LogSink>,
    pid: String,
    name: String,
    attempt: net::AttemptId,
    port: u16,
    /// A same-machine peer's candidates, already known: nothing to gather.
    local_cands: Option<Vec<String>>,
    channel: String,
    probe: bool,
    cancel: Arc<AtomicBool>,
    done: Arc<std::sync::Mutex<Vec<DirectGathered>>>,
    wake: mpsc::UnboundedSender<Ev>,
    /// The relay leg: the process's allocation pool, when this attempt may relay.
    /// Its allocation, if ready, rides the first offer; otherwise a re-emit
    /// carries it once it is (trickle). The offer never waits for it.
    relay_pool: Option<filament_transport::relay::pool::RelayPool>,
    /// rung-2: the STUN URLs from the cached `/api/config`, when there is
    /// one (STUN servers do not expire, unlike TURN credentials), so a punch
    /// socket's STUN needs no config fetch first.
    stun_urls: Option<Vec<String>>,
    /// This attempt's nonce (`DirectPending::offer_nonce`), carried in its offer.
    nonce: String,
    /// Rung (d) over QUIC: offer only the relay candidate
    /// (`DirectPending::relay_only`).
    relay_only: bool,
}

/// How long the offer waits for the punch socket's STUN answer once the
/// candidates are gathered: one STUN round trip on a slow path. Past it the
/// offer goes without a srflx (no hole-punch this attempt) rather than hold
/// up a direct dial, whose cold send must not get slower for hole-punching
/// being on (relay-quic-gates T4). The STUN runs beside the gathering, so on
/// a normal path it has answered before the candidates are in.
const SRFLX_AFTER_CANDIDATES: Duration = Duration::from_millis(200);

/// Gather a direct attempt's candidates, report them to the loop, then send
/// the transport-offer and its re-emits. Runs on its own task: gathering
/// awaits HTTP and STUN, which must never hold the daemon event loop
/// (`Conn::start_direct_inner`).
async fn gather_and_offer(job: GatherJob) {
    let GatherJob {
        context,
        server,
        sio,
        log,
        pid,
        name,
        attempt,
        port,
        local_cands,
        channel,
        probe,
        cancel,
        done,
        wake,
        relay_pool,
        stun_urls,
        nonce,
        relay_only,
    } = job;
    // #1 (parallelism): gather the host/public candidates (incl. the
    // /api/whoami HTTP) and the rung-2 STUN srflx CONCURRENTLY. Both are
    // independent network round-trips that must finish before the
    // transport-offer can go out, and the initiator's "establishing" phase
    // waits on exactly that offer, so overlapping them shaves a round-trip off
    // every cold connect.
    //
    // rung-2 (hole-punching, on by default): bind a SECOND raw socket and
    // STUN it so we can advertise a server-reflexive candidate. This socket
    // is kept RAW (not handed to quinn), its NAT mapping is the one we'll
    // punch + run QUIC on, in the race beside rung-1's candidates. STUN
    // failure, or an answer later than `SRFLX_AFTER_CANDIDATES` past the
    // candidates, is graceful: no srflx is advertised and rung-2 simply
    // won't fire for this peer.
    //
    // #237: gather_candidates is the ONE computation of both the candidate
    // set and the server-asserted address adopted into it (Some exactly
    // when a server-chosen address was pushed and no peer had observed us
    // yet). The offer carries that value to the peer so the PEER's race can
    // dial it and, if it never answers, name it at ITS fallback decision.
    // No second copy of the rule exists to desynchronize.
    let (cands, server_public, srflx) = match local_cands {
        Some(cands) => (cands, None, None),
        // Rung (d) over QUIC: no direct candidate, server-asserted address or
        // srflx; the relay candidate below is the whole offer.
        None if relay_only => (Vec::new(), None, None),
        None => {
            let srflx_fut = async {
                #[cfg(feature = "sim")]
                if context.direct_backend().is_some() {
                    return None;
                }
                if holepunch::holepunch_enabled() {
                    gather_srflx(&context, &server, stun_urls).await
                } else {
                    None
                }
            };
            let gather = direct::gather_candidates(&context, &server, port);
            tokio::pin!(srflx_fut, gather);
            let mut srflx = None;
            let (cands, server_public) = tokio::select! {
                g = &mut gather => {
                    srflx = tokio::time::timeout(SRFLX_AFTER_CANDIDATES, &mut srflx_fut).await.ok().flatten();
                    g
                }
                got = &mut srflx_fut => {
                    srflx = got;
                    (&mut gather).await
                }
            };
            (cands, server_public, srflx)
        }
    };
    // The relay leg: the allocation rides this offer only if it is ready now.
    let mut cands = cands;
    let mut relay_offered = false;
    if let Some(path) = relay_pool.as_ref().and_then(|p| p.current()) {
        cands.push(relay_candidate(&path));
        relay_offered = true;
    }
    let (punch_sock, my_srflx) = match srflx {
        Some((sock, srflx)) => (Some(sock), Some(srflx)),
        None => (None, None),
    };
    // Report BEFORE the offer goes out: the peer answers our offer with its
    // own, and the loop must already hold the rung-2 socket and the restarted
    // budget when that answer is raced.
    done.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(DirectGathered { pid: pid.clone(), attempt, punch_sock, my_srflx });
    let _ = wake.send(Ev::BuildWake);
    if cancel.load(Ordering::Relaxed) {
        return;
    }
    // transport-offer rides the signaling relay (same channel as ICE
    // signals) in plaintext: the server CAN read it, including every
    // interface address it lists. It cannot forge one: a tampered offer
    // fails the MAC after connect.
    let mut offer = direct::protocol::offer(cands);
    // The candidates' port is this device's fixed direct port: a firewall
    // rule the peer's relay fallback names holds across restarts.
    if direct::listener::port_fixed(&context, port) {
        offer["port_fixed"] = json!(true);
    }
    // This attempt's nonce: the race's tags bind it and the peer's, so a
    // connection from another attempt of either end never authenticates.
    if !nonce.is_empty() {
        offer["nonce"] = json!(nonce);
    }
    // The meeting place this dial is for. A daemon that has since FORGOTTEN
    // the secret behind it can then answer "not recognized" at once instead
    // of buffering an offer it can never match (recv_cmd, forgotten_channels).
    offer["ch"] = json!(channel);
    if let Some(s) = my_srflx {
        offer["srflx"] = json!(s.to_string());
    }
    // #237: the candidate this offer adopts on the server's say-so alone.
    // The peer dials it; if it never answers, the peer's fallback can name
    // exactly this address instead of claiming a cause it never dialed.
    if let Some(s) = server_public {
        // Test-only (gate C-negative/mismatch): advertise a server_public
        // label that is NOT the dialed candidate, modelling a peer (or
        // adversarially-mislabeled offer) whose claimed address is not in
        // its addrs. The peer that dials THIS offer's addrs must NOT name
        // this label on fallback - it never dialed 8.8.8.8:53.
        let tag = if std::env::var("TUNLION_DIRECT_SERVER_PUBLIC_MISMATCH")
            .map(|v| v == "1")
            .unwrap_or(false)
        {
            "8.8.8.8:53".to_string()
        } else {
            s
        };
        offer["server_public"] = json!(tag);
    }
    // P5 (GAP-6): tag a probe offer so the PEER races it as an upgrade probe
    // too, its winning side then posts Ev::DirectUpgradeReady (verify-before-
    // upgrade) instead of clobbering ITS serving relay link. Both ends must
    // treat the new direct path as a standby until verified, or one end would
    // tear down its relay link unilaterally.
    if probe {
        offer["probe"] = json!(true);
    }
    // Rung (d) over QUIC: the peer races only the relay too.
    if relay_only {
        offer["relay_only"] = json!(true);
    }
    let _ = sio
        .emit("signal", json!({ "to": pid, "data": offer.clone() }))
        .await;
    // TRACE, direct-offer / signaling detail.
    log.trace(&format!(
        "tunlion: {} sent to {name} ({pid}), port {} srflx {}",
        if probe { "UPGRADE-PROBE-OFFER" } else { "DIRECT-OFFER" },
        port,
        my_srflx.map(|s| s.to_string()).unwrap_or_else(|| "-".into())
    ));
    // Re-send the offer periodically. The L2 initiator (nc/ssh) subscribes
    // to the channel AFTER us, so on a late join it can miss BOTH our single
    // fire-once offer AND its own KnownPeer for us (presence delivery is racy),
    // the cross-machine stall. Re-emitting lets it catch a later offer and
    // dial our (reachable) candidates; the initiator only races the FIRST
    // offer it gets, so the extra emits are harmless once linked.
    //
    // Trickle: while our allocation is not in the offer, an allocation that
    // becomes ready re-emits it at once instead of at the next tick, because
    // the peer's race is already running and its relay leg waits for it.
    const RE_EMIT: Duration = Duration::from_millis(1200);
    for _ in 0..6 {
        let ready = match relay_pool.as_ref().filter(|_| !relay_offered) {
            Some(pool) => pool.ready_within(RE_EMIT).await,
            None => {
                tokio::time::sleep(RE_EMIT).await;
                None
            }
        };
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if let Some(path) = ready {
            if let Some(addrs) = offer["addrs"].as_array_mut() {
                addrs.push(json!(relay_candidate(&path)));
                relay_offered = true;
            }
        }
        let _ = sio
            .emit("signal", json!({ "to": pid, "data": offer.clone() }))
            .await;
    }
}

/// rung-2: bind a raw punch socket and discover its srflx via STUN against
/// the ICE config's STUN server. Returns (raw socket, srflx) or None.
async fn gather_srflx(
    context: &filament_transport::TransportContext,
    server: &str,
    cached: Option<Vec<String>>,
) -> Option<(std::net::UdpSocket, std::net::SocketAddr)> {
    let stun_urls: Vec<String> = match cached {
        Some(urls) => urls,
        None => net::fetch_config(context, server)
            .await
            .ok()?
            .ice_servers
            .iter()
            .flat_map(|s| s.urls.iter().cloned())
            .collect(),
    };
    // #3 (parallelism): race ALL configured STUN servers so a slow/dead one
    // never stalls gathering (the offer the initiator waits on).
    let stun_addrs = holepunch::stun_server_addrs(&stun_urls);
    if stun_addrs.is_empty() {
        return None;
    }
    let sock = holepunch::bind_punch_socket().ok()?;
    // STUN is blocking UDP I/O, run it off the reactor.
    crate::sim_rt::run_blocking(move || {
        holepunch::stun_srflx_any(&sock, &stun_addrs).map(|srflx| (sock, srflx))
    })
    .await
    .ok()?
    .ok()
}

/// Result of a side-effect-free readiness validation. `Duplicate` means the
/// exact same live or held transport is already owned, so the caller must not
/// close it or mutate state. `Reject` requires closing only the incoming
/// transport.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum DirectReadyCheck {
    Accept {
        source: net::SourceId,
        attempt: net::AttemptId,
    },
    Duplicate,
    Reject,
}

/// Result of a direct readiness adoption. Callers MUST skip all follow-up on
/// Duplicate/Rejected (no identity bind or readiness re-drive).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DirectAdoption {
    Adopted {
        attempt: net::AttemptId,
    },
    Duplicate,
    Rejected,
}

/// One retired attempt until its terminal-drain barrier is handled.
pub struct RetiredAttempt {
    pub pid: String,
    pub at: Instant,
    /// Set by the drain task only once the attempt's readiness producer is
    /// terminal (its handle returned, by completion or after abort), or at
    /// retirement when there is no async producer. Only a drained tombstone
    /// may be reaped by age; see [`RETIRED_TOMBSTONE_TTL`].
    pub drained: Arc<AtomicBool>,
}

impl RetiredAttempt {
    /// A tombstone whose producer is not yet known terminal.
    pub fn new(pid: impl Into<String>) -> Self {
        Self { pid: pid.into(), at: Instant::now(), drained: Arc::new(AtomicBool::new(false)) }
    }

    /// May the capacity backstop reap this tombstone at `now`? Only when its
    /// producer is terminal AND the drain barrier had the TTL to arrive.
    pub(super) fn reapable(&self, now: Instant) -> bool {
        self.drained.load(Ordering::Acquire)
            && now.duration_since(self.at) >= RETIRED_TOMBSTONE_TTL
    }
}

/// The TCP-localhost transport for two processes of ONE install (c6100a6d) is
/// unfinished, so it stays off. Its offer advertised a listener that nothing
/// ever `accept`s, and the offer's receiver returned before trying it because a
/// local pending carries no QUIC endpoint (`on_transport_offer` takes one or
/// returns). Every same-install promotion therefore dropped its working WebRTC
/// link, waited out DIRECT_BUDGET with nothing dialled, and re-established
/// WebRTC: measured in CI, a 5 MiB code transfer between two processes sharing
/// a config dir took 31 s, 8 runs of 8, each with DIRECT-FALLBACK on both ends.
/// Those peers now take the same authenticated QUIC race as any other pair
/// (their session ids differ, so role election holds). It is also unencrypted
/// and unauthenticated, which a finished version would have to answer first.
const LOCAL_TCP_TRANSPORT: bool = false;


/// Does a live link already serving `pid` make another direct attempt for this
/// intent a duplicate? A Normal dial always yields to a live link; a Fleet
/// dial yields only to a live DIRECT link (a WebRTC fallback still needs the
/// fleet direct path); a Probe or Promote deliberately dials alongside one.
fn live_link_blocks_direct(intent: DirectIntent, live: bool, direct: bool) -> bool {
    live
        && match intent {
            DirectIntent::Normal => true,
            DirectIntent::Fleet => direct,
            DirectIntent::Probe | DirectIntent::Promote => false,
        }
}

impl Conn {
    /// Hold a WebRTC offer or candidate that cannot be answered yet because our
    /// direct attempt for that sid is still pending (`prepare_build` refuses
    /// any build during a pending, and there is neither a link nor a build to
    /// stage into). The fallback responder's build takes the hold
    /// (`take_held`), so the offer is answered the moment the direct path
    /// loses; a direct win discards it. Returns true when the signal was
    /// consumed (held, or dropped by the bound), false when the caller should
    /// apply it as before.
    pub fn hold_for_direct(&mut self, envelope: &Value) -> bool {
        if !is_candidate_sdp_signal(envelope) {
            return false;
        }
        let Some(pid) = envelope["from"].as_str() else {
            return false;
        };
        if !self.direct_pending.contains_key(pid)
            || self.links.contains_key(pid)
            || self.build_pending(pid)
        {
            return false;
        }
        if self
            .direct
            .held_signals
            .get(pid)
            .is_some_and(|h| supersedes_held(h, &envelope["data"]))
        {
            self.discard_held(pid, "a newer connection attempt arrived");
        }
        if !self.direct.held_signals.contains_key(pid) {
            if self.direct.held_signals.len() >= MAX_HELD_PEERS {
                self.direct.held_signals.retain(|_, h| h.since.elapsed() < held_signal_ttl());
            }
            if self.direct.held_signals.len() >= MAX_HELD_PEERS {
                return false;
            }
            self.direct.held_signals.insert(
                pid.to_string(),
                HeldSignals {
                    since: Instant::now(),
                    pc: envelope["data"]["pc"].as_u64(),
                    has_offer: false,
                    signals: std::collections::VecDeque::new(),
                    bytes: 0,
                },
            );
        }
        let len = envelope.to_string().len();
        let offer = is_offer_data(&envelope["data"]);
        let Some(held) = self.direct.held_signals.get_mut(pid) else {
            return false;
        };
        if held.signals.len() >= MAX_BUILD_SIGNALS || held.bytes + len > MAX_BUILD_SIGNAL_BYTES {
            return true;
        }
        held.has_offer |= offer;
        held.bytes += len;
        held.signals.push_back(envelope.clone());
        if offer {
            self.log.debug(&format!(
                "tunlion: HOLD-OFFER peer={pid}: direct attempt pending, holding its WebRTC offer for the fallback responder"
            ));
        }
        true
    }

    /// Drop `pid`'s held offer, if any, saying why.
    pub(super) fn discard_held(&mut self, pid: &str, why: &str) {
        if let Some(held) = self.direct.held_signals.remove(pid) {
            self.log.debug(&format!(
                "tunlion: HOLD-DISCARD peer={pid}: {} held signal(s) dropped, {why}",
                held.signals.len()
            ));
        }
    }

    /// Drop holds whose direct pending is gone with no build or link to take
    /// them, and holds past their age.
    pub(super) fn reap_orphan_holds(&mut self) {
        let orphans: Vec<String> = self
            .direct
            .held_signals
            .iter()
            .filter(|(pid, h)| {
                h.since.elapsed() >= held_signal_ttl()
                    || (!self.direct_pending.contains_key(pid.as_str())
                        && !self.build_pending(pid.as_str()))
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in orphans {
            self.discard_held(&pid, "its direct attempt ended with no build to answer it");
        }
    }

    /// Take `pid`'s held signals for the build being prepared, unless they aged out.
    pub(super) fn take_held(&mut self, pid: &str) -> Option<HeldSignals> {
        let held = self.direct.held_signals.remove(pid)?;
        if held.since.elapsed() >= held_signal_ttl() {
            self.log.debug(&format!(
                "tunlion: HOLD-DISCARD peer={pid}: {} held signal(s) dropped, expired",
                held.signals.len()
            ));
            return None;
        }
        Some(held)
    }

    /// True while anything connects us to `pid`: an installed link, a WebRTC
    /// build that has not installed one yet, or a direct attempt. The build
    /// runs off the loop, so right after adoption a present peer has a build
    /// and no link; state that belongs to the peer's presence rather than to
    /// one transport must survive that window.
    pub fn connecting_or_linked(&self, pid: &str) -> bool {
        self.links.contains_key(pid)
            || self.builds.builds.contains_key(pid)
            || self.builds.build_deferred.contains_key(pid)
            || self.direct_pending.contains_key(pid)
    }

    // --- rung-1 direct-QUIC path (TUNLION_DIRECT) ---------------------------
    //
    // Sequential by design: when both peers are CLIs and a pair secret is known,
    // try a direct authenticated QUIC connection FIRST and only fall back to the
    // WebRTC `establish` above if no authenticated connection lands within the
    // budget. The whole thing is gated on `direct::direct_enabled()`, so with the
    // flag OFF none of this runs and the WebRTC path is byte-for-byte unchanged.

    /// Remove a pending only when it is the expected attempt, transferring its
    /// already-terminal producer handle to an await-only cleanup. Used when the
    /// transport becomes the standby/link, so no tombstone is installed.
    pub(super) fn take_pending_for_adoption(
        &mut self,
        pid: &str,
        expected: net::AttemptId,
    ) -> Option<DirectPending> {
        if self
            .direct_pending
            .get(pid)
            .is_some_and(|pending| pending.attempt != expected)
        {
            return None;
        }
        let mut pending = self.direct_pending.remove(pid)?;
        pending.cancel.store(true, Ordering::Relaxed);
        if let Some(handle) = pending.race_task.take() {
            tokio::spawn(async move {
                let _ = handle.await;
            });
        }
        Some(pending)
    }

    /// Reap tombstones whose producer is terminal and whose drain barrier has
    /// had [`RETIRED_TOMBSTONE_TTL`] to arrive. An undrained tombstone is kept
    /// however old: its producer may still emit a ready.
    pub(super) fn reap_drained_tombstones(&mut self, now: Instant) {
        self.direct.retired_attempts.retain(|_, retired| !retired.reapable(now));
    }

    /// Retire an attempt and enqueue its terminal-drain barrier only after the
    /// finite readiness producer is terminal.
    pub(super) fn retire_attempt(
        &mut self,
        pid: &str,
        attempt: net::AttemptId,
        task: Option<tokio::task::JoinHandle<()>>,
    ) {
        if self.direct.retired_attempts.contains_key(&attempt) {
            return;
        }
        // Its claim on the direct listener goes now, not when its race ends:
        // a successor to the same peer registers an identical claim, and two
        // identical claims match nothing (`listener::pick`).
        if let Some(claim) = self.direct.claims.remove(&attempt) {
            claim.handle.withdraw();
        }
        let retired = RetiredAttempt::new(pid);
        let drained = retired.drained.clone();
        self.direct.retired_attempts.insert(attempt, retired);
        match task {
            Some(handle) => {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    // Normal return, early return, panic/JoinError: all terminal
                    // before the barrier is enqueued. A producer that never
                    // returns is aborted after the budget so one hung build
                    // cannot fill the tombstone cap and refuse every later
                    // direct attempt.
                    let mut handle = handle;
                    if tokio::time::timeout(RETIRED_DRAIN_BUDGET, &mut handle)
                        .await
                        .is_err()
                    {
                        handle.abort();
                        let _ = handle.await;
                    }
                    // Only now is the producer terminal: the tombstone may be
                    // reaped by age if this barrier is lost.
                    drained.store(true, Ordering::Release);
                    let _ = tx.send(Ev::AttemptDrained(attempt));
                });
            }
            None => {
                // A promotion-held readiness producer is synchronous; no async
                // producer can emit after this loop turn.
                drained.store(true, Ordering::Release);
                let _ = self.tx.send(Ev::AttemptDrained(attempt));
            }
        }
    }

    /// Remove a pending direct attempt and stop its offer re-emitter. Every
    /// abandonment path (hint, adoption, expiry) goes through here so the task
    /// cannot keep advertising a dial that no longer exists.
    pub(super) fn take_direct_pending(&mut self, pid: &str) -> Option<DirectPending> {
        let mut pending = self.direct_pending.remove(pid)?;
        pending.cancel.store(true, Ordering::Relaxed);
        self.retire_attempt(pid, pending.attempt, pending.race_task.take());
        self.answer_upgrade_handoff(pid, false);
        Some(pending)
    }

    /// Exact-attempt retirement: a newer pending for the same pid is untouched.
    fn take_direct_pending_if(
        &mut self,
        pid: &str,
        expected: net::AttemptId,
    ) -> Option<DirectPending> {
        if self
            .direct_pending
            .get(pid)
            .is_some_and(|pending| pending.attempt != expected)
        {
            return None;
        }
        self.take_direct_pending(pid)
    }

    /// Side-effect-free final authorization check for one direct attempt.
    ///
    /// Unknown provenance fails closed. A device binding must not be revoked and
    /// only needs current-store membership when the pid itself was revoked (a
    /// newer same-pid re-pair). An ephemeral or fleet attempt is never treated
    /// as a device binding; while its pid is revoked, neither has an explicit
    /// reauthorization context in this state, so both stay rejected.
    fn direct_attempt_authorized(
        &self,
        pid: &str,
        attempt: net::AttemptId,
        auth: Option<&DirectAuth>,
    ) -> bool {
        if self.direct.retired_attempts.contains_key(&attempt) {
            return false;
        }
        let Some(auth) = auth else {
            return false;
        };
        match auth.domain {
            DirectAuthDomain::Device => {
                let Some((_, secret)) = auth.device_binding.as_ref() else {
                    return false;
                };
                if self.builds.revoked_bindings.contains(secret) {
                    return false;
                }
                if let Some(revoked) = self.builds.revoked_peers.get(pid) {
                    if auth.generation <= revoked.generation {
                        return false;
                    }
                    if !self.store_holds_binding(secret) {
                        return false;
                    }
                }
                true
            }
            DirectAuthDomain::Ephemeral | DirectAuthDomain::Fleet => {
                !self.builds.revoked_peers.contains_key(pid)
            }
            DirectAuthDomain::Lan => {
                let Some((name, secret)) = auth.device_binding.as_ref() else {
                    return false;
                };
                if self.builds.revoked_bindings.contains(secret) {
                    return false;
                }
                if let Some(revoked) = self.builds.revoked_peers.get(pid) {
                    if auth.generation <= revoked.generation {
                        return false;
                    }
                }
                let devices = self.store_devices();
                let remembered = devices
                    .iter()
                    .any(|(held_name, _)| held_name.eq_ignore_ascii_case(name));
                if remembered {
                    devices.iter().any(|(held_name, held_secret)| {
                        held_name.eq_ignore_ascii_case(name) && held_secret == secret
                    })
                } else {
                    // First-time LAN pairing: no store entry exists yet. The
                    // exact reservation secret is still checked against
                    // revoked_bindings above.
                    true
                }
            }
        }
    }

    /// Shared, side-effect-free readiness gate. Source and attempt identities
    /// come from the transport, while authorization comes only from stored
    /// state passed by the caller. Duplicate means the exact same held or live
    /// Arc is already owned and is harmless; Reject closes only the incoming.
    pub(super) fn check_direct_ready(
        &self,
        pid: &str,
        t: &Arc<dyn Transport>,
        expected_attempt: net::AttemptId,
        auth: Option<&DirectAuth>,
        held: Option<&Arc<dyn Transport>>,
    ) -> DirectReadyCheck {
        let Some(source) = t.source_id() else {
            return DirectReadyCheck::Reject;
        };
        let Some(attempt) = t.attempt_id() else {
            return DirectReadyCheck::Reject;
        };
        if attempt != expected_attempt {
            return DirectReadyCheck::Reject;
        }
        if held.is_some_and(|held| Arc::ptr_eq(held, t)) {
            return DirectReadyCheck::Duplicate;
        }
        if held.is_some() {
            return DirectReadyCheck::Reject;
        }
        if let Some(link) = self.links.get(pid) {
            if link.attempt == Some(attempt) {
                if link
                    .transport
                    .as_ref()
                    .is_some_and(|live| Arc::ptr_eq(live, t))
                {
                    return DirectReadyCheck::Duplicate;
                }
                return DirectReadyCheck::Reject;
            }
        }
        if !self.direct_attempt_authorized(pid, attempt, auth) {
            return DirectReadyCheck::Reject;
        }
        DirectReadyCheck::Accept { source, attempt }
    }

    /// A newer device attempt survives an old-link forget only when the current
    /// store proves the new binding and the attempt is newer than that link.
    pub(super) fn direct_auth_survives_forget(&self, pid: &str, auth: &DirectAuth) -> bool {
        if auth.domain != DirectAuthDomain::Device {
            return false;
        }
        let Some((_, secret)) = auth.device_binding.as_ref() else {
            return false;
        };
        if self.builds.revoked_bindings.contains(secret) || !self.store_holds_binding(secret) {
            return false;
        }
        let old_generation = self.links.get(pid).map(|link| link.generation).unwrap_or(0);
        auth.generation > old_generation
    }

    /// A newer current-store device binding may supersede a LIVE direct primary
    /// only when that primary's own binding is no longer current (the store
    /// dropped it, or revocation still marks it). Everything else keeps the
    /// no-hybrid rejection in `adopt_direct`: a different attempt must never
    /// leave the old transport installed under the new epoch.
    fn direct_supersedes_live_primary(
        &self,
        pid: &str,
        auth: Option<&DirectAuth>,
        existing: &Link,
    ) -> bool {
        let Some(auth) = auth else { return false; };
        if !self.direct_auth_survives_forget(pid, auth) {
            return false;
        }
        let Some((_, old_secret)) = existing.expected_secret.as_ref() else {
            return false;
        };
        self.builds.revoked_bindings.contains(old_secret) || !self.store_holds_binding(old_secret)
    }

    /// Retire exactly one attempt and only the promotion, probe, or source
    /// entries that carry that same immutable attempt. Anything with different
    /// or unknown provenance is left alone and is re-checked at readiness.
    pub(super) fn retire_direct_ownership(&mut self, pid: &str, attempt: net::AttemptId) {
        let _ = self.take_direct_pending_if(pid, attempt);
        if self
            .promote.entries
            .get(pid)
            .is_some_and(|promotion| promotion.attempt == Some(attempt))
        {
            if let Some(st) = self.promote.entries.remove(pid) {
                if let Some(answer) = st.answer {
                    let _ = answer.send(None);
                }
                if let Some((transport, _)) = st.standby {
                    transport.force_close();
                }
            }
        }
        if self
            .resil
            .upgrade_probe
            .get(pid)
            .is_some_and(|probe| probe.token == Some(attempt))
        {
            if let Some(probe) = self.resil.upgrade_probe.remove(pid) {
                if let Some(transport) = probe.standby {
                    transport.force_close();
                }
            }
        }
        self.sources.pending_sources
            .retain(|_, pending| !(pending.pid == pid && pending.attempt == Some(attempt)));
    }

    /// Whether a peer explicitly told us it has no direct-QUIC transport.
    ///
    /// The browser's PeerLink sends `{type:"transport-hint", direct:false}` as
    /// its FIRST signal, before any SDP. The direct-first ladder is correct for
    /// CLI peers, but a browser can never answer a QUIC `transport-offer`, so
    /// arming the ladder against one only makes it sit out DIRECT_BUDGET (plus
    /// the fallback tick) before WebRTC is even offered. That wait is exactly
    /// the web client's "connecting" stall. Treat an explicit `false` as a hard
    /// skip; absent (all CLI peers, and old browsers) keeps direct-first.
    pub(crate) fn direct_disabled_by_peer(v: &Value) -> bool {
        v.get("direct").and_then(Value::as_bool) == Some(false)
    }

    /// Record a peer's self-declared transport capabilities and cancel any
    /// direct attempt already armed against it. Returns true when the hint was
    /// understood (`direct:false`).
    ///
    /// This is deliberately separate from the establish effect (`accept_
    /// transport_hint`) so the state change is synchronous: the very next
    /// `start_direct` for this peer is a no-op, even if a periodic KnownPeer /
    /// warm-hold tick interleaves before the new WebRTC link is built.
    pub(crate) fn note_transport_hint(&mut self, pid: &str, data: &Value) -> bool {
        if !Self::direct_disabled_by_peer(data) {
            return false;
        }
        let cancelled = self.take_direct_pending(pid).is_some();
        // ONLY the transport fact is recorded, and `accept_transport_hint`
        // installs it after the establish below (an establish calls drop_link,
        // which clears per-link facts). A hint is unauthenticated and arrives
        // before pair-proof/PAKE; its uid/name must never enter the roster,
        // where the rest of the loop treats them as presence identity.
        if cancelled {
            self.log.debug(&format!(
                "tunlion: {pid} is WebRTC-only, cancelled the direct-QUIC wait"
            ));
        } else {
            self.log.debug(&format!(
                "tunlion: {pid} announced direct:false, skipping the direct-QUIC ladder"
            ));
        }
        true
    }

    /// Apply a peer's transport hint and immediately establish the WebRTC link
    /// when it says direct is unavailable. Called from the signaling loop before
    /// any SDP is handled, so the offer/answer starts at once instead of after
    /// the direct budget expires.
    pub async fn accept_transport_hint(&mut self, pid: &str, data: &Value) -> bool {
        // The hint cancels a direct attempt that was armed because we KNOW this
        // device (the pair (name, secret) lives only in that pending while no
        // Link exists). Read it BEFORE the cancel, so the WebRTC link built
        // below can inherit the binding. Without this the link is born
        // `expected_secret: None`: its ChannelReady cannot prove it is the
        // target we asked for, so it never becomes active, and the sender waits
        // out its whole establishment window as "no peer connected" while the
        // data channel is up and authenticated (gate 16, phase 2). This is the
        // same carry-forward `expired_direct`'s fallback caller does by hand.
        let carried = self.direct_pending.get(pid).map(|p| p.secret.clone());
        if let Some((name, secret)) = &carried {
            self.note_binding(pid, (name.clone(), secret.clone()));
        }
        // The hint must be visible to the build's prepare step even though the
        // build starts before the old post-await bookkeeping would run.
        self.direct.webrtc_only.insert(pid.to_string());
        if data["cooldown"].as_bool() == Some(true) {
            self.direct.cooldown_hinted.insert(pid.to_string());
        } else {
            self.direct.cooldown_hinted.remove(pid);
        }
        if !self.note_transport_hint(pid, data) {
            return false;
        }
        if self.links.contains_key(pid) || self.links.len() >= MAX_LINKS {
            self.carry_pending_secret(pid, carried);
            self.direct.webrtc_only.insert(pid.to_string());
            return true;
        }
        let mut info = self
            .roster
            .get(pid)
            .cloned()
            .unwrap_or_else(|| json!({ "id": pid }));
        // Use the hinted uid for the symmetric polite/impolite election only.
        // It is not written to the roster; the real name/uid arrive with the
        // authenticated presence/pair-proof events.
        if info.get("uid").is_none() {
            if let Some(uid) = data["uid"].as_str().filter(|s| !s.is_empty()) {
                if net::ensure_ascii_uid(uid).is_ok() {
                    info["uid"] = json!(uid);
                }
            }
        }
        if let Err(e) = self.establish_as(info, None).await {
            self.log
                .debug(&format!("tunlion: WebRTC establish after transport hint failed for {pid}: {e}"));
        }
        // The build applies the carried binding and the webrtc_only mark; the
        // post-await carry is only for a link that already exists.
        self.carry_pending_secret(pid, carried);
        true
    }

    /// Put the secret of a just-cancelled direct attempt back on the peer's
    /// link, if that link does not already have one. A rebuild must never lose
    /// the only binding to the device we asked for: `expected_secret` is what
    /// lets the link's ChannelReady prove it is the target, and what keys the
    /// post-channel pair-proof. `get_or_insert` keeps a binding already carried
    /// from a previous link authoritative.
    fn carry_pending_secret(&mut self, pid: &str, carried: Option<(String, String)>) {
        let Some(secret) = carried else { return };
        if let Some(link) = self.link_mut(pid) {
            link.expected_secret.get_or_insert(secret);
        }
    }

    /// Begin a direct attempt against `pid`: bind a quinn endpoint, advertise our
    /// candidates via a relayed `transport-offer`, and stash the pending state.
    /// No Link is created yet, it is born (with `peer: None`, pre-trusted) only
    /// when an authenticated connection wins (Ev::DirectReady). Idempotent per
    /// peer (a second call while pending is a no-op). The peer's own
    /// transport-offer (Ev::TransportOffer) drives the race.
    pub async fn start_direct(&mut self, pid: &str, secret: &str) {
        self.direct_by_pairing(pid, secret, super::BuildRole::Start).await
    }

    /// [`Conn::start_direct`] answering the peer's direct dial (its
    /// transport-offer): never paced (`Conn::may_build`, [`super::BuildRole`]).
    pub async fn answer_direct(&mut self, pid: &str, secret: &str) {
        self.direct_by_pairing(pid, secret, super::BuildRole::Answer).await
    }

    async fn direct_by_pairing(&mut self, pid: &str, secret: &str, role: super::BuildRole) {
        // The dial is keyed by the pair secret; the record that holds it
        // gives the label the handshake and the link show.
        let Some(name) = self.label_for_secret(secret) else {
            self.log.debug(&format!("direct: no record holds the pair secret for {pid}; not dialed"));
            return;
        };
        self.start_direct_inner(pid, &name, secret, DirectIntent::Normal, role)
            .await
    }

    /// Dial again the device a link was bound to: the binding it was born with
    /// (`Link::expected_secret`), which is a pairing's (label, pair secret) or,
    /// for a same-owner sibling met on the fleet channel, the fleet label and
    /// the fleet rendezvous secret. No record holds the second, so it goes the
    /// fleet way; every re-dial of a held binding (heartbeat Down, a wedged
    /// link's rebuild, a ladder rung) asks this, so a sibling's direct path
    /// comes back the way it was made.
    pub(super) async fn redial_direct(&mut self, pid: &str, binding: &(String, String)) {
        if is_fleet_binding(&binding.0) {
            self.start_direct_fleet(pid, &binding.1).await;
        } else {
            self.start_direct(pid, &binding.1).await;
        }
    }

    /// The name a dial of the held `binding` goes by. A fleet binding is
    /// dialled under the fleet label: no record holds the fleet rendezvous
    /// secret, so looking it up among the pairings finds nothing. A pairing is
    /// dialled under the label of the record that holds its secret (None when
    /// no record does: the store dropped it). Every dial of a held binding asks
    /// this, with the whole binding, never the secret alone.
    pub(super) fn dial_name_for_binding(&self, binding: &(String, String)) -> Option<String> {
        if is_fleet_binding(&binding.0) {
            Some(FLEET_LINK_NAME.to_string())
        } else {
            self.label_for_secret(&binding.1)
        }
    }

    /// The label of the record that holds pair secret `secret`: from the
    /// event's store view when one is set, else the host. Display only.
    pub(crate) fn label_for_secret(&self, secret: &str) -> Option<String> {
        self.store_devices().into_iter().find(|(_, s)| s == secret).map(|(n, _)| n)
    }

    /// Dial a same-owner device met on the fleet channel. There is no pair
    /// secret for such a peer, so the fleet rendezvous secret keys the MAC. The
    /// display name is deliberately one no petname can be, because it must never
    /// key into the capability store; `adopt_direct` leaves `verified_name`
    /// unset for fleet links regardless.
    pub async fn start_direct_fleet(&mut self, pid: &str, secret: &str) {
        self.start_direct_inner(pid, FLEET_LINK_NAME, secret, DirectIntent::Fleet, super::BuildRole::Start)
            .await
    }

    /// [`Conn::start_direct_fleet`] answering the peer's direct dial: never
    /// paced.
    pub async fn answer_direct_fleet(&mut self, pid: &str, secret: &str) {
        self.start_direct_inner(pid, FLEET_LINK_NAME, secret, DirectIntent::Fleet, super::BuildRole::Answer)
            .await
    }

    /// P5 (GAP-6): arm a relay->direct UPGRADE probe, a direct dial run
    /// ALONGSIDE the live relay link. Bypasses the `relay_committed` /
    /// already-linked early-returns of `start_direct` (the whole POINT is to dial
    /// direct while a relay link serves), and marks the `DirectPending` as a
    /// probe so the winner posts `Ev::DirectUpgradeReady` (verify-before-upgrade)
    /// rather than clobbering the serving relay link. A no-op if a probe is
    /// already in flight for this peer.
    ///
    /// `binding` is the one this probe dials: the link's, or the fleet dial the
    /// probe holds. Its name says how it is dialled (`dial_name_for_binding`);
    /// a fleet binding carried onto a link (a cooldown hint that cancelled a
    /// pending fleet dial, `accept_transport_hint`) is still a fleet dial.
    ///
    /// Answers what it did (`ProbeArm`); only `fire_upgrade_probe` calls it,
    /// and sets the prober's schedule from that answer.
    pub(super) async fn start_upgrade_probe(&mut self, pid: &str, binding: &(String, String)) -> ProbeArm {
        let Some(name) = self.dial_name_for_binding(binding) else {
            return ProbeArm::NoRecord;
        };
        let name = name.as_str();
        let secret = binding.1.as_str();
        // A probe must not re-arm a binding the store dropped or a pid whose
        // current authorization was revoked. The relay path stays serving.
        if self.intent_blocked(pid, Some(&(name.to_string(), secret.to_string()))) {
            self.resil.upgrade_probe.remove(pid);
            return ProbeArm::Blocked;
        }
        // A probe already in flight (its own DirectPending), don't double-dial.
        if self.direct_pending.contains_key(pid) {
            return ProbeArm::InFlight;
        }
        // A standby is already connected and being verified: its pending was
        // consumed when it won, so the check above cannot see it. The peer's
        // transport-offer for that same race keeps arriving (it is re-emitted
        // for a while), and arming a fresh probe from it retired the attempt
        // whose standby was mid-verify, on both ends, every half second: no
        // standby ever held its window (#892 gate F4).
        if self
            .resil
            .upgrade_probe
            .get(pid)
            .is_some_and(|u| u.standby.is_some())
        {
            return ProbeArm::Verifying;
        }
        self.start_direct_inner(pid, name, secret, DirectIntent::Probe, super::BuildRole::Start)
            .await;
        // Capture the upstream attempt and authorization BEFORE any readiness can
        // arrive; the probe token is an authorization identity, never inferred
        // from a ready.
        let Some(pending) = self.direct_pending.get(pid).filter(|p| p.probe) else {
            // The dial path armed nothing (direct off for this session, the
            // peer cut, a hint that holds back every dial, ...).
            return ProbeArm::Refused;
        };
        let attempt = pending.attempt;
        let auth = pending.auth.clone();
        if let Some(probe) = self.resil.upgrade_probe.get_mut(pid) {
            probe.token = Some(attempt);
            probe.auth = Some(auth);
        }
        ProbeArm::Armed
    }

    /// Fire an upgrade probe for `pid` over `binding`, and set the prober's
    /// schedule from what the probe did: the one way a probe is started. A
    /// probe that armed nothing backs the prober off as a failed one does
    /// (`mark_probe_failed`), so a due probe is never a silent no-op that
    /// comes due again on the next pass.
    pub(super) async fn fire_upgrade_probe(&mut self, pid: &str, binding: &(String, String)) {
        let arm = self.start_upgrade_probe(pid, binding).await;
        if !arm.running() && self.resil.upgrade_probe.contains_key(pid) {
            self.log.debug(&format!(
                "tunlion: UPGRADE-PROBE for {pid} armed nothing ({arm:?}), backing off"
            ));
            self.mark_probe_failed(pid);
        }
    }

    /// Ensure we have a TCP listener for local connections.
    async fn ensure_local_listener(&mut self) -> u16 {
        if let Some(p) = self.local_port {
            return p;
        }
        let (listener, port) = crate::local::listen_local().await.unwrap();
        self.local_listener = Some(Arc::new(listener));
        self.local_port = Some(port);
        port
    }

    /// The relay leg's allocation pool for a new direct attempt: started (once) here,
    /// from the cached `/api/config` when there is one. None for a
    /// same-machine peer, under `--no-relay`, or in the simulator.
    pub(super) fn relay_pool_for(&self, is_local: bool) -> Option<filament_transport::relay::pool::RelayPool> {
        if is_local || self.host.relay_forbidden() {
            return None;
        }
        #[cfg(feature = "sim")]
        if self.transport_context.direct_backend().is_some() {
            return None;
        }
        let cached = super::builds::lock_ice(&self.builds.ice_cache)
            .cfg
            .clone()
            .map(|(_, cfg)| filament_transport::relay::servers::relay_servers(&cfg.ice_servers));
        self.direct.relay_pool.start(self.transport_context.clone(), self.server.clone(), cached);
        Some(self.direct.relay_pool.clone())
    }

    /// No intent tears down a live link here. `Promote` (after PAKE) dials
    /// alongside the serving WebRTC link and its winner becomes a standby that
    /// replaces the link only through the handoff, once both ends agree.
    /// Every other caller (known-peer appeared, warm-hold, re-dial) must leave
    /// a healthy link alone too: dropping it is what broke
    /// `warm_all_makes_first_contact_warm`, because warm-hold's whole job is to
    /// have a link already up when first contact arrives.
    pub(super) async fn start_direct_inner(
        &mut self,
        pid: &str,
        name: &str,
        secret: &str,
        intent: DirectIntent,
        role: super::BuildRole,
    ) {
        let probe = intent == DirectIntent::Probe;
        // Rung (d) over QUIC: a probe the stall ladder armed to race only the
        // relay (`UpgradeProbe::relay_only`).
        let relay_only = probe && self.resil.upgrade_probe.get(pid).is_some_and(|u| u.relay_only);
        // Gate on the per-session flag, not the bare env check: the L2/ssh
        // acceptor (`up --shell`) sets `direct_ok` true even with the env unset,
        // so it answers the initiator's transport-offer (rung-1 direct-QUIC over
        // the reachable host candidate) instead of building a colliding WebRTC
        // peer that glares with the initiator's offer.
        if !self.direct_ok {
            return;
        }
        let standing = self.peer_standing_of(pid);
        if standing.refuses() {
            self.log.debug(&format!("direct: not dialling {pid}: {standing}"));
            return;
        }
        if let super::Pace::NotBefore(at) = self.may_build(pid, role) {
            self.note_build_paced(pid, "a direct dial", at);
            return;
        }
        // Browser peers announced `direct:false` before their SDP. There is no
        // QUIC stack on the other end, so arming the ladder would buy nothing
        // and cost the whole DIRECT_BUDGET before WebRTC is offered. CLI peers
        // carry no hint and keep direct-first unchanged. A native peer in its
        // #892 flap cooldown sends the same hint tagged `cooldown: true`
        // (`send_cooldown_hint`), and its own upgrade prober later probes for
        // direct: only for such a peer is an upgrade probe let through. A
        // browser's hint, or any untagged one, holds back every dial.
        if self.direct.webrtc_only.contains(pid)
            && !(probe && self.direct.cooldown_hinted.contains(pid))
        {
            return;
        }
        // #892: direct to this device kept dying within a minute of setup.
        // While its flap cooldown runs, a Normal dial goes the way a
        // relay-committed one does (WebRTC), and the upgrade prober is armed
        // to look for direct again when the cooldown ends. A fleet dial is
        // included (the #892 Mac's daemon is a fleet sibling): fleet-hello
        // verifies on WebRTC too, through the DTLS link binding
        // (CONTRACT.md "Link channel binding"). A promotion and a probe are
        // exempt by intent.
        if matches!(intent, DirectIntent::Normal | DirectIntent::Fleet)
            && !self.resil.relay_committed.contains(pid)
        {
            if let Some(until) = self.direct_cooldown_for(pid, Some(secret)) {
                // Returns false (no commitment, direct stays first) when this
                // session cannot run the prober that is the only way back.
                // The commitment itself tells the peer (`send_cooldown_hint`
                // inside `commit_flap_cooldown`), however its link to this
                // sid was built.
                self.commit_flap_cooldown(pid, until).await;
                if intent == DirectIntent::Fleet {
                    if let Some(up) = self.resil.upgrade_probe.get_mut(pid) {
                        up.fleet_dial = Some((name.to_string(), secret.to_string()));
                    }
                }
            }
        }
        if !probe && self.resil.relay_committed.contains(pid) {
            // P1: this peer escalated to relay, never re-dial direct (it would
            // only re-freeze and race the relay link). If a link already exists
            // (the relay link that escalate_to_relay built, possibly still
            // converging), DON'T rebuild it, repeated KnownPeer/`appeared` events
            // would otherwise tear it down and re-establish mid-handshake, so it
            // never connects ("stuck while connecting"). Only (re)establish over
            // relay when there is no link at all to carry the session.
            // P5 (GAP-6): a `probe` deliberately bypasses this guard, it dials
            // direct ALONGSIDE the serving relay link (warm direct standby) and
            // never touches `links`, so it cannot disturb the relay path.
            if !self.links.contains_key(pid) {
                // The WebRTC link must carry the device binding this dial was
                // made with, as `escalate_to_relay` and `accept_transport_hint`
                // do: without it the link is born with no `expected_secret`,
                // its pair-proof cannot verify, and it stays an untrusted link
                // the upgrade prober cannot probe from (#892 gate F2). A fleet
                // dial's rendezvous secret is never a pair binding.
                if intent == DirectIntent::Normal {
                    self.note_binding(pid, (name.to_string(), secret.to_string()));
                }
                // Built from the roster entry only (`roster_info_to_build`).
                let Some(info) = self.roster_info_to_build(pid) else {
                    self.log.debug(&format!(
                        "  not rebuilding toward {pid}: its sid is not in the roster (it left)"
                    ));
                    return;
                };
                if let Err(e) = self.establish_as(info, None).await {
                    self.log.debug(&format!("  re-establish for {pid} failed: {e}"));
                }
                // The link is rebuilt for a committed pid: give it its
                // prober back (the tick dropped the entry with the old link),
                // no earlier than a running flap cooldown's end.
                let until = self.direct_cooldown_for(pid, Some(secret));
                self.rearm_committed_prober(pid, until);
            }
            return;
        }
        // A probe expects a relay link to be present (it's the one we'd upgrade
        // AWAY from); only the cold path bails when a link already exists.
        // #246: a link without a transport is NOT
        // necessarily dead. A WebRTC link that just finished `establish` has
        // exactly that shape: peer present, ICE gathering, presence
        // Connecting. Judging it dead here is what destroyed the in-flight
        // ICE agent about a second into the relay fallback, on every 5s direct
        // retry, forever. A link is dead only when BOTH nothing is serving AND
        // its peer has reached a terminal state (Failed/Closed) or is absent.
        let link_dead = self
            .links
            .get(pid)
            .map(|l| {
                let peer_live = l.peer.as_ref().map(|p| p.is_live()).unwrap_or(false);
                link_dead_for(
                    peer_live,
                    l.transport.as_ref().map(|t| !carries(t)).unwrap_or(true),
                )
            })
            .unwrap_or(false);
        if link_dead {
            // The link is already dead, so destroying it loses nothing. Its
            // PENDING is a different matter, see `supersede`.
            self.retire_link(pid, DropReason::VerdictDown);
        }
        // A stale pending must not BLOCK a fresh attempt, but REMOVING it here
        // would disarm the fallback, and the two are not the same thing.
        //
        // `expired_direct` reaps a pending in order to fire the WebRTC
        // re-establish, so a pending removed now and not replaced is a recovery
        // trigger that can never fire. `bind_endpoint` is ~24 lines below and
        // returns ~100 lines BEFORE the re-insert, so a box where bind fails
        // (which is exactly a box where the previous attempt died and left a
        // dead link, so the two conditions co-occur by construction rather than
        // by coincidence) ends with no link, no pending, and nothing armed.
        //
        // That is the same destroy-without-a-successor shape as the teardown
        // bug this file already fixed, one level up: not the link this time,
        // the recovery trigger. The rule is identical. Do not remove the
        // pending until you are certain you can replace it.
        //
        // So the decision to supersede is made WITHOUT mutating. The insert
        // below replaces the entry, and that is the first point at which we are
        // certain a replacement exists. A promotion supersedes for its own
        // reason: any pending started before PAKE completed was dialled without
        // the shared secret and cannot authenticate, so letting it block the
        // promotion is how the promotion silently never runs.
        let supersede = link_dead || intent == DirectIntent::Promote;
        if self.direct_pending.contains_key(pid) && !supersede {
            return; // already trying
        }
        // A live link is a REASON TO STOP for everyone except a deliberate
        // promotion, the one caller that intends to (eventually) replace it.
        // #246: `has_live_transport` now counts a mid-establish WebRTC peer as
        // live, so a Normal re-dial YIELDS to an establish that is still
        // making progress instead of arming a fresh direct attempt whose own
        // 5s fallback timer would then re-enter `establish` at the same cursor
        // and swap the still-establishing link. That is the livelock relocated
        // rather than removed, which is why both gates are needed. Promote
        // bypasses on purpose (it dials beside the live link it means to
        // displace, through the handoff, never by tearing it down), and Probe
        // bypasses on purpose (it dials ALONGSIDE the serving relay link and
        // never touches `links`, so it cannot disturb an establish it did not
        // create).
        let live = self.has_live_transport(pid);
        let direct = self.links.get(pid).is_some_and(|l| l.direct);
        if live_link_blocks_direct(intent, live, direct) {
            return; // already linked via a live transport
        }

        // The retirement drain is BOUNDED (MAX_RETIRED_ATTEMPTS), and a full
        // drain refuses every new direct attempt for the whole session. So the
        // check comes before a QUIC endpoint is bound, before candidates are
        // gathered (that includes an HTTP whoami), before a transport-offer is
        // emitted, and before the 6x/1.2s re-emitter is spawned. Checked last,
        // every refused attempt had already paid all of that and left a
        // re-emitter running with a cancel flag on a pending that was never
        // created: one stuck build became a session-wide outage and an
        // unstoppable burst. It comes AFTER the relay recovery and the no-op
        // returns above, which consume no drain capacity: refusing those on a
        // full drain left a relay-committed peer disconnected.
        if self.direct.retired_attempts.len() >= MAX_RETIRED_ATTEMPTS {
            // Liveness backstop for a lost drain event. Only a tombstone whose
            // producer is terminal is reaped; a live producer keeps its slot
            // and this attempt fails closed below.
            self.reap_drained_tombstones(Instant::now());
            if self.direct.retired_attempts.len() >= MAX_RETIRED_ATTEMPTS {
                self.log.debug(&format!(
                    "tunlion: direct attempt for {pid} refused: retirement drain capacity full"
                ));
                return;
            }
        }

        // Check if target is same-machine peer (local transport).
        let peer_uid = self.roster.get(pid).and_then(|info| info["uid"].as_str());
        let is_local = LOCAL_TCP_TRANSPORT && self.host.is_self_uid(&self.my_uid, peer_uid);

        let (ep, port) = if is_local {
            // For local peers, we don't need a QUIC endpoint.
            (None, 0u16)
        } else {
            match direct::bind_endpoint_with_context(&self.transport_context, secret, &self.my_uid, peer_uid) {
                Ok(v) => {
                    let port = v.port;
                    (Some(v), port)
                }
                Err(e) => {
                    // Keep the existing WebRTC link: direct_pending is not
                    // registered yet, so the fallback reaper has nothing to
                    // expire. The caller must retain a working path on failure.
                    self.log.debug(&format!(
                        "tunlion: direct disabled (endpoint bind failed: {e}); WebRTC retained"
                    ));
                    return;
                }
            }
        };
        // Candidate gathering is network I/O: the `/api/whoami` round trip on
        // a cold cache (its timeout is 3 s, and the first contact after a
        // daemon start always finds the cache cold) and, with
        // TUNLION_HOLEPUNCH, an `/api/config` fetch plus STUN. Awaited here it
        // parked the whole daemon event loop on a known-peer contact (chaos
        // finding 83681ee4ef: 1224 ms in handler/KnownPeer, a restarted daemon
        // under 20% loss). So the pending is armed NOW, because idempotency,
        // the fallback reaper, promotion and the offer buffer all key on it,
        // and the gathering, the transport-offer and its re-emits run on a
        // task (`gather_and_offer`). The task reports the rung-2 socket back
        // through `pump_builds` and sends the offer the moment gathering ends,
        // as the inline path did: no round trip is added to a connect.
        //
        // A same-machine peer needs no gathering: its one candidate is the
        // local TCP listener, bound here (a local bind, no network).
        let local_cands = if is_local {
            if self.local_port.is_none() {
                let (listener, port) = crate::local::listen_local().await.unwrap();
                self.local_listener = Some(Arc::new(listener));
                self.local_port = Some(port);
            }
            Some(vec![format!(
                "{{\"type\":\"tcp-localhost\",\"port\":{}}}",
                self.local_port.unwrap()
            )])
        } else {
            None
        };
        let cancel_emitter = Arc::new(AtomicBool::new(false));
        let attempt = net::AttemptId::next();
        // This attempt's nonce: its offer carries it, its race's tags bind it.
        let offer_nonce = fresh_offer_nonce();
        self.next_gen += 1;
        // The auth domain follows the binding being dialled: a probe of a
        // fleet sibling is a fleet dial, as its link was made.
        let fleet = intent == DirectIntent::Fleet || (intent == DirectIntent::Probe && is_fleet_binding(name));
        let auth = match intent {
            DirectIntent::Promote => DirectAuth::ephemeral(self.next_gen),
            _ if fleet => DirectAuth::fleet(self.next_gen),
            DirectIntent::Normal | DirectIntent::Probe | DirectIntent::Fleet => {
                DirectAuth::device(self.next_gen, name, secret)
            }
        };
        // Until gathering reports, the reaper deadline also covers the
        // gathering itself. `apply_direct_gathered` restarts the ladder budget
        // when the offer goes out, which is when it always started.
        let deadline = Instant::now() + DIRECT_GATHER_GRACE + direct_ladder_budget();
        // A peer offer stashed for a superseded gathering is this pid's latest
        // offer: it carries over to the attempt that replaces it.
        let carried = self.direct.direct_gathering.remove(pid).and_then(|g| g.offer);
        self.direct_pending.insert(
            pid.to_string(),
            DirectPending {
                offer_nonce: offer_nonce.clone(),
                attempt,
                auth,
                race_task: None,
                fleet,
                lan: false,
                ephemeral: intent == DirectIntent::Promote,
                secret: (name.to_string(), secret.to_string()),
                deadline,
                racing: false,
                endpoint: ep,
                // rung-2: filled by `apply_direct_gathered`.
                punch_sock: None,
                my_srflx: None,
                // #237: the peer's server-asserted candidate arrives with its transport-offer
                // (on_transport_offer fills it); at insert time no offer has
                // arrived yet. The per-address dial gate starts false and flips
                // only when the race dials exactly the claimed address.
                peer_server_public: None,
                server_public_dialed: Arc::new(AtomicBool::new(false)),
                answered: Arc::new(AtomicBool::new(false)),
                refused: Default::default(),
                probe,
                cancel: cancel_emitter.clone(),
                peer_relay: Default::default(),
                relay_only,
            },
        );
        self.direct.direct_gathering
            .insert(pid.to_string(), DirectGathering { attempt, offer: carried });
        // Nothing is torn down here, for any intent. A promotion keeps the
        // serving WebRTC link and its winner is routed to the handoff as a
        // standby (`on_transport_offer`); upgrade probes keep their relay link.
        tokio::spawn(gather_and_offer(GatherJob {
            context: self.transport_context.clone(),
            server: self.server.clone(),
            sio: self.sio.clone(),
            log: self.log.clone(),
            pid: pid.to_string(),
            name: name.to_string(),
            attempt,
            port,
            local_cands,
            channel: self.host.channel_of(secret),
            probe,
            cancel: cancel_emitter,
            done: self.direct.direct_gathered.clone(),
            wake: self.tx.clone(),
            relay_pool: self.relay_pool_for(is_local),
            nonce: offer_nonce,
            relay_only,
            stun_urls: super::builds::lock_ice(&self.builds.ice_cache)
                .cfg
                .as_ref()
                .map(|(_, cfg)| cfg.ice_servers.iter().flat_map(|s| s.urls.iter().cloned()).collect()),
        }));
    }

    /// Keep `attempt`'s claim on the direct listener withdrawable. Claims that
    /// already went (taken, or dropped with their race) are swept here.
    fn note_claim(&mut self, attempt: net::AttemptId, claim: RaceClaim) {
        self.direct.claims.retain(|_, c| c.handle.is_registered());
        self.direct.claims.insert(attempt, claim);
    }

    /// THE reading of a transport-offer that arrived on the wire from `pid`:
    /// what it says beyond its candidates (`PeerOffer`: its attempt nonce,
    /// whether its port is fixed) is recorded here, and its candidates come
    /// back for `on_transport_offer` or `buffer_offer`. Every handler that
    /// receives one reads it through this (a source guard holds it), so no
    /// caller can race the offer with the nonce left unrecorded, which made
    /// the two ends bind different tags.
    pub fn wire_offer(&mut self, pid: &str, data: &Value) -> BufferedOffer {
        const MAX_PEERS: usize = 256;
        let m = &mut self.direct.peer_offers;
        if m.len() >= MAX_PEERS && !m.contains_key(pid) {
            m.clear();
        }
        m.insert(pid.to_string(), PeerOffer::of(data));
        let cands: Vec<String> = data["addrs"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        (
            cands,
            data["srflx"].as_str().map(String::from),
            data["server_public"].as_str().map(String::from),
            data["ch"].as_str().map(String::from),
        )
    }

    /// A gathering task finished (`gather_and_offer`): hand its rung-2 socket
    /// to the pending it was started for, restart that pending's ladder
    /// budget from now (the offer is going out), and race the peer's offer if
    /// one arrived while we were gathering. A report for an attempt that was
    /// replaced or retired meanwhile changes nothing; the peer offer it held
    /// is kept for the next attempt, as an offer with no pending always is.
    pub(super) fn apply_direct_gathered(&mut self, done: DirectGathered) {
        let DirectGathered { pid, attempt, punch_sock, my_srflx } = done;
        let stashed = match self.direct.direct_gathering.get(&pid) {
            Some(g) if g.attempt == attempt => {
                self.direct.direct_gathering.remove(&pid).and_then(|g| g.offer)
            }
            _ => None,
        };
        let Some(p) = self
            .direct_pending
            .get_mut(&pid)
            .filter(|p| p.attempt == attempt)
        else {
            if let Some(offer) = stashed {
                self.buffer_offer(&pid, offer);
            }
            return;
        };
        p.punch_sock = punch_sock;
        p.my_srflx = my_srflx;
        p.deadline = Instant::now() + direct_ladder_budget();
        // Bug 2: replay a transport-offer that was buffered while we had no
        // DirectPending (the sender re-dialed after a mid-transfer death), or
        // one that arrived while this attempt was gathering.
        let offer = stashed.or_else(|| self.direct.buffered_offers.remove(&pid).map(|s| s.offer));
        if let Some((cands, srflx, server_public, _ch)) = offer {
            self.log.debug(&format!("replaying buffered transport-offer from {pid}"));
            self.on_transport_offer(&pid, cands, srflx, server_public);
        }
    }

    /// Is `pid`'s pending direct attempt still gathering its candidates (no
    /// offer of ours out yet, no rung-2 socket)?
    pub(super) fn direct_gathering_for(&self, pid: &str) -> bool {
        match (self.direct.direct_gathering.get(pid), self.direct_pending.get(pid)) {
            (Some(g), Some(p)) => g.attempt == p.attempt,
            _ => false,
        }
    }

    /// The peer advertised its candidates. If we have a matching pending attempt
    /// and haven't started the race yet, consume the endpoint and spawn the
    /// simultaneous-open + auth race; the winner posts Ev::DirectReady (or, for an
    /// upgrade probe, Ev::DirectUpgradeReady, verify-before-upgrade).
    /// `peer_server_public` comes from the peer's transport-offer (#237): the
    /// server-asserted candidate the peer adopted (which OUR race will dial).
    /// A peer whose offer states another direct link protocol
    /// (`direct::protocol`) is not raced: its refusal is held with the version
    /// sentence (`hold_direct_refusals`), as the handshake would refuse it
    /// (DIRECT-VERSION-REFUSED), and the attempt falls back at its deadline.
    pub fn on_transport_offer(
        &mut self,
        pid: &str,
        peer_cands: Vec<String>,
        peer_srflx: Option<String>,
        peer_server_public: Option<String>,
    ) {
        // A peer that announced `direct:false` cannot consume this path. Ignore
        // a late/contradictory offer rather than spawning a race that could
        // later replace the WebRTC link the hint asked us to build. Our own
        // upgrade probe's race is the exception (see `start_direct_inner`).
        if self.direct.webrtc_only.contains(pid)
            && !(self.direct_pending.get(pid).is_some_and(|p| p.probe)
                && self.direct.cooldown_hinted.contains(pid))
        {
            return;
        }
        // Our own candidates are still being gathered: race this offer once
        // they are (`apply_direct_gathered`), with the rung-2 socket in hand.
        // The latest offer wins, as a re-emit replaces a buffered one.
        if self.direct_gathering_for(pid) {
            if let Some(g) = self.direct.direct_gathering.get_mut(pid) {
                g.offer = Some((peer_cands, peer_srflx, peer_server_public, None));
            }
            return;
        }
        let probe_standby = self.probe_winner_is_standby(pid);
        let peer_uid = self
            .roster
            .get(pid)
            .and_then(|info| info["uid"].as_str())
            .map(str::to_owned);
        let Some(p) = self.direct_pending.get_mut(pid) else {
            return;
        };
        // The relay leg: a re-emitted offer may carry the peer's relay candidate the
        // first one did not (trickle).
        p.peer_relay.note(peer_relay_cand(&peer_cands));
        // Another protocol: no race can authenticate with it. Say so by
        // version, once, instead of letting the handshake fail.
        if self.direct.peer_offers.get(pid).is_some_and(|o| o.other_protocol()) {
            if !p.racing {
                *p.refused.lock().expect("refusal slot") = Some(direct::VERSION_REFUSAL_LINE.to_string());
            }
            return;
        }
        if p.racing {
            // A newer offer of the peer's (its retry) while this race runs:
            // re-key the claim to the peer's new attempt, or the two ends bind
            // different nonces and cannot meet until this race times out.
            let latest = self.direct.peer_offers.get(pid).and_then(|o| o.nonce.clone());
            if let (Some(peer_uid), Some(rc)) = (peer_uid.as_deref(), self.direct.claims.get_mut(&p.attempt)) {
                if rc.peer_nonce != latest {
                    let n = race_nonces(&p.offer_nonce, latest.as_deref());
                    rc.handle.rekey(&self.my_uid, peer_uid, n.as_ref().map(|(m, q)| (m.as_str(), q.as_str())));
                    rc.peer_nonce = latest;
                }
            }
            return;
        }
        // Without the peer's uid there is no role election and no claim on the
        // listener. Decided BEFORE the endpoint is taken and the attempt marked
        // racing: a later offer (a re-emit) races once the roster has it,
        // instead of finding a pending that is "racing" with no race.
        let Some(peer_uid) = peer_uid else {
            eprintln!("direct role election deferred for {pid}: no peer UID");
            return;
        };
        let Some(direct::AttemptEndpoint { endpoint: ep, inbound, .. }) = p.endpoint.take() else { return };
        // The claim on the listener, withdrawable if this attempt is retired
        // while its race still runs (`retire_attempt`).
        let peer_nonce = self.direct.peer_offers.get(pid).and_then(|o| o.nonce.clone());
        let claim = inbound.as_ref().map(|e| RaceClaim { handle: e.handle(), peer_nonce: peer_nonce.clone() });
        let nonces = race_nonces(&p.offer_nonce, peer_nonce.as_deref());
        // #237: record what the peer advertised on the server's say-so, BEFORE the
        // race consumes the endpoint. The claim is WIRE DATA and untrusted:
        // it only becomes a fact when the race dials that exact address (the
        // dial site sets server_public_dialed, nothing else can).
        // An unparseable claim can never be dialed (there is no such address);
        // passing None keeps it silent, which is the safe direction.
        //
        // The address named is the peer's public one (`relay_cause::peer_public`):
        // a public candidate on its own interface, else the server-asserted one.
        // The race marks `server_public_dialed` when it dials exactly that
        // address, and a relay fallback names it only then.
        let peer_offer = self.direct.peer_offers.get(pid).cloned().unwrap_or_default();
        let port_fixed = peer_offer.port_fixed;
        let peer_public = crate::relay_cause::peer_public(&peer_cands, peer_server_public.as_deref(), port_fixed);
        let peer_claimed = peer_public.map(|c| c.addr);
        let server_public_dialed = p.server_public_dialed.clone();
        let answered = p.answered.clone();
        let refused = p.refused.clone();
        p.peer_server_public = peer_server_public;
        p.racing = true;
        let secret = p.secret.1.clone();
        // P5 (GAP-6): is THIS the upgrade-probe pending? Then the winner posts
        // DirectUpgradeReady (verify-before-upgrade) so the serving relay link is
        // never clobbered. A cold pending posts DirectReady as before.
        let is_probe = p.probe;
        let attempt = p.attempt;
        let name_for_cause =
            relay_cause_address(&p.secret.0, self.roster.get(pid).and_then(|i| i["name"].as_str()));
        // A post-PAKE promotion's winner must not clobber the serving WebRTC
        // link either: it is a standby for the make-before-break handoff, and
        // every loop that promotes routes this event to the same stash.
        let standby = (is_probe && probe_standby)
            || (p.ephemeral && self.promote.entries.contains_key(pid));
        // rung-2: hand the punch socket + peer's srflx to the chained ladder.
        let punch_sock = p.punch_sock.take();
        // The relay leg: our allocation and the peer's relayed address.
        let relay_pool = self.direct.relay_pool.clone();
        let peer_relay = p.peer_relay.clone();
        let relay_peer_ips = peer_ips(&peer_cands, peer_srflx.as_deref(), p.peer_server_public.as_deref());
        // Rung (d) over QUIC: the race dials no direct candidate and punches
        // nothing (`DirectPending::relay_only`).
        let relay_only = p.relay_only;
        let peer_cands = if relay_only { Vec::new() } else { peer_cands };
        let peer_srflx_addr = peer_srflx
            .as_deref()
            .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
        let tx = self.tx.clone();
        let pid_s = pid.to_string();
        if let Some(claim) = claim {
            // Named here, before the race task runs, so a re-key from a newer
            // offer (above) is never undone by the race naming it late.
            claim.handle.rekey(&self.my_uid, &peer_uid, nonces.as_ref().map(|(m, q)| (m.as_str(), q.as_str())));
            self.note_claim(attempt, claim);
        }
        let my_uid = self.my_uid.clone();
        let my_id = self.my_id.clone();
        let mk = move |pid: String, t: Arc<dyn Transport>, route: &'static str| {
            if standby {
                Ev::DirectUpgradeReady(pid, t, route)
            } else {
                Ev::DirectReady(pid, t, route)
            }
        };
        // The race runs off the event loop, so it carries its own handle to the
        // log sink rather than borrowing `self`.
        let log = self.log.clone();
        let host = self.host.clone();
        let relay_causes = self.direct.relay_causes.clone();
        let context = self.transport_context.clone();
        let race_task = tokio::spawn(async move {
            // Check for TCP localhost candidate (same-machine peer).
            for cand in &peer_cands {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(cand) {
                    if v["type"] == "tcp-localhost" {
                        if let Some(port) = v["port"].as_u64() {
                            let addr = format!("127.0.0.1:{port}");
                            log.trace(&format!("tunlion: trying TCP localhost to {addr}"));
                            match crate::local::LocalTransport::connect(&addr, attempt).await {
                                Ok(t) => {
                                    let _ = tx.send(mk(pid_s, Arc::new(t), "local-tcp"));
                                    return;
                                }
                                Err(e) => {
                                    log.trace(&format!("tunlion: TCP localhost failed: {e}"));
                                }
                            }
                        }
                    }
                }
            }
            // rung-1: direct-dial QUIC over host candidates, with the punched
            // socket and the relay raced beside them (design 4.4, 8.10): the
            // relay ranks below every direct connection, so direct wins
            // whenever it works, and a relayed link is up a grace after it
            // authenticates instead of after rung 1's whole budget. The answerer role is derived inside the
            // race from both endpoint identity tuples, so the connector and
            // offer-receiver cannot drift via caller literals.
            let mut legs = Vec::new();
            // rung-2: UDP hole-punch, as a leg of the same race (design 8.10).
            // Only with a punch socket bound and a peer srflx to punch toward;
            // on failure (e.g. symmetric NAT) the other legs decide.
            if holepunch::holepunch_enabled() && !relay_only {
                if let (Some(sock), Some(peer_srflx)) = (punch_sock, peer_srflx_addr) {
                    // TRACE, direct/hole-punch detail.
                    log.trace(&format!("tunlion: hole-punching to {peer_srflx} beside the direct candidates"));
                    legs.push(holepunch::leg(sock, peer_srflx, log.clone()));
                }
            }
            // An upgrade probe looks for a direct path beside a link that is
            // already relayed: a relay leg would only win it back. A
            // relay-only probe (rung d) races nothing else.
            if relay_pool.started() && (!is_probe || relay_only) {
                legs.extend(filament_transport::relay::leg::race_legs(
                    relay_pool,
                    peer_relay,
                    relay_peer_ips,
                    direct::DIRECT_BUDGET,
                ));
            }
            let won = direct::race_connect_legs(
                &context,
                ep,
                inbound,
                nonces,
                peer_cands,
                &secret,
                pid_s.clone(),
                attempt,
                my_uid.clone(),
                peer_uid.clone(),
                my_id.clone(),
                tx.clone(),
                "direct-quic",
                peer_claimed,
                server_public_dialed.clone(),
                answered.clone(),
                refused.clone(),
                legs,
            )
            .await;
            // A relay-only race dials nothing direct and so learns nothing
            // about the direct path: it leaves the known cause alone.
            if !relay_only {
                let direct_won = won.as_ref().is_some_and(|(_, route)| !crate::route_kind::RouteKind::is_relay(route));
                let refused_now = refused.lock().map(|r| r.is_some()).unwrap_or(false);
                let cause = crate::relay_cause::relay_cause(
                    peer_public,
                    server_public_dialed.load(Ordering::Relaxed),
                    direct_won,
                    refused_now,
                );
                note_relay_cause(&relay_causes, &pid_s, cause);
                // Relayed beside a direct path that never connected: say why.
                if let (Some(c), Some(_)) = (cause, won.as_ref()) {
                    let line = host.relay_cause_line(&name_for_cause, &c);
                    if !line.is_empty() {
                        log.say(&line);
                    }
                }
            }
            if let Some((t, route)) = won {
                if !crate::route_kind::RouteKind::is_relay(route) {
                    direct::test_setup_delay().await;
                }
                t.announce(&tx, |t| mk(pid_s, t, route));
                return;
            }
            // Lost: nothing is owed any more, so the reaper falls back on its
            // next tick instead of waiting out the backstop.
            answered.store(false, Ordering::Relaxed);
            // On None the per-tick reaper handles the WebRTC fallback at deadline.
        });
        if let Some(pending) = self.direct_pending.get_mut(pid) {
            pending.race_task = Some(race_task);
        }
    }

    /// P5 (GAP-6): a relay-committed peer received an UPGRADE-PROBE transport-
    /// offer (`probe:true`) from the other end while we have no probe pending of
    /// our own yet. ARM a matching upgrade probe so the symmetric direct dial can
    /// complete (both ends must offer their candidates for the QUIC simultaneous-
    /// open race). Only fires for a peer we are actually serving on relay
    /// (`relay_committed` + a live link) and only when the prober is enabled and
    /// relay isn't forbidden, otherwise the probe offer is ignored.
    ///
    /// What the answer dials with is the link's pair binding, or, for a fleet
    /// sibling (a certified device of the owner, never paired here), the fleet
    /// name and rendezvous secret `fleet_rv` that the dispatch layer holds,
    /// kept on the probe and never written onto the link. A fleet link counts
    /// only once its hello proved a device key. This is the answering half of
    /// the same rule `tick_upgrade_prober` applies to this end's own probes: a
    /// plain fleet dial is held back by the peer's cooldown hint, so without
    /// the probe the answer armed nothing and the peer's probe timed out every
    /// cycle (#892 gate F4-F6).
    pub async fn answer_upgrade_probe(&mut self, pid: &str, fleet_rv: Option<&str>, relay_only: bool) {
        if !net::upgrade_prober_enabled() || self.host.relay_forbidden() {
            return;
        }
        if !self.links.contains_key(pid) {
            return;
        }
        // The peer's stall ladder moves our direct link to the relay (rung d
        // over QUIC): answer with a relay-only probe of our own, so both ends
        // race only the relay and replace the link through the upgrade's
        // make-before-break.
        if relay_only {
            self.arm_relay_rescue(pid);
        }
        // #892: this end's own flap cooldown holds for answers too; the
        // peer's prober backs off and asks again once it has ended.
        if self.direct_cooldown_for(pid, None).is_some() {
            return;
        }
        // The link's pairing, when its binding is one. A fleet binding on the
        // link (carried from a fleet dial a cooldown hint cancelled) is not.
        let pairing = self
            .links
            .get(pid)
            .and_then(|l| l.expected_secret.clone())
            .filter(|b| !is_fleet_binding(&b.0));
        // A fleet link's dial: the fleet binding it carries, else the fleet
        // rendezvous secret, and only once its hello proved a device key.
        let fleet_dial = self.links.get(pid).and_then(|l| {
            let proved = l.identity_binding == BindingStrength::Proven && l.identity_device_pub.is_some();
            if !proved || pairing.is_some() {
                return None;
            }
            l.expected_secret
                .clone()
                .or_else(|| fleet_rv.map(|rv| (FLEET_LINK_NAME.to_string(), rv.to_string())))
        });
        // Our link to it is a relayed QUIC link: answer as a prober of our
        // own, with no commitment (a re-dial still races direct first).
        self.arm_relayed_upgrade(pid);
        if !self.served_on_relay(pid) {
            // The peer is serving us on WebRTC and probing for direct (its own
            // ladder escalated, or its #892 flap cooldown ended), but this end
            // never committed. Join its upgrade: without our transport-offer
            // the simultaneous-open race cannot complete, and the peer would
            // probe forever. Same commitment and verify window as our own.
            // Only over a link whose identity is proven: a pair link whose
            // pair-proof verified (`verified_name`), or a fleet link whose
            // hello proved a device key. A binding alone is a hypothesis, and
            // a peer that never proved it must not be able to commit us, again
            // and again, by probing.
            let joinable = self.upgrade_eligible()
                && self.links.get(pid).is_some_and(|l| {
                    !l.direct
                        && l.transport.as_ref().is_some_and(|t| carries(t))
                        && ((pairing.is_some() && l.verified_name.is_some()) || fleet_dial.is_some())
                });
            if !joinable {
                return;
            }
            self.resil.relay_committed.insert(pid.to_string());
            let up = self
                .resil
                .upgrade_probe
                .entry(pid.to_string())
                .or_insert_with(super::stall::UpgradeProbe::armed);
            up.joined = true;
            if up.fleet_dial.is_none() {
                up.fleet_dial = fleet_dial.clone();
            }
            self.log.debug(&format!(
                "tunlion: UPGRADE-JOIN peer={pid}: answering the peer's direct probe beside our WebRTC link"
            ));
        }
        if self.direct_pending.contains_key(pid) {
            return; // our own probe is already in flight, its race will consume the offer
        }
        let known = self
            .links
            .get(pid)
            .and_then(|l| l.expected_secret.clone())
            .or_else(|| self.resil.upgrade_probe.get(pid).and_then(|u| u.fleet_dial.clone()));
        if let Some(binding) = known {
            self.fire_upgrade_probe(pid, &binding).await;
        }
    }

    /// File a link the local daemon carries for a one-shot send (warm send,
    /// `l2::warm_send`) under `pid`, as a pre-authenticated direct link to the
    /// known device `name`. The daemon's link is identity-proven (it only
    /// offers one it holds a verified binding for) and direct; this process
    /// never dialed it, so there is no pending attempt to match. The caller emits the ready event, as for any link.
    /// Refuses (false) a transport with no source identity, or a `pid` that is
    /// already filed: a warm link never replaces anything.
    ///
    /// `secret` is the device's pair (or brokered) secret, what a send that
    /// loses this link dials again with. `None` for a device known only by
    /// its key (a key-joined device): this process then holds no way to dial
    /// it, and the link carries no secret anything could rebuild on.
    pub fn adopt_warm_link(
        &mut self,
        pid: &str,
        t: Arc<dyn Transport>,
        name: &str,
        secret: Option<&str>,
        route: String,
    ) -> bool {
        let Some(source) = t.source_id() else {
            return false;
        };
        if self.links.contains_key(pid) {
            return false;
        }
        self.next_gen += 1;
        let generation = self.next_gen;
        self.links.insert(
            pid.to_string(),
            Link {
                peer: None,
                info: json!({ "id": pid, "name": name }),
                name: name.to_string(),
                uid: None,
                transport: Some(t),
                generation,
                source,
                attempt: None,
                attempts: 0,
                trusted: true,
                verified_name: Some(name.to_string()),
                expected_secret: secret.map(|s| (name.to_string(), s.to_string())),
                lan_binding: None,
                presence: Presence::Ready,
                direct: true,
                direct_route: route.to_string(),
                established_at: Some(Instant::now()),
                // Same pid, same far-end process: what it said it is stays true.
                peer_daemon: self.links.get(pid).is_some_and(|l| l.peer_daemon),
                identity_device_pub: None,
                announced_device_pub: None,
                transport_id: crate::conn::next_transport_id(),
                pair_proof_answered_epoch: None,
                identity_user_pub: None,
                identity_binding: BindingStrength::None,
                identity_state: IdentityState::Pending,
                identity_cert_expires: None,
                identity_proven_fps: None,
                principal_kind: PrincipalKind::OwnerDevice,
                host: self.host.clone(),
            },
        );
        self.note_link_open(pid, "the daemon's warm link filed");
        true
    }

    pub(super) fn refuse_direct_adoption(&mut self, pid: &str, t: Arc<dyn Transport>) -> DirectAdoption {
        self.notify_path_refusal(pid, t, super::PathRefusal::DirectAdoption, true, None);
        self.answer_upgrade_handoff(pid, false);
        DirectAdoption::Rejected
    }

    /// Create the Link for a direct connection that won the race. `peer: None`
    /// (no WebRTC), `direct: true`, `trusted: true` (the pair-secret MAC already
    /// proved identity, at least as strong as the DTLS pair-proof it replaces).
    pub fn adopt_direct(&mut self, pid: &str, t: Arc<dyn Transport>, route: &'static str) -> DirectAdoption {
        let Some(source) = t.source_id() else {
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: transport has no source identity"
            ));
            return self.refuse_direct_adoption(pid, t);
        };
        let Some(attempt) = t.attempt_id() else {
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: transport has no attempt identity"
            ));
            return self.refuse_direct_adoption(pid, t);
        };
        // Exact already-owned duplicate: same attempt and same transport Arc.
        if let Some(existing) = self.links.get(pid) {
            if existing.attempt == Some(attempt) {
                if existing
                    .transport
                    .as_ref()
                    .is_some_and(|live| Arc::ptr_eq(live, &t))
                {
                    return DirectAdoption::Duplicate;
                }
                return self.refuse_direct_adoption(pid, t);
            }
        }
        if self.direct.retired_attempts.contains_key(&attempt) {
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: attempt retired"
            ));
            return self.refuse_direct_adoption(pid, t);
        }
        // LAN ownership is carried by the reservation `lan_glue::seed_lan`
        // creates from LanEvent::Linked. It is an ordinary pending here, so
        // adoption matches and consumes only that exact reservation. A LAN
        // ready with no reservation fails closed like every other route.
        // Validate attempt ownership BEFORE reading pending state or mutating
        // any state. The pending is the only record of which secret
        // authenticated this transport (device, fleet, ceremony or LAN), so an
        // attempt without its pending is refused: nothing else may stand in
        // for it, least of all a name the peer chose. A promotion keeps its
        // ephemeral pending until this adoption consumes it.
        match self.direct_pending.get(pid) {
            Some(pending) if pending.attempt == attempt => {}
            Some(_) => {
                self.log.debug(&format!(
                    "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: ready attempt does not match pending"
                ));
                return self.refuse_direct_adoption(pid, t);
            }
            None => {
                self.log.debug(&format!(
                    "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: no pending for this attempt"
                ));
                return self.refuse_direct_adoption(pid, t);
            }
        }
        // Final side-effect-free authorization gate BEFORE any promotion or link
        // mutation. Unknown provenance fails closed. A revoked old device binding
        // cannot be laundered through a surviving pending or promotion, while a
        // newer same-pid re-pair proven by the current store survives.
        let auth = self.direct_pending.get(pid).map(|pending| pending.auth.clone());
        if !self.direct_attempt_authorized(pid, attempt, auth.as_ref()) {
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: attempt authorization revoked"
            ));
            return self.refuse_direct_adoption(pid, t);
        }
        // A live DIRECT primary with a different attempt is not replaceable
        // through this path. Installing only the new epoch while keeping the old
        // transport was a hybrid that dropped the incoming Arc. Reject before
        // promoting or taking pending state. Same-attempt
        // live exact duplicates already returned Duplicate above. The one
        // exception is a newer current-store binding whose old link binding was
        // forgotten/revoked: that re-pair supersedes the live primary below.
        let live_different_attempt_primary = self.links.get(pid).is_some_and(|existing| {
            existing.direct
                && existing.attempt != Some(attempt)
                && existing
                    .transport
                    .as_ref()
                    .is_some_and(|live| carries(live))
        });
        let supersedes_live_primary = live_different_attempt_primary
            && self.links.get(pid).is_some_and(|existing| {
                self.direct_supersedes_live_primary(pid, auth.as_ref(), existing)
            });
        if live_different_attempt_primary && !supersedes_live_primary {
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: live primary attempt is different"
            ));
            return self.refuse_direct_adoption(pid, t);
        }
        // A promotion handed over (make-before-break): retire the serving
        // WebRTC link in the same step that installs its successor below, so
        // the peer is never without a link. The old channel keeps delivering
        // what was already queued on it for a grace (`retire_serving_link`).
        if self.promote.entries.get(pid).is_some_and(|s| s.handed) {
            self.promote.entries.remove(pid);
            if self.links.contains_key(pid) {
                self.retire_serving_link(pid);
            }
        }
        // A superseding re-pair replaces the whole live primary, not just its
        // epoch: dropping the link closes the old transport after the normal
        // grace so the incoming Arc is the one installed, never a hybrid.
        if supersedes_live_primary {
            let was_active = self.is_active(pid);
            self.log.debug(&format!(
                "tunlion: DIRECT-ADOPT-REPLACE peer={pid}: a newer authorized attempt supersedes the live binding"
            ));
            self.retire_link(pid, DropReason::ReplacementProven);
            if was_active {
                self.active = Some(pid.to_string());
            }
        }
        let lan = route == filament_transport::lan::ROUTE_LAN;
        // Ownership above guarantees the pending: what authenticated this
        // transport is read from it, never inferred.
        let Some(pend) = self.take_pending_for_adoption(pid, attempt) else {
            return self.refuse_direct_adoption(pid, t);
        };
        // Keep the exact device reservation for revocation/dedup. A fleet LAN
        // reservation carries no device binding; its shared RV must never be
        // stored here as one.
        let lan_device_binding = if pend.auth.domain == DirectAuthDomain::Lan {
            pend.auth.device_binding.clone()
        } else {
            None
        };
        // Read the fleet flag BEFORE the secret moves out of the pending.
        let stale_device_binding = pend.auth.domain == DirectAuthDomain::Device
            && self.store_fleet_rv_present()
            && !pend.auth.device_binding.as_ref().is_some_and(|(name, secret)| {
                !secret.is_empty()
                    && !self.store_secret_revoked(secret)
                    && self.store_devices().iter().any(|(n, held)| {
                        n.eq_ignore_ascii_case(name) && held == secret
                    })
            });
        // A binding named by the fleet placeholder is the fleet secret,
        // whichever dial armed it (an upgrade probe or an answered offer
        // carried it without the fleet flag): its adoption is a fleet one.
        let fleet = pend.fleet || stale_device_binding || is_fleet_binding(&pend.secret.0);
        // A code-path promotion is authenticated by the one-time ceremony
        // secret, which the transfer DISCARDS. On WebRTC that peer is an
        // untrusted link that must be asked for consent; the direct link that
        // replaces it was born `trusted: true` with a petname, so a
        // `receive <code>` without -y took every offer unasked once QUIC won
        // the race (gate 15 measured it the moment same-host promotion started
        // working), and `trusted` is also what admits `pair-intro`, l2 and
        // mount opens. It keeps the trust the WebRTC link had: none.
        let ephemeral = pend.ephemeral;
        let (name, secret) = pend.secret;
        let info = self
            .roster
            .get(pid)
            .cloned()
            .unwrap_or_else(|| json!({ "id": pid, "name": name }));
        let uid = info["uid"].as_str().map(|s| s.to_string());
        // The name the link is born with: the binding's, when it names the
        // peer (`peer_name_of_binding`); a fleet link names nothing until
        // its hello verifies, so it goes by its session id (a raw id is never
        // announced as a name), never by the placeholder.
        // A fleet LAN dial carries the name it was dialed for, which is not
        // who answered (`Conn::seed_lan`): it is born under its session id too.
        let born_name = crate::conn::peer_name_of_binding(&name)
            .filter(|_| !fleet)
            .map(str::to_string)
            .unwrap_or_else(|| pid.to_string());
        // A LAN link never mints `expected_secret`: that field also keys the
        // pair-proof hypothesis, which a LAN route does not use. Its device reservation is kept separately in `lan_binding`.
        let expected_secret = if lan || secret.is_empty() {
            None
        } else {
            Some((name.clone(), secret))
        };
        let lan_binding = lan.then(|| LanBinding {
            name: name.clone(),
            device: lan_device_binding,
        });
        // A LAN DEVICE link is the pair. Its handshake is the same pair-secret
        // MAC as any direct link (`direct::authenticate` keyed by
        // `transport_key(secret)`), and the listener only holds the secrets of
        // live, unrevoked device records (`lan_glue::keys`). So when its exact
        // binding still resolves in the current store, it gets what the pair
        // link to that device gets: trusted, named by the canonical petname,
        // born `OwnerDevice` and resolved from the record like any pair link.
        // Pairwise trust must not depend on the route two paired devices found.
        // A fleet reservation, or a binding the store no longer holds, stays
        // untrusted with no ceiling.
        let lan_pair_name: Option<String> = if lan && !fleet && !ephemeral {
            let devices = self.store_devices();
            authenticated_lan_device_name(
                lan_binding.as_ref(),
                &devices,
                &self.builds.revoked_bindings,
                &|secret: &str| self.store_secret_revoked(secret),
            )
            .map(str::to_string)
        } else {
            None
        };
        let lan_untrusted = lan && lan_pair_name.is_none();
        self.next_gen += 1;
        let generation = self.next_gen;
        // If a Link already exists for this pid (e.g. from a stall-watchdog
        // repair re-dial), UPDATE its transport in place instead of
        // full-insert replacing the old Link (which would drop the primary
        // transport Arc → quinn ApplicationClosed).
        let _existing_generation = self.links.get(pid).map(|l| l.generation).unwrap_or(0);
        let mut retiring = None;
        // The key this link had proven, kept for the re-proof on the new path
        // (`ResilienceState::reproving`).
        let proven_before = self
            .links
            .get(pid)
            .filter(|l| l.identity_binding == BindingStrength::Proven)
            .and_then(|l| l.identity_device_pub);
        if let Some(existing) = self.links.get_mut(pid) {
            // The transport this adoption displaces is retired, not dropped:
            // a warm send already riding it moves onto the direct path at a
            // frame boundary while the peer still reads the old path.
            match existing.transport.take() {
                Some(old) if !Arc::ptr_eq(&old, &t) => {
                    retiring = Some(super::stall::RetiringLink {
                        transport: Some(old),
                        peer: existing.peer.take(),
                        direct: existing.direct,
                        direct_route: existing.direct_route.clone(),
                        transport_id: existing.transport_id,
                        generation: existing.generation,
                        source: existing.source,
                        attempt: existing.attempt,
                        identity_binding: existing.identity_binding,
                        identity_state: existing.identity_state,
                    });
                    existing.carry_transport(t.clone());
                }
                Some(old) => existing.transport = Some(old),
                None => {
                    existing.carry_transport(t.clone());
                    // A WebRTC attempt that never connected lost the race to
                    // this direct connection, which both ends adopt alike: it
                    // is closed here, by each end's own adoption, instead of
                    // connecting late and running a link key exchange that no
                    // link uses (both ends waited it out and each recorded a
                    // refusal for it).
                    if let Some(loser) = existing.peer.take() {
                        tokio::spawn(async move {
                            loser.mark_closed();
                            loser.close().await;
                        });
                    }
                }
            }
            existing.direct = true;
            existing.direct_route = route.to_string();
            existing.generation = generation;
            existing.source = source;
            existing.attempt = Some(attempt);
            existing.attempts = 0;
            // The key this link carried before the adoption, read before the
            // naming below can clear it: a cut device is
            // refused on it even though the new link has proved nothing yet.
            let prior_key = existing.identity_device_pub;
            // A FLEET direct link is not pair-authenticated. The new-link branch
            // below already keeps `trusted: false` and no petname until a verified
            // fleet-hello names it; the update branch used to grant both anyway when
            // the one-shot already had an unverified WebRTC link on this pid. That
            // made `is_sibling_link()` false, so the target ignored the owner grant
            // for the very device its certificate named and refused the terminal as
            // "shell not granted".
            if !ephemeral && !fleet {
                existing.trusted = true;
                if let Some((n, s)) = &expected_secret {
                    let view = crate::conn::slot_view(&self.store_view);
                    crate::identity::name_paired_link(existing, n, s, view.as_deref());
                }
            }
            if lan {
                // Never inherit a pair-proof hypothesis from another direct path.
                existing.expected_secret = None;
            }
            {
                // Whatever this link proved before, an adoption starts its
                // identity over: an identity proof is bound to the link it was
                // made on, and this is a different one (and
                // `resolve_peer_identity` keeps any cached key as already
                // resolved, so a stale one would outlive the route that proved
                // it). The key is inferred again from the record, and proved
                // again on this link.
                existing.restart_identity();
            }
            if fleet {
                // A FLEET direct is keyed by the secret the whole fleet shares:
                // it proves fleet membership, not who the peer is. So NOTHING
                // pair-derived may survive on this link: the standing has to be
                // re-established by the verified fleet hello. Before this, a
                // link that had been pair-proven kept `trusted`, its verified
                // name and its principal kind across the adoption, so a
                // transport that authenticates only against the fleet secret
                // still carried pair standing, and a cut in place (revoke
                // without a close) left that standing behind.
                existing.trusted = false;
                existing.verified_name = None;
                existing.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
                existing.restart_identity();
            }
            if let Some(n) = &lan_pair_name {
                // Re-resolve from the record as a fresh pair link would, so a
                // delegated record gets its ceiling.
                existing.trusted = true;
                let view = crate::conn::slot_view(&self.store_view);
                let lan_secret = lan_binding.as_ref().and_then(|b| b.device.as_ref()).map(|(_, s)| s.clone()).unwrap_or_default();
                crate::identity::name_paired_link(existing, n, &lan_secret, view.as_deref());
                existing.principal_kind = PrincipalKind::OwnerDevice;
            } else if lan_untrusted {
                // A fleet reservation, or a binding the store no longer holds:
                // no device trust, no identity, no ceiling.
                existing.trusted = false;
                existing.verified_name = None;
                existing.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
            }
            // The secret and the reservation this link is paired by are in
            // place before its identity resolves: the record is found by them.
            if expected_secret.is_some() {
                existing.expected_secret = expected_secret.clone();
            }
            existing.lan_binding = lan_binding.clone();
            crate::identity::resolve_peer_identity_in(existing, crate::conn::slot_view(&self.store_view).as_deref());
            if existing
                .identity_device_pub
                .into_iter()
                .chain(prior_key)
                .any(|dk| self.access_cache.peer_standing(&dk).refuses())
            {
                self.cut_link(pid, None);
                self.discard_held(pid, "peer is refused by the access store");
                return DirectAdoption::Rejected;
            }
            // (`expected_secret` and `lan_binding` were set above, before the
            // identity resolved. Unconditional for the reservation: a non-LAN
            // replacement must not inherit a stale LAN one, and a LAN
            // replacement keeps, or clears for fleet, its exact device binding.)
        } else {
            self.links.insert(
                pid.to_string(),
                Link {
                    peer: None,
                    info,
                    name: born_name,
                    uid,
                    transport: Some(t.clone()),
                    generation,
                    source,
                    attempt: Some(attempt),
                    attempts: 0,
                    // A direct link is normally born identity-bound: its PAIR-secret
                    // MAC already proved who it is. A FLEET link is not. Its MAC was
                    // keyed by a secret the whole fleet shares, which proves only
                    // that the peer is in the fleet. So it is born untrusted, with no
                    // petname and no owner-equivalence, until a verified fleet-hello
                    // names it.
                    trusted: !fleet && !ephemeral && !lan_untrusted,
                    verified_name: if fleet || ephemeral || lan_untrusted {
                        None
                    } else if lan_pair_name.is_some() {
                        lan_pair_name.clone()
                    } else {
                        expected_secret.as_ref().and_then(|(n, _)| crate::conn::peer_name_of_binding(n)).map(str::to_string)
                    },
                    expected_secret,
                    lan_binding,
                    presence: Presence::Ready,
                    direct: true,
                    direct_route: route.to_string(),
                    established_at: Some(Instant::now()),
                    // Same pid, same far-end process: what it said it is stays true.
                    peer_daemon: self.links.get(pid).is_some_and(|l| l.peer_daemon),
                    identity_device_pub: None,
                    announced_device_pub: None,
                    transport_id: crate::conn::next_transport_id(),
                    pair_proof_answered_epoch: None,
                    identity_user_pub: None,
                    identity_binding: BindingStrength::None,
                    identity_state: IdentityState::Pending,
                    identity_cert_expires: None,
                    identity_proven_fps: None,
                    principal_kind: if fleet || lan_untrusted {
                        PrincipalKind::Delegated { caps: Vec::new() }
                    } else {
                        PrincipalKind::OwnerDevice
                    },
                    host: self.host.clone(),
                },
            );
            self.note_link_open(pid, "mesh link reused");
        }
        if lan_pair_name.is_some() {
            // Resolve now, not at the later ready event: a delegated (invited)
            // record must get its ceiling before anything can be gated on it.
            if let Some(link) = self.links.get_mut(pid) {
                crate::identity::resolve_peer_identity_in(link, crate::conn::slot_view(&self.store_view).as_deref());
            }
            if self
                .links
                .get(pid)
                .and_then(|l| l.identity_device_pub)
                .is_some_and(|dk| self.peer_standing(&dk).refuses())
            {
                self.cut_link(pid, None);
                self.discard_held(pid, "peer is refused by the access store");
                return DirectAdoption::Rejected;
            }
        }
        // Replay anything the standby buffered before adoption. The tags remain,
        // so a second replacement still rejects them at the handler gate.
        if let Some(old) = retiring {
            if let Some(key) = proven_before {
                self.resil.reproving.insert(pid.to_string(), (key, generation));
            }
            self.retire_replaced_path(pid, old, t.clone());
        }
        self.answer_upgrade_handoff(pid, true);
        self.flush_pending_source(source);
        self.discard_held(pid, "the direct path was adopted");
        // A relayed QUIC link is a way-station: it moves to direct when a
        // direct path appears (step 3b).
        self.arm_relayed_upgrade(pid);
        DirectAdoption::Adopted { attempt }
    }

    /// Per-tick: a direct attempt whose budget expired without an authenticated
    /// connection falls back to the WebRTC `establish` (unchanged). Returns the
    /// one (pid, info) to establish, caller awaits establish outside the borrow,
    /// so one loop iteration pays for at most ONE establish. Remaining expired
    /// attempts stay pending and are returned by the next call. Also drops any
    /// pending whose Link already exists. LAN reservations are the exception:
    /// they have no signaling peer, so expiry retires them without a fallback.
    /// Hold each refusal a direct race met (`DirectPending::refused`) as the
    /// peer's, under the name its link or roster entry gives it, else the name
    /// its binding dialed. A refused handshake meets the same peer on every
    /// attempt, so it is held, like a refused link key exchange (`on_pc_state`).
    fn hold_direct_refusals(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let refused: Vec<(String, String, (String, String))> = self
            .direct_pending
            .iter()
            .filter_map(|(pid, p)| {
                let why = p.refused.lock().expect("refusal slot").take()?;
                Some((pid.clone(), why, p.secret.clone()))
            })
            .collect();
        for (pid, why, binding) in refused {
            let owner = self.refusal_owner(&pid, Some(&binding));
            let dialed = binding.0;
            let link = self.links.get(&pid);
            let name = link
                .map(|l| crate::conn::refused_name(l, &pid))
                .or_else(|| self.roster.get(&pid).and_then(|v| v["name"].as_str()).map(str::to_string))
                .unwrap_or(dialed);
            let uid = self.roster.get(&pid).and_then(|v| v["uid"].as_str());
            // A version refusal is said by the device's name and both
            // versions (the other's from its offer), in the one sentence.
            let why = if why == direct::VERSION_REFUSAL_LINE {
                let theirs = self.direct.peer_offers.get(&pid).and_then(|o| o.version);
                let line = direct::version_refusal_line(&name, theirs);
                self.log.say(&format!("tunlion: a direct link was refused: {line}"));
                line
            } else {
                why
            };
            let held = crate::conn::HeldRefusal::on(link, uid, why, now, None).owned_by(owner);
            self.hold_refusal(name, held);
        }
    }

    pub fn expired_direct(&mut self) -> Vec<(String, Value, (String, String))> {
        self.hold_direct_refusals();
        let now = Instant::now();
        // A hold outlives its direct pending only until the build that takes
        // it. One whose pending ended (fallback, retirement, revocation) with no
        // build to take it is an orphan by the next reaper call: purge it.
        self.reap_orphan_holds();
        let mut fell_back = Vec::new();
        // Post-PAKE promotions first: one whose race lost leaves WebRTC serving
        // (nothing was torn down, so nothing falls back), one whose race won is
        // waiting on its handoff, not on this deadline.
        self.settle_promotions(now);
        // P5 (GAP-6): an UPGRADE-PROBE pending whose budget expired with no winner
        // must NOT fall back to WebRTC, the relay link is still serving and the
        // whole point of the probe was to find a DIRECT path. Just DROP it and let
        // the prober's backoff schedule the next attempt (mark_probe_failed). The
        // cold (non-probe) pendings keep their existing WebRTC-fallback behavior.
        let expired_probes: Vec<String> = self
            .direct_pending
            .iter()
            .filter(|(_, p)| p.probe && now >= p.deadline)
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in expired_probes {
            if let Some(pending) = self.direct_pending.remove(&pid) {
                self.retire_attempt(&pid, pending.attempt, pending.race_task);
            }
            // DEBUG, resilience internal (upgrade probe found no path).
            self.log.debug(&format!(
                "tunlion: UPGRADE-PROBE for {pid} found no direct path in budget, staying on relay"
            ));
            self.mark_probe_failed(&pid);
        }
        // LAN reservations were seeded by local discovery, not by a signaling
        // offer. Their pid is a fresh local id with no signaling peer to
        // establish, so expiry must retire the exact attempt and never return a
        // WebRTC fallback for it. Fleet LAN is still a LAN reservation here.
        let expired_lan: Vec<String> = self
            .direct_pending
            .iter()
            .filter(|(_, p)| p.lan && now >= p.deadline)
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in expired_lan {
            if let Some(pending) = self.direct_pending.remove(&pid) {
                self.retire_attempt(&pid, pending.attempt, pending.race_task);
                self.answer_upgrade_handoff(&pid, false);
            }
            self.log.debug(&format!(
                "tunlion: LAN reservation for {pid} expired; no WebRTC fallback"
            ));
        }
        let mut expired: Vec<String> = self
            .direct_pending
            .iter()
            .filter(|(pid, p)| {
                !p.probe
                    && !p.lan
                    && now >= p.deadline
                    && !direct_race_still_owed(p, now)
                    && !self.links.contains_key(*pid)
                    && !self.promote.entries.contains_key(*pid)
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        // Earliest deadline first, so a steady stream of newly expired attempts
        // can never starve one that has waited longer.
        expired.sort_by_key(|pid| self.direct_pending.get(pid).map(|p| p.deadline));
        let per_call = if test_hooks::expired_direct_batch() {
            usize::MAX
        } else {
            DIRECT_FALLBACKS_PER_CALL
        };
        for pid in expired.into_iter().take(per_call) {
            if let Some(mut p) = self.direct_pending.remove(&pid) {
                self.retire_attempt(&pid, p.attempt, p.race_task.take());
                self.answer_upgrade_handoff(&pid, false);
                let info = self
                    .roster
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| json!({ "id": pid, "name": p.secret.0 }));
                // Gate C (#237): the fallback is now ATTRIBUTED - and only when the
                // attribution is TRUE. The decision to use the relay names the
                // peer's claimed server-asserted public candidate only when the
                // race actually DIALED THAT EXACT ADDRESS (the dial site set
                // server_public_dialed; nothing else can). The claim is wire
                // data and untrusted: absent a dial of the named address,
                // "never answered" would blame a sentence rather than a fact -
                // whether the claim was never in the candidate set, never
                // parsed, or the budget went to other dials. All of those stay
                // silent at default verbosity: the infinite negative run stays
                // quiet, and a fallback with an unrelated cause - or a lying
                // label - never names a cause it has not established.
                // The race that lost recorded the cause (`relay_cause::relay_cause`,
                // only for an address it dialed); the host words it.
                let attributed = self
                    .direct
                    .relay_causes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&pid)
                    .copied()
                    .filter(|_| p.server_public_dialed.load(Ordering::Relaxed));
                let address = relay_cause_address(&p.secret.0, info["name"].as_str());
                let line = attributed.map(|c| self.host.relay_cause_line(&address, &c)).filter(|l| !l.is_empty());
                match line {
                    Some(line) => self.log.say(&line),
                    None => {
                        // DEBUG, resilience internal (direct→WebRTC fallback).
                        self.log.debug(&format!(
                            "tunlion: DIRECT-FALLBACK for {}, no authenticated QUIC in budget, using WebRTC",
                            p.secret.0
                        ))
                    }
                }
                fell_back.push((pid, info, p.secret));
            }
        }
        // Drop pendings whose link landed by another route (cleanup). P5 (GAP-6):
        // EXCLUDE upgrade probes, a probe pending ALWAYS coexists with the serving
        // relay link (that's the point), so this cleanup must not reap it before its
        // race runs; a probe is reaped only by its own deadline (above) or by the
        // upgrade cutover consuming it.
        // A promotion's pending is EXCLUDED too: it coexists with the serving
        // WebRTC link by design (make-before-break), and its adoption needs it.
        // A FLEET pending is excluded while its race is inside budget for the
        // same reason: a fleet-proven WebRTC link can coexist with the direct
        // attempt the peer is still adopting, and reaping the pending here made
        // `adopt_direct` refuse that valid DirectReady as `no pending for this
        // attempt`. The pending still dies at its deadline (the filters above
        // and here never leave it parked).
        let linked: Vec<String> = self
            .direct_pending
            .iter()
            .filter(|(pid, p)| {
                if p.probe || self.promote.entries.contains_key(*pid) {
                    return false;
                }
                if self.links.get(*pid).is_none() {
                    return false;
                }
                !(p.fleet && now < p.deadline)
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in linked {
            let _ = self.take_direct_pending(&pid);
        }
        fell_back
    }
}

#[cfg(test)]
mod live_link_blocks_direct_tests {
    use super::{DirectIntent, live_link_blocks_direct};

    /// A live direct link stops a duplicate Fleet dial, while a WebRTC
    /// fallback still lets Fleet arm its direct path; Normal still yields to
    /// any live link and Probe/Promote still dial alongside it.
    #[test]
    fn a_live_direct_link_stops_a_duplicate_fleet_dial() {
        assert!(live_link_blocks_direct(DirectIntent::Fleet, true, true));
        assert!(!live_link_blocks_direct(DirectIntent::Fleet, true, false));
        assert!(!live_link_blocks_direct(DirectIntent::Fleet, false, true));
        assert!(live_link_blocks_direct(DirectIntent::Normal, true, false));
        assert!(!live_link_blocks_direct(DirectIntent::Probe, true, true));
        assert!(!live_link_blocks_direct(DirectIntent::Promote, true, true));
    }
}

#[cfg(test)]
mod relay_cause_address_tests {
    /// A pairing is named by its own name; a fleet binding by the name the
    /// roster gives the device, since the fleet label names no device.
    #[test]
    fn a_fleet_binding_is_named_by_the_roster() {
        let fleet = crate::limits::FLEET_LINK_NAME;
        assert_eq!(super::relay_cause_address("studio", Some("other")), "studio");
        assert_eq!(super::relay_cause_address(fleet, Some("build-1")), "build-1");
        assert_eq!(super::relay_cause_address(fleet, None), fleet);
    }

    /// Both ends bind nonces only when both offers carried one, so each end
    /// decides the same from the same two offers.
    #[test]
    fn nonces_are_bound_only_when_both_offers_carry_one() {
        assert_eq!(super::race_nonces("mine", Some("theirs")), Some(("mine".into(), "theirs".into())));
        assert_eq!(super::race_nonces("", Some("theirs")), None, "this end sent none");
        assert_eq!(super::race_nonces("mine", None), None, "a one-shot's offer carries none");
        assert_eq!(super::race_nonces("mine", Some("")), None);
        let a = super::fresh_offer_nonce();
        assert_eq!(a.len(), 32);
        assert_ne!(a, super::fresh_offer_nonce(), "never reused");
    }

    /// A replayed offer says what the original said beyond its candidates.
    #[test]
    fn a_replay_keeps_the_offers_nonce_and_port() {
        let original = serde_json::json!({"type": "transport-offer", "addrs": [], "nonce": "n1", "port_fixed": true});
        // (no "v": an offer from before the protocol was numbered)
        let facts = super::PeerOffer::of(&original);
        assert_eq!(facts, super::PeerOffer { port_fixed: true, nonce: Some("n1".into()), version: None });
        let mut replay = super::buffered_offer_signal("sid", (vec![], None, None, None));
        facts.stamp(&mut replay["data"]);
        assert_eq!(super::PeerOffer::of(&replay["data"]), facts);
        assert_eq!(super::PeerOffer::of(&serde_json::json!({"nonce": ""})).nonce, None);
    }
}
