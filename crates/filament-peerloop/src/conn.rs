//! CONNECTION STATE: the peer-link table and its per-link record, presence, the
//! resilience bookkeeping, and `Conn` itself -- the orchestration state every
//! command's event loop manipulates. The host-free policy over that state is
//! re-exported from `filament-peerloop` further down.
//!
//! Lifted out of `main.rs` in two slices: 1a moved the state types and their
//! pure helpers, 1b moved `Conn`, `impl Conn` and the owner/principal helpers
//! that sit with them. The command surface deliberately stayed behind:
//! `send_cmd`, `recv_cmd`, `pair_cmd`, `async_main`'s dispatch and the daemon ctl
//! handlers are all still in `main.rs`, which is the only reader of the
//! `pub` items here.
//!
//! Layout mirrors the state it belongs to, not a new abstraction:
//!   Link / Presence / Rung / StallState / DirectPending   per-link and per-attempt state
//!   ResilienceState / RejoinState                          bookkeeping bags
//!   Conn + impl Conn                                      the link table and its policy
//!   promotion, principal, presentation decisions            pure helpers over the above
//!
//! Whole decisions left the file in slice 3 and are re-exported below:
//! the warm-hold machine, link_dead_for / link_has_live_for / direct_permitted /
//! ice_fallback_allowed, schedule_retry, the adoption matcher, and
//! the petname rule. Every call site here and in the command modules is unchanged.
//!
//! BACK-EDGES -- what a future peer-loop carve still owes. The terminal and the
//! machine's own facts no longer appear here as imports: `Conn` carries
//! `log: Arc<dyn LogSink>`, `host: Arc<dyn HostServices>` and
//! `present: Arc<dyn Presentation>` (traits defined in `filament-peerloop::host`
//! and `filament-peerloop::present`, implemented over the real CLI functions in
//! `cli/src/host_impl.rs`). Rendering (`ui::…`), config (`settings::get_str`),
//! devices.json, the owner key, the rendezvous channel, the roster snapshot, the
//! relay policy and the fleet-presence check all go through those fields now.
//! Two helpers whose callers live in frozen modules (`recv_cmd`,
//! `renewal_lifecycle`) are defined in `host_impl` and re-exported here.
//!
//! What is still imported, and why (see docs/design/libtunlion.md, "the rule
//! for what may leave"):
//!   - `crate::resilience` / `crate::link_manager`: PURE policy, no host opinion;
//!     they leave with `Conn` itself, not behind a trait.
//!   - `crate::local` / `crate::holepunch`: async network binding (a TCP listener,
//!     a STUN punch socket); their async surface does not fit a sync trait object.
//!   - `resolve_peer_identity`: operates on the CLI `Link` type and is called from
//!     frozen `recv_cmd`; the abstraction waits on the `Link` move.
//!   - `crate::test_hooks` and the FLEET/REJOIN constants: process/test facts, not
//!     host services.
mod builds;
mod digest;
mod direct;
mod heartbeat;
mod pacing;
pub use pacing::{BuildRole, Pace};
mod path_prober;
pub(crate) use heartbeat::VerdictBoard;
mod promote;
mod source_routing;
mod stall;
use crate::link_manager::liveness::{carries, writable};
#[cfg(test)]
use self::direct::{
    DIRECT_ANSWERED_BACKSTOP, MAX_RETIRED_ATTEMPTS, RETIRED_TOMBSTONE_TTL,
    direct_ladder_budget,
};
pub use self::direct::{
    BufferedOffer, DirectAdoption, DirectAuth, DirectAuthDomain, DirectGathered,
    DirectGathering, DirectPending, DirectRaceState, HeldSignals, RaceClaim, RetiredAttempt, StagedOffer,
};
use self::direct::{is_offer_data, supersedes_held};
pub use self::stall::{
    CONTROL_PROBE_BUDGET, DrainingPath, ResilienceState, Rung, StallState, UpgradeProbe,
    upgrade_principal,
};

pub use self::builds::{
    BuildDone, BuildPipeline, BuildPlan, BuildState, BuiltPeer, IceCache, RetiredIntent,
    SharedIceCache, StuckRetry,
};
#[cfg(test)]
use self::builds::{BuildCancel, BuildStart, Replace, lock_ice, stun_only_ice_config};
use self::builds::MAX_BUILD_EVENTS;
pub use self::digest::{DigestSurface, DigestTracker};
#[cfg(test)]
use self::digest::DIGEST_ABSENT_IDLE_GRACE;
pub use self::promote::{PromoteRole, PromoteState, Promotion, PromotionController};
pub use self::source_routing::{
    AckWatch, ClosingLink, LinkEvents, PathRefusal, PendingSource, RefusalOutcome, SourceRouting,
    deliver_refusal,
};
use self::source_routing::{QueueDrain, ev_weight};

use crate::host::{peer_entry, HostServices, Level, LogSink, Tone};
use crate::identity::resolve_peer_identity;
use crate::limits::{MAX_ATTEMPTS, REJOIN_WINDOW};
#[cfg(test)]
use crate::limits::STALL_MAX_REPAIRS;
use crate::link_manager::{LinkObs, Placement, Work, place};
use crate::present::{NoScreen, Presentation};
use crate::test_hooks;
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
use filament_transport::net::{self, Ev, Peer, Transport};

/// The host-free policy now lives in `filament-peerloop`; this module re-exports
/// it so the ~200 call sites spread across the command modules stay unchanged.
pub use crate::{
    AdoptSource, CodeAuthorityRefusal, CodeSession, CodeTransport, LinkPetname, WarmHold,
    active_binding_matches, code_authority_check, direct_permitted,
    ice_fallback_allowed, link_carries_for, link_dead_for, link_has_live_for, link_petname, match_adoption_source,
    peer_targetable, schedule_retry,
};
use anyhow::Result;
use serde_json::{Value, json};
use crate::sim_rt::{SimHashMap, SimHashSet};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use filament_transport::clock::Instant;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// An in-flight code transfer on its peer's current link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeContinuation {
    Holds,
    NoLink,
    Lost,
}

/// Link facts a cached verdict is keyed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CodeLinkKey {
    generation: u32,
    source: net::SourceId,
    direct: bool,
    attempt: Option<net::AttemptId>,
    /// A digest of the link's `expected_secret`, never the secret itself.
    secret_tag: u64,
}

/// The last link that held code authority.
#[derive(Default)]
pub struct CodeAuthorityCache {
    held: Option<(String, CodeLinkKey)>,
}

/// Why a direct attempt is being started. A bool pair gave four states, three
/// meaningful and one nonsense (`probe && promote` = "a test dial that tears
/// down a serving link", exactly what the guard exists to prevent), with
/// nothing rejecting it. Every expensive defect this week was a boolean-ish
/// value legal in the type system and wrong in the domain: a hardcoded
/// `answerer: true`, `has_flowed() -> true`, `expected_secret: None`. This
/// makes the meaningless combination unrepresentable instead of merely
/// unreachable-by-convention.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum DirectIntent {
    /// Never disturb a live link.
    Normal,
    /// Upgrade probe: bypass the live-link guard, but never drop.
    Probe,
    /// Post-PAKE promotion: dial alongside the serving WebRTC link, which is
    /// replaced only through the make-before-break handoff (`handoff`).
    Promote,
    /// Fleet auto-mesh: dial a same-owner device using the FLEET rendezvous
    /// secret as the transport MAC key. Behaves like `Normal` for teardown, but
    /// the resulting link is born UNPRIVILEGED: the fleet secret is shared by
    /// the whole fleet, so it proves MEMBERSHIP, not identity, and definitely
    /// not owner-equivalence. Identity arrives only with a verified
    /// `fleet-hello` (see cli/src/fleet.rs).
    Fleet,
}

/// An offer from a different peer connection than the one this responder
/// answered: both sides tagged, and the tags differ. Untagged senders (older
/// builds, browsers) never match, so they keep the renegotiation path.
fn new_peer_connection(answered: Option<u64>, offered: Option<u64>) -> bool {
    matches!((answered, offered), (Some(a), Some(o)) if a != o)
}
/// An offer from a LATER peer connection than the one this responder
/// answered. The tag is the sender's own generation counter, which only
/// rises within its session, and `from` is stamped by the server, so a newer
/// tag is that sid saying it replaced the connection this link rides (an
/// offerer installs a rebuilt connection by closing the old one). Each peer
/// connection has its own DTLS certificate, so the old responder can never
/// take the newer offer: `next_remote_fingerprint` refuses it.
fn newer_peer_connection(answered: Option<u64>, offered: Option<u64>) -> bool {
    matches!((answered, offered), (Some(a), Some(o)) if o > a)
}
/// How long `drop_link` lets a dropped link's last frames reach the peer
/// before it closes the QUIC connection under them.
pub(super) const DROP_CLOSE_GRACE: Duration = filament_transport::direct::DROP_CLOSE_GRACE;
/// One bound for a revoked link's last act: write the `link-revoked` refusal
/// and wait for the peer's `link-revoked-ack`. The link is already out of
/// routing when this starts, so the bound only decides how long the cut
/// transport stays open for that one frame; it never holds the event loop.
/// Kept equal to `DROP_CLOSE_GRACE` so a peer that never answers keeps the
/// transport no longer than an ordinary drop did.
const REFUSAL_ACK_BUDGET: Duration = DROP_CLOSE_GRACE;

/// The one notified close: write `frame` (a `link-revoked`) on `t`, wait for
/// the peer's ack within `budget`, then close `closing` and `peer`. A revoked
/// link (`drop_link_after_refusal`) and a refused candidate (`PathRefusal`)
/// both end here, so a path is never closed on a peer that was not told.
/// Runs off the event loop.
pub(super) struct NotifiedClose {
    pub(super) pid: String,
    pub(super) t: Arc<dyn Transport>,
    pub(super) frame: Value,
    pub(super) watch: Option<AckWatch>,
    pub(super) budget: Duration,
    pub(super) closing: Vec<Arc<dyn Transport>>,
    pub(super) peer: Option<Arc<Peer>>,
}

impl NotifiedClose {
    pub(super) async fn run(self, log: Arc<dyn LogSink>) {
        let outcome = deliver_refusal(self.t.as_ref(), &self.frame, self.watch, self.budget).await;
        #[cfg(feature = "sim")]
        crate::sim::link_trace::record(crate::sim::LinkEvent::CloseDone {
            at_ms: filament_transport::clock::now_ms(),
            nonce: self.frame["nonce"].as_str().unwrap_or("none").to_string(),
            outcome: outcome.describe().to_string(),
        });
        let why = self.frame["path_refusal"].as_str().map(|r| format!(" ({r})")).unwrap_or_default();
        log.debug(&format!("link-revoked to {}{why}: {}", self.pid, outcome.describe()));
        for t in self.closing {
            t.force_close();
        }
        if let Some(p) = self.peer {
            p.mark_closed();
            p.close().await;
        }
    }
}

fn refusal_nonce() -> String {
    let mut random = [0u8; 16];
    match getrandom::getrandom(&mut random) {
        Ok(()) => hex::encode(random),
        Err(_) => {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            format!("n{}", SEQ.fetch_add(1, Ordering::Relaxed))
        }
    }
}

/// Close what a dropped link owned. Never awaited in the event loop (F8):
/// the WebRTC peer is marked and closed on a task, the direct transports after
/// a short grace.
/// Does a dropped link's transport still owe its peer a close, delivered
/// after `DROP_CLOSE_GRACE` so a last frame written to it goes first? Not once
/// it has ended (its connection closed, lost, or latched dead): nothing it
/// holds can be delivered, and the grace only kept its socket open.
fn close_still_owed(t: &dyn Transport) -> bool {
    carries(t)
}

pub(super) fn close_dropped_link(old: Link) {
    // Never await close in the event loop (F8): mark + spawn.
    if let Some(p) = old.peer.clone() {
        p.mark_closed();
        tokio::spawn(async move { p.close().await });
    }
    // CLOSE the direct transports explicitly. Dropping the Link only
    // drops OUR Arc: the L3 overlay pump, the mesh accept loop, the
    // endpoint keeper and any warm stream hold their own clones, so the
    // QUIC connection stayed up and the peer never learned the link was
    // gone. It kept its own direct link for this pid and ignored our
    // WebRTC offers (no `peer` on its link to apply them to), our ladder
    // exhausted, and the cycle repeated forever: split-brain. Closing
    // sends ApplicationClose, the peer sees ConnectionLost, drops its
    // side and both ends re-converge.
    //
    // After a short grace, not at once: QUIC has no flush-on-close
    // (RFC 9000 s10.2), and several callers drop right after writing a
    // last frame on this link (the l2-close that answers a parked open,
    // a refusal). Closing immediately discarded that frame and the
    // client saw "no answer" instead of the reason. No-op for transports
    // without a connection to close (DataChannel, local).
    let (closing, ended): (Vec<Arc<dyn Transport>>, Vec<Arc<dyn Transport>>) = old
        .transport
        .into_iter()
        .partition(|t| close_still_owed(t.as_ref()));
    // A transport that ended has no frame left to deliver: closed and
    // released now, its socket with it.
    for t in ended {
        t.force_close();
    }
    if !closing.is_empty() {
        tokio::spawn(async move {
            tokio::time::sleep(DROP_CLOSE_GRACE).await;
            for t in closing {
                t.force_close();
            }
        });
    }
}

/// The local-discovery reservation that authenticated a LAN link.
///
/// `name` is the reservation name used for dedup/route matching. `device` is
/// the exact stored (name, secret) DEVICE binding, and is `None` for a LAN
/// fleet reservation: the shared rendezvous secret is membership evidence, not
/// a device binding, and must never enter revocation comparisons as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanBinding {
    pub name: String,
    pub device: Option<(String, String)>,
}

impl LanBinding {
    /// The device name this LAN reservation stands for, for dedup and for
    /// waiting on a link in flight, never for identity: a device binding's
    /// name; a fleet binding's dial target only while the link has verified
    /// no identity (`identified`). The fleet secret is held by every member,
    /// so a fleet dial of a device's remembered address is answered by
    /// whichever member holds that address (an address several machines
    /// carry, such as a container bridge's): once the link's hello names who
    /// answered, the dial target says nothing more about it. Pure.
    pub fn standing_for(&self, identified: bool) -> Option<&str> {
        if self.device.is_none() && identified {
            return None;
        }
        peer_name_of_binding(&self.name)
    }
}

/// Resolve a LAN reservation to the CURRENT store's canonical device name, only
/// for an exact authenticated DEVICE binding.
///
/// Pure so every consumer (warm routing, send's target selection, the daemon's
/// baseline transfer consent) uses one rule. Deliberately narrow:
/// * `device` is `None` for a fleet reservation, whose shared rendezvous secret
///   is membership evidence and must never name a device;
/// * the binding's `(name, secret)` must match one store record (name
///   case-insensitively, secret exactly) — a forgotten or re-paired device
///   matches nothing;
/// * the secret must not be in the session's revoked set;
/// * `secret_revoked` must say the matching record is live. `devices_load`
///   deliberately KEEPS revoked rows with their secret, so this is the
///   authoritative check that fails closed before the next revocation sweep.
///
/// Returns the store's casing of the name. This is a ROUTING name: it grants no
/// capability and never marks the link trusted or Proven.
pub fn authenticated_lan_device_name<'a, S: std::hash::BuildHasher>(
    binding: Option<&LanBinding>,
    devices: &'a [(String, String)],
    revoked: &HashSet<String, S>,
    secret_revoked: &dyn Fn(&str) -> bool,
) -> Option<&'a str> {
    let (bound_name, secret) = binding?.device.as_ref()?;
    if secret.is_empty() || revoked.contains(secret) {
        return None;
    }
    devices
        .iter()
        .find(|entry| {
            entry.0.eq_ignore_ascii_case(bound_name)
                && entry.1.as_str() == secret
                // `devices_load` keeps revoked rows (with their secret) so they
                // can be displayed/re-enabled. A revoked record is not a live
                // authority: resolution and consent fail closed NOW, not at the
                // next sweep.
                && !secret_revoked(entry.1.as_str())
        })
        .map(|entry| entry.0.as_str())
}

#[cfg(test)]
mod lan_resolution_tests {
    use super::*;

    fn store(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter()
            .map(|(n, s)| ((*n).to_string(), (*s).to_string()))
            .collect()
    }

    fn device_binding(name: &str, secret: &str) -> LanBinding {
        LanBinding {
            name: name.to_string(),
            device: Some((name.to_string(), secret.to_string())),
        }
    }

    fn live(_: &str) -> bool {
        false
    }

    #[test]
    fn an_exact_current_device_binding_resolves_to_the_stored_name() {
        let devices = store(&[("Laptop", "s1")]);
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "s1")),
                &devices,
                &HashSet::new(),
                &live
            ),
            Some("Laptop"),
            "routing uses the store casing, matched case-insensitively on the binding"
        );
    }

    #[test]
    fn a_repaired_or_wrong_secret_binding_resolves_nothing() {
        let devices = store(&[("laptop", "new")]);
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "old")),
                &devices,
                &HashSet::new(),
                &live
            ),
            None
        );
    }

    #[test]
    fn a_forgotten_binding_resolves_nothing() {
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "s1")),
                &[],
                &HashSet::new(),
                &live
            ),
            None
        );
    }

    #[test]
    fn a_revoked_binding_resolves_nothing() {
        let devices = store(&[("laptop", "s1")]);
        let revoked: HashSet<String> = ["s1".to_string()].into_iter().collect();
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "s1")),
                &devices,
                &revoked,
                &live
            ),
            None
        );
    }

    /// The store RETAINS a revoked record's pair secret (`certRevoked` /
    /// terminal `principalState`). That row must not resolve, even when the
    /// session's revoked-secret set is still empty (before the next sweep).
    #[test]
    fn a_revoked_record_with_a_retained_secret_resolves_nothing() {
        let devices = store(&[("laptop", "s1")]);
        let revoked_record = |secret: &str| secret == "s1";
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "s1")),
                &devices,
                &HashSet::new(),
                &revoked_record
            ),
            None
        );
    }

    #[test]
    fn a_fleet_reservation_never_names_a_device() {
        let devices = store(&[("laptop", "s1")]);
        let fleet = LanBinding {
            name: "laptop".into(),
            device: None,
        };
        assert_eq!(
            authenticated_lan_device_name(Some(&fleet), &devices, &HashSet::new(), &live),
            None,
            "the shared fleet rendezvous secret is membership evidence, not a device binding"
        );
    }

    #[test]
    fn an_empty_secret_resolves_nothing() {
        let devices = store(&[("laptop", "s1")]);
        assert_eq!(
            authenticated_lan_device_name(
                Some(&device_binding("laptop", "")),
                &devices,
                &HashSet::new(),
                &live
            ),
            None
        );
    }
}

/// Whether the identity proof `link` holds still binds the transport it rides
/// now: a proof made on a direct link's exporter holds only on that exporter,
/// and one made on DTLS fingerprints only while the link is still that WebRTC
/// channel (no channel binding). Sync, for [`crate::access_gate::peer_device_key`].
pub fn proof_holds(link: &Link) -> bool {
    let Some((proven, _)) = &link.identity_proven_fps else {
        return false;
    };
    let now = link.transport.as_ref().and_then(|t| t.proof_exporter()).map(|b| exporter_fps(&b));
    if proven.starts_with("EXPORTER ") {
        now.as_deref() == Some(proven.as_str())
    } else {
        now.is_none()
    }
}

/// What a link-bound identity proof (`0x03`) signs for `link`: its transport's
/// own channel binding when it has one (a direct link's TLS exporter, which a
/// relay terminating either leg cannot reproduce), else the DTLS fingerprints
/// of its WebRTC peer. Both ends read the same value off the same transport.
pub async fn proof_fps(link: &Link) -> Option<(String, String)> {
    transport_proof_fps(link.transport.as_ref(), link.peer.as_deref()).await
}

/// [`proof_fps`] of a transport `t` and the WebRTC peer `peer` that carries it
/// (when it is a WebRTC link): `t`'s channel binding when it has one, else the
/// peer's DTLS fingerprints. The binding is first hashed under its own label,
/// so the value an identity proof signs is never the one another use of the
/// same exporter signs.
pub async fn transport_proof_fps(
    t: Option<&Arc<dyn Transport>>,
    peer: Option<&filament_transport::net::Peer>,
) -> Option<(String, String)> {
    if let Some(binding) = t.and_then(|t| t.proof_exporter()) {
        let b = exporter_fps(&binding);
        return Some((b.clone(), b));
    }
    match peer {
        Some(p) => p.fingerprints().await,
        None => None,
    }
}

/// The identity-proof form of a channel binding: SHA-256 of
/// `tunlion-identity-link-v1\0` and the binding, as `EXPORTER <HEX>`.
pub fn exporter_fps(binding: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"tunlion-identity-link-v1\0");
    h.update(binding);
    format!("EXPORTER {}", hex::encode_upper(h.finalize()))
}

static NEXT_TRANSPORT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A process-unique transport id for a new or replaced transport. Monotonic and
/// never reused, unlike an allocator address.
pub fn next_transport_id() -> u64 {
    NEXT_TRANSPORT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// One refusal of a cut or revoked key ([`Conn::refuse_key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRefusal {
    pub pid: String,
    pub key: Option<[u8; 32]>,
    /// The name the peer claimed for itself, if it announced one.
    pub claimed: Option<String>,
}

impl Link {
    /// What carries this link: its direct route label once it adopted direct
    /// ("direct-quic", "holepunched", "relay via ..."), else "webrtc". The
    /// carrier, not the path kind: a WebRTC link over a same-host ICE pair
    /// reads "webrtc" here and "direct over lo" on the `route:` line. The
    /// word in every link line (`link_facts`) and in `receive --json`.
    pub fn carrier(&self) -> String {
        crate::daemon_ctl::route_label(self.direct, &self.direct_route, None, Some(net::ROUTE_WEBRTC.to_string()))
    }

    /// The device name its LAN reservation stands for now
    /// (`LanBinding::standing_for`): a fleet dial's target stops naming the
    /// link once the link verified who answered.
    pub fn lan_reservation_name(&self) -> Option<&str> {
        let identified = self.verified_name.is_some() || self.identity_device_pub.is_some();
        self.lan_binding.as_ref().and_then(|b| b.standing_for(identified))
    }

    /// Does this link ride a direct path between the two devices: a QUIC link
    /// whose route is direct (`direct-quic`, `holepunched`) and whose socket
    /// is not a relay allocation? A relayed QUIC link (`relay via ...`, the
    /// relay leg of the direct race) is a QUIC link (`direct` is set) but not
    /// a direct path, and a LAN route is neither. The one predicate for "this
    /// link's path is direct": the direct-flap memory counts only such a link.
    pub fn on_direct_path(&self) -> bool {
        self.direct
            && crate::route_kind::RouteKind::is_direct(&self.direct_route)
            && !self.transport.as_ref().is_some_and(|t| t.relayed())
    }

    /// Does this link's carrier end itself when the path goes silent? A QUIC
    /// link does (its idle timeout, `direct::IDLE_TIMEOUT`); a WebRTC data
    /// channel does not: it ends only on EOF, an error or a write the
    /// association never acknowledges, so a lost relay allocation or a dead
    /// ICE pair leaves it open, and silent, for good.
    pub fn carrier_ends_on_silence(&self) -> bool {
        self.direct
    }
}

pub struct Link {
    /// WebRTC peer connection. `None` for a rung-1 direct link (no ICE/DTLS
    /// negotiation, it rides authenticated QUIC), so every WebRTC-only call
    /// site (`handle_signal`, `fingerprints`, `restart_ice`, the watchdog's
    /// `is_connected`) is reachable only when this is `Some`.
    pub peer: Option<Arc<Peer>>,
    pub info: Value, // {id,name,uid} as last seen, enough to re-establish
    pub name: String,
    pub uid: Option<String>,
    pub transport: Option<Arc<dyn Transport>>,
    pub generation: u32,
    /// Immutable identity of the primary transport attempt that owns this link.
    /// Read by the event gate immediately before dispatch.
    pub source: net::SourceId,
    /// Direct readiness attempt that owns this link, if direct.
    pub attempt: Option<net::AttemptId>,
    pub attempts: u32,
    /// C12: proof-verified known device (per link, not global)
    pub trusted: bool,
    /// (name, secret) hypothesis to prove/verify on this link
    pub expected_secret: Option<(String, String)>,
    /// LAN-origin reservation identity. Separate from `expected_secret` so a
    /// LAN link mints no worker key or pair-proof hypothesis, while revocation,
    /// dedup and adoption can still see its exact device binding (device LAN
    /// only; never the fleet shared RV). A live binding makes the link the pair
    /// at adoption (`adopt_direct`).
    pub lan_binding: Option<LanBinding>,
    /// The devices.json PETNAME this link proved as. Set on a
    /// verified `pair-proof` (WebRTC) or at birth for a direct link (already
    /// identity-bound). `None` until proven. Capability lookups (e.g. the `shell`
    /// gate) MUST key on this, NOT on `name` (a presence display string that may
    /// not match a stored record).
    pub verified_name: Option<String>,
    /// C26: what the status roster shows for this peer
    pub presence: Presence,
    /// rung-1 (TUNLION_DIRECT): this link's transport is an authenticated direct
    /// QUIC connection, its pair-secret MAC already proved identity, so the
    /// post-channel DTLS pair-proof is skipped and the link is born trusted.
    pub direct: bool,
    /// Route label for a direct link (no WebRTC `route()` to query): `direct-quic`
    /// for rung-1, `holepunched` for rung-2. Ignored for WebRTC links.
    pub direct_route: String,
    /// When this link was established. Reported when an establish is refused
    /// over it (warm-hold no longer needs a pair-proof grace: it never asks to
    /// replace a live link at all).
    pub established_at: Option<Instant>,
    /// The far end said it is a daemon (`up`): its receive loop's `caps` on
    /// this link carried `"daemon": true`. Only such a link is a place for a
    /// warm-reuse request (`link_manager::serves_requests`); a command process
    /// of the same device (`shell`, `exec`, `send`) proves the same identity
    /// on a link of its own and answers none of them. Sticky for the link:
    /// a pid is one signaling session, so one process.
    pub peer_daemon: bool,
    /// Identity cert device_pub (set when identity-expose is verified).
    /// Only the identity machine (conn, identity, access_gate) reads this
    /// field; everyone else asks [`crate::access_gate::peer_device_key`] (a
    /// decision), [`crate::access_gate::link_named_keys`] (a teardown sweep) or
    /// [`Link::claimed_key`] (the key the identity machine holds, proven or
    /// not, for the caller that checks the binding itself). A guard test keeps
    /// it so.
    pub identity_device_pub: Option<[u8; 32]>,
    /// The device key this link proved by a verified overlay announce: the
    /// announce is signed by the overlay key (which is the device key) over
    /// this link's channel binding. Set only where the announce verified
    /// (`l3_verified`), so a link on an access channel that never paired
    /// still has a key the access engine can decide on. Never a name.
    pub announced_device_pub: Option<[u8; 32]>,
    /// A monotonic identity for this link's transport, assigned when the link
    /// is created and again whenever a DIFFERENT transport is attached. Never
    /// reused, so a proof can never carry over to a later transport.
    pub transport_id: u64,
    /// On which transport epoch this link already answered a verified prover
    /// with our own proof. One answer per EPOCH: a rebuilt transport is asked
    /// again, and a second answer on the same one would start a proof exchange
    /// between two honest peers.
    pub pair_proof_answered_epoch: Option<(u32, u64)>,
    /// Identity cert user_pub (set when identity-expose is verified).
    pub identity_user_pub: Option<[u8; 32]>,
    /// Binding strength of the identity fields (set alongside them).
    pub identity_binding: BindingStrength,
    /// Whether the identity fields are Pending, Resolved, or the peer
    /// explicitly answered that it holds no certificate after the code
    /// ceremony. The gate distinguishes an unfinished resolution (must hold,
    /// then fail closed) from an explicit anonymous code peer (transfer only).
    pub identity_state: IdentityState,
    /// Identity cert expiry (unix seconds). None = no cert resolved.
    pub identity_cert_expires: Option<u64>,
    /// The DTLS fingerprints (ours, theirs) the identity was proven on by a
    /// link-bound (`0x03`) proof. A proof holds only while the link's
    /// current fingerprints are these: a rebuilt transport proves again.
    pub identity_proven_fps: Option<(String, String)>,
    /// Principal kind: OwnerDevice or Delegated { caps }. A Delegated
    /// principal CANNOT exist without its ceiling — the compiler enforces it.
    pub principal_kind: PrincipalKind,
    /// The session's host facts. `resolve_peer_identity` reads the stored
    /// certificate and principal record through this, so `Link` never names a
    /// CLI module. It is the same object `Conn` carries.
    pub host: Arc<dyn HostServices>,
}

/// A daemon link a proven replacement superseded: the link is the one whose
/// transport is `transport_id`, the replacement the link on `by`, whatever
/// transport it carries (`recv::dispatch::supersession_holds`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supersession {
    pub transport_id: u64,
    pub by: String,
}

impl Link {
    /// The link carries `t` from now on. A DIFFERENT transport gets a new
    /// `transport_id` (never reused): everything keyed by it (the overlay
    /// route, the datagram pump's binding, a proof's epoch, the heartbeat
    /// verdict) sees a new transport, whatever path attached it. The same
    /// transport attached again keeps its id. The one writer of a newly
    /// attached transport; returns whether it was a different one.
    pub fn carry_transport(&mut self, t: Arc<dyn Transport>) -> bool {
        let same = self.transport.as_ref().is_some_and(|old| Arc::ptr_eq(old, &t));
        if !same {
            self.transport_id = next_transport_id();
        }
        self.transport = Some(t);
        !same
    }

    /// Start this link's identity over, as a link adopted in place does
    /// (`conn::direct`): an identity proof is bound to the link it was made
    /// on, so whatever this one proved before is dropped and the key is
    /// inferred and proved again. The one place outside the identity proofs
    /// that clears the claimed key.
    pub fn restart_identity(&mut self) {
        self.identity_device_pub = None;
        self.announced_device_pub = None;
        self.identity_user_pub = None;
        self.identity_binding = BindingStrength::None;
        self.identity_proven_fps = None;
        self.identity_state = IdentityState::Pending;
        self.identity_cert_expires = None;
    }

    /// The device key the identity machine holds for this link, whether or not
    /// it is proven on this link. NOT an authenticated key: a decision asks
    /// `access_gate::peer_device_key`, a teardown sweep `link_named_keys`. Use
    /// this only where the caller checks the binding (`identity_binding`,
    /// `gate_binding`) itself, and say so at the call.
    pub fn claimed_key(&self) -> Option<[u8; 32]> {
        self.identity_device_pub
    }

    /// The key this link names for a TEARDOWN SWEEP (a cut, a revocation, a
    /// lapsed access, a superseded link): any claim, proven or not, because a
    /// link that names a revoked key must close whatever its proof state. A
    /// decision never reads this (`access_gate::peer_device_key`).
    pub fn swept_key(&self) -> Option<[u8; 32]> {
        self.identity_device_pub
    }

    /// The key of a link a verified fleet hello admitted (no possession proof
    /// is recorded for it: the hello's certificate check is the proof).
    pub fn fleet_admitted_key(&self) -> Option<[u8; 32]> {
        self.fleet_admitted().then_some(self.identity_device_pub).flatten()
    }

    /// Was this link's identity proven by possession of the key on this link?
    /// The one place that compares the binding.
    pub fn is_proven(&self) -> bool {
        self.identity_binding == BindingStrength::Proven
    }

    /// The device key this link PROVED by possession, or `None` while the
    /// proof is absent, inferred, or lost. Not a decision about the device
    /// (that is `access_gate::peer_device_key`): the key a challenge, a cert
    /// renewal or a remember may be bound to.
    pub fn proved_key(&self) -> Option<[u8; 32]> {
        self.is_proven().then_some(self.identity_device_pub).flatten()
    }

    /// The pair secret this link is paired by: the one it expects (a dial, or
    /// a verified pair proof), else the one its authenticated LAN device
    /// binding holds. The record behind it is found by this secret, never by
    /// the name the link shows.
    pub fn pair_secret(&self) -> Option<&str> {
        self.expected_secret
            .as_ref()
            .map(|(_, s)| s.as_str())
            .or_else(|| self.lan_binding.as_ref().and_then(|b| b.device.as_ref()).map(|(_, s)| s.as_str()))
            .filter(|s| !s.is_empty())
    }

    /// The name to SHOW for this peer. A known device proves into its local
    /// petname (`verified_name`); show that, so one device reads consistently as
    /// (e.g.) `dvps` everywhere instead of flipping between the petname and the
    /// peer's broadcast display name (`name`, e.g. `Alice's server`). The
    /// broadcast name is the fallback only for an unverified / unknown peer.
    pub fn shown(&self) -> &str {
        self.verified_name.as_deref().unwrap_or(&self.name)
    }

    /// DISPLAY only, never a lookup key: the proven petname, else the petname
    /// this link is being dialed as (the known-device hypothesis, not yet
    /// proven), else the broadcast name. Progress lines read "ok <petname>"
    /// instead of a raw peer id or `user@host` for a device the user named.
    /// `shown()` stays as it is because last-seen and overlay naming key on
    /// it, and an unproven hypothesis must not touch a device record.
    pub fn label(&self) -> &str {
        self.verified_name
            .as_deref()
            .or(self.expected_secret.as_ref().and_then(|(n, _)| peer_name_of_binding(n)))
            .or(self.lan_reservation_name())
            .unwrap_or(&self.name)
    }

    /// ROUTING ONLY: the canonical stored name this link reaches when it carries
    /// an exact authenticated LAN DEVICE reservation that is STILL the current
    /// store's binding.
    ///
    /// This lookup itself sets nothing. Adoption uses it once to make a live
    /// LAN device link the pair (`adopt_direct`); routing (`reach`/`send` warm
    /// reuse) uses it to match a link the local handshake authenticated with
    /// that device's pair secret. A forgotten, revoked, re-paired or
    /// fleet-reserved link resolves
    /// nothing: the store lookup is exact on `(name, secret)` and the secret
    /// must not be in `revoked`.
    pub fn authenticated_device_name<'a, S: std::hash::BuildHasher>(
        &self,
        devices: &'a [(String, String)],
        revoked: &HashSet<String, S>,
        secret_revoked: &dyn Fn(&str) -> bool,
    ) -> Option<&'a str> {
        authenticated_lan_device_name(self.lan_binding.as_ref(), devices, revoked, secret_revoked)
    }

    /// The exact device secret this link is bound to: a pair-secret hypothesis,
    /// or an authenticated LAN device reservation. A LAN fleet reservation
    /// carries no device binding, so its shared rendezvous secret is never
    /// returned here.
    pub fn device_secret(&self) -> Option<&str> {
        self.expected_secret
            .as_ref()
            .map(|(_, secret)| secret.as_str())
            .or_else(|| {
                self.lan_binding
                    .as_ref()
                    .and_then(|binding| binding.device.as_ref())
                    .map(|(_, secret)| secret.as_str())
            })
    }

    /// Admit this link as a delegated (auth-key-enrolled) principal.
    /// Ensures caps are structurally tied to the Proven identity — a Delegated
    /// principal CANNOT exist without its ceiling.
    ///
    /// PERSISTENCE INVARIANT: a delegated device record writes its certificate,
    /// reconnect secret, principal kind, capability ceiling, and expiry in one
    /// atomic devices.json update. `resolve_peer_identity` restores the ceiling
    /// and clamps the certificate expiry before any owner-derived authorization.
    /// A same-owner certificate with no matching record fails closed as a
    /// delegated principal with an empty ceiling and expiry zero.
    /// Admit a same-owner FLEET device: identity proven, no ceiling, not owner.
    ///
    /// Deliberately NOT `admit_delegated`, which records an invitation
    /// ceiling. `trusted` stays false: it is the pair-proof flag, and a fleet
    /// link holds no pair secret. What the device may do is the access
    /// engine's decision over its proven key.
    pub fn admit_fleet(&mut self, owner_pub: [u8; 32], device_pub: [u8; 32], expires: u64) {
        self.identity_user_pub = Some(owner_pub);
        self.identity_device_pub = Some(device_pub);
        self.identity_binding = BindingStrength::Proven;
        self.identity_state = IdentityState::Resolved;
        self.identity_cert_expires = Some(expires);
        self.principal_kind = PrincipalKind::FleetSibling;
    }

    /// A key the access store counts a member (not one of the owner's devices)
    /// proved on this link by a hello: the link's identity is that key, found
    /// by key like any other. No fleet standing, no owner, no end of its own:
    /// the store ends a membership, and the cut closes the link.
    pub fn bind_mesh_member_key(&mut self, device_pub: [u8; 32]) {
        self.identity_device_pub = Some(device_pub);
        self.identity_binding = BindingStrength::Proven;
        self.identity_state = IdentityState::Resolved;
        self.announced_device_pub = Some(device_pub);
    }

    /// Identity bound by a verified fleet-hello: Proven possession of a cert
    /// chaining to our owner key, with `verified_name` resolved from that
    /// cert's device key (never a claimed name). That answers the question the
    /// shell fold's `trusted` term asks, "is this the device whose record
    /// grants it", as strongly as a pair MAC does. Deliberately NOT written
    /// into `trusted`, which also drives transfer auto-accept, vouching and the
    /// blanket `--shell` policy.
    /// Is this a fleet SIBLING link: certificate-admitted over the fleet channel
    /// (or a meeting place a verified sibling brokered), and NOT pair-proven?
    ///
    /// The principal kind alone does not say so. A verified `fleet-hello` also
    /// arrives over the owner's own PAIR link, and the hello arm admits that
    /// link with the fleet principal too. Rules written for siblings (the
    /// cut-on-revocation sweep, the transfer scope) must not touch a paired
    /// link, whose authorization is its pair secret: treating it as a sibling
    /// ended a delegated guest's held exec as "revoked" instead of "expired".
    /// `trusted` is the pair-proof flag, which a sibling link never sets.
    pub fn is_sibling_link(&self) -> bool {
        matches!(&self.principal_kind, PrincipalKind::FleetSibling) && !self.trusted
    }

    /// Admitted as a same-owner sibling by a verified fleet-hello
    /// (`admit_fleet`), with or without a record name yet. An identity proof
    /// alone never makes a link admitted: it keeps an admitted sibling one,
    /// and never makes one ([`crate::identity::principal_after_proof`]).
    pub fn fleet_admitted(&self) -> bool {
        matches!(&self.principal_kind, PrincipalKind::FleetSibling)
            && self.identity_binding == BindingStrength::Proven
            && self.identity_device_pub.is_some()
    }

    pub fn fleet_proven(&self) -> bool {
        // The rule lives in the crate (written once, shared with
        // `shell_gate::fleet_link_proven`); this is only the field extraction.
        crate::host::fleet_link_proven(
            matches!(&self.principal_kind, PrincipalKind::FleetSibling),
            self.identity_binding == BindingStrength::Proven,
            self.identity_device_pub.is_some(),
            self.verified_name.is_some(),
        )
    }

    pub fn admit_delegated(
        &mut self,
        owner_pub: [u8; 32],
        device_pub: [u8; 32],
        expires: u64,
        caps: Vec<String>,
    ) {
        // A delegated principal acts UNDER the owner's user identity (the auth
        // key issuer), so it presents user_pub = owner_pub. Its proven device
        // key is what the access engine decides on.
        self.identity_user_pub = Some(owner_pub);
        self.identity_device_pub = Some(device_pub);
        self.identity_binding = BindingStrength::Proven;
        self.identity_state = IdentityState::Resolved;
        self.identity_cert_expires = Some(expires);
        self.principal_kind = PrincipalKind::Delegated { caps };
        // NOTE: deliberately do NOT set self.trusted: it is the pair-proof
        // flag, and this link holds no pair secret.
    }
}

/// The CLI half of the petname rule: the two fields `filament_peerloop`'s
/// `link_petname` reads. The rule itself (verify first, else the dial hypothesis,
/// NEVER the broadcast display name) lives in the crate, so it cannot drift from
/// the warm-hold key that depends on it.
impl LinkPetname for Link {
    fn proven_petname(&self) -> Option<&str> {
        self.verified_name.as_deref()
    }

    fn dialed_petname(&self) -> Option<&str> {
        self.expected_secret.as_ref().and_then(|(n, _)| peer_name_of_binding(n))
    }
}

/// How long a sid the retry ladder gave up on stays retired from the
/// re-announce paths (`Conn::sid_retired`) the first time: 2 minutes,
/// doubling each time the same sid is retired again, up to
/// [`RETIRED_SID_TTL_CAP`]. Short at first on purpose (CONTRACT.md I-GAP): a
/// UDP/TURN outage of a couple of minutes exhausts both ends' ladders and
/// retires each end's sid on the other, and the re-adoption that follows the
/// TTL is the recovery; a sid that never answers backs off to one ladder per
/// half hour.
pub const RETIRED_SID_TTL: Duration = Duration::from_secs(2 * 60);
pub const RETIRED_SID_TTL_CAP: Duration = Duration::from_secs(30 * 60);

/// The heal-detection bound: a member whose retiring link had been live and
/// now holds no link is dialled again at least this often. A partition that
/// heals elsewhere makes no event here (the sid stays on signaling and
/// nothing signals), so only a dial finds the path back, and this is the
/// longest that takes; a local network change dials at once
/// (`member_redial_due`). 30 s: inside the rule book's settle bound (75 s,
/// proofs/rulebook/real.py BOUND) with a ladder and an exchange to spare,
/// where the 2 minute first window alone would not be. A member that never
/// answered keeps its full retirement window (`retired_sid_ttl`): a ladder
/// per half hour, never a fresh one every 30 seconds.
pub const MEMBER_HEAL_BOUND: Duration = Duration::from_secs(30);

/// The one member-redial decision: whether a member presence with no live
/// link is dialled now. Not retired: yes. Retired by an exhausted ladder
/// (`retired`: when, how many times): once its window has passed, the window
/// capped at [`MEMBER_HEAL_BOUND`] only when its retiring link `from_live`
/// (a link that had answered, now partitioned), or once the local network
/// changed after the retirement. A digest suppression with no retirement
/// record is never redialled here. Pure.
pub fn member_redial_due(
    suppressed: bool,
    retired: Option<(Instant, u32)>,
    from_live: bool,
    net_changed_at: Option<Instant>,
    now: Instant,
) -> bool {
    if !suppressed {
        return true;
    }
    let Some((at, level)) = retired else { return false };
    let ttl = retired_sid_ttl(level);
    let window = if from_live { ttl.min(MEMBER_HEAL_BOUND) } else { ttl };
    now.duration_since(at) >= window || net_changed_at.is_some_and(|c| c > at)
}

/// The retirement window for a sid retired `level` times before. Pure.
pub fn retired_sid_ttl(level: u32) -> Duration {
    RETIRED_SID_TTL
        .saturating_mul(1u32 << level.min(16))
        .min(RETIRED_SID_TTL_CAP)
}

/// How long a command waits on a known device with NO presence before saying
/// it may simply be offline (it keeps waiting until its own timeout).
pub const OFFLINE_HINT_AFTER: Duration = Duration::from_secs(5);

/// The one-time hint for a known device that has not appeared at all.
pub fn offline_hint(peer: &str) -> String {
    format!("tunlion: {peer} doesn't seem to be online. Is `tunlion up` running there?")
}

/// The one wording for an inbound open that arrived on a link with no
/// transport: nothing can be sent back, so it is logged and dropped. The caller
/// supplies the sink, so this carries the sentence and not the terminal.
pub fn dropped_no_transport(log: &dyn LogSink, pid: &str, what: &str) {
    log.say(&format!(
        "tunlion: {what} from {pid} dropped: its link has no transport attached, so nothing was sent back"
    ));
}

/// C26: per-peer presence for the static status roster.
#[derive(Clone, Copy, PartialEq)]
pub enum Presence {
    Connecting,
    Ready,
    Away,
    Reconnecting,
}

/// True when a link's label is an identifier rather than a name: the
/// signaling id or uid it was filed under, or a long run of hex (a key or id
/// a peer announced in place of a name). Shown to a person only under -v.
pub fn label_is_raw_id(label: &str, id: &str, uid: Option<&str>) -> bool {
    label == id
        || uid == Some(label)
        || (label.len() >= 16 && label.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
        || looks_like_session_id(label)
}

/// The route line for a direct link: its internal "direct-quic" label in the
/// words every other route uses ("direct over lo", "direct over eth0"), read
/// from the address the link is pinned to. Other labels pass through.
/// THE ONE WAY a binding's name names a link's peer (`Link::label`, the
/// dialed petname, the names a drop or a wait matches, the verified name a
/// pair binding gives, the name an adopted link is born with). A pairing's
/// binding, or a LAN device reservation, is named after the device it pairs
/// with. The fleet binding is not: its name ("fleet: unverified",
/// the fleet link name constant in `limits`) is a placeholder for the rendezvous secret the
/// whole fleet shares, and names no device. Read as a name, it labelled a
/// sibling "✓ fleet: unverified", and it became the overlay name of the
/// owner's own Linux peer on a Mac (an upgrade adopted with the fleet
/// binding), so the L3 gate counted the owner's traffic under
/// `fleet--unverified`, as another device's. Pure.
pub fn peer_name_of_binding(name: &str) -> Option<&str> {
    (!direct::is_fleet_binding(name)).then_some(name)
}

pub fn shown_direct_route(label: &str, t: &Arc<dyn Transport>) -> String {
    // A LAN-transport link at a public address is direct (`daemon_ctl::direct_label`).
    let label = crate::daemon_ctl::direct_label(label, t.remote_addr());
    match (label, t.remote_addr()) {
        ("direct-quic", Some(remote)) => filament_transport::net::direct_route_label(remote),
        // Met by local discovery, no server: "lan (direct over wlan0)".
        (filament_transport::lan::ROUTE_LAN, Some(remote)) => {
            format!("lan ({})", filament_transport::net::direct_route_label(remote))
        }
        _ => label.to_string(),
    }
}

/// A signaling session id by its shape: 20 base64url characters mixing upper
/// case, lower case and digits (`hNZONFIoto2k9bQ9ABGV`). A link can carry one
/// that is not its own key (the name it was filed under came from an earlier
/// session), so `label == id` missed it and a person read "ok
/// hNZONFIoto2k9bQ9ABGV" on the roster line. A device name of exactly that
/// shape is not a name anyone types. Pure.
pub fn looks_like_session_id(label: &str) -> bool {
    let count = |f: fn(&char) -> bool| label.chars().filter(|c| f(c)).count();
    label.len() == 20
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        // One digit, not two: the lab printed "ok DrUEPIADYWGghg6rAAVO", a
        // real session id with a single digit (and one in ~30 has none at
        // all, which the case mix below still has to carry).
        && count(char::is_ascii_digit) >= 1
        && count(char::is_ascii_uppercase) >= 3
        && count(char::is_ascii_lowercase) >= 3
}

/// Is a dropped link's departure worth a line? Not when another link to a
/// peer of the same name is still up: that was a stale duplicate, and "alpha
/// left" beside "ok alpha" is a contradiction on one line. An unnamed link
/// (empty name) is always news. Pure.
pub fn departure_is_news<'a>(name: &str, remaining: impl IntoIterator<Item = &'a str>) -> bool {
    name.is_empty() || !remaining.into_iter().any(|n| n == name)
}

/// The mark, tone and note a peer shows on the roster line. The link's verdict
/// decides whether the peer answers: a link whose WebRTC presence reads
/// `Ready` but whose heartbeat is not answered (Suspect) or gone (Down) is not
/// shown as fine, so the daemon log cannot contradict `devices`. Presence only
/// tells an answering link apart from one the peer stepped away from.
fn presence_glyph(
    p: Presence,
    verdict: crate::link_manager::liveness::Liveness,
    log: &dyn LogSink,
) -> (&'static str, Tone, &'static str) {
    use crate::link_manager::liveness::Liveness;
    if verdict.answering() {
        return match p {
            Presence::Away => ("●", Tone::Warn, "away"),
            _ => (log.glyph_ok(), Tone::Ok, ""),
        };
    }
    match verdict {
        Liveness::Suspect => ("●", Tone::Warn, "not answering"),
        Liveness::Down => ("◌", Tone::Warn, "reconnecting..."),
        _ => ("◌", Tone::Dim, "connecting..."),
    }
}

#[cfg(test)]
mod roster_glyph_tests {
    use super::*;
    use crate::link_manager::liveness::Liveness;

    /// The mark follows the verdict: a link WebRTC calls ready that the
    /// heartbeat no longer answers is not shown as fine.
    #[test]
    fn a_ready_link_whose_heartbeat_is_not_answered_is_not_shown_as_fine() {
        let log = crate::host::NoLog;
        let ok = presence_glyph(Presence::Ready, Liveness::Up { rtt_ms: 5 }, &log);
        assert_eq!(ok.2, "", "an answering link");
        for v in [Liveness::Suspect, Liveness::Down, Liveness::Proving, Liveness::Dialing] {
            let g = presence_glyph(Presence::Ready, v, &log);
            assert_ne!(g.0, ok.0, "{v:?} shown as an answering link");
            assert!(!g.2.is_empty(), "{v:?} says nothing");
        }
        assert_eq!(presence_glyph(Presence::Away, Liveness::Up { rtt_ms: 5 }, &log).2, "away");
    }
}

/// C18: browsers are mesh peers, they connect to EVERY room member. The CLI
/// must answer every offer politely or unanswered browsers wedge at
/// "connecting" (and their retry storms degrade the whole room). So: a links
/// MAP, every peer answered; SEND still aims transfers at one `active`
/// target; RECV accepts from any link, gated per-link by consent/trust.
const MAX_LINKS: usize = 16;


/// ORCHESTRATION: peer-absence / rejoin-grace bookkeeping, split out of the Conn
/// god-struct. Tracks the reconnect window we hold open for a vanished peer and a
/// peer's declared absence (C21 `brb`).
pub struct RejoinState {
    /// when set, we are holding a reconnect window open for a vanished peer.
    pub waiting_rejoin: Option<Instant>,
    /// How long the current rejoin window runs (set when it opens; depends on
    /// whether the peer declared `brb`).
    pub rejoin_window: Duration,
    /// (peer sid, until), the peer told us it's stepping away (C21).
    pub away: Option<(String, Instant)>,
}

/// Auto-warm size guard: warm at most this many roster peers (see `warm-max`).
/// Must stay under MAX_LINKS (16) so the auto tier can never starve on-demand,
/// inbound, or upgrade-probe links of link-table slots.
fn warm_max(host: &dyn HostServices) -> usize {
    host.settings_get_str("warm-max")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(12)
        .min(MAX_LINKS - 2)
}

/// The settings one warm-hold tick decides on (`warm-peers`, `warm-max`),
/// read in one go. Each is a read of the config file, so a
/// daemon loop that must not wait for the disk reads them off the loop with
/// the tick's [`StoreView`] and hands both to [`Conn::warm_hold_tick_with`].
#[derive(Debug, Clone, Default)]
pub struct WarmSettings {
    /// `warm-peers`, as stored (comma-separated), when set.
    pub warm_peers: Option<String>,
    /// `warm-max`, already bounded.
    pub warm_max: usize,
}

impl WarmSettings {
    /// Read the settings. Blocking: a config read per setting.
    pub fn read(host: &dyn HostServices) -> Self {
        WarmSettings {
            warm_peers: host.settings_get_str("warm-peers"),
            warm_max: warm_max(host),
        }
    }
}

pub use crate::link_manager::{WarmDecision, WarmLinkView, WarmRosterView, warm_decide};


/// What a fleet-hello's verdict says about admission (`Conn::note_fleet_hello`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloAdmission {
    /// The certificate is fine; the access store does not hold the key as a member.
    NotMember,
    /// Admitted as a member.
    Member,
    /// Refused another way (own key, cut, revoked), which retires the link itself.
    Refused,
}

/// Why a link is being dropped. Closed set: every `drop_link` caller
/// names its reason, and the verdict gate in `drop_link` refuses the
/// non-immediate ones against a link held Up. A source scan pins the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Admission refused, duplicate, or unverified-link eviction.
    Refused,
    /// Owner cut-off, revocation, or membership end.
    OwnerCut,
    /// The manager verdict is Down (closed or heartbeat-silent link).
    VerdictDown,
    /// A proven replacement takes over; the incumbent retires after it.
    ReplacementProven,
    /// A build/rebuild replaces a non-Up incumbent.
    Replaced,
    /// The stuck-attempt ladder ended (exhausted, departed, no offer).
    StuckLadder,
    /// A stream or control path wedged on a non-Up link.
    WedgedLink,
    /// The stall watchdog proved the data path wedged; teardown frees it.
    StallTeardown,
    /// Signaling departure: peer-left, digest absence, peer-initiated move.
    PeerGone,
    /// Test-hooks premature-close repro only. Absent from release builds.
    #[cfg(any(test, feature = "test-hooks"))]
    TestRepro,
}

impl DropReason {
    /// Reasons that may drop even a heartbeat-live link, immediately. The
    /// set is closed at exactly three: a security refusal, an owner cut, and
    /// a proven replacement. Everything else (stall teardown included) needs
    /// the verdict below Up, so a wedged-but-heartbeat-live link is replaced
    /// by a candidate built alongside, never torn down on ladder judgement.
    pub fn immediate(self) -> bool {
        let base = matches!(
            self,
            DropReason::Refused | DropReason::OwnerCut | DropReason::ReplacementProven
        );
        #[cfg(any(test, feature = "test-hooks"))]
        let base = base || matches!(self, DropReason::TestRepro);
        base
    }
}

pub struct Conn {
    pub transport_context: filament_transport::TransportContext,
    pub server: String,
    pub sio: filament_signal::Client,
    pub tx: mpsc::UnboundedSender<Ev>,
    pub my_uid: String,
    pub my_id: String,
    pub relay_only: bool,
    pub to_filter: Option<String>,
    pub links: SimHashMap<String, Link>,
    heartbeat: crate::link_manager::liveness::Registry,
    pass_gap: heartbeat::PassGap,
    /// The verdicts as the loop last said them, for sessions detached from it.
    pub(crate) verdict_board: heartbeat::VerdictBoard,
    /// When a link to each peer may be built again ([`Conn::may_build`]).
    pacing: pacing::BuildPacing,
    /// Moves whenever a link's verdict changes or a link leaves: what the
    /// overlay route ([`Conn::l3_route_link`]) is derived again on.
    link_epoch: u64,
    /// Warm exec requests held for a link still in flight (`hold_request`).
    /// Shared so a spawned warm-open task can re-hold a request whose link died
    /// under verification.
    held_execs: std::sync::Arc<std::sync::Mutex<HeldExecs>>,
    /// Links that just left, with the names/key they were known by, so a warm
    /// request arriving while their replacement is still connecting can wait
    /// for that replacement instead of failing with "no link".
    recently_dropped: std::sync::Mutex<Vec<RecentDrop>>,
    /// A starting daemon's wait on presence ([`PresencePending`]); None once
    /// it settled, and for a one-shot command, which never waits on it.
    presence: std::sync::Mutex<Option<PresencePending>>,
    pub roster: SimHashMap<String, Value>, // sid -> {id,name,uid} from welcome/peer-joined
    /// Local discovery (`filament_transport::lan`), when it is on for this
    /// session. Set by the loop after construction.
    pub lan: Option<filament_transport::lan::LanService>,
    /// Sibling links we have answered a local-discovery hello on, once each
    /// (`on_lan_hello`). Two siblings prove each other at different moments,
    /// so the first hello can reach a side that has not proven the sender yet
    /// and is dropped there; the answer to the other side's later hello
    /// carries it again. Cleared with the link.
    pub lan_hello_answered: SimHashSet<String>,
    /// LAN links this end dialed (the rest it accepted). Two siblings that
    /// dial each other at once get two links; the tie-break keeps the one the
    /// lower device key dialed (`lan_glue::lan_duplicates`). Cleared with the
    /// link.
    pub lan_dialed: SimHashSet<String>,
    pub active: Option<String>, // the transfer-target sid (send side)
    /// A code-claimed receive is bound to the peer that completed PAKE. The sid
    /// may change on signaling reconnect, so retain its install uid as well.
    /// Targeting only: authority is `code_session`.
    pub active_binding: Option<(String, Option<String>)>,
    /// The session the code ceremony confirmed (`receive <code>` and
    /// `send --code`): its exact sid, the DTLS fingerprint pair its
    /// confirmation bound, and the ceremony secret. Every code-path accept,
    /// consent and remember decision is `holds_code_authority`, which checks
    /// the peer's CURRENT link against it.
    pub code_session: Option<CodeSession>,
    pub next_gen: u32,
    /// Peer-absence / rejoin-grace state (the reconnect window + declared brb).
    pub rejoin: RejoinState,
    pub chunk_size: usize,
    pub digest: DigestTracker,
    pub sources: SourceRouting,
    /// Gate-18 Mode B: set TRUE by the recv loop, each tick, exactly when the
    /// transfer is COMPLETE and nothing is in flight (`completed>0 &&
    /// by_sid.is_empty() && !keep_open`). When it holds, `on_stuck` DROPS a
    /// stuck/lost link instead of re-establishing it: there is nothing left to
    /// fetch, so reconnect attempts are pointless and a sender that departs
    /// AFTER delivering every byte would otherwise FLAP the link forever
    /// (establish → connect → die → Stuck → establish ...), each cycle resetting
    /// `attempts` (so MAX_ATTEMPTS never caps it) and re-arming `expected_secret`
    /// (so `digest_says_alone` never holds), `conn.links` never empties and the
    /// quiet-exit never fires → RC=124 hang. Dropping the link empties
    /// `conn.links` and lets the quiet-exit fire. Recomputed PER TICK (never
    /// sticky) so a mid-transfer link (`by_sid` non-empty) always reconnects
    /// normally, kill-resume (gate 2) and the #28 deferred-drop (gate 11c)
    /// reconnect paths are untouched. Defaults false, so the send-side and
    /// connecting-phase `on_stuck` callers are unaffected.
    pub recv_done: bool,
    /// Links this receive cut because the access store freezes or removes
    /// their device, as (pid, display name). A one-shot receive reads them as
    /// refusals: its sender is gone and was told why, so nothing will come.
    pub cut_senders: Vec<(String, String)>,
    /// Refusals of a cut or revoked key, one per link it ended, with what was
    /// known when it was refused ([`Conn::refuse_key`]). Kept apart from the
    /// link, so a refusal is said once even when its link is gone before the
    /// loop says it.
    pub key_refusals: Vec<KeyRefusal>,
    /// Device keys peers were known by, keyed by pid and uid. Kept after the
    /// link ends so a redial decision can still ask the access store whether
    /// that device is frozen or removed.
    peer_device_keys: SimHashMap<String, [u8; 32]>,
    /// Links whose identity proof is of another tunlion version, as (pid,
    /// the line saying which side to update). A one-shot receive ends with
    /// it as a refusal instead of waiting for a proof that cannot come.
    /// (pid, the name the link is shown under, the line).
    pub version_refusals: Vec<(String, String, &'static str)>,
    /// rung-1 (TUNLION_DIRECT): in-flight direct-QUIC attempts, keyed by peer
    /// sid. While an attempt is pending we do NOT establish WebRTC for that peer
    /// (sequential, per the design review, avoids two transports racing to
    /// ChannelReady). On deadline expiry with no DirectReady the entry is
    /// dropped and the normal WebRTC `establish` runs; the fallback is unchanged.
    pub direct_pending: SimHashMap<String, DirectPending>,
    /// Links the peer refused, by the peer's name (or uid, or sid when it
    /// has neither): what it said, when, its typed code and the refusing
    /// device's key ([`HeldRefusal`]). `status` shows them until the peer
    /// links again, and a member's verb reads its peer's here (it has no cold
    /// path that could hear the refusal itself). Private: it is written by
    /// [`Conn::hold_refusal`] and read only through the one currency decision
    /// ([`refusal_is_current`]), so no reader sees a superseded refusal.
    refused: SimHashMap<String, HeldRefusal>,
    pub direct: DirectRaceState,
    pub promote: PromotionController,
    /// RESILIENCE bookkeeping (stall/relay/warm/upgrade); see ResilienceState.
    pub resil: ResilienceState,
    /// Is the rung-1 direct-QUIC path allowed for THIS session? Normally this is
    /// just `direct::direct_enabled()` (the TUNLION_DIRECT/TUNLION_L2 env gate),
    /// but ANY long-lived acceptor must ALSO take it even when those env vars are
    /// unset: the `up` daemon, which is the L2/ssh acceptor. An
    /// acceptor that doesn't silently drops the initiator's `transport-offer` AND
    /// builds its own WebRTC peer dialing back, colliding with the initiator's
    /// offer (GLARE), which for a shell stalls at "stuck while connecting" and
    /// for two mutually-known daemons loops the supersede churn and
    /// never settles to one link. Answering the direct dial instead is sequential,
    /// authenticated, and rides the reachable host candidate (e.g. the Tailscale
    /// link), so it neither glares nor depends on cross-NAT ICE. Set via
    /// `direct_ok_for`; `start_direct_inner` gates on this instead of the bare env
    /// check. One-shot send/recv/pair keep the bare `direct_enabled()` default.
    pub direct_ok: bool,
    /// Local transport for same-machine peers.
    pub local_port: Option<u16>,
    pub local_listener: Option<Arc<tokio::net::TcpListener>>,
    /// WARM-HOLD: keeps connections alive to recently-used and explicitly
    /// configured peers so `tunlion reach`/`ssh` is instant. Tracked per-peer
    /// with LRU eviction and exponential backoff on failures.
    pub warm_hold: WarmHold,
    pub builds: BuildPipeline,
    /// The injected terminal sink. Every line `Conn` renders goes through this
    /// instead of `crate::ui`, so the host can be a test capture or a daemon
    /// journal. See `filament_peerloop::host`.
    pub log: Arc<dyn LogSink>,
    /// The injected host facts. Every settings/devices/keystore/roster/relay
    /// read goes through this instead of a CLI import, so this state has no
    /// back-edge into the CLI and can later `git mv` into the crate.
    pub host: Arc<dyn HostServices>,
    /// The injected terminal presentation. The sticky line, a waiting question,
    /// transfer bars, OSC 52 and the raw-mode echo go through this instead of
    /// `cli::ui`, so a screen-less consumer gets the same loop with `NoScreen`.
    /// See `filament_peerloop::present`.
    pub present: Arc<dyn Presentation>,
    /// The device store as read off the loop for the event being handled
    /// (`StoreView`), or `None`: then every store question below reads the
    /// store. Set only through [`Conn::scope_store_view`], whose guard clears
    /// it when dropped, so a view never outlives the handler it was read for
    /// (nothing else the loop runs, `pump_builds` say, can see it).
    store_view: Arc<std::sync::Mutex<Option<Arc<StoreView>>>>,
    access_cache: crate::access_store::SharedAccessStore,
}

/// The scope of a [`StoreView`] set on a [`Conn`]: dropping it clears the
/// view. It holds the slot, not the `Conn`, so the handler keeps `&mut Conn`.
#[must_use = "the view is cleared when this is dropped"]
pub struct StoreViewScope {
    slot: Arc<std::sync::Mutex<Option<Arc<StoreView>>>>,
}

/// The view in `Conn::store_view`'s slot (a field read, so a caller holding
/// another field of the `Conn` mutably can still ask).
fn slot_view(slot: &std::sync::Mutex<Option<Arc<StoreView>>>) -> Option<Arc<StoreView>> {
    slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl Drop for StoreViewScope {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// How a kept peer is held: a pairing by the pair dial, a mesh member by the
/// fleet dial (see [`Conn::kept_warm_peers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmDial {
    Pair,
    Fleet,
}

/// One peer this device keeps linked, and the dial that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptPeer {
    pub name: String,
    pub dial: WarmDial,
    /// The pair secret of a pairing (None for a mesh member).
    pub secret: Option<String>,
}

/// The device store facts `Conn` asks while it binds and adopts links (the
/// paired devices, which of them have a revoked record, whether this device
/// holds a fleet secret), read in one go off the loop. A daemon loop that
/// must not wait for the disk reads one on the StoreLane after the event that
/// needs it arrived, and handles the event against it (`Conn::store_view`):
/// the decision is the one an inline read at that moment would have made.
#[derive(Debug, Clone, Default)]
pub struct StoreView {
    pub devices: Vec<(String, String)>,
    pub revoked_secrets: HashSet<String>,
    pub fleet_rv_present: bool,
    /// What identity resolution reads, per pair secret, when the read was made
    /// for an event that adopts a link (`read_with_identity`).
    pub identity: Option<HashMap<String, IdentityFacts>>,
    /// The store files themselves, when the read was made for an event whose
    /// handler decides through host reads too (a file offer's transfer gate):
    /// that decision runs under `recv::store::with_read_snapshot`.
    pub files: Option<Arc<crate::recv::store::ReadSnapshot>>,
}

/// A paired device's stored identity, as `identity::resolve_peer_identity`
/// reads it: its certificate, its delegated ceiling, and the principal record
/// behind that certificate.
#[derive(Debug, Clone)]
pub struct IdentityFacts {
    pub cert: Option<filament_id::DeviceCert>,
    /// The record's key is proven on each link, never inferred from it.
    pub proves_key: bool,
    pub ceiling: Option<Vec<String>>,
    pub principal: Option<crate::host::PersistedPrincipal>,
}

impl StoreView {
    /// Read the view. Blocking: a store read per fact.
    pub fn read(host: &dyn HostServices) -> Self {
        let devices = host.secret_holders();
        let revoked_secrets = host.revoked_secrets();
        StoreView {
            devices,
            revoked_secrets,
            fleet_rv_present: host.fleet_rv_present(),
            identity: None,
            files: None,
        }
    }

    /// [`StoreView::read`] plus each paired device's identity facts, for an
    /// event that adopts a link. Blocking.
    pub fn read_with_identity(host: &dyn HostServices) -> Self {
        let mut view = Self::read(host);
        let identity = host
            .pairings()
            .into_iter()
            .map(|p| {
                let key = p.key();
                let cert = host.cert_for_key(&key);
                let principal = cert.as_ref().map(|c| host.persisted_principal_for_cert(c));
                let proves_key = host.pairing_proves_key(&key);
                (p.secret, IdentityFacts { cert, ceiling: host.principal_ceiling_for_key(&key), principal, proves_key })
            })
            .collect();
        view.identity = Some(identity);
        view
    }
}

impl Conn {
    /// Moves whenever a link's verdict changes or a link leaves.
    /// Is the link installed on `pid` now the one a proof superseded? Only
    /// that link, on that transport: a new link or a new transport on the
    /// same pid is a link of its own (`recv::dispatch::supersede`).
    pub fn is_superseded(&self, pid: &str) -> bool {
        self.resil
            .superseded
            .get(pid)
            .is_some_and(|s| self.links.get(pid).is_some_and(|l| l.transport_id == s.transport_id))
    }

    pub fn link_epoch(&self) -> u64 {
        self.link_epoch
    }

    pub(crate) fn bump_link_epoch(&mut self) {
        self.link_epoch += 1;
    }

    /// Handle what follows against `view` until the returned scope is
    /// dropped. One scope at a time: a view is never stacked on another.
    pub fn scope_store_view(&self, view: Option<Arc<StoreView>>) -> StoreViewScope {
        let mut slot = self.store_view.lock().unwrap_or_else(|e| e.into_inner());
        debug_assert!(slot.is_none(), "a store view set while another is in scope");
        *slot = view;
        drop(slot);
        StoreViewScope { slot: self.store_view.clone() }
    }

    /// The view set for the event being handled, if any.
    pub fn store_view(&self) -> Option<Arc<StoreView>> {
        slot_view(&self.store_view)
    }

    /// The paired devices: from the event's [`StoreView`] when one is set,
    /// else read now.
    pub fn store_devices(&self) -> Vec<(String, String)> {
        match &self.store_view() {
            Some(v) => v.devices.clone(),
            None => self.host.secret_holders(),
        }
    }

    /// Is the record named `name` revoked? From the event's [`StoreView`]
    /// when one is set (a name it does not hold as paired has no revoked
    /// record there, which every caller also requires of a binding), else
    /// read now.
    pub fn store_secret_revoked(&self, secret: &str) -> bool {
        match &self.store_view() {
            Some(v) => v.revoked_secrets.contains(secret),
            None => self.host.revoked_secrets().contains(secret),
        }
    }

    /// Does this device hold a fleet secret? From the event's view, else now.
    pub fn store_fleet_rv_present(&self) -> bool {
        match &self.store_view() {
            Some(v) => v.fleet_rv_present,
            None => self.host.fleet_rv_present(),
        }
    }
}

/// Resolve `peer` (matched case-insensitively on the PROVEN `verified_name`, or
/// on an exact authenticated LAN DEVICE reservation that is still the current
/// store's binding) to a warm, alive link, preferring a direct one and then the
/// longest-lived (so a fresh one-shot `exec` link cannot displace the daemon's
/// stable link). The single resolver for every warm-reuse op (open + pty), so
/// the eligibility rule lives in exactly one place. A miss means the caller
/// falls back to a fresh establish, which is correct. Routing only: permission
/// is still the receiving capability gate's decision.
///
/// Moved here from `cli/src/daemon_ctl.rs`; it takes a [`Conn`] and returns a
/// transport pair, both of which this crate owns. The body now also resolves an
/// exact authenticated LAN DEVICE reservation (routing only; the link stays
/// untrusted and un-Proven).
#[cfg_attr(not(unix), allow(dead_code))]
/// How long after a link is established its identity proof counts as in
/// flight: a proof lands within seconds (median 2 s); a link still unproven
/// past this is not about to prove anything.
///
/// Why a bound, and why here: nothing else says which device a link is for
/// until it proves its key. The server's roster names no device key (by
/// design it learns none), so a link dialed from it, a fresh one still
/// proving, one that just dropped, and a starting daemon that has not heard
/// who is online are all waited on for this window and no longer. It is the
/// daemon's one bound on a hold ([`InFlight::deadline`]), and the deadline a
/// held answer states to its client (`answer_within_ms`).
pub const PROOF_IN_FLIGHT: std::time::Duration = std::time::Duration::from_secs(20);

/// What a warm request for a peer with no warm path waits on, and until
/// when: the in-flight link's own deadline, never a hold constant of the
/// request's. `Build`: a link for the peer is being built or proving; the
/// build ends it (Up, or the link leaves), and each of those moves the link
/// epoch, so a held request is looked at again then. A build is bounded too
/// (it proves within [`PROOF_IN_FLIGHT`] or is not going to, and the next one
/// is paced, `Conn::may_build`), so a hold on it states that deadline like
/// every other hold: a client never waits on an answer with no time.
/// `Unkeyed`: the only link being built that could be the peer is one that
/// has proved no key yet (it may be any device): a guess, so it is bounded
/// by the proof window from when the request was first held, never by that
/// build (another device's redial must not hold a request for an offline
/// one as long as it lasts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InFlight {
    Build,
    Until(Instant),
    Unkeyed,
}

impl InFlight {
    /// The hold deadline a request takes from it, given the deadline it
    /// already holds (`held`, None when first held). Always a deadline: a
    /// build's is the proof window from the first hold. A deadline once set
    /// is a promise the held answer told the client (`answer_within_ms`), so
    /// it is never moved later: what the request waits on next may end it
    /// sooner, never after.
    pub fn deadline(self, held: Option<Instant>, now: Instant) -> Instant {
        let wants = match self {
            InFlight::Build | InFlight::Unkeyed => now + PROOF_IN_FLIGHT,
            InFlight::Until(at) => at,
        };
        held.map_or(wants, |h| h.min(wants))
    }
}

/// A link that just left, with the peer names and key it was known by and
/// why it closed. One a replacement may follow (`replaced`) counts as in
/// flight for the proof window; every one gives a held request the reason
/// it is answered with.
struct RecentDrop {
    names: Vec<String>,
    key: Option<[u8; 32]>,
    at: Instant,
    why: String,
    replaced: bool,
}

/// What a starting daemon waits on before a device's missing link means
/// anything: the server's first channel digest (`heard`), then a link for
/// each sid it listed that this daemon links to on its own (`awaits`), at
/// most until `until`.
struct PresencePending {
    until: Instant,
    heard: bool,
    awaits: Vec<String>,
}

/// The requests held, and the link epoch they were last checked at.
#[derive(Default)]
struct HeldExecs {
    held: Vec<crate::control::Req>,
    checked_at: u64,
    /// A request was pushed from outside the loop: re-evaluate on the next
    /// pass even if no link epoch moved yet.
    dirty: bool,
}

impl Conn {
    /// Hold a warm request ([`crate::control::ReqKind::holdable`]) for a link that is
    /// still in flight. It is served again (`take_ready_held`) when a warm
    /// path exists or nothing is in flight for its peer any more; its
    /// deadline is the in-flight link's own (`link_in_flight`).
    pub fn hold_request(&self, mut req: crate::control::Req) {
        let now = Instant::now();
        if let Some((peer, hold_until)) = req.kind.holdable() {
            let held = *hold_until;
            *hold_until = link_in_flight(self, peer, now).map(|f| f.deadline(held, now));
        }
        let mut held = self.held_execs.lock().unwrap_or_else(|e| e.into_inner());
        held.held.push(req);
        // Checked at the epoch the caller saw it in flight at.
        held.checked_at = self.link_epoch;
    }

    /// A daemon starting: until it knows who is online and holds a link to
    /// each of them ([`Conn::note_presence_heard`]), every device's link
    /// counts as in flight, bounded by the proof window. Right after a
    /// daemon start an ssh or exec was answered "the daemon holds no link"
    /// in the milliseconds before the daemon had asked the server anything.
    pub fn await_first_presence(&mut self, now: Instant) {
        *self.presence.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(PresencePending { until: now + PROOF_IN_FLIGHT, heard: false, awaits: Vec::new() });
    }

    /// The first channel digest was handled: the devices it lists online
    /// that this daemon links to on their own (`awaits`, the sids whose link
    /// the channel's `known-peer` starts) are what presence still waits on.
    pub fn note_presence_heard(&mut self, awaits: Vec<String>) {
        if let Some(p) = self.presence.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            if !p.heard {
                p.heard = true;
                p.awaits = awaits;
            }
        }
    }

    /// While a starting daemon waits on presence, until when; None once it
    /// settled: the first digest was heard and every device it listed has a
    /// link here (being built, or up), or the window ran out. Settling is
    /// said once and forgotten.
    fn presence_in_flight(&self, now: Instant) -> Option<Instant> {
        let mut guard = self.presence.lock().unwrap_or_else(|e| e.into_inner());
        let p = guard.as_ref()?;
        let settled = now >= p.until || (p.heard && p.awaits.iter().all(|sid| self.links.contains_key(sid)));
        if settled {
            *guard = None;
            return None;
        }
        Some(p.until)
    }

    /// Does this device's store hold a pairing for `peer` (its label, or the
    /// key name a request goes under)? Read only while presence is pending.
    fn paired_here(&self, peer: &str) -> bool {
        self.host.pairings().iter().any(|p| {
            crate::device_name::name_matches(&p.label, peer) || crate::device_ref::DeviceRef::matches_key(peer, &p.key())
        })
    }

    /// Is a starting daemon still waiting on presence? Held requests are
    /// looked at on every pass until it settles (a link's creation moves no
    /// link epoch).
    fn presence_waiting(&self) -> bool {
        self.presence.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// How many requests are held for a link in flight.
    pub fn held_count(&self) -> usize {
        self.held_execs.lock().unwrap_or_else(|e| e.into_inner()).held.len()
    }

    /// A handle a spawned warm-open task can use to put a request back into
    /// the held queue when the link it verified died under it. The next loop
    /// pass re-evaluates it against the replacement link's up event.
    pub(crate) fn rehold_handle(&self) -> impl Fn(crate::control::Req) + Send + 'static {
        let held = self.held_execs.clone();
        move |req: crate::control::Req| {
            // Its deadline is taken again from what is in flight on the next
            // pass (`dirty`).
            let mut guard = held.lock().unwrap_or_else(|e| e.into_inner());
            guard.held.push(req);
            guard.dirty = true;
        }
    }

    /// The held requests that can be served again now: a warm path to their
    /// peer exists, nothing is in flight any more, or the hold ran out. One
    /// whose client has gone ([`crate::control::Req::client_gone`]) is
    /// dropped instead, never released.
    pub fn take_ready_held(&self, now: Instant) -> Vec<crate::control::Req> {
        let mut guard = self.held_execs.lock().unwrap_or_else(|e| e.into_inner());
        if guard.held.is_empty() {
            return Vec::new();
        }
        // Looked at again when a link's own state moved (its verdict changed,
        // a link left, its key or caps arrived: the link epoch) or a hold's
        // deadline came, and not otherwise.
        let deadline = guard.held.iter_mut().any(|req| req.kind.holdable().is_some_and(|(_, u)| u.is_some_and(|u| now >= u)));
        if !guard.dirty && guard.checked_at == self.link_epoch && !deadline && !self.presence_waiting() {
            return Vec::new();
        }
        guard.dirty = false;
        guard.checked_at = self.link_epoch;
        let mut ready = Vec::new();
        let mut waiting = Vec::new();
        for mut req in std::mem::take(&mut guard.held) {
            // Its client left while it was held: dropped here, never served
            // (a held exec would otherwise run on the peer for nobody).
            if req.client_gone() {
                self.log.debug(&format!("held {} request dropped: its client left", req.kind.kind()));
                continue;
            }
            let serve = match req.kind.holdable() {
                Some((peer, hold_until)) => {
                    if hold_until.is_some_and(|u| now >= u) || warm_link_for(self, peer).is_some() {
                        true
                    } else {
                        match link_in_flight(self, peer, now) {
                            // What it waits on now sets its deadline (a
                            // build that became a proving link, say).
                            Some(f) => {
                                *hold_until = Some(f.deadline(*hold_until, now));
                                false
                            }
                            None => true,
                        }
                    }
                }
                None => true,
            };
            if serve { ready.push(req) } else { waiting.push(req) }
        }
        guard.held = waiting;
        ready
    }

    fn note_recent_drop(&self, link: &Link, why: &str, replaced: bool) {
        let now = Instant::now();
        let mut drops = self.recently_dropped.lock().unwrap_or_else(|e| e.into_inner());
        drops.retain(|d| now.saturating_duration_since(d.at) < PROOF_IN_FLIGHT);
        let mut names = Vec::new();
        if let Some(n) = link.verified_name.as_ref() {
            names.push(n.clone());
        }
        if let Some(n) = link.expected_secret.as_ref().and_then(|(n, _)| peer_name_of_binding(n)) {
            names.push(n.to_string());
        }
        if let Some(n) = link.lan_reservation_name() {
            names.push(n.to_string());
        }
        if !link.name.is_empty() {
            names.push(link.name.clone());
        }
        if let Some(n) = link.info["name"].as_str() {
            names.push(n.to_string());
        }
        drops.push(RecentDrop {
            names,
            key: crate::access_gate::peer_device_key(link),
            at: now,
            why: why.to_string(),
            replaced,
        });
    }
}

/// Could this link be `peer` while it is still connecting? Uses every name it
/// carries (proven or dialed), its authenticated LAN reservation and any key
/// it has proved/announced; a display/roster name is a hint for waiting only,
/// never for routing or authority.
fn link_mentions_peer(l: &Link, peer: &str) -> bool {
    let name_match = |n: &str| crate::device_name::name_matches(n, peer);
    l.verified_name.as_deref().is_some_and(name_match)
        || l.expected_secret.as_ref().and_then(|(n, _)| peer_name_of_binding(n)).is_some_and(name_match)
        || l.lan_reservation_name().is_some_and(name_match)
        || name_match(&l.name)
        || l.info["name"].as_str().is_some_and(name_match)
        || crate::access_gate::peer_device_key(l)
            .is_some_and(|k| crate::device_ref::DeviceRef::matches_key(peer, &k))
}

/// Is a link for `peer` in flight? (`link_in_flight`)
pub fn replacement_connecting(conn: &Conn, peer: &str, now: Instant) -> bool {
    link_in_flight(conn, peer, now).is_some()
}

/// What a warm request for `peer` that found no warm path waits on: the one
/// decision every holdable request asks (exec, pty, send).
///   - A link that could be this peer is being built or proving (verdict
///     Dialing or Proving): until the build ends (`InFlight::Build`). A peer
///     that said it is away, or left signaling, has no build in flight.
///   - A live fresh link that could be it, not a warm path yet (key, caps or
///     heartbeat landing), or any proof in flight: until that link's proof
///     window ends.
///   - Its link just dropped and a replacement may follow: until the drop's
///     proof window ends.
///   - The daemon is starting and has not heard who is online yet
///     ([`Conn::await_first_presence`]): until it has, within the proof
///     window; never for a paired device, which has a cold dial.
/// A link being built with no proven key counts for a request by key only
/// as a guess (`InFlight::Unkeyed`: the proof window from the first hold),
/// and a live fresh one within its own proof window.
/// The latest deadline wins; `None` is nothing in flight.
pub fn link_in_flight(conn: &Conn, peer: &str, now: Instant) -> Option<InFlight> {
    use crate::link_manager::liveness::Liveness;
    // A link being built that has proved no key yet may be the device a
    // request names by its key (a member's link is dialed from the channel
    // roster, under no name of it): a hint for waiting only.
    let unkeyed_may_be = |l: &Link| crate::device_ref::DeviceRef::is_key_name(peer) && crate::access_gate::peer_device_key(l).is_none();
    // Asked first, on every look, so presence settles the moment it can. A
    // paired device is not waited for: its verb has a cold dial of its own
    // and must not sit out a starting daemon's presence window first.
    let presence = conn.presence_in_flight(now).filter(|_| !conn.paired_here(peer));
    let building = |may_be: &dyn Fn(&Link) -> bool| {
        conn.links.iter().any(|(pid, l)| {
            may_be(l)
                && !conn.is_away(pid)
                && !conn.builds.departed.contains(pid)
                && matches!(conn.link_liveness(pid), Liveness::Dialing | Liveness::Proving)
        })
    };
    if building(&|l| link_mentions_peer(l, peer)) {
        return Some(InFlight::Build);
    }
    if building(&unkeyed_may_be) {
        return Some(InFlight::Unkeyed);
    }
    let window = |at: Instant| (now.saturating_duration_since(at) < PROOF_IN_FLIGHT).then(|| at + PROOF_IN_FLIGHT);
    let alive = |l: &Link| l.transport.as_ref().is_some_and(|t| writable(t));
    let mut until: Option<Instant> = proof_in_flight_until(conn, now);
    if let Some(at) = presence {
        until = Some(until.map_or(at, |u| u.max(at)));
    }
    let mut later = |at: Option<Instant>| {
        if let Some(at) = at {
            until = Some(until.map_or(at, |u| u.max(at)));
        }
    };
    for l in conn.links.values() {
        if alive(l) && (link_mentions_peer(l, peer) || unkeyed_may_be(l)) {
            later(l.established_at.and_then(window));
        }
    }
    let drops = conn.recently_dropped.lock().unwrap_or_else(|e| e.into_inner());
    for d in drops.iter().filter(|d| d.replaced && drop_names_peer(d, peer)) {
        later(window(d.at));
    }
    until.map(InFlight::Until)
}

fn drop_names_peer(d: &RecentDrop, peer: &str) -> bool {
    d.names.iter().any(|n| crate::device_name::name_matches(n, peer))
        || d.key.is_some_and(|k| crate::device_ref::DeviceRef::matches_key(peer, &k))
}

/// Why the last link to `peer` closed, within the proof window: the reason a
/// held request is answered with when what it waited on ended without a
/// warm path.
pub fn last_close_of(conn: &Conn, peer: &str, now: Instant) -> Option<String> {
    let drops = conn.recently_dropped.lock().unwrap_or_else(|e| e.into_inner());
    drops
        .iter()
        .rev()
        .find(|d| now.saturating_duration_since(d.at) < PROOF_IN_FLIGHT && drop_names_peer(d, peer))
        .map(|d| d.why.clone())
}

/// The one answer to a warm request that found no warm path: hold it while
/// a link for its peer is in flight (`link_in_flight`), telling the client
/// it is held (`{"held": ...}`, so the client waits on the daemon's bound,
/// not its own), or answer `no_path` with why the last link closed.
pub async fn hold_or_answer_miss(conn: &Conn, mut req: crate::control::Req, what: &str, no_path: &str) {
    let now = Instant::now();
    let Some((peer, hold_until)) = req.kind.holdable() else {
        req.reject_miss(no_path).await;
        return;
    };
    let peer = peer.to_string();
    let held_out = hold_until.is_some_and(|u| now >= u);
    if !held_out {
        if let Some(f) = link_in_flight(conn, &peer, now) {
            // Relative to now: an absolute Instant in the trace differs from
            // run to run, so a simulated world logging one never replays.
            let held_for = match f {
                InFlight::Build => "until its build ends, within the proof window".to_string(),
                InFlight::Unkeyed => "while a link with no proven key is built, within the proof window".to_string(),
                InFlight::Until(at) => format!("for {} ms", at.saturating_duration_since(now).as_millis()),
            };
            conn.log.debug(&format!("{what}: '{peer}' held, its link is in flight ({held_for})"));
            // The answer's deadline: the client waits on it, not on a clock
            // of its own (`tunlion_client::read_past_held`).
            let by = f.deadline(*hold_until, now);
            let held = serde_json::json!({
                "held": "its link is in flight",
                "answer_within_ms": by.saturating_duration_since(now).as_millis() as u64,
            });
            crate::control::send_reply(&mut req.sock, &held).await;
            conn.hold_request(req);
            return;
        }
    }
    match last_close_of(conn, &peer, now) {
        Some(why) => req.reject_miss(&format!("{no_path} (its link closed: {why})")).await,
        None => req.reject_miss(no_path).await,
    }
}

/// Is a live link to a device's daemon still proving which device it is? A
/// link re-made after a network change is live seconds before its identity
/// proof lands, and until then it names no key, so a request by key misses
/// it. Only a link established within `PROOF_IN_FLIGHT` counts. Pure over
/// the links.
pub fn proof_in_flight(conn: &Conn, now: Instant) -> bool {
    proof_in_flight_until(conn, now).is_some()
}

/// [`proof_in_flight`], with the latest proof window end among such links.
fn proof_in_flight_until(conn: &Conn, now: Instant) -> Option<Instant> {
    conn.links.values().filter_map(|l| {
        let fresh = l.established_at.is_some_and(|at| now.saturating_duration_since(at) < PROOF_IN_FLIGHT);
        let alive = l.transport.as_ref().is_some_and(|t| writable(t));
        let key_known = crate::access_gate::peer_device_key(l).is_some();
        // Either its key is still being proven, or its key is proven and the
        // `caps` that says it is the device's daemon has not arrived (the
        // verdict is Up before it does).
        let proving = l.peer_daemon && l.identity_state != filament_cap::capability::IdentityState::Resolved && !key_known;
        let caps_pending = !l.peer_daemon && key_known;
        ((proving || caps_pending) && alive && fresh).then(|| l.established_at.map(|at| at + PROOF_IN_FLIGHT)).flatten()
    })
    .max()
}

/// Is a link still proving its identity, as `access-sync` must see it, and
/// until when? `access-sync` asks the links that are Up with a device key; a
/// link that is open but not proven yet (verdict Dialing or Proving with a
/// live transport, or a daemon link Up before its key lands) was left out of
/// both `confirmed` and `lost`, and the CLI said its device gets the change
/// "when it reconnects" though it held it 100 ms later. Such a link is waited
/// for within its proof window ([`PROOF_IN_FLIGHT`] from its
/// establishment): past it the link is not about to prove anything. A link
/// Up with no key that is not a daemon's (a browser) proves no device key
/// and is not waited for. Pure.
pub fn proving_until(
    alive: bool,
    liveness: filament_proto::link_liveness::Liveness,
    peer_daemon: bool,
    keyed: bool,
    established_at: Option<Instant>,
    now: Instant,
) -> Option<Instant> {
    let until = established_at? + PROOF_IN_FLIGHT;
    // Asked of the verdict, never matched on its states: a link the peer
    // answers on is proving only while a daemon's key has not landed; one
    // it does not answer on yet, but that may still be used, is proving.
    let proving = if liveness.answering() {
        peer_daemon && !keyed
    } else {
        liveness.usable_for_continuity()
    };
    (alive && proving && now < until).then_some(until)
}

/// [`proving_until`] for link `pid` of `conn`.
pub fn access_sync_proving_until(conn: &crate::conn::Conn, pid: &str, now: Instant) -> Option<Instant> {
    let l = conn.links.get(pid)?;
    proving_until(
        l.transport.as_ref().is_some_and(|t| writable(t)),
        conn.link_liveness(pid),
        l.peer_daemon,
        crate::access_gate::peer_device_key(l).is_some(),
        l.established_at,
        now,
    )
}

/// Can a link carry a membership change now, as `access-sync` decides it:
/// THE one answer for both which keyed links the sync tells and which told
/// links its reply waits on. A link with a transport whose peer is not known
/// gone carries it: Up, Suspect (a few beats unanswered) and Proving (a
/// redial being proven). Down and Dialing (no transport: a member whose
/// daemon stopped is redialled) do not; their members learn the change from
/// gossip when they reconnect, and only they are named so. The sync once
/// told only Up links while its reply waited on Suspect and Proving ones, so
/// a member silent for one beat was told nothing and named among the devices
/// that "will get the change when they reconnect" while its link stood.
/// Pure.
pub fn access_sync_carries(liveness: filament_proto::link_liveness::Liveness) -> bool {
    liveness.usable_for_continuity() && !matches!(liveness, filament_proto::link_liveness::Liveness::Dialing)
}

pub fn warm_link_for(conn: &Conn, peer: &str) -> Option<(String, Arc<dyn Transport>)> {
    let devices = conn.store_devices();
    warm_link_for_in(conn, peer, &devices, &|secret: &str| conn.store_secret_revoked(secret))
}

impl Conn {
    /// May this link carry a SEND to its target yet? Only a transport that
    /// authenticated itself, or a link that proved the device key:
    ///
    /// - a code ceremony authenticated the session;
    /// - a direct link is keyed by the pair secret (its QUIC handshake proved
    ///   possession);
    /// - a LAN link carries its authenticated device reservation;
    /// - anything else must reach an authenticated device key, which means the
    ///   peer proved the pairing secret over THIS link and passed the identity
    ///   possession challenge, or its overlay announce proved its key.
    ///
    /// A roster channel hash only says which link might be the device. It is a
    /// dial hint and never authority, so the matches on `expected_secret` that
    /// select a target do not satisfy this. Callers ask at the POINT OF USE,
    /// immediately before writing an offer or any file metadata.
    pub fn link_may_carry(
        &self,
        pid: &str,
        use_code: bool,
        target: Option<&(String, String)>,
    ) -> bool {
        if use_code {
            return true;
        }
        let Some(l) = self.links.get(pid) else { return false };
        if l.direct || l.lan_binding.is_some() {
            return true;
        }
        // A proved link may carry only as the TARGET: it must carry the
        // target's pair secret (the channel match that selected it), and the
        // peer must have proved possession over this link. A proved key alone
        // is never enough, so a refactor cannot widen this by accident.
        let Some((name, secret)) = target else { return false };
        // A record whose pair secret its own page can read (a browser,
        // `provesKey`) is proved only by the key-possession gate; a pair-secret
        // proof says nothing about the device there.
        if self.host.proves_key_for_secret(secret.as_str()) {
            return false;
        }
        if !self.link_matches_device(pid, name.as_str(), secret.as_str()) {
            return false;
        }
        let proven = crate::access_gate::peer_device_key(l);
        // When the store holds the target's key, the proved key must BE that
        // key. Hosts that expose no certificate fall back to "an authenticated
        // key over the target's secret", which is the binding the proof made.
        match self.host.pairing_by_secret(secret.as_str()).and_then(|p| self.host.cert_for_key(&p.key())) {
            Some(cert) => proven == Some(cert.device_pub),
            None => proven.is_some(),
        }
    }

    /// An identity for the exact transport a proof was verified on. A rebuilt,
    /// replaced or re-adopted transport has a different epoch, so a proof can
    /// never carry over to it. `(generation, monotonic transport id)`.
    pub fn transport_epoch(&self, pid: &str) -> Option<(u32, u64)> {
        let l = self.links.get(pid)?;
        Some((l.generation, l.transport_id))
    }

    /// A key the access store counts a member proved on `pid` by a hello: the
    /// link's identity is that key (`Link::bind_mesh_member_key`).
    pub fn bind_mesh_member(&mut self, pid: &str, key: [u8; 32]) {
        if crate::identity::binds_another_device(self, pid, &key).is_some() {
            return;
        }
        if let Some(l) = self.links.get_mut(pid) {
            l.bind_mesh_member_key(key);
        }
    }

    /// A verified overlay announce on `pid` proved `key` (the overlay key is
    /// the device key). Recorded on the link so the access engine can decide
    /// on it and a warm request can be placed by it; a link that already
    /// authenticated another key keeps it (`access_gate::identity_or_announced`).
    pub fn note_announced_key(&mut self, pid: &str, key: [u8; 32]) {
        if let Some(l) = self.links.get_mut(pid) {
            l.announced_device_pub = Some(key);
            self.bump_link_epoch();
        }
    }

    /// A verified `l3-announce` proves possession of its key on this link's
    /// channel: when the link has proved no key yet, that is its key. A key the
    /// link already proved is never replaced.
    pub fn prove_key_from_announce(&mut self, pid: &str, key: [u8; 32]) {
        if crate::identity::binds_another_device(self, pid, &key).is_some() {
            return;
        }
        if let Some(l) = self.links.get_mut(pid) {
            if l.identity_device_pub.is_none() {
                l.bind_mesh_member_key(key);
                self.bump_link_epoch();
            }
        }
    }

    /// A peer's `caps` arrived on `pid`: note whether the far end said it is
    /// the device's daemon (`"daemon": true`). Sticky: a pid is one process,
    /// so a later `caps` without it (an older build) does not unsay it.
    pub fn note_peer_caps(&mut self, pid: &str, caps: &Value) {
        if caps["daemon"].as_bool() == Some(true) {
            if let Some(l) = self.links.get_mut(pid) {
                l.peer_daemon = true;
                self.bump_link_epoch();
            }
        }
    }
}

/// Whether `link` may carry what is meant for the device its pair secret
/// names: always, unless that record's key proves itself (`provesKey`, a browser),
/// in which case only a link that proved exactly that key by possession, on
/// the DTLS fingerprints it has now (`current`: ours, theirs).
pub fn link_proves_recorded_key(
    host: &dyn HostServices,
    link: &Link,
    current: Option<(&str, &str)>,
) -> bool {
    let Some(secret) = link.pair_secret() else { return true };
    if !host.proves_key_for_secret(secret) {
        return true;
    }
    // Fail closed: a provesKey record with no bound key gates every link shut.
    let Some(key) = host.pairing_by_secret(secret).and_then(|p| host.cert_for_key(&p.key())).map(|c| c.device_pub) else {
        return false;
    };
    let same_link = match (&link.identity_proven_fps, current) {
        (Some((a, b)), Some((c, d))) => same_fps((a, b), (c, d)),
        _ => false,
    };
    link.identity_binding == BindingStrength::Proven && link.identity_device_pub == Some(key) && same_link
}

/// Two fingerprint pairs name the same link (either order, any case).
pub fn same_fps(x: (&str, &str), y: (&str, &str)) -> bool {
    let norm = |(a, b): (&str, &str)| {
        let (a, b) = (a.trim().to_ascii_uppercase(), b.trim().to_ascii_uppercase());
        if a <= b { (a, b) } else { (b, a) }
    };
    norm(x) == norm(y)
}

/// [`warm_link_for`] against a snapshot of the device store: `devices` as
/// `devices_load` returned it and `secret_revoked` answering from the same
/// read. Touches no store file, so a daemon loop that planned the snapshot
/// off the loop can ask it inline.
pub fn warm_link_for_in(
    conn: &Conn,
    peer: &str,
    devices: &[(String, String)],
    secret_revoked: &dyn Fn(&str) -> bool,
) -> Option<(String, Arc<dyn Transport>)> {
    with_link_observations(conn, devices, secret_revoked, |links| {
        match place(Work::Interactive, peer, links) {
            Placement::Reuse { pid } => {
                let t = conn.links.get(&pid)?.transport.clone()?;
                #[cfg(feature = "sim")]
                {
                    let link = conn.links.get(&pid);
                    let live = links.iter().find(|l| l.pid == pid).is_some_and(|l| l.alive);
                    let transport_dead = link.and_then(|l| l.transport.as_ref()).is_some_and(|t| !carries(t));
                    crate::sim::link_trace::record(crate::sim::LinkEvent::Placement {
                        at_ms: filament_transport::clock::now_ms(),
                        uid: conn.my_uid.clone(),
                        peer: peer.to_string(),
                        pid: pid.clone(),
                        live,
                        transport_dead,
                    });
                }
                Some((pid, t))
            }
            Placement::Establish => None,
        }
    })
}

/// Does any live link reach `peer` (its proven name, or an exact
/// authenticated LAN reservation), whichever process of that device holds
/// it? Dedup only (`Conn::has_link_to`): "a link to this device exists, do
/// not dial another". A request is placed by [`warm_link_for_in`], which also
/// needs the far end to be the device's daemon.
pub fn link_reaches_in(
    conn: &Conn,
    peer: &str,
    devices: &[(String, String)],
    secret_revoked: &dyn Fn(&str) -> bool,
) -> bool {
    with_link_observations(conn, devices, secret_revoked, |links| {
        links.iter().any(|l| crate::link_manager::eligible(l, peer))
    })
}

/// The link that carries device `key`'s overlay host route now
/// ([`crate::link_manager::route_link`] over every link as placement observes
/// it); `bound` is each link's verified announce binding.
/// Is this signal the peer's relay rescue for a direct link this end holds
/// with no WebRTC peer, so that this end builds the answering relay beside it?
/// Only an offer the peer made relay-only (`net::relay_only_offer`): an
/// ordinary establishment offer that a direct connection overtook arrives on
/// the same direct link, and answering it built a relay for a peer
/// connection the peer had already freed, which then displaced the healthy
/// direct link (mesh-matrix fleet_mixed step 18). Pure.
pub(crate) fn offer_rescues_direct_link(
    data: &Value,
    is_offer: bool,
    direct: bool,
    has_peer: bool,
    build_pending: bool,
) -> bool {
    is_offer && direct && !has_peer && !build_pending && net::relay_only_offer(data)
}

pub fn l3_route_link(conn: &Conn, key: &[u8; 32], bound: &dyn Fn(&str) -> Option<[u8; 32]>) -> Option<String> {
    with_link_observations(conn, &[], &|_| false, |links| {
        let pid = crate::link_manager::route_link(key, links, bound);
        #[cfg(feature = "sim")]
        if let Some(chosen) = &pid {
            let link = conn.links.get(chosen);
            let live = links.iter().find(|l| l.pid == chosen).is_some_and(|l| l.alive);
            let transport_dead = link.and_then(|l| l.transport.as_ref()).is_some_and(|t| !carries(t));
            crate::sim::link_trace::record(crate::sim::LinkEvent::Route {
                at_ms: filament_transport::clock::now_ms(),
                uid: conn.my_uid.clone(),
                pid: chosen.clone(),
                live,
                transport_dead,
            });
        }
        pid
    })
}

/// Observe every link once, as placement sees it, and hand the observations
/// to `f`.
fn with_link_observations<R>(
    conn: &Conn,
    devices: &[(String, String)],
    secret_revoked: &dyn Fn(&str) -> bool,
    f: impl FnOnce(&[LinkObs<'_>]) -> R,
) -> R {
    // Eligibility is "do I know WHO this link reaches", because the caller is
    // asking to route a request AT that peer. `l.trusted` is a narrower thing:
    // the pair-proof flag, which a fleet link never sets (its identity comes
    // from a verified certificate).
    // Testing only `trusted` made every fleet sibling ineligible for the warm
    // path, so `shell`/`open` fell through to a cold dial for a peer we hold no
    // secret for and reported it as unreachable while a healthy link sat right
    // there. A Proven identity binding answers the actual question.
    // NOTE: this decides ROUTING, not permission. What the peer may do to us is
    // still decided by the capability gate on the receiving side.
    // LAN device reservations are resolved here, once, from the CURRENT store
    // and the session's revoked set. They are routing names only (see
    // `Link::authenticated_device_name`); the link itself stays untrusted and
    // carries no capability. One observation per link, so the name and its pid
    // can never be paired from different iterations.
    // A superseded daemon link keeps only the sessions already riding it:
    // no route and no new placement is made on it
    // (`recv::dispatch::retire_superseded_daemon_links`).
    let observed: Vec<(&str, &Link, Option<String>)> = conn
        .links
        .iter()
        .filter(|(pid, _)| !conn.is_superseded(pid))
        .map(|(pid, l)| {
            (
                pid.as_str(),
                l,
                l.authenticated_device_name(devices, &conn.builds.revoked_bindings, secret_revoked)
                    .map(str::to_string),
            )
        })
        .collect();
    let links: Vec<LinkObs<'_>> = observed
        .iter()
        .map(|(pid, l, lan_device_name)| {
            // One link_online decision for devices, reach and exec: the link
            // is online at the registry's answering verdict (`link_answers`),
            // the same one `devices` lists by. Suspect is silence, not online:
            // continuity keeps a session's existing route, never a new
            // placement. An online link's last ACK is younger than the
            // suspect bound, inside the relay stale window, so its observed
            // idle is 0.
            let online = conn.link_answers(pid);
            LinkObs {
                pid: *pid,
                verified_name: l.verified_name.as_deref(),
                identity_known: l.trusted || l.identity_binding == BindingStrength::Proven,
                lan_device_name: lan_device_name.as_deref(),
                has_transport: l.transport.is_some(),
                alive: online,
                direct: l.direct,
                route: l.direct.then(|| crate::route_kind::RouteKind::parse(&l.direct_route)).flatten(),
                idle_ms: if online {
                    0
                } else {
                    l.transport.as_ref().map_or(u64::MAX, |t| t.idle_ms())
                },
                age_ms: l.established_at.map(|t| t.elapsed().as_millis() as u64),
                peer_daemon: l.peer_daemon,
                device_key: crate::access_gate::peer_device_key(l),
            }
        })
        .collect();
    f(&links)
}

impl Conn {
    /// Single constructor for the `pair`/`send`/`recv` command event loops, which
    /// built the identical ~17-field `Conn` literal three times (the only
    /// per-command differences are `relay_only`, `to_filter`, and the
    /// warm-standby default). Everything else is the fixed fresh-session state.
    /// `warm_standby_default` is the per-session-kind default that the
    /// `TUNLION_WARM_STANDBY` override (via `net::warm_standby_override`) can
    /// still force either way. NOTE: the long-lived `up` daemon loop keeps its
    /// own literal on purpose, it is a different (non-command) session.
    ///
    /// `transport_context` is the engine-owned transport settings/membership/DNS
    /// and public-IP state for every foreground and detached task this session
    /// starts. `HostServices` remains a separate (partly process-root) seam.
    pub fn for_command(
        transport_context: filament_transport::TransportContext,
        server: &str,
        sio: filament_signal::Client,
        tx: mpsc::UnboundedSender<Ev>,
        my_uid: String,
        relay_only: bool,
        to_filter: Option<String>,
        warm_standby_default: bool,
        direct_ok: bool,
        log: Arc<dyn LogSink>,
        host: Arc<dyn HostServices>,
    ) -> Self {
        Conn {
            transport_context,
            server: server.to_string(),
            sio,
            tx,
            my_uid,
            my_id: String::new(),
            relay_only,
            to_filter,
            links: SimHashMap::default(),
            heartbeat: crate::link_manager::liveness::Registry::default(),
            pass_gap: heartbeat::PassGap::default(),
            verdict_board: VerdictBoard::default(),
            pacing: pacing::BuildPacing::default(),
            link_epoch: 0,
            held_execs: std::sync::Arc::new(std::sync::Mutex::new(HeldExecs::default())),
            recently_dropped: std::sync::Mutex::new(Vec::new()),
            presence: std::sync::Mutex::new(None),
            roster: SimHashMap::default(),
            active: None,
            active_binding: None,
            code_session: None,
            next_gen: 0,
            rejoin: RejoinState {
                waiting_rejoin: None,
                rejoin_window: REJOIN_WINDOW,
                away: None,
            },
            chunk_size: net::MAX_DC_PAYLOAD,
            digest: DigestTracker::default(),
            sources: SourceRouting::default(),
            recv_done: false,
            cut_senders: Vec::new(),
            key_refusals: Vec::new(),
            peer_device_keys: SimHashMap::default(),
            version_refusals: Vec::new(),
            direct_pending: SimHashMap::default(),
            refused: SimHashMap::default(),
            direct: DirectRaceState::default(),
            lan: None,
            lan_hello_answered: SimHashSet::default(),
            lan_dialed: SimHashSet::default(),
            promote: PromotionController::default(),
            resil: ResilienceState {
                stall_repairs: SimHashMap::default(),
                rescue_hold: SimHashMap::default(),
                rescue_parked: SimHashMap::default(),
                superseded: SimHashMap::default(),
                relay_committed: SimHashSet::default(),
                draining: SimHashMap::default(),
                peer_done_early: SimHashMap::default(),
                peer_done_lanes: SimHashMap::default(),
                reproving: SimHashMap::default(),
                deferred_handoff: SimHashSet::default(),
                warm_standby: net::warm_standby_override().unwrap_or(warm_standby_default),
                warm_cutover: SimHashSet::default(),
                upgrade_probe: SimHashMap::default(),
                iface_snapshot: Vec::new(),
                net_changed_at: None,
                in_flight_since: SimHashMap::default(),
                direct_flap: SimHashMap::default(),
                flap_params: stall::direct_flap_params(),
                flap_committed: SimHashSet::default(),
                departed: SimHashSet::default(),
                name_devices: SimHashMap::default(),
            },
            direct_ok: direct_permitted(relay_only, direct_ok),
            local_port: None,
            local_listener: None,
            warm_hold: WarmHold::default(),
            builds: BuildPipeline::new(),
            log,
            host,
            present: Arc::new(NoScreen),
            store_view: Default::default(),
            access_cache: crate::access_store::SharedAccessStore::new(),
        }
    }

    pub fn set_access_cache(&mut self, cache: crate::access_store::SharedAccessStore) {
        self.access_cache = cache;
    }

    /// The receive loop's access-store cache (cheap to clone: shared state).
    pub fn access_cache(&self) -> &crate::access_store::SharedAccessStore {
        &self.access_cache
    }

    /// `device_pub`'s standing in the published cut snapshot
    /// ([`crate::access_store::PeerStanding`]).
    pub fn peer_standing(&self, device_pub: &[u8; 32]) -> crate::access_store::PeerStanding {
        self.access_cache.peer_standing(device_pub)
    }

    /// End `pid`'s link because its device is cut: the one cut, whichever step
    /// recognises the key first (its link, its hello, adoption, enrolment).
    /// The device is told why with the signed objects that cut it
    /// (`access_store::cert_revoked_frame`), so it learns its own standing,
    /// not only that a link closed; a sender riding the link is told too, and
    /// the refusal is recorded once ([`Conn::refuse_key`]). `hello`: the key
    /// and name a fleet hello proved and claimed, when the cut is its verdict.
    pub fn cut_link(&mut self, pid: &str, hello: Option<(&[u8; 32], &str)>) {
        use crate::access_store::PeerStanding;
        let access = self.access_cache.clone();
        // The key this link is refused for and its standing: the hello's, or
        // the first key the link names that the snapshot cuts.
        let (cut, standing) = match hello {
            Some((key, _)) => (Some(*key), access.peer_standing(key)),
            None => {
                let keys: Vec<[u8; 32]> =
                    self.links.get(pid).map(|l| crate::access_gate::link_named_keys(l).collect()).unwrap_or_default();
                match keys.iter().find(|k| access.peer_standing(k) == PeerStanding::Cut) {
                    Some(k) => (Some(*k), PeerStanding::Cut),
                    None => (None, keys.first().map_or(PeerStanding::Unknown, |k| access.peer_standing(k))),
                }
            }
        };
        // Only a device the owner cut is told it was revoked. A store this
        // device did not read just now (busy, or failed: `Unknown`) cuts
        // nobody: the link is refused (fail closed), but the peer is not told
        // it was revoked, nothing is recorded against its key, and no local
        // sender is told "revoked" (`cut_senders`): the link's end ends what
        // rides it. Told, a device that was never revoked recorded the
        // refusal and read "device revoked" (the owner's Mac on 0.9.9 state
        // under 0.9.10, closing build-1 every few seconds).
        if standing != PeerStanding::Cut {
            let shown = self.links.get(pid).map(|l| l.shown().to_string()).unwrap_or_else(|| pid.to_string());
            self.retire_link(pid, DropReason::Refused);
            self.log.say(&format!("closed the link to '{shown}': {}", crate::access_store::STANDING_UNKNOWN));
            return;
        }
        self.refuse_key(pid, cut, hello.map(|(_, claimed)| claimed));
        let f = crate::access_store::cert_revoked_frame(&access, cut.as_ref());
        let shown = self.links.get(pid).map(|l| l.shown().to_string()).unwrap_or_else(|| pid.to_string());
        if self.drop_link_after_refusal(pid, f) {
            self.cut_senders.push((pid.to_string(), shown.clone()));
        }
        self.log.say(&format!(
            "closed the link to '{shown}': frozen or removed in access store (device revoked)"
        ));
    }

    /// Hold the refusal a peer gave this device under `name`
    /// ([`record_refusal`]).
    pub fn hold_refusal(&mut self, name: String, held: HeldRefusal) {
        record_refusal(&mut self.refused, name, held);
    }

    /// The refused links `status` shows: the held refusals still current
    /// against the proven links held now ([`crate::daemon_ctl::refused_json`]).
    pub fn refused_json(&self) -> serde_json::Value {
        crate::daemon_ctl::refused_json(&self.refused, &crate::daemon_ctl::proven_peers(self))
    }

    /// Drop the held refusals a proven link held now has superseded
    /// ([`supersede_refusals`]). The daemon loop runs it every pass.
    pub fn drop_superseded_refusals(&mut self) {
        if self.refused.is_empty() {
            return;
        }
        let linked = crate::daemon_ctl::proven_peers(self);
        supersede_refusals(&mut self.refused, &linked);
    }

    /// Which device a refusal on `pid`'s link belongs to: THE decision, for
    /// every refusal held. A link that proved a key names it; else the store's
    /// pairing record the link was made for (`binding`, else the link's
    /// expected secret, else the binding its direct attempt was made with)
    /// gives that record's key; else, on a device in a fleet, the link is
    /// fleet-shaped and its peer is only the name it claims there; else
    /// nothing.
    /// A refusal decides nothing about access: it is the answer a verb shows.
    pub fn refusal_owner(&self, pid: &str, binding: Option<&(String, String)>) -> RefusalOwner {
        let link = self.links.get(pid);
        if link.and_then(crate::access_gate::peer_device_key).is_some() {
            return RefusalOwner::Proved;
        }
        let binding = binding
            .cloned()
            .or_else(|| link.and_then(|l| l.expected_secret.clone()))
            .or_else(|| link.and_then(|l| l.lan_binding.as_ref()).and_then(|b| b.device.clone()))
            .or_else(|| self.direct_pending.get(pid).map(|p| p.secret.clone()));
        let dialed = binding
            .as_ref()
            .and_then(|(_, secret)| self.host.pairings().into_iter().find(|p| &p.secret == secret));
        if let Some(p) = dialed {
            return RefusalOwner::Dialed(p.key());
        }
        // No pairing's secret binds the link: on a device in a fleet it is a
        // fleet-shaped link (`recv::fleet::link_is_shaped`), met on the fleet
        // channel or on the LAN with the fleet key, and its peer is only the
        // name it is known by there.
        if !self.store_fleet_rv_present() {
            return RefusalOwner::Unknown;
        }
        self.roster
            .get(pid)
            .and_then(|v| v["name"].as_str())
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| RefusalOwner::Claimed(n.to_string()))
            .unwrap_or(RefusalOwner::Unknown)
    }

    /// Why `pid`'s link was refused, while the link is held: its key exchange's
    /// refusal (another version, a peer without the exchange).
    pub fn link_refusal(&self, pid: &str) -> Option<String> {
        self.links.get(pid).and_then(|l| l.peer.as_ref()).and_then(|p| p.refusal())
    }

    /// Why a pairing ceremony's link was refused: the partner's link once the
    /// partner is known, else any link this command holds or held that was
    /// refused (a command's connection holds only its ceremony's links).
    pub fn ceremony_refusal(&self, partner: Option<&str>) -> Option<String> {
        match partner {
            Some(pid) => self.link_refusal(pid),
            None => self.links.keys().find_map(|pid| self.link_refusal(pid)),
        }
        .or_else(|| {
            let linked = crate::daemon_ctl::proven_peers(self);
            self.refused
                .iter()
                .filter(|(name, h)| refusal_is_current(name, h, &linked))
                .max_by_key(|(_, h)| h.at)
                .map(|(_, h)| h.why.clone())
        })
    }

    /// Record the refusal of a cut or revoked key on `pid`'s link, once per
    /// link it ends, with everything known now: the key, and the name the peer
    /// claimed (its hello's, else the name it announced in its presence; never
    /// a name this side gave the link). The loop says it.
    pub fn refuse_key(&mut self, pid: &str, key: Option<[u8; 32]>, claimed: Option<&str>) {
        if !self.links.contains_key(pid) || self.key_refusals.iter().any(|r| r.pid == pid && r.key == key) {
            return;
        }
        let claimed = claimed
            .map(str::to_string)
            .or_else(|| self.roster.get(pid).and_then(|p| p["name"].as_str()).map(str::to_string))
            .filter(|n| !n.is_empty());
        self.key_refusals.push(KeyRefusal { pid: pid.to_string(), key, claimed });
    }

    /// Remember the device key `pid` was known by, under its sid and uid, so
    /// the cut check survives the link the key was proved on. A display name
    /// is never an identity: a stranger may claim it.
    pub fn remember_peer_key(&mut self, pid: &str, key: [u8; 32]) {
        self.peer_device_keys.insert(format!("pid:{pid}"), key);
        let uid = self
            .roster
            .get(pid)
            .and_then(|v| v["uid"].as_str())
            .map(str::to_string)
            .or_else(|| self.links.get(pid).and_then(|l| l.uid.clone()));
        if let Some(uid) = uid {
            self.peer_device_keys.insert(format!("uid:{uid}"), key);
        }
    }

    /// The standing of the peer `pid` in the access store's cut snapshot
    /// ([`crate::access_store::PeerStanding`]): `Cut` when any key it is
    /// known by is cut, else `Unknown` when the snapshot could not say, else
    /// `Admitted`. Reads the link's keys (or another sid of the same
    /// device), then the keys remembered for its sid and uid. A name alone
    /// is never an identity.
    pub fn peer_standing_of(&self, pid: &str) -> crate::access_store::PeerStanding {
        self.peer_standing_with(pid, self.roster.get(pid))
    }

    /// [`Self::peer_standing_of`] with the presence entry `entry` (a
    /// known-peer event before it is filed in the roster).
    pub fn peer_standing_with(&self, pid: &str, entry: Option<&Value>) -> crate::access_store::PeerStanding {
        let entry = entry.or_else(|| self.roster.get(pid));
        let uid = self
            .links
            .get(pid)
            .and_then(|l| l.uid.clone())
            .or_else(|| entry.and_then(|v| v["uid"].as_str()).map(str::to_string));
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for (sid, link) in &self.links {
            if sid == pid || uid.as_deref().is_some_and(|u| link.uid.as_deref() == Some(u)) {
                keys.extend(crate::access_gate::link_named_keys(link));
            }
        }
        if let Some(k) = self.peer_device_keys.get(&format!("pid:{pid}")) {
            keys.push(*k);
        }
        if let Some(uid) = &uid {
            if let Some(k) = self.peer_device_keys.get(&format!("uid:{uid}")) {
                keys.push(*k);
            }
        }
        use crate::access_store::PeerStanding;
        let standings: Vec<PeerStanding> = keys.iter().map(|k| self.access_cache.peer_standing(k)).collect();
        if standings.contains(&PeerStanding::Cut) {
            PeerStanding::Cut
        } else if standings.contains(&PeerStanding::Unknown) {
            PeerStanding::Unknown
        } else {
            PeerStanding::Admitted
        }
    }

    /// Install the session's terminal presentation. The constructor leaves the
    /// inert [`NoScreen`] so a caller that renders nothing (a daemon journal, a
    /// library consumer, a test) is silent by default; the CLI command loop
    /// replaces it with its `ui` adapter, keeping the bytes identical.
    pub fn with_presentation(mut self, present: Arc<dyn Presentation>) -> Self {
        self.present = present;
        self
    }

    pub fn link(&self, pid: &str) -> Option<&Link> {
        self.links.get(pid)
    }

    /// [`proof_fps`] of link `pid`.
    pub async fn proof_fps(&self, pid: &str) -> Option<(String, String)> {
        match self.links.get(pid) {
            Some(l) => proof_fps(l).await,
            None => None,
        }
    }

    /// A NAME for this peer to show a person, never its signaling id: the
    /// link's label, else the name the server listed it under, when either is
    /// a name rather than an id. `None` when nothing but an id is known (a link
    /// built from a bare signal is filed under its id). DISPLAY only.
    pub fn display_name_of(&self, pid: &str) -> Option<String> {
        let uid = self.links.get(pid).and_then(|l| l.uid.clone()).or_else(|| {
            self.roster.get(pid).and_then(|r| r["uid"].as_str().map(String::from))
        });
        let named = |n: &str| {
            (!n.is_empty()
                && !label_is_raw_id(n, pid, uid.as_deref())
                && !self.links.contains_key(n))
            .then(|| n.to_string())
        };
        self.links
            .get(pid)
            .and_then(|l| named(l.label()))
            .or_else(|| self.roster_name(pid).and_then(named))
    }
    /// The presence name `pid` announced in its roster entry (a signaling
    /// frame, not a device record): the one reader of it.
    pub(crate) fn roster_name(&self, pid: &str) -> Option<&str> {
        self.roster.get(pid).and_then(|r| r["name"].as_str())
    }
    pub fn link_mut(&mut self, pid: &str) -> Option<&mut Link> {
        self.links.get_mut(pid)
    }
    fn active_link(&self) -> Option<&Link> {
        self.active.as_ref().and_then(|a| self.links.get(a))
    }
    pub fn is_active(&self, pid: &str) -> bool {
        self.active.as_deref() == Some(pid)
    }
    /// The gate-relevant identity fact for `pid`. A missing link is Pending,
    /// never anonymous: only an explicit identity-unavailable answer sets the
    /// anonymous state, and it is stored on the link that received it.
    pub fn identity_state_of(&self, pid: &str) -> IdentityState {
        self.links
            .get(pid)
            .map(|l| l.identity_state)
            .unwrap_or(IdentityState::Pending)
    }
    pub fn transport(&self) -> Option<Arc<dyn Transport>> {
        self.active_link().and_then(|l| l.transport.clone())
    }
    pub fn transport_of(&self, pid: &str) -> Option<Arc<dyn Transport>> {
        self.links.get(pid).and_then(|l| l.transport.clone())
    }

    /// The transports to answer a frame from `pid` on: the one whose source
    /// carried it (the primary, or a worker), then the link's current primary
    /// if that is a different one. Empty when the link is gone.
    pub fn reply_transports(
        &self,
        pid: &str,
        source: Option<net::SourceId>,
    ) -> Vec<Arc<dyn Transport>> {
        let Some(link) = self.links.get(pid) else {
            return Vec::new();
        };
        let carrying = match source {
            Some(s) if s == link.source => link.transport.clone(),
            _ => None,
        };
        let mut out: Vec<Arc<dyn Transport>> = carrying.into_iter().collect();
        if let Some(primary) = link.transport.clone() {
            if !out.iter().any(|t| Arc::ptr_eq(t, &primary)) {
                out.push(primary);
            }
        }
        out
    }

    /// #28: is the link keyed by `pid` actively moving transfer bytes right now?
    /// The data channel is independent of the signaling socket, so when a
    /// same-uid reconnect arrives as a new sid, superseding must NOT tear down
    /// an old link that's still flowing. A frozen-alive peer (gate 11's
    /// SIGSTOP'd receiver) stops stamping activity, so it reads as not-flowing.
    /// This is deliberately NOT the whole keep test any more: an idle shell is
    /// also not-flowing but is not broken. `old_link_survives_reconnect` asks
    /// the transport, and uses this only to protect an in-flight transfer.
    /// Threshold is overridable for deterministic gating
    /// (TUNLION_ADOPT_ACTIVE_MS); the 3 s default sits well above a healthy
    /// sub-100 ms inter-frame gap so a transient ICE blip can't masquerade as
    /// idle and let a spurious supersede through.
    /// A link whose data last moved within this bound is flowing. One rule
    /// with the stall watchdog: the bound is the configured stall threshold,
    /// so a link the watchdog has fired on is never also read as flowing.
    /// (A fixed 3 s sat above `TUNLION_STALL_MS` values under it, and an end
    /// whose ladder had fired discarded its own relay rescue as "the incumbent
    /// is up".) `TUNLION_ADOPT_ACTIVE_MS` still overrides, for gates.
    pub(super) fn flowing_bound_ms() -> u64 {
        std::env::var("TUNLION_ADOPT_ACTIVE_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(net::stall_ms)
    }

    fn link_flowing(&self, pid: &str) -> bool {
        let threshold = Self::flowing_bound_ms();
        self.transport_of(pid)
            .map(|t| t.idle_ms() < threshold)
            .unwrap_or(false)
    }

    /// C6/#28: may a same-uid reconnect leave `pid`'s existing link in place?
    ///
    /// This asks whether the TRANSPORT is still usable, not whether bytes moved
    /// in the last three seconds. `link_flowing` alone used to answer this, so
    /// every quiet-but-healthy link read as supersedable: a cosmetic signaling
    /// reconnect dropped an idle shell's direct link and the pty had to
    /// reattach. A shell that is sitting at a prompt is idle, not dead, and
    /// signaling is independent of the data plane.
    ///
    /// Two constraints keep the old behaviour where it was earning its keep:
    ///
    /// * Only a link at the registry's Up verdict is kept: a dead, closed,
    ///   half-closed or silent transport is never Up, so none is kept.
    /// * A transfer that is IN FLIGHT is protected only while it is moving. If
    ///   it has gone quiet, the reconnect is the recovery path: that is the
    ///   frozen-receiver supersede gate 11 asserts. Without this clause an idle
    ///   shell and a SIGSTOPped receiver would look identical here.
    ///
    /// The deferral is bounded by the verdict: a peer that stops answering
    /// heartbeats reads Suspect after 6 s and Down after 9 s, and the next
    /// KnownPeer/warm-hold tick rebuilds the link under the new sid.
    fn old_link_survives_reconnect(&self, pid: &str) -> bool {
        let Some(l) = self.links.get(pid) else {
            return false;
        };
        if l.transport.is_none() {
            return false;
        }
        // The registry's verdict, and nothing read off the transport here: Up
        // means the peer's daemon answered a heartbeat within the window, and
        // a transport that is closed, dead or half-closed is never Up.
        // Answering, not merely usable: a fresh link replacing a Suspect one
        // is an "is the peer answering now" decision, so a link that missed
        // its heartbeat is replaced.
        let usable = self.link_liveness(pid).answering();
        if !usable {
            return false;
        }
        if self.link_flowing(pid) {
            return true; // actively moving bytes: #28's original keep
        }
        // Quiet. With nothing in flight this is an idle link, not a broken one.
        // With a transfer in flight and no bytes moving it is stalled, and the
        // reconnect should replace it.
        !self.resil.in_flight_since.contains_key(pid)
    }

    /// A spent code authorizes exactly the peer its PAKE ceremony confirmed.
    /// A same-device signaling reconnect (same install uid, new sid) is not a
    /// replacement receiver, but it must not churn a live link either (#28):
    /// when the code peer's link is still usable, keep it and say so. Returns
    /// true when the reconnect was deliberately kept; false (including a dead
    /// or stalled link) means the caller must refuse the new sid, never
    /// supersede to it.
    pub fn code_reconnect_kept(&self, ceremony_peer: &str, peer_uid: Option<&str>) -> bool {
        let Some(uid) = peer_uid else {
            return false;
        };
        let Some(old) = self.links.get(ceremony_peer) else {
            return false;
        };
        if old.uid.as_deref() != Some(uid) {
            return false; // a different device, not this code's receiver
        }
        let name = old.name.clone();
        if self.old_link_survives_reconnect(ceremony_peer) {
            self.log
                .debug(&format!("{name} reconnected, keeping active link"));
            return true;
        }
        self.log.debug(&format!(
            "{name} reconnected on a spent code; refusing to replace the authenticated receiver"
        ));
        false
    }

    /// Attach a freshly-opened channel to its link and mark the peer Ready.
    ///
    /// Every `Ev::ChannelReady` arm opened with these same few lines, copied
    /// eight times with three different formattings. The tails genuinely differ
    /// per command, but this prologue never did, and a prologue that is retyped
    /// per call site is one that can drift per call site.
    ///
    /// `claim_active` asks for the peer to become the target if no target exists
    /// yet. Attaching the transport happens FIRST either way: claiming the slot
    /// while the link has no transport hands the caller a target it cannot send
    /// to. Returns true if this peer is now the active one.
    pub fn mark_ready(
        &mut self,
        pid: &str,
        t: &Arc<dyn Transport>,
        claim_active: bool,
    ) -> bool {
        if let Some(l) = self.link_mut(pid) {
            l.carry_transport(t.clone());
            l.presence = Presence::Ready;
        }
        self.note_link_connected(pid);
        // A promotion's lead end may have authenticated before its channel
        // opened; the transfer it is about to start must ride the gate.
        self.gate_for_promotion(pid);
        if claim_active && self.active.is_none() {
            self.active = Some(pid.to_string());
        }
        self.active.as_deref() == Some(pid)
    }

    /// May this peer become the TRANSFER TARGET? (Filters gate targeting,
    /// never answering, every peer still gets a polite link.) The rule is
    /// `filament_peerloop::peer_targetable`, unit-tested there; this method only
    /// reads the two fields it needs off `Conn`.
    fn targetable(&self, name: &str, peer_uid: Option<&str>) -> bool {
        peer_targetable(self.to_filter.as_deref(), &self.my_uid, name, peer_uid)
    }

    fn adoption_allowed(&mut self, peer_id: &str, source: AdoptSource) -> bool {
        match_adoption_source(&mut self.digest.suppressed_digest_adoptions, peer_id, source)
    }

    pub fn bind_active(&mut self, peer_id: &str) {
        let uid = self
            .links
            .get(peer_id)
            .and_then(|link| link.uid.clone())
            .or_else(|| {
                self.roster
                    .get(peer_id)
                    .and_then(|peer| peer["uid"].as_str().map(String::from))
            });
        self.active_binding = Some((peer_id.to_string(), uid));
        self.active = Some(peer_id.to_string());
        self.rejoin.waiting_rejoin = None;
    }

    /// Record the session a code ceremony confirmed with `sid`: the DTLS
    /// fingerprint pair `(mine, theirs)` its confirmation MAC bound, the
    /// ceremony secret, and the direct attempt its promotion armed
    /// (`start_direct_promote`, called just before; none when it armed
    /// nothing). Set once: a run confirms one ceremony, and a later call
    /// never moves the session to another sid or transport.
    pub fn bind_code_session(&mut self, sid: &str, fingerprints: (&str, &str), secret: &str) {
        if self.code_session.is_some() {
            self.log
                .debug("tunlion: code session already bound; keeping the confirmed one");
            return;
        }
        let promote_attempt = self
            .direct_pending
            .get(sid)
            .filter(|pending| pending.ephemeral)
            .map(|pending| pending.attempt);
        self.code_session = Some(CodeSession::new(sid, fingerprints, secret, promote_attempt));
    }

    /// Bind the confirmed ceremony as the code session of the link held under
    /// `pid`, whichever transport it is on: a WebRTC link by the DTLS
    /// fingerprints its confirmation bound, a direct QUIC link by the attempt
    /// and secret (`CodeTransport::Direct` judges those; it has no
    /// fingerprints, so none are recorded). Once; `false` while the link or
    /// its fingerprints are not there yet.
    pub async fn bind_ceremony_session(&mut self, pid: &str, secret: &str) -> bool {
        if self.code_session.is_some() {
            return true;
        }
        let fps = match self.links.get(pid) {
            None => return false,
            Some(l) if l.direct => (String::new(), String::new()),
            Some(l) => match &l.peer {
                Some(p) => match p.fingerprints().await {
                    Some(fps) => fps,
                    None => return false,
                },
                None => return false,
            },
        };
        self.bind_code_session(pid, (&fps.0, &fps.1), secret);
        true
    }

    /// Code authority for `pid` on its CURRENT link (`code_authority_check`):
    /// the exact sid the ceremony confirmed, on a WebRTC link whose DTLS
    /// fingerprints are the confirmed pair or the direct link that ceremony's
    /// own promotion attempt published with its secret. A uid, a roster
    /// entry or a replacement transport for the same sid is not enough.
    pub async fn code_authority(&self, pid: &str) -> Result<(), CodeAuthorityRefusal> {
        let fps = match self.links.get(pid) {
            Some(l) if !l.direct => match &l.peer {
                Some(p) => p.fingerprints().await,
                None => None,
            },
            _ => None,
        };
        self.code_authority_on(pid, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str())))
    }

    /// [`Conn::code_authority`] once a WebRTC link's DTLS fingerprints have
    /// been read (`webrtc_fps`, ignored for a direct link).
    fn code_authority_on(
        &self,
        pid: &str,
        webrtc_fps: Option<(&str, &str)>,
    ) -> Result<(), CodeAuthorityRefusal> {
        let transport = match self.links.get(pid) {
            None => CodeTransport::Absent,
            Some(l) if l.direct => CodeTransport::Direct {
                attempt: l.attempt,
                secret: l.expected_secret.as_ref().map(|(_, s)| s.as_str()),
            },
            Some(_) => CodeTransport::WebRtc(webrtc_fps),
        };
        code_authority_check(self.code_session.as_ref(), pid, transport)
    }

    /// [`Conn::code_authority`] as a decision, logging why at debug when it
    /// is refused (never the fingerprints or the secret).
    pub async fn holds_code_authority(&self, pid: &str) -> bool {
        match self.code_authority(pid).await {
            Ok(()) => true,
            Err(why) => {
                self.log.debug(&format!(
                    "tunlion: code authority refused for {pid}: {}",
                    why.reason()
                ));
                false
            }
        }
    }

    /// Continuation of a code transfer is bound to the code-authorized link.
    /// Only a holding verdict is cached, keyed by the link's generation,
    /// source, kind, attempt and secret digest.
    pub async fn code_continuation(
        &self,
        pid: &str,
        cache: &mut CodeAuthorityCache,
    ) -> CodeContinuation {
        let Some(l) = self.links.get(pid) else {
            return CodeContinuation::NoLink;
        };
        let secret_tag = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            l.expected_secret.as_ref().map(|(_, s)| s.as_str()).hash(&mut h);
            h.finish()
        };
        let key = CodeLinkKey {
            generation: l.generation,
            source: l.source,
            direct: l.direct,
            attempt: l.attempt,
            secret_tag,
        };
        if cache.held.as_ref().is_some_and(|(p, k)| p == pid && *k == key) {
            return CodeContinuation::Holds;
        }
        if self.holds_code_authority(pid).await {
            cache.held = Some((pid.to_string(), key));
            CodeContinuation::Holds
        } else {
            cache.held = None;
            CodeContinuation::Lost
        }
    }

    /// Whether a `known-peer` roster push for this pid can change nothing.
    /// The server re-pushes the roster on every (re)subscribe and sync tick,
    /// so a push for a link that is already live, bound to the same secret,
    /// and past any slot decision is a duplicate: `maybe_adopt` only repeats
    /// what the link's ChannelReady did, and `start_direct` has nothing to dial
    /// (its flap-cooldown commit is deferred to the next real dial, the moment
    /// it matters). A reconnect removes the link first, so a real re-dial is
    /// never skipped.
    pub fn roster_push_changes_nothing(
        &self,
        pid: &str,
        name: &str,
        secret: &str,
        uid: Option<&str>,
    ) -> bool {
        let Some(l) = self.links.get(pid) else { return false };
        if l.expected_secret.as_ref() != Some(&(name.to_string(), secret.to_string())) {
            return false;
        }
        if !l.transport.as_ref().is_some_and(|t| carries(t)) {
            return false;
        }
        // A stale link of the same install would be superseded: real work.
        if uid.is_some()
            && self
                .links
                .iter()
                .any(|(sid, other)| {
                    sid != pid && other.uid.as_deref().is_some() && other.uid.as_deref() == uid
                })
        {
            return false;
        }
        // Claiming a staged binding is real work.
        if self.builds.pending_bindings.contains_key(pid) {
            return false;
        }
        // The one remaining side effect is claiming a free or deferred slot.
        match self.active.as_deref() {
            None => false,
            Some(a) => !self.digest.deferred_left.contains_key(a),
        }
    }

    /// Track a roster entry and (re)connect to it. `want_active` marks it as
    /// the intended transfer target if it passes the target filters and no
    /// target exists yet. Returns true if this peer is (now) the active one.
    pub async fn maybe_adopt(&mut self, v: &Value, want_active: bool) -> Result<bool> {
        self.maybe_adopt_from(v, want_active, AdoptSource::Contact)
            .await
    }

    pub async fn maybe_adopt_from(
        &mut self,
        v: &Value,
        want_active: bool,
        source: AdoptSource,
    ) -> Result<bool> {
        let peer_id = v["id"].as_str().unwrap_or_default().to_string();
        let peer_uid = v["uid"].as_str().map(|s| s.to_string());
        let name = v["name"].as_str().unwrap_or("peer").to_string();
        if peer_id.is_empty() || peer_id == self.my_id {
            return Ok(false);
        }
        if !self.adoption_allowed(&peer_id, source) {
            return Ok(false);
        }
        if test_hooks::fail_adopt() {
            anyhow::bail!("ICE config: injected adoption failure (TUNLION_TEST_FAIL_ADOPT)");
        }
        // NOTE: same-install peers (our own daemon) are filtered at the
        // KnownPeer call sites, NOT here, room discovery must keep working
        // between two processes of one machine (loopback self-send is the
        // first thing every new user tries).
        self.builds.departed.remove(&peer_id);
        self.roster.insert(peer_id.clone(), v.clone());
        let standing = self.peer_standing_of(&peer_id);
        if standing.refuses() {
            self.log.debug(&format!("tunlion: ADOPT peer={peer_id} skipped: {standing}"));
            return Ok(false);
        }
        self.log.debug(&format!(
            "tunlion: ADOPT peer={peer_id} source={source:?} want_active={want_active}"
        ));

        // C6: same device on a NEW sid, supersede the stale link.
        let stale: Option<String> = self
            .links
            .iter()
            .find(|(sid, l)| l.uid.is_some() && l.uid == peer_uid && **sid != peer_id)
            .map(|(sid, _)| sid.clone());
        if let Some(old_sid) = stale {
            // #28/C6: the same device reconnected its signaling socket (fresh
            // sid). That is COSMETIC while the old link's transport can still
            // carry bytes: an idle shell at a prompt is alive, even though no
            // byte moved recently. Only a dead/absent/quiet-relay transport, or
            // a transfer that went quiet mid-flight, justifies a supersede.
            if self.old_link_survives_reconnect(&old_sid) {
                // Observable so a gate can assert the keep happened (true
                // positive), not merely that no supersede line appeared. The
                // old sid keeps serving and no link is created for the new sid.
                self.log.debug(&format!("{name} reconnected, keeping active link"));
                return Ok(self.is_active(&old_sid));
            }
            self.log.debug(&format!("{name} reconnected, superseding old link"));
            let was_active = self.is_active(&old_sid);
            let secret = self
                .links
                .get(&old_sid)
                .and_then(|l| l.expected_secret.clone());
            self.drop_link(&old_sid, DropReason::Replaced);
            if let Some((name, secret)) = &secret {
                self.note_binding(&peer_id, (name.clone(), secret.clone()));
            }
            // The routing slot follows the same device across its reconnect (a
            // transfer must not lose its target), but the proof does NOT: every
            // offer and accept is gated on the replacement transport's own
            // epoch, so an unproven replacement carries nothing.
            if was_active {
                self.note_active(&peer_id);
            }
            self.establish_as(v.clone(), None).await?;
            return Ok(self.is_active(&peer_id));
        }

        if !self.links.contains_key(&peer_id) {
            if self.links.len() >= MAX_LINKS && !self.evict_retrying_link(&peer_id) {
                self.log.debug(&format!(
                    "tunlion: ADOPT-REFUSED peer={peer_id}: link cap ({MAX_LINKS}) reached"
                ));
                return Ok(false);
            }
            self.establish_as(v.clone(), None).await?;
        } else if let Some(binding) = self.builds.pending_bindings.get(&peer_id).cloned() {
            // The establish below is skipped because a link already exists, so
            // this is the LAST chance to act on the claim: a live link with no
            // binding yet cannot claim the target slot and would otherwise
            // never be announced again. Reuse it -- bind the store-authorized
            // device and re-announce the transport it serves, with that
            // transport's own immutable source. No-op once the link is bound.
            self.claim_live_unbound_link(&peer_id, Some(binding));
        }
        // #28: a deferred-active slot is claimable. When the active link got a
        // peer-left but is still flowing, we keep `active` pointing at it (so a
        // same-uid reconnect's supersede still sees it active, and the live
        // transfer's offer/exit machinery is undisturbed). But a DIFFERENT-uid
        // replacement (gate 2: hard-killed receiver, fresh recv) must still be
        // able to take over, otherwise the deferred link squats the slot until
        // the reap, and the replacement (whose ChannelReady already fired) never
        // gets promoted or offered the file. Treating a deferred active as
        // "claimable" promotes the replacement at peer-joined, before its
        // ChannelReady, so the offer goes out on the same baseline path.
        let active_deferred = self
            .active
            .as_ref()
            .is_some_and(|a| self.digest.deferred_left.contains_key(a));
        // A code-receive binding hands the slot only to the exact sid whose
        // ceremony confirmed; a new sid (even the same install) needs a fresh
        // code. No binding (every non-code path): unchanged.
        let binding_allows = self
            .active_binding
            .as_ref()
            .is_none_or(|binding| active_binding_matches(binding, &peer_id));
        if want_active && !binding_allows {
            self.log.debug("tunlion: ADOPT refused: peer is not the authenticated code sender");
        }
        // A send target must be a link that can actually carry the send: a
        // roster channel hash can make a link look like the device, so claiming
        // the slot on adoption is what let an unproven session take the target
        // before the point-of-use gate ever ran. A code-receive session
        // authenticated by its ceremony may claim; every other link must
        // authenticate itself or prove.
        // Adoption claims a self-authenticating transport (or a code session),
        // or an ALREADY PROVEN link: the target is the binding the link itself
        // was built with, so a proved link may claim while an unproven channel
        // match may not. With no link yet the claim is target SELECTION for the
        // asynchronous build (room adoption); every offer and accept is still
        // proof-gated when that link installs.
        let link_target = self.links.get(&peer_id).and_then(|l| l.expected_secret.clone());
        let may_carry_now = if self.links.contains_key(&peer_id) {
            self.link_may_carry(
                &peer_id,
                self.active_binding.is_some(),
                link_target.as_ref(),
            )
        } else {
            true
        };
        if want_active
            && may_carry_now
            && binding_allows
            && (self.active.is_none() || active_deferred)
            && self.targetable(&name, peer_uid.as_deref())
        {
            // Claiming the slot from a deferred link: discharge that link now
            // (it left the room and is being replaced) so reap doesn't later
            // re-inject a stale peer-left against the slot the new peer holds.
            if active_deferred {
                if let Some(old) = self.active.clone() {
                    if old != peer_id {
                        self.drop_link(&old, DropReason::PeerGone);
                    }
                }
            }
            self.active = Some(peer_id.clone());
            self.rejoin.waiting_rejoin = None;
        }
        Ok(self.is_active(&peer_id))
    }

    /// Buffer a transport-offer that found no pending for `pid`, recording the
    /// peer's current intent generation and whether a link already existed.
    /// `start_direct` replays it into the next pending unchanged; the
    /// install-time replay (`install_built`) uses the recorded facts to replay
    /// only an offer that predates every link of this pid and belongs to the
    /// candidate being installed. A later offer for the same pid replaces it.
    pub fn buffer_offer(&mut self, pid: &str, offer: BufferedOffer) {
        let staged = StagedOffer {
            offer,
            intent: self.builds.current_intent.get(pid).copied(),
            linked: self.links.contains_key(pid),
        };
        self.direct.buffered_offers.insert(pid.to_string(), staged);
    }

    /// A link is "live" if its primary transport or any worker is still alive,
    /// or its WebRTC peer is still making progress (#246). Restored: the
    /// pending-only guard made it briefly dead, but promotion intent needs it
    /// back. Every caller EXCEPT a deliberate promotion must leave a live link
    /// alone, which is what warm-hold depends on.
    fn has_live_transport(&self, pid: &str) -> bool {
        self.links
            .get(pid)
            .map(|l| {
                // #246: a link mid-establish (peer present, ICE still working
                // toward Connected) is making progress even before any
                // transport exists. Counting it as live is what lets a
                // Normal re-dial yield to the in-flight establish instead of
                // arming a fresh direct attempt whose 5s fallback timer then
                // tears that establish down at the moment it is about to win.
                let peer_live = l.peer.as_ref().map(|p| p.is_live()).unwrap_or(false);
                let primary_ok = l.transport.as_ref().map(|t| carries(t)).unwrap_or(false);
                link_has_live_for(peer_live, primary_ok)
            })
            .unwrap_or(false)
    }

    /// May warm-hold dial `pid` from its roster entry? Not when the server's
    /// last digest left it out (presence says it is gone; the entry only waits
    /// out the two-digest hysteresis), and not when its retry ladder already
    /// gave up on it (`suppressed_digest_adoptions`, lifted only by a Contact
    /// from that sid). A device that comes back does so on a NEW sid, which is
    /// neither, so a laptop that slept is re-warmed as soon as it reappears.
    fn warm_dialable(&self, pid: &str) -> bool {
        !self.digest.roster_absent.contains_key(pid) && !self.sid_retired(pid)
    }

    /// Has the retry ladder given up on this sid (`STALL-LADDER-EXHAUSTED`, or
    /// evicted at the link cap)? A retired sid is dialled by nothing that
    /// signaling merely re-announces: not digest adoption, not warm-hold, and
    /// not the known-peer or channel-digest arrival, which the server re-pushes
    /// on every (re)subscribe and sync tick (#892: one never-answering sid was
    /// re-adopted ~8 s after each of 32 exhaustions, an hour of ladders). It
    /// comes back only when that sid itself signals us (`note_sid_contact`); a
    /// device that really returns does so on a NEW sid, which is not retired.
    ///
    /// The re-announce paths honour the retirement for `retired_sid_ttl`
    /// (2 minutes, doubling per re-retirement of the same sid, capped at 30),
    /// not forever: a sid that stays on signaling while its transport is
    /// broken both ways (both ends exhausted, neither signals) would
    /// otherwise never be dialled again until one end's signaling reconnects
    /// (I-GAP). After the window the roster re-adoption runs as before and is
    /// the recovery. Digest adoption keeps its own suppression
    /// (`match_adoption_source`).
    pub fn sid_retired(&self, pid: &str) -> bool {
        self.digest.suppressed_digest_adoptions.contains(pid)
            && self
                .digest
                .retired_at
                .get(pid)
                .is_none_or(|(at, level)| at.elapsed() < retired_sid_ttl(*level))
    }

    /// Whether the member presence `pid`, holding no live link, is dialled now
    /// ([`member_redial_due`]).
    pub fn member_redial_due(&self, pid: &str) -> bool {
        member_redial_due(
            self.digest.suppressed_digest_adoptions.contains(pid),
            self.digest.retired_at.get(pid).copied(),
            self.digest.retired_from_live.contains(pid),
            self.resil.net_changed_at,
            Instant::now(),
        )
    }

    /// The retry ladder (or the link cap) gave up on `pid`: retire it, for
    /// longer each time the same sid is given up on again. The level survives
    /// the re-adoption a lapsed window allows (that is a re-announce, not the
    /// sid answering); only `note_sid_contact` or the sid leaving resets it.
    /// `from_live` records whether the retiring link had been live.
    pub(super) fn retire_sid(&mut self, pid: &str, from_live: bool) {
        self.digest.suppressed_digest_adoptions.insert(pid.to_string());
        let level = self
            .digest
            .retired_at
            .get(pid)
            .map_or(0, |(_, level)| level.saturating_add(1));
        self.digest.retired_at.insert(pid.to_string(), (Instant::now(), level));
        self.set_retired_from_live(pid, from_live);
    }

    /// Record whether the retiring link `pid` had been live (not still
    /// Connecting): only a retired live link earns the member heal bound.
    pub(super) fn retiring_link_was_live(&self, pid: &str) -> bool {
        self.links
            .get(pid)
            .is_some_and(|l| l.presence != Presence::Connecting)
    }

    fn set_retired_from_live(&mut self, pid: &str, from_live: bool) {
        if from_live {
            self.digest.retired_from_live.insert(pid.to_string());
        } else {
            self.digest.retired_from_live.remove(pid);
        }
    }

    /// File a presence entry (`{id, name, uid, channel}`) in the roster
    /// before dialling it, as the adoption that follows would. A dial that
    /// builds its WebRTC link at once (a #892 cooldown's relay-committed
    /// branch) builds it from this entry, and the pair-proof MAC is keyed on
    /// the peer's uid in it: from a bare `{id, name}` the proof fails on both
    /// ends. Not for our own id or an empty one.
    pub fn file_roster_entry(&mut self, v: &Value) {
        let Some(pid) = v["id"].as_str().filter(|p| !p.is_empty() && *p != self.my_id) else {
            return;
        };
        self.builds.departed.remove(pid);
        self.roster.insert(pid.to_string(), v.clone());
    }

    /// Note the verdict on this sid's latest fleet-hello, as far as
    /// admission goes: held as not a member, admitted, or refused another way
    /// (which retires its link itself). A member's hello clears the count of
    /// its unadmitted ends: it is admitted now.
    pub fn note_fleet_hello(&mut self, pid: &str, verdict: HelloAdmission) {
        match verdict {
            HelloAdmission::NotMember => {
                self.digest.hello_not_member.insert(pid.to_string());
            }
            HelloAdmission::Member => {
                self.digest.hello_not_member.remove(pid);
                self.digest.unadmitted_ends.remove(pid);
            }
            HelloAdmission::Refused => {
                self.digest.hello_not_member.remove(pid);
            }
        }
    }

    /// Is this sid's device not admitted: its fleet-hello held as not a
    /// member, or a link of this sid already ended while it was? The one
    /// answer the Down decision (`link_manager::verdict_repair`) reads.
    pub fn link_unadmitted(&self, pid: &str) -> bool {
        self.digest.hello_not_member.contains(pid) || self.digest.unadmitted_ends.contains_key(pid)
    }

    /// Retire a link at Down, the one path the verdict's repair
    /// (`redial_for_verdict`) and the upkeep sweep share: the link is dropped
    /// and, when its device was not admitted (`back_off`, the decision's
    /// answer from [`Conn::link_unadmitted`]), its sid is retired for a
    /// window that grows each return.
    pub(crate) fn retire_down_link(&mut self, pid: &str, back_off: bool) {
        self.drop_link(pid, DropReason::VerdictDown);
        if back_off {
            self.retire_sid_unadmitted(pid);
        }
    }

    /// Retire the sid of a device the access store does not know: its link
    /// ended while its fleet-hello was held as "not a member". That is no
    /// transient fault a retry might clear, so the window grows four times
    /// per return where [`Conn::retire_sid`] doubles it (2, 8, 32 minutes,
    /// capped), and a stranger's redials thin out instead of repeating at the
    /// sync tick for as long as it stays on signaling.
    pub(super) fn retire_sid_unadmitted(&mut self, pid: &str) {
        let ends = self.digest.unadmitted_ends.entry(pid.to_string()).or_insert(0);
        let level = ends.saturating_mul(2);
        *ends = ends.saturating_add(1);
        self.digest.suppressed_digest_adoptions.insert(pid.to_string());
        self.digest.retired_at.insert(pid.to_string(), (Instant::now(), level));
        self.digest.retired_from_live.remove(pid);
    }

    /// Test entry for a local network change now (`note_network_change`).
    #[cfg(test)]
    pub(crate) fn network_changed_for_test(&mut self) {
        self.resil.net_changed_at = Some(Instant::now());
    }

    /// Test entry for a sid retired `level` times before, the last time `ago`,
    /// whose retiring link had not been live.
    #[cfg(test)]
    pub(crate) fn retire_sid_ago_for_test(&mut self, pid: &str, level: u32, ago: Duration) {
        self.retire_sid_ago_inner(pid, level, ago, false);
    }

    /// Test entry for a sid retired `level` times before, the last time `ago`,
    /// after a link that had been live (a partition).
    #[cfg(test)]
    pub(crate) fn retire_sid_from_live_ago_for_test(&mut self, pid: &str, level: u32, ago: Duration) {
        self.retire_sid_ago_inner(pid, level, ago, true);
    }

    #[cfg(test)]
    fn retire_sid_ago_inner(&mut self, pid: &str, level: u32, ago: Duration, from_live: bool) {
        self.digest.suppressed_digest_adoptions.insert(pid.to_string());
        let at = Instant::now().checked_sub(ago).expect("a past instant");
        self.digest.retired_at.insert(pid.to_string(), (at, level));
        self.set_retired_from_live(pid, from_live);
    }

    /// Test entry for a ladder giving up on `pid` (`retire_sid`).
    #[cfg(test)]
    pub(crate) fn retire_sid_for_test(&mut self, pid: &str) {
        self.retire_sid(pid, false);
    }

    /// `retire_sid` without raising the level: the retirement window stays
    /// what the sid's history earned. For a ladder stop that says nothing
    /// about the path (the sid left, or never offered).
    pub(super) fn retire_sid_holding_level(&mut self, pid: &str, from_live: bool) {
        self.digest.suppressed_digest_adoptions.insert(pid.to_string());
        let level = self.digest.retired_at.get(pid).map_or(0, |(_, level)| *level);
        self.digest.retired_at.insert(pid.to_string(), (Instant::now(), level));
        self.set_retired_from_live(pid, from_live);
    }

    /// The sid `pid` sent us the signal payload `data`. It is there either way,
    /// so a departure noted for it is void. Only a signal that STARTS
    /// something from the peer (an offer, a transport-offer or hint, a PAKE
    /// or any other control) is contact that lifts a retirement: an answer or
    /// a candidate only continues one of our own attempts, and a peer that
    /// answers after the attempt was abandoned (a tunlion-core client ~20 s
    /// late, 2026-12-19) otherwise lifted the retirement its exhausted ladder
    /// earned after every rung, so the ladder never ended.
    pub fn note_sid_signal(&mut self, pid: &str, data: &Value) {
        let continues_ours = data["type"].as_str() == Some("candidate")
            || (data["type"].as_str() == Some("description")
                && data["description"]["type"].as_str() == Some("answer"));
        if continues_ours && self.sid_retired(pid) {
            self.builds.departed.remove(pid);
            self.log.debug(&format!(
                "tunlion: retired sid {pid} sent a late answer or candidate; still retired (only a new attempt from it lifts that)"
            ));
            return;
        }
        self.note_sid_contact(pid);
    }

    /// The sid `pid` sent us a signal: it is there. Lift its retirement.
    pub fn note_sid_contact(&mut self, pid: &str) {
        self.builds.departed.remove(pid);
        self.digest.retired_at.remove(pid);
        self.digest.retired_from_live.remove(pid);
        if self.digest.suppressed_digest_adoptions.remove(pid) {
            self.log.debug(&format!("tunlion: retired sid {pid} signalled, adoptable again"));
            // A retired sid that signals starts a fresh ladder. Only here:
            // contact from a sid mid-ladder (a dialer re-sends transport-offers
            // every few seconds) must not reset the ladder's own counts.
            self.builds.no_offer_once.remove(pid);
            self.builds.detour_attempts.remove(pid);
        }
    }

    /// What link `pid` holds and how long it has been up, for log lines.
    fn link_kind(&self, pid: &str) -> String {
        let Some(l) = self.links.get(pid) else {
            return "absent".to_string();
        };
        let kind = if l.direct {
            "direct"
        } else if l.peer.is_some() {
            "WebRTC"
        } else {
            "transport"
        };
        match l.established_at {
            Some(at) => format!("{kind}, up {}s", at.elapsed().as_secs()),
            None => kind.to_string(),
        }
    }

    /// Re-emit `ChannelReady` for a link that ALREADY holds a live transport.
    ///
    /// The `--code` path DEFERS every offer until the PAKE confirms. The offer
    /// site says so, and states who is supposed to wake it:
    ///
    /// ```text
    /// // ...on confirm the Signal handler sets `pake_done` and re-emits
    /// // ChannelReady to fall through here and offer.
    /// if use_code && !is_direct && !pake_done {
    ///     continue; // offers/remember wait for PAKE confirm
    /// }
    /// ```
    ///
    /// The Signal handler sets `pake_done`. It has never re-emitted anything.
    /// What actually woke the loop was the Option A teardown: dropping the link
    /// forced a rebuild, and the rebuilt link's FRESH `ChannelReady` fell through
    /// the (now satisfied) guard and carried the offer. A destroy-and-rebuild
    /// cycle was standing in for an event dispatch.
    ///
    /// That is why removing the unconditional teardown wedged macOS. With direct
    /// disabled there was nothing to promote, so nothing dropped, so nothing was
    /// rebuilt, so no second `ChannelReady` ever arrived. The sender sat on a
    /// healthy authenticated link and never attempted a byte, which is exactly
    /// what the #78 artifact shows: `authenticated, sending`, then 15 minutes of
    /// nothing but 30s backend syncs.
    ///
    /// So this honours the contract the comment already documents. It mirrors
    /// the direct-upgrade re-emit in `adopt_direct_transport`, which does the
    /// same thing for the same reason: a transport that becomes usable without a
    /// fresh channel-open still has to tell the loop.
    ///
    /// No-op when the link is gone or its transport is dead, so it is safe to
    /// call unconditionally after a promotion attempt. A promotion never
    /// replaces the link any more (make-before-break), so after one this always
    /// has the serving transport to announce, and the transfer starts on it.
    pub fn rearm_channel_ready(&self, pid: &str, outcome: Promotion) {
        let Promotion::Retained = outcome;
        let Some(l) = self.links.get(pid) else { return };
        let Some(t) = l.transport.as_ref() else {
            return;
        };
        if !carries(t) {
            return;
        }
        let _ = self.tx.send(Ev::sourced_channel_ready(pid.to_string(), t.clone()));
    }

    /// `#[track_caller]` so a teardown NAMES the path that ordered it. There are
    /// 17 call sites, and a link that dies 40ms after authenticating leaves a
    /// `timed out waiting for a peer` whose guard cannot distinguish "no peer
    /// ever arrived" from "the peer's link died". Two of us built root-cause
    /// narratives out of that ambiguity before noticing the instrument was
    /// missing. This is that instrument: no runtime cost, and it cannot drift
    /// from the call sites the way a manual audit does.
    #[track_caller]
    pub fn drop_link(&mut self, pid: &str, reason: DropReason) {
        // The one teardown rule: a link the manager holds Up is never
        // dropped for silence, replacement or ladder reasons. The immediate
        // set (see `DropReason::immediate`) is exactly Refused (security
        // refusals, impostors, identity-mismatch drops), OwnerCut and
        // ReplacementProven, plus the test-only repro; everything else needs
        // the verdict below Up.
        // Answering: a drop of a link whose peer answers now is refused; one
        // that stopped answering (Suspect) may be dropped for its repair.
        if !reason.immediate()
            && self.link_liveness(pid).answering()
        {
            self.log.debug(&format!(
                "drop_link refused for {pid}: verdict is Up (reason {reason:?})"
            ));
            return;
        }
        // The link's queued events are discarded with its stream.
        let (old, _events) = self.unlink(pid, &format!("{reason:?}"));
        if let Some(old) = old {
            close_dropped_link(old);
        }
    }

    /// Manager entry for callers outside the link state machine: applies the
    /// same one-teardown gate as `drop_link`. The source-scan guard
    /// (`drop_link_stays_inside_the_link_manager`) keeps direct `drop_link`
    /// calls inside the state machine's own modules.
    #[track_caller]
    pub fn retire_link(&mut self, pid: &str, reason: DropReason) {
        self.drop_link(pid, reason);
    }

    /// Drop a link cut by a revocation, delivering `frame` (the
    /// `link-revoked` refusal) first. Everything `drop_link` invalidates is
    /// invalidated here at once: the link leaves `links`, its builds, intents
    /// and routing go, and no further event from it is admitted. Only the
    /// CLOSE is deferred, to a spawned task that owns the transport: it writes
    /// the frame with a fresh nonce, waits for the peer's matching
    /// `link-revoked-ack` (read by the task itself from the link's own
    /// candidate stream, or signalled by `closing` when the link's events
    /// reach the main queue), then closes, all under one `REFUSAL_ACK_BUDGET`.
    /// The event loop never awaits the peer, so a dead or frozen peer costs it
    /// nothing. The ack is a diagnostic: its absence is logged as unconfirmed
    /// and nothing treats it as "not delivered".
    ///
    /// Why an ack and not a flush: a successful write only means the frame is
    /// queued in this process (the QUIC send buffer, the SCTP stream queue),
    /// and both QUIC's CONNECTION_CLOSE and a WebRTC peer close discard what
    /// is still queued or unacknowledged. A transport-level flush would prove
    /// at most that the peer's stack received the bytes, not that its daemon
    /// processed the refusal before its own teardown of the dying link.
    ///
    /// Returns whether a refusal was attempted (false: no such link, or no
    /// transport to carry it, in which case this is a plain `drop_link`).
    #[track_caller]
    pub fn drop_link_after_refusal(&mut self, pid: &str, mut frame: Value) -> bool {
        let (old, events) = self.unlink(pid, "refused: the link was told it is revoked");
        let Some(mut old) = old else {
            return false;
        };
        let Some(t) = old.transport.clone() else {
            // A WebRTC link that never reached ChannelReady has nothing to
            // carry the refusal on. Say so rather than attempt nothing silently.
            self.log.debug(&format!(
                "link-revoked to {pid}: dropped_no_transport (no channel to carry the refusal)"
            ));
            close_dropped_link(old);
            return false;
        };
        let nonce = refusal_nonce();
        frame["nonce"] = Value::String(nonce.clone());
        // Bind the ack to this cut's nonce and pid. A
        // link whose source is unassigned emits no source-tagged events, so
        // no ack can come back and none is awaited. The ack is looked for in
        // BOTH places it can arrive: the link's own candidate stream, read by
        // the closer itself (no loop turn in between), and the main queue,
        // where `stage_event` signals the closer. A WebRTC link promoted to a
        // direct path, or a peer that answers on another path of the same
        // session, delivers there.
        let watch = if old.source != net::SourceId::UNASSIGNED {
            // Only the stream of THIS link generation. A stale one (left by a
            // replacement, such as a direct upgrade of a WebRTC link) is not
            // where this transport delivers: watching it would end the wait at
            // once (its reader is gone) and close before the ack, so such a
            // link uses the main-queue signal instead.
            let stream = events
                .filter(|e| e.generation == old.generation)
                .map(|e| e.rx.into_inner().unwrap_or_else(|p| p.into_inner()));
            let (ack_tx, ack_rx) = oneshot::channel();
            self.sources.closing.insert(
                nonce.clone(),
                ClosingLink { pid: pid.to_string(), ack: Some(ack_tx) },
            );
            Some(AckWatch {
                pid: pid.to_string(),
                nonce,
                signal: Some(ack_rx),
                stream,
            })
        } else {
            None
        };
        let peer = old.peer.take();
        let closing: Vec<Arc<dyn Transport>> = old.transport.take().into_iter().collect();
        #[cfg(feature = "sim")]
        {
            let reason = frame["path_refusal"]
                .as_str()
                .or_else(|| frame["reason"].as_str())
                .unwrap_or("revoked")
                .to_string();
            let age_ms = old.established_at.map_or(0, |t| t.elapsed().as_millis() as u64);
            crate::sim::link_trace::record(crate::sim::LinkEvent::CloseSent {
                at_ms: filament_transport::clock::now_ms(),
                uid: self.my_uid.clone(),
                pid: pid.to_string(),
                nonce: frame["nonce"].as_str().unwrap_or("none").to_string(),
                reason,
                candidate: false,
                transport_dead: !carries(&t),
                age_ms,
            });
        }
        drop(old);
        let close = NotifiedClose {
            pid: pid.to_string(),
            t,
            frame,
            watch,
            budget: REFUSAL_ACK_BUDGET,
            closing,
            peer,
        };
        tokio::spawn(close.run(self.log.clone()));
        true
    }

    /// Everything `drop_link` does except closing the transports: the caller
    /// owns the returned link and decides when its transports close. The
    /// link's event stream is returned too; dropping it discards what is
    /// queued on it.
    #[track_caller]
    #[track_caller]
    fn unlink(&mut self, pid: &str, why: &str) -> (Option<Link>, Option<LinkEvents>) {
        self.unlink_inner(pid, true, why)
    }

    /// What the daemon says of a link, in one place: who it is (the name it
    /// was filed under, the name it proved, the key it authenticated), what
    /// it rides, and which generation. The identity part of every link line.
    pub(crate) fn link_facts(&self, pid: &str, link: &Link) -> String {
        let key = crate::access_gate::peer_device_key(link)
            .map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name);
        format!(
            "pid={pid} name={:?} verified={:?} key={} route={} gen={} age={}s",
            link.name,
            link.verified_name,
            key.as_deref().unwrap_or("none"),
            link.carrier(),
            link.generation,
            link.established_at.map_or(0, |t| t.elapsed().as_secs()),
        )
    }

    /// A link was filed. Noted once, at info in the log (`LogSink::note`), by
    /// every path that files one.
    pub(crate) fn note_link_open(&self, pid: &str, how: &str) {
        if let Some(link) = self.links.get(pid) {
            self.log.note(&format!("link opened ({how}): {}", self.link_facts(pid, link)));
        }
    }

    /// `cancel_builds=false` is the install path: the completing build is
    /// installing as the proven replacement, so removing the old link must
    /// not cancel any other in-flight build for this peer.
    #[track_caller]
    fn unlink_inner(
        &mut self,
        pid: &str,
        cancel_builds: bool,
        why: &str,
    ) -> (Option<Link>, Option<LinkEvents>) {
        // #892: every link leaves through here, so this is where a direct
        // path's end is counted (early loss, proof, or nothing).
        self.note_direct_link_end(pid);
        // And where a link that never proved is counted against the next
        // build of its peer (`Conn::may_build`).
        if let Some(generation) = self.links.get(pid).map(|l| l.generation) {
            self.note_build_unproven(pid, generation);
        }
        self.lan_hello_answered.remove(pid);
        self.lan_dialed.remove(pid);
        // A drop invalidates the build that produced the dying link, never a
        // NEWER in-flight build: a build ends only by its own failure or by
        // a proven replacement installing, not by an unrelated teardown.
        if cancel_builds {
            // A real teardown ends any relay-rescue hold or standby for this
            // pid: the displaced direct link closes with it (an install
            // replaces through `cancel_builds = false` and sets its own).
            if let Some(held) = self.resil.rescue_hold.remove(pid) {
                close_dropped_link(held.link);
            }
            if let Some((parked, _, _)) = self.resil.rescue_parked.remove(pid) {
                builds::discard_built(parked);
            }
            let link_gen = self.links.get(pid).map(|l| l.generation);
            let newer_in_flight = link_gen.is_some_and(|g| {
                self.builds
                    .builds
                    .get(pid)
                    .is_some_and(|st| st.generation > g)
                    || self
                        .builds
                        .build_deferred
                        .get(pid)
                        .is_some_and(|(plan, _)| plan.generation > g)
            });
            if !newer_in_flight {
                self.cancel_build(pid);
            }
        }
        let link_attempt = self.links.get(pid).and_then(|link| link.attempt);
        if let Some(attempt) = link_attempt {
            // The adopted producer is already terminal; a queued duplicate ready
            // for this attempt must not resurrect the link.
            self.retire_attempt(pid, attempt, None);
        }
        let events = self.sources.clear_for_unlink(pid);
        self.log.debug(&format!(
            "  drop_link({pid}) ordered by {}",
            std::panic::Location::caller()
        ));
        // The hint is scoped to the sid's link/session. A replacement or a
        // peer-left must not pin direct off for whatever reuses this sid later;
        // a browser's fresh PeerLink sends its own hint before the next SDP.
        self.direct.webrtc_only.remove(pid);
        // #28: dropping a link also discharges any deferred peer-left for it,
        // so a supersede (maybe_adopt) of a deferred same-uid sid can't leave a
        // stale entry blocking adoption. Invariant: deferred_left only ever
        // holds sids that are still live links.
        self.digest.clear_peer(pid);
        self.direct.buffered_offers.remove(pid);
        self.direct.held_signals.remove(pid);
        if self.builds.stuck_retry.remove(pid).is_some() {
            self.log.debug(&format!("tunlion: ladder ended sid={pid} reason=link-dropped"));
        }
        // A promotion dies with its link: nothing will adopt the standby, and a
        // barrier still waiting on the peer must release onto the old path. One
        // already handed over is the exception: its adoption is queued and needs
        // the entry to keep its ephemeral pending from being reaped first.
        let promotion_attempt = self.promote.unhanded_attempt(pid);
        if !self.promote.is_handed(pid) {
            self.abandon_promotion(pid);
        }
        // Retire only the exact ownership removed with this link. A newer
        // same-pid attempt, probe, or source must not be swept by a drop.
        if let Some(attempt) = promotion_attempt {
            self.retire_direct_ownership(pid, attempt);
        }
        if let Some(attempt) = link_attempt {
            self.retire_direct_ownership(pid, attempt);
        }
        if why.starts_with("refused") || why == "Refused" {
            if let Some(key) = self
                .links
                .get(pid)
                .and_then(|l| crate::access_gate::link_named_keys(l).next())
            {
                self.remember_peer_key(pid, key);
            }
        }
        let old = self.links.remove(pid);
        if old.is_some() {
            self.link_epoch += 1;
        }
        // A supersession is about this link only: it ends with it.
        self.resil.superseded.remove(pid);
        if let Some(l) = old.as_ref() {
            if let Some(t) = l.transport.as_ref() {
                crate::recv::forget_control_writer(t);
            }
        }
        if let Some(l) = old.as_ref() {
            // Every link leaves through here, so this is the one place a
            // close says why.
            self.log.note(&format!("link closed ({why}): {}", self.link_facts(pid, l)));
            let no_replacement = why.starts_with("refused")
                || matches!(why, "Refused" | "OwnerCut" | "PeerGone");
            // A sid the ladder gave up on (retired before its link is
            // dropped) is rebuilt by nothing: its drop is the build ending.
            let replaced = !no_replacement && !self.sid_retired(pid);
            self.note_recent_drop(l, why, replaced);
        }
        if old.is_some() {
            // Its lockdown waiters wake now, and what it said of its lockdown
            // goes with it.
            crate::lockdown_remote::forget_link(pid);
            // The ladder's marks end with the link that earned them, so a
            // later link for the sid starts its own ladder. A stuck rebuild
            // carries the no-offer count across (StuckEpisode), and a direct
            // detour still pending keeps the rung it started from.
            self.builds.no_offer_once.remove(pid);
            if !self.direct_pending.contains_key(pid) {
                self.builds.detour_attempts.remove(pid);
            }
        }
        if self.is_active(pid) {
            self.active = None;
        }
        (old, events)
    }

    /// Exit path: close every link's QUIC connection NOW, so each peer learns
    /// this instance is gone. Without it a peer kept its direct link to the
    /// departed instance alive until QUIC's 30s idle timeout, and when the
    /// device came back on a new instance the peer held two live-looking links
    /// to it and routed warm opens to the dead one, waiting out the 2.5s
    /// verify window on every such open (net-blockers P1). Returns how many
    /// transports were closed. The caller must still await something before
    /// exiting (the endpoint task sends the close frames); there is no
    /// flush-on-close in QUIC.
    pub fn close_links_for_exit(&self) -> usize {
        let mut n = 0;
        for l in self.links.values() {
            for t in l.transport.iter() {
                t.force_close();
                n += 1;
            }
            // Every WebRTC peer connection too, the one place a stop releases
            // them: a link still connecting has a peer connection and no
            // transport. Left open, it outlived an engine whose process lives
            // on (tunlion-core restarts its engine on every network change)
            // and kept refreshing its TURN allocations, hours past their
            // credentials. Never awaited here (F8): mark, then close on a task.
            if let Some(p) = l.peer.clone() {
                p.mark_closed();
                tokio::spawn(async move { p.close().await });
            }
        }
        // A promotion's direct standby is a live QUIC connection too.
        n += self.promote.close_standbys();
        n
    }

    // --- WARM-HOLD: proactive connection management ---

    /// Record that a peer was just used (transfer, ssh, ping). This updates the
    /// LRU and marks the peer as warm so the daemon proactively connects/reconnects.
    pub fn note_warm_use(&mut self, peer: &str) {
        self.warm_hold.note_use(peer);
    }

    /// Record the sender of a COMPLETED inbound transfer as warm. Called only
    /// after a successful completion, never for a failed, truncated or refused
    /// transfer. The name is the link's proven `verified_name` now, else the
    /// one `captured` when the stream was accepted (`IncomingFile::sender`);
    /// never a name the peer claimed.
    ///
    /// The warm tier used to be fed from the streams STILL in flight once
    /// anything had completed. The finished stream had already been removed
    /// by then, so a single transfer warmed nobody, and with another sender
    /// mid-transfer it warmed that one instead.
    pub fn note_completed_transfer(&mut self, pid: &str, captured: Option<&str>) {
        let name = self
            .links
            .get(pid)
            .and_then(|l| l.verified_name.clone())
            .or_else(|| captured.map(str::to_string))
            .filter(|n| !n.is_empty());
        if let Some(name) = name {
            self.note_warm_use(&name);
        }
    }

    /// Load configured warm-peers from settings. Called at daemon startup and
    /// at the top of each warm_hold_tick to stay in sync with runtime changes.
    pub fn load_warm_peers_config(&mut self) {
        let setting = self.host.settings_get_str("warm-peers");
        self.apply_warm_peers(setting.as_deref());
    }

    /// Take `warm-peers` as read (`None`: unset, the configured tier stays).
    fn apply_warm_peers(&mut self, setting: Option<&str>) {
        if let Some(setting) = setting {
            self.warm_hold.configured.clear();
            for p in setting.split(',') {
                let p = p.trim().to_string();
                if !p.is_empty() {
                    self.warm_hold.configured.insert(p);
                }
            }
        }
    }

    /// The peers this device keeps linked, as ONE fact: its pairings plus the
    /// members of its mesh it has a live admitted link to, each with the dial
    /// that holds it. A pairing is held by the pair dial (warm-hold's own); a
    /// member has no pair secret and is held by the fleet dial, which redials
    /// on presence (`fleet_arm_allowed`). Warm-hold and the fleet redial both
    /// read membership from here, so neither decides it alone. Sorted by name.
    ///
    /// A member with no live link yet is not listed: nothing here can know it
    /// exists until the fleet channel shows it, and the fleet dial is what
    /// brings it up.
    pub fn kept_warm_peers(&self, devices: &[(String, String)]) -> Vec<KeptPeer> {
        let mut kept: Vec<KeptPeer> = devices
            .iter()
            .map(|(n, sec)| KeptPeer { name: n.clone(), dial: WarmDial::Pair, secret: Some(sec.clone()) })
            .collect();
        for (pid, l) in &self.links {
            if !l.fleet_admitted()
                || !self.link_liveness(pid).answering()
            {
                continue;
            }
            let name = l.verified_name.clone().unwrap_or_else(|| l.name.clone());
            if kept.iter().any(|k| k.name.eq_ignore_ascii_case(&name)) {
                continue;
            }
            kept.push(KeptPeer { name, dial: WarmDial::Fleet, secret: None });
        }
        kept.sort_by(|a, b| a.name.cmp(&b.name));
        kept
    }

    /// Check for warm peers that need connections and establish them.
    /// Called periodically from the daemon event loop. Returns the list of
    /// peers we attempted to connect to.
    ///
    /// Syncs the auto tier (ALL online paired devices, capped by `warm-max`)
    /// along with the configured and recent peers.
    ///
    /// KEYED BY DEVICE, not by display name. Every tier is a devices.json
    /// PETNAME (the known-peer arrival, `note_warm_use` and `warm-peers` all
    /// use it), and a device counts as connected when ANY link to it is live:
    /// one that proved as it, one bound to its pair secret, or one to a sid
    /// on its channel. This used to build the auto tier from roster DISPLAY
    /// names and look for a link with that name, while a direct link is named
    /// by petname. Whenever the two differ, which is the normal case (petname
    /// `x`, display `user@x`), a healthy direct link was never recognised, a
    /// fresh establish replaced it every tick, and the peer, still holding its
    /// end, ignored the new offers: a ~95s re-dial cycle that never settled.
    ///
    /// This reads its settings and the device store inline. The daemon loop
    /// never calls it: it reads both off the loop and calls
    /// [`Conn::warm_hold_tick_with`] under the read's [`StoreView`].
    pub async fn warm_hold_tick(&mut self) -> Vec<String> {
        let settings = WarmSettings::read(&*self.host);
        self.warm_hold_tick_with(&settings).await
    }

    /// [`Conn::warm_hold_tick`] on settings already read. Every store fact
    /// it, and the dials it starts, decides on comes from the [`StoreView`]
    /// in scope (`Conn::scope_store_view`) when one is set, else is read now.
    pub async fn warm_hold_tick_with(&mut self, settings: &WarmSettings) -> Vec<String> {
        // Reload configured peers from settings to stay in sync
        self.apply_warm_peers(settings.warm_peers.as_deref());
        let devices = self.store_devices();
        let mut online: Vec<(String, Option<Instant>)> = devices
            .iter()
            .filter(|(name, secret)| {
                let channel = self.host.channel_of(secret);
                self.roster.iter().any(|(pid, v)| {
                    v["channel"].as_str() == Some(channel.as_str()) && self.warm_dialable(pid)
                })
                    || self.links.iter().any(|(pid, l)| {
                        self.link_liveness(pid).answering() && link_petname(l).is_some_and(|p| p.eq_ignore_ascii_case(name))
                    })
            })
            .map(|(n, _)| (n.clone(), self.warm_hold.last_use.get(n).copied()))
            .collect();
        // Change 4 size guard: over warm-max, keep the most recently USED peers
        // warm (never-used peers rank last; name tie-break keeps it deterministic).
        let cap = settings.warm_max;
        if online.len() > cap {
            online.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            online.truncate(cap);
        }
        let mut current: Vec<String> = online.into_iter().map(|(n, _)| n).collect();
        // By name, so the log (and the sim's trace) never follows a
        // hasher's order.
        current.sort();
        current.dedup();
        for name in &current {
            if !self.warm_hold.auto.contains(name) {
                self.warm_hold.auto.insert(name.clone());
                self.log.debug(&format!("warm-hold: auto-warming peer '{name}'"));
            }
        }
        // Drop peers that went offline (or fell over the warm-max recency cut)
        self.warm_hold.auto.retain(|name| current.contains(name));
        // Members of the mesh are kept by the fleet dial, not this one: say so,
        // so the log shows every peer this device keeps and how.
        for k in self.kept_warm_peers(&devices) {
            if k.dial == WarmDial::Fleet {
                self.log.debug(&format!("warm-hold: member '{}' of the mesh, held by the fleet dial", k.name));
            }
        }
        let mut connected = Vec::new();
        let peers = self.warm_hold.peers_to_connect();
        // At most ONE peer per tick: each attempt may gather candidates, and
        // serializing several of them over the daemon loop is what produced the
        // 20 s watchdog stall after a fleet join. Warming one peer per 10 s tick
        // is fast enough and keeps the loop responsive.
        let mut dial_attempted = false;
        for peer in peers {
            if dial_attempted {
                break;
            }
            let device = devices
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(&peer))
                .cloned();
            let channel = device.as_ref().map(|(_, s)| self.host.channel_of(s));
            let decision = {
                let links: Vec<WarmLinkView<'_>> = self
                    .links
                    .iter()
                    .map(|(pid, l)| {
                        let up = self.link_liveness(pid).answering();
                        WarmLinkView {
                            pid: pid.as_str(),
                            petname: link_petname(l),
                            name: &l.name,
                            live: up,
                            held: l.verified_name.is_some() && l.peer_daemon && up,
                        }
                    })
                    .collect();
                // Only sids presence still vouches for and the ladder has not
                // given up on: a departed sid's entry waits out its digest
                // hysteresis, and dialling it meanwhile restarted the ladder.
                let roster: Vec<WarmRosterView<'_>> = self
                    .roster
                    .iter()
                    .filter(|(pid, _)| self.warm_dialable(pid))
                    .map(|(pid, v)| WarmRosterView {
                        pid: pid.as_str(),
                        name: v["name"].as_str(),
                        channel: v["channel"].as_str(),
                    })
                    .collect();
                warm_decide(
                    &peer,
                    channel.as_deref(),
                    &links,
                    &roster,
                    self.warm_hold.failures(&peer) as usize,
                )
            };
            let pid = match decision {
                WarmDecision::Skip { pid } => {
                    // A link still mid-attempt is not a result yet; one that
                    // carries traffic settles a started warm build as a success.
                    if self.link_liveness(&pid).answering() {
                        self.warm_hold.settle_pending(&peer, true);
                    }
                    // The live link's principal rides along, so a gate can see
                    // what the link IS between events, not only at admission.
                    let (kind, sibling) = self
                        .links
                        .get(&pid)
                        .map(|l| (format!("{:?}", l.principal_kind), l.is_sibling_link()))
                        .unwrap_or_default();
                    self.log.debug(&format!(
                        "warm-hold: skip '{peer}' (link {pid} to it is live) principal={kind} sibling={sibling}"
                    ));
                    continue;
                }
                WarmDecision::Wait { pid } => {
                    // Not the device's daemon yet (a build still in flight,
                    // or a command process's link), and no other sid of the
                    // device to dial. Nothing is settled or torn down.
                    self.log.debug(&format!(
                        "warm-hold: wait '{peer}' (link {pid} is {}, not a held daemon link)",
                        self.link_kind(&pid)
                    ));
                    continue;
                }
                WarmDecision::Absent => {
                    self.log.trace(&format!("warm-hold: '{peer}' is not present, nothing to dial"));
                    continue;
                }
                WarmDecision::Establish { pid } => pid,
            };
            // Having to establish again means the build the last warm dial
            // started never came up (the ladder gave up on it, or it was
            // evicted): that is a failed attempt, and the backoff grows.
            self.warm_hold.settle_pending(&peer, false);
            // Honor per-peer backoff; a dormant peer still gets one probe per
            // WARM_DORMANT_RETRY so an online-but-unlucky peer cannot stay cold forever.
            if !self.warm_hold.due(&peer) {
                continue;
            }
            self.log.debug(&format!(
                "warm-hold: will establish '{peer}' via {pid} (no live link to it)"
            ));
            let Some(info) = self.roster_info_to_build(&pid) else {
                continue;
            };
            dial_attempted = true;
            // A paired device is re-dialled the way its known-peer arrival dials
            // it: direct first (establish below then yields to the pending
            // attempt), and the link bound to its pair secret. A secretless link
            // proves nothing and is exactly what the room digest reconcile reaps
            // as a room peer that left.
            if let Some((petname, secret)) = &device {
                // Candidate gathering (public_ip probe + srflx) runs off the
                // loop (`gather_and_offer`), so arming the warm dial returns at
                // once and is never cut short half-way.
                self.start_direct(&pid, secret).await;
                self.note_binding(&pid, (petname.clone(), secret.clone()));
            }
            let result = self.establish_as(info, None).await;
            if let (Some((petname, secret)), Some(l)) = (&device, self.links.get_mut(&pid)) {
                if l.expected_secret.is_none() {
                    l.expected_secret = Some((petname.clone(), secret.clone()));
                }
            }
            match result {
                Ok(()) => {
                    // The backoff is settled on what the link CARRIES: an
                    // attempt still in flight is only started, and the next
                    // look decides whether it came up.
                    let up = self.link_liveness(&pid).answering();
                    if up {
                        self.warm_hold.note_success(&peer);
                    } else {
                        self.warm_hold.note_started(&peer);
                    }
                    if up {
                        self.log.debug(&format!("warm-hold: established connection to '{peer}'"));
                        connected.push(peer);
                    } else {
                        self.log.debug(&format!(
                            "warm-hold: build started for '{peer}'; link completion is not establishment yet"
                        ));
                    }
                }
                Err(e) => {
                    self.warm_hold.note_failure(&peer);
                    self.log.debug(&format!("warm-hold: failed to connect to '{peer}': {e}"));
                }
            }
        }
        connected
    }

    /// `known-peer-left`: a sid left one of the channels we watch. Forget it
    /// from the roster, unless a live link still runs to it (the link carries
    /// its own copy of the info, and worker role election reads the roster).
    ///
    /// Without this the roster only ever shrank on a ROOM peer-left, so every
    /// past one-shot CLI and old daemon instance of a paired device stayed in
    /// it forever under the same display name, and warm-hold dialled those
    /// ghosts, each with its own retry ladder. Returns true if an entry went.
    /// The entry a link this loop builds on its own toward `pid` (a redial,
    /// a warm-hold dial) is made from: the roster's, or none, and then no
    /// build. The entry carries the peer's uid, which the pair-proof MAC is
    /// keyed on, so a link built from a bare `{id, name}` fails that proof on
    /// both ends and can never verify (#892 gate). And a sid with no entry is
    /// one that left (`on_known_peer_left`, the digest prune) or was never
    /// announced: a link toward it could only wait for an answer that never
    /// comes. Builds that answer the peer itself (its offer, its transport
    /// hint) are not made here: the peer is there by what it just sent.
    pub(crate) fn roster_info_to_build(&self, pid: &str) -> Option<Value> {
        self.roster.get(pid).cloned()
    }

    pub fn on_known_peer_left(&mut self, v: &Value) -> bool {
        let Some(pid) = v["id"].as_str() else {
            return false;
        };
        self.digest.roster_absent.remove(pid);
        // The sid is gone from signaling for good: its retirement level is
        // moot, and a direct link to it ends by its departure, not its path.
        self.digest.retired_at.remove(pid);
        self.digest.retired_from_live.remove(pid);
        let pid_owned = pid.to_string();
        self.note_sid_departed(&pid_owned);
        let pid = pid_owned.as_str();
        // Only a link that carries traffic keeps the entry. An attempt still
        // in flight toward a sid the server just reported gone cannot finish
        // (its signals are refused), and keeping the entry for it is what let
        // warm-hold re-dial a departed visitor from that entry forever.
        if self.link_liveness(pid).answering() {
            return false;
        }
        // A direct attempt in flight toward it ends here, with no WebRTC
        // fallback: the fallback could only build toward a sid that left.
        let _ = self.take_direct_pending(pid);
        self.direct.cooldown_hinted.remove(pid);
        self.sid_left(pid, "known-peer-left")
    }

    /// A sid left signaling (the server said so, or two digests did not list
    /// it) and no link to it carries traffic: THE one place its attempts end.
    /// Its roster entry goes; an attempt toward it that is still standing
    /// ends its retry ladder at the next rung; and a WebRTC build toward it,
    /// including one already built and not yet applied, has its intent
    /// retired, so apply discards the candidate instead of installing a link
    /// to a sid that left (cli/tests/loop-stall-hold-gates.sh). Returns
    /// whether the roster held it.
    pub(crate) fn sid_left(&mut self, pid: &str, why: &str) -> bool {
        self.cancel_build(pid);
        if self.links.contains_key(pid) {
            self.builds.departed.insert(pid.to_string());
        }
        self.direct.webrtc_only.remove(pid);
        let removed = self.roster.remove(pid).is_some();
        if removed {
            self.log.debug(&format!("roster: forgot {pid} ({why})"));
        }
        removed
    }

    /// Resume a dormant warm peer (e.g., when it reappears in signaling presence)
    fn resume_warm_peer(&mut self, peer: &str) {
        self.warm_hold.resume(peer);
    }

    /// Stage an inbound signal for a candidate that is still being built.
    /// Returns true when consumed. Callers must invoke this before their normal
    /// signal handler. The candidate is named by the server-stamped envelope
    /// `from`; a payload's `to`/`from` is peer-controlled data and is never
    /// used to choose a build.
    ///
    /// Only the candidate's own SDP traffic (`description`/`candidate`) is
    /// staged: it is the one kind that needs the peer connection being built.
    /// Everything else (transport-hint, transport-offer, PAKE, identity,
    /// not-recognized, ...) returns false and takes the normal handler NOW. Held
    /// here it was invisible for the whole build and was discarded with the
    /// build when the build was cancelled.

    /// C4: transient `disconnected`, nudge ICE from the impolite side and
    /// give it grace before treating it as failure. C21: a peer that said
    /// `brb` gets its declared window instead of the 6 s blip grace, and no
    /// scary message.
    pub async fn on_pc_state(&mut self, pid: &str, s: &str) {
        let away = self.is_away(pid);
        let owner = (s == "closed" || s == "failed").then(|| self.refusal_owner(pid, None));
        let Some(l) = self.links.get_mut(pid) else {
            return;
        };
        // A link with no WebRTC peer has no connection state to report. This is
        // the retired peer of a promotion that moved to direct QUIC, still being
        // read for a grace: its `disconnected` is the old path closing, not this
        // link reconnecting.
        if l.peer.is_none() {
            return;
        }
        if s == "closed" || s == "failed" {
            if let Some(why) = l.peer.as_ref().and_then(|p| p.refusal()) {
                let name = refused_name(l, pid);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let held = HeldRefusal::on(Some(l), None, why, now, None).owned_by(owner.clone().unwrap_or(RefusalOwner::Unknown));
                record_refusal(&mut self.refused, name, held);
            }
        }
        // C26: collect the announcement, print after the borrow ends so the
        // roster can read every link.
        let mut announce: Option<(&'static str, Tone, &'static str)> = None;
        let mut connected = false;
        match s {
            "connected" => {
                if l.presence == Presence::Reconnecting {
                    announce = Some((self.log.glyph_ok(), Tone::Ok, "recovered"));
                }
                l.presence = Presence::Ready;
                l.attempts = 0;
                connected = true;
            }
            "disconnected" => {
                let grace = if away {
                    l.presence = Presence::Away;
                    if let Some((_, until)) = &self.rejoin.away {
                        until.duration_since(Instant::now()) + Duration::from_secs(15)
                    } else {
                        Duration::from_secs(6)
                    }
                } else {
                    l.presence = Presence::Reconnecting;
                    announce = Some(("◌", Tone::Warn, "reconnecting..."));
                    Duration::from_secs(6)
                };
                if let Some(p) = &l.peer {
                    if !p.polite && !away {
                        p.restart_ice();
                    }
                }
                let tx = self.tx.clone();
                let pid = pid.to_string();
                let generation = l.generation;
                tokio::spawn(async move {
                    tokio::time::sleep(grace).await;
                    let _ = tx.send(Ev::GraceExpired(pid, generation));
                });
            }
            _ => {}
        }
        if connected {
            self.note_link_connected(pid);
        }
        if let Some((mark, tone, note)) = announce {
            self.log.say(&self.roster(pid, mark, tone, note, "peer"));
        }
    }

    /// The link to `pid` connected: the sid is there and its negotiation
    /// worked, so the stuck ladder's per-sid marks no longer apply.
    pub(super) fn note_link_connected(&mut self, pid: &str) {
        self.builds.departed.remove(pid);
        self.builds.no_offer_once.remove(pid);
        self.builds.detour_attempts.remove(pid);
    }

    /// A peer's socket died. Drop its link; if it was the active target, open
    /// the rejoin window (their client auto-rejoins; C6 supersede completes
    /// the recovery). Returns true if the ACTIVE peer left.
    ///
    /// #28 DEFERRED DROP: peer-left fires when a sid LEAVES THE ROOM, but the
    /// WebRTC data channel is independent and may still be flowing, either a
    /// cosmetic signaling reconnect mid-transfer (keep it!) or a hard-killed
    /// peer whose channel reads flowing for a beat before DTLS notices (must
    /// still drop, or the sender strands). We can't tell the two apart at this
    /// instant, so we DEFER: stash the payload and re-check each tick
    /// (`reap_deferred`). If it goes idle/dead it gets re-injected here with a
    /// force marker and dropped then; if it keeps flowing the transfer
    /// completes on the live channel and the idle link is reaped harmlessly.
    /// The roster entry is removed immediately (the sid truly left); only the
    /// LINK drop is deferred.
    ///
    /// The link drop can also be deferred one turn for a current link that
    /// still has events the transport already read: those are forwarded first
    /// and an internal `Ev::PeerLeft` barrier, tagged with the link's exact
    /// current source, follows them. Delegated/ephemeral links are included —
    /// a temporary-access decline is exactly such a control — but only the
    /// QUEUE HANDOVER is deferred; their enrollment still ends and they are
    /// never rejoinable. A forced reap drop never takes this path, so a
    /// revoked/force-dropped source can never process queued control.
    /// See `drain_current_link_events`.
    pub fn on_peer_left(&mut self, v: &Value) -> bool {
        let Some(pid_val) = v["id"].as_str() else {
            return false;
        };
        // #892: a direct link to a sid that left ends by the departure, not
        // by its path (a restarted daemon sends no QUIC close).
        self.note_sid_departed(pid_val);
        // A device that returns does so on a new sid: its refusals are not this one's.
        self.digest.unadmitted_ends.remove(pid_val);
        self.digest.hello_not_member.remove(pid_val);
        // A force/revoked departure is an IMMEDIATE teardown order. It must not
        // be swallowed by a hand-over already in flight: clear BOTH once-only
        // markers first, so the queued barrier and the controls it carried can
        // no longer act on this link, then fall through to the ordinary cleanup
        // and finalizer below. Ordinary ready/pending behaviour is unchanged.
        let forced = v["__fil_force_drop"].as_bool() == Some(true);
        if forced {
            self.sources.force_clear_departure(pid_val);
        } else {
            if let Some((source, ready)) = self.sources.replay_departures.get(pid_val).copied() {
                if self.links.get(pid_val).map(|link| link.source) != Some(source) {
                    self.sources.replay_departures.remove(pid_val);
                    if ready { return false; }
                } else {
                    if !ready { return false; }
                    self.sources.replay_departures.remove(pid_val);
                }
            } else if let Some(source) = self.links.get(pid_val).map(|link| link.source) {
                if self.sources.replaying_sources.contains_key(&source) {
                    self.sources.replay_departures.insert(pid_val.to_string(), (source, false));
                    let _ = self.tx.send(Ev::ReplayDeparture(pid_val.to_string(), source, v.clone()));
                    return false;
                }
            }
            // A departure barrier `stage_event` admitted: the departed link's
            // already-read events were dispatched ahead of it, and the marker is
            // bound to that exact source. Consume it once and run the ordinary
            // finalizer now, with its normal return value. A marker whose source
            // is not the CURRENT link's belongs to a link replaced before this
            // ran: the successor is newer authority, so nothing of it is touched
            // (not even the cleanup below), and the stale marker dies here.
            if let Some(source) = self
                .sources.link_events
                .get_mut(pid_val)
                .and_then(|events| events.departure_ready.take())
            {
                return if self.links.get(pid_val).map(|link| link.source) == Some(source) {
                    self.finalize_peer_left(v)
                } else {
                    false
                };
            }
            // A barrier for this exact link is already queued: its events were
            // handed over, so the local queue is legitimately empty. A DUPLICATE
            // room signal must not finalize on that empty queue and beat the
            // barrier; the barrier does the drop. Checked after the ready marker
            // (that one is the validated hand-over itself).
            if let Some(source) = self
                .sources.link_events
                .get(pid_val)
                .and_then(|events| events.departure_pending)
            {
                if self.links.get(pid_val).map(|link| link.source) == Some(source) {
                    return false;
                }
                // The link it protected is gone or replaced: the flag dies with it.
                if let Some(events) = self.sources.link_events.get_mut(pid_val) {
                    events.departure_pending = None;
                }
            }
        }
        let pid = pid_val.to_string();
        self.roster.remove(&pid);
        self.direct.webrtc_only.remove(&pid);
        self.direct.cooldown_hinted.remove(&pid);
        if let Some(_state) = self.builds.builds.get(&pid) {
            #[cfg(feature = "test-hooks")]
            let generation = format!(" gen={}", _state.generation);
            #[cfg(not(feature = "test-hooks"))]
            let generation = "";
            self.log
                .debug(&format!("peer-left invalidated build pid={pid}{generation}"));
        }
        self.cancel_build(&pid);
        self.sources.retain_pending_except_pid(&pid);
        if !self.links.contains_key(&pid) {
            return false;
        }
        // Delegated (ephemeral) devices are removed on disconnect — not
        // deferred, not rejoinable; they must re-enroll on reconnect. The drop
        // itself still runs through `finalize_peer_left` below, because even a
        // delegated link can hold an already-read control (a temporary-access
        // decline) that belongs to this departure. Only the QUEUE HANDOVER is
        // allowed to run first; nothing about the delegation changes.
        let delegated = matches!(
            self.link(&pid).map(|l| &l.principal_kind),
            Some(PrincipalKind::Delegated { .. })
        );
        // Defer the drop while the data channel is still moving bytes, unless
        // this is the force re-injection from reap_deferred (the link has since
        // gone idle/dead and must drop now). TUNLION_TEST_NO_DEFER reverts to
        // the old unconditional-drop behaviour so an A/B repro can prove the
        // deferral is what saves the live transfer (baseline must FAIL).
        //
        // A receive that is already COMPLETE (`recv_done`: every file verified,
        // nothing in flight, not a daemon) has nothing left for a live channel
        // to carry, so deferring only delays the exit. That delay was 2 s on
        // every code transfer that finished on WebRTC: the sender exits right
        // after the delivery-ack and its data channel still reads as flowing
        // (`link_flowing` counts the last data byte for 3 s). Promotion now
        // lets small transfers finish on WebRTC, so this is the common case.
        let defer_disabled = test_hooks::no_defer();
        if !forced && !delegated && !defer_disabled && !self.recv_done && self.link_flowing(&pid) {
            // Idempotent: first peer-left for this sid records the original
            // payload; a duplicate is swallowed (no double-defer, no drop).
            self.digest.deferred_left
                .entry(pid.clone())
                .or_insert_with(|| v.clone());
            let name = self
                .link(&pid)
                .map(|l| l.name.clone())
                .unwrap_or_else(|| "peer".into());
            // DEBUG, resilience internal (deferred drop while channel flowing).
            self.log.debug(&format!(
                "{name} signaling left, data channel still flowing, deferring drop"
            ));
            return false;
        }
        // A current link can still hold events the transport already READ but
        // the loop has not forwarded yet (the per-link candidate queue is
        // drained once per turn by `pump_builds`). Dropping the link here
        // deletes that queue, so the last control a peer sent just before
        // leaving - a decline, a final open/close - is lost even though it
        // arrived. Hand over a BOUNDED batch of that link's current events in
        // order (never a loop over a concurrent producer), then queue an
        // internal, source-tagged departure behind them. Over the per-link
        // budget the hand-over fails closed: drop now, as before, and let the
        // gate reject the already-forwarded prefix once the link is gone.
        if !forced {
            match self.drain_current_link_events(&pid) {
                QueueDrain::Empty => {}
                QueueDrain::Moved(moved) => {
                    if let Some(source) = self.links.get(&pid).map(|link| link.source) {
                        let _ = self.tx.send(Ev::Sourced {
                            pid: pid.clone(),
                            source,
                            inner: Box::new(Ev::PeerLeft(v.clone())),
                        });
                        if let Some(events) = self.sources.link_events.get_mut(&pid) {
                            events.departure_pending = Some(source);
                        }
                        self.log.debug(&format!(
                            "peer-left for {pid}: {moved} already-read event(s) handed over ahead of the departure"
                        ));
                    }
                    return false;
                }
                QueueDrain::Overflow => {
                    self.log.debug(&format!(
                        "peer-left for {pid}: already-read events exceed {MAX_BUILD_EVENTS}; dropping without hand-over"
                    ));
                    return self.finalize_peer_left(v);
                }
            }
        }
        self.finalize_peer_left(v)
    }

    /// The departure itself, split out so a queued `Ev::PeerLeft` barrier can
    /// run it only after the departed link's already-read events were handled.
    /// `v` is the ORIGINAL peer-left payload (a forced reap re-injection runs
    /// this directly, exactly as it always did).
    ///
    /// This is the ONE drop path for an ordinary departure, so it keeps both
    /// tails: delegated/ephemeral devices still lose their enrollment at once
    /// and are never rejoinable, and every other link still opens the rejoin
    /// window when it was active. Nothing here retains a link indefinitely:
    /// the queue handover in `on_peer_left` defers the CALL by one queue drain,
    /// never the decision.
    fn finalize_peer_left(&mut self, v: &Value) -> bool {
        let Some(pid) = v["id"].as_str().map(str::to_string) else {
            return false;
        };
        // A forced reap discharge must not discard frames still in flight
        // on the dying transport (a receiver's final delivery-ack above
        // all): take the peer out first and close it only after the drop
        // grace, exactly as retire_serving_link does for a promotion.
        // The transport itself already closes on that grace inside
        // close_dropped_link; the peer was closed at once there.
        let grace_peer = if v["__fil_force_drop"].as_bool() == Some(true) {
            self.links.get_mut(&pid).and_then(|l| l.peer.take())
        } else {
            None
        };
        if matches!(
            self.link(&pid).map(|l| &l.principal_kind),
            Some(PrincipalKind::Delegated { .. })
        ) {
            let name = self.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
            self.drop_link(&pid, DropReason::OwnerCut);
            if let Some(peer) = grace_peer {
                tokio::spawn(async move {
                    tokio::time::sleep(DROP_CLOSE_GRACE).await;
                    peer.mark_closed();
                    peer.close().await;
                });
            }
            self.log.debug(&format!(
                "ephemeral device {name} disconnected, enrollment revoked"
            ));
            return false;
        }
        let was_active = self.is_active(&pid);
        self.drop_link(&pid, DropReason::OwnerCut);
        if was_active {
            // C21: informed waits, a peer that declared `brb` gets its
            // promised window (plus slack); an unannounced vanish gets the
            // short default. Their client auto-rejoins; C6 supersede or a
            // fresh adopt completes the recovery.
            self.rejoin.rejoin_window = match &self.rejoin.away {
                Some((apid, until)) if *apid == pid && *until > Instant::now() => {
                    until.duration_since(Instant::now()) + Duration::from_secs(15)
                }
                _ => self.host.rejoin_unwarned(),
            };
            self.rejoin.waiting_rejoin = Some(Instant::now());
        }
        if let Some(peer) = grace_peer {
            tokio::spawn(async move {
                tokio::time::sleep(DROP_CLOSE_GRACE).await;
                peer.mark_closed();
                peer.close().await;
            });
        }
        was_active
    }

    /// C21: any traffic from a peer cancels its declared absence.
    pub fn note_alive(&mut self, pid: &str) {
        if matches!(&self.rejoin.away, Some((apid, _)) if apid == pid) {
            self.rejoin.away = None;
        }
    }

    /// C26: set a link's roster presence; returns its name for the announce.
    pub fn link_presence(&mut self, pid: &str, p: Presence) -> String {
        match self.links.get_mut(pid) {
            Some(l) => {
                l.presence = p;
                l.name.clone()
            }
            None => String::new(),
        }
    }

    pub fn is_away(&self, pid: &str) -> bool {
        matches!(&self.rejoin.away, Some((apid, until)) if apid == pid && *until > Instant::now())
    }

    /// C26: one static colored status line showing EVERY peer, the changed
    /// one carrying the note, `✓ daring-wombat   ● deft-gibbon  away...`.
    /// `fallback_name` covers a peer already dropped from the map (peer-left).
    pub fn roster(
        &self,
        pid: &str,
        mark: &str,
        tone: impl Into<Tone>,
        note: &str,
        fallback_name: &str,
    ) -> String {
        // Frozen callers in `recv_cmd`/`send_cmd` still hand this a `ui::Tone`;
        // the CLI glue implements `From<ui::Tone>` so those calls do not move.
        let tone = tone.into();
        // A link with no name yet is labelled by its raw signaling id. That id
        // means nothing to a person (a first-time-user test read "ok alpha
        // ok 3f9c...e1" after `receive <code>`), so it shows only under -v:
        // the line names the peer it is about, and leaves unnamed others out.
        let show_raw = self.log.enabled(Level::Debug);
        let mut links: Vec<(&String, &Link)> = self.links.iter().collect();
        links.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        let mut parts = Vec::new();
        let mut seen = false;
        // A label that is ANY live link's signaling id or uid is an id, not a
        // name, whatever its shape.
        let is_some_links_id = |label: &str| {
            self.links.iter().any(|(k, l)| k == label || l.uid.as_deref() == Some(label))
        };
        for (id, l) in links {
            let unnamed = label_is_raw_id(l.label(), id, l.uid.as_deref()) || is_some_links_id(l.label());
            if id == pid {
                seen = true;
                let label = if unnamed && !show_raw && !label_is_raw_id(fallback_name, pid, None) {
                    fallback_name
                } else if unnamed && !show_raw {
                    "the other device"
                } else {
                    l.label()
                };
                parts.push(peer_entry(&*self.log, label, mark, tone, note));
            } else if unnamed && !show_raw {
                continue;
            } else {
                let (m, t, n) = presence_glyph(l.presence, self.link_liveness(id), &*self.log);
                parts.push(peer_entry(&*self.log, l.label(), m, t, n));
            }
        }
        if !seen {
            let label = if label_is_raw_id(fallback_name, pid, None) && !show_raw {
                "the other device"
            } else {
                fallback_name
            };
            parts.push(peer_entry(&*self.log, label, mark, tone, note));
        }
        format!("  {}", parts.join("   "))
    }

    /// #7 for the CLI: an offer from a roster peer we haven't linked yet
    /// creates a polite responder link. Stray signals from unknowns drop.
    /// Apply a relayed signal to `from`'s link. Never fatal (F6): the
    /// watchdog/grace machinery owns failed negotiations. On polite-side
    /// glare (webrtc-rs can't roll back out of have-local-offer) the link is
    /// rebuilt as a pure responder and the colliding offer re-applied.
    pub async fn apply_signal(&mut self, from: &str, data: Value) {
        let peer = match self.link(from).and_then(|l| l.peer.clone()) {
            Some(p) => p,
            None => {
                self.log.debug(&format!("tunlion: SIGNAL-DROPPED peer={from}: no WebRTC peer on the link (offer={})", is_offer_data(&data)));
                return;
            }
        };
        // The initiator rebuilt its peer connection on the same sid (a
        // rotation): its offer carries a new `pc` tag. Applying it to the
        // responder that answered the OLD connection is a renegotiation across
        // two different DTLS endpoints, which the fingerprint guard refuses:
        // the offer is never answered. Rebuild a fresh responder for it
        // instead. A link that reads as serving keeps its responder only for
        // an offer that is not from a LATER connection: "serving" is this
        // end's belief (a data channel is latched dead only by a read or a
        // stalled write), and a newer tag says the peer already closed it.
        // Refusing that offer left the owner's Mac unanswerable to dovm and
        // build-1 for hours (2026-12-19). The teardown still goes through
        // `drop_link`'s gate, which never drops a link whose peer answers.
        let serving = self
            .links
            .get(from)
            .and_then(|l| l.transport.as_ref())
            .is_some_and(|t| carries(t));
        let fresh = if peer.polite && is_offer_data(&data) {
            let (answered, offered) = (peer.remote_pc().await, data["pc"].as_u64());
            new_peer_connection(answered, offered) && (!serving || newer_peer_connection(answered, offered))
        } else {
            false
        };
        if fresh {
            self.log.debug(&format!(
                "tunlion: FRESH-RESPONDER peer={from}: offer from a new peer connection, rebuilding the responder"
            ));
            if let Err(e) = self.replace_responder(from, &data).await {
                self.log.trace(&format!("signal: fresh responder failed: {e} (recovering)"));
                return;
            }
            let envelope = json!({ "from": from, "data": data.clone() });
            if self.build_pending(from) {
                self.stage_signal(&envelope);
            } else if !self.hold_for_direct(&envelope) {
                if let Some(p) = self.link(from).and_then(|l| l.peer.clone()) {
                    if let Err(e) = p.handle_signal(data).await {
                        self.log.trace(&format!("signal failed to apply: {e} (recovering)"));
                    }
                }
            }
            return;
        }
        let offer = is_offer_data(&data).then(|| data.clone());
        match peer.handle_signal(data).await {
            Err(e) if offer.is_some() && e.downcast_ref::<net::DescriptionRefused>().is_some() => {
                // Refusal is not silence: the old responder can never take an
                // offer from another DTLS endpoint, and a trace line left the
                // sender waiting out its watchdog, then retrying into the same
                // refusal. Say so, and answer it from a fresh responder
                // (`drop_link`'s gate keeps a link whose peer still answers).
                let offer = offer.unwrap_or_default();
                self.log.note(&format!(
                    "link {from}: offer refused by the current connection ({e}); answering it from a fresh responder"
                ));
                if let Err(e) = self.replace_responder(from, &offer).await {
                    self.log.note(&format!("link {from}: fresh responder for a refused offer failed: {e}"));
                    return;
                }
                let envelope = json!({ "from": from, "data": offer.clone() });
                if self.build_pending(from) {
                    self.stage_signal(&envelope);
                    return;
                }
                if self.hold_for_direct(&envelope) {
                    return;
                }
                let replaced = self
                    .link(from)
                    .and_then(|l| l.peer.clone())
                    .filter(|p| !Arc::ptr_eq(p, &peer));
                let Some(fresh) = replaced else {
                    self.log.note(&format!(
                        "link {from}: kept the current connection, its peer still answers; the refused offer stays unanswered"
                    ));
                    return;
                };
                {
                    if let Err(e) = fresh.handle_signal(offer).await {
                        self.log.note(&format!("link {from}: fresh responder could not take the offer: {e}"));
                    }
                }
            }
            Ok(net::SignalOutcome::Handled) => {}
            Ok(net::SignalOutcome::Glare(offer)) => {
                if let Err(e) = self.replace_responder(from, &offer).await {
                    self.log.trace(&format!("signal: glare rebuild failed: {e} (recovering)"));
                    return;
                }
                if let Some(p) = self.link(from).and_then(|l| l.peer.clone()) {
                    if let Err(e) = p.handle_signal(offer).await {
                        self.log.trace(&format!("signal failed to apply: {e} (recovering)"));
                    }
                }
            }
            Err(e) => self.log.trace(&format!("signal failed to apply: {e} (recovering)")),
        }
    }

    /// Drop `from`'s link and build a responder for `offer` in its place. The
    /// replacement stands for the link it replaces: what that one was bound to
    /// (the pair secret a dial for a known device gave it) is carried over, or
    /// the new link would never prove the device and whatever waited on the
    /// device would wait for ever. Trust is never carried: the new link proves
    /// itself.
    async fn replace_responder(&mut self, from: &str, offer: &Value) -> Result<()> {
        let bound = self.links.get(from).and_then(|l| l.expected_secret.clone());
        self.drop_link(from, DropReason::Replaced);
        self.ensure_responder(from, offer).await?;
        if let (Some(bound), Some(link)) = (bound, self.links.get_mut(from)) {
            if link.expected_secret.is_none() {
                link.expected_secret = Some(bound);
            }
        }
        Ok(())
    }

    /// The SDP tail every driver loop runs after `ensure_responder`: stage the
    /// signal into a build still in flight for its sid, else HOLD it when our
    /// direct attempt for that sid is pending (no responder may be built yet,
    /// and the peer sends its offer once per connection), else apply it.
    pub async fn deliver_sdp_signal(&mut self, envelope: &Value) {
        let from = envelope["from"].as_str().unwrap_or_default().to_string();
        if self.build_pending(&from) {
            self.stage_signal(envelope);
            return;
        }
        if self.hold_for_direct(envelope) {
            return;
        }
        self.apply_signal(&from, envelope["data"].clone()).await;
    }

    pub async fn ensure_responder(&mut self, from: &str, data: &Value) -> Result<()> {
        // A held offer from an older attempt must not be replayed in front of
        // this newer one (the build below would answer the stale offer first).
        if self
            .direct
            .held_signals
            .get(from)
            .is_some_and(|h| supersedes_held(h, data))
        {
            self.discard_held(from, "a newer connection attempt arrived");
        }
        if let Some(uid) = data["uid"].as_str() {
            net::ensure_ascii_uid(uid)?;
            if let Some(info) = self.roster.get_mut(from) {
                // A signal payload names a uid only for a peer we have none
                // for yet. It never replaces one the roster already holds
                // (from the server's welcome / peer-joined), and it is never
                // authority: code authority is `holds_code_authority`.
                if info["uid"].as_str().is_none() {
                    info["uid"] = json!(uid);
                }
            } else {
                self.roster
                    .insert(from.to_string(), json!({ "id": from, "uid": uid }));
            }
        }
        let is_offer = data["type"].as_str() == Some("description")
            && data["description"]["type"].as_str() == Some("offer");
        if let Some(link) = self.links.get(from) {
            // The peer is building the relay beside a direct link of ours that
            // has no WebRTC peer to answer with (its stall ladder fired before
            // ours). Dropping the offer strands its relay: the offer is sent
            // once per connection. Build the answering side beside the
            // incumbent, the same make-before-break the escalating end runs;
            // `deliver_sdp_signal` stages the offer into that build.
            if offer_rescues_direct_link(&data, is_offer, link.direct, link.peer.is_some(), self.build_pending(from)) {
                let info = self
                    .roster
                    .get(from)
                    .cloned()
                    .unwrap_or_else(|| json!({ "id": from }));
                self.log.debug(&format!(
                    "tunlion: RELAY-OFFER-BESIDE-DIRECT peer={from}: building the answering relay link beside the direct link"
                ));
                // The peer committed to the relay for this pair: this end is
                // committed too, so the install arms its upgrade prober and the
                // pair can return to direct together (the escalating end does
                // the same in `escalate_to_relay`).
                self.resil.relay_committed.insert(from.to_string());
                self.establish_relay_rescue(info, Some(true)).await?;
            }
            return Ok(());
        }
        if data["type"].as_str() == Some("description")
            && data["description"]["type"].as_str() == Some("offer")
        {
            // Answer a WebRTC offer from a channel-peer EVEN IF we never got its
            // known-peer. The existing-member known-peer notification is
            // unreliable on prod (proven via the signaling harness: the NEW
            // joiner is reliably notified, but the EXISTING member often is NOT),
            // which left the acceptor ignoring a valid initiator's offer and
            // looking like "stuck connecting". One-sided discovery is now enough:
            // whoever discovers drives, the other answers. SAFE: trust still
            // gates entirely on the pair-proof MAC (an attacker without the
            // secret fails it and is never trusted), we only answer the offer
            // and let the proof decide. A later known-peer refreshes name/uid.
            let info = self
                .roster
                .get(from)
                .cloned()
                .unwrap_or_else(|| json!({ "id": from }));
            // SCOPED fallback, never blanket: only a peer that explicitly
            // announced `direct:false` (the browser hint) may cancel a pending
            // direct attempt from its offer. The L2/exec initiator deliberately
            // races a WebRTC peer against a direct-QUIC dial; cancelling for it
            // made the acceptor choose WebRTC and broke the direct path's
            // expiry/revocation close semantics (expiry-race + pty-resume
            // gates). CLI peers carry no hint, so their pending survives this.
            if self.direct.webrtc_only.contains(from) {
                let _ = self.take_direct_pending(from);
            }
            if self.links.len() < MAX_LINKS {
                // Forced responder: this link exists to answer THEIR offer.
                self.establish_as(info, Some(true)).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod relay_privacy_tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn direct_is_never_permitted_in_relay_mode() {
        for direct_ok in [false, true] {
            assert!(!direct_permitted(true, direct_ok));
        }
        assert!(direct_permitted(false, true));
        assert!(!direct_permitted(false, false));
    }

    /// One client->server websocket frame (clients always mask).
    async fn read_client_frame(s: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).await.ok()?;
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len = (h[1] & 0x7f) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.ok()?;
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).await.ok()?;
            len = u64::from_be_bytes(b);
        }
        let mut mask = [0u8; 4];
        if masked {
            s.read_exact(&mut mask).await.ok()?;
        }
        let mut payload = vec![0u8; len as usize];
        s.read_exact(&mut payload).await.ok()?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Some((opcode, payload))
    }

    /// One short unmasked server->client text frame.
    async fn send_text(s: &mut tokio::net::TcpStream, text: &str) {
        let bytes = text.as_bytes();
        assert!(bytes.len() < 126);
        let mut f = vec![0x81u8, bytes.len() as u8];
        f.extend_from_slice(bytes);
        s.write_all(&f).await.unwrap();
    }

    /// A minimal Engine.IO / Socket.IO endpoint: completes the handshake
    /// `filament_signal::connect` expects, then records every text frame the
    /// client sends until it closes. Everything a Conn emits is in that list.
    async fn fake_signaling() -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).await.unwrap();
                req.push(byte[0]);
            }
            let req = String::from_utf8_lossy(&req).to_string();
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .expect("websocket key");
            let digest = ring::digest::digest(
                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            );
            let accept = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
            s.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            send_text(&mut s, r#"0{"sid":"t","upgrades":[],"pingInterval":25000,"pingTimeout":20000}"#).await;
            let mut seen = Vec::new();
            while let Some((op, payload)) = read_client_frame(&mut s).await {
                match op {
                    0x1 => {
                        let t = String::from_utf8_lossy(&payload).to_string();
                        if t == "40" {
                            send_text(&mut s, "40").await;
                        }
                        seen.push(t);
                    }
                    0x8 => break,
                    _ => {}
                }
            }
            seen
        });
        (url, h)
    }

    // --relay hides our IP from the peer. A relay-mode Conn, even one whose
    // caller asked for direct (the daemon and L2 acceptors always do), must
    // never send a transport-offer: it carries our host/public candidates.
    #[test]
    fn a_relay_mode_conn_never_sends_a_transport_offer() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (url, server) = fake_signaling().await;
            let (itx, _irx) = mpsc::unbounded_channel::<filament_signal::Incoming>();
            let sio = filament_signal::connect(&url, itx)
                .await
                .expect("connect to the fake signaling endpoint");
            let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
            let mut conn = Conn::for_command(
                filament_transport::TransportContext::default(),
                &url,
                sio.clone(),
                tx,
                "uid-relay-test".to_string(),
                true, // --relay
                None,
                false,
                true, // direct requested (as `up` and L2 acceptors do)
                Arc::new(crate::host::NoLog),
                Arc::new(crate::host::NoHost),
            );
            assert!(!conn.direct_ok, "relay mode must not keep direct_ok");
            conn.start_direct("peer-sid", "00").await;
            conn.start_direct_fleet("peer-sid", "00").await;
            let _ = conn
                .start_direct_promote("peer-sid", "peer", "00", PromoteRole::Lead)
                .await;
            assert!(conn.direct_pending.is_empty(), "no direct attempt may be armed");
            // Control: the recorder really does see what this client emits.
            sio.emit(
                "signal",
                json!({ "to": "peer-sid", "data": { "type": "control-marker" } }),
            )
            .await
            .unwrap();
            sio.disconnect().await.unwrap();
            let seen = tokio::time::timeout(Duration::from_secs(10), server)
                .await
                .expect("fake signaling ended")
                .unwrap();
            assert!(seen.iter().any(|t| t.contains("control-marker")), "{seen:?}");
            assert!(
                !seen.iter().any(|t| t.contains("transport-offer")),
                "relay mode sent a transport-offer: {seen:?}"
            );
        });
    }

    /// A browser says `direct:false`; the acceptor must not even advertise a
    /// QUIC transport-offer for it. Without this the offer is emitted and the
    /// WebRTC link is suppressed until the direct budget expires, which is the
    /// "connecting" stall the web shell reported.
    #[test]
    fn a_browser_peer_never_gets_a_transport_offer() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (url, server) = fake_signaling().await;
            let (itx, _irx) = mpsc::unbounded_channel::<filament_signal::Incoming>();
            let sio = filament_signal::connect(&url, itx)
                .await
                .expect("connect to the fake signaling endpoint");
            let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
            let mut conn = Conn::for_command(
                filament_transport::TransportContext::default(),
                &url,
                sio.clone(),
                tx,
                "uid-host-test".to_string(),
                false, // not relay mode
                None,
                false,
                true, // direct requested, as the `up` daemon does
                Arc::new(crate::host::NoLog),
                Arc::new(crate::host::NoHost),
            );
            assert!(conn.direct_ok);
            let pid = "browser-sid";
            conn.roster
                .insert(pid.to_string(), json!({ "id": pid, "direct": false }));
            conn.direct.webrtc_only.insert(pid.to_string());
            conn.start_direct(pid, "00").await;
            assert!(
                conn.direct_pending.is_empty(),
                "a browser peer armed the direct-QUIC ladder"
            );
            sio.disconnect().await.unwrap();
            let seen = tokio::time::timeout(Duration::from_secs(10), server)
                .await
                .expect("fake signaling ended")
                .unwrap();
            assert!(
                !seen.iter().any(|t| t.contains("transport-offer")),
                "a browser peer was sent a transport-offer: {seen:?}"
            );
        });
    }
}

#[cfg(test)]
mod raw_label_tests {
    use super::label_is_raw_id;

    // `receive <code>` printed "ok <raw peer id>": names show, ids do not.
    #[test]
    fn ids_are_raw_and_names_are_not() {
        assert!(label_is_raw_id("Xy3_fAbcQ1", "Xy3_fAbcQ1", None));
        assert!(label_is_raw_id("u-123", "sid", Some("u-123")));
        assert!(label_is_raw_id("3f9c0a1be2d4c5f60718293a4b5c6d7e", "sid", None));
        assert!(!label_is_raw_id("alpha", "sid", None));
        assert!(!label_is_raw_id("p5-b", "sid", Some("uid")));
        // A session id that is not this link's key (the tester's "ok hNZONFIoto2k9bQ9ABGV").
        assert!(label_is_raw_id("hNZONFIoto2k9bQ9ABGV", "other-sid", None));
        // RC lab item 3: a session id with a single digit.
        assert!(label_is_raw_id("DrUEPIADYWGghg6rAAVO", "other-sid", None));
        // Names, including long mixed ones, stay names.
        assert!(!label_is_raw_id("WorkstationAlpha2", "sid", None));
        assert!(!label_is_raw_id("my-laptop-2024-home", "sid", None));
        assert!(!label_is_raw_id("buildbox-ci-runner-1", "sid", None));
        assert!(!label_is_raw_id("cafe", "sid", None)); // short hex is a name
    }
}

#[cfg(test)]
mod test_inline {
    use std::cell::Cell;

    thread_local! {
        static INLINE: Cell<bool> = const { Cell::new(true) };
    }

    pub fn enabled() -> bool {
        INLINE.with(Cell::get)
    }

    #[allow(dead_code)]
    pub fn set(on: bool) {
        INLINE.with(|flag| flag.set(on));
    }
}

#[cfg(test)]
mod tests {
    use crate::limits::MAX_ATTEMPTS;
    use crate::{AdoptSource, match_adoption_source};
    use std::collections::HashSet;

    #[test]
    fn exhausted_giveup_then_digest_does_not_recreate_link() {
        let mut suppressed = HashSet::new();
        let mut link_present = true;
        let mut attempts = MAX_ATTEMPTS;

        // Model the exhausted on_stuck transition: dropping the Link loses the
        // counter, so only the out-of-Link suppression mark carries the give-up.
        if attempts >= MAX_ATTEMPTS {
            link_present = false;
            attempts = 0;
            suppressed.insert("peer-sid".to_string());
        }
        assert!(!link_present);
        assert_eq!(attempts, 0);
        assert!(!match_adoption_source(
            &mut suppressed,
            "peer-sid",
            AdoptSource::Digest
        ));

        // A real contact is evidence the peer is reachable and clears only the
        // digest suppression, allowing the next adoption.
        assert!(match_adoption_source(
            &mut suppressed,
            "peer-sid",
            AdoptSource::Contact
        ));
        assert!(!suppressed.contains("peer-sid"));
        assert!(match_adoption_source(
            &mut suppressed,
            "peer-sid",
            AdoptSource::Digest
        ));
    }
}

/// Warm-hold identity, live-link replacement, the non-blocking retry ladder
/// and roster pruning: the defects behind the ~95s re-dial cycle and the
/// frozen event loop. Everything here runs without a network; `Conn` is built
/// on a loopback signaling client.
#[cfg(test)]
mod warm_identity_tests;

#[cfg(test)]
mod departure_tests {
    use super::departure_is_news;

    #[test]
    fn a_stale_duplicate_of_a_linked_peer_is_not_a_departure() {
        assert!(!departure_is_news("alpha", ["alpha", "bravo"]), "alpha is still linked");
        assert!(departure_is_news("alpha", ["bravo"]));
        assert!(departure_is_news("alpha", std::iter::empty::<&str>()));
        assert!(departure_is_news("", ["", "alpha"]), "an unnamed link is always reported");
    }
}

#[cfg(test)]
mod ice_fallback_tests {
    use super::*;

    // B08 on production signaling: a `join` whose first establish found the
    // config API slow exited 1 with "ICE config: no answer within 3s". A slow
    // API now falls back to STUN, which still finds a direct path.
    #[test]
    fn a_slow_config_api_falls_back_to_stun_unless_relay_is_forced() {
        assert!(ice_fallback_allowed(false));
        assert!(!ice_fallback_allowed(true), "a forced relay needs TURN and must say so");
        let cfg = stun_only_ice_config(&filament_transport::TransportContext::default());
        assert_eq!(cfg.ice_servers.len(), 1);
        assert!(cfg.ice_servers.iter().all(net::is_stun_only), "the fallback must never claim a relay");
        assert!(cfg.chunk_size > 0 && cfg.chunk_size <= 64 * 1024);
    }
}

/// The name a refused link is shown under: the name it PROVED, else the uid it
/// announced or its session id, marked unverified. Never the name of a paired
/// device it only claimed to be: a refusal comes before any proof, and anyone
/// can claim a uid.
pub fn refused_name(l: &Link, pid: &str) -> String {
    match &l.verified_name {
        Some(n) => n.clone(),
        None => format!("{} (unverified)", l.uid.as_deref().unwrap_or(pid)),
    }
}

/// How many refused links `status` keeps: the most recent ones.
pub const REFUSED_KEEP: usize = 16;

/// A refusal a peer gave this device: its words, when (unix seconds), the
/// typed code its frame carried (a link-revoked frame carries one; a refused
/// key exchange does not), the refusing device's key when its link had
/// proved one, and the install its uid named (`cli-<role>-<install>-...`),
/// which is all a refusal before any proof can say of who refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRefusal {
    pub why: String,
    pub at: u64,
    pub code: Option<crate::refusal::Code>,
    pub key: Option<String>,
    pub install: Option<String>,
    /// `key` is the store's record of the device this end's link was made
    /// for (a pair binding), not one the peer proved ([`RefusalOwner::Dialed`]).
    pub dialed: bool,
    /// The name the refusing peer claims on this owner's fleet channel, when
    /// nothing better says who it is ([`RefusalOwner::Claimed`]): a claim,
    /// never an identity.
    pub claimed: Option<String>,
    /// The rule that refused, when the peer's refusal named one (a never
    /// rule's id, from the link-revoked frame): what the apps link the
    /// refusal to.
    pub rule: Option<String>,
    /// The generation of the link the refusal came on, when it came on one.
    /// That link never answers its own refusal ([`refusal_is_current`]): a
    /// peer closes it only once the refusal is acknowledged, so it is still
    /// held, proven and answering when the refusal is recorded.
    pub link_gen: Option<u32>,
}

/// Which device a refusal belongs to, as [`Conn::refusal_owner`] decides it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefusalOwner {
    /// The link proved a device key ([`HeldRefusal::on`] reads it).
    Proved,
    /// No proof (a refusal comes before it), but the link was made for one of
    /// the store's pairing records: that record's key.
    Dialed([u8; 32]),
    /// A fleet link (no record to dial): the name the peer claims on this
    /// owner's fleet channel.
    Claimed(String),
    /// Nothing says who refused.
    Unknown,
}

impl HeldRefusal {
    /// This refusal, held for `owner` ([`Conn::refusal_owner`]).
    pub fn owned_by(mut self, owner: RefusalOwner) -> Self {
        match owner {
            RefusalOwner::Proved | RefusalOwner::Unknown => {}
            RefusalOwner::Dialed(key) if self.key.is_none() => {
                self.key = Some(hex::encode(key));
                self.dialed = true;
            }
            RefusalOwner::Dialed(_) => {}
            RefusalOwner::Claimed(name) => self.claimed = Some(name),
        }
        self
    }

    /// The refusal `why` given on `link` (None: the link is gone and only the
    /// name it dialed is known), with the refusing device's key and install as
    /// that link knows them. Every refusal is recorded through here.
    pub fn on(link: Option<&Link>, uid: Option<&str>, why: String, at: u64, code: Option<crate::refusal::Code>) -> Self {
        HeldRefusal {
            why,
            at,
            code,
            key: link.and_then(crate::access_gate::peer_device_key).map(hex::encode),
            install: link.and_then(|l| l.uid.as_deref()).or(uid).and_then(install_of_uid).map(str::to_string),
            dialed: false,
            claimed: None,
            rule: None,
            link_gen: link.map(|l| l.generation),
        }
    }

    /// This refusal, naming the rule that refused (`rule`, from the frame).
    pub fn by_rule(mut self, rule: Option<String>) -> Self {
        self.rule = rule;
        self
    }
}

/// The install a uid names: `cli-<role>-<install>-<process>` (or the pinned
/// `cli-<role>-<install>` a test gives). None for any other uid. Pure.
pub fn install_of_uid(uid: &str) -> Option<&str> {
    let (_role, rest) = uid.strip_prefix("cli-")?.split_once('-')?;
    rest.split('-').next().filter(|s| !s.is_empty())
}

/// A link this device holds now with a peer that proved who it is: the name
/// it is listed under, its authenticated device key (hex) and the install its
/// uid names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenPeer {
    pub name: String,
    pub key: Option<String>,
    pub install: Option<String>,
    /// The link's generation: the link a refusal came on is not a link from
    /// that device made since ([`HeldRefusal::link_gen`]).
    pub generation: Option<u32>,
}

/// Is the refusal held under `name` still this device's refusal: no proven
/// link held now is from the device that gave it, by its name, its device key
/// or its install. The one decision on a held refusal's currency: `status`
/// lists only current ones and [`supersede_refusals`] drops the rest. A peer
/// refused in an old build that upgraded and linked again is linked, not
/// refused.
///
/// A proven link answers only a refusal of the link itself (a version, a key
/// exchange: no typed `code`). A refusal with a code is the peer's word on
/// this device's access (revoked, frozen, removed), and a link that proves
/// keys says nothing about that: the revoked device re-links, proven, and the
/// peer cuts it again. Such a refusal goes only with a link under its own
/// name, as it always has.
///
/// The link the refusal came on answers nothing: it is the peer's last word
/// on it, and it closes once acknowledged. Pure.
pub fn refusal_is_current(name: &str, held: &HeldRefusal, linked: &[ProvenPeer]) -> bool {
    let answered_by_proof = held.code.is_none();
    !linked.iter().filter(|p| held.link_gen.is_none() || p.generation != held.link_gen).any(|p| {
        p.name == name
            || (answered_by_proof
                && ((held.key.is_some() && held.key == p.key)
                    || (held.install.is_some() && held.install == p.install)
                    || held.claimed.as_deref() == Some(p.name.as_str())))
    })
}

/// Drop every held refusal [`refusal_is_current`] says a proven link has
/// superseded, so it stays gone once that link drops again. Pure.
pub fn supersede_refusals(map: &mut SimHashMap<String, HeldRefusal>, linked: &[ProvenPeer]) {
    map.retain(|name, held| refusal_is_current(name, held, linked));
}

/// Record a refusal, keeping only the [`REFUSED_KEEP`] most recent, so a peer
/// that re-dials under fresh session ids cannot grow the list. Pure.
pub fn record_refusal(map: &mut SimHashMap<String, HeldRefusal>, name: String, held: HeldRefusal) {
    map.insert(name, held);
    while map.len() > REFUSED_KEEP {
        let oldest = map.iter().min_by(|a, b| a.1.at.cmp(&b.1.at).then(a.0.cmp(b.0))).map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}


/// The fleet placeholder is never read as a device's name: every production
/// read of a binding's name in this crate goes through
/// `peer_name_of_binding`, and the placeholder constant appears only where a
/// fleet binding is made or recognised.
#[cfg(test)]
mod fleet_placeholder_guard {
    #[test]
    fn the_fleet_placeholder_is_never_read_as_a_name() {
        // Where the placeholder may be named: its definition, the dial side
        // that makes and recognises the fleet binding, the LAN key list, and
        // `peer_name_of_binding` (through `direct::is_fleet_binding`).
        const MAKES: &[&str] = &["src/limits.rs", "src/conn/direct.rs", "src/lan_glue.rs"];
        // A binding read for what it is (the binding), not as a name: the
        // fleet-hello decision's debug line prints it.
        const RAW_BINDING: &[(&str, &str)] = &[("src/recv/dispatch/handlers/channel_ready.rs", "fleet-hello decision pid=")];
        let mut bad = Vec::new();
        for (rel, src) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
            let rel = rel.trim_start_matches("crates/filament-peerloop/").to_string();
            if rel.ends_with("tests.rs") || rel.contains("/tests/") {
                continue;
            }
            let prod = tunlion_source_scan::production(&src);
            if prod.contains(concat!("FLEET_", "LINK_NAME")) && !MAKES.contains(&rel.as_str()) {
                bad.push(format!("{rel}: names the fleet placeholder"));
            }
            // A binding's name: `expected_secret`'s `(name, _)` or `.0`, a LAN
            // reservation's `.name`. Read within the expression, it must pass
            // through `peer_name_of_binding`.
            for field in [concat!("expected_", "secret"), concat!("lan_", "binding")] {
                for (at, _) in prod.match_indices(field) {
                    let tail: String = prod[at..].chars().take(110).collect();
                    let expr = tail.split([';', '{']).next().unwrap_or("");
                    let reads_name = expr.contains("(n, _)") || expr.contains(".0") || expr.contains("b.name") || expr.contains("|(name, _)|");
                    let line_start = prod[..at].rfind('\n').map_or(0, |n| n + 1);
                    let in_comment = prod[line_start..at].trim_start().starts_with("//");
                    // Telling a binding fleet or not (`is_fleet_binding`) reads
                    // it as a binding, not as a name.
                    if !reads_name || in_comment || expr.contains("peer_name_of_binding") || expr.contains("is_fleet_binding") {
                        continue;
                    }
                    let before = &prod[at.saturating_sub(1500)..at];
                    if RAW_BINDING.iter().any(|(f, why)| *f == rel && before.contains(why)) {
                        continue;
                    }
                    bad.push(format!("{rel}: a binding name read raw: {}", expr.trim()));
                }
            }
        }
        assert!(bad.is_empty(), "read through conn::peer_name_of_binding:\n{}", bad.join("\n"));
    }
}

#[cfg(test)]
mod refused_record_tests {
    use super::*;

    #[test]
    fn the_refused_list_keeps_only_the_most_recent() {
        let mut m = SimHashMap::default();
        for i in 0..(REFUSED_KEEP as u64 + 10) {
            record_refusal(&mut m, format!("sid-{i} (unverified)"), HeldRefusal::on(None, None, "why".into(), i, None));
        }
        assert_eq!(m.len(), REFUSED_KEEP);
        assert!(!m.contains_key("sid-0 (unverified)"), "the oldest went first");
        assert!(m.contains_key(&format!("sid-{} (unverified)", REFUSED_KEEP as u64 + 9)));
    }

    #[test]
    fn an_install_is_read_from_its_uid() {
        assert_eq!(install_of_uid("cli-r-023dbbdc-6595134e7dfdf"), Some("023dbbdc"));
        assert_eq!(install_of_uid("cli-s-gate11"), Some("gate11"));
        assert_eq!(install_of_uid("uid-alpha"), None);
        assert_eq!(install_of_uid("cli-r-"), None);
    }

    /// The Mac on a new build was refused by dovm's and build-1's daemons while
    /// they still ran the old link key exchange, held under their uid names
    /// (unverified: a refusal comes before any proof). Both upgraded and linked
    /// again, proven, under their device names, and the Mac kept both
    /// refusals for good. A proven link from the same install supersedes the
    /// refusal: it is gone from `status` and from the map, and stays gone once
    /// that link drops.
    #[test]
    fn a_refusal_from_an_old_build_is_gone_once_the_same_install_links_proven() {
        let mut m = SimHashMap::default();
        let old = "cli-r-023dbbdc-6595134e7dfdf";
        let why = "the other device runs version 1 of the link key exchange, this one runs 2; update both devices";
        record_refusal(&mut m, format!("{old} (unverified)"), HeldRefusal::on(None, Some(old), why.into(), 316, None));
        let other = "cli-r-aed0e5fe-11aa";
        record_refusal(&mut m, format!("{other} (unverified)"), HeldRefusal::on(None, Some(other), why.into(), 316, None));
        let dovm = ProvenPeer { name: "dovm".into(), key: Some("ab".repeat(32)), install: Some("023dbbdc".into()), generation: None };
        let shown: Vec<&String> = m.iter().filter(|(n, h)| refusal_is_current(n, h, std::slice::from_ref(&dovm))).map(|(n, _)| n).collect();
        assert_eq!(shown, [&format!("{other} (unverified)")], "dovm linked again: only build-1's refusal is current");
        supersede_refusals(&mut m, std::slice::from_ref(&dovm));
        assert!(!m.contains_key(&format!("{old} (unverified)")), "the superseded refusal is still held");
        assert!(m.contains_key(&format!("{other} (unverified)")), "another install's refusal is not dovm's to clear");
        // The link drops: the refusal does not come back.
        assert!(m.iter().all(|(n, h)| refusal_is_current(n, h, &[])) && m.len() == 1);
        // A refusal that proved a key is superseded by that key, whatever the name.
        let mut k = SimHashMap::default();
        let held = HeldRefusal { key: Some("cd".repeat(32)), ..HeldRefusal::on(None, None, "device revoked".into(), 9, None) };
        record_refusal(&mut k, "phone".into(), held);
        let renamed = ProvenPeer { name: "phone-2".into(), key: Some("cd".repeat(32)), install: None, generation: None };
        let stranger = ProvenPeer { name: "laptop".into(), key: Some("ef".repeat(32)), install: None, generation: None };
        supersede_refusals(&mut k, &[stranger]);
        assert_eq!(k.len(), 1, "another device's link supersedes nothing");
        supersede_refusals(&mut k, &[renamed]);
        assert!(k.is_empty());
    }

    /// Revoke gate C: a frozen device kept re-linking to its owner over the
    /// LAN, each link proving both keys before the owner cut it, and each one
    /// dropped the owner's "device revoked" refusal, so the device's forward
    /// never learned it was revoked and kept running. A proven link is no
    /// answer to the peer's word on this device's access.
    #[test]
    fn a_proven_link_does_not_answer_a_revocation() {
        let mut m = SimHashMap::default();
        let revoked = HeldRefusal {
            key: Some("cd".repeat(32)),
            ..HeldRefusal::on(None, Some("cli-r-0a0a0a0a-1"), "device revoked".into(), 9, Some(crate::refusal::Code::CertRevoked))
        }
        .owned_by(RefusalOwner::Claimed("alpha".into()));
        record_refusal(&mut m, "lan-1 (unverified)".into(), revoked);
        let relinked = ProvenPeer { name: "alpha".into(), key: Some("cd".repeat(32)), install: Some("0a0a0a0a".into()), generation: None };
        supersede_refusals(&mut m, std::slice::from_ref(&relinked));
        assert_eq!(m.len(), 1, "a proven re-link dropped the revocation");
        // A link under the refusal's own name still clears it, as before.
        let named = ProvenPeer { name: "lan-1 (unverified)".into(), key: None, install: None, generation: None };
        supersede_refusals(&mut m, &[named]);
        assert!(m.is_empty());
    }
}
