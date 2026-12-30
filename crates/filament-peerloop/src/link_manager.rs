//! LINK MANAGER: the one place that decides which link a piece of work rides,
//! when a link is worth keeping warm, when a direct standby has earned the
//! cutover, and which correction a stalled link gets.
//!
//! Discipline (the same split as `resilience.rs`): every function here is PURE.
//! It takes an observation of the links (route, liveness, idleness, the identity
//! they proved, what rides on them) plus what the caller wants, and returns a
//! plan. `Conn` and the daemon control socket own the state and the I/O; they
//! build the observation, ask in here, and carry out the answer. A decision that
//! lives here can be unit-tested without a network and model-checked in
//! `proofs/link_manager_model.py`.
//!
//! Before this module the same decisions were spread across `conn.rs`
//! (warm-hold), `daemon_ctl.rs` (warm reuse, peer presence) and the upgrade
//! prober, each with its own copy of the eligibility rules. They are gathered
//! here unchanged: this module changes WHERE a rule is written, not what it says.

// Warm reuse (the only placement caller today) is unix-only, like the control
// socket it serves.
#![cfg_attr(not(unix), allow(dead_code))]

pub mod liveness;

/// A non-direct (relay/WebRTC) link has no QUIC keepalive, so an idle one may be
/// silently NAT/relay-evicted while `is_alive()`/`is_dead()` still lag (the read
/// loop hasn't seen the EOF yet). Container/DERP paths evict ~10s; reusing such a
/// link would open a stream into a black hole and hang. So past this idle window
/// we refuse to warm-reuse a non-direct link and fall back to a fresh establish
/// (correct, just not free). Direct links are exempt: the keepalive keeps them
/// genuinely alive across idle gaps, and their `idle_ms()` is unreliable here
/// anyway (quinn keepalive frames don't stamp last_activity).
/// The net.rs 5s relay keepalive keeps idle_ms under this gate on healthy links;
/// tripping it means the keepalive stopped, so a fresh establish is the right answer.
pub const WARM_RELAY_STALE_MS: u64 = 8_000;

// ============================================================================
// PLACEMENT: which existing link (if any) a request rides.
// ============================================================================

/// What the caller wants to do with a device. Every class is placed by the same
/// rule today; the class is carried so the rule can differ per class without
/// touching any caller (a bulk transfer next to a live shell is the first case
/// that will want its own connection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Work {
    /// Interactive: shell, pty, exec, forward, nc, control requests.
    Interactive,
    /// Bulk: a file transfer or sync of about `bytes`.
    Bulk { bytes: u64 },
    /// Mesh traffic and fleet control (rendezvous, roster).
    Mesh,
}

/// One link as placement sees it.
#[derive(Debug, Clone)]
pub struct LinkObs<'a> {
    pub pid: &'a str,
    /// The device name this link PROVED it reaches (`Link::verified_name`).
    pub verified_name: Option<&'a str>,
    /// The canonical store name of an exact authenticated LAN DEVICE reservation
    /// (`Link::authenticated_device_name`). Populated by the caller ONLY while the
    /// reservation's `(name, secret)` is the current store's binding and the
    /// secret is not revoked. A routing name, never an identity proof: the link
    /// stays untrusted and un-Proven, and no capability is granted.
    pub lan_device_name: Option<&'a str>,
    /// We know WHO this link reaches: the legacy pair-proof trust flag, or a
    /// proven certificate binding. This decides ROUTING, never permission: what
    /// the peer may do is still decided by the capability gate on its side.
    pub identity_known: bool,
    /// The link has a transport at all.
    pub has_transport: bool,
    /// The transport's own liveness verdict.
    pub alive: bool,
    /// An authenticated direct (QUIC) link rather than WebRTC/relay. A
    /// relayed QUIC link is direct here: it is the same QUIC link, with its
    /// own keepalive and heartbeat lane. Where it goes is [`Self::route`].
    pub direct: bool,
    /// The kind of path a direct link's route label names (`Link::direct_route`
    /// read by `RouteKind::parse`): lan, direct, or relay for a relayed QUIC
    /// link. `None` for a WebRTC link or an unknown label.
    pub route: Option<crate::route_kind::RouteKind>,
    /// Milliseconds since the transport last moved bytes either way.
    pub idle_ms: u64,
    /// Milliseconds since the link was established (`Link::established_at`).
    /// This is the only lifetime signal a link carries: nothing on it records
    /// WHY it was dialled, and a one-shot `exec` client proves the same pair
    /// identity as the long-lived daemon it runs next to. So placement uses age,
    /// not a purpose bit, to keep a freshly-created one-shot link from
    /// displacing the stable link the daemon already holds.
    ///
    /// `None` means the lifetime is unknown; it ranks as the youngest, so an
    /// unknown-age link never outranks one we know has lived longer.
    pub age_ms: Option<u64>,
    /// The process at the far end said it is a DAEMON (`up`), in the `caps`
    /// its receive loop sends when the link is ready (`Link::peer_daemon`).
    /// A device runs more than one process that proves its identity: its
    /// daemon, and every `tunlion shell`/`exec`/`send` command it runs, each
    /// on a link of its own. Only the daemon answers the requests a warm
    /// reuse carries (a file offer, an exec, a pty, an open, a reach ping).
    pub peer_daemon: bool,
    /// The device key this link authenticated (`access_gate::peer_device_key`:
    /// a proven identity, or a verified overlay announce on this link). A
    /// request addressed by key name is placed only by this, never by a name.
    pub device_key: Option<[u8; 32]>,
}

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// Ride this existing link.
    Reuse { pid: String },
    /// No existing link qualifies: establish a fresh one.
    Establish,
}

/// May a request for `peer` ride this link? Pure.
///
/// The link must reach `peer` by its PROVEN name (matched case-insensitively),
/// OR by an exact authenticated LAN DEVICE reservation that the caller has
/// already checked against the current store. A LAN link is deliberately NOT
/// `identity_known` and stays untrusted/un-Proven; this is a routing decision
/// only, and permission is still decided by the receiving capability gate. The
/// link must be alive; a non-direct link must also not have gone quiet past
/// `WARM_RELAY_STALE_MS`, since that is a relay path that may already be evicted.
pub fn eligible(l: &LinkObs<'_>, peer: &str) -> bool {
    reaches_peer(l, peer)
        && l.has_transport
        && l.alive
        && (l.direct || l.idle_ms < WARM_RELAY_STALE_MS)
}

/// May a REQUEST for `peer` be placed on this link? [`eligible`], and the far
/// end is the device's daemon. Pure.
///
/// A link that proved the right identity can still end at a command process
/// of that device rather than at its daemon: on 2026-11-29 a `tunlion shell
/// dvps` running on studio held three direct links to dvps, all proven as
/// 'studio', while studio's daemon held a WebRTC one. dvps's warm `send` to
/// studio was placed on a shell client's link (direct beats relay), the
/// client never answered the offer, and the send failed after 60 s; dvps's
/// warm `exec` was placed there too, missed its preflight pong, and dropped
/// the link as a zombie, cutting the user's shell. A link whose peer never
/// said it is a daemon is not a place for a request; a cold dial reaches the
/// daemon instead.
pub fn serves_requests(l: &LinkObs<'_>, peer: &str) -> bool {
    eligible(l, peer) && l.peer_daemon
}

/// Place `work` for `peer` on the given links. Pure.
///
/// Only a link to the device's daemon qualifies ([`serves_requests`]); among
/// those a direct one is preferred over a relayed one (P6). Among links of the
/// same kind the LONGEST-LIVED one wins: two daemon links to one device (a
/// re-dial beside the held one) are told apart by age, and the stable one
/// keeps the work. A command process of the device (a one-shot `exec`, a
/// `shell`) proves the same identity, so age alone once had to keep its link
/// from being chosen; it lost to a client that was older, or direct beside a
/// relayed daemon link. `LinkObs::peer_daemon` excludes it outright now.
///
/// Ties are broken by the lexicographically smallest pid, not by iteration
/// order, so the same link set always yields the same placement.
pub fn place(_work: Work, peer: &str, links: &[LinkObs<'_>]) -> Placement {
    // A key name that reaches links of more than one device names no device:
    // refuse to guess (never a placement on either).
    if key_name_ambiguous(peer, links) {
        return Placement::Establish;
    }
    let decision = links
        .iter()
        .filter(|l| serves_requests(l, peer))
        .max_by(|a, b| link_order(a, b))
        .map(|l| Placement::Reuse { pid: l.pid.to_string() })
        .unwrap_or(Placement::Establish);

    #[cfg(feature = "sim")]
    {
        crate::sim::assertions::record_antecedent("lm_placement_checked");
        match &decision {
            Placement::Reuse { pid } => {
                if let Some(chosen) = links.iter().find(|l| l.pid == pid) {
                    crate::sim::assertions::record_always(
                        "lm_p1_p4_eligible",
                        serves_requests(chosen, peer),
                        || format!("link_manager chose ineligible link pid={pid} for peer={peer}"),
                    );
                    let best = links.iter().filter(|l| serves_requests(l, peer)).map(path_rank).max();
                    crate::sim::assertions::record_always(
                        "lm_p6_prefer_direct",
                        best.is_none_or(|b| path_rank(chosen) == b),
                        || format!("link_manager picked relay pid={pid} while direct existed"),
                    );
                }
            }
            Placement::Establish => {
                let any_eligible = links.iter().any(|l| serves_requests(l, peer));
                crate::sim::assertions::record_always(
                    "lm_p5_reuse_available",
                    !any_eligible,
                    || format!("link_manager returned Establish while an eligible link existed for peer={peer}"),
                );
            }
        }
    }

    decision
}

/// Does this link reach `peer`: by the name it proved, by an exact
/// authenticated LAN reservation, or by a key name of the key it
/// authenticated? Routing only. Pure.
pub fn reaches_peer(l: &LinkObs<'_>, peer: &str) -> bool {
    (l.identity_known && l.verified_name.is_some_and(|n| crate::device_name::name_matches(n, peer)))
        || l.lan_device_name.is_some_and(|n| crate::device_name::name_matches(n, peer))
        || l.device_key.is_some_and(|k| crate::device_ref::DeviceRef::matches_key(peer, &k))
}

/// Does the key name `peer` reach links of more than one device among
/// `links`: two authenticated keys, or a key on one link and a proved name
/// (equal to that key name) on a link that names another key or none? Pure.
pub fn key_name_ambiguous(peer: &str, links: &[LinkObs<'_>]) -> bool {
    if !crate::device_ref::DeviceRef::is_key_name(peer) {
        return false;
    }
    let mut ids = links.iter().filter(|l| reaches_peer(l, peer)).map(|l| l.device_key);
    match ids.next() {
        Some(first) => ids.any(|k| k != first),
        None => false,
    }
}

/// THE rank of a link's path, higher is preferred: a QUIC link over a direct
/// or local path (2), a QUIC link over a TURN relay (1), a WebRTC link (0).
/// The one place paths are ranked (docs/design/quic-over-turn.md 4.4). Pure.
pub fn path_rank(l: &LinkObs<'_>) -> u8 {
    use crate::route_kind::RouteKind;
    match (l.direct, l.route) {
        (false, _) => 0,
        (true, Some(RouteKind::Relay)) => 1,
        (true, _) => 2,
    }
}

/// THE order between two links to one device, for everything that picks one
/// of them ([`place`], [`route_link`]): the better path ([`path_rank`]: a
/// direct QUIC link over a relayed QUIC one over a WebRTC one), then the
/// longest-lived, then the smallest pid, so the same link set always yields
/// the same choice. `max_by` with this picks the preferred link. Pure.
pub fn link_order(a: &LinkObs<'_>, b: &LinkObs<'_>) -> std::cmp::Ordering {
    path_rank(a)
        .cmp(&path_rank(b))
        .then_with(|| age_rank(a).cmp(&age_rank(b)))
        // Reversed so `max_by` picks the SMALLEST pid on a full tie.
        .then_with(|| b.pid.cmp(a.pid))
}

/// THE link that carries device `key`'s overlay host route: among the links
/// that recorded a verified announce binding for `key` on their own channel
/// (`bound`) and that serve now (alive, and a relayed one not gone quiet), the
/// one [`link_order`] prefers. `None`: no link may carry it.
///
/// Which link carries the route used to be a side effect of which announce was
/// accepted last. After a daemon restart two devices hold two links at once
/// (the local-network one and the direct one); the second link's announce
/// could be refused as a stale sequence, and when the link the route rode
/// died nothing moved it (mesh-matrix fleet_mixed, step 10). Announce
/// acceptance only records a link's binding now; the route is this function's
/// answer, derived again whenever a link's verdict or a binding changes. Pure.
pub fn route_link(key: &[u8; 32], links: &[LinkObs<'_>], bound: impl Fn(&str) -> Option<[u8; 32]>) -> Option<String> {
    links
        .iter()
        .filter(|l| {
            bound(l.pid) == Some(*key)
                && l.device_key.is_none_or(|k| k == *key)
                && l.has_transport
                && l.alive
                && (l.direct || l.idle_ms < WARM_RELAY_STALE_MS)
        })
        .max_by(|a, b| link_order(a, b))
        .map(|l| l.pid.to_string())
}

/// A link's lifetime for placement. Unknown ranks as youngest (0 ms), so it
/// cannot displace a link we know has been alive longer.
fn age_rank(l: &LinkObs<'_>) -> u64 {
    l.age_ms.unwrap_or(0)
}

/// Is the PEER on this link demonstrably there right now? What `devices` may
/// call "online" and what refreshes a device's "last seen". Pure.
///
/// `alive` is the transport's own verdict (a direct QUIC link flips it within
/// its 21 s idle timeout of a peer going silent). `heard_ms` is how long since
/// the peer last sent anything, where the transport tracks it (relay links):
/// both ends send a keepalive every 5 s, so past WARM_RELAY_STALE_MS of silence
/// the peer is gone even though our own keepalive writes keep succeeding. It
/// used to be judged on `idle_ms`, which those writes stamp, so a relay link to
/// a SIGSTOPped or wiped peer read as "online (last seen just now)" forever.
/// Without `heard_ms`, a relay link falls back to the old `idle_ms` rule.
pub fn peer_present(alive: bool, direct: bool, heard_ms: Option<u64>, idle_ms: u64) -> bool {
    alive
        && match heard_ms {
            Some(h) => h < WARM_RELAY_STALE_MS,
            None => direct || idle_ms < WARM_RELAY_STALE_MS,
        }
}

/// Peer-originated liveness for a relay/DataChannel link. `heard_ms` is stamped
/// only by the PEER (see `Transport::heard_ms`); our own relay keepalive writes
/// stamp `idle_ms` but not this. `Some(true)` means the peer was heard inside
/// the one stale window above, `Some(false)` means it has gone silent past it,
/// and `None` means the transport does not track peer-only silence (direct
/// QUIC), so the caller must apply its own transport-bounded rule.
///
/// This is the same rule as `peer_present` for tracked transports, exposed
/// without the `alive`/`direct` inputs so a caller that has already judged
/// transport liveness does not restate the window.
pub fn relay_peer_live(heard_ms: Option<u64>) -> Option<bool> {
    heard_ms.map(|heard| heard < WARM_RELAY_STALE_MS)
}

// ============================================================================
// WARM-HOLD: should a link to a warm-tier device be dialled this tick?
// ============================================================================

/// One link as warm-hold sees it.
pub struct WarmLinkView<'a> {
    pub pid: &'a str,
    /// `link_petname`: the device it is bound to, when known.
    pub petname: Option<&'a str>,
    /// The name the link was born with (a display name for a WebRTC link,
    /// the petname for a direct one).
    pub name: &'a str,
    /// `Conn::has_live_transport`: serving, or still making progress (#246:
    /// a WebRTC build mid-ICE counts). Such a link is never torn down or
    /// re-dialled from here, but it does not stand for the device either.
    pub live: bool,
    /// The link is HELD for the device: its identity is proven
    /// (`verified_name`), it actually carries traffic (`Conn::link_carries`,
    /// not merely a build in flight) and its far end said it is the device's
    /// daemon (`Link::peer_daemon`). Only such a link answers the requests a
    /// warm link exists for, so only such a link satisfies warm-hold.
    pub held: bool,
}

/// One roster entry (a sid we saw on signaling) as warm-hold sees it.
pub struct WarmRosterView<'a> {
    pub pid: &'a str,
    /// The DISPLAY name the sid announced.
    pub name: Option<&'a str>,
    /// The pair channel it was met on, for a channel-introduced entry.
    pub channel: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WarmDecision {
    /// A held link to the device's daemon exists (`WarmLinkView::held`):
    /// leave it alone.
    Skip { pid: String },
    /// No held link, and every present sid of the device already has a live
    /// link (a build still in flight, or a command process's link): nothing
    /// to dial, and nothing to tear down (#246). The pid is that live link.
    Wait { pid: String },
    /// No held link: dial this present sid, which has no live link yet.
    Establish { pid: String },
    /// No live link and no present sid to dial.
    Absent,
}

/// What warm-hold should do for `peer` this tick. Pure, so the rule is
/// testable without a network.
///
/// `peer` is a warm-tier key. For a paired device (`channel` is its pair
/// channel) the device is identified by that channel and by the petname
/// links carry, never by the display name a sid announces: two devices may
/// share a display name and one device changes sids. Only a key that is not a
/// paired device falls back to matching display name or sid.
///
/// Skip only when a link to the device is HELD (`WarmLinkView::held`:
/// proven, carrying, to the device's daemon), whatever its kind (direct,
/// WebRTC, relay) or the name it was born with. A link that is merely live
/// (#246: a build mid-establish, or a `shell`/`forward` command process of
/// the device on a link of its own) does not stand for the device: on
/// 2026-12-01 a never-answering sid's ladder and a FleetSibling CLI link
/// each kept dvps from dialling the Mac's daemon (#892). Such a link is still
/// never re-dialled or torn down from here; its sid is just not a candidate.
///
/// Otherwise dial one of the sids actually present for the device that has
/// no live link; `rotation` (the peer's consecutive failure count) walks
/// through them when there are several, so one stale sid cannot absorb every
/// attempt. With none left, `Wait` on the live link.
pub fn warm_decide(
    peer: &str,
    channel: Option<&str>,
    links: &[WarmLinkView<'_>],
    roster: &[WarmRosterView<'_>],
    rotation: usize,
) -> WarmDecision {
    let is_peer = |s: &str| crate::device_name::name_matches(s, peer);
    let mut sids: Vec<&str> = roster
        .iter()
        .filter(|r| match channel {
            Some(ch) => r.channel == Some(ch),
            None => r.name.is_some_and(is_peer) || is_peer(r.pid),
        })
        .map(|r| r.pid)
        .collect();
    sids.sort_unstable();
    sids.dedup();
    let belongs = |l: &WarmLinkView<'_>| {
        l.petname.is_some_and(is_peer)
            || sids.contains(&l.pid)
            || (channel.is_none() && (is_peer(l.name) || is_peer(l.pid)))
    };
    if let Some(l) = links.iter().filter(|l| l.held && belongs(*l)).min_by_key(|l| l.pid) {
        return WarmDecision::Skip {
            pid: l.pid.to_string(),
        };
    }
    // A sid with a live link of any kind is not dialled: a build in flight
    // is left to finish (#246), and a command process's link is not where the
    // daemon answers.
    let linked = |pid: &str| links.iter().any(|l| (l.live || l.held) && l.pid == pid);
    let dialable: Vec<&str> = sids.iter().copied().filter(|pid| !linked(pid)).collect();
    if !dialable.is_empty() {
        return WarmDecision::Establish {
            pid: dialable[rotation % dialable.len()].to_string(),
        };
    }
    if let Some(l) = links.iter().filter(|l| l.live && belongs(*l)).min_by_key(|l| l.pid) {
        return WarmDecision::Wait {
            pid: l.pid.to_string(),
        };
    }
    if sids.is_empty() {
        return WarmDecision::Absent;
    }
    // Every present sid is linked, but none of those links belongs to the
    // device by petname: still nothing to dial.
    WarmDecision::Wait {
        pid: sids[0].to_string(),
    }
}

// ============================================================================
// UPGRADE: has a direct standby earned the cutover from relay?
// ============================================================================

/// The verify decision lives in filament-proto (`link_verify`) so the
/// tunlion-simulator replays the production rule; re-exported for callers.
pub use filament_proto::link_verify::{decide_upgrade_verify, VerifyAction, MIN_VERIFY_BEATS};

// ============================================================================
// DIRECT FLAP MEMORY: which transport a device's next link is chosen on.
// ============================================================================
//
// #892: direct QUIC to a device behind a carrier NAT that honours the punch
// and then drops the mapping came up, carried a few frames, and died to the
// 21 s idle timeout 22-33 s later, 37 times out of 51, while WebRTC to the same
// device held for 12+ minutes. Nothing remembered it, so every re-dial raced
// direct first and won again. This is the memory: per device, early losses of
// the direct path count strikes, enough strikes put the device in a cooldown
// in which its links are built on WebRTC (`Conn::start_direct_inner` treats it
// like `relay_committed`), and the only way back to direct is the existing
// relay->direct upgrade prober and its verify window ([`decide_upgrade_verify`]),
// which first fires when the cooldown ends. A device whose direct path holds
// never gets a strike, so its selection is unchanged.

/// A direct path to a device's daemon that is lost to the network before this
/// long is an early death (a strike).
pub const DIRECT_EARLY_DEATH_MS: u64 = 60_000;
/// A direct path that lives this long has PROVED itself: strikes and the
/// cooldown level reset. Well past the early window on purpose: QUIC declares
/// the loss 21 s after the path last carried anything, so a path that died at
/// 40 s reads as 61 s, and #892's flapping path had such ends (59, 61, 65, 74,
/// 79 s) among the 22-33 s ones. Between the two windows an end counts for
/// nothing either way.
pub const DIRECT_PROVEN_MS: u64 = 10 * 60_000;
/// Early deaths that put a device with a clean record into a cooldown.
pub const DIRECT_FLAP_STRIKES: u32 = 2;
/// Strikes further apart than this do not add up: an isolated loss a day is
/// weather, not a flapping path.
pub const DIRECT_FLAP_STRIKE_WINDOW_MS: u64 = 10 * 60_000;
/// The first cooldown. Each further one (no direct path proved itself in
/// between) doubles, up to [`DIRECT_COOLDOWN_CAP_MS`].
pub const DIRECT_COOLDOWN_BASE_MS: u64 = 30 * 60_000;
pub const DIRECT_COOLDOWN_CAP_MS: u64 = 4 * 60 * 60_000;

/// The flap memory's tunables. Production uses [`FlapParams::DEFAULT`]; a gate
/// shortens the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlapParams {
    pub early_ms: u64,
    pub proven_ms: u64,
    pub strikes: u32,
    pub strike_window_ms: u64,
    pub base_ms: u64,
    pub cap_ms: u64,
}

impl FlapParams {
    pub const DEFAULT: FlapParams = FlapParams {
        early_ms: DIRECT_EARLY_DEATH_MS,
        proven_ms: DIRECT_PROVEN_MS,
        strikes: DIRECT_FLAP_STRIKES,
        strike_window_ms: DIRECT_FLAP_STRIKE_WINDOW_MS,
        base_ms: DIRECT_COOLDOWN_BASE_MS,
        cap_ms: DIRECT_COOLDOWN_CAP_MS,
    };
}

impl Default for FlapParams {
    fn default() -> Self {
        FlapParams::DEFAULT
    }
}

/// One device's direct flap record. Times are monotonic milliseconds
/// (`clock::now_ms`); the record lives in daemon memory only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectFlap {
    /// Early deaths counted toward the next cooldown.
    pub strikes: u32,
    /// When the last strike was counted.
    pub last_strike_ms: Option<u64>,
    /// Cooldowns entered since a direct path last proved itself. It doubles
    /// the next cooldown, and while it is above zero the device is on
    /// probation: ONE early death re-enters the cooldown.
    pub level: u32,
    /// Links to the device are built on WebRTC until this time.
    pub cooled_until_ms: Option<u64>,
}

/// How a direct path to a device ended, as the flap memory counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectEnd {
    /// Lost to the network before `early_ms`: a strike.
    EarlyLoss,
    /// Lived `proven_ms` or longer, however it ended: the path proved itself.
    Proven,
    /// Says nothing about the path: closed early by a choice (a supersede, a
    /// one-shot finishing), ended between the two windows, or not a link to
    /// the device's daemon.
    Neutral,
}

/// Classify the end of a direct link. Pure.
///
/// Only a link to the device's DAEMON counts. A command process (`exec`,
/// `shell`, `send`) that is killed leaves the same idle timeout behind on the
/// daemon's side (`direct.rs` `is_idle_timeout`), so counting those would cool
/// a device whose path is fine. A daemon does not vanish without a close twice
/// in a minute unless the path does.
pub fn classify_direct_end(lived_ms: u64, lost: bool, to_daemon: bool, p: &FlapParams) -> DirectEnd {
    if !to_daemon {
        DirectEnd::Neutral
    } else if lived_ms >= p.proven_ms {
        DirectEnd::Proven
    } else if lost && lived_ms < p.early_ms {
        DirectEnd::EarlyLoss
    } else {
        DirectEnd::Neutral
    }
}

/// Fold one direct end into a device's record. Pure. Returns the new record
/// and, when this end started a cooldown, its length.
pub fn note_direct_end(
    state: DirectFlap,
    end: DirectEnd,
    now_ms: u64,
    p: &FlapParams,
) -> (DirectFlap, Option<u64>) {
    match end {
        DirectEnd::Neutral => (state, None),
        DirectEnd::Proven => (DirectFlap::default(), None),
        DirectEnd::EarlyLoss => {
            let mut next = state;
            let in_window = state
                .last_strike_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= p.strike_window_ms);
            next.strikes = if in_window { state.strikes + 1 } else { 1 };
            next.last_strike_ms = Some(now_ms);
            let needed = if state.level > 0 { 1 } else { p.strikes.max(1) };
            if next.strikes < needed {
                return (next, None);
            }
            let cooldown = cooldown_ms(state.level, p);
            next.strikes = 0;
            next.level = state.level.saturating_add(1);
            next.cooled_until_ms = Some(now_ms.saturating_add(cooldown));
            (next, Some(cooldown))
        }
    }
}

/// The length of the cooldown entered at `level`: base, doubling, capped.
pub fn cooldown_ms(level: u32, p: &FlapParams) -> u64 {
    p.base_ms
        .saturating_mul(1u64 << level.min(32))
        .min(p.cap_ms)
}

/// Are new links to this device built on WebRTC right now? Pure.
pub fn prefers_webrtc(state: &DirectFlap, now_ms: u64) -> bool {
    state.cooled_until_ms.is_some_and(|until| now_ms < until)
}

/// The key a device's flap record is kept under: the device key its link
/// proved (`identity_device_pub`), nothing else. A name is a label and a uid is
/// the peer's own presence claim, neither is authority over a device (CONTRACT.md
/// "Generation-safe reload"). Empty when no key is known.
pub fn flap_keys(device: Option<&[u8; 32]>) -> Vec<String> {
    device.map(|d| vec![format!("key:{}", hex::encode(d))]).unwrap_or_default()
}

// ============================================================================
// VERDICT REPAIR: what a link's Suspect or Down verdict does to it. The one
// decision; `Conn::verdict_repair_for` gathers its inputs, `redial_for_verdict`
// acts on it, and the upkeep sweep asks it whether Down retires a link.
// ============================================================================

/// What one link's verdict does to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictRepair {
    /// Nothing: the link stays and nothing is dialled for it.
    Keep,
    /// The link stays, and a direct candidate is built beside it (the upgrade
    /// probe): a proven replacement or the transport ending removes it.
    BuildDirectBeside,
    /// The sid's leave was deferred while its link flowed: the deferred-leave
    /// reaper completes that departure (the peer-left handler), not a redial.
    ReapDeferredLeave,
    /// The link is retired, and redialled over its binding when `redial`.
    /// `back_off`: its device was not admitted, so its sid is retired for a
    /// window that grows each time (`Conn::retire_sid_unadmitted`) instead.
    Retire { redial: bool, back_off: bool },
}

/// The facts [`verdict_repair`] decides on, read for one link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerdictRepairObs {
    /// The registry's verdict for the link's current generation.
    pub verdict: liveness::Liveness,
    /// The link's transport has ended (closed, or latched dead).
    pub transport_ended: bool,
    /// The carrier ends itself when the path goes silent
    /// (`Link::carrier_ends_on_silence`: QUIC's idle timeout; a WebRTC data
    /// channel never does).
    pub carrier_ends_on_silence: bool,
    /// The link holds a device binding it can be redialled over.
    pub bound: bool,
    /// The sid's leave was deferred while the link still flowed.
    pub deferred_leave: bool,
    /// The sid already left signaling: it is never redialled.
    pub sid_departed: bool,
    /// The link's device is not admitted (`Conn::link_unadmitted`): its
    /// fleet-hello was held as not a member, or a link of this sid already
    /// ended so. A refusal is no transient fault a redial might clear.
    pub unadmitted: bool,
}

/// What a link's verdict does to it. Pure.
///
/// Suspect builds a direct candidate beside a bound link and keeps it.
///
/// Down keeps a link only while something bounded will still end or replace
/// it: an open transport whose carrier ends itself on silence (a QUIC link's
/// idle timeout retires it within `IDLE_TIMEOUT`, and a direct candidate is
/// built beside it meanwhile), or an unbound link, whose return roster and
/// warm-hold events own. A bound link on a carrier that never ends on silence
/// (WebRTC) is retired and redialled at Down: a candidate for direct beside it
/// is no repair where direct cannot work (an endpoint-dependent NAT, a
/// firewall dropping inbound UDP, a device in its direct-flap cooldown), and
/// nothing else would ever end it (the owner's Mac and build-1, 2026-12-30:
/// both ends on a silent TURN link for seven minutes). The redial races
/// direct first, then rebuilds over WebRTC, as any dial does. An ended
/// transport is retired.
pub fn verdict_repair(o: VerdictRepairObs) -> VerdictRepair {
    use liveness::Liveness;
    match o.verdict {
        Liveness::Suspect if o.bound => VerdictRepair::BuildDirectBeside,
        Liveness::Down => {
            let kept = !o.transport_ended && (!o.bound || o.carrier_ends_on_silence);
            if kept {
                if o.bound {
                    VerdictRepair::BuildDirectBeside
                } else {
                    VerdictRepair::Keep
                }
            } else if o.deferred_leave {
                VerdictRepair::ReapDeferredLeave
            } else {
                VerdictRepair::Retire { redial: o.bound && !o.sid_departed && !o.unadmitted, back_off: o.unadmitted }
            }
        }
        _ => VerdictRepair::Keep,
    }
}

#[cfg(test)]
mod verdict_repair_guard {
    use super::*;
    use liveness::Liveness;

    /// Every input of the decision, every value: the rules hold over the
    /// whole space, not over the cases someone thought of.
    fn every_obs() -> Vec<VerdictRepairObs> {
        let verdicts = [Liveness::Dialing, Liveness::Proving, Liveness::Up { rtt_ms: 5 }, Liveness::Suspect, Liveness::Down];
        let mut out = Vec::new();
        for verdict in verdicts {
            for bits in 0u8..64 {
                let b = |i: u8| bits & (1 << i) != 0;
                out.push(VerdictRepairObs {
                    verdict,
                    transport_ended: b(0),
                    carrier_ends_on_silence: b(1),
                    bound: b(2),
                    deferred_leave: b(3),
                    sid_departed: b(4),
                    unadmitted: b(5),
                });
            }
        }
        out
    }

    #[test]
    fn a_down_link_is_never_left_where_nothing_bounded_ends_or_replaces_it() {
        let all = every_obs();
        assert_eq!(all.len(), 5 * 64);
        for o in all {
            let r = verdict_repair(o);
            let down = o.verdict == Liveness::Down;
            // Only Suspect and Down act; an answering or proving link is left alone.
            if !matches!(o.verdict, Liveness::Suspect | Liveness::Down) {
                assert_eq!(r, VerdictRepair::Keep, "{o:?}");
                continue;
            }
            // Suspect never retires: a candidate beside a bound link, nothing else.
            if !down {
                let want = if o.bound { VerdictRepair::BuildDirectBeside } else { VerdictRepair::Keep };
                assert_eq!(r, want, "{o:?}");
                continue;
            }
            // Down on an ended transport always gives the link up.
            if o.transport_ended {
                assert!(matches!(r, VerdictRepair::Retire { .. } | VerdictRepair::ReapDeferredLeave), "{o:?} -> {r:?}");
            }
            // The 2026-12-30 class: a bound link on a carrier that never ends on
            // silence is rebuilt at Down, never kept with only a direct
            // candidate beside it.
            if o.bound && !o.carrier_ends_on_silence {
                assert!(matches!(r, VerdictRepair::Retire { .. } | VerdictRepair::ReapDeferredLeave), "{o:?} -> {r:?}");
            }
            // A kept bound link is a QUIC link whose idle timeout ends it.
            if matches!(r, VerdictRepair::BuildDirectBeside) {
                assert!(o.bound && o.carrier_ends_on_silence && !o.transport_ended, "{o:?}");
            }
            // A kept link with nothing dialled is an unbound, open one.
            if r == VerdictRepair::Keep {
                assert!(!o.bound && !o.transport_ended, "{o:?}");
            }
            // A departure finishes through the reaper, only for a deferred leave.
            if r == VerdictRepair::ReapDeferredLeave {
                assert!(o.deferred_leave, "{o:?}");
            }
            // A redial needs a binding, a sid that has not left, and a device
            // that was not refused: a refused device backs off instead.
            if let VerdictRepair::Retire { redial, back_off } = r {
                assert_eq!(redial, o.bound && !o.sid_departed && !o.unadmitted, "{o:?}");
                assert_eq!(back_off, o.unadmitted, "{o:?}");
                assert!(!o.deferred_leave, "{o:?}");
            }
        }
    }
}

// ============================================================================
// STALL: which correction rung a stalled link gets. The ladder's policy is
// `resilience::decide_stall_action`; it is named here so every link decision is
// reachable from one module.
// ============================================================================

pub use crate::resilience::{StallAction, decide_stall_action};

#[cfg(test)]
mod tests {
    use super::*;

    /// Placement and the listing name a device by one rule: whatever
    /// `key_named` takes for a device's name, a link that proved that name is
    /// placed for it (and the reverse), whatever the case or stray escape
    /// codes in either.
    #[test]
    fn placement_names_a_device_as_the_resolver_does() {
        use crate::device_name::{key_named, Known};
        for (proved, typed) in [("homebox", "HomeBox"), ("HomeBox", "homebox"), ("home\u{1b}[0mbox", "homebox"), ("homebox", "home-box")] {
            let l = obs("p1", Some(proved));
            let known = [Known { name: proved.into(), key: Some([9; 32]), addr: None, is_self: false }];
            let by_key = key_named(&known, &std::collections::HashMap::new(), typed).is_some();
            assert_eq!(reaches_peer(&l, typed), by_key, "proved {proved:?}, typed {typed:?}");
        }
    }

    fn obs<'a>(pid: &'a str, name: Option<&'a str>) -> LinkObs<'a> {
        LinkObs {
            pid,
            verified_name: name,
            lan_device_name: None,
            identity_known: true,
            has_transport: true,
            alive: true,
            direct: false,
            route: None,
            idle_ms: 0,
            age_ms: Some(0),
            peer_daemon: true,
            device_key: None,
        }
    }

    /// The route to a device is ONE answer over its bound links, in the
    /// placement order: two Up links whose bindings were both recorded (one
    /// link's announce was refused as a stale sequence, its binding still
    /// verified on its own channel) carry the route on the preferred one
    /// whichever announce was accepted; when that link stops serving the
    /// answer is the other; a link bound to another key, or bound to none,
    /// never carries it.
    #[test]
    fn the_route_rides_the_preferred_bound_link_and_follows_it_down() {
        let k = [7u8; 32];
        let other = [8u8; 32];
        let mut lan = keyed("lan-1", k);
        lan.direct = true;
        lan.age_ms = Some(2_000);
        let mut quic = keyed("q-1", k);
        quic.direct = true;
        quic.age_ms = Some(9_000);
        let relay = keyed("r-1", k);
        let stranger = keyed("s-1", other);
        let bound = |p: &str| match p {
            "lan-1" | "q-1" | "r-1" => Some(k),
            "s-1" => Some(other),
            _ => None,
        };
        let links = [lan.clone(), quic.clone(), relay.clone(), stranger.clone()];
        assert_eq!(route_link(&k, &links, bound).as_deref(), Some("q-1"), "direct, longest-lived");
        // The same answer in any order of the links.
        let rev = [stranger.clone(), relay.clone(), quic.clone(), lan.clone()];
        assert_eq!(route_link(&k, &rev, bound).as_deref(), Some("q-1"));
        // The preferred link goes Down: the route follows to the next.
        let down = LinkObs { alive: false, ..quic.clone() };
        assert_eq!(route_link(&k, &[lan.clone(), down.clone(), relay.clone()], bound).as_deref(), Some("lan-1"));
        // Only a relayed link left: it carries the route while it is heard.
        let lan_down = LinkObs { alive: false, ..lan.clone() };
        assert_eq!(route_link(&k, &[lan_down.clone(), down.clone(), relay.clone()], bound).as_deref(), Some("r-1"));
        let quiet = LinkObs { idle_ms: WARM_RELAY_STALE_MS, ..relay.clone() };
        assert_eq!(route_link(&k, &[lan_down, down, quiet], bound), None);
        // No binding for the key on a link: it never carries the route.
        assert_eq!(route_link(&k, &[lan.clone()], |_| None), None);
        // A link that proved another device's key is never this device's route.
        let crossed = LinkObs { device_key: Some(other), ..lan };
        assert_eq!(route_link(&k, &[crossed], bound), None);
    }

    /// A key-joined runner's link: no name proved, no pair trust, only the
    /// key its overlay announce proved.
    fn keyed<'a>(pid: &'a str, key: [u8; 32]) -> LinkObs<'a> {
        LinkObs { verified_name: None, identity_known: false, device_key: Some(key), ..obs(pid, None) }
    }

    #[test]
    fn a_request_by_key_name_rides_the_link_that_authenticated_that_key() {
        let mut a = [0u8; 32];
        a[0] = 0xab;
        let full = hex::encode(a);
        let kn = crate::device_ref::DeviceRef::for_key(&a, None).key_name;
        let link = keyed("runner", a);
        for name in [kn.as_str(), full.as_str(), &full[..32], &kn.to_ascii_uppercase()] {
            assert_eq!(
                place(Work::Interactive, name, &[link.clone()]),
                Placement::Reuse { pid: "runner".into() },
                "{name}"
            );
        }
        // Too short to be a key name, or not a prefix of the key: no placement.
        for name in [&kn[..16], "ab00000000000000000f", "runner", "ci-worker-1"] {
            assert_eq!(place(Work::Interactive, name, &[link.clone()]), Placement::Establish, "{name}");
        }
        // A link with no authenticated key is never reached by a key name,
        // whatever name it proved.
        let named = obs("named", Some(&kn));
        let unkeyed = LinkObs { device_key: None, ..keyed("x", a) };
        assert_eq!(place(Work::Interactive, &full, &[unkeyed]), Placement::Establish);
        // A proved petname equal to a key name still reaches its own link
        // (exact-name rule, unchanged).
        assert_eq!(place(Work::Interactive, &kn, &[named]), Placement::Reuse { pid: "named".into() });
    }

    #[test]
    fn a_key_name_that_reaches_two_devices_places_nothing() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[31] = 1;
        b[31] = 2;
        let kn = crate::device_ref::DeviceRef::for_key(&a, None).key_name;
        assert_eq!(kn, crate::device_ref::DeviceRef::for_key(&b, None).key_name);
        let links = [keyed("a", a), keyed("b", b)];
        assert_eq!(place(Work::Interactive, &kn, &links), Placement::Establish);
        // The full key picks exactly one.
        assert_eq!(
            place(Work::Interactive, &hex::encode(b), &links),
            Placement::Reuse { pid: "b".into() }
        );
        // Two links to ONE device are not ambiguous.
        let links = [keyed("a1", a), keyed("a2", a)];
        assert!(matches!(place(Work::Interactive, &kn, &links), Placement::Reuse { .. }));
        // A link that PROVED a petname equal to another device's key name,
        // beside that device's keyed link: two devices, no placement.
        let named = LinkObs { device_key: Some(b), ..obs("named", Some(&kn)) };
        assert_eq!(place(Work::Interactive, &kn, &[keyed("a", a), named.clone()]), Placement::Establish);
        let unkeyed_named = obs("named", Some(&kn));
        assert_eq!(place(Work::Interactive, &kn, &[keyed("a", a), unkeyed_named]), Placement::Establish);
    }

    #[test]
    fn a_request_is_never_placed_on_a_command_client_of_the_device() {
        // The 2026-11-29 shape: the device's daemon holds a WebRTC link, a
        // `tunlion shell` it runs holds a younger DIRECT one, both proven as
        // the same device. The request goes to the daemon's link, in either
        // order, though direct and age would both have picked the client.
        let mut daemon = obs("daemon", Some("studio"));
        daemon.age_ms = Some(140_000);
        let mut shell = obs("shell", Some("studio"));
        shell.direct = true;
        shell.age_ms = Some(18_000);
        shell.peer_daemon = false;
        for links in [[daemon.clone(), shell.clone()], [shell.clone(), daemon.clone()]] {
            assert_eq!(
                place(Work::Interactive, "studio", &links),
                Placement::Reuse { pid: "daemon".into() }
            );
        }
        // An older client link does not win on age either.
        shell.age_ms = Some(900_000);
        assert_eq!(
            place(Work::Interactive, "studio", &[shell.clone(), daemon]),
            Placement::Reuse { pid: "daemon".into() }
        );
        // With only the client's link, the request dials the daemon cold.
        for w in [Work::Interactive, Work::Bulk { bytes: 23 << 20 }, Work::Mesh] {
            assert_eq!(place(w, "studio", &[shell.clone()]), Placement::Establish);
        }
        // The client's link still reaches the device (dedup), it just serves nothing.
        assert!(eligible(&shell, "studio") && !serves_requests(&shell, "studio"));
    }

    #[test]
    fn an_exact_authenticated_lan_device_link_resolves_without_trust() {
        // The LAN link is deliberately untrusted and un-Proven; the caller has
        // already checked its exact (name, secret) reservation against the
        // current store. Routing may name it, permission is unchanged.
        let mut lan = obs("lan", None);
        lan.identity_known = false;
        lan.lan_device_name = Some("Laptop");
        lan.direct = true;
        assert_eq!(
            place(Work::Interactive, "laptop", &[lan]),
            Placement::Reuse { pid: "lan".into() }
        );
    }

    #[test]
    fn a_lan_reservation_never_resolves_a_different_device() {
        let mut lan = obs("lan", None);
        lan.identity_known = false;
        lan.lan_device_name = Some("server");
        lan.direct = true;
        assert_eq!(place(Work::Interactive, "laptop", &[lan]), Placement::Establish);
    }

    #[test]
    fn a_dead_lan_link_is_not_placed_even_when_the_binding_matches() {
        let mut lan = obs("lan", None);
        lan.identity_known = false;
        lan.lan_device_name = Some("laptop");
        lan.direct = true;
        lan.alive = false;
        assert_eq!(place(Work::Interactive, "laptop", &[lan]), Placement::Establish);
    }

    #[test]
    fn reuses_a_live_proven_link_to_the_peer() {
        let links = [obs("p1", Some("Laptop"))];
        assert_eq!(
            place(Work::Interactive, "laptop", &links),
            Placement::Reuse { pid: "p1".into() }
        );
    }

    #[test]
    fn never_places_on_a_link_to_another_device() {
        let links = [obs("p1", Some("server"))];
        assert_eq!(place(Work::Interactive, "laptop", &links), Placement::Establish);
    }

    #[test]
    fn never_places_on_an_unproven_or_unknown_link() {
        let mut a = obs("p1", Some("laptop"));
        a.identity_known = false;
        let b = obs("p2", None);
        assert_eq!(place(Work::Interactive, "laptop", &[a, b]), Placement::Establish);
    }

    #[test]
    fn never_places_on_a_dead_or_transportless_link() {
        let mut a = obs("p1", Some("laptop"));
        a.alive = false;
        let mut b = obs("p2", Some("laptop"));
        b.has_transport = false;
        assert_eq!(place(Work::Interactive, "laptop", &[a, b]), Placement::Establish);
    }

    #[test]
    fn a_quiet_relay_link_is_a_possible_zombie_but_a_quiet_direct_one_is_not() {
        let mut relay = obs("p1", Some("laptop"));
        relay.idle_ms = WARM_RELAY_STALE_MS;
        assert_eq!(place(Work::Interactive, "laptop", &[relay.clone()]), Placement::Establish);
        relay.idle_ms = WARM_RELAY_STALE_MS - 1;
        assert_eq!(
            place(Work::Interactive, "laptop", &[relay]),
            Placement::Reuse { pid: "p1".into() }
        );
        let mut direct = obs("p2", Some("laptop"));
        direct.direct = true;
        direct.idle_ms = 10 * WARM_RELAY_STALE_MS;
        assert_eq!(
            place(Work::Interactive, "laptop", &[direct]),
            Placement::Reuse { pid: "p2".into() }
        );
    }

    #[test]
    fn prefers_direct_over_relay_in_either_order() {
        let relay = obs("r", Some("laptop"));
        let mut direct = obs("d", Some("laptop"));
        direct.direct = true;
        for links in [[relay.clone(), direct.clone()], [direct.clone(), relay.clone()]] {
            assert_eq!(
                place(Work::Interactive, "laptop", &links),
                Placement::Reuse { pid: "d".into() }
            );
        }
    }

    #[test]
    fn one_shot_exec_link_does_not_displace_the_long_lived_daemon_link() {
        // Shape from the PR512 soak: a just-created one-shot exec link (24 ms)
        // and the daemon's stable link (156 s) both eligible for the same peer.
        let mut daemon = obs("daemon", Some("laptop"));
        daemon.direct = true;
        daemon.age_ms = Some(156_000);
        let mut exec = obs("exec", Some("laptop"));
        exec.direct = true;
        exec.age_ms = Some(24);
        for links in [
            [exec.clone(), daemon.clone()],
            [daemon.clone(), exec.clone()],
        ] {
            assert_eq!(
                place(Work::Interactive, "laptop", &links),
                Placement::Reuse { pid: "daemon".into() }
            );
        }
    }

    #[test]
    fn direct_eligibility_still_beats_an_older_relay() {
        // P6 is primary: age only orders links of the same kind, so a young
        // direct one-shot still wins over an old relay that is eligible.
        let mut relay = obs("relay", Some("laptop"));
        relay.age_ms = Some(900_000);
        let mut direct = obs("exec", Some("laptop"));
        direct.direct = true;
        direct.age_ms = Some(24);
        assert_eq!(
            place(Work::Interactive, "laptop", &[relay, direct]),
            Placement::Reuse { pid: "exec".into() }
        );
    }

    #[test]
    fn an_older_but_dead_or_quiet_link_is_not_selected_over_a_live_one() {
        let mut quiet = obs("old-relay", Some("laptop"));
        quiet.age_ms = Some(900_000);
        quiet.idle_ms = WARM_RELAY_STALE_MS;
        let mut dead = obs("dead-direct", Some("laptop"));
        dead.direct = true;
        dead.age_ms = Some(900_000);
        dead.alive = false;
        let mut live = obs("new-relay", Some("laptop"));
        live.age_ms = Some(1);
        assert_eq!(
            place(Work::Interactive, "laptop", &[quiet, dead, live]),
            Placement::Reuse { pid: "new-relay".into() }
        );
    }

    #[test]
    fn lifetime_ties_are_deterministic_and_unknown_age_ranks_youngest() {
        let mut a = obs("a", Some("laptop"));
        a.age_ms = Some(5_000);
        let mut b = obs("b", Some("laptop"));
        b.age_ms = Some(5_000);
        // Same direct-ness and age: the smallest pid wins whatever the order.
        for links in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            assert_eq!(
                place(Work::Interactive, "laptop", &links),
                Placement::Reuse { pid: "a".into() }
            );
        }
        let mut unknown = obs("unknown", Some("laptop"));
        unknown.age_ms = None;
        let mut known = obs("known", Some("laptop"));
        known.age_ms = Some(1);
        for links in [
            [unknown.clone(), known.clone()],
            [known.clone(), unknown.clone()],
        ] {
            assert_eq!(
                place(Work::Interactive, "laptop", &links),
                Placement::Reuse { pid: "known".into() }
            );
        }
    }

    #[test]
    fn every_work_class_is_placed_the_same_today() {
        let links = [obs("p1", Some("laptop"))];
        for w in [Work::Interactive, Work::Bulk { bytes: 4 << 30 }, Work::Mesh] {
            assert_eq!(place(w, "laptop", &links), Placement::Reuse { pid: "p1".into() });
        }
    }

    #[test]
    fn peer_presence_prefers_what_the_peer_sent() {
        assert!(peer_present(true, false, Some(WARM_RELAY_STALE_MS - 1), u64::MAX));
        assert!(!peer_present(true, false, Some(WARM_RELAY_STALE_MS), 0));
        assert!(peer_present(true, true, None, u64::MAX));
        assert!(!peer_present(true, false, None, WARM_RELAY_STALE_MS));
        assert!(!peer_present(false, true, Some(0), 0));
    }

    #[test]
    fn relay_peer_live_is_the_one_stale_window_without_our_own_writes() {
        assert_eq!(relay_peer_live(Some(WARM_RELAY_STALE_MS - 1)), Some(true));
        assert_eq!(relay_peer_live(Some(WARM_RELAY_STALE_MS)), Some(false));
        assert_eq!(relay_peer_live(None), None);
    }

    const P: FlapParams = FlapParams::DEFAULT;

    /// Fold a sequence of (at_ms, lived_ms, lost) daemon-link ends.
    fn fold(ends: &[(u64, u64, bool)]) -> (DirectFlap, Vec<Option<u64>>) {
        let mut st = DirectFlap::default();
        let mut entered = Vec::new();
        for &(at, lived, lost) in ends {
            let end = classify_direct_end(lived, lost, true, &P);
            let (next, c) = note_direct_end(st, end, at, &P);
            st = next;
            entered.push(c);
        }
        (st, entered)
    }

    #[test]
    fn the_second_early_death_cools_the_device_and_the_first_does_not() {
        // The #892 shape: lost 23 s and 26 s after DIRECT-CONNECT ok.
        let (st, entered) = fold(&[(100_000, 23_000, true)]);
        assert_eq!(entered, vec![None]);
        assert!(!prefers_webrtc(&st, 100_001), "one early death is not a flap");
        let (st, entered) = fold(&[(100_000, 23_000, true), (230_000, 26_000, true)]);
        assert_eq!(entered, vec![None, Some(DIRECT_COOLDOWN_BASE_MS)]);
        assert!(prefers_webrtc(&st, 230_000));
        assert!(prefers_webrtc(&st, 230_000 + DIRECT_COOLDOWN_BASE_MS - 1));
        assert!(!prefers_webrtc(&st, 230_000 + DIRECT_COOLDOWN_BASE_MS));
        assert_eq!(st.level, 1);
        assert_eq!(st.strikes, 0);
    }

    #[test]
    fn a_stable_direct_path_is_never_cooled() {
        // Datacenter peers in #892: every link closed cleanly, at any age.
        // And links that lived past the window, however they ended.
        let mut st = DirectFlap::default();
        for i in 0..50u64 {
            let lived = [5_000, 30_000, 59_999, 60_000, 3_600_000][(i % 5) as usize];
            let lost = lived >= DIRECT_EARLY_DEATH_MS;
            let (next, c) = note_direct_end(st, classify_direct_end(lived, lost, true, &P), i * 1_000, &P);
            assert_eq!(c, None);
            st = next;
            assert!(!prefers_webrtc(&st, i * 1_000));
        }
        // A command process killed twice (same idle timeout on our side) is
        // not a link to the device's daemon and counts nothing.
        let mut st = DirectFlap::default();
        for at in [1_000, 2_000, 3_000] {
            let (next, c) = note_direct_end(st, classify_direct_end(20_000, true, false, &P), at, &P);
            assert_eq!(c, None);
            st = next;
        }
        assert_eq!(st, DirectFlap::default());
    }

    #[test]
    fn strikes_far_apart_do_not_add_up() {
        let gap = DIRECT_FLAP_STRIKE_WINDOW_MS + 1;
        let (st, entered) = fold(&[(1_000, 25_000, true), (1_000 + gap, 25_000, true)]);
        assert_eq!(entered, vec![None, None]);
        assert_eq!(st.strikes, 1);
        assert!(!prefers_webrtc(&st, 1_000 + gap));
    }

    #[test]
    fn a_proven_path_clears_strikes_and_probation() {
        let (st, _) = fold(&[(1_000, 25_000, true), (2_000, DIRECT_PROVEN_MS, true)]);
        assert_eq!(st, DirectFlap::default(), "a link that held 10 min proved the path");
        let (st, _) = fold(&[
            (1_000, 25_000, true),
            (2_000, 25_000, true),
            (2_000 + DIRECT_COOLDOWN_BASE_MS, DIRECT_PROVEN_MS, false),
        ]);
        assert_eq!(st, DirectFlap::default());
    }

    #[test]
    fn an_end_between_the_windows_neither_strikes_nor_proves() {
        // #892 also had losses at 61-79 s: not strikes, but no proof either,
        // so they must not wipe the strike before them.
        let (st, entered) = fold(&[(1_000, 25_000, true), (60_000, 65_000, true), (90_000, 26_000, true)]);
        assert_eq!(entered, vec![None, None, Some(DIRECT_COOLDOWN_BASE_MS)]);
        assert!(prefers_webrtc(&st, 90_000));
    }

    #[test]
    fn probation_recools_on_one_death_and_doubles_to_the_cap() {
        let mut at = 0u64;
        let mut st = DirectFlap::default();
        let mut lengths = Vec::new();
        // Two strikes enter the first cooldown...
        for _ in 0..2 {
            at += 30_000;
            let (n, c) = note_direct_end(st, DirectEnd::EarlyLoss, at, &P);
            st = n;
            if let Some(c) = c {
                lengths.push(c);
            }
        }
        // ...then each upgrade that dies early again re-enters at once.
        for _ in 0..6 {
            at = st.cooled_until_ms.unwrap() + 30_000;
            let (n, c) = note_direct_end(st, DirectEnd::EarlyLoss, at, &P);
            st = n;
            lengths.push(c.expect("on probation one early death re-cools"));
        }
        assert_eq!(
            lengths,
            vec![
                30 * 60_000,
                60 * 60_000,
                120 * 60_000,
                240 * 60_000,
                240 * 60_000,
                240 * 60_000,
                240 * 60_000
            ]
        );
        assert_eq!(cooldown_ms(u32::MAX, &P), DIRECT_COOLDOWN_CAP_MS);
    }

    #[test]
    fn a_flap_record_is_keyed_by_the_proved_device_key_only() {
        assert_eq!(flap_keys(Some(&[0xab; 32])), vec![format!("key:{}", "ab".repeat(32))]);
        assert!(flap_keys(None).is_empty());
    }

    /// The model's answers (`proofs/link_manager_model.py --vectors`) replayed
    /// against these functions, so the properties the model proves are
    /// properties of the code that runs. A literal relative `include_str!`
    /// (test-only, so a packaged library build never reads it), which also
    /// makes the vectors file an input of the peerloop CI shard
    /// (`scripts/ci_impact.py`) without opening the crate to every change.
    #[test]
    fn model_vectors() {
        use serde_json::Value;
        let doc: Value = serde_json::from_str(include_str!("../../../proofs/link_manager_vectors.json"))
            .expect("vectors json");
        let opt = |v: &Value| v.as_u64();
        let mut steps = 0usize;
        for seq in doc["flap"].as_array().unwrap() {
            let mut st = DirectFlap::default();
            let mut now = doc["start_ms"].as_u64().unwrap();
            for step in seq.as_array().unwrap() {
                let s = step.as_array().unwrap();
                now += s[0].as_u64().unwrap();
                let end = classify_direct_end(s[1].as_u64().unwrap(), s[2] == 1, s[3] == 1, &P);
                let want_end = match s[4].as_str().unwrap() {
                    "early" => DirectEnd::EarlyLoss,
                    "proven" => DirectEnd::Proven,
                    _ => DirectEnd::Neutral,
                };
                assert_eq!(end, want_end, "classify differs from the model at {step}");
                let (next, entered) = note_direct_end(st, end, now, &P);
                st = next;
                assert_eq!(entered, opt(&s[5]), "cooldown entered differs at {step}");
                assert_eq!(
                    (st.strikes as u64, st.last_strike_ms, st.level as u64, st.cooled_until_ms),
                    (s[6].as_u64().unwrap(), opt(&s[7]), s[8].as_u64().unwrap(), opt(&s[9])),
                    "state differs from the model at {step}"
                );
                assert_eq!(prefers_webrtc(&st, now), s[10] == 1, "prefers_webrtc differs at {step}");
                steps += 1;
            }
        }
        let mut cases = 0usize;
        for case in doc["warm"].as_array().unwrap() {
            let c = case.as_array().unwrap();
            let specs: Vec<Vec<String>> = c[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap().split('/').map(String::from).collect())
                .collect();
            let links: Vec<WarmLinkView<'_>> = specs
                .iter()
                .map(|f| WarmLinkView {
                    pid: &f[0],
                    petname: Some(&f[1]),
                    name: &f[1],
                    live: f[2] == "1",
                    held: f[3] == "1",
                })
                .collect();
            let roster_ids: Vec<&str> = c[1].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
            let roster: Vec<WarmRosterView<'_>> = roster_ids
                .iter()
                .map(|pid| WarmRosterView { pid, name: Some("user@mac"), channel: Some("ch") })
                .collect();
            let got = warm_decide("mac", Some("ch"), &links, &roster, c[2].as_u64().unwrap() as usize);
            let want = match (c[3].as_str().unwrap(), c[4].as_str()) {
                ("skip", Some(p)) => WarmDecision::Skip { pid: p.into() },
                ("wait", Some(p)) => WarmDecision::Wait { pid: p.into() },
                ("establish", Some(p)) => WarmDecision::Establish { pid: p.into() },
                ("absent", None) => WarmDecision::Absent,
                other => panic!("bad vector {other:?}"),
            };
            assert_eq!(got, want, "warm_decide differs from the model for {case}");
            cases += 1;
        }
        assert!(steps > 1000 && cases > 1000, "vectors too few to mean anything: {steps} steps, {cases} cases");
    }

    fn wl<'a>(pid: &'a str, live: bool, held: bool) -> WarmLinkView<'a> {
        WarmLinkView { pid, petname: Some("mac"), name: "mac", live, held }
    }

    fn wr(pid: &str) -> WarmRosterView<'_> {
        WarmRosterView { pid, name: Some("user@mac"), channel: Some("ch") }
    }

    #[test]
    fn warm_hold_skips_only_a_held_daemon_link() {
        let roster = [wr("sid-daemon"), wr("sid-cli")];
        // A held link to the daemon: skip.
        assert_eq!(
            warm_decide("mac", Some("ch"), &[wl("sid-daemon", true, true)], &roster, 0),
            WarmDecision::Skip { pid: "sid-daemon".into() }
        );
        // Only a CLI's link (carrying, not the daemon): dial the daemon's sid,
        // and never the CLI's, whatever the rotation.
        for r in 0..4 {
            assert_eq!(
                warm_decide("mac", Some("ch"), &[wl("sid-cli", true, false)], &roster, r),
                WarmDecision::Establish { pid: "sid-daemon".into() }
            );
        }
    }

    #[test]
    fn a_build_in_flight_is_left_alone_but_does_not_block_another_sid() {
        // #246: the in-flight build's own sid is never re-dialled...
        let roster = [wr("sid-ghost")];
        assert_eq!(
            warm_decide("mac", Some("ch"), &[wl("sid-ghost", true, false)], &roster, 0),
            WarmDecision::Wait { pid: "sid-ghost".into() }
        );
        // ...but the device's daemon on another sid is dialled (#892).
        let roster = [wr("sid-ghost"), wr("sid-daemon")];
        for r in 0..4 {
            assert_eq!(
                warm_decide("mac", Some("ch"), &[wl("sid-ghost", true, false)], &roster, r),
                WarmDecision::Establish { pid: "sid-daemon".into() }
            );
        }
        // Nothing present and nothing live: absent.
        assert_eq!(warm_decide("mac", Some("ch"), &[], &[], 0), WarmDecision::Absent);
    }

    /// Every production `drop_link` call names its `DropReason` on the
    /// same line, and every reason in the closed set is used: a new
    /// teardown path cannot appear without saying why it may drop.
    #[test]
    fn every_drop_link_names_its_reason() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::PathBuf::from("src");
        assert!(root.join("conn.rs").is_file(), "run from the crate directory (cargo test does)");
        let mut files = Vec::new();
        walk(&root, &mut files);
        let mut sites = 0usize;
        let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
        for path in &files {
            let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if base == "tests.rs" || base.ends_with("_tests.rs") || path.components().any(|c| c.as_os_str() == "tests") {
                continue;
            }
            let Ok(text) = tunlion_source_scan::read_to_string(path) else { continue };
            for raw in tunlion_source_scan::production(&text).lines() {
                let line = raw.trim();
                if line.starts_with("//") || !(line.contains(".drop_link(") || line.contains(".retire_link(")) {
                    continue;
                }
                if line.contains("fn drop_link(") || line.contains("fn retire_link(") {
                    continue;
                }
                if line.contains("self.drop_link(pid, reason)") {
                    continue; // retire_link's forwarding definition
                }
                sites += 1;
                assert!(
                    line.contains("DropReason::"),
                    "{}: drop_link without a DropReason: {line}",
                    path.display()
                );
                if let Some(at) = line.find("DropReason::") {
                    let name: String = line[at + "DropReason::".len()..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    used.insert(name);
                }
            }
        }
        assert!(sites > 0, "the scan found no drop_link sites (vacuous)");
        for variant in [
            "Refused",
            "OwnerCut",
            "VerdictDown",
            "ReplacementProven",
            "Replaced",
            "StuckLadder",
            "WedgedLink",
            "StallTeardown",
            "PeerGone",
            "TestRepro",
        ] {
            assert!(used.contains(variant), "DropReason::{variant} is in the set but no caller uses it");
        }
    }


    /// Lifecycle ownership guard: `drop_link` (the gate + unlink) may be
    /// called only from the link state machine's own modules. Every other
    /// caller goes through `retire_link`, the manager entry that applies the
    /// same gate, so no rule outside the verdict owner can tear a link down
    /// (or cancel its build through unlink) on its own judgement. Scans the
    /// CLI crate too: its call sites are outside this crate's old walk.
    /// `TestRepro` exists only in test builds: the variant is cfg-gated and
    /// its only production reference sits in the test-hooks repro block.
    #[test]
    fn drop_link_stays_inside_the_link_manager() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        fn is_test_file(path: &std::path::Path) -> bool {
            let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            base == "tests.rs" || base.ends_with("_tests.rs") || path.components().any(|c| c.as_os_str() == "tests")
        }
        fn inside_manager(path: &std::path::Path) -> bool {
            let parts: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            if parts.ends_with(&["src".to_string(), "conn.rs".to_string()]) {
                return true;
            }
            if parts.ends_with(&["heartbeat.rs".to_string()])
                && parts.windows(2).any(|w| w == ["conn", "heartbeat.rs"])
            {
                return true;
            }
            parts.iter().any(|c| c == "link_manager" || c == "link_manager.rs")
        }
        let mut files = Vec::new();
        walk(&std::path::PathBuf::from("src"), &mut files);
        walk(&std::path::PathBuf::from("../../cli/src"), &mut files);
        assert!(files.len() > 50, "the scan found too few files (vacuous): {}", files.len());
        let mut offenders: Vec<String> = Vec::new();
        let mut test_repro_refs: Vec<String> = Vec::new();
        for path in &files {
            if is_test_file(path) {
                continue;
            }
            let Ok(text) = tunlion_source_scan::read_to_string(path) else { continue };
            for raw in tunlion_source_scan::production(&text).lines() {
                let line = raw.trim();
                if line.starts_with("//") {
                    continue;
                }
                if line.contains(".drop_link(")
                    && !line.contains("fn drop_link(")
                    && !inside_manager(path)
                {
                    offenders.push(format!("{}: {line}", path.display()));
                }
                if line.contains("DropReason::TestRepro") {
                    test_repro_refs.push(format!("{}: {line}", path.display()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "drop_link called outside the link manager (use retire_link):\n{}",
            offenders.join("\n")
        );
        let conn_text = tunlion_source_scan::read("src/conn.rs");
        assert!(
            conn_text.contains("#[cfg(any(test, feature = \"test-hooks\"))]"),
            "TestRepro must be cfg(test/test-hooks) only, absent from release builds"
        );
        for refr in &test_repro_refs {
            assert!(
                refr.starts_with("src/conn.rs") || refr.contains("store_done.rs"),
                "TestRepro referenced outside the repro block: {refr}"
            );
        }
    }

    #[test]
    fn upgrade_verify_window() {
        const IDLE: u64 = 2_000;
        const HOLD: u64 = 3_000;
        // First look always starts the window, even if this look looks bad.
        assert_eq!(decide_upgrade_verify(None, false, u64::MAX, IDLE, HOLD, 0, MIN_VERIFY_BEATS), VerifyAction::StartWindow);
        assert_eq!(decide_upgrade_verify(Some(0), true, 0, IDLE, HOLD, 0, MIN_VERIFY_BEATS), VerifyAction::Wait);
        // Elapsed time alone no longer upgrades: the sustained-beat floor must hold too.
        assert_eq!(decide_upgrade_verify(Some(HOLD), true, 0, IDLE, HOLD, MIN_VERIFY_BEATS - 1, MIN_VERIFY_BEATS), VerifyAction::Wait);
        assert_eq!(decide_upgrade_verify(Some(HOLD), true, 0, IDLE, HOLD, MIN_VERIFY_BEATS, MIN_VERIFY_BEATS), VerifyAction::Upgrade);
        // Any regression discards, however long it held.
        assert_eq!(decide_upgrade_verify(Some(HOLD * 9), false, 0, IDLE, HOLD, MIN_VERIFY_BEATS, MIN_VERIFY_BEATS), VerifyAction::Discard);
        assert_eq!(decide_upgrade_verify(Some(HOLD * 9), true, IDLE, IDLE, HOLD, MIN_VERIFY_BEATS, MIN_VERIFY_BEATS), VerifyAction::Discard);
        assert_eq!(decide_upgrade_verify(Some(HOLD - 1), true, IDLE - 1, IDLE, HOLD, MIN_VERIFY_BEATS, MIN_VERIFY_BEATS), VerifyAction::Wait);
    }
}

#[cfg(test)]
mod path_rank_tests {
    use super::*;
    use crate::route_kind::RouteKind;

    fn link<'a>(pid: &'a str, direct: bool, label: &str, age: u64) -> LinkObs<'a> {
        LinkObs {
            pid,
            verified_name: Some("dvps"),
            lan_device_name: None,
            identity_known: true,
            has_transport: true,
            alive: true,
            direct,
            route: if direct { RouteKind::parse(label) } else { None },
            idle_ms: 0,
            age_ms: Some(age),
            peer_daemon: true,
            device_key: None,
        }
    }

    /// The race (`direct::race_rank`) and link placement rank paths the same
    /// way: what the race prefers is what `link_order` keeps.
    #[test]
    fn the_race_and_link_order_rank_paths_alike() {
        use filament_transport::direct::{race_rank, RacePath};
        let cases = [
            ("direct-quic", RacePath::Direct),
            ("holepunched", RacePath::Punched),
            ("relay via cloudflare", RacePath::Relay),
            ("relay via tunlion", RacePath::Relay),
        ];
        for (la, pa) in cases {
            for (lb, pb) in cases {
                let (a, b) = (link("a", true, la, 1), link("b", true, lb, 1));
                if path_rank(&a) <= path_rank(&b) {
                    continue;
                }
                // `a` is the better link: every race connection over its path
                // ranks above every one over `b`'s (lower race_rank is better).
                for da in [true, false] {
                    for db in [true, false] {
                        assert!(race_rank(pa, da) < race_rank(pb, db), "{la} against {lb}");
                    }
                }
            }
        }
    }

    /// A relayed QUIC link ranks below any direct path and above a WebRTC
    /// link, whatever their ages; among equals the older one wins as before.
    #[test]
    fn a_relayed_quic_link_ranks_between_direct_and_webrtc() {
        let direct = link("d", true, "direct over eth0", 1);
        let lan = link("l", true, "lan (direct over wlan0)", 1);
        let relayed = link("r", true, "relay via tunlion over tls", 1_000_000);
        let webrtc = link("w", false, "relay", 9_000_000);
        assert_eq!(path_rank(&direct), 2);
        assert_eq!(path_rank(&lan), 2);
        assert_eq!(path_rank(&relayed), 1);
        assert_eq!(path_rank(&webrtc), 0);
        let all = [webrtc.clone(), relayed.clone(), direct.clone()];
        assert_eq!(place(Work::Interactive, "dvps", &all), Placement::Reuse { pid: "d".into() });
        let no_direct = [webrtc.clone(), relayed.clone()];
        assert_eq!(place(Work::Interactive, "dvps", &no_direct), Placement::Reuse { pid: "r".into() });
        let older_relay = link("r2", true, "relay via tunlion", 2_000_000);
        assert_eq!(
            place(Work::Interactive, "dvps", &[relayed, older_relay]),
            Placement::Reuse { pid: "r2".into() },
            "two relayed links: the longest-lived"
        );
    }
}


/// THE decision to attach a verified link's datagram pump: the link answers,
/// and its transport has no live pump (a new transport, or the same one whose
/// pump ended). A pump ends when its link goes Down (`l3::link_lost`); a link
/// can come back Up on the SAME transport (a partition that heals), and then
/// the transport had not changed, so the old "new transport only" test never
/// attached it again: the route stayed, nothing read or carried its datagrams,
/// and the two devices held a live link with no overlay between them (fuzz
/// seed 1133, root lane: partition a, heal). Pure.
pub fn l3_pump_due(answering: bool, bound_to_this_transport: bool, pumping: bool) -> bool {
    answering && !(bound_to_this_transport && pumping)
}

#[cfg(test)]
mod l3_pump_guard {
    /// The datagram pump is attached by one decision (`l3_pump_due`), and the
    /// rebind asks the mesh whether the link's transport is pumped, not only
    /// whether the transport is new.
    #[test]
    fn the_rebind_attaches_a_pump_by_the_one_decision() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("recv/dispatch/phases/upkeep.rs"));
        assert_eq!(src.matches("l3_pump_due(").count(), 1, "the rebind asks l3_pump_due");
        assert!(src.contains(".pumping(&pid,"), "it asks the mesh whether the transport is pumped");
        assert!(
            !src.contains(concat!("v.answering() && l3_bound.get(&pid) ", "!= Some(&transport_id)")),
            "a new transport alone does not decide it"
        );
    }
}
