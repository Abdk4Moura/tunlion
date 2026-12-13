//! Direct-flap memory (#892): which transport a device's next link is
//! chosen on, as pure decisions over caller-supplied monotonic time.
//!
//! The daemon owns the per-device records and the observed link ends; this
//! module only classifies an end and folds it into a record. No timers, no
//! transport, no clock reads.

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
// relay->direct upgrade prober and its verify window (`decide_upgrade_verify`),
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
pub fn classify_direct_end(
    lived_ms: u64,
    lost: bool,
    to_daemon: bool,
    p: &FlapParams,
) -> DirectEnd {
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

/// The key a device's flap record is kept under: its petname when one is
/// known (what a paired dial in `start_direct_inner` carries, or the name a
/// link proved), else the peer's install uid. Never both: the uid is the
/// peer's own presence claim and no authority (CONTRACT.md "Generation-safe
/// reload": a uid alone is never authority), so a peer announcing another
/// device's uid cannot cool dials to that device. The uid key only ever cools
/// a dial that has no petname either (a fleet sibling's dial before
/// fleet-hello). Empty when neither is known.
pub fn flap_keys(uid: Option<&str>, petname: Option<&str>) -> Vec<String> {
    if let Some(n) = petname.filter(|n| !n.is_empty()) {
        return vec![format!("name:{}", n.to_ascii_lowercase())];
    }
    uid.filter(|u| !u.is_empty())
        .map(|u| vec![format!("uid:{u}")])
        .unwrap_or_default()
}
