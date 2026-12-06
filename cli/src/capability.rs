//! The capability words and link identity facts that survive the retired
//! capability layer (re-exported from `filament-cap`), and the canonical
//! refusal wording. Access is decided by the access engine
//! (`filament_peerloop::access_gate`).

pub use filament_cap::capability::*;

// The canonical refusal wording moved to `filament_peerloop::refusal` with the
// mount endpoint, which builds the same reasons without a terminal. Re-exported
// here so every `crate::capability::SHELL_OFF_REASON`-style call site (and the
// CLI's own remedy text) resolves unchanged.
pub use filament_peerloop::refusal::{
    CEILING_REASON, EXPIRED_PREFIX, SHELL_OFF_PREFIX, SHELL_OFF_REASON, TUNNEL_OFF_PREFIX,
    TUNNEL_OFF_REASON, UNRECOGNIZED_REASON, USER_DROP_REASON, expired_at_from_reason,
    expired_reason, not_granted_reason, revoked_reason,
};

/// [`expired_reason`], plus what the invitation allowed and for how long when
/// this (the acceptor's) store has the device's record. EVERY refusal path
/// carries this reason string (a warm-link "refused:", an l2-close, a mount
/// error, a file-decline), so the initiator's remedy is built from the same
/// data on every path: exec used to print `--allow transfer,shell --expires
/// 2m` while send printed a bare `add --for guest --out ... --yes`.
pub fn expired_reason_for(at: u64, device_pub: Option<&[u8; 32]>) -> String {
    let mut r = expired_reason(at);
    if let Some(ri) = device_pub.and_then(crate::identity_state::reinvite_for) {
        r.push_str(&crate::refusal::reinvite_suffix(&ri));
    }
    r
}
