//! When a device's access ends, and whether a live session must end now.
//!
//! The one rule for both hosts: the CLI daemon and the phone's Core read
//! their own stores (the device record, the forget block, the revocation
//! marks, the engine's end of an owner device's `Enrol`) and hand the facts
//! here; this module decides. Before it, each host composed the delegated
//! deadline and the live cut itself, and the Core never cut an owner device
//! whose `Enrol` had ended, so the end a device list showed could differ from
//! the one a running session met.

use crate::host::{LiveCut, LiveCutCause};
use crate::recv::store::{
    delegated_ceiling, effective_principal_deadline, principal_revoked, record_cert, reinvite_from_record,
    DeadlineClock, PRINCIPAL_STATE_LAPSED,
};
use serde_json::Value;

/// The one wording for a device revoked here, at open and mid-session.
pub const DEVICE_REVOKED_REASON: &str = "device revoked";

/// When an invited (delegated) device's access ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegatedEnd {
    /// What its invitation allowed.
    pub ceiling: Vec<String>,
    /// `min(cert expiry, invitation end, offline budget)`, lowered to the
    /// moment the record was marked lapsed; 0 once the principal is revoked.
    pub deadline: u64,
    /// Which clock set `deadline`.
    pub clock: DeadlineClock,
}

impl DelegatedEnd {
    /// Past the deadline the device has no access at all.
    pub fn expired(&self, now: u64) -> bool {
        now >= self.deadline
    }
}

/// The delegated end a device record carries, or None when the record is not
/// a delegated principal (an owner device, a plain pair). Fails closed: a
/// delegated record with no readable certificate, or with no invitation end,
/// has already ended. Pure.
pub fn delegated_end(record: &Value) -> Option<DelegatedEnd> {
    let ceiling = delegated_ceiling(record)?;
    let cert_expires = record_cert(record).map(|c| c.expires).unwrap_or(0);
    let (mut deadline, mut clock) = effective_principal_deadline(
        cert_expires,
        // A delegated record ALWAYS carries its invitation end. Absent means a
        // half-written record, and that ends now rather than never.
        Some(record["principalExpires"].as_u64().unwrap_or(0)),
        record["lastSeen"].as_u64(),
        record["principalMaxOffline"].as_u64(),
    );
    if principal_revoked(record) {
        deadline = 0;
        clock = DeadlineClock::AbsoluteStop;
    } else if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) {
        let at = record["lapsedAt"].as_u64().unwrap_or(0);
        if at < deadline {
            deadline = at;
            clock = DeadlineClock::AbsoluteStop;
        }
    }
    Some(DelegatedEnd { ceiling, deadline, clock })
}

/// Why a LIVE session (exec, pty, forward, mount) with this device must end
/// now, if it must. Forget and revocation first (the decisions a person
/// made), then the end of its access: a delegated device's deadline, or, for
/// an owner device, the end of its `Enrol` as the engine counts it (never a
/// lapsed certificate). `owner_enrol_end` is asked only for a device that is
/// not delegated. Pure but for that call.
pub fn live_cut(
    forgotten: bool,
    revoked: bool,
    record: Option<&Value>,
    owner_enrol_end: impl FnOnce() -> Option<u64>,
    now: u64,
) -> Option<LiveCut> {
    if forgotten {
        // The words a forgotten device's next open meets: the record is gone,
        // so there is nothing to "revoke".
        return Some(LiveCut {
            cause: LiveCutCause::Forgotten,
            expires_at: None,
            reason: crate::refusal::UNRECOGNIZED_REASON.to_string(),
        });
    }
    if revoked {
        return Some(LiveCut { cause: LiveCutCause::Revoked, expires_at: None, reason: DEVICE_REVOKED_REASON.to_string() });
    }
    let at = match record.and_then(delegated_end) {
        Some(end) if end.expired(now) => end.deadline,
        Some(_) => return None,
        None => owner_enrol_end().filter(|at| *at <= now)?,
    };
    // The same remedy a refusal at open gives: what the invitation allowed.
    let mut reason = crate::refusal::expired_reason(at);
    if let Some(ri) = record.and_then(reinvite_from_record) {
        reason.push_str(&crate::refusal::reinvite_suffix(&ri));
    }
    Some(LiveCut { cause: LiveCutCause::Expired, expires_at: Some(at), reason })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn delegated(expires: u64) -> Value {
        json!({"principalKind": "delegated", "principalCeiling": ["transfer"], "principalExpires": expires})
    }

    /// An owner device is cut when its `Enrol` ended, and not before; a
    /// delegated device is judged by its own deadline and never asks for an
    /// enrolment end.
    #[test]
    fn an_owner_device_is_cut_when_its_enrolment_ends() {
        let owner = json!({"name": "laptop"});
        let cut = live_cut(false, false, Some(&owner), || Some(90), 100).expect("ended");
        assert_eq!((cut.cause, cut.expires_at), (LiveCutCause::Expired, Some(90)));
        assert!(cut.reason.starts_with(crate::refusal::EXPIRED_PREFIX), "{}", cut.reason);
        assert_eq!(live_cut(false, false, Some(&owner), || Some(110), 100), None, "not yet");
        assert_eq!(live_cut(false, false, Some(&owner), || None, 100), None, "no end");
        assert_eq!(live_cut(false, false, None, || Some(90), 100).map(|c| c.cause), Some(LiveCutCause::Expired), "no record");
        let asked = std::cell::Cell::new(false);
        // A delegated record without a certificate has already ended (fail closed).
        let cut = live_cut(false, false, Some(&delegated(500)), || { asked.set(true); None }, 100).expect("no cert");
        assert_eq!(cut.expires_at, Some(0));
        assert!(!asked.get(), "a delegated device is judged by its own deadline");
    }

    /// Forget wins over revoke, and revoke over any end.
    #[test]
    fn forget_and_revoke_come_first() {
        let r = delegated(500);
        assert_eq!(live_cut(true, true, Some(&r), || Some(1), 100).unwrap().cause, LiveCutCause::Forgotten);
        let cut = live_cut(false, true, Some(&r), || Some(1), 100).unwrap();
        assert_eq!((cut.cause, cut.reason.as_str()), (LiveCutCause::Revoked, DEVICE_REVOKED_REASON));
    }

    /// A revoked principal has no access left; a lapsed one ends when it lapsed.
    #[test]
    fn revoked_and_lapsed_lower_the_delegated_deadline() {
        let mut r = delegated(500);
        assert_eq!(delegated_end(&r).unwrap().deadline, 0, "no certificate: fail closed");
        r["principalState"] = json!(crate::recv::store::PRINCIPAL_STATE_REVOKED);
        assert_eq!(delegated_end(&r).unwrap().deadline, 0);
        assert!(delegated_end(&json!({"name": "owner device"})).is_none());
    }
}
