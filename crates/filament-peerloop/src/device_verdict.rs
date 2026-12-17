//! May this device do `cap` here: the record's facts and the engine's verdict,
//! composed ONCE.
//!
//! A device's standing lives in two places: the access engine (grants, freezes,
//! removals, lockdown, `never`) and, for a device that joined by invitation,
//! its record (revoked or forgotten, the principal's deadline, `deniedCaps`,
//! the enrolment ceiling). The core's device list and the host's live-session
//! recheck each combined them their own way, so the phone could show a device
//! "admitted by the invitation ceiling" that the engine had frozen. This module
//! is the one combination; the engine stays the one decider of grants.
//!
//! Order (the order the list always used): revoked, cut by the engine, expired,
//! denied, ceiling, then the engine. A delegated device is admitted by its
//! ceiling rather than a grant, so the engine can only take that away with a
//! reason that ends access outright (freeze, lockdown, `never`); a missing
//! grant is not a refusal for it. Pure.

use crate::access_gate::Verdict;
use serde_json::Value;
use tunlion_access::Reason;

/// What the record says about one device, for one decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordFacts {
    /// The record or the key block says revoked (or forgotten).
    pub revoked: bool,
    /// The engine cut this device for good (frozen or removed).
    pub engine_cut: bool,
    /// When this device's access ends by its own record or enrolment, if it does.
    pub ends_at: Option<u64>,
    /// `ends_at` has passed.
    pub expired: bool,
    /// `deniedCaps` of the record.
    pub denied_caps: Vec<String>,
    /// `Some` for a delegated (invited) device: the capabilities its invitation allowed.
    pub ceiling: Option<Vec<String>>,
}

impl RecordFacts {
    /// The facts from a stored record at `now`. `key_blocked`, `engine_cut` and
    /// `enrol_end` are the three answers the record cannot give (the key block
    /// list, the engine's freeze/remove, the engine's end of an owner device's
    /// `Enrol`), passed in so this stays pure.
    ///
    /// Expiry is one rule: an owner device expires when its `Enrol`'s end has
    /// passed, never because a certificate lapsed (owner devices may hold none);
    /// a delegated principal expires by its record deadline (cert expiry,
    /// absolute stop, offline budget, lapse, revoke), the one the live
    /// re-check cuts a session at (`access_end::delegated_end`).
    pub fn from_record(
        record: &Value,
        key_blocked: bool,
        engine_cut: bool,
        enrol_end: Option<u64>,
        now: u64,
    ) -> RecordFacts {
        let delegated = crate::access_end::delegated_end(record);
        let ceiling = delegated.as_ref().map(|d| d.ceiling.clone());
        // A delegated device ends by the one rule the live re-check enforces
        // (`access_end::delegated_end`): the end a list shows is the end a
        // running session meets.
        let ends_at = match &delegated {
            Some(d) => Some(d.deadline),
            None => enrol_end.or_else(|| record["principalExpires"].as_u64()),
        };
        RecordFacts {
            revoked: crate::recv::store::record_is_revoked(record) || key_blocked,
            engine_cut,
            ends_at,
            expired: ends_at.is_some_and(|at| at <= now),
            denied_caps: record["deniedCaps"]
                .as_array()
                .map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
            ceiling,
        }
    }
}

/// Why a device may not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Revoked,
    Cut,
    Expired,
    Denied,
    OutsideCeiling,
    Engine(Reason),
}

/// What admitted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    Grant,
    Ceiling,
}

/// The reasons that end a delegated device's access outright, whatever its ceiling.
fn ends_delegated(r: Reason) -> bool {
    matches!(r, Reason::Freeze | Reason::Lockdown | Reason::Never | Reason::FailClosed)
}

/// May this device do `cap`, given the record's facts and the engine's verdict
/// for the same ask. Pure.
pub fn decide(facts: &RecordFacts, engine: &Verdict, cap: &str) -> Result<By, Why> {
    if facts.revoked {
        return Err(Why::Revoked);
    }
    if facts.engine_cut {
        return Err(Why::Cut);
    }
    if facts.expired {
        return Err(Why::Expired);
    }
    if facts.denied_caps.iter().any(|d| d == cap) {
        return Err(Why::Denied);
    }
    match &facts.ceiling {
        Some(ceiling) => {
            if !crate::recv::store::ceiling_covers(Some(ceiling), cap) {
                Err(Why::OutsideCeiling)
            } else if !engine.allowed && ends_delegated(engine.reason) {
                Err(Why::Engine(engine.reason))
            } else {
                Ok(By::Ceiling)
            }
        }
        None if engine.allowed => Ok(By::Grant),
        None => Err(Why::Engine(engine.reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow() -> Verdict {
        Verdict { allowed: true, reason: Reason::Grant, until: None, ended: None }
    }
    fn refuse(r: Reason) -> Verdict {
        Verdict::refused(r)
    }
    fn delegated(caps: &[&str]) -> RecordFacts {
        RecordFacts { ceiling: Some(caps.iter().map(|c| c.to_string()).collect()), ..Default::default() }
    }

    /// The disagreement the audit found: the list said "admitted by the
    /// invitation ceiling" for a delegated device the engine had frozen or put
    /// in lockdown. The engine's ending reasons now win; a missing grant does not.
    #[test]
    fn a_delegated_device_the_engine_froze_is_not_admitted_by_its_ceiling() {
        let f = delegated(&["shell"]);
        assert_eq!(decide(&f, &refuse(Reason::Freeze), "shell"), Err(Why::Engine(Reason::Freeze)));
        assert_eq!(decide(&f, &refuse(Reason::Lockdown), "shell"), Err(Why::Engine(Reason::Lockdown)));
        assert_eq!(decide(&f, &refuse(Reason::NoGrant), "shell"), Ok(By::Ceiling), "admitted by the ceiling, not a grant");
        assert_eq!(decide(&f, &refuse(Reason::NoGrant), "mount"), Err(Why::OutsideCeiling));
    }

    #[test]
    fn the_order_is_revoked_cut_expired_denied_ceiling_engine() {
        let mut f = delegated(&["shell"]);
        f.denied_caps = vec!["shell".into()];
        f.expired = true;
        f.engine_cut = true;
        f.revoked = true;
        assert_eq!(decide(&f, &allow(), "shell"), Err(Why::Revoked));
        f.revoked = false;
        assert_eq!(decide(&f, &allow(), "shell"), Err(Why::Cut));
        f.engine_cut = false;
        assert_eq!(decide(&f, &allow(), "shell"), Err(Why::Expired));
        f.expired = false;
        assert_eq!(decide(&f, &allow(), "shell"), Err(Why::Denied));
    }

    #[test]
    fn an_owner_device_is_the_engines_alone() {
        let f = RecordFacts::default();
        assert_eq!(decide(&f, &allow(), "shell"), Ok(By::Grant));
        assert_eq!(decide(&f, &refuse(Reason::NoGrant), "shell"), Err(Why::Engine(Reason::NoGrant)));
    }

    fn cert_json(expires: u64) -> serde_json::Value {
        serde_json::json!({
            "devicePub": hex::encode([7u8; 32]),
            "userPub": hex::encode([9u8; 32]),
            "issued": 0,
            "expires": expires,
            "sig": hex::encode([0u8; 64]),
        })
    }

    /// Expiry from the record's own clock: cert expiry, the absolute stop, the offline budget.
    #[test]
    fn facts_from_a_record_read_the_deadline_the_one_way() {
        let rec = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"], "principalExpires": 100u64, "deniedCaps": ["mount"], "deviceCert": cert_json(1_000)});
        assert!(crate::recv::store::record_cert(&rec).is_some(), "the fixture certificate must parse");
        let f = RecordFacts::from_record(&rec, false, false, None, 150);
        assert!(f.expired);
        assert_eq!(f.ceiling, Some(vec!["shell".to_string()]));
        assert_eq!(f.denied_caps, vec!["mount".to_string()]);
        assert!(!RecordFacts::from_record(&rec, false, false, None, 50).expired);
        assert!(RecordFacts::from_record(&serde_json::json!({"certRevoked": true}), false, false, None, 0).revoked);
        assert!(RecordFacts::from_record(&serde_json::json!({}), true, false, None, 0).revoked, "a key block revokes");
    }

    /// The end shown is the end enforced: a lapsed delegated record ends when
    /// it lapsed, and one with no certificate has already ended, as the live
    /// re-check (`access_end::live_cut`) cuts it.
    #[test]
    fn the_end_shown_is_the_end_the_live_cut_enforces() {
        let mut rec = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"], "principalExpires": 5_000u64, "deviceCert": cert_json(5_000)});
        rec["principalState"] = serde_json::json!(crate::recv::store::PRINCIPAL_STATE_LAPSED);
        rec["lapsedAt"] = serde_json::json!(1_500u64);
        let f = RecordFacts::from_record(&rec, false, false, None, 2_000);
        assert_eq!(f.ends_at, Some(1_500));
        assert!(f.expired);
        let cut = crate::access_end::live_cut(false, false, Some(&rec), || None, 2_000).expect("cut");
        assert_eq!(cut.expires_at, f.ends_at);
        let no_cert = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"], "principalExpires": 5_000u64});
        let f = RecordFacts::from_record(&no_cert, false, false, None, 100);
        assert!(f.expired, "a delegated record without a certificate has ended");
        assert_eq!(crate::access_end::live_cut(false, false, Some(&no_cert), || None, 100).and_then(|c| c.expires_at), f.ends_at);
    }

    /// A certificate's lapse is not an access fact for an owner device: with a
    /// live Enrol it is neither expired nor cut; when the Enrol's end passed it is
    /// expired. A delegated principal still expires by its record deadline.
    #[test]
    fn an_owner_device_expires_with_its_enrol_never_with_its_certificate() {
        let owner_dev = serde_json::json!({"name": "dovm"});
        // Its certificate (if any) lapsed long ago: it is not asked.
        let live = RecordFacts::from_record(&owner_dev, false, false, Some(1_000), 100);
        assert!(!live.expired, "a lapsed certificate does not expire an owner device");
        assert_eq!(live.ends_at, Some(1_000));
        let ended = RecordFacts::from_record(&owner_dev, false, false, Some(50), 100);
        assert!(ended.expired, "its Enrol's end passed");
        let forever = RecordFacts::from_record(&owner_dev, false, false, None, 100);
        assert!(!forever.expired && forever.ends_at.is_none());
        let invited = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"]});
        assert!(RecordFacts::from_record(&invited, false, false, None, 100).expired, "a delegated principal expires by its deadline");
    }
}
