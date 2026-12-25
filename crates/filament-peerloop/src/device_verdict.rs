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
    /// absolute stop, offline budget).
    pub fn from_record(
        record: &Value,
        cert_expires: Option<u64>,
        key_blocked: bool,
        engine_cut: bool,
        enrol_end: Option<u64>,
        now: u64,
    ) -> RecordFacts {
        let ceiling = crate::recv::store::delegated_ceiling(record);
        let ends_at = if ceiling.is_some() {
            cert_expires
                .map(|cert| {
                    crate::recv::store::effective_principal_deadline(
                        cert,
                        record["principalExpires"].as_u64(),
                        record["lastSeen"].as_u64(),
                        record["principalMaxOffline"].as_u64(),
                    )
                    .0
                })
                .or_else(|| record["principalExpires"].as_u64())
        } else {
            enrol_end.or_else(|| record["principalExpires"].as_u64())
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
        Verdict { allowed: true, reason: Reason::Grant, until: None, ended: None, ended_on: None, rule: None }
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

    /// Expiry from the record's own clock: cert expiry, the absolute stop, the offline budget.
    #[test]
    fn facts_from_a_record_read_the_deadline_the_one_way() {
        let rec = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"], "principalExpires": 100u64, "deniedCaps": ["mount"]});
        let f = RecordFacts::from_record(&rec, Some(1_000), false, false, None, 150);
        assert!(f.expired);
        assert_eq!(f.ceiling, Some(vec!["shell".to_string()]));
        assert_eq!(f.denied_caps, vec!["mount".to_string()]);
        assert!(!RecordFacts::from_record(&rec, Some(1_000), false, false, None, 50).expired);
        assert!(RecordFacts::from_record(&serde_json::json!({"certRevoked": true}), None, false, false, None, 0).revoked);
        assert!(RecordFacts::from_record(&serde_json::json!({}), None, true, false, None, 0).revoked, "a key block revokes");
    }

    /// A certificate's lapse is not an access fact for an owner device: with a
    /// live Enrol it is neither expired nor cut; when the Enrol's end passed it is
    /// expired. A delegated principal still expires by its record deadline.
    #[test]
    fn an_owner_device_expires_with_its_enrol_never_with_its_certificate() {
        let owner_dev = serde_json::json!({"name": "dovm"});
        let lapsed_cert = Some(10u64);
        let live = RecordFacts::from_record(&owner_dev, lapsed_cert, false, false, Some(1_000), 100);
        assert!(!live.expired, "a lapsed certificate does not expire an owner device");
        assert_eq!(live.ends_at, Some(1_000));
        let ended = RecordFacts::from_record(&owner_dev, lapsed_cert, false, false, Some(50), 100);
        assert!(ended.expired, "its Enrol's end passed");
        let forever = RecordFacts::from_record(&owner_dev, lapsed_cert, false, false, None, 100);
        assert!(!forever.expired && forever.ends_at.is_none());
        let invited = serde_json::json!({"principalKind": "delegated", "principalCeiling": ["shell"]});
        assert!(RecordFacts::from_record(&invited, lapsed_cert, false, false, None, 100).expired, "a delegated principal expires by its deadline");
    }
}
