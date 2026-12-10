//! The one gate every path that would end this device's OWN membership or
//! identity passes (defence in depth behind the engine's NO-SELF-EVICT rule).
//!
//! Claims are local, authority is signed: another device's statement about
//! this device (a departure record, a depart request naming our key) changes
//! only how that device treats us. This device's membership ends only by an
//! owner-signed cut (removal or freeze), its own expiry (its key's end or
//! revocation, its enrolment's or mesh's end), or its own departure
//! (`tunlion down` here). Anything else is refused here and logged at info.
//!
//! The gate is pure at its call sites: a refusal is queued and the daemon
//! loop says it ([`drain_refusals`]), once per distinct line.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Why a path would end this device's own membership or identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfEnd {
    /// An owner credential removed or froze this device.
    OwnerCut,
    /// Its key, enrolment or mesh reached its signed end, or a credential
    /// revoked its key.
    Expiry,
    /// This device left (`tunlion down` here).
    OwnDeparture,
    /// Another device's statement about this device. Never enough.
    Claim { what: &'static str, by: String },
}

static CONSULTED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static PENDING: Mutex<Vec<String>> = Mutex::new(Vec::new());
static SAID: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// Distinct refusal lines kept for the loop to say; more are counted only.
const MAX_PENDING: usize = 64;

/// May this path end this device's own membership or identity? True for an
/// owner cut, its own expiry and its own departure; false (refused, queued for
/// an info line) for another device's claim.
pub fn allow(cause: &SelfEnd) -> bool {
    CONSULTED.fetch_add(1, Ordering::Relaxed);
    let SelfEnd::Claim { what, by } = cause else {
        return true;
    };
    REFUSED.fetch_add(1, Ordering::Relaxed);
    let line = format!(
        "ignored a {what} about this device from {}: only the owner or this device can end its membership",
        &by[..by.len().min(16)]
    );
    if let (Ok(mut said), Ok(mut pending)) = (SAID.lock(), PENDING.lock()) {
        if said.len() < 4 * MAX_PENDING && said.insert(line.clone()) && pending.len() < MAX_PENDING {
            pending.push(line);
        }
    }
    false
}

/// Whether `subject` is this device and a claim about it must be refused:
/// the check the handlers run before acting on another device's statement
/// that names a device key. `self_key` None (no key here): nothing is self.
pub fn refuse_claim_about(self_key: Option<&[u8; 32]>, subject: &[u8; 32], what: &'static str, by: &str) -> bool {
    self_key == Some(subject) && !allow(&SelfEnd::Claim { what, by: by.to_string() })
}

/// The refusal lines not yet said, each distinct line once per process.
pub fn drain_refusals() -> Vec<String> {
    PENDING.lock().map(|mut p| std::mem::take(&mut *p)).unwrap_or_default()
}

/// How often the gate was consulted, and how often it refused (for tests and
/// diagnostics).
pub fn counts() -> (u64, u64) {
    (CONSULTED.load(Ordering::Relaxed), REFUSED.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_owner_cuts_expiry_and_own_departure_pass() {
        assert!(allow(&SelfEnd::OwnerCut));
        assert!(allow(&SelfEnd::Expiry));
        assert!(allow(&SelfEnd::OwnDeparture));
        let (_, before) = counts();
        assert!(!allow(&SelfEnd::Claim { what: "departure record", by: "ab".repeat(32) }));
        assert!(counts().1 > before);
    }

    #[test]
    fn a_claim_about_another_device_is_not_this_gate_s_business() {
        let me = [7u8; 32];
        assert!(!refuse_claim_about(Some(&me), &[8u8; 32], "depart request", "peer"));
        assert!(!refuse_claim_about(None, &me, "depart request", "peer"));
        assert!(refuse_claim_about(Some(&me), &me, "depart request", "peer"));
    }

    /// Every path in this crate that could end a device's membership by
    /// another device's word passes the gate: signing a departure record
    /// (`Object::Left { device.., at: now }`), applying a depart request
    /// (`mark_lapsed_now(` on a device record), and building any engine from
    /// stored records (`bridge_store`, through `self_end_passes`). A new such
    /// path in a file that does not consult the gate fails here.
    #[test]
    fn every_path_that_ends_a_membership_passes_the_gate() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        // cargo runs a crate's tests from the crate's own directory.
        let src = std::path::Path::new("src").to_path_buf();
        assert!(src.join("self_guard.rs").is_file(), "run from the crate directory");
        let mut files = Vec::new();
        walk(&src, &mut files);
        let mut sites = Vec::new();
        for f in files {
            let name = f.strip_prefix(&src).unwrap().to_string_lossy().replace('\\', "/");
            if name.contains("tests") || name.starts_with("sim/") || name == "self_guard.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            // Production code only: the part before the file's test module.
            let code = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
            let signs_left = code.lines().any(|l| l.contains("Object::Left { device") && l.contains("at: now"));
            let lapses = code.lines().any(|l| l.contains(".mark_lapsed_now(") && !l.contains("fn mark_lapsed_now"));
            let bridges = code.contains("fn bridge_store(");
            if signs_left || lapses || bridges {
                sites.push(name.clone());
                let gated = code.contains("self_guard::") || (bridges && code.contains("self_end_passes(&s.object"));
                assert!(gated, "{name} ends a membership on another device's word without the self gate");
            }
        }
        sites.sort();
        assert_eq!(
            sites,
            vec![
                "access_store.rs",
                "recv/dispatch/handlers/control_fleet.rs",
                "recv/dispatch/handlers/control_links.rs",
                "recv/dispatch/phases/upkeep.rs",
            ],
            "the paths this test knows"
        );
    }

    #[test]
    fn a_refusal_is_said_once() {
        let by = "cd".repeat(32);
        assert!(!allow(&SelfEnd::Claim { what: "test claim once", by: by.clone() }));
        assert!(!allow(&SelfEnd::Claim { what: "test claim once", by }));
        let lines: Vec<_> = drain_refusals().into_iter().filter(|l| l.contains("test claim once")).collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
    }
}
