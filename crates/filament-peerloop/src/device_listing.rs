//! The facts a listed device's section is decided on, read ONE way for
//! every list: the CLI's `devices` (and its pickers) and the core's device
//! list (the phone). `device_section::section_of` is the one rule; this is
//! the one reading of its inputs. The two lists used to build them each
//! their own way: the CLI fell back to the record's stored key, the core
//! never read it and counted a member key as a certificate, so a removed
//! device's certless record was hidden by the CLI and filed under "Needs
//! review", with Forget, on the phone.

use crate::access_store::Standing;
use crate::device_section::SectionFacts;
use serde_json::Value;

/// The key a listed record is about: its stored key, else its
/// certificate's, else the key it is known by (`hint`: a member known by its
/// key alone, or the key its name resolves to). Pure.
pub fn listed_key(record: &Value, hint: Option<[u8; 32]>) -> Option<[u8; 32]> {
    crate::recv::store::record_bound_key(record).or(hint)
}

/// THE facts `section_of` decides a listed device's section on.
/// `standing`: what the owner's signed objects say the key is here, None
/// when the access store exists and could not be read (no verdict: the
/// device is not listed as if it were outside). `owner_device`: the owner's
/// device for a listing (`access_store::is_owner_device_listed`).
/// `holds_identity`: this device holds an identity of its own. A member
/// key is not a certificate: only a record's certificate certifies it.
pub fn section_facts(
    record: &Value,
    hint: Option<[u8; 32]>,
    holds_identity: bool,
    standing: impl Fn(&[u8; 32]) -> Option<Standing>,
    owner_device: impl Fn(&[u8; 32]) -> bool,
) -> SectionFacts {
    let key = listed_key(record, hint);
    let standing = key.map_or(Some(Standing::Outside), |k| standing(&k));
    SectionFacts {
        owner_device: key.is_some_and(|k| owner_device(&k)),
        removed: standing.is_some_and(|s| s.listed_apart()),
        standing_unknown: standing.is_none(),
        ephemeral: crate::recv::store::record_is_temporary(record),
        invited_as_person: record["invitedAs"].as_str() == Some("person"),
        certified: crate::recv::store::record_cert(record).is_some(),
        holds_identity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_section::{section_of, Section};
    use serde_json::json;

    /// One reading for every list: a certless record is read by its stored
    /// key (a removed one is never listed, under "Needs review" or any other
    /// section), a member key is not a certificate, and a standing nobody
    /// could read lists nothing.
    #[test]
    fn a_record_is_read_by_its_stored_key_and_a_member_key_certifies_nothing() {
        let k = [5u8; 32];
        let certless = json!({"label": "win-test", "secret": "s", "deviceKey": hex::encode(k)});
        let removed = |key: &[u8; 32]| Some(if *key == k { Standing::Removed } else { Standing::Outside });
        let facts = section_facts(&certless, None, true, removed, |_| false);
        assert_eq!(section_of(&facts), None, "a removed device's certless record is listed");
        // A member key alone: not certified, so it needs review, not a person's.
        let bare = json!({"label": "m"});
        let facts = section_facts(&bare, Some([6u8; 32]), true, |_| Some(Standing::Outside), |_| false);
        assert!(!facts.certified);
        assert_eq!(section_of(&facts), Some(Section::NeedsReview));
        // The owner's device by its stored key, frozen or not.
        let facts = section_facts(&certless, None, true, |_| Some(Standing::Frozen), |key| *key == k);
        assert_eq!(section_of(&facts), Some(Section::Fleet));
        // The store exists and did not open: no verdict, nothing listed.
        let facts = section_facts(&certless, None, true, |_| None, |_| false);
        assert!(facts.standing_unknown);
        assert_eq!(section_of(&facts), None, "listed as if outside on a standing nobody read");
        // No key at all: nothing can have removed it.
        let facts = section_facts(&bare, None, false, |_| None, |_| true);
        assert_eq!(section_of(&facts), Some(Section::NeedsReview));
    }
}
