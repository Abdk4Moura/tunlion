//! The devices scan reads the store off the loop (devices_scan.rs). What it
//! read is applied later, so these hold the two rules that keep a late read
//! from admitting anything: the prune only ever drops (or renames) what the
//! loop holds now, and a key the read did not cover is never judged clean.

use super::*;

fn pair(name: &str, secret: &str) -> (String, String) {
    (name.to_string(), secret.to_string())
}

/// The read pruned a copy of the held pairs. Applied to what the loop holds
/// when the result lands: a dropped secret goes, a renamed one follows the
/// store, and a pair the loop added since (from a later read) stays.
#[test]
fn a_late_prune_drops_and_renames_but_never_drops_a_newer_pair() {
    let mut held = vec![pair("laptop", "s1"), pair("phone", "s2"), pair("added-since", "s3")];
    let pruned = vec![pair("laptop-renamed", "s1")];
    let gone: HashSet<String> = ["s2".to_string()].into_iter().collect();
    let removed = devices_scan_prune(&mut held, &pruned, &gone);
    assert_eq!(removed, gone);
    assert_eq!(held, vec![pair("laptop-renamed", "s1"), pair("added-since", "s3")]);
}

/// A key the read covered answers from it; one it did not (the link came up
/// or proved its key after the read was queued) answers `None`, which the
/// sweep treats as "judge it on the next sweep", never as "not revoked".
#[test]
fn an_uncovered_key_has_no_answer() {
    let covered = [1u8; 32];
    let revoked = [2u8; 32];
    let late = [3u8; 32];
    let facts = devices_scan::SweepFacts {
        snap: Some((String::new(), String::new())),
        pruned: Vec::new(),
        gone: HashSet::new(),
        cert_for: HashMap::new(),
        revoked: [revoked].into_iter().collect(),
        tombstoned: HashSet::new(),
        key_listed: [revoked].into_iter().collect(),
        covered: [covered, revoked].into_iter().collect(),
    };
    assert_eq!(facts.revoked(&covered), Some(false));
    assert_eq!(facts.revoked(&revoked), Some(true));
    assert_eq!(facts.key_listed(&revoked), Some(true));
    assert_eq!(facts.revoked(&late), None);
    assert_eq!(facts.tombstoned(&late), None);
    assert_eq!(facts.key_listed(&late), None);
}

/// The reads run against the revocation handle, the identity port and the
/// host as one job: a changed store sweeps, an unchanged one does not, and
/// a forced sweep runs even on an unchanged store.
#[test]
fn the_read_sweeps_on_a_change_or_when_forced() {
    struct Reads(Option<(String, String)>);
    impl crate::recv::ports::RevocationReads for Reads {
        fn revocation_snapshot(&self) -> Option<(String, String)> {
            self.0.clone()
        }
        fn prune_to_store(&self, held: &mut Vec<(String, String)>) -> HashSet<String> {
            let gone: HashSet<String> = held.iter().filter(|(n, _)| n == "gone").map(|(_, s)| s.clone()).collect();
            held.retain(|(n, _)| n != "gone");
            gone
        }
        fn key_listed(&self, p: &[u8; 32]) -> bool {
            p[0] == 9
        }
    }
    let snap = Some(("[]".to_string(), String::new()));
    let query = |prev: Option<(String, String)>, forced: bool| devices_scan::ScanQuery {
        prev_snap: prev,
        forced,
        held: vec![pair("kept", "a"), pair("gone", "b")],
        link_pubs: [[9u8; 32]].into_iter().collect(),
        broker_pubs: HashSet::new(),
        access_pubs: HashSet::new(),
    };
    let identity = crate::recv::ports::test_support::NoIdentity;
    let reads = Reads(snap.clone());
    let unchanged = devices_scan::read(query(snap.clone(), false), &crate::host::NoHost, &identity, &reads);
    assert!(unchanged.sweep.is_none(), "an unchanged store does not sweep");
    let changed = devices_scan::read(query(None, false), &crate::host::NoHost, &identity, &reads);
    let sweep = changed.sweep.expect("a changed store sweeps");
    assert_eq!(sweep.pruned, vec![pair("kept", "a")]);
    assert!(sweep.gone.contains("b"));
    assert_eq!(sweep.key_listed(&[9u8; 32]), Some(true));
    let forced = devices_scan::read(query(snap, true), &crate::host::NoHost, &identity, &reads);
    assert!(forced.sweep.is_some(), "a forced sweep runs on an unchanged store");
    let unreadable = devices_scan::read(query(None, true), &crate::host::NoHost, &identity, &Reads(None));
    let sweep = unreadable.sweep.expect("a forced sweep reports an unreadable store");
    assert!(sweep.snap.is_none() && sweep.gone.is_empty(), "an unreadable store prunes nothing");
}
