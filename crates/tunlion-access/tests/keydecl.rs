//! A credential's holder and kind come from its deciding declarations
//! (proofs/access_model.py KEYDECL, OWNERDEV): those by rank 2 decide, else
//! the key's own; a disagreement there retires the key; a declaration by any
//! other key never changes them, and a key only other keys declared counts
//! once it declares itself.

use std::collections::BTreeMap;

use tunlion_access::*;

const FOREVER: Time = 1_000_000;

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn device(c: &str, on: &str, by: &str) -> Object {
    Object::CredAdd { cred: c.into(), rank: 1, phrase: false, held_on: Some(on.into()), signer: cred(by) }
}

fn genesis() -> Vec<Object> {
    let mut objs = vec![
        Object::Genesis { cred: "pk1".into(), rank: 2, phrase: false, held_on: None },
        Object::CredAdd { cred: "pk2".into(), rank: 2, phrase: false, held_on: None, signer: cred("pk1") },
        device("okmac", "mac", "pk1"),
        device("okphone", "phone", "pk1"),
        Object::Mesh { until: FOREVER, signer: cred("pk1") },
    ];
    for d in ["mac", "pop", "dvps", "phone"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("pk1") });
    }
    objs
}

fn world() -> World {
    World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: Vec::new(),
        window: 24,
    }
}

fn check(extra: Vec<Object>, f: impl FnOnce(&Engine<'_>)) {
    let mut objs = genesis();
    objs.extend(extra);
    let local: BTreeMap<String, Local> = BTreeMap::new();
    let w = world();
    f(&Engine::new(&objs, &local, &w, 5));
}

fn live(e: &Engine<'_>, c: &str) -> bool {
    e.cred_ok(&cred(c))
}

fn holder(e: &Engine<'_>, c: &str) -> Option<String> {
    e.credential(&c.to_string()).1.and_then(|(_, h)| h)
}

fn freeze(d: &str) -> Object {
    Object::Freeze(Freeze { device: d.into(), signer: cred("pk1") })
}

#[test]
fn an_owner_key_declaring_itself_elsewhere_is_still_cut_with_its_device() {
    // before and after the declaration the owner made, in object order
    for at_end in [false, true] {
        let mut extra = vec![device("okmac", "pop", "okmac")];
        if at_end {
            extra.insert(0, device("okmac", "mac", "pk1"));
        }
        check(extra.clone(), |e| {
            assert_eq!(holder(e, "okmac").as_deref(), Some("mac"));
            assert!(live(e, "okmac"));
            assert!(!e.owner_devices().contains("pop"));
        });
        extra.push(freeze("mac"));
        check(extra, |e| assert!(!live(e, "okmac"), "the freeze of the declared device retires it"));
    }
}

#[test]
fn another_owner_keys_redeclaration_changes_nothing() {
    check(vec![device("okphone", "pop", "okmac")], |e| {
        assert!(live(e, "okphone"));
        assert_eq!(holder(e, "okphone").as_deref(), Some("phone"));
        assert!(!e.owner_devices().contains("pop"));
    });
}

#[test]
fn a_lower_rank_rekind_of_a_passkey_changes_nothing() {
    // okmac declares pk1 a device key held on pop; okphone freezes pop and
    // pk1 lifts that freeze: pk1 is held on no device, so the unfreeze counts
    let f = Freeze { device: "pop".into(), signer: cred("okphone") };
    let extra = vec![
        device("pk1", "pop", "okmac"),
        Object::Freeze(f.clone()),
        Object::Unfreeze { freeze: f, signer: cred("pk1") },
    ];
    check(extra, |e| {
        assert!(live(e, "pk1"), "a device declaration by a rank-1 key does not demote a passkey");
        assert!(!e.is_frozen("pop"), "pk1 is held on no device: its unfreeze counts");
        assert!(!e.owner_devices().contains("pop"));
    });
}

#[test]
fn a_rekind_by_rank_2_retires_the_key() {
    let rekind = Object::CredAdd { cred: "okmac".into(), rank: 2, phrase: false, held_on: None, signer: cred("pk2") };
    check(vec![rekind], |e| {
        assert!(!live(e, "okmac"), "declared both a device key and a passkey: it counts for nothing");
        assert!(!e.owner_devices().contains("mac"));
    });
}

#[test]
fn a_key_only_other_keys_declared_counts_once_it_declares_itself() {
    let enrol = Object::Enrol { device: "x1".into(), until: FOREVER, signer: cred("okZ") };
    check(vec![device("okZ", "x1", "okphone"), enrol.clone()], |e| {
        assert!(!live(e, "okZ"));
        assert!(!e.owner_devices().contains("x1"));
        assert!(!e.owner_enrolled("x1"));
    });
    check(vec![device("okZ", "x1", "okphone"), device("okZ", "x1", "okZ"), enrol.clone()], |e| {
        assert!(live(e, "okZ"));
        assert!(e.owner_devices().contains("x1"));
        assert!(e.owner_enrolled("x1"));
    });
    // its own declarations disagree: it counts for nothing
    check(
        vec![device("okZ", "x1", "okphone"), device("okZ", "x1", "okZ"), device("okZ", "pop", "okZ"), enrol],
        |e| {
            assert!(!live(e, "okZ"));
            assert!(!e.owner_devices().contains("x1") && !e.owner_devices().contains("pop"));
        },
    );
}

#[test]
fn a_declaration_by_a_dead_key_makes_no_owner_device() {
    check(vec![freeze("mac"), device("okP", "pop", "okmac"), device("okP", "pop", "okP")], |e| {
        assert!(!live(e, "okP"));
        assert!(!e.owner_devices().contains("pop"));
        assert!(e.owner_devices().contains("mac"), "the owner declared mac's key: still an owner device");
    });
}

#[test]
fn a_key_two_owner_keys_declared_lives_while_either_does() {
    let base = vec![device("okZ", "x1", "okphone"), device("okZ", "x1", "okmac"), device("okZ", "x1", "okZ")];
    let mut one = base.clone();
    one.push(freeze("mac"));
    check(one.clone(), |e| assert!(live(e, "okZ")));
    one.push(freeze("phone"));
    check(one, |e| assert!(!live(e, "okZ")));
}

#[test]
fn another_rank_2_keys_redeclaration_retires_no_more_than_its_removal() {
    let enrol = Object::Enrol { device: "x1".into(), until: FOREVER, signer: cred("pk1") };
    let redeclare = device("pk1", "mac", "pk2");
    let remove = Object::CredRm { cred: "pk1".into(), signer: cred("pk2") };
    check(vec![redeclare, enrol.clone()], |e| {
        assert!(!live(e, "pk1"));
        assert!(live(e, "pk2"));
        assert!(!e.owner_enrolled("x1"));
    });
    check(vec![remove, enrol.clone()], |e| assert!(!live(e, "pk1") && !e.owner_enrolled("x1")));
    // its own re-declaration retires nothing: a credential cannot remove itself
    check(vec![device("pk1", "mac", "pk1"), enrol], |e| {
        assert!(live(e, "pk1"));
        assert!(e.owner_enrolled("x1"));
    });
}

#[test]
fn a_keys_own_declaration_elsewhere_than_its_adder_named_counts_for_nothing() {
    let add = device("okZ", "x1", "okphone");
    let elsewhere = device("okZ", "pop", "okZ");
    let enrol = Object::Enrol { device: "dvps2".into(), until: FOREVER, signer: cred("okZ") };
    for extra in [vec![], vec![freeze("x1")]] {
        let mut objs = vec![add.clone(), elsewhere.clone(), enrol.clone()];
        objs.extend(extra);
        check(objs, |e| {
            assert!(!live(e, "okZ"));
            assert!(!e.owner_devices().contains("pop") && !e.owner_devices().contains("x1"));
            assert_eq!(e.declaration_state(&"okZ".to_string()), DeclState::Disagree);
        });
    }
    // admitted but not yet declared by itself
    check(vec![add], |e| assert_eq!(e.declaration_state(&"okZ".to_string()), DeclState::NeedsOwn));
}

#[test]
fn many_keys_declaring_each_other_decide_in_bounded_time() {
    let keys: Vec<String> = (0..14).map(|i| format!("okC{i}")).collect();
    let mut extra = vec![freeze("mac")];
    for c in &keys {
        extra.push(device(c, "x1", "okmac"));
        extra.push(device(c, "x1", c));
        for d in &keys {
            if d != c {
                extra.push(device(d, "x1", c));
            }
        }
    }
    let t = std::time::Instant::now();
    check(extra, |e| assert!(keys.iter().all(|c| !live(e, c))));
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "took {:?}", t.elapsed());
}

#[test]
fn the_phrase_stays_the_phrase_when_the_key_that_added_it_is_removed() {
    let rm = |c: &str, by: &str| Object::CredRm { cred: c.into(), signer: cred(by) };
    let phrase = Object::CredAdd { cred: "phrase".into(), rank: 2, phrase: true, held_on: None, signer: cred("pk1") };
    check(vec![phrase, rm("pk1", "phrase"), rm("phrase", "pk1"), rm("pk2", "phrase")], |e| {
        // as before: the phrase stays (no passkey is left), both passkeys go
        assert!(live(e, "phrase"));
        assert!(!live(e, "pk1") && !live(e, "pk2"));
    });
}

#[test]
fn a_second_genesis_of_the_root_retires_nothing() {
    check(vec![Object::Genesis { cred: "pk1".into(), rank: 2, phrase: true, held_on: None }], |e| {
        assert!(live(e, "pk1"));
    });
}

/// REMOVED: a removed owner-device key adds nothing that counts.
#[test]
fn a_removed_key_adds_nothing_that_counts() {
    check(
        vec![
            Object::CredRm { cred: "okphone".into(), signer: cred("pk1") },
            device("okZ", "x1", "okphone"),
            device("okZ", "x1", "okZ"),
            Object::Enrol { device: "x1".into(), until: FOREVER, signer: cred("okZ") },
        ],
        |e| {
            assert!(!live(e, "okphone"));
            assert!(!live(e, "okZ"), "a key added by a removed owner-device key counts");
            assert!(e.member_until("x1") <= 5);
            assert!(!e.owner_devices().contains("x1"));
        },
    );
    // a key added before by a key that stays counts, as before
    check(vec![device("okZ", "x1", "okphone"), device("okZ", "x1", "okZ")], |e| assert!(live(e, "okZ")));
}

/// A removal stands once a rank-2 key made it: pk2 removes okphone, then pk1
/// removes pk2; okphone stays removed and what it added stays out.
#[test]
fn a_removal_outlives_the_key_that_made_it() {
    check(
        vec![
            device("okZ", "x1", "okphone"),
            device("okZ", "x1", "okZ"),
            Object::CredRm { cred: "okphone".into(), signer: cred("pk2") },
            Object::CredRm { cred: "pk2".into(), signer: cred("pk1") },
        ],
        |e| {
            assert!(!live(e, "pk2"));
            assert!(!live(e, "okphone"), "the removal lapsed with its remover");
            assert!(!live(e, "okZ"));
            assert!(!e.owner_devices().contains("x1"));
        },
    );
}

/// A removal goes by key: adding the same key again does not bring it back.
#[test]
fn re_adding_a_removed_key_does_not_bring_it_back() {
    check(vec![Object::CredRm { cred: "okphone".into(), signer: cred("pk1") }, device("okphone", "phone", "pk1")], |e| {
        assert!(!live(e, "okphone"), "a re-add brought a removed key back")
    });
}
