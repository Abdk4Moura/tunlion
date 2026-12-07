//! KEYDECL, at the engine: a passkey P added by the owner's other passkey (not
//! the phrase). A thief's rank-2 key T declaring P otherwise is a foreign
//! declaration: once P declared itself it changes nothing, and before that P
//! does not count at all (and is not poisoned: it counts once it declares
//! itself). The model's case in proofs/access_model.py.

use std::collections::BTreeMap;

use tunlion_access::*;

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn add(c: &str, rank: u8, held_on: Option<&str>, by: &str) -> Object {
    Object::CredAdd { cred: c.into(), rank, held_on: held_on.map(String::from), signer: cred(by) }
}

fn world() -> World {
    World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: vec!["100.64.0.0/10".parse().unwrap()],
        window: 24,
    }
}

fn base() -> Vec<Object> {
    let mut objs = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        add("pk1", 2, None, "phrase"),
        add("pkmac", 2, Some("mac"), "phrase"),
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
        // the owner's passkey P, added by the owner's other passkey
        add("pkP", 2, None, "pk1"),
        // the thief's key T (added by the Mac's key, declaring itself) declares P otherwise
        add("pkT", 2, None, "pkmac"),
        add("pkT", 2, None, "pkT"),
        add("pkP", 1, Some("pop"), "pkT"),
    ];
    for d in ["mac", "pop", "dovm"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    objs.push(Object::Grant(Grant {
        intro: None,
        from: Grantee::All,
        verb: GrantVerb::Use(Verb::Files),
        target: Target::All,
        until: FOREVER,
        signer: cred("phrase"),
    }));
    // what P signs: a freeze of pop
    objs.push(Object::Freeze(Freeze { device: "pop".into(), signer: cred("pkP") }));
    objs
}

fn decide(objs: &[Object]) -> (bool, Reason) {
    let local: BTreeMap<String, Local> = ["dovm", "pop", "mac"].iter().map(|d| (d.to_string(), Local::default())).collect();
    let w = world();
    Engine::new(objs, &local, &w, 5).decide("dovm", "pop", &Ask::Use(Verb::Files))
}

#[test]
fn a_self_declared_passkey_ignores_a_foreign_declaration() {
    let mut objs = base();
    objs.push(add("pkP", 2, None, "pkP"));
    let w = world();
    let local = BTreeMap::new();
    let e = Engine::new(&objs, &local, &w, 5);
    assert!(e.cred_ok(&cred("pkP")), "P declared itself and counts");
    assert_eq!(e.holder_of("pkP"), None, "the thief's declaration did not give P a holder");
    assert_eq!(decide(&objs), (false, Reason::Freeze), "P's freeze of pop counts");
}

#[test]
fn a_passkey_that_never_declared_itself_does_not_count() {
    let objs = base();
    let w = world();
    let local = BTreeMap::new();
    assert!(!Engine::new(&objs, &local, &w, 5).cred_ok(&cred("pkP")));
    assert_eq!(decide(&objs), (true, Reason::Grant), "P's freeze counts for nothing yet");
}

/// The phrase, an owner-device key on the phone, and pop and x1 enrolled.
fn owner_device_mesh() -> Vec<Object> {
    let mut objs = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        add("okphone", 1, Some("phone"), "phrase"),
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
    ];
    for d in ["phone", "pop", "x1", "dovm"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    objs
}

/// M1: a key's own declaration decides only where it agrees with a live key
/// that added it. okZ, added by the phone's key as held on x1, cannot move
/// itself to pop: it does not count, and pop is no owner device.
#[test]
fn a_key_cannot_move_itself_off_the_device_its_adder_named() {
    let w = world();
    let local = BTreeMap::new();
    let moved = [owner_device_mesh(), vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("pop"), "okZ")]].concat();
    let e = Engine::new(&moved, &local, &w, 5);
    assert!(!e.cred_ok(&cred("okZ")), "a key that moved itself counts");
    assert!(!e.explicit_only("pop"), "pop became an owner device");
    let agreed = [owner_device_mesh(), vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("x1"), "okZ")]].concat();
    let e = Engine::new(&agreed, &local, &w, 5);
    assert!(e.cred_ok(&cred("okZ")), "an agreeing own declaration counts");
    assert_eq!(e.holder_of("okZ").as_deref(), Some("x1"));
    let frozen = [agreed, vec![Object::Freeze(Freeze { device: "x1".into(), signer: cred("phrase") })]].concat();
    assert!(!Engine::new(&frozen, &local, &w, 5).cred_ok(&cred("okZ")), "it survives a freeze of its device");
}

/// M2: liveness is a least fixpoint, not a path search. Twelve keys that all
/// declare each other, anchored on the phone's key, decide in bounded time
/// once the phone is cut, and none of them counts.
#[test]
fn a_clique_of_declaring_keys_decides_in_bounded_time() {
    let clique: Vec<String> = (0..12).map(|i| format!("okC{i}")).collect();
    let mut objs = owner_device_mesh();
    for c in &clique {
        objs.push(add(c, 1, Some("phone"), "okphone"));
        objs.push(add(c, 1, Some("phone"), c));
        for o in clique.iter().filter(|o| *o != c) {
            objs.push(add(c, 1, Some("phone"), o));
        }
    }
    objs.push(Object::Freeze(Freeze { device: "phone".into(), signer: cred("phrase") }));
    let (w, local) = (world(), BTreeMap::new());
    let t0 = std::time::Instant::now();
    let e = Engine::new(&objs, &local, &w, 5);
    let dead = clique.iter().all(|c| !e.cred_ok(&cred(c)));
    assert!(t0.elapsed() < std::time::Duration::from_secs(10), "took {:?}", t0.elapsed());
    assert!(dead, "a key of the clique outlived its anchor");
}

/// REMOVE (owner decision, removal option (a)): removing the key that added
/// okZ retires that key alone. okZ keeps counting and x1 stays an owner
/// device; a freeze of x1, or of the adder's device, cuts okZ. M1 holds
/// with a removed admitter: okZ still cannot move itself off x1.
#[test]
fn removing_the_adder_retires_it_alone() {
    let w = world();
    let local = BTreeMap::new();
    let rm = Object::CredRm { cred: "okphone".into(), signer: cred("phrase") };
    let pair = vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("x1"), "okZ")];
    let removed = [owner_device_mesh(), pair.clone(), vec![rm.clone()]].concat();
    let e = Engine::new(&removed, &local, &w, 5);
    assert!(!e.cred_ok(&cred("okphone")), "the removed key still signs");
    assert!(e.cred_ok(&cred("okZ")), "removing its adder cut okZ");
    assert!(e.explicit_only("x1"), "x1 stopped being an owner device");
    let frozen = [removed.clone(), vec![Object::Freeze(Freeze { device: "x1".into(), signer: cred("phrase") })]].concat();
    assert!(!Engine::new(&frozen, &local, &w, 5).cred_ok(&cred("okZ")), "okZ survives a freeze of x1");
    let adder_frozen =
        [owner_device_mesh(), pair, vec![Object::Freeze(Freeze { device: "phone".into(), signer: cred("phrase") })]].concat();
    assert!(!Engine::new(&adder_frozen, &local, &w, 5).cred_ok(&cred("okZ")), "okZ survives a freeze of its adder's device");
    let moved = [
        owner_device_mesh(),
        vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("pop"), "okZ"), rm],
    ]
    .concat();
    let e = Engine::new(&moved, &local, &w, 5);
    assert!(!e.cred_ok(&cred("okZ")) && !e.explicit_only("pop"), "a removed admitter let okZ move itself");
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
