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
        names: Default::default(),
        group_names: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: vec!["100.64.0.0/10".parse().unwrap()],
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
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
    for d in ["mac", "pop", "dvps"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    objs.push(Object::Grant(Grant { accounts: None,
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
    let local: BTreeMap<String, Local> = ["dvps", "pop", "mac"].iter().map(|d| (d.to_string(), Local::default())).collect();
    let w = world();
    Engine::new(objs, &local, &w, 5).decide("dvps", "pop", &Ask::Use(Verb::Files))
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
    for d in ["phone", "pop", "x1", "dvps"] {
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
    assert!(!e.explicit_only("pop"), "pop became a primary device");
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

fn rm(c: &str, keep: &[&str], by: &str) -> Object {
    Object::CredRm { cred: c.into(), keep: keep.iter().map(|k| k.to_string()).collect(), signer: cred(by) }
}

fn enrol(d: &str, by: &str) -> Object {
    Object::Enrol { device: d.into(), until: FOREVER, signer: cred(by) }
}

// Enrolments these tests check are of x2, which nothing else enrols.

/// [`owner_device_mesh`] with passkeys: pk1 and pk2, and the Mac's pkmac.
fn passkey_mesh() -> Vec<Object> {
    let mut objs = owner_device_mesh();
    objs.extend([add("pk1", 2, None, "phrase"), add("pk2", 2, None, "phrase"), add("pkmac", 2, Some("mac"), "phrase")]);
    objs.push(enrol("mac", "phrase"));
    objs
}

fn live(objs: &[Object], c: &str) -> bool {
    Engine::new(objs, &BTreeMap::new(), &world(), 5).cred_ok(&cred(c))
}

fn member(objs: &[Object], d: &str) -> bool {
    Engine::new(objs, &BTreeMap::new(), &world(), 5).member_until(d) > 5
}

fn owner_device(objs: &[Object], d: &str) -> bool {
    Engine::new(objs, &BTreeMap::new(), &world(), 5).explicit_only(d)
}

/// okZ, added by the phone's key as held on x1, declaring itself.
fn ok_z() -> Vec<Object> {
    vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("x1"), "okZ")]
}

/// okY, added by the phone's key as held on ci1, declaring itself and
/// enrolling ci1.
fn ok_y() -> Vec<Object> {
    vec![add("okY", 1, Some("ci1"), "okphone"), add("okY", 1, Some("ci1"), "okY"), enrol("ci1", "okY")]
}

/// REMOVE and REMOVED: a removal keeps the keys it names among those the
/// removed key added, and nothing else the removed key declared counts,
/// whenever it was signed. A kept key stays until a freeze cuts it, and M1
/// holds with a removed admitter.
#[test]
fn a_removal_keeps_what_it_names_and_nothing_else() {
    let base = || [owner_device_mesh(), ok_z(), vec![enrol("x2", "okZ")]].concat();
    let none = [base(), vec![rm("okphone", &[], "phrase")]].concat();
    assert!(!live(&none, "okphone"), "the removed key still signs");
    assert!(!live(&none, "okZ") && !member(&none, "x2") && !owner_device(&none, "x1"), "a key the removal did not keep counts");
    let kept = [base(), vec![rm("okphone", &["okZ"], "phrase")]].concat();
    assert!(live(&kept, "okZ") && member(&kept, "x2") && owner_device(&kept, "x1"), "a key the removal kept stopped counting");
    let later = [kept.clone(), ok_y()].concat();
    assert!(!live(&later, "okY") && !member(&later, "ci1"), "a key the removed key added and the removal did not keep counts");
    let frozen = [kept.clone(), vec![Object::Freeze(Freeze { device: "x1".into(), signer: cred("phrase") })]].concat();
    assert!(!live(&frozen, "okZ"), "a kept key survives a freeze of its device");
    let adder_frozen =
        [owner_device_mesh(), ok_z(), vec![Object::Freeze(Freeze { device: "phone".into(), signer: cred("phrase") })]].concat();
    assert!(!live(&adder_frozen, "okZ"), "okZ survives a freeze of its adder's device");
    let moved = [
        owner_device_mesh(),
        vec![add("okZ", 1, Some("x1"), "okphone"), add("okZ", 1, Some("pop"), "okZ"), rm("okphone", &["okZ"], "phrase")],
    ]
    .concat();
    assert!(!live(&moved, "okZ") && !owner_device(&moved, "pop"), "a removed admitter let okZ move itself");
}

/// Every valid removal of a key must keep a declaration for it to count: a
/// second removal cannot add to what the first kept, and one keeping nothing
/// cuts what another would keep.
#[test]
fn every_removal_of_a_key_must_keep_what_counts() {
    let two = [passkey_mesh(), ok_z(), ok_y(), vec![rm("okphone", &["okZ"], "phrase"), rm("okphone", &["okY", "okZ"], "pkmac")]]
        .concat();
    assert!(!live(&two, "okY") && !member(&two, "ci1"), "a second removal added to what the first kept");
    assert!(live(&two, "okZ"), "a key both removals kept stopped counting");
    let one = [passkey_mesh(), ok_z(), vec![rm("okphone", &[], "phrase"), rm("okphone", &["okZ"], "pkmac")]].concat();
    assert!(!live(&one, "okZ"), "a key one removal kept counts, though another did not keep it");
}

/// A key that may not remove changes nothing by a removal: an owner-device
/// key's removal of another leaves it and what it added counting.
#[test]
fn a_removal_by_a_key_that_may_not_remove_changes_nothing() {
    let objs = [
        owner_device_mesh(),
        vec![add("okmac", 1, Some("mac"), "phrase"), enrol("mac", "phrase")],
        ok_z(),
        vec![rm("okphone", &[], "okmac")],
    ]
    .concat();
    assert!(live(&objs, "okphone") && live(&objs, "okZ"), "a rank-1 key's removal cut what okphone added");
}

/// A passkey's removal stands: no other passkey lifts it by removing the
/// remover. The phrase's removal of the remover lapses it (RECOVER).
#[test]
fn a_passkeys_removal_stands_until_the_phrase_removes_that_passkey() {
    let objs = [passkey_mesh(), ok_z(), vec![rm("okphone", &[], "pk2"), rm("pk2", &[], "pkmac")]].concat();
    assert!(!live(&objs, "okphone") && !live(&objs, "okZ"), "the removal lapsed when another passkey removed its remover");
    let cut = [objs, vec![rm("pk2", &[], "phrase")]].concat();
    assert!(live(&cut, "okphone") && live(&cut, "okZ"), "the removal outlived the phrase's removal of its remover");
}

/// A removal goes by key: adding the same key again does not bring it back.
#[test]
fn re_adding_a_removed_key_does_not_bring_it_back() {
    let objs = [
        owner_device_mesh(),
        ok_z(),
        vec![rm("okphone", &[], "phrase"), add("okphone", 1, Some("phone"), "phrase"), enrol("x2", "okphone")],
    ]
    .concat();
    assert!(!live(&objs, "okphone") && !live(&objs, "okZ") && !member(&objs, "x2"), "a re-add brought a removed key back");
}

/// Rank 2: the phrase's removal of pk1 keeps only the passkeys it names.
#[test]
fn the_phrases_removal_of_a_passkey_keeps_only_what_it_names() {
    let pk3 = vec![add("pk3", 2, None, "pk1"), add("pk3", 2, None, "pk3"), enrol("x2", "pk3")];
    let none = [passkey_mesh(), pk3.clone(), vec![rm("pk1", &[], "phrase")]].concat();
    assert!(!live(&none, "pk1") && !live(&none, "pk3") && !member(&none, "x2"));
    let kept = [passkey_mesh(), pk3, vec![rm("pk1", &["pk3"], "phrase")]].concat();
    assert!(live(&kept, "pk3") && member(&kept, "x2"), "a passkey the removal kept stopped counting");
}

/// Once the phrase removes a passkey pkT, nothing pkT signs counts: not its
/// removals of the other passkeys, the phrase, or passkeys the phrase adds
/// later; not its enrolments or the passkeys it added; and its removal of an
/// owner-device key lapses. Removing pkT again, or adding it again, changes
/// nothing. Before that, pkT removes nothing of the owner's.
#[test]
fn the_phrases_removal_of_a_passkey_stands_against_what_that_passkey_signs() {
    let signs = vec![
        add("pkT", 2, None, "pk1"),
        add("pkT", 2, None, "pkT"),
        rm("pk1", &[], "pkT"),
        rm("pk2", &[], "pkT"),
        rm("pkmac", &[], "pkT"),
        rm("phrase", &[], "pkT"),
        rm("okphone", &[], "pkT"),
        enrol("x2", "pkT"),
        add("pk4", 2, None, "pkT"),
        add("pk4", 2, None, "pk4"),
        enrol("ci1", "pk4"),
    ];
    let before = [passkey_mesh(), signs.clone()].concat();
    for c in ["phrase", "pk1", "pk2", "pkmac"] {
        assert!(live(&before, c), "{c} was removed by a passkey");
    }
    let after = [before.clone(), vec![rm("pkT", &[], "phrase")]].concat();
    let later = [after.clone(), vec![add("pk3", 2, None, "phrase"), rm("pk3", &[], "pkT"), rm("pk3", &[], "pk4")]].concat();
    for objs in [&after, &later] {
        assert!(!live(objs, "pkT") && !member(objs, "x2"), "pkT counts after the phrase removed it");
        assert!(!live(objs, "pk4") && !member(objs, "ci1"), "a passkey pkT added counts after its removal kept nothing");
        for c in ["phrase", "pk1", "pk2", "pkmac", "okphone"] {
            assert!(live(objs, c), "{c} lost to pkT's removal");
        }
    }
    assert!(live(&later, "pk3"), "a passkey the phrase added later lost to pkT's removal");
    let again = [after, vec![add("pkT", 2, None, "pk2"), rm("pkT", &["pk4"], "pk2")]].concat();
    assert!(!live(&again, "pkT") && !live(&again, "pk4"), "a passkey's re-add or removal of pkT brought pkT or its key back");
}
