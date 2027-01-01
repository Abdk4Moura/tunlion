//! ADD: who may add an owner credential (docs/design/access.md section 4,
//! "Adding and removing"): a signer of at least its rank, rank 3 only the
//! genesis. `may_add` is the one rule; the engine admits by it, and so do the
//! store and the CLI. The audit's case (2026-12-30): a passkey adds a roaming
//! passkey, whose freezes hold through a passkey's freeze of the first
//! passkey's device, as two rank-2 keys' freezes do, until the phrase settles
//! it.

use std::collections::BTreeMap;

use tunlion_access::*;

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn add(c: &str, rank: u8, held_on: Option<&str>, by: &str) -> Object {
    Object::CredAdd { cred: c.into(), rank, held_on: held_on.map(String::from), signer: cred(by) }
}

fn freeze(d: &str, by: &str) -> Object {
    Object::Freeze(Freeze { device: d.into(), signer: cred(by) })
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

/// The phrase, the owner's phone passkey (roaming), the Mac's Touch ID key,
/// and four devices.
fn mesh() -> Vec<Object> {
    let mut o = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
        add("pkphone", 2, None, "phrase"),
        add("pkmac", 2, Some("mac"), "phrase"),
        add("okmac", 1, Some("mac"), "phrase"),
    ];
    for d in ["mac", "pop", "dvps", "phone"] {
        o.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    o
}

fn eval<'a>(objs: &[Object], w: &'a World, local: &'a BTreeMap<String, Local>) -> Engine<'a> {
    Engine::new(objs, local, w, 5)
}

#[test]
fn a_signer_adds_up_to_its_own_rank_and_never_the_phrase() {
    for signer in 0..=3u8 {
        for declared in 0..=3u8 {
            let want = matches!((signer, declared), (1..=3, 1) | (2..=3, 2));
            assert_eq!(may_add(signer, declared), want, "signer {signer} declared {declared}");
        }
    }
}

#[test]
fn a_rank1_key_adds_no_passkey_even_self_declared() {
    let (w, local) = (world(), BTreeMap::new());
    let o = [mesh(), vec![add("pkT", 2, Some("mac"), "okmac"), add("pkT", 2, Some("mac"), "pkT")]].concat();
    let e = eval(&o, &w, &local);
    assert!(!e.cred_ok(&cred("pkT")), "a rank-1 key added a rank-2 key");
    let o = [mesh(), vec![add("okT", 1, Some("pop"), "okmac"), add("okT", 1, Some("pop"), "okT")]].concat();
    assert!(eval(&o, &w, &local).cred_ok(&cred("okT")), "a rank-1 key could not add a rank-1 key");
}

#[test]
fn a_passkeys_roaming_passkey_holds_its_freezes_until_the_phrase_settles_it() {
    let (w, local) = (world(), BTreeMap::new());
    // A thief with the Mac and its password signs with the Mac's Touch ID
    // key: it adds a roaming passkey of its own, which declares itself.
    let thief = vec![add("pkX", 2, None, "pkmac"), add("pkX", 2, None, "pkX")];
    let o = [mesh(), thief.clone()].concat();
    let e = eval(&o, &w, &local);
    assert!(e.cred_ok(&cred("pkX")), "a passkey could not add a passkey");
    assert_eq!(e.credential(&"pkX".to_string()).1, Some((2, None)));
    // The thief's roaming key freezes dvps; the owner's phone passkey freezes
    // the Mac. Routine work by either thief key stops; the two rank-2
    // freezes both hold.
    let o = [o, vec![freeze("dvps", "pkX"), freeze("mac", "pkphone")]].concat();
    let e = eval(&o, &w, &local);
    assert!(!e.device_ok("mac"), "the owner's rank-2 freeze of the Mac does not hold");
    assert!(!e.device_ok("dvps"), "the roaming key's freeze did not survive a rank-2 freeze of its adder's device");
    assert!(!e.cred_ok(&cred("pkX")) && !e.cred_ok(&cred("pkmac")), "a thief key still signs routine work");
    assert!(e.cred_ok(&cred("pkphone")), "the owner's passkey stopped counting");
    // The phrase settles it: freezing the Mac with the phrase ends every
    // freeze the Mac's key, and every key it added, signed.
    let o = [o, vec![freeze("mac", "phrase")]].concat();
    let e = eval(&o, &w, &local);
    assert!(e.device_ok("dvps"), "the phrase's freeze of the Mac did not end the roaming key's freeze");
    assert!(!e.cred_ok(&cred("pkX")));
    // So does the phrase's removal of the Mac's key.
    let removal = Object::CredRm { cred: "pkmac".into(), keep: Default::default(), signer: cred("phrase") };
    let o = [mesh(), thief, vec![freeze("dvps", "pkX"), removal]].concat();
    let e = eval(&o, &w, &local);
    assert!(e.device_ok("dvps") && !e.cred_ok(&cred("pkX")), "the phrase's removal of the adder did not end the roaming key");
}
