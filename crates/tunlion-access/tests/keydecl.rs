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
