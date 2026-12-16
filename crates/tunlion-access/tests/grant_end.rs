//! A grant is dead AT its end second (`now >= until` refuses), the convention
//! certificates use. This pins what the deleted capability store's
//! `grant_is_inactive_at_its_expiry_instant` pinned, now for the engine.

use std::collections::BTreeMap;

use tunlion_access::{Ask, Engine, Grant, GrantVerb, Grantee, Local, Object, Signer, Target, Verb, World, FOREVER};

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn engine_at(now: i64, objs: &[Object], local: &BTreeMap<String, Local>, world: &World) -> bool {
    Engine::new(objs, local, world, now).decide("dvps", "pop", &Ask::Use(Verb::Files)).0
}

#[test]
fn a_grant_is_dead_at_its_end_second() {
    let until = 1_000;
    let objs = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "dvps".into(), until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "pop".into(), until: FOREVER, signer: cred("phrase") },
        Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device("pop".into()),
            verb: GrantVerb::Use(Verb::Files),
            target: Target::Device("dvps".into()),
            until,
            signer: cred("phrase"),
        }),
    ];
    let local: BTreeMap<String, Local> =
        ["dvps", "pop"].iter().map(|d| (d.to_string(), Local::default())).collect();
    let world = World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: Vec::new(),
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
        window: 24,
    };
    assert!(engine_at(until - 1, &objs, &local, &world), "the grant allows before its end");
    assert!(!engine_at(until, &objs, &local, &world), "a grant still allows AT its end second");
    assert!(!engine_at(until + 1, &objs, &local, &world), "a grant allows after its end");
}
