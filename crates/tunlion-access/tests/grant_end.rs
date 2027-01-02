//! A grant is dead AT its end second (`now >= until` refuses), the convention
//! certificates use. This pins what the deleted capability store's
//! `grant_is_inactive_at_its_expiry_instant` pinned, now for the engine.

use std::collections::BTreeMap;

use tunlion_access::{Ask, Engine, Grant, GrantVerb, Grantee, Local, Object, Reason, Revoked, Service, Signer, Target, Verb, World, FOREVER};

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
        names: Default::default(),
        group_names: Default::default(),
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

/// A forward to a loopback port nothing published rides the subject's shell
/// grant. Once that grant reached its own end the refusal is that end (the
/// same reason a shell gets, and `ended_at` names when), never "not shared",
/// which tells the person there never was any reach. Revoked, it is not an
/// end: the port reads as not shared again.
#[test]
fn a_loopback_forward_whose_shell_grant_ended_is_refused_as_that_end() {
    let until = 1_000;
    let shell = Grant { accounts: None,
        intro: None,
        from: Grantee::Device("pop".into()),
        verb: GrantVerb::Use(Verb::Shell),
        target: Target::Device("dvps".into()),
        until,
        signer: cred("phrase"),
    };
    let base = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "dvps".into(), until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "pop".into(), until: FOREVER, signer: cred("phrase") },
        Object::Grant(shell.clone()),
    ];
    let local: BTreeMap<String, Local> =
        ["dvps", "pop"].iter().map(|d| (d.to_string(), Local::default())).collect();
    let world = World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        names: Default::default(),
        group_names: Default::default(),
        listening: Default::default(),
        interfaces: Default::default(),
        overlays: Vec::new(),
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
        window: 24,
    };
    let lo = Ask::Connect(Service::Loopback(9171));
    let before = Engine::new(&base, &local, &world, until - 1);
    assert!(before.decide("dvps", "pop", &lo).0, "the shell grant reaches the port before its end");
    let after = Engine::new(&base, &local, &world, until + 1);
    let shell_said = after.decide("dvps", "pop", &Ask::Use(Verb::Shell)).1;
    assert_eq!(after.decide("dvps", "pop", &lo), (false, shell_said), "the forward is refused as the shell is");
    assert_ne!(shell_said, Reason::Expose);
    assert_eq!(after.ended_at("dvps", "pop", &lo), Some(until), "the refusal names when the shell grant ended");
    let mut revoked = base.clone();
    revoked.push(Object::Revoke { of: Revoked::Grant(shell.clone()), signer: cred("phrase") });
    let rev = Engine::new(&revoked, &local, &world, until + 1);
    assert_eq!(rev.decide("dvps", "pop", &lo), (false, Reason::Expose), "a revoked grant is not an end");
    assert_eq!(rev.ended_at("dvps", "pop", &lo), None);
    assert!(!rev.ended_by_revoke("dvps", "pop", &lo), "its own end had passed: the revoke ended nothing live");
    // "End now" on a live grant: the refusal says the owner ended it (agent
    // demo 2027-01-01: it said "shell not granted", as if there never was one).
    let live = Engine::new(&revoked, &local, &world, until - 1);
    assert!(!live.decide("dvps", "pop", &Ask::Use(Verb::Shell)).0);
    assert!(live.ended_by_revoke("dvps", "pop", &Ask::Use(Verb::Shell)), "a live grant its owner ended");
    assert!(!before.ended_by_revoke("dvps", "pop", &Ask::Use(Verb::Shell)), "an allow ended nothing");
}
