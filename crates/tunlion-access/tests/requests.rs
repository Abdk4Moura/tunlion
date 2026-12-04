//! Request rules the vectors do not sample: the hourly rate limit, the asker's
//! side (`ask_refusal`), and expiry by verb.

use std::collections::{BTreeMap, BTreeSet};

use tunlion_access::requests::AskRefusal;
use tunlion_access::*;

const HOUR: Time = 3600;

fn world() -> World {
    World {
        own_mesh: "M".into(),
        owner_devices: BTreeSet::new(),
        held_on: BTreeMap::new(),
        device_groups: BTreeSet::new(),
        listening: BTreeMap::new(),
        interfaces: BTreeMap::new(),
        overlays: vec![],
        window: 24 * HOUR,
        hour: HOUR,
    }
}

fn base() -> Vec<Object> {
    let pk = Signer::credential("pk");
    vec![
        Object::Genesis { cred: "pk".into(), rank: 2, phrase: false },
        Object::Mesh { until: FOREVER, signer: pk.clone() },
        Object::Enrol { device: "pop".into(), until: FOREVER, signer: pk.clone() },
        Object::Enrol { device: "mac".into(), until: FOREVER, signer: pk },
    ]
}

fn req(id: &str, verb: Verb, at: Time) -> Object {
    Object::Request {
        id: id.into(),
        from: "mac".into(),
        verb: GrantVerb::Use(verb),
        target: Target::Device("pop".into()),
        until: at + 10 * HOUR,
        at,
        signer: Signer::device("mac"),
    }
}

#[test]
fn more_than_five_an_hour_are_not_shown_and_the_asker_is_told() {
    let local = BTreeMap::new();
    let w = world();
    let mut objs = base();
    // six requests in one hour over three things: a re-ask replaces the open
    // one for the same thing, and the sixth is over the limit
    let verbs = [Verb::Files, Verb::Folders, Verb::Shell];
    for i in 0..6 {
        objs.push(req(&format!("r{i}"), verbs[i % 3], 1000 + i as Time));
    }
    let e = Engine::new(&objs, &local, &w, 1010);
    assert_eq!(e.open_requests("pop"), vec!["r3".to_string(), "r4".to_string()]);
    assert_eq!(
        e.ask_refusal("pop", "mac", &GrantVerb::Use(Verb::Files), &Target::Device("pop".into())),
        Some(AskRefusal::RateLimited)
    );
    // an hour later the asker may ask again
    let later = Engine::new(&objs, &local, &w, 1006 + HOUR);
    assert_eq!(later.ask_refusal("pop", "mac", &GrantVerb::Use(Verb::Files), &Target::Device("pop".into())), None);
}

#[test]
fn shell_requests_expire_after_an_hour_others_after_a_day() {
    let local = BTreeMap::new();
    let w = world();
    let mut objs = base();
    objs.push(req("s", Verb::Shell, 0));
    objs.push(req("f", Verb::Folders, 0));
    let e = Engine::new(&objs, &local, &w, HOUR - 1);
    assert_eq!(e.open_requests("pop"), vec!["f".to_string(), "s".to_string()]);
    let e = Engine::new(&objs, &local, &w, HOUR);
    assert_eq!(e.open_requests("pop"), vec!["f".to_string()]);
    let e = Engine::new(&objs, &local, &w, 24 * HOUR);
    assert!(e.open_requests("pop").is_empty());
}

#[test]
fn the_asker_is_told_why_before_it_asks() {
    let local = BTreeMap::new();
    let w = world();
    let mut objs = base();
    let e = Engine::new(&objs, &local, &w, 10);
    let shell = GrantVerb::Use(Verb::Shell);
    let pop = Target::Device("pop".into());
    assert_eq!(e.ask_refusal("pop", "eve", &shell, &pop), Some(AskRefusal::NotIntroduced));
    assert_eq!(e.ask_refusal("pop", "mac", &shell, &Target::Group("servers".into())), Some(AskRefusal::Shape));
    assert_eq!(e.ask_refusal("pop", "mac", &shell, &pop), None);
    objs.push(Object::Grant(Grant {
        from: Grantee::All,
        verb: shell.clone(),
        target: Target::All,
        until: FOREVER,
        signer: Signer::credential("pk"),
    }));
    let e = Engine::new(&objs, &local, &w, 10);
    assert_eq!(e.ask_refusal("pop", "mac", &shell, &pop), Some(AskRefusal::AlreadyAllowed));
    objs.push(Object::Freeze(Freeze { device: "mac".into(), signer: Signer::credential("pk") }));
    let e = Engine::new(&objs, &local, &w, 10);
    assert_eq!(e.ask_refusal("pop", "mac", &shell, &pop), Some(AskRefusal::Frozen));
}
