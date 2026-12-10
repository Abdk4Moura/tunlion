//! Replays `proofs/request_route_vectors.json`, written by
//! `proofs/access_model.py --request-route-vectors`: for every row (8,064)
//! the engine's `requests::route` must give the model's route. The model's
//! cast (who owns each device, and each person's primary) is not in the
//! rows, so it is restated here from `REQ_PERSON` and `REQ_PRIMARY`; a row
//! whose `target_owner` disagrees with it fails the test, so the two cannot
//! drift apart silently.
//!
//! Every row runs: the replay is M2's proof (docs/requests-contract.md).

use serde_json::Value;
use tunlion_access::requests::{route, AtHand, CredKind, Refusal, Route, RouteQuery, TargetUi};
use tunlion_access::Verb;

/// A plain literal path, so CI's impact analysis (scripts/ci_impact.py) sees
/// the vectors file as an input of this crate.
const VECTORS: &str = include_str!("../../../proofs/request_route_vectors.json");

/// The model's `REQ_PERSON`.
fn owner_of(device: &str) -> &'static str {
    match device {
        "device_a" | "device_b" | "device_c" | "device_d" => "person_a",
        "device_e" | "device_f" => "person_b",
        "device_g" => "person_c",
        "guest" => "guest",
        "device_s" => "person_s",
        other => panic!("{other} is not in the model's cast"),
    }
}

/// The model's `REQ_PRIMARY`.
fn primary_of(person: &str) -> Option<&'static str> {
    match person {
        "person_a" => Some("device_a"),
        "person_b" => Some("device_e"),
        "person_c" => Some("device_g"),
        _ => None,
    }
}

fn verb(s: &str) -> Verb {
    match s {
        "files" => Verb::Files,
        "folders" => Verb::Folders,
        "shell" => Verb::Shell,
        other => panic!("unknown verb {other}"),
    }
}

fn ui(v: &Value) -> TargetUi {
    match v {
        Value::Bool(false) => TargetUi::Live,
        Value::Bool(true) => TargetUi::Headless,
        Value::Null => TargetUi::Unknown,
        other => panic!("headless is {other}"),
    }
}

fn want(v: &Value) -> Route {
    let w = v.as_array().expect("route is [word, device]");
    let (word, arg) = (w[0].as_str().unwrap(), w[1].as_str().unwrap().to_string());
    match word {
        "one_touch" => Route::OneTouch(arg),
        "target_person" => Route::TargetPerson(arg),
        "primary" => Route::Primary(arg),
        "refused" => {
            assert_eq!(arg, "lockdown");
            Route::Refused(Refusal::Lockdown)
        }
        other => panic!("unknown route {other}"),
    }
}

fn at_hand(v: &Value) -> Vec<AtHand> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let kind = match c[1].as_str().unwrap() {
                "primary" => CredKind::Primary,
                "passkey" => CredKind::Passkey,
                other => panic!("{other} is never at hand"),
            };
            AtHand { person: c[0].as_str().unwrap().to_string(), kind }
        })
        .collect()
}

#[test]
fn every_route_vector_row_routes_as_the_model() {
    let rows: Vec<Value> = serde_json::from_str(VECTORS).expect("parse proofs/request_route_vectors.json");
    assert_eq!(rows.len(), 8064, "the model's route grid");
    let mut seen = [0usize; 4];
    for (i, r) in rows.iter().enumerate() {
        let target = r["target"].as_str().unwrap();
        let owner = r["target_owner"].as_str().unwrap();
        assert_eq!(owner, owner_of(target), "row {i}: the cast here differs from the model's");
        let creds = at_hand(&r["at_hand"]);
        let q = RouteQuery {
            at_hand: &creds,
            asker: r["asker"].as_str().unwrap(),
            target,
            target_owner: owner,
            owner_primary: primary_of(owner),
            target_ui: ui(&r["headless"]),
            lockdown: r["lockdown"].as_bool().unwrap(),
            verb: verb(r["verb"].as_str().unwrap()),
        };
        let w = want(&r["route"]);
        assert_eq!(route(&q), w, "row {i}: {r}");
        seen[match w {
            Route::OneTouch(_) => 0,
            Route::TargetPerson(_) => 1,
            Route::Primary(_) => 2,
            Route::Refused(_) => 3,
        }] += 1;
    }
    assert!(seen.iter().all(|n| *n > 0), "every route appears: {seen:?}");
}

/// The model's `REQ_ROUTE_EXTRA`: an owner with no primary (the card stays
/// with the target's person, even under lockdown for files only), and a
/// passkey at hand on a device that is not its person's primary.
#[test]
fn the_routes_the_grid_does_not_cover() {
    let passkey = [AtHand { person: "person_a".into(), kind: CredKind::Passkey }];
    #[allow(clippy::too_many_arguments)]
    fn q<'a>(
        at_hand: &'a [AtHand],
        asker: &'a str,
        target: &'a str,
        target_owner: &'a str,
        owner_primary: Option<&'a str>,
        target_ui: TargetUi,
        lockdown: bool,
        verb: Verb,
    ) -> RouteQuery<'a> {
        RouteQuery { at_hand, asker, target, target_owner, owner_primary, target_ui, lockdown, verb }
    }
    assert_eq!(
        route(&q(&[], "device_a", "device_c", "person_d", None, TargetUi::Headless, false, Verb::Files)),
        Route::TargetPerson("device_c".into())
    );
    assert_eq!(
        route(&q(&[], "device_a", "device_c", "person_d", None, TargetUi::Headless, true, Verb::Shell)),
        Route::Refused(Refusal::Lockdown)
    );
    assert_eq!(
        route(&q(&passkey, "device_c", "device_e", "person_a", Some("device_a"), TargetUi::Headless, false, Verb::Files)),
        Route::OneTouch("device_c".into())
    );
}

/// REQ-SIGN, engine side: the one touch's order is the target owner's primary
/// key first, then its passkeys; a primary key held somewhere other than its
/// own primary is not at hand; and a route that is not one touch has no
/// signing order. The client drops a failed or cancelled credential from
/// `at_hand` and routes again.
#[test]
fn the_one_touch_signs_with_the_primary_key_first() {
    use tunlion_access::requests::one_touch_order;

    fn q<'a>(asker: &'a str, at_hand: &'a [AtHand]) -> RouteQuery<'a> {
        RouteQuery {
            at_hand,
            asker,
            target: "device_c",
            target_owner: "person_a",
            owner_primary: Some("device_a"),
            target_ui: TargetUi::Headless,
            lockdown: false,
            verb: Verb::Files,
        }
    }

    let primary = AtHand { person: "person_a".into(), kind: CredKind::Primary };
    let passkey = AtHand { person: "person_a".into(), kind: CredKind::Passkey };
    let other = AtHand { person: "person_b".into(), kind: CredKind::Passkey };
    let creds = [passkey.clone(), primary.clone(), other];
    assert_eq!(one_touch_order(&q("device_a", &creds)), vec![primary, passkey.clone()]);
    // The primary key is at hand only on its own primary; the passkey stays.
    assert_eq!(one_touch_order(&q("device_b", &creds)), vec![passkey]);
    // No credential of the target owner at hand: the card goes to a person.
    assert!(one_touch_order(&q("device_b", &[])).is_empty());
}
