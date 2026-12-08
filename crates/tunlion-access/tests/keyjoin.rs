//! Auth-key membership (KEYJOIN), checked the way `proofs/access_model.py`
//! checks it: `authkey_check` enumerates every subset of a set of redemptions
//! (forged proofs, recorders that are key-joined, unenrolled or cut, times
//! around expiry, use counts settled by recorder time), plus the model's fixed
//! cases for ephemeral departures and for what a key-joined device may reach.
//! The sampled vectors do not pin these rules on their own: dropping the
//! recorder check or the use count leaves every vector row unchanged.

use std::collections::{BTreeMap, BTreeSet};

use tunlion_access::{
    Ask, Engine, Freeze, Grant, GrantVerb, Grantee, Interfaces, Local, Object, Ports, Service, Signer, Target, Verb,
    World, FOREVER,
};

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

/// The model's `genesis("passkeys")`, as far as auth keys need it.
fn genesis() -> (Vec<Object>, BTreeMap<String, Local>) {
    let mut objs = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::CredAdd { cred: "pk1".into(), rank: 2, held_on: None, signer: cred("phrase") },
        Object::CredAdd { cred: "pk2".into(), rank: 2, held_on: None, signer: cred("phrase") },
        Object::CredAdd { cred: "pkmac".into(), rank: 2, held_on: Some("mac".into()), signer: cred("phrase") },
        Object::CredAdd { cred: "okphone".into(), rank: 1, held_on: Some("phone".into()), signer: cred("phrase") },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
    ];
    for d in ["mac", "pop", "dvps", "phone"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    objs.push(Object::Grant(Grant {
        intro: None,
        from: Grantee::All,
        verb: GrantVerb::Use(Verb::Files),
        target: Target::All,
        until: FOREVER,
        signer: cred("pk1"),
    }));
    let local = ["mac", "pop", "dvps", "phone", "x1", "ci1", "solo"]
        .iter()
        .map(|d| (d.to_string(), Local::default()))
        .collect();
    (objs, local)
}

fn world() -> World {
    World {
        own_mesh: "M".into(),
        device_groups: ["laptops", "servers", "ci"].iter().map(|s| s.to_string()).collect(),
        listening: [("pop".to_string(), Ports::Only([8096, 22, 9000].into_iter().collect::<BTreeSet<u16>>()))]
            .into_iter()
            .collect(),
        interfaces: [("pop".to_string(), Interfaces { addrs: vec!["100.64.0.2".parse().unwrap()], subnets: vec![] })]
            .into_iter()
            .collect(),
        overlays: vec!["100.64.0.0/10".parse().unwrap()],
        seen: Default::default(),
        window: 24,
    }
}

fn authkey(id: &str, uses: Option<u32>, expires: i64, ephemeral: bool) -> Object {
    Object::AuthKey {
        key_id: id.into(),
        groups: vec!["ci".into()],
        uses,
        expires,
        ephemeral,
        public: format!("pub-{id}"),
        signer: cred("pk1"),
    }
}

/// (device, nonce, at, proved with the key's secret, recorder)
type Rec = (&'static str, u64, i64, bool, &'static str);

fn redeem(key: &str, r: &Rec) -> Object {
    Object::Redeem {
        key_id: key.into(),
        device: r.0.into(),
        nonce: r.1,
        at: r.2,
        signed_by: r.3.then(|| format!("pub-{key}")),
        recorder: r.4.into(),
    }
}

#[test]
fn every_redemption_subset_admits_only_proved_recorded_timely_uses() {
    let (objs, local) = genesis();
    let w = world();
    let key = authkey("k1", Some(1), 10, false);
    let recs: [Rec; 5] = [
        ("ci1", 7, 3, true, "dvps"),
        ("x1", 3, 2, true, "pop"), // earlier: wins the one use
        ("x1", 4, 3, false, "dvps"), // forged
        ("ci1", 5, 3, true, "ci1"), // recorded by itself
        ("ci1", 6, 11, true, "pop"), // after expiry
    ];
    let mut cases = 0;
    let mut admitted_somewhere = 0;
    for mask in 0u32..(1 << recs.len()) {
        let subset: Vec<&Rec> = recs.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, r)| r).collect();
        for freeze_pop in [false, true] {
            cases += 1;
            let mut o = objs.clone();
            o.push(key.clone());
            o.extend(subset.iter().map(|r| redeem("k1", r)));
            if freeze_pop {
                o.push(Object::Freeze(Freeze { device: "pop".into(), signer: cred("pk1") }));
            }
            let e = Engine::new(&o, &local, &w, 5);
            let good: Vec<&&Rec> = subset
                .iter()
                .filter(|r| r.3 && r.2 < 10 && (r.4 == "pop" || r.4 == "dvps") && !(freeze_pop && r.4 == "pop"))
                .collect();
            for d in ["ci1", "x1"] {
                let admitted = e.key_join(d).is_some();
                let mine: Vec<i64> = good.iter().filter(|r| r.0 == d).map(|r| r.2).collect();
                if admitted {
                    admitted_somewhere += 1;
                    assert!(!mine.is_empty(), "case {cases}: {d} admitted without a proved, recorded, timely redemption");
                    let first = *mine.iter().min().unwrap();
                    assert!(
                        !good.iter().any(|r| r.2 < first && r.0 != d),
                        "case {cases}: {d} took a use another device claimed earlier"
                    );
                } else if let Some(first) = mine.iter().min() {
                    // Liveness: the earliest good redemption keeps its use.
                    assert!(
                        good.iter().any(|r| r.2 < *first && r.0 != d),
                        "case {cases}: {d} holds the earliest good redemption but was refused"
                    );
                }
            }
        }
    }
    assert_eq!(cases, 64);
    assert!(admitted_somewhere > 0, "the enumeration must reach admitting cases");
}

#[test]
fn an_ephemeral_membership_ends_when_a_member_records_the_departure() {
    let (objs, local) = genesis();
    let w = world();
    let key = authkey("k9", None, FOREVER, true);
    let red = redeem("k9", &("ci1", 1, 1, true, "dvps"));
    let mut left = objs.clone();
    left.extend([key.clone(), red.clone(), Object::Left { device: "ci1".into(), at: 3, signer: "dvps".into() }]);
    assert!(Engine::new(&left, &local, &w, 5).member_until("ci1") <= 5, "stayed a member after it left");
    let mut stay = objs.clone();
    stay.extend([key.clone(), red.clone()]);
    assert!(Engine::new(&stay, &local, &w, 5).member_until("ci1") > 5, "lost its enrolment without leaving");
    // A departure signed by a device that is not owner-enrolled counts for nothing.
    let mut by_outsider = objs.clone();
    by_outsider.extend([key, red, Object::Left { device: "ci1".into(), at: 3, signer: "x1".into() }]);
    assert!(Engine::new(&by_outsider, &local, &w, 5).member_until("ci1") > 5);
}

#[test]
fn a_key_joined_device_is_in_its_groups_only_and_reaches_only_what_they_are_granted() {
    let (mut objs, local) = genesis();
    let w = world();
    objs.push(authkey("k2", None, FOREVER, false));
    objs.push(redeem("k2", &("ci1", 1, 1, true, "dvps")));
    objs.push(Object::Grant(Grant {
        intro: None,
        from: Grantee::Group("ci".into()),
        verb: GrantVerb::Connect,
        target: Target::Service("pop".into(), "web".into()),
        until: FOREVER,
        signer: cred("pk1"),
    }));
    objs.push(Object::Publish { device: "pop".into(), service: "web".into(), port: 9000, signer: Signer::device("pop") });
    let e = Engine::new(&objs, &local, &w, 5);
    assert!(e.in_mesh("ci1"));
    assert!(!e.everyone("ci1"), "a key-joined device is never Everyone");
    assert!(!e.owner_enrolled("ci1"));
    assert_eq!(e.groups("ci1").into_iter().collect::<Vec<_>>(), vec!["ci".to_string()]);
    // Granted service: allowed. A listening port it was not granted: refused,
    // where an owner-enrolled device reaches it like a LAN.
    assert!(e.decide("pop", "ci1", &Ask::Connect(Service::Named("web".into()))).0);
    assert!(!e.decide("pop", "ci1", &Ask::Connect(Service::Port(8096))).0);
    assert!(e.decide("pop", "dvps", &Ask::Connect(Service::Port(8096))).0);
    // The Everyone files grant does not reach it.
    assert!(!e.decide("pop", "ci1", &Ask::Use(Verb::Files)).0);
    assert!(e.decide("pop", "dvps", &Ask::Use(Verb::Files)).0);
}

/// A departure record ends an ephemeral membership only when this device has
/// not heard the member after it was signed. A member that slept while this
/// device kept hearing the lease must not end the lease (the field defect that
/// ended a fleet's CI memberships in 2026-12-07).
#[test]
fn a_departure_this_device_contradicted_does_not_end_an_ephemeral_membership() {
    let (objs, base) = genesis();
    let w = world();
    let mut o = objs;
    o.push(authkey("k1", Some(1), 10, true));
    o.push(redeem("k1", &("x1", 3, 2, true, "pop")));
    o.push(Object::Left { device: "x1".into(), at: 5, signer: "pop".into() });

    let heard_at = |at: i64| {
        // The evidence lives in the world (what THIS device heard), not in the
        // peer's own Local: a departure is judged against our own hearing.
        let w = World { seen: [("x1".to_string(), at)].into_iter().collect(), ..w.clone() };
        Engine::new(&o, &base, &w, 8).key_join("x1").map(|(until, _)| until)
    };

    // Heard at 7, after the departure at 5: the membership continues (its
    // upper bound is the recorder's enrolment, not a fixed number, so assert
    // the property the rule exists for: still a member after the departure).
    assert!(
        heard_at(7).is_some_and(|until| until > 8),
        "a contradicted departure must not end the membership"
    );
    // Heard at 4, before it: the departure stands and ends the membership at 5.
    assert_eq!(heard_at(4), Some(5), "a genuine departure still ends the membership");
    // Never heard: the departure stands.
    assert_eq!(heard_at(0), Some(5), "with no hearing since, the departure stands");
}
