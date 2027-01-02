//! Auth-key membership (KEYJOIN), checked the way `proofs/access_model.py`
//! checks it: `authkey_check` enumerates every subset of a set of redemptions
//! (forged proofs, recorders that are key-joined, unenrolled or cut, times
//! around expiry, use counts settled by recorder time), plus the model's fixed
//! cases for ephemeral departures and for what a key-joined device may reach.
//! The sampled vectors do not pin these rules on their own: dropping the
//! recorder check or the use count leaves every vector row unchanged.

use std::collections::{BTreeMap, BTreeSet};

use tunlion_access::{
    Ask, Engine, Freeze, Grant, GrantVerb, Grantee, Interfaces, Local, Object, Ports, Reason, Revoked, Service, Signer,
    Target, Verb, World, FOREVER,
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
    objs.push(Object::Grant(Grant { accounts: None,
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
        names: Default::default(),
        group_names: Default::default(),
        listening: [("pop".to_string(), Ports::Only([8096, 22, 9000].into_iter().collect::<BTreeSet<u16>>()))]
            .into_iter()
            .collect(),
        interfaces: [("pop".to_string(), Interfaces { addrs: vec!["100.64.0.2".parse().unwrap()], subnets: vec![] })]
            .into_iter()
            .collect(),
        overlays: vec!["100.64.0.0/10".parse().unwrap()],
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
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
        own: false,
        name: None,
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
                let admitted = e.key_until(d).is_some();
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
fn a_key_joined_device_is_in_its_groups_and_the_default_files_grant() {
    let (mut objs, local) = genesis();
    let w = world();
    objs.push(authkey("k2", None, FOREVER, false));
    objs.push(redeem("k2", &("ci1", 1, 1, true, "dvps")));
    objs.push(Object::Grant(Grant { accounts: None,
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
    assert!(!e.owner_enrolled("ci1"));
    assert_eq!(e.groups("ci1").into_iter().collect::<Vec<_>>(), vec!["ci".to_string()]);
    // Granted service: allowed. A listening port it was not granted: refused,
    // where an owner-enrolled device reaches it like a LAN: key-joined peers
    // stay explicit-only for ports.
    assert!(e.decide("pop", "ci1", &Ask::Connect(Service::Named("web".into()))).0);
    assert!(!e.decide("pop", "ci1", &Ask::Connect(Service::Port(8096))).0);
    assert!(e.decide("pop", "dvps", &Ask::Connect(Service::Port(8096))).0);
    // The owner's default files grant (Grantee::All) covers it like an
    // owner-enrolled device.
    assert_eq!(e.decide("pop", "ci1", &Ask::Use(Verb::Files)), (true, Reason::Grant));
    assert_eq!(e.decide("pop", "dvps", &Ask::Use(Verb::Files)), (true, Reason::Grant));
    // An explicit never switch and a revoked default grant still refuse it.
    let mut never = objs.clone();
    never.push(Object::Never { who: Grantee::All, verb: Verb::Files, on: Target::Device("pop".into()), signer: cred("phrase") });
    assert_eq!(
        Engine::new(&never, &local, &w, 5).decide("pop", "ci1", &Ask::Use(Verb::Files)),
        (false, Reason::Never),
        "an explicit never still refuses the key-joined member"
    );
    let files = objs
        .iter()
        .find_map(|o| match o {
            Object::Grant(g) if g.from == Grantee::All && g.verb == GrantVerb::Use(Verb::Files) => Some(g.clone()),
            _ => None,
        })
        .expect("genesis holds the default files grant");
    let mut revoked = objs.clone();
    revoked.push(Object::Revoke { of: Revoked::Grant(files), signer: cred("phrase") });
    assert_eq!(
        Engine::new(&revoked, &local, &w, 5).decide("pop", "ci1", &Ask::Use(Verb::Files)),
        (false, Reason::NoGrant),
        "a revoked default files grant no longer covers the key-joined member"
    );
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
        Engine::new(&o, &base, &w, 8).key_until("x1")
    };

    // Heard at 7, after the departure at 5: the membership continues (its
    // upper bound is the recorder's enrolment, not a fixed number, so assert
    // the property the rule exists for: still a member after the departure).
    assert!(
        heard_at(7).is_some_and(|until| until > 8),
        "a contradicted departure must not end the membership"
    );
    // Heard at 4, before it: the departure stands, but only once this device
    // has itself gone the window (3) without hearing it: at 7.
    assert_eq!(heard_at(4), Some(7), "a genuine departure ends the membership after this device's own window");
    // Never heard: the departure stands at its own time.
    assert_eq!(heard_at(0), Some(5), "with no hearing since, the departure stands");
}

/// FIRST-SIGHT: use counts are settled in the order this device first held
/// the redemptions, so a redemption held later (even one a member's clock
/// dates earlier) never displaces a device already admitted here.
#[test]
fn a_redemption_held_later_never_displaces_an_admitted_device() {
    let (mut o, local) = genesis();
    o.push(authkey("k1", Some(1), FOREVER, false));
    o.push(redeem("k1", &("ci1", 1, 5, true, "dvps")));
    o.push(redeem("k1", &("x1", 2, 3, true, "pop")));
    let admitted = |w: &World| {
        let e = Engine::new(&o, &local, w, 6);
        ["ci1", "x1"].into_iter().filter(|d| e.key_until(d).is_some()).collect::<Vec<_>>()
    };
    let sight = |pairs: &[(&str, i64)]| World {
        first_sight: pairs.iter().map(|(d, t)| (("k1".to_string(), d.to_string()), *t)).collect(),
        ..world()
    };
    assert_eq!(admitted(&sight(&[("ci1", 1), ("x1", 2)])), vec!["ci1"], "held first, admitted first");
    assert_eq!(admitted(&world()), vec!["x1"], "no sights kept: recorder time decides");
    assert_eq!(admitted(&sight(&[("ci1", 4), ("x1", 4)])), vec!["x1"], "seen together: recorder time decides");
    assert_eq!(admitted(&sight(&[("ci1", 4)])), vec!["ci1"], "a missing sight reads as latest and displaces nobody");
}

fn lease() -> (Vec<Object>, BTreeMap<String, Local>) {
    let (mut objs, local) = genesis();
    objs.push(authkey("k1", None, FOREVER, true));
    objs.push(redeem("k1", &("ci1", 1, 2, true, "dvps")));
    (objs, local)
}

/// The adversary's departure records about ci1, signed by one enrolled member:
/// dated in the past, far in the future, and one for every second around now.
fn member_lefts(now: i64) -> Vec<Object> {
    let mut v = vec![
        Object::Left { device: "ci1".into(), at: 2, signer: "mac".into() },
        Object::Left { device: "ci1".into(), at: FOREVER - 1, signer: "mac".into() },
    ];
    v.extend((now - 2..now + 3).map(|at| Object::Left { device: "ci1".into(), at, signer: "mac".into() }));
    v
}

/// NO-SELF-EVICT: no member's departure record ends a device's membership in
/// its own view; its own departure, an owner freeze and the key's revocation
/// still do.
#[test]
fn a_member_s_departure_record_never_ends_a_device_in_its_own_view() {
    let (mut o, local) = lease();
    o.extend(member_lefts(40));
    let me = World { me: Some("ci1".into()), ..world() };
    assert!(Engine::new(&o, &local, &me, 40).member_until("ci1") > 40, "self-evicted by a member's record");
    // The fleet-wide view (no `me`) still honours the record.
    assert!(Engine::new(&o, &local, &world(), 40).member_until("ci1") <= 40);

    let mut gone = local.clone();
    gone.get_mut("ci1").unwrap().left = Some(30);
    assert!(Engine::new(&o, &gone, &me, 40).member_until("ci1") <= 40, "its own departure ends it");
    let mut frozen = o.clone();
    frozen.push(Object::Freeze(Freeze { device: "ci1".into(), signer: cred("phrase") }));
    assert!(Engine::new(&frozen, &local, &me, 40).member_until("ci1") <= 40, "an owner freeze ends it");
    let mut revoked = o.clone();
    revoked.push(Object::KeyRevoke { key_id: "k1".into(), at: 1, signer: cred("phrase") });
    assert!(Engine::new(&revoked, &local, &me, 40).member_until("ci1") <= 40, "the key's revocation ends it");
}

/// LIVE-LINK and SINGLE-MEMBER: a judge that heard the device this second, or
/// within the window, keeps it whatever one member signs; one silent for the
/// window honours the record.
#[test]
fn a_judge_that_heard_the_device_within_its_window_keeps_it() {
    let (mut o, local) = lease();
    o.extend(member_lefts(40));
    for heard in 38..=40 {
        let w = World { seen: [("ci1".to_string(), heard)].into_iter().collect(), me: Some("pop".into()), ..world() };
        assert!(
            Engine::new(&o, &local, &w, 40).member_until("ci1") > 40,
            "a judge that heard ci1 at {heard} lapsed it at 40"
        );
    }
    let w = World { seen: [("ci1".to_string(), 36)].into_iter().collect(), me: Some("pop".into()), ..world() };
    assert!(Engine::new(&o, &local, &w, 40).member_until("ci1") <= 40, "a judge silent for the window keeps it");
}

/// NO-COLLATERAL: two runners admitted by one ephemeral key, with standing
/// owner grants to and from the key's group. Departure records about x1, in
/// any combination and in every view, change nothing about ci1: neither its
/// membership nor any decision about it that does not also name x1.
#[test]
fn a_departure_record_about_one_device_changes_nothing_about_another() {
    let (mut base, local) = genesis();
    base.push(authkey("k1", None, FOREVER, true));
    base.push(redeem("k1", &("ci1", 1, 2, true, "dvps")));
    base.push(redeem("k1", &("x1", 2, 2, true, "dvps")));
    base.push(Object::Grant(Grant { accounts: None,
        intro: None,
        from: Grantee::Device("mac".into()),
        verb: GrantVerb::Use(Verb::Shell),
        target: Target::Group("ci".into()),
        until: FOREVER,
        signer: cred("pk1"),
    }));
    base.push(Object::Grant(Grant { accounts: None,
        intro: None,
        from: Grantee::Group("ci".into()),
        verb: GrantVerb::Use(Verb::Files),
        target: Target::Device("pop".into()),
        until: FOREVER,
        signer: cred("pk1"),
    }));
    let now = 10;
    let lefts = [
        Object::Left { device: "x1".into(), at: 3, signer: "mac".into() },
        Object::Left { device: "x1".into(), at: now, signer: "dvps".into() },
        Object::Left { device: "x1".into(), at: now + 5, signer: "mac".into() },
        Object::Left { device: "x1".into(), at: 2, signer: "dvps".into() },
    ];
    let views = [
        world(),
        World { me: Some("ci1".into()), ..world() },
        World { me: Some("x1".into()), ..world() },
        World { me: Some("pop".into()), seen: [("ci1".to_string(), now)].into_iter().collect(), ..world() },
        World { me: Some("pop".into()), ..world() },
    ];
    let asks: Vec<(&str, &str, Ask)> = vec![
        ("ci1", "mac", Ask::Use(Verb::Shell)),
        ("ci1", "pop", Ask::Use(Verb::Shell)),
        ("ci1", "dvps", Ask::Use(Verb::Files)),
        ("pop", "ci1", Ask::Use(Verb::Files)),
        ("dvps", "ci1", Ask::Use(Verb::Shell)),
        ("mac", "ci1", Ask::Use(Verb::Folders)),
    ];
    let snapshot = |objs: &[Object], w: &World| {
        let e = Engine::new(objs, &local, w, now);
        let decisions: Vec<_> = asks.iter().map(|(t, s, a)| e.decide(t, s, a)).collect();
        (e.member_until("ci1"), e.key_until("ci1"), e.groups("ci1"), decisions)
    };
    for w in &views {
        let want = snapshot(&base, w);
        assert!(want.0 > now, "ci1 is a member in every view without the records");
        assert!(want.3[0].0, "the owner's group grant opens a shell on ci1");
        for mask in 1u32..(1 << lefts.len()) {
            let mut o = base.clone();
            o.extend(lefts.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, l)| l.clone()));
            assert_eq!(snapshot(&o, w), want, "records about x1 (mask {mask:b}) changed a decision about ci1");
        }
    }
    // The control: the records do end x1 in the fleet view.
    let mut o = base.clone();
    o.extend(lefts.iter().cloned());
    assert!(Engine::new(&o, &local, &world(), now).member_until("x1") <= now);
}

// ---- OWNEDKEY and WITNESS, as `proofs/access_model.py::ownedkey_check` ----

fn ownedkey(id: &str, name: &str) -> Object {
    // The one join key with its own knob set: one use, no group, a name.
    Object::AuthKey {
        key_id: id.into(),
        groups: vec![],
        uses: Some(1),
        expires: 10,
        ephemeral: false,
        public: format!("pub-{id}"),
        own: true,
        name: Some(name.into()),
        signer: cred("pk1"),
    }
}

/// The model's `ownedkey_check`: every subset of redemptions (one key's, a
/// second device's, a forged proof, a self-recorded one, one after expiry, one
/// for a second key witnessed by a key-admitted device), each revocation time,
/// each cut device, with and without an owner Enrol of x1. The expectation is
/// restated here independently of the engine.
#[test]
fn an_owned_key_admits_exactly_one_device_under_the_signed_name() {
    let (objs, local) = genesis();
    let w = world();
    let recs: [(&str, Rec); 6] = [
        ("o1", ("x1", 3, 2, true, "pop")),
        ("o1", ("ci1", 4, 3, true, "dvps")),
        ("o1", ("ci1", 5, 3, false, "dvps")),
        ("o1", ("ci1", 6, 3, true, "ci1")),
        ("o1", ("ci1", 7, 11, true, "pop")),
        ("o2", ("ci1", 8, 4, true, "x1")),
    ];
    let mut cases = 0;
    for mask in 0u32..(1 << recs.len()) {
        let subset: Vec<&(&str, Rec)> = recs.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, r)| r).collect();
        for revoke_at in [None, Some(1i64), Some(3)] {
            for freeze in [None, Some("pop"), Some("x1")] {
                for enrol_x1 in [false, true] {
                    cases += 1;
                    let mut o = objs.clone();
                    o.push(ownedkey("o1", "build-2"));
                    o.push(ownedkey("o2", "build-3"));
                    o.extend(subset.iter().map(|(k, r)| redeem(k, r)));
                    if let Some(at) = revoke_at {
                        o.push(Object::KeyRevoke { key_id: "o1".into(), at, signer: cred("pk1") });
                    }
                    if let Some(f) = freeze {
                        o.push(Object::Freeze(Freeze { device: f.into(), signer: cred("pk1") }));
                    }
                    if enrol_x1 {
                        o.push(Object::Enrol { device: "x1".into(), until: FOREVER, signer: cred("pk1") });
                    }
                    let e = Engine::new(&o, &local, &w, 5);
                    let witness = |r: &str| freeze != Some(r) && (r == "pop" || r == "dvps" || (r == "x1" && enrol_x1));
                    let mut expect: BTreeMap<String, String> = BTreeMap::new();
                    for (kid, name, rev) in [("o1", "build-2", revoke_at), ("o2", "build-3", None)] {
                        let first = subset
                            .iter()
                            .filter(|(k, r)| *k == kid && r.3 && r.2 < 10 && rev.is_none_or(|v| r.2 < v) && witness(r.4))
                            .map(|(_, r)| (r.2, r.0))
                            .min();
                        if let Some((_, d)) = first {
                            if freeze != Some(d) {
                                expect.insert(d.to_string(), name.to_string());
                            }
                        }
                    }
                    let got: BTreeMap<String, String> = ["mac", "pop", "dvps", "phone", "x1", "ci1"]
                        .iter()
                        .filter_map(|d| e.owned_name(d).map(|n| (d.to_string(), n.clone())))
                        .collect();
                    assert_eq!(got, expect, "case {mask} revoke={revoke_at:?} freeze={freeze:?} enrol_x1={enrol_x1}");
                    for d in got.keys() {
                        assert!(e.owner_enrolled(d) && e.in_mesh(d) && e.everyone(d), "{d} is not an owner device");
                    }
                    assert!(freeze.is_none_or(|f| !got.contains_key(f)), "a cut device was admitted");
                }
            }
        }
    }
    assert_eq!(cases, 64 * 3 * 3 * 2);
}

/// `expose --peer mine` signs the own-mesh grantee. It selects exactly the
/// devices chosen as the owner's own (an owner `Enrol`, or an owned key's
/// admission), whichever way they joined, and never a device a key let in
/// without that choice (a temporary member). `Grantee::All` is wider: it also
/// covers the temporary member, so it is not what `mine` means.
#[test]
fn the_own_mesh_grantee_is_the_devices_chosen_as_own_whatever_the_join_method() {
    let (mut objs, local) = genesis();
    let w = world();
    // ci1: let in by a group key, not chosen as own. x1: own, through an
    // owned key (no code, no pairing).
    objs.push(authkey("k2", None, FOREVER, false));
    objs.push(redeem("k2", &("ci1", 1, 1, true, "dvps")));
    objs.push(ownedkey("o1", "build-2"));
    objs.push(redeem("o1", &("x1", 2, 2, true, "pop")));
    objs.push(Object::Publish { device: "pop".into(), service: "port-9000".into(), port: 9000, signer: Signer::device("pop") });
    let share = |who: Grantee| {
        let mut o = objs.clone();
        o.push(Object::Grant(Grant {
            accounts: None,
            intro: None,
            from: who,
            verb: GrantVerb::Connect,
            target: Target::Service("pop".into(), "port-9000".into()),
            until: FOREVER,
            signer: Signer::device("pop"),
        }));
        o
    };
    let ask = Ask::Connect(Service::Named("port-9000".into()));
    let mine = share(Grantee::Mesh("M".into()));
    let e = Engine::new(&mine, &local, &w, 5);
    assert!(e.in_mesh("ci1") && !e.owner_enrolled("ci1"), "ci1 is a member the owner did not choose as own");
    for own in ["dvps", "mac", "x1"] {
        assert!(e.decide("pop", own, &ask).0, "{own} is one of the owner's own devices: mine covers it");
    }
    assert!(!e.decide("pop", "ci1", &ask).0, "a temporary member is never mine");
    let all = share(Grantee::All);
    assert!(Engine::new(&all, &local, &w, 5).decide("pop", "ci1", &ask).0, "everyone covers the temporary member: mine is not everyone");
}

/// GUARD (owner, 2027-01-02: "one join key, with different knobs"): a device
/// a join key admits is of the class the key's knob says, own or temporary,
/// whatever else the key carries (uses, groups, ephemeral), and the own mesh
/// (`mine`) selects it exactly when it is own. The class is never read from
/// the credential's kind: the engine knows one key type (the source guard
/// `one_join_key_guard` holds that).
#[test]
fn the_class_of_a_key_joined_device_is_the_keys_knob_never_its_kind() {
    let w = world();
    for own in [false, true] {
        for uses in [Some(1), None] {
            for groups in [vec![], vec!["ci".to_string()]] {
                for ephemeral in [false, true] {
                    if own && ephemeral {
                        continue; // refused when the key is made: an own device does not end on `down`
                    }
                    let (mut objs, local) = genesis();
                    objs.push(Object::AuthKey {
                        key_id: "k".into(),
                        groups: groups.clone(),
                        uses,
                        expires: FOREVER,
                        ephemeral,
                        public: "pub-k".into(),
                        own,
                        name: None,
                        signer: cred("pk1"),
                    });
                    objs.push(redeem("k", &("ci1", 1, 1, true, "dvps")));
                    let e = Engine::new(&objs, &local, &w, 5);
                    let case = format!("own={own} uses={uses:?} groups={groups:?} ephemeral={ephemeral}");
                    assert!(e.in_mesh("ci1"), "{case}: admitted");
                    assert_eq!(e.owner_enrolled("ci1"), own, "{case}: the class is the knob");
                    assert_eq!(e.members(tunlion_access::Selector::Mesh("M")).contains("ci1"), own, "{case}: mine is the own devices");
                    assert_eq!(e.groups("ci1").into_iter().collect::<Vec<_>>(), groups, "{case}: a group is an optional extra");
                    // A file send is allowed by default, as for any device.
                    assert!(e.decide("pop", "ci1", &Ask::Use(Verb::Files)).0, "{case}: files by default");
                }
            }
        }
    }
}
