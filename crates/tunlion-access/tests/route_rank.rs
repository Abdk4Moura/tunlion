//! Which owner signature stands behind a route grant (`Engine::route_prefix_rank`).
//!
//! A device installs a route to a prefix only on an OWNER-signed grant: a
//! prefix is a claim about what the router can reach, and unlike an overlay
//! address it is not provable from the router's key, so the router's own
//! device signature over "phone may route through me" proves nothing to the
//! phone. The rank is what the receiver needs to refuse an exit route signed
//! below rank 2.

use std::collections::BTreeMap;

use tunlion_access::{Engine, Grant, GrantVerb, Grantee, Local, Object, Prefix, Revoked, Signer, Target, World, FOREVER};

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn world() -> World {
    World {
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
    }
}

/// The phrase (rank 3), a passkey (rank 2) and an owner-device key (rank 1)
/// held on the mac; studio is the router, phone the device that routes.
fn base() -> Vec<Object> {
    vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::CredAdd { cred: "passkey".into(), rank: 2, held_on: None, signer: cred("phrase") },
        Object::CredAdd { cred: "okmac".into(), rank: 1, held_on: Some("mac".into()), signer: cred("phrase") },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "mac".into(), until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "studio".into(), until: FOREVER, signer: cred("phrase") },
        Object::Enrol { device: "phone".into(), until: FOREVER, signer: cred("phrase") },
    ]
}

fn route(prefix: &str, signer: Signer) -> Grant {
    Grant {
        accounts: None,
        intro: None,
        from: Grantee::Device("phone".into()),
        verb: GrantVerb::Route(prefix.parse().unwrap()),
        target: Target::Device("studio".into()),
        until: FOREVER,
        signer,
    }
}

fn rank(objs: &[Object], prefix: &str) -> (u8, bool) {
    let local: BTreeMap<String, Local> = ["mac", "studio", "phone"].iter().map(|d| (d.to_string(), Local::default())).collect();
    let w = world();
    let e = Engine::new(objs, &local, &w, 100);
    let p: Prefix = prefix.parse().unwrap();
    (e.route_prefix_rank("studio", "phone", p), e.route_prefix_allowed("studio", "phone", p))
}

fn with(grants: &[Grant]) -> Vec<Object> {
    let mut o = base();
    o.extend(grants.iter().cloned().map(Object::Grant));
    o
}

#[test]
fn the_rank_is_the_owner_signers() {
    for (signer, want) in [("phrase", 3), ("passkey", 2), ("okmac", 1)] {
        let (r, allowed) = rank(&with(&[route("192.168.1.0/24", cred(signer))]), "192.168.1.0/24");
        assert_eq!(r, want, "signed by {signer}");
        assert!(allowed, "an owner-signed grant is also a route grant");
    }
}

/// The router's own device key may consent to forwarding (its filter honours
/// it), but it is no proof to the device that installs the route.
#[test]
fn a_grant_the_router_signed_itself_proves_nothing_to_the_receiver() {
    let objs = with(&[route("192.168.1.0/24", Signer::device("studio"))]);
    let (r, allowed) = rank(&objs, "192.168.1.0/24");
    assert!(allowed, "the router's filter counts its own consent");
    assert_eq!(r, 0, "but the receiver installs nothing on it");
}

#[test]
fn no_grant_no_rank() {
    assert_eq!(rank(&base(), "192.168.1.0/24"), (0, false));
}

#[test]
fn a_grant_covers_its_prefix_and_what_is_inside_it_only() {
    let objs = with(&[route("192.168.1.0/24", cred("okmac"))]);
    assert_eq!(rank(&objs, "192.168.1.128/25").0, 1, "inside");
    assert_eq!(rank(&objs, "192.168.0.0/16").0, 0, "wider than the grant");
    assert_eq!(rank(&objs, "192.168.2.0/24").0, 0, "beside it");
    assert_eq!(rank(&objs, "0.0.0.0/0").0, 0, "an exit is never inside a LAN grant");
}

#[test]
fn the_highest_live_signer_counts() {
    let objs = with(&[route("0.0.0.0/0", cred("okmac")), route("0.0.0.0/0", cred("passkey"))]);
    assert_eq!(rank(&objs, "0.0.0.0/0").0, 2);
}

#[test]
fn a_revoked_grant_has_no_rank() {
    let g = route("192.168.1.0/24", cred("passkey"));
    let mut objs = with(&[g.clone()]);
    objs.push(Object::Revoke { of: Revoked::Grant(g), signer: cred("phrase") });
    assert_eq!(rank(&objs, "192.168.1.0/24").0, 0);
}

/// A removed credential signs nothing that counts any more.
#[test]
fn a_removed_signer_has_no_rank() {
    let mut objs = with(&[route("192.168.1.0/24", cred("okmac"))]);
    objs.push(Object::CredRm { cred: "okmac".into(), keep: Default::default(), signer: cred("phrase") });
    assert_eq!(rank(&objs, "192.168.1.0/24").0, 0);
}

/// What the router serves: every prefix a live owner grant names it the
/// router for, whoever the grantee. Its own device signature, a revoked or
/// ended grant and a grant on another router name nothing.
#[test]
fn the_router_serves_what_owner_grants_name_it_for() {
    let served = |objs: &[Object], on: &str| -> Vec<String> {
        let local: BTreeMap<String, Local> = ["mac", "studio", "phone"].iter().map(|d| (d.to_string(), Local::default())).collect();
        let w = world();
        Engine::new(objs, &local, &w, 100).route_prefixes_on(on).iter().map(|p| p.to_string()).collect()
    };
    let lan = route("192.168.1.0/24", cred("okmac"));
    let exit = route("0.0.0.0/0", cred("passkey"));
    let mut mine = route("10.9.0.0/16", Signer::Device("studio".into()));
    mine.from = Grantee::All;
    let mut ended = route("10.1.0.0/16", cred("phrase"));
    ended.until = 50;
    let mut elsewhere = route("10.2.0.0/16", cred("phrase"));
    elsewhere.target = Target::Device("mac".into());
    let objs = with(&[lan.clone(), exit, mine, ended, elsewhere]);
    assert_eq!(served(&objs, "studio"), vec!["192.168.1.0/24", "0.0.0.0/0"]);
    assert_eq!(served(&objs, "mac"), vec!["10.2.0.0/16"]);
    assert!(served(&objs, "phone").is_empty());
    let mut revoked = objs.clone();
    revoked.push(Object::Revoke { of: Revoked::Grant(lan), signer: cred("phrase") });
    assert_eq!(served(&revoked, "studio"), vec!["0.0.0.0/0"], "a revoke stops serving");
}
