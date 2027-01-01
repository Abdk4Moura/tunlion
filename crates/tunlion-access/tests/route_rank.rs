//! Which owner signature stands behind a route grant (`Engine::route_prefix_rank`).
//!
//! A device installs a route to a prefix only on an OWNER-signed grant: a
//! prefix is a claim about what the router can reach, and unlike an overlay
//! address it is not provable from the router's key, so the router's own
//! device signature over "phone may route through me" proves nothing to the
//! phone. The rank is what the receiver needs to refuse an exit route signed
//! below rank 2.

use std::collections::BTreeMap;

use tunlion_access::{Ask, Engine, Grant, GrantVerb, Grantee, Local, Object, Pair, Revoked, Signer, Target, World, FOREVER};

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

fn locals() -> BTreeMap<String, Local> {
    ["mac", "studio", "phone"].iter().map(|d| (d.to_string(), Local::default())).collect()
}

fn rank(objs: &[Object], prefix: &str) -> u8 {
    let (w, local) = (world(), locals());
    let e = Engine::new(objs, &local, &w, 100);
    e.route_prefix_rank("studio", "phone", prefix.parse().unwrap())
}

/// What `on` serves, as the router asks it at time 100.
fn served(objs: &[Object], on: &str) -> Vec<String> {
    let w = world();
    Engine::new(objs, &locals(), &w, 100).route_prefixes_on(on).iter().map(|p| p.to_string()).collect()
}

fn with(grants: &[Grant]) -> Vec<Object> {
    let mut o = base();
    o.extend(grants.iter().cloned().map(Object::Grant));
    o
}

#[test]
fn the_rank_is_the_owner_signers() {
    for (signer, want) in [("phrase", 3), ("passkey", 2), ("okmac", 1)] {
        assert_eq!(rank(&with(&[route("192.168.1.0/24", cred(signer))]), "192.168.1.0/24"), want, "signed by {signer}");
    }
}

/// The router's own device key may consent to forwarding (its filter honours
/// it), but it is no proof to the device that installs the route.
#[test]
fn a_grant_the_router_signed_itself_proves_nothing_to_the_receiver() {
    let objs = with(&[route("192.168.1.0/24", Signer::device("studio"))]);
    let (w, local) = (world(), locals());
    let e = Engine::new(&objs, &local, &w, 100);
    assert!(e.decide("studio", "phone", &Ask::Route("192.168.1.7".parse().unwrap())).0, "the router's filter counts its own consent");
    assert_eq!(rank(&objs, "192.168.1.0/24"), 0, "but the receiver installs nothing on it");
    assert!(served(&objs, "studio").is_empty(), "and the router does not serve it");
}

#[test]
fn no_grant_no_rank() {
    assert_eq!(rank(&base(), "192.168.1.0/24"), 0);
}

#[test]
fn a_grant_covers_its_prefix_and_what_is_inside_it_only() {
    let objs = with(&[route("192.168.1.0/24", cred("okmac"))]);
    assert_eq!(rank(&objs, "192.168.1.128/25"), 1, "inside");
    assert_eq!(rank(&objs, "192.168.0.0/16"), 0, "wider than the grant");
    assert_eq!(rank(&objs, "192.168.2.0/24"), 0, "beside it");
    assert_eq!(rank(&objs, "0.0.0.0/0"), 0, "an exit is never inside a LAN grant");
}

#[test]
fn the_highest_live_signer_counts() {
    let objs = with(&[route("0.0.0.0/0", cred("okmac")), route("0.0.0.0/0", cred("passkey"))]);
    assert_eq!(rank(&objs, "0.0.0.0/0"), 2);
}

#[test]
fn a_revoked_grant_has_no_rank() {
    let g = route("192.168.1.0/24", cred("passkey"));
    let mut objs = with(&[g.clone()]);
    objs.push(Object::Revoke { of: Revoked::Grant(g), signer: cred("phrase") });
    assert_eq!(rank(&objs, "192.168.1.0/24"), 0);
}

/// A removed credential signs nothing that counts any more.
#[test]
fn a_removed_signer_has_no_rank() {
    let mut objs = with(&[route("192.168.1.0/24", cred("okmac"))]);
    objs.push(Object::CredRm { cred: "okmac".into(), keep: Default::default(), signer: cred("phrase") });
    assert_eq!(rank(&objs, "192.168.1.0/24"), 0);
}

/// What the router serves: every prefix a live owner grant names it the
/// router for, whoever the grantee. Its own device signature, a revoked or
/// ended grant and a grant on another router name nothing.
#[test]
fn the_router_serves_what_owner_grants_name_it_for() {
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

/// A grant made under an introduction ends with it, whatever its own end
/// says: the router stops serving the prefix (and the outsider it named
/// installs nothing) once the pair it rests on has ended. Audit 0.9.10 #1:
/// the router kept serving it, checking only the grant's own end.
#[test]
fn a_grant_ended_with_its_introduction_is_not_served() {
    let pair = |until| Pair { target: "studio".into(), subject: "guest".into(), until, introduced_by: None, signer: Signer::device("studio") };
    let objs_until = |until| {
        let mut g = route("192.168.1.0/24", cred("passkey"));
        g.from = Grantee::Device("guest".into());
        g.intro = Some(pair(until));
        let mut o = with(&[g]);
        o.push(Object::Pair(pair(until)));
        o
    };
    assert_eq!(served(&objs_until(500), "studio"), vec!["192.168.1.0/24"], "served while the introduction lasts");
    assert!(served(&objs_until(50), "studio").is_empty(), "the introduction ended at 50, the grant with it");
}

/// An owner-signed grant ends with the mesh it was made in: once the mesh's
/// end passed, the router serves nothing it named and no receiver ranks it.
#[test]
fn a_grant_ended_with_the_mesh_is_not_served() {
    let mesh_until = |until| {
        let mut o: Vec<Object> = base().into_iter().filter(|o| !matches!(o, Object::Mesh { .. })).collect();
        o.push(Object::Mesh { until, signer: cred("phrase") });
        o.push(Object::Grant(route("192.168.1.0/24", cred("passkey"))));
        o
    };
    assert_eq!(served(&mesh_until(500), "studio"), vec!["192.168.1.0/24"], "served while the mesh lasts");
    assert!(served(&mesh_until(50), "studio").is_empty(), "the mesh ended at 50, the grant with it");
    assert_eq!(rank(&mesh_until(50), "192.168.1.0/24"), 0);
}

/// The pair a route grant names relates both ways (the router and the device
/// that routes through it), by the same rule the rank counts: the router's
/// own signature, a revoked grant and a third device relate nobody.
#[test]
fn a_route_grant_relates_the_router_and_its_user_both_ways() {
    let relates = |objs: &[Object], a: &str, b: &str| {
        let (w, local) = (world(), locals());
        Engine::new(objs, &local, &w, 100).route_relates(a, b)
    };
    let g = route("0.0.0.0/0", cred("passkey"));
    let objs = with(&[g.clone()]);
    assert!(relates(&objs, "phone", "studio"), "the device that routes, to its router");
    assert!(relates(&objs, "studio", "phone"), "the router, to the device it carries");
    assert!(!relates(&objs, "mac", "studio"), "a device the grant does not name");
    assert!(!relates(&base(), "phone", "studio"), "no grant, no relation");
    assert!(!relates(&with(&[route("0.0.0.0/0", Signer::device("studio"))]), "phone", "studio"), "the router's own word");
    let mut revoked = objs.clone();
    revoked.push(Object::Revoke { of: Revoked::Grant(g), signer: cred("phrase") });
    assert!(!relates(&revoked, "phone", "studio"), "a revoked grant");
}

/// A route grant pairs two devices only BY NAME, as `grant_relates` does for
/// gossip: `everyone`, `@default` and patterns relate nobody, so a broad
/// grant the owner signed before key-joined members could be admitted does
/// not admit them now. Owner-enrolled pairs keep their overlay route through
/// the owner-device rule, not through this one.
#[test]
fn a_route_grant_relates_only_devices_it_names() {
    let relates = |objs: &[Object], a: &str, b: &str| {
        let (w, local) = (world(), locals());
        Engine::new(objs, &local, &w, 100).route_relates(a, b)
    };
    for from in [Grantee::All, Grantee::Default, Grantee::Pattern("ph*".into())] {
        let mut g = route("0.0.0.0/0", cred("passkey"));
        g.from = from.clone();
        assert!(!relates(&with(&[g]), "phone", "studio"), "{from:?} names nobody");
    }
    let mut on_all = route("0.0.0.0/0", cred("passkey"));
    on_all.target = Target::All;
    assert!(!relates(&with(&[on_all]), "phone", "studio"), "a grant on every device names no router");
}

/// The pair is related only at the rank its route installs at: a rank-1
/// owner key signs a subnet route (it installs) but not an exit (it never
/// installs), so a rank-1 exit grant admits nobody to anybody's overlay.
#[test]
fn a_route_grant_relates_at_the_rank_its_route_installs() {
    let relates = |objs: &[Object]| {
        let (w, local) = (world(), locals());
        Engine::new(objs, &local, &w, 100).route_relates("phone", "studio")
    };
    assert!(!relates(&with(&[route("0.0.0.0/0", cred("okmac"))])), "a rank-1 exit");
    assert!(relates(&with(&[route("0.0.0.0/0", cred("passkey"))])), "a rank-2 exit");
    assert!(relates(&with(&[route("192.168.1.0/24", cred("okmac"))])), "a rank-1 subnet route");
}

/// At the router, an exit grant carries the internet, not the router's own
/// networks or any private range: those are reached only through a subnet
/// grant that names them. Decided where the packet arrives, because the
/// client's own carve-out is only its own choice.
#[test]
fn an_exit_grant_does_not_carry_private_ranges_or_the_routers_own_networks() {
    let mut w = world();
    w.interfaces.insert(
        "studio".into(),
        tunlion_access::Interfaces { addrs: vec!["203.0.113.2".parse().unwrap()], subnets: vec!["203.0.113.0/24".parse().unwrap()] },
    );
    let local: BTreeMap<String, Local> =
        ["mac", "studio", "phone"].iter().map(|d| (d.to_string(), Local { last_heard: 100, ..Local::default() })).collect();
    let may = |objs: &[Object], a: &str| Engine::new(objs, &local, &w, 100).decide("studio", "phone", &Ask::Route(a.parse().unwrap())).0;
    let exit = with(&[route("0.0.0.0/0", cred("passkey")), route("::/0", cred("passkey"))]);
    assert!(may(&exit, "8.8.8.8"), "the internet");
    assert!(may(&exit, "2001:4860:4860::8888"), "the internet, IPv6");
    for a in ["192.168.1.5", "10.9.9.9", "172.16.0.1", "203.0.113.9", "fd00::1", "fe80::1", "169.254.1.1"] {
        assert!(!may(&exit, a), "{a} is not the internet");
    }
    let lan = with(&[route("0.0.0.0/0", cred("passkey")), route("192.168.1.0/24", cred("okmac"))]);
    assert!(may(&lan, "192.168.1.5"), "a subnet grant that names it");
    assert!(!may(&lan, "192.168.2.5"), "only what it names");
}

/// An exit grant installs the exit alone: a subnet inside it needs a grant
/// that names it, as the router carries nothing behind it under an exit.
#[test]
fn an_exit_grant_installs_the_exit_not_a_subnet_inside_it() {
    let objs = with(&[route("0.0.0.0/0", cred("passkey"))]);
    assert_eq!(rank(&objs, "0.0.0.0/0"), 2);
    assert_eq!(rank(&objs, "192.168.1.0/24"), 0, "a LAN behind the router");
    assert_eq!(rank(&objs, "8.8.8.0/24"), 0, "any subnet: the exit carries it already");
    assert_eq!(rank(&with(&[route("0.0.0.0/0", cred("passkey")), route("192.168.1.0/24", cred("okmac"))]), "192.168.1.0/24"), 1);
}
