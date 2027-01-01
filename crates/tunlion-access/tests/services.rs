//! What a device serves: `Engine::services`, the one rule the names zone, the
//! front door and the filter read. A publish counts while its own device
//! signed it, nobody with the right revoked it, and the device is not cut.

use std::collections::BTreeMap;

use tunlion_access::{
    Ask, Engine, Freeze, Grant, GrantVerb, Grantee, Local, Object, Ports, Reason, Revoked, Service, Signer, Target, World,
    FOREVER,
};

fn cred(c: &str) -> Signer {
    Signer::credential(c)
}

fn dev(d: &str) -> Signer {
    Signer::Device(d.into())
}

fn mesh() -> (Vec<Object>, BTreeMap<String, Local>) {
    let mut objs = vec![
        Object::Genesis { cred: "phrase".into(), rank: 3, held_on: None },
        Object::Mesh { until: FOREVER, signer: cred("phrase") },
    ];
    for d in ["nas", "mac", "pop"] {
        objs.push(Object::Enrol { device: d.into(), until: FOREVER, signer: cred("phrase") });
    }
    let local = ["nas", "mac", "pop"].iter().map(|d| (d.to_string(), Local::default())).collect();
    (objs, local)
}

fn world() -> World {
    World {
        own_mesh: "M".into(),
        device_groups: Default::default(),
        names: Default::default(),
        group_names: Default::default(),
        listening: [("nas".to_string(), Ports::Any)].into_iter().collect(),
        interfaces: Default::default(),
        overlays: vec![],
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
        window: 24,
    }
}

fn publish(d: &str, name: &str, port: u16) -> Object {
    Object::Publish { device: d.into(), service: name.into(), port, at: 0, signer: dev(d) }
}

fn revoke_publish(p: &Object, by: Signer) -> Object {
    Object::Revoke { of: Revoked::Publish(Box::new(p.clone())), signer: by }
}

fn connect(to: &str, svc: &str, from: &str) -> Object {
    Object::Grant(Grant {
        accounts: None,
        intro: None,
        from: Grantee::Device(from.into()),
        verb: GrantVerb::Connect,
        target: Target::Service(to.into(), svc.into()),
        until: FOREVER,
        signer: dev(to),
    })
}

fn services(objs: &[Object], local: &BTreeMap<String, Local>) -> Vec<(String, String, u16)> {
    let w = world();
    Engine::new(objs, local, &w, 5).services().to_vec()
}

#[test]
fn a_device_serves_what_it_published_itself() {
    let (mut o, local) = mesh();
    o.push(publish("nas", "jellyfin", 8096));
    // Published "for" nas by another device: not nas's.
    o.push(Object::Publish { device: "nas".into(), service: "evil".into(), port: 22, at: 0, signer: dev("mac") });
    assert_eq!(services(&o, &local), vec![("nas".into(), "jellyfin".into(), 8096)]);
}

#[test]
fn a_revoked_publish_is_not_served() {
    let (mut o, local) = mesh();
    let p = publish("nas", "jellyfin", 8096);
    o.push(p.clone());
    o.push(revoke_publish(&p, dev("nas")));
    assert!(services(&o, &local).is_empty(), "stopped by its own device");

    let (mut o, local) = mesh();
    o.push(p.clone());
    o.push(revoke_publish(&p, dev("mac")));
    assert_eq!(services(&o, &local).len(), 1, "another device cannot stop nas's service");

    let (mut o, local) = mesh();
    o.push(p.clone());
    o.push(revoke_publish(&p, cred("phrase")));
    assert!(services(&o, &local).is_empty(), "owner proof stops it");
}

#[test]
fn a_rename_serves_only_the_new_name_on_the_port() {
    let (mut o, local) = mesh();
    let old = publish("nas", "port-8096", 8096);
    o.push(old.clone());
    o.push(revoke_publish(&old, dev("nas")));
    o.push(publish("nas", "jellyfin", 8096));
    assert_eq!(services(&o, &local), vec![("nas".into(), "jellyfin".into(), 8096)]);
    let w = world();
    let e = Engine::new(&o, &local, &w, 5);
    assert_eq!(e.service_on("nas", 8096), Service::Named("jellyfin".into()));
}

#[test]
fn the_newest_publish_on_a_port_holds() {
    let (mut o, local) = mesh();
    let mut old = publish("nas", "port-8096", 8096);
    let mut new = publish("nas", "jellyfin", 8096);
    if let (Object::Publish { at: a, .. }, Object::Publish { at: b, .. }) = (&mut old, &mut new) {
        *a = 1;
        *b = 2;
    }
    o.push(new);
    o.push(old);
    assert_eq!(services(&o, &local), vec![("nas".into(), "jellyfin".into(), 8096)]);
}

#[test]
fn a_service_shared_again_after_a_stop_is_served() {
    let (mut o, local) = mesh();
    let mut first = publish("nas", "jellyfin", 8096);
    if let Object::Publish { at, .. } = &mut first {
        *at = 1;
    }
    o.push(first.clone());
    o.push(revoke_publish(&first, dev("nas")));
    let mut again = first.clone();
    if let Object::Publish { at, .. } = &mut again {
        *at = 2;
    }
    o.push(again);
    assert_eq!(services(&o, &local), vec![("nas".into(), "jellyfin".into(), 8096)]);
}

#[test]
fn two_live_names_on_one_port_keep_the_least_one() {
    let (mut o, local) = mesh();
    o.push(publish("nas", "zeta", 8096));
    o.push(publish("nas", "alpha", 8096));
    o.push(publish("nas", "alpha", 9000));
    // One name per port, one port per name, the least (name, port) first.
    assert_eq!(services(&o, &local), vec![("nas".into(), "alpha".into(), 8096)]);
    let mut rev = o.clone();
    rev.reverse();
    assert_eq!(services(&rev, &local), services(&o, &local), "order of arrival never decides");
}

#[test]
fn a_cut_device_serves_nothing() {
    let (mut o, local) = mesh();
    o.push(publish("nas", "jellyfin", 8096));
    o.push(Object::Freeze(Freeze { device: "nas".into(), signer: cred("phrase") }));
    assert!(services(&o, &local).is_empty());
}

#[test]
fn a_grant_on_a_stopped_service_opens_nothing() {
    let (mut o, local) = mesh();
    let p = publish("nas", "jellyfin", 8096);
    o.push(p.clone());
    o.push(connect("nas", "jellyfin", "mac"));
    let w = world();
    let ask = Ask::Connect(Service::Named("jellyfin".into()));
    let mut local_nas = local.clone();
    local_nas.get_mut("nas").unwrap().explicit_only = Some(true);
    assert!(Engine::new(&o, &local_nas, &w, 5).decide("nas", "mac", &ask).0);
    o.push(revoke_publish(&p, dev("nas")));
    assert_eq!(Engine::new(&o, &local_nas, &w, 5).decide("nas", "mac", &ask), (false, Reason::Expose));
}
