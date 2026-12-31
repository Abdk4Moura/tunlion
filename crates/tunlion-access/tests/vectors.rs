//! Replays `proofs/access_vectors.json`, written by `proofs/access_model.py`:
//! every decision row must give the model's allow and reason, and every filter
//! packet case the model's verdict. The model's fixed world (its cast,
//! services, listening ports and interface addresses) is restated here as a
//! `World`, and its tuples are converted to engine objects.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tunlion_access::filter::{self, Conntrack, Own};
use tunlion_access::packet::{self, build, Body, Flow, Packet};
use tunlion_access::*;

const DEVICES: [&str; 10] = ["mac", "pop", "dvps", "phone", "x1", "ci1", "ana", "bob", "eve", "solo"];

/// A plain literal path, so CI's impact analysis (scripts/ci_impact.py) sees
/// the vectors file as an input of this crate.
const VECTORS: &str = include_str!("../../../proofs/access_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("parse proofs/access_vectors.json")
}

fn addr4(d: &str) -> IpAddr {
    let i = DEVICES.iter().position(|x| *x == d).unwrap();
    format!("100.64.0.{}", i + 1).parse().unwrap()
}

fn addr6(d: &str) -> IpAddr {
    let i = DEVICES.iter().position(|x| *x == d).unwrap();
    format!("fd7a:115c:a1e0::{:x}", i + 1).parse().unwrap()
}

fn ips(v: &[&str]) -> Vec<IpAddr> {
    v.iter().map(|s| s.parse().unwrap()).collect()
}

/// The model's constants: OWNER_DEVICES, HELD_ON, GROUP_KIND, LISTENING,
/// IFACE_ADDRS (falling back to a device's v4 overlay address), LAN_NETS,
/// OVERLAYS and WINDOW.
fn world() -> World {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
    let ports = |v: &[u16]| Ports::Only(v.iter().copied().collect());
    let mut interfaces = BTreeMap::new();
    for d in DEVICES {
        interfaces.insert(d.to_string(), Interfaces { addrs: vec![addr4(d)], subnets: vec![] });
    }
    interfaces.insert(
        "pop".into(),
        Interfaces {
            addrs: ips(&["100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9", "203.0.113.7"]),
            subnets: vec!["192.168.1.0/24".parse().unwrap(), "172.17.0.0/16".parse().unwrap()],
        },
    );
    interfaces.insert(
        "dvps".into(),
        Interfaces { addrs: ips(&["100.64.0.3", "fd7a:115c:a1e0::3", "127.0.0.1", "::1"]), subnets: vec![] },
    );
    World {
        own_mesh: "M".into(),
        device_groups: s(&["laptops", "servers", "ci"]),
        // NAMES: the cast's owner-given names are their own.
        names: ["mac", "pop", "dvps", "phone", "x1", "ci1"].iter().map(|d| (d.to_string(), d.to_string())).collect(),
        // The cast's groups have no naming record: the model names them by id.
        group_names: ["laptops", "servers", "ci"].iter().map(|g| (g.to_string(), g.to_string())).collect(),
        listening: [("pop", ports(&[8096, 22, 9000])), ("dvps", ports(&[8080, 5432])), ("mac", ports(&[3000, 22]))]
            .into_iter()
            .map(|(d, p)| (d.to_string(), p))
            .collect(),
        interfaces,
        overlays: vec!["100.64.0.0/10".parse().unwrap(), "fd7a:115c:a1e0::/48".parse().unwrap()],
        seen: Default::default(),
        me: None,
        departure_window: 3,
        first_sight: Default::default(),
        window: 24,
    }
}

/// SERVICES: the port behind each published service name.
fn service_port(d: &str, svc: &str) -> u16 {
    match (d, svc) {
        ("pop", "jellyfin") => 8096,
        ("pop", "ssh") => 22,
        ("dvps", "web") => 8080,
        ("mac", "dev") => 3000,
        _ => panic!("no service {svc} on {d}"),
    }
}

fn st(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}")).to_string()
}

fn time(v: &Value) -> Time {
    v.as_i64().unwrap_or_else(|| panic!("not a time: {v}"))
}

fn signer(v: &Value) -> Signer {
    let s = st(v);
    if DEVICES.contains(&s.as_str()) {
        Signer::Device(s)
    } else {
        Signer::Credential(s)
    }
}

fn verb(v: &str) -> Verb {
    match v {
        "files" => Verb::Files,
        "folders" => Verb::Folders,
        "shell" => Verb::Shell,
        _ => panic!("verb {v}"),
    }
}

fn grantee(v: &Value) -> Grantee {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "dev" => Grantee::Device(st(&a[1])),
        "group" => Grantee::Group(st(&a[1])),
        "all" => Grantee::All,
        "mesh" => Grantee::Mesh(st(&a[1])),
        "default" => Grantee::Default,
        "pattern" => Grantee::Pattern(st(&a[1])),
        k => panic!("from {k}"),
    }
}

fn target(v: &Value) -> Target {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "dev" => Target::Device(st(&a[1])),
        "all" => Target::All,
        "group" => Target::Group(st(&a[1])),
        "svc" => Target::Service(st(&a[1]), st(&a[2])),
        "svcgroup" => Target::ServiceGroup(st(&a[1])),
        "default" => Target::Default,
        "pattern" => Target::Pattern(st(&a[1])),
        k => panic!("target {k}"),
    }
}

fn grant(a: &[Value]) -> Grant {
    let v = a[2].as_str().unwrap();
    let verb = match v {
        "connect" => GrantVerb::Connect,
        _ if v.starts_with("route:") => GrantVerb::Route(v["route:".len()..].parse().unwrap()),
        _ => GrantVerb::Use(verb(v)),
    };
    // ("grant", frm, verb, tgt, until, s) or, made under a pair,
    // ("grant", frm, verb, tgt, until, intro, s)
    let intro = (a.len() == 7).then(|| pair(a[5].as_array().unwrap()));
    Grant { accounts: None, from: grantee(&a[1]), verb, target: target(&a[3]), until: time(&a[4]), intro, signer: signer(a.last().unwrap()) }
}

fn pair(a: &[Value]) -> Pair {
    Pair {
        target: st(&a[1]),
        subject: st(&a[2]),
        until: time(&a[3]),
        introduced_by: a[4].as_str().map(String::from),
        signer: signer(a.last().unwrap()),
    }
}

/// `H(items)` in the model: sha256 of `json.dumps(items, sort_keys=True)`,
/// first 16 hex characters. Python's default separators are ", " and ": ".
fn py_json(v: &Value) -> String {
    match v {
        Value::Array(a) => format!("[{}]", a.iter().map(py_json).collect::<Vec<_>>().join(", ")),
        Value::Object(_) => panic!("no dicts in objects"),
        other => other.to_string(),
    }
}

fn digest_ok(items: &Value, digest: &Value) -> bool {
    let h = hex::encode(Sha256::digest(py_json(items).as_bytes()));
    h[..16] == *digest.as_str().unwrap()
}

/// The model's HELD_ON: the device the cast's declaration of a key names.
fn cast_holder(name: &Value) -> Option<String> {
    let holder = match name.as_str().unwrap() {
        "pkmac" | "okmac" => "mac",
        "pkphone" | "okphone" => "phone",
        "okT" => "eve",
        _ => return None,
    };
    Some(holder.to_string())
}

/// An allowance; a `null` end stands until revoked.
fn allowance(a: &[Value]) -> Allowance {
    Allowance {
        device: st(&a[1]),
        subject: st(&a[2]),
        verb: verb(a[3].as_str().unwrap()),
        until: if a[4].is_null() { FOREVER } else { time(&a[4]) },
        signer: signer(a.last().unwrap()),
    }
}

/// One model tuple as an engine object. `None`: an object that does not
/// verify (a batch whose digest is not what was signed) never reaches the
/// engine.
fn object(v: &Value) -> Option<Object> {
    let a = v.as_array().unwrap();
    let k = a[0].as_str().unwrap();
    let last = a.last().unwrap();
    Some(match k {
        // A declaration: the rank of its declared kind, and the device it says
        // holds the key (a 5-tuple names it; a 4-tuple takes the cast's).
        "genesis" => Object::Genesis { cred: st(&a[1]), rank: a[2].as_u64().unwrap() as u8, held_on: cast_holder(&a[1]) },
        "cred_add" => Object::CredAdd {
            cred: st(&a[1]),
            rank: a[2].as_u64().unwrap() as u8,
            held_on: if a.len() == 5 { a[3].as_str().map(String::from) } else { cast_holder(&a[1]) },
            signer: signer(last),
        },
        // ("cred_rm", c, keep, s) names the keys the removal keeps
        "cred_rm" => Object::CredRm {
            cred: st(&a[1]),
            keep: if a.len() == 4 { a[2].as_array().unwrap().iter().map(st).collect() } else { BTreeSet::new() },
            signer: signer(last),
        },
        "mesh" => Object::Mesh { until: time(&a[1]), signer: signer(last) },
        "enrol" => Object::Enrol { device: st(&a[1]), until: time(&a[2]), signer: signer(last) },
        "client" => Object::ClientEnrol { key: st(&a[1]), until: time(&a[2]), signer: signer(last) },
        "remove" => Object::Remove { device: st(&a[1]), signer: signer(last) },
        "freeze" => Object::Freeze(Freeze { device: st(&a[1]), signer: signer(last) }),
        "unfreeze" => {
            let f = a[1].as_array().unwrap();
            Object::Unfreeze { freeze: Freeze { device: st(&f[1]), signer: signer(&f[2]) }, signer: signer(last) }
        }
        "tag" => Object::Tag { device: st(&a[1]), group: st(&a[2]), nonce: st(&a[3]), signer: signer(last) },
        "untag" => Object::Untag { device: st(&a[1]), group: st(&a[2]), of: a[3].as_str().map(str::to_string), signer: signer(last) },
        "svctag" => Object::SvcTag { device: st(&a[1]), service: st(&a[2]), group: st(&a[3]), signer: signer(last) },
        "link" => Object::Link { mesh: st(&a[1]), until: time(&a[2]), signer: signer(last) },
        "lmember" => Object::LinkMember { device: st(&a[1]), mesh: st(&a[2]) },
        "lenrol" => Object::LinkEnrol { device: st(&a[1]), mesh: st(&a[2]) },
        "pair" => Object::Pair(pair(a)),
        "publish" => {
            let (d, svc) = (st(&a[1]), st(&a[2]));
            let port = service_port(&d, &svc);
            Object::Publish { device: d, service: svc, port, signer: signer(last) }
        }
        "grant" => Object::Grant(grant(a)),
        "revoke" => {
            let named = a[1].as_array().unwrap();
            let of = match named[0].as_str().unwrap() {
                "exception" => Revoked::Allowance(allowance(named)),
                "never" => Revoked::Never(Box::new(object(&a[1])?)),
                _ => Revoked::Grant(grant(named)),
            };
            Object::Revoke { of, signer: signer(last) }
        }
        "never" => Object::Never { who: grantee(&a[1]), verb: verb(a[2].as_str().unwrap()), on: target(&a[3]), signer: signer(last) },
        "exception" => Object::Exception(allowance(a)),
        "authkey" => Object::AuthKey {
            key_id: st(&a[1]),
            groups: a[2].as_array().unwrap().iter().map(st).collect(),
            uses: a[3].as_u64().map(|u| u as u32),
            expires: time(&a[4]),
            ephemeral: a[5].as_bool().unwrap(),
            public: st(&a[6]),
            signer: signer(last),
        },
        "redeem" => Object::Redeem {
            key_id: st(&a[1]),
            device: st(&a[2]),
            nonce: a[3].as_u64().unwrap(),
            at: time(&a[4]),
            signed_by: a[5].as_str().unwrap().strip_prefix("sig:").map(String::from),
            recorder: st(last),
        },
        "keyrevoke" => Object::KeyRevoke { key_id: st(&a[1]), at: time(&a[2]), signer: signer(last) },
        "left" => Object::Left { device: st(&a[1]), at: time(&a[2]), signer: st(last) },
        "batch" => {
            if !digest_ok(&a[1], &a[2]) {
                return None;
            }
            let items = a[1].as_array().unwrap().iter().map(|i| object(i).expect("batch item")).collect();
            Object::Batch { items, signer: signer(last) }
        }
        _ => panic!("object kind {k}"),
    })
}

fn locals(v: &Value) -> BTreeMap<Id, Local> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(d, l)| {
            let l = l.as_object().unwrap();
            let b = |k: &str| l.get(k).and_then(Value::as_bool);
            let local = Local {
                last_heard: l.get("last_heard").map(time).unwrap_or(0),
                never: l.get("never").map(|n| n.as_array().unwrap().iter().map(|x| verb(x.as_str().unwrap())).collect()).unwrap_or_default(),
                explicit_only: b("explicit_only"),
                local_only: b("local_only").unwrap_or(false),
                left: l.get("left").map(time),
                lockdown: b("lockdown").unwrap_or(false),
            };
            (d.clone(), local)
        })
        .collect()
}

fn ask(verb_v: &str, arg: &Value) -> Ask {
    match verb_v {
        "connect" => Ask::Connect(match arg {
            Value::String(s) => Service::Named(s.clone()),
            Value::Number(n) => Service::Port(n.as_u64().unwrap() as u16),
            // ["lo", port]: a port on the target's loopback.
            Value::Array(a) if a.first().and_then(Value::as_str) == Some("lo") => {
                Service::Loopback(a[1].as_u64().unwrap() as u16)
            }
            _ => panic!("connect arg {arg}"),
        }),
        "route" => Ask::Route(arg.as_str().unwrap().parse().unwrap()),
        v => Ask::Use(verb(v)),
    }
}

#[test]
fn every_decision_row_matches_the_model() {
    let v = vectors();
    let rows = v["rows"].as_array().unwrap();
    let w = world();
    let mut reasons = BTreeMap::new();
    let mut failures = Vec::new();
    let mut ends = 0;
    let mut ended_rows = 0;
    for (i, r) in rows.iter().enumerate() {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let local = locals(&r["local"]);
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        let q = r["query"].as_array().unwrap();
        let (t, s, a) = (st(&q[0]), st(&q[1]), ask(q[2].as_str().unwrap(), &q[3]));
        let (allow, reason) = e.decide(&t, &s, &a);
        let want = (r["allow"].as_bool().unwrap(), r["reason"].as_str().unwrap());
        if (allow, reason.as_str()) != want {
            failures.push(format!("row {i} {q:?}: got ({allow}, {}), model ({}, {})", reason.as_str(), want.0, want.1));
        }
        // The model's FOREVER is 1_000_000 hours; an end at or past it reads as
        // FOREVER on both sides.
        let until = e.grant_until(&t, &s, &a).map(|u| u.min(MODEL_FOREVER));
        let want_until = r["until"].as_i64();
        if until != want_until {
            failures.push(format!("row {i} {q:?}: ends {until:?}, model {want_until:?}"));
        }
        ends += usize::from(until.is_some());
        let ended = e.ended_at(&t, &s, &a);
        let want_ended = r["ended"].as_i64();
        if ended != want_ended {
            failures.push(format!("row {i} {q:?}: ended {ended:?}, model {want_ended:?}"));
        }
        ended_rows += usize::from(ended.is_some());
        *reasons.entry(reason.as_str()).or_insert(0) += 1;
    }
    assert!(failures.is_empty(), "{} of {} rows differ:\n{}", failures.len(), rows.len(), failures.join("\n"));
    // Not vacuous: the file is the whole sample, and every reason appears.
    assert_eq!(rows.len(), 752, "row count changed; regenerate and update");
    assert_eq!(reasons.len(), 13, "every reason must appear: {reasons:?}");
    assert!(ends > 0 && ends < rows.len(), "both an end and none must occur ({ends})");
    assert!(ended_rows > 0, "an ended grant must occur in the vectors");
    println!("replayed {} decision rows ({ends} with an end, {ended_rows} ended): {reasons:?}", rows.len());
}

const MODEL_FOREVER: Time = 1_000_000;

/// Every selector row: the engine's one membership function selects exactly
/// the model's devices (section 4 of the groups-and-rules brief).
#[test]
fn every_selector_row_matches_the_model() {
    let v = vectors();
    let rows = v["selectors"].as_array().expect("a selectors section");
    assert!(rows.len() > 100, "{} selector rows", rows.len());
    let w = world();
    let none = BTreeMap::new();
    for r in rows {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let e = Engine::new(&objs, &none, &w, time(&r["now"]));
        let sel = grantee(&r["selector"]);
        let want: BTreeSet<String> = r["members"].as_array().unwrap().iter().map(st).collect();
        assert_eq!(*e.members(sel.selector()), want, "{}", r["selector"]);
    }
}

#[test]
fn every_route_prefix_row_matches_the_model() {
    let v = vectors();
    let rows = v["route_prefix"].as_array().unwrap();
    let w = world();
    let mut failures = Vec::new();
    let mut allowed = 0;
    for (i, r) in rows.iter().enumerate() {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let local = locals(&r["local"]);
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        let prefix: Prefix = st(&r["prefix"]).parse().unwrap();
        let rank = e.route_prefix_rank(&st(&r["via"]), &st(&r["subject"]), prefix);
        if u64::from(rank) != r["rank"].as_u64().unwrap() {
            failures.push(format!("row {i} {} via {} for {}: rank {rank}", prefix, st(&r["via"]), st(&r["subject"])));
        }
        // What the router serves (SERVE), by the same rule.
        let served: Vec<String> = e.route_prefixes_on(&st(&r["via"])).iter().map(|p| p.to_string()).collect();
        let want: Vec<String> = r["served"].as_array().unwrap().iter().map(st).collect();
        if served != want {
            failures.push(format!("row {i} {} serves {served:?}, the model {want:?}", st(&r["via"])));
        }
        allowed += usize::from(rank > 0);
    }
    assert!(failures.is_empty(), "{} of {} rows differ:\n{}", failures.len(), rows.len(), failures.join("\n"));
    assert_eq!(rows.len(), 60, "route-prefix row count changed; regenerate and update");
    assert!(allowed > 0 && allowed < rows.len(), "both answers must occur ({allowed} of {})", rows.len());
    println!("replayed {} route-prefix rows ({allowed} allowed)", rows.len());
}

/// The client principal's route rank and route decision, row by row: an owner-signed route grant
/// reaches an enrolled client at its signer's rank (an exit needs rank 2 from the one who approves
/// it), and a client's own signature, an all-devices rule, a missing, expired, removed or frozen
/// enrolment, or a client as the router reach nothing.
#[test]
fn every_route_rank_row_matches_the_model() {
    let v = vectors();
    let rows = v["route_rank"].as_array().expect("a route_rank section");
    let w = world();
    let mut failures = Vec::new();
    let mut clients = 0;
    for (i, r) in rows.iter().enumerate() {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let local = locals(&r["local"]);
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        let prefix: Prefix = st(&r["prefix"]).parse().unwrap();
        let (via, subject) = (st(&r["via"]), st(&r["subject"]));
        let rank = u64::from(e.route_prefix_rank(&via, &subject, prefix));
        if rank != r["rank"].as_u64().unwrap() {
            failures.push(format!("row {i} {} {prefix} via {via} for {subject}: got rank {rank}", r["fixture"]));
        }
        let reach: Vec<String> = e.client_routes(&via, &subject).iter().map(ToString::to_string).collect();
        let want: Vec<String> = r["reach"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
        if reach != want {
            failures.push(format!("row {i} {} via {via} for {subject}: advertised {reach:?}, the file says {want:?}", r["fixture"]));
        }
        clients += usize::from(e.client_until(&subject) > 0);
    }
    assert!(failures.is_empty(), "{} of {} rows differ:\n{}", failures.len(), rows.len(), failures.join("\n"));
    assert_eq!(rows.len(), 11, "route-rank row count changed; regenerate and update");
    assert!(clients > 0, "an enrolled client must occur in the rows");
}

type StateMap = BTreeMap<String, (Vec<Object>, BTreeMap<Id, Local>, Time)>;

struct FilterRig {
    states: StateMap,
    world: World,
    me: String,
    own: Own,
}

fn rig(v: &Value) -> FilterRig {
    let setup = &v["filter_setup"];
    let world = world();
    let me = st(&setup["me"]);
    let relayed = setup["relayed"].as_array().unwrap().iter().map(|p| p.as_u64().unwrap() as u16).collect();
    let own = Own { addrs: world.interfaces[&me].addrs.clone(), overlays: world.overlays.clone(), relayed };
    let states = setup["states"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, s)| {
            let objs = s["objects"].as_array().unwrap().iter().filter_map(object).collect();
            (k.clone(), (objs, locals(&s["local"]), time(&s["now"])))
        })
        .collect();
    FilterRig { states, world, me, own }
}

/// The model's single tracked flow, recorded the way the daemon records it:
/// by our own outbound packet through that peer.
fn conntrack(v: &Value) -> Conntrack<String> {
    let mut ct = Conntrack::default();
    for f in v["filter_setup"]["conntrack"].as_array().unwrap() {
        let f = f.as_array().unwrap();
        let (peer, remote, rport, local, lport) =
            (st(&f[0]), st(&f[1]).parse().unwrap(), f[2].as_u64().unwrap() as u16, st(&f[3]).parse().unwrap(), f[4].as_u64().unwrap() as u16);
        let out = packet::parse(&build::tcp(local, lport, remote, rport)).unwrap();
        ct.outbound(&peer, &out, 0);
    }
    ct
}

fn embedded(e: &Value) -> Flow {
    // The model writes an embedded flow as the return-direction tuple
    // (src, sport, dst, dport) = (remote, rport, local, lport).
    let e = e.as_array().unwrap();
    Flow {
        proto: packet::TCP,
        remote: st(&e[0]).parse().unwrap(),
        rport: e[1].as_u64().unwrap() as u16,
        local: st(&e[2]).parse().unwrap(),
        lport: e[3].as_u64().unwrap() as u16,
    }
}

#[test]
fn every_filter_packet_case_matches_the_model() {
    let v = vectors();
    let rig = rig(&v);
    let ct = conntrack(&v);
    let engines: BTreeMap<&String, Engine> =
        rig.states.iter().map(|(k, (o, l, now))| (k, Engine::new(o, l, &rig.world, *now))).collect();
    let cases = v["filter"].as_array().unwrap();
    let (mut parsed, mut passes, mut failures) = (0, 0, Vec::new());
    for (i, c) in cases.iter().enumerate() {
        let (case, want) = (c[0].as_array().unwrap(), c[1].as_bool().unwrap());
        let key = format!("{}{}", case[0].as_bool().unwrap() as u8, case[1].as_bool().unwrap() as u8);
        let e = &engines[&key];
        let peer = st(&case[2]);
        let src: IpAddr = st(&case[3]).parse().unwrap();
        let dst: IpAddr = st(&case[4]).parse().unwrap();
        let (sport, dport) = (case[5].as_u64().unwrap() as u16, case[6].as_u64().unwrap() as u16);
        let peer_addrs = [addr4(&peer), addr6(&peer)];
        let body = if case[7].is_null() {
            Body::Ports { proto: packet::TCP, sport, dport }
        } else {
            Body::Error { embedded: embedded(&case[7]) }
        };
        let decide = |p: &Packet| {
            filter::check(
                &peer,
                &peer_addrs,
                p,
                &ct,
                &rig.own,
                1,
                |port, localhost| e.port_allowed_on(&rig.me, &peer, port, localhost).0,
                |a| e.decide(&rig.me, &peer, &Ask::Route(a)).0,
            )
            .is_ok()
        };
        let got = decide(&Packet { src, dst, body });
        if got != want {
            failures.push(format!("case {i} {case:?}: got {got}, model {want}"));
        }
        // The same case as real bytes through the strict parser, where the
        // two addresses are of one family (a mixed case has no wire form).
        if src.is_ipv4() == dst.is_ipv4() {
            let bytes = match &case[7] {
                Value::Null => build::tcp(src, sport, dst, dport),
                emb => {
                    let f = embedded(emb);
                    // the packet we sent, which the error embeds
                    build::icmp_error(src, dst, &build::tcp(f.local, f.lport, f.remote, f.rport))
                }
            };
            let p = packet::parse(&bytes).expect("a well-formed case parses");
            assert_eq!(decide(&p), want, "case {i} from bytes");
            parsed += 1;
        }
        passes += usize::from(got);
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
    assert_eq!(cases.len(), 8720, "filter case count changed; regenerate and update");
    assert!(passes > 0 && passes < cases.len(), "both verdicts must occur");
    println!("replayed {} filter cases ({passes} pass), {parsed} of them also from raw bytes", cases.len());
}
