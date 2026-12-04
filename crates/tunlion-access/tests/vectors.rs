//! Replays `proofs/access_vectors.json`, written by `proofs/access_model.py`:
//! every decision row must give the model's allow and reason, and every filter
//! packet case the model's verdict. The model's fixed world (its cast,
//! services, listening ports and interface addresses) is restated here as a
//! `World`, and its tuples are converted to engine objects.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tunlion_access::codes::{self, Code, CodeState, Item, Life, Redemption};
use tunlion_access::filter::{self, Conntrack, Own};
use tunlion_access::names::{self, Resolved};
use tunlion_access::packet::{self, build, Body, Flow, Packet};
use tunlion_access::*;

const DEVICES: [&str; 10] = ["mac", "pop", "dovm", "phone", "x1", "ci1", "ana", "bob", "eve", "solo"];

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
        "dovm".into(),
        Interfaces { addrs: ips(&["100.64.0.3", "fd7a:115c:a1e0::3", "127.0.0.1", "::1"]), subnets: vec![] },
    );
    World {
        own_mesh: "M".into(),
        owner_devices: s(&["mac", "phone"]),
        held_on: [("okmac", "mac"), ("okphone", "phone"), ("okT", "eve")]
            .iter()
            .map(|(c, d)| (c.to_string(), d.to_string()))
            .collect(),
        device_groups: s(&["laptops", "servers", "ci"]),
        listening: [("pop", ports(&[8096, 22, 9000])), ("dovm", ports(&[8080, 5432])), ("mac", ports(&[3000, 22])), ("solo", ports(&[8888]))]
            .into_iter()
            .map(|(d, p)| (d.to_string(), p))
            .collect(),
        interfaces,
        overlays: vec!["100.64.0.0/10".parse().unwrap(), "fd7a:115c:a1e0::/48".parse().unwrap()],
        window: 24,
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
    Grant { from: grantee(&a[1]), verb, target: target(&a[3]), until: time(&a[4]), signer: signer(&a[5]) }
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

/// One model tuple as an engine object. `None`: an object that does not
/// verify (a batch whose digest is not what was signed) never reaches the
/// engine.
fn object(v: &Value) -> Option<Object> {
    let a = v.as_array().unwrap();
    let k = a[0].as_str().unwrap();
    let last = a.last().unwrap();
    Some(match k {
        "genesis" => Object::Genesis { cred: st(&a[1]), rank: a[2].as_u64().unwrap() as u8, phrase: a[1] == "phrase" },
        "cred_add" => Object::CredAdd {
            cred: st(&a[1]),
            rank: a[2].as_u64().unwrap() as u8,
            phrase: a[1] == "phrase",
            signer: signer(last),
        },
        "cred_rm" => Object::CredRm { cred: st(&a[1]), signer: signer(last) },
        "mesh" => Object::Mesh { until: time(&a[1]), signer: signer(last) },
        "enrol" => Object::Enrol { device: st(&a[1]), until: time(&a[2]), signer: signer(last) },
        "remove" => Object::Remove { device: st(&a[1]), signer: signer(last) },
        "freeze" => Object::Freeze(Freeze { device: st(&a[1]), signer: signer(last) }),
        "unfreeze" => {
            let f = a[1].as_array().unwrap();
            Object::Unfreeze { freeze: Freeze { device: st(&f[1]), signer: signer(&f[2]) }, signer: signer(last) }
        }
        "tag" => Object::Tag { device: st(&a[1]), group: st(&a[2]), signer: signer(last) },
        "svctag" => Object::SvcTag { device: st(&a[1]), service: st(&a[2]), group: st(&a[3]), signer: signer(last) },
        "link" => Object::Link { mesh: st(&a[1]), until: time(&a[2]), signer: signer(last) },
        "lmember" => Object::LinkMember { device: st(&a[1]), mesh: st(&a[2]) },
        "lenrol" => Object::LinkEnrol { device: st(&a[1]), mesh: st(&a[2]) },
        "pair" => Object::Pair {
            target: st(&a[1]),
            subject: st(&a[2]),
            until: time(&a[3]),
            introduced_by: a[4].as_str().map(String::from),
            signer: signer(last),
        },
        "publish" => Object::Publish {
            device: st(&a[1]),
            service: st(&a[2]),
            name: st(&a[3]),
            port: a[4].as_u64().unwrap() as u16,
            until: time(&a[5]),
            at: time(&a[6]),
            signer: signer(last),
        },
        "grant" => Object::Grant(grant(a)),
        "revoke" => Object::Revoke { grant: grant(a[1].as_array().unwrap()), signer: signer(last) },
        "never" => Object::Never { device: st(&a[1]), verb: verb(a[2].as_str().unwrap()), signer: signer(last) },
        "exception" => Object::Exception {
            device: st(&a[1]),
            subject: st(&a[2]),
            verb: verb(a[3].as_str().unwrap()),
            until: time(&a[4]),
            signer: signer(last),
        },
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
                admin_shell_open: b("admin_shell_open").unwrap_or(false),
                local_only: b("local_only").unwrap_or(false),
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
    for (i, r) in rows.iter().enumerate() {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let local = locals(&r["local"]);
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        let q = r["query"].as_array().unwrap();
        let (allow, reason) = e.decide(&st(&q[0]), &st(&q[1]), &ask(q[2].as_str().unwrap(), &q[3]));
        let want = (r["allow"].as_bool().unwrap(), r["reason"].as_str().unwrap());
        if (allow, reason.as_str()) != want {
            failures.push(format!("row {i} {q:?}: got ({allow}, {}), model ({}, {})", reason.as_str(), want.0, want.1));
        }
        *reasons.entry(reason.as_str()).or_insert(0) += 1;
    }
    assert!(failures.is_empty(), "{} of {} rows differ:\n{}", failures.len(), rows.len(), failures.join("\n"));
    // Not vacuous: the file is the whole sample, and every reason appears.
    assert_eq!(rows.len(), 279, "row count changed; regenerate and update");
    assert_eq!(reasons.len(), 12, "every reason must appear: {reasons:?}");
    println!("replayed {} decision rows: {reasons:?}", rows.len());
}

struct FilterRig {
    states: BTreeMap<String, (Vec<Object>, BTreeMap<Id, Local>, Time)>,
    world: World,
    me: String,
    own: Own,
}

fn rig(v: &Value) -> FilterRig {
    let setup = &v["filter_setup"];
    let world = world();
    let me = st(&setup["me"]);
    let own = Own { addrs: world.interfaces[&me].addrs.clone(), overlays: world.overlays.clone() };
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
        let key = format!("{}{}{}", case[0].as_bool().unwrap() as u8, case[1].as_bool().unwrap() as u8, st(&case[8]));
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
                |port| e.port_allowed(&rig.me, &peer, port).0,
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
    assert_eq!(cases.len(), 8840, "filter case count changed; regenerate and update");
    assert!(passes > 0 && passes < cases.len(), "both verdicts must occur");
    println!("replayed {} filter cases ({passes} pass), {parsed} of them also from raw bytes", cases.len());
}

// --- long codes -------------------------------------------------------------------

/// The model's code worlds (`code_world` with the mesh that never ends):
/// "plain", and "frozen" where the minter pop is frozen.
fn code_world(name: &str) -> (Vec<Object>, BTreeMap<Id, Local>) {
    let v = vectors();
    let setup = &v["code_setup"][name];
    let objs = setup["objects"].as_array().unwrap().iter().filter_map(object).collect();
    (objs, locals(&setup["local"]))
}

/// The model's `SERVICES` for the services a code asks a guest to open.
fn guest_port(d: &str, svc: &str) -> u16 {
    match (d, svc) {
        ("solo" | "ana" | "phone", "jupyter") => 8888,
        other => panic!("no guest service {other:?}"),
    }
}

fn item(v: &Value) -> Item {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "connect" => Item::Connect(st(a.last().unwrap())),
        x => Item::Use(verb(x)),
    }
}

fn life(v: &Value) -> Life {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "for" => Life::For(time(&a[1])),
        "until" => Life::Until(time(&a[1])),
        "keep" => Life::Keep,
        k => panic!("life {k}"),
    }
}

fn offer(v: &Value) -> Vec<(Item, Id)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let o = o.as_array().unwrap();
            let it = match o[0].as_str().unwrap() {
                "connect" => Item::Connect(st(&o[2])),
                x => Item::Use(verb(x)),
            };
            (it, st(&o[1]))
        })
        .collect()
}

fn ask_items(v: &Value) -> Vec<Item> {
    v.as_array().unwrap().iter().map(item).collect()
}

fn code(v: &Value) -> Code {
    let a = v.as_array().unwrap();
    Code {
        id: st(&a[1]),
        minter: st(&a[2]),
        minter_key: st(&a[3]),
        offer: offer(&a[4]),
        ask: ask_items(&a[5]),
        life: life(&a[6]),
        expires: time(&a[7]),
    }
}

fn code_state(v: &Value) -> Option<CodeState> {
    match v {
        Value::Null => None,
        Value::Array(a) if a[0] == "fresh" => Some(CodeState::Fresh),
        Value::Array(a) if a[0] == "redeemed" => Some(CodeState::Redeemed(st(&a[1]))),
        x => panic!("code state {x}"),
    }
}

/// The model writes "until revoked" as 10**6; the engine's is `FOREVER`.
const MODEL_FOREVER: Time = 1_000_000;

fn model_time(o: Object) -> Object {
    let t = |u: Time| if u == FOREVER { MODEL_FOREVER } else { u };
    match o {
        Object::Pair { target, subject, until, introduced_by, signer } => {
            Object::Pair { target, subject, until: t(until), introduced_by, signer }
        }
        Object::Grant(g) => Object::Grant(Grant { until: t(g.until), ..g }),
        Object::Publish { device, service, name, port, until, at, signer } => {
            Object::Publish { device, service, name, port, until: t(until), at, signer }
        }
        o => o,
    }
}

fn sorted(o: Vec<Object>) -> Vec<Object> {
    let mut o: Vec<Object> = o.into_iter().map(model_time).collect();
    o.sort_by_key(|x| format!("{x:?}"));
    o
}

fn object_set(v: &Value) -> Vec<Object> {
    sorted(v.as_array().unwrap().iter().map(|x| object(x).unwrap()).collect())
}

#[test]
fn every_long_code_case_matches_the_model() {
    let v = vectors();
    let w = world();
    let worlds: BTreeMap<&str, (Vec<Object>, BTreeMap<Id, Local>)> =
        ["plain", "frozen"].into_iter().map(|n| (n, code_world(n))).collect();
    let rows = v["codes"].as_array().unwrap();
    let (mut mints, mut redeems, mut refusals, mut activations) = (0, 0, BTreeSet::new(), 0);
    for (i, r) in rows.iter().enumerate() {
        let want = &r["result"];
        match r["kind"].as_str().unwrap() {
            "mint" => {
                let (objs, local) = &worlds[r["world"].as_str().unwrap()];
                let e = Engine::new(objs, local, &w, time(&r["now"]));
                let minter = st(&r["minter"]);
                let draft = Code {
                    id: "c1".into(),
                    minter_key: format!("key:{minter}"),
                    minter,
                    offer: offer(&r["offer"]),
                    ask: ask_items(&r["ask"]),
                    life: life(&r["life"]),
                    expires: time(&r["expires"]),
                };
                let got = codes::mint(&e, draft);
                match (&got, want.as_str()) {
                    (Err(x), Some(w)) => {
                        assert_eq!(x.as_str(), w, "mint row {i}");
                        refusals.insert(w.to_string());
                    }
                    (Ok(c), None) => assert_eq!(*c, code(want), "mint row {i}"),
                    _ => panic!("mint row {i}: got {got:?}, model {want}"),
                }
                mints += 1;
            }
            "redeem" => {
                let c = code(&r["code"]);
                let accepted = ask_items(&r["accepted"]);
                let guest = st(&r["guest"]);
                let guest_key = format!("key:{guest}");
                let peer_key = st(&r["peer_key"]);
                let mut state = code_state(&r["state"]);
                let published: Vec<Id> = r["published"].as_array().unwrap().iter().map(st).collect();
                let red = Redemption {
                    at: time(&r["at"]),
                    guest: &guest,
                    guest_key: &guest_key,
                    peer_key: &peer_key,
                    accepted: &accepted,
                    published: &published,
                };
                if let Value::Array(act) = &r["activated"] {
                    // what the redemption screen shows each side: the grants the new pair lets apply
                    let (objs, local) = &worlds["plain"];
                    let e = Engine::new(objs, local, &w, time(&r["at"]));
                    let grants = |v: &Value| -> Vec<Object> { object_set(v) };
                    let got = |t: &str, s: &str| sorted(codes::activated(&e, t, s).into_iter().map(Object::Grant).collect());
                    assert_eq!(got(&c.minter, &guest), grants(&act[0]), "redeem row {i}: the minter's activated grants");
                    assert_eq!(got(&guest, &c.minter), grants(&act[1]), "redeem row {i}: the guest's activated grants");
                    activations += usize::from(!act[0].as_array().unwrap().is_empty() || !act[1].as_array().unwrap().is_empty());
                }
                let got = codes::redeem(&mut state, &c, &red, &|svc| guest_port(&guest, svc));
                assert_eq!(state, code_state(&r["state_after"]), "redeem row {i}: the minter's state for the code");
                match (got, want.as_str()) {
                    (Err(x), Some(w)) => {
                        assert_eq!(x.as_str(), w, "redeem row {i}");
                        refusals.insert(w.to_string());
                    }
                    (Ok((mine, theirs)), None) => {
                        assert_eq!(sorted(mine), object_set(&want[0]), "redeem row {i}: the minter's objects");
                        assert_eq!(sorted(theirs), object_set(&want[1]), "redeem row {i}: the guest's objects");
                    }
                    (got, _) => panic!("redeem row {i}: got {got:?}, model {want}"),
                }
                redeems += 1;
            }
            k => panic!("code row kind {k}"),
        }
    }
    // Not vacuous: both kinds, and every refusal.
    assert!(mints > 0 && redeems > 0);
    let all =
        ["FROZEN", "EXPIRES", "LIFE", "SCOPE", "UNPUBLISHED", "IMPOSTOR", "USED", "EXPIRED", "SELF", "UNSHOWN", "TAKEN"];
    assert!(activations > 0, "some redemption must activate an earlier grant");
    assert_eq!(refusals, all.iter().map(|x| x.to_string()).collect(), "every refusal must occur");
    println!("replayed {mints} mints and {redeems} redemptions; refusals {refusals:?}");
}

/// The demo, from the engine's side: the Mac borrows a box for 2 hours with a
/// long code; the box lets it in until then, and then not; the code works
/// once, only from the Mac's key, and never touches the box's other shares.
#[test]
fn a_borrowed_box_lets_the_minter_in_until_the_code_ends() {
    let w = world();
    let (objs, local) = code_world("plain");
    let mac = Engine::new(&objs, &local, &w, 0);
    let ask = vec![Item::Use(Verb::Shell), Item::Connect("jupyter".into())];
    let draft = Code {
        id: "c1".into(),
        minter: "mac".into(),
        minter_key: "key:mac".into(),
        offer: vec![],
        ask: ask.clone(),
        life: Life::For(2),
        expires: 3,
    };
    let c = codes::mint(&mac, draft).unwrap();
    let none: Vec<Id> = vec![];
    let red = |at, peer_key| Redemption { at, guest: "solo", guest_key: "key:solo", peer_key, accepted: &ask, published: &none };
    let mut state = Some(CodeState::Fresh);
    assert_eq!(codes::redeem(&mut state, &c, &red(1, "key:eve"), &|_| 8888), Err(codes::Refusal::Impostor));
    assert_eq!(state, Some(CodeState::Fresh), "an impostor changes nothing");
    let (mine, theirs) = codes::redeem(&mut state, &c, &red(1, "key:mac"), &|_| 8888).unwrap();
    assert_eq!(state, Some(CodeState::Redeemed("key:solo".into())), "the minter sees who redeemed it");
    assert_eq!(codes::redeem(&mut state, &c, &red(1, "key:mac"), &|_| 8888), Err(codes::Refusal::Used));
    assert_eq!(codes::redeem(&mut None, &c, &red(1, "key:mac"), &|_| 8888), Err(codes::Refusal::Used));
    let all: Vec<Object> = objs.iter().cloned().chain(mine).chain(theirs).collect();
    let sid = codes::code_service("key:mac", "c1", "jupyter");
    let jupyter = Ask::Connect(Service::Named(sid.clone()));
    // the same minter's next code with the same ID: the guest refuses it
    let published = vec![sid.clone()];
    let again = Redemption { at: 1, guest: "solo", guest_key: "key:solo", peer_key: "key:mac", accepted: &ask, published: &published };
    assert_eq!(codes::redeem(&mut Some(CodeState::Fresh), &c, &again, &|_| 8888), Err(codes::Refusal::Taken));
    // pop's earlier code (the same code ID, another minter) keeps its own share
    let earlier = Ask::Connect(Service::Named(codes::code_service("key:pop", "c1", "jupyter")));
    for (now, want) in [(1, true), (2, true), (3, false)] {
        let e = Engine::new(&all, &local, &w, now);
        assert_eq!(e.decide("solo", "mac", &Ask::Use(Verb::Shell)).0, want, "shell at {now}");
        assert_eq!(e.decide("solo", "mac", &jupyter).0, want, "jupyter at {now}");
        assert!(!e.decide("solo", "pop", &Ask::Use(Verb::Shell)).0, "a third device at {now}");
        // ana's grant on solo's own (never published) jupyter stays dormant
        assert!(!e.decide("solo", "ana", &Ask::Connect(Service::Named("jupyter".into()))).0, "ana at {now}");
        assert_eq!(e.port_allowed("solo", "mac", 8888).0, want, "the filter at {now}");
        assert!(e.decide("solo", "pop", &earlier).0, "pop's earlier code share at {now}");
        assert!(e.port_allowed("solo", "pop", 8888).0, "pop through the filter at {now}");
    }
    let mut fresh = Some(CodeState::Fresh);
    assert_eq!(codes::redeem(&mut fresh, &c, &red(3, "key:mac"), &|_| 8888), Err(codes::Refusal::Expired));
}

// --- names ------------------------------------------------------------------------

#[test]
fn every_name_case_matches_the_model() {
    let v = vectors();
    let rows = v["names"].as_array().unwrap();
    let mut kinds = BTreeSet::new();
    for (i, r) in rows.iter().enumerate() {
        let services: Vec<(Id, Id, String)> = r["services"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (st(&s[0]), st(&s[1]), st(&s[2])))
            .collect();
        let pets: BTreeMap<Id, String> = r["petnames"].as_object().unwrap().iter().map(|(d, p)| (d.clone(), st(p))).collect();
        let got = names::resolve(r["query"].as_str().unwrap(), &services, &pets);
        let want = match &r["result"] {
            Value::Null => None,
            Value::Array(a) if a[0] == "dev" => Some(Resolved::Device(st(&a[1]))),
            Value::Array(a) => Some(Resolved::Service(st(&a[1]), st(&a[2]))),
            x => panic!("name result {x}"),
        };
        assert_eq!(got, want, "name row {i}: {r}");
        kinds.insert(match &got {
            None => 0,
            Some(Resolved::Device(_)) => 1,
            Some(Resolved::Service(..)) => 2,
        });
    }
    assert_eq!(kinds.len(), 3, "every kind of answer must occur");
    println!("replayed {} name cases", rows.len());
}
