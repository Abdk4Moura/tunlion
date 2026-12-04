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
        listening: [("pop", ports(&[8096, 22, 9000])), ("dovm", ports(&[8080, 5432])), ("mac", ports(&[3000, 22]))]
            .into_iter()
            .map(|(d, p)| (d.to_string(), p))
            .collect(),
        interfaces,
        overlays: vec!["100.64.0.0/10".parse().unwrap(), "fd7a:115c:a1e0::/48".parse().unwrap()],
        window: 24,
        hour: 1,
    }
}

/// SERVICES: the port behind each published service name.
fn service_port(d: &str, svc: &str) -> u16 {
    match (d, svc) {
        ("pop", "jellyfin") => 8096,
        ("pop", "ssh") => 22,
        ("dovm", "web") => 8080,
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

fn grant_verb(v: &str) -> GrantVerb {
    match v {
        "connect" => GrantVerb::Connect,
        _ if v.starts_with("route:") => GrantVerb::Route(v["route:".len()..].parse().unwrap()),
        _ => GrantVerb::Use(verb(v)),
    }
}

fn grant(a: &[Value]) -> Grant {
    let verb = grant_verb(a[2].as_str().unwrap());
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
        "publish" => {
            let (d, svc) = (st(&a[1]), st(&a[2]));
            let port = service_port(&d, &svc);
            Object::Publish { device: d, service: svc, port, signer: signer(last) }
        }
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
        // ["request", id, ["dev", asker], verb, target, until, at, signer]
        "request" => Object::Request {
            id: st(&a[1]),
            from: st(&a[2].as_array().unwrap()[1]),
            verb: grant_verb(a[3].as_str().unwrap()),
            target: target(&a[4]),
            until: time(&a[5]),
            at: time(&a[6]),
            signer: signer(last),
        },
        // ["answer", request id, [verb, target, until] or null, at, signer]
        "answer" => Object::Answer {
            request: st(&a[1]),
            scope: a[2].as_array().map(|sc| Scope {
                verb: grant_verb(sc[0].as_str().unwrap()),
                target: target(&sc[1]),
                until: time(&sc[2]),
            }),
            at: time(&a[3]),
            signer: signer(last),
        },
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
    assert_eq!(rows.len(), 217, "row count changed; regenerate and update");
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
    assert_eq!(cases.len(), 8720, "filter case count changed; regenerate and update");
    assert!(passes > 0 && passes < cases.len(), "both verdicts must occur");
    println!("replayed {} filter cases ({passes} pass), {parsed} of them also from raw bytes", cases.len());
}

#[test]
fn every_request_case_matches_the_model() {
    let v = vectors();
    let setup = &v["requests_setup"];
    let base: Vec<Object> = setup["objects"].as_array().unwrap().iter().filter_map(object).collect();
    let local = locals(&setup["local"]);
    let w = world();
    let rows = v["requests"].as_array().unwrap();
    let (mut shown, mut allowed, mut failures) = (0, 0, Vec::new());
    for (i, r) in rows.iter().enumerate() {
        let mut objs = base.clone();
        objs.extend(r["extra"].as_array().unwrap().iter().filter_map(object));
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        let mut want: Vec<String> = r["open"].as_array().unwrap().iter().map(st).collect();
        want.sort();
        let got = e.open_requests("pop");
        if got != want {
            failures.push(format!("row {i}: open {got:?}, model {want:?}"));
        }
        shown += got.len();
        for d in r["decisions"].as_array().unwrap() {
            let d = d.as_array().unwrap();
            let (allow, reason) = e.decide(&st(&d[0]), &st(&d[1]), &ask(d[2].as_str().unwrap(), &d[3]));
            if (allow, reason.as_str()) != (d[4].as_bool().unwrap(), d[5].as_str().unwrap()) {
                failures.push(format!("row {i} {d:?}: got ({allow}, {})", reason.as_str()));
            }
            allowed += usize::from(allow);
        }
    }
    assert!(failures.is_empty(), "{} request cases differ:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(rows.len(), 169, "request case count changed; regenerate and update");
    assert!(shown > 0 && allowed > 0, "requests must show and answers must allow");
    println!("replayed {} request cases ({shown} open requests, {allowed} allows)", rows.len());
}

fn grantee_json(g: &Grantee) -> Value {
    match g {
        Grantee::Device(d) => serde_json::json!(["dev", d]),
        Grantee::Group(x) => serde_json::json!(["group", x]),
        Grantee::All => serde_json::json!(["all"]),
        Grantee::Mesh(m) => serde_json::json!(["mesh", m]),
    }
}

#[test]
fn every_device_view_matches_the_model() {
    let v = vectors();
    let w = world();
    let rows = v["views"].as_array().unwrap();
    let mut failures = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let objs: Vec<Object> = r["objects"].as_array().unwrap().iter().filter_map(object).collect();
        let local = locals(&r["local"]);
        let e = Engine::new(&objs, &local, &w, time(&r["now"]));
        for (t, lines) in r["views"].as_object().unwrap() {
            let got = e.view(t);
            let want = lines.as_object().unwrap();
            assert_eq!(got.len(), want.len(), "row {i} {t}: line count");
            for line in &got {
                let key = match &line.subject {
                    Subject::Verb(Verb::Files) => "files".to_string(),
                    Subject::Verb(Verb::Folders) => "folders".to_string(),
                    Subject::Verb(Verb::Shell) => "shell".to_string(),
                    Subject::Service(s) => format!("svc:{s}"),
                };
                let m = want[&key].as_array().unwrap();
                let mut who: Vec<String> = line.who.iter().map(|(g, u)| serde_json::json!([grantee_json(g), u]).to_string()).collect();
                let mut want_who: Vec<String> = m[1].as_array().unwrap().iter().map(|x| x.to_string()).collect();
                who.sort();
                want_who.sort();
                let mut exc: Vec<String> = line.exceptions.iter().map(|(s, u)| serde_json::json!([s, u]).to_string()).collect();
                let mut want_exc: Vec<String> = m[2].as_array().unwrap().iter().map(|x| x.to_string()).collect();
                exc.sort();
                want_exc.sort();
                if line.state.as_str() != m[0].as_str().unwrap() || who != want_who || exc != want_exc {
                    failures.push(format!("row {i} {t} {key}: got {} {who:?} {exc:?}, model {m:?}", line.state.as_str()));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} view lines differ:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(rows.len(), 4, "view case count changed; regenerate and update");
}

#[test]
fn every_rule_typing_and_posture_matches_the_model() {
    use tunlion_access::rules::{group_kinds, rule_ok, GroupKind, Posture};
    let v = vectors();
    let r = &v["rules"];
    let kinds = r["kinds"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(g, k)| (g.clone(), if k == "devices" { GroupKind::Devices } else { GroupKind::Services }))
        .collect();
    let rows = r["rows"].as_array().unwrap();
    let mut refused = 0;
    for row in rows {
        let row = row.as_array().unwrap();
        let (from, verb, tgt) = (grantee(&row[0]), grant_verb(row[1].as_str().unwrap()), target(&row[2]));
        let got = rule_ok(&from, &verb, &tgt, &kinds);
        assert_eq!(got.is_none(), row[3].as_bool().unwrap(), "{row:?}: {got:?}");
        refused += usize::from(got.is_some());
    }
    assert_eq!(rows.len(), 160);
    assert!(refused > 0 && refused < rows.len());
    for (name, grants) in r["postures"].as_object().unwrap() {
        // "until revoked": the model writes its FOREVER, the engine its own
        let want: Vec<Grant> = grants
            .as_array()
            .unwrap()
            .iter()
            .map(|g| Grant { until: FOREVER, ..grant(g.as_array().unwrap()) })
            .collect();
        assert!(grants.as_array().unwrap().iter().all(|g| g[4] == 1_000_000));
        assert_eq!(Posture::parse(name).unwrap().grants(&Signer::credential("pk1")), want, "posture {name}");
    }
    // the store's own tags type the groups
    let objs = vec![
        Object::Tag { device: "pop".into(), group: "servers".into(), signer: Signer::credential("pk1") },
        Object::SvcTag { device: "pop".into(), service: "jellyfin".into(), group: "media".into(), signer: Signer::credential("pk1") },
    ];
    let k = group_kinds(&objs);
    assert_eq!(k["servers"], GroupKind::Devices);
    assert_eq!(k["media"], GroupKind::Services);
}
