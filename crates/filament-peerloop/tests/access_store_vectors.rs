//! Bridges every object in `proofs/object_vectors.json` through
//! `filament_peerloop::access_store::bridge_store` into
//! `tunlion_access::Engine` and checks allowed and denied decisions.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use filament_peerloop::access_store::{bridge_store, device_id, LocalState};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use tunlion_access::{
    Ask, Engine, Interfaces, Ports, Prefix as AccessPrefix, Reason, Service, Verb,
};
use tunlion_objects::{
    owner_fingerprint, redeem_bytes, Alg, BatchItem, CredKind, Credential, Ed25519, Grant,
    GrantVerb, Grantee, Hash, Inserted, KeyId, Object, Prefix, PublicKey, Signed, Store, Target,
    Verb as ObjVerb, Verifier,
};

const VECTORS: &str = include_str!("../../../proofs/object_vectors.json");
const ACCESS_VECTORS: &str = include_str!("../../../proofs/access_vectors.json");

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn seed_key(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    (kp, pk)
}

fn sign_as(obj: Object, seed: u8) -> Vec<u8> {
    let (kp, pk) = seed_key(seed);
    Signed::sign(obj, PublicKey::ed25519(pk), |m| kp.sign(m).as_ref().to_vec()).encode()
}

fn load_vector_store() -> (Store, u64) {
    let d: Json = serde_json::from_str(VECTORS).unwrap();
    let root: Hash = unhex(d["owner_fp"].as_str().unwrap());
    let now = d["now"].as_u64().unwrap();
    let mut store = Store::new(root);
    let objs = d["objects"].as_array().unwrap();
    assert_eq!(objs.len(), 54);
    for entry in objs {
        let name = entry["name"].as_str().unwrap();
        let raw = hex::decode(entry["bytes"].as_str().unwrap()).unwrap();
        let expected_hash: Hash = unhex(entry["hash"].as_str().unwrap());
        assert_eq!(
            store.insert(&raw, &Ed25519),
            Ok(Inserted::New(expected_hash)),
            "vector insert failed for {name}"
        );
    }
    assert_eq!(owner_fingerprint(&PublicKey::ed25519(seed_key(1).1)), root);
    (store, now)
}

#[test]
fn vector_store_bridges_into_access_engine_decisions() {
    let (base_store, now) = load_vector_store();
    let pop = seed_key(11).1;
    let mac = seed_key(10).1;
    let x1 = seed_key(13).1;
    let eve = seed_key(99).1;

    let mut local_pop = LocalState::default();
    local_pop.set_root_hash(*base_store.root());
    local_pop.last_heard = now + 100;
    local_pop.explicit_only = Some(false);

    // Base vector bridge: POP is enrolled forever, batch freezes X1, phrase freezes MAC.
    let base_bridge = bridge_store(
        &base_store,
        Some(&pop),
        &local_pop,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now + 100,
    );
    let eng_base = Engine::new(
        &base_bridge.objects,
        &base_bridge.local,
        &base_bridge.world,
        (now + 100) as i64,
    );
    let pop_id = device_id(&pop);
    let mac_id = device_id(&mac);
    let x1_id = device_id(&x1);
    let eve_id = device_id(&eve);

    assert_eq!(
        eng_base.decide(&pop_id, &x1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Freeze),
        "X1 removed/frozen via batch must be refused"
    );
    assert_eq!(
        eng_base.decide(&pop_id, &mac_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Freeze),
        "the phrase's (rank-3) freeze on MAC cannot be undone by unfreeze"
    );
    assert_eq!(
        eng_base.decide(&pop_id, &eve_id, &Ask::Use(Verb::Folders)),
        (false, Reason::NoChain),
        "unintroduced outsider must be refused fail-closed"
    );
    assert_eq!(
        eng_base.decide(
            &pop_id,
            &eve_id,
            &Ask::Route(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
        ),
        (false, Reason::NoChain),
        "unintroduced outsider route is refused"
    );
}

#[test]
fn vector_store_with_cast_enrolments_exercises_all_bridged_rules() {
    let (mut store, now) = load_vector_store();
    let mac = seed_key(10).1;
    let pop = seed_key(11).1;
    let dvps = seed_key(12).1;
    let x1 = seed_key(13).1;
    let ci1 = seed_key(14).1;
    let ana = seed_key(20).1;
    let eve = seed_key(99).1;

    // Enrol DVPS (and tag it "laptops") and pair EVE so batch, grant-folders-all, never,
    // redeem (recorded by DVPS), pair-introduced (introduced_by DVPS), and outsider/fail-closed
    // paths all exercise real bridged objects from proofs/object_vectors.json.
    for raw in [
        sign_as(Object::Enrol { device: dvps, until: None, name: None }, 1),
        sign_as(Object::Tag { device: dvps, group: [0x11; 16], nonce: [0; 16] }, 1),
        sign_as(
            Object::Pair { subject: eve, until: Some(now + 10_000), introduced_by: None },
            11,
        ),
    ] {
        store.insert(&raw, &Ed25519).unwrap();
    }

    let mut local_pop = LocalState::default();
    local_pop.set_root_hash(*store.root());
    local_pop.last_heard = now + 100;
    local_pop.explicit_only = Some(false);

    let bridged = bridge_store(
        &store,
        Some(&pop),
        &local_pop,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now + 100,
    );
    let pop_id = device_id(&pop);
    let mac_id = device_id(&mac);
    let dvps_id = device_id(&dvps);
    let ci1_id = device_id(&ci1);
    let x1_id = device_id(&x1);
    let ana_id = device_id(&ana);
    let eve_id = device_id(&eve);

    let eng = Engine::new(&bridged.objects, &bridged.local, &bridged.world, (now + 100) as i64);

    // Owner-enrolled DVPS gets Folders (grant-folders-all) and Files (from Batch second item).
    assert_eq!(
        eng.decide(&pop_id, &dvps_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    assert_eq!(
        eng.decide(&pop_id, &dvps_id, &Ask::Use(Verb::Files)),
        (true, Reason::Grant),
    );
    // Owner Never(POP, Shell) refuses DVPS even if grant-shell-group exists.
    assert_eq!(
        eng.decide(&pop_id, &dvps_id, &Ask::Use(Verb::Shell)),
        (false, Reason::Never),
    );
    // Un-granted route fails closed (and grant-route-v4 + revoke keeps MAC refused).
    assert_eq!(
        eng.decide(
            &pop_id,
            &dvps_id,
            &Ask::Route(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
        ),
        (false, Reason::NoGrant),
    );
    assert_eq!(
        eng.decide(&pop_id, &mac_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Freeze),
    );

    // Paired outsider EVE is refused FailClosed when last_heard is stale, and Outsider on Route.
    assert_eq!(
        eng.decide(
            &pop_id,
            &eve_id,
            &Ask::Route(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
        ),
        (false, Reason::Outsider),
    );
    let mut stale_pop = local_pop.clone();
    stale_pop.last_heard = 0;
    let stale_bridge = bridge_store(
        &store,
        Some(&pop),
        &stale_pop,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now + 100,
    );
    let eng_stale = Engine::new(
        &stale_bridge.objects,
        &stale_bridge.local,
        &stale_bridge.world,
        (now + 100) as i64,
    );
    assert_eq!(
        eng_stale.decide(&pop_id, &eve_id, &Ask::Use(Verb::Folders)),
        (false, Reason::FailClosed),
    );

    // Key-joined CI1 (groups: ["ci", "runners"]) via authkey + redeem (recorded by DVPS):
    // Grantee::All (`grant-folders-all`) covers every live mesh member, so CI1 gets
    // Folders like an owner-enrolled device while it is in the mesh.
    assert_eq!(
        eng.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    // With an explicit group grant to `"ci"`, CI1 is allowed before Left(now+600) and
    // refused with Cascade at now+600 when Left ends its membership.
    store
        .insert(
            &sign_as(
                Object::Grant(Grant { accounts: None,
                    intro: None,
                    from: Grantee::Group(tunlion_objects::test_group("ci")),
                    verb: GrantVerb::Use(ObjVerb::Folders),
                    target: Target::Device(pop),
                    until: None,
                }),
                1,
            ),
            &Ed25519,
        )
        .unwrap();
    let bridged_ci = bridge_store(
        &store,
        Some(&pop),
        &local_pop,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now + 100,
    );
    let eng_ci = Engine::new(
        &bridged_ci.objects,
        &bridged_ci.local,
        &bridged_ci.world,
        (now + 100) as i64,
    );
    assert_eq!(
        eng_ci.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    let eng_after_left = Engine::new(
        &bridged_ci.objects,
        &bridged_ci.local,
        &bridged_ci.world,
        (now + 600) as i64,
    );
    assert_eq!(
        eng_after_left.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Cascade),
    );

    // Frozen/removed X1 (batch + remove) stays refused even after other objects apply.
    assert_eq!(
        eng.decide(&pop_id, &x1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Freeze),
    );

    // Pair-introduced ANA + publish("jellyfin") + request + answer-allow allows Connect.
    assert_eq!(
        eng.decide(&pop_id, &ana_id, &Ask::Connect(Service::Named("jellyfin".into()))),
        (true, Reason::Grant),
    );
}

// ---- proofs/access_vectors.json replay through Store + bridge_store ----

const MODEL_DEVICES: [&str; 10] =
    ["mac", "pop", "dvps", "phone", "x1", "ci1", "ana", "bob", "eve", "solo"];

struct ReplayVerifier;

impl Verifier for ReplayVerifier {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        match key.alg {
            Alg::Ed25519 => UnparsedPublicKey::new(&ED25519, &key.key)
                .verify(message, signature)
                .is_ok(),
            Alg::P256 => {
                if key.key.len() != 33 {
                    return false;
                }
                UnparsedPublicKey::new(&ED25519, &key.key[1..])
                    .verify(message, signature)
                    .is_ok()
            }
        }
    }
}

fn label_seed(tag: &str, name: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tunlion/access-vectors-replay/v1\0");
    h.update(tag.as_bytes());
    h.update([0]);
    h.update(name.as_bytes());
    h.finalize().into()
}

fn model_keypair(tag: &str, name: &str) -> Ed25519KeyPair {
    let seed = label_seed(tag, name);
    Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}

fn model_device_key(name: &str) -> [u8; 32] {
    model_keypair("dev", name)
        .public_key()
        .as_ref()
        .try_into()
        .unwrap()
}

fn model_hash(name: &str) -> Hash {
    label_seed("hash", name)
}

fn model_key_id(name: &str) -> KeyId {
    let h = label_seed("keyid", name);
    h[..8].try_into().unwrap()
}

fn model_auth_pub(name: &str) -> [u8; 32] {
    model_keypair("auth", name)
        .public_key()
        .as_ref()
        .try_into()
        .unwrap()
}

fn model_signer(name: &str) -> (PublicKey, Ed25519KeyPair) {
    if MODEL_DEVICES.contains(&name) {
        let kp = model_keypair("dev", name);
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (PublicKey::ed25519(pk), kp)
    } else if name == "phrase" {
        let kp = model_keypair("cred", name);
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (PublicKey::ed25519(pk), kp)
    } else if matches!(name, "okmac" | "okphone" | "okT" | "okZ" | "okY") {
        let kp = model_keypair("cred", name);
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (PublicKey::ed25519(pk), kp)
    } else {
        // Rank-2 non-phrase credentials (e.g. pk1, pk2, pkT) use CredKind::Passkey / Alg::P256.
        let kp = model_keypair("cred", name);
        let mut p256 = Vec::with_capacity(33);
        p256.push(0x02);
        p256.extend_from_slice(kp.public_key().as_ref());
        (PublicKey { alg: Alg::P256, key: p256 }, kp)
    }
}

/// The model's HELD_ON: the device the cast's declaration of a key names.
fn cast_holder(name: &str) -> Option<&'static str> {
    match name {
        "pkmac" | "okmac" => Some("mac"),
        "pkphone" | "okphone" => Some("phone"),
        "okT" => Some("eve"),
        _ => None,
    }
}

/// One declaration of the model's credential `name`: the kind its declared
/// rank names (3 the phrase, 2 a passkey, 1 an owner-device key) and the
/// device it says holds the key (a 5-tuple names it; a 4-tuple takes the
/// cast's). An owner-device key always names one on the wire: where the model
/// names none, it is held on a device of its own name, which no query asks
/// about and nothing cuts.
fn model_credential(name: &str, rank: u8, holder: Option<&str>) -> Option<Credential> {
    let (key, _) = model_signer(name);
    let kind = match rank {
        3 => CredKind::Phrase,
        2 => CredKind::Passkey,
        _ => CredKind::Device,
    };
    let held_on = match kind {
        CredKind::Phrase => None,
        CredKind::Passkey => holder.map(model_device_key),
        CredKind::Device => Some(model_device_key(holder.unwrap_or(name))),
    };
    Some(Credential { kind, key, label: name.to_string(), held_on })
}

fn py_json_str(v: &Json) -> String {
    match v {
        Json::Array(a) => format!("[{}]", a.iter().map(py_json_str).collect::<Vec<_>>().join(", ")),
        Json::Object(_) => panic!("unexpected map in access_vectors object"),
        other => other.to_string(),
    }
}

fn model_batch_digest_ok(items: &Json, digest: &Json) -> bool {
    let Some(hex_digest) = digest.as_str() else {
        return false;
    };
    let h = hex::encode(Sha256::digest(py_json_str(items).as_bytes()));
    h.len() >= hex_digest.len() && h[..hex_digest.len()] == *hex_digest
}

fn parse_access_verb(s: &str) -> Verb {
    match s {
        "files" => Verb::Files,
        "folders" => Verb::Folders,
        "shell" => Verb::Shell,
        other => panic!("unexpected verb {other}"),
    }
}

fn parse_obj_verb(s: &str) -> ObjVerb {
    match s {
        "files" => ObjVerb::Files,
        "folders" => ObjVerb::Folders,
        "shell" => ObjVerb::Shell,
        other => panic!("unexpected verb {other}"),
    }
}

fn parse_prefix(cidr: &str) -> Prefix {
    let p: AccessPrefix = cidr.parse().expect("valid model prefix");
    Prefix::new(p.addr, p.len).expect("clean host bits in model prefix")
}

thread_local! {
    /// The row's own mesh: the model's "M" is the mesh the row's genesis
    /// roots, whose id is the owner fingerprint (what `bridge_store` calls
    /// `own_mesh`). Any other mesh name is a linked mesh.
    static OWN_MESH: std::cell::Cell<Option<Hash>> = const { std::cell::Cell::new(None) };
}

fn parse_grantee(v: &Json) -> Grantee {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "dev" => Grantee::Device(model_device_key(a[1].as_str().unwrap())),
        "group" => Grantee::Group(tunlion_objects::test_group(a[1].as_str().unwrap())),
        "all" => Grantee::All,
        "default" => Grantee::Default,
        "pattern" => Grantee::Pattern(a[1].as_str().unwrap().to_string()),
        "mesh" => {
            let name = a[1].as_str().unwrap();
            match OWN_MESH.with(|m| m.get()) {
                Some(own) if name == "M" => Grantee::Mesh(own),
                _ => Grantee::Mesh(model_hash(name)),
            }
        }
        other => panic!("unexpected grantee {other}"),
    }
}

fn parse_target(v: &Json) -> Target {
    let a = v.as_array().unwrap();
    match a[0].as_str().unwrap() {
        "dev" => Target::Device(model_device_key(a[1].as_str().unwrap())),
        "all" => Target::All,
        "group" => Target::Group(tunlion_objects::test_group(a[1].as_str().unwrap())),
        "svc" => Target::Service(
            model_device_key(a[1].as_str().unwrap()),
            a[2].as_str().unwrap().to_string(),
        ),
        "svcgroup" => Target::ServiceGroup(tunlion_objects::test_group(a[1].as_str().unwrap())),
        "default" => Target::Default,
        "pattern" => Target::Pattern(a[1].as_str().unwrap().to_string()),
        other => panic!("unexpected target {other}"),
    }
}

fn parse_grant(a: &[Json]) -> Grant {
    let v = a[2].as_str().unwrap();
    let verb = match v {
        "connect" => GrantVerb::Connect,
        _ if v.starts_with("route:") => GrantVerb::Route(parse_prefix(&v["route:".len()..])),
        _ => GrantVerb::Use(parse_obj_verb(v)),
    };
    // ("grant", frm, verb, tgt, until, intro, s): made under the pair
    // `intro`, named by its hash. A pair the wire cannot carry (signed by a
    // device other than its target) names a hash no store holds.
    let intro = (a.len() == 7).then(|| build_model_signed(&a[5]).map_or([0xEE; 32], |p| p.hash()));
    Grant { accounts: None,
        intro,
        from: parse_grantee(&a[1]),
        verb,
        target: parse_target(&a[3]),
        until: Some(a[4].as_u64().unwrap()),
    }
}

fn model_service_port(dev: &str, svc: &str) -> u16 {
    match (dev, svc) {
        ("pop", "jellyfin") => 8096,
        ("pop", "ssh") => 22,
        ("dvps", "web") => 8080,
        ("mac", "dev") => 3000,
        other => panic!("unexpected model service {other:?}"),
    }
}

fn sort_groups_cbor(gs: Vec<String>) -> Vec<tunlion_objects::GroupId> {
    let mut ids: Vec<tunlion_objects::GroupId> = gs.iter().map(|g| tunlion_objects::test_group(g)).collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The model names its groups by their ids (`laptops`, `servers`, `ci`,
/// `media`): in the store each is made with that name, by the phrase.
fn cast_group_makes() -> Vec<Vec<u8>> {
    let (pk, kp) = model_signer("phrase");
    ["laptops", "servers", "ci", "media"]
        .iter()
        .map(|g| {
            let o = Object::GroupMake { group: tunlion_objects::test_group(g), name: g.to_string() };
            Signed::sign(o, pk.clone(), |m| kp.sign(m).as_ref().to_vec()).encode()
        })
        .collect()
}

fn build_model_signed(v: &Json) -> Option<Signed> {
    let a = v.as_array().unwrap();
    let k = a[0].as_str().unwrap();
    let signer_name = if k == "genesis" {
        a[1].as_str().unwrap()
    } else {
        a.last().unwrap().as_str().unwrap()
    };
    let (signer_pk, signer_kp) = model_signer(signer_name);
    let obj = match k {
        "genesis" => {
            let name = a[1].as_str().unwrap();
            Object::Genesis { cred: model_credential(name, a[2].as_u64().unwrap() as u8, cast_holder(name))? }
        }
        "cred_add" => {
            let name = a[1].as_str().unwrap();
            let holder = if a.len() == 5 { a[3].as_str() } else { cast_holder(name) };
            Object::CredAdd { cred: model_credential(name, a[2].as_u64().unwrap() as u8, holder)? }
        }
        "cred_rm" => {
            let (target_pk, _) = model_signer(a[1].as_str().unwrap());
            // ("cred_rm", c, keep, s) names the keys the removal keeps
            let keep = if a.len() == 4 {
                a[2].as_array().unwrap().iter().map(|k| model_signer(k.as_str().unwrap()).0).collect()
            } else {
                Vec::new()
            };
            Object::CredRm { key: target_pk, keep }
        }
        "mesh" => Object::Mesh { window: 24, until: Some(a[1].as_u64().unwrap()) },
        // The model's NAMES: each of the cast is named by the owner as itself
        // (what a name pattern matches besides group names).
        "enrol" => Object::Enrol {
            device: model_device_key(a[1].as_str().unwrap()),
            until: Some(a[2].as_u64().unwrap()),
            name: Some(a[1].as_str().unwrap().to_string()),
        },
        "remove" => Object::Remove { device: model_device_key(a[1].as_str().unwrap()) },
        "freeze" => Object::Freeze { device: model_device_key(a[1].as_str().unwrap()) },
        "unfreeze" => {
            let inner = build_model_signed(&a[1])?;
            Object::Unfreeze { freeze: inner.hash() }
        }
        "tag" => Object::Tag {
            device: model_device_key(a[1].as_str().unwrap()),
            group: tunlion_objects::test_group(a[2].as_str().unwrap()),
            nonce: tunlion_objects::test_group(a[3].as_str().unwrap()),
        },
        "untag" => Object::Untag {
            device: model_device_key(a[1].as_str().unwrap()),
            group: tunlion_objects::test_group(a[2].as_str().unwrap()),
            of: match a[3].as_str() {
                Some(n) => tunlion_objects::Ends::Tag(tunlion_objects::test_group(n)),
                None => tunlion_objects::Ends::Key,
            },
        },
        "svctag" => Object::SvcTag {
            device: model_device_key(a[1].as_str().unwrap()),
            service: a[2].as_str().unwrap().to_string(),
            group: tunlion_objects::test_group(a[3].as_str().unwrap()),
        },
        "link" => Object::Link {
            mesh: model_hash(a[1].as_str().unwrap()),
            petname: a[1].as_str().unwrap().to_string(),
            until: Some(a[2].as_u64().unwrap()),
        },
        "pair" => {
            // Wire format binds target to envelope signer; forged target != signer
            // tuples are unrepresentable on the wire and ignored by the engine.
            if a[1].as_str().unwrap() != signer_name {
                return None;
            }
            Object::Pair {
                subject: model_device_key(a[2].as_str().unwrap()),
                until: Some(a[3].as_u64().unwrap()),
                introduced_by: a[4].as_str().map(model_device_key),
            }
        }
        "publish" => {
            // Wire format binds published host to envelope signer.
            if a[1].as_str().unwrap() != signer_name {
                return None;
            }
            let svc = a[2].as_str().unwrap();
            let port = model_service_port(signer_name, svc);
            Object::Publish { service: svc.to_string(), port }
        }
        "grant" => Object::Grant(parse_grant(a)),
        "revoke" => {
            let inner = build_model_signed(&a[1])?;
            Object::Revoke { grant: inner.hash() }
        }
        "never" => Object::Never {
            who: parse_grantee(&a[1]),
            verb: parse_obj_verb(a[2].as_str().unwrap()),
            on: parse_target(&a[3]),
        },
        "exception" => Object::Exception {
            device: model_device_key(a[1].as_str().unwrap()),
            subject: model_device_key(a[2].as_str().unwrap()),
            verb: parse_obj_verb(a[3].as_str().unwrap()),
            until: a[4].as_u64(),
        },
        "authkey" => {
            let kid = model_key_id(a[1].as_str().unwrap());
            let groups = sort_groups_cbor(
                a[2].as_array()
                    .unwrap()
                    .iter()
                    .map(|g| g.as_str().unwrap().to_string())
                    .collect(),
            );
            let uses = a[3].as_u64();
            let expires = a[4].as_u64().unwrap();
            let ephemeral = a[5].as_bool().unwrap();
            let pub_tag = a[6].as_str().unwrap();
            Object::AuthKey {
                key_id: kid,
                public: model_auth_pub(pub_tag),
                groups,
                uses,
                expires,
                ephemeral,
                // The model's own key is the 10-tuple: own and name before the signer.
                own: a.len() == 10 && a[7].as_bool() == Some(true),
                name: if a.len() == 10 { a[8].as_str().map(String::from) } else { None },
            }
        }
        "redeem" => {
            let kid = model_key_id(a[1].as_str().unwrap());
            let device = model_device_key(a[2].as_str().unwrap());
            let nonce = a[3].as_u64().unwrap();
            let at = a[4].as_u64().unwrap();
            let sig_field = a[5].as_str().unwrap();
            let proof_kp = match sig_field.strip_prefix("sig:") {
                Some(pub_tag) => model_keypair("auth", pub_tag),
                None => model_keypair("auth", "forged"),
            };
            let msg = redeem_bytes(&kid, &device, nonce, at);
            let proof: [u8; 64] = proof_kp.sign(&msg).as_ref().try_into().unwrap();
            Object::Redeem { key_id: kid, device, nonce, at, proof }
        }
        "keyrevoke" => Object::KeyRevoke {
            key_id: model_key_id(a[1].as_str().unwrap()),
            at: a[2].as_u64().unwrap(),
        },
        "left" => Object::Left {
            device: model_device_key(a[1].as_str().unwrap()),
            at: a[2].as_u64().unwrap(),
        },
        "batch" => {
            if !model_batch_digest_ok(&a[1], &a[2]) {
                return None;
            }
            let mut items = Vec::new();
            for item in a[1].as_array().unwrap() {
                let s = build_model_signed(item)?;
                items.push(BatchItem {
                    queued_by: model_device_key("mac"),
                    object: s.object,
                });
            }
            Object::Batch { items }
        }
        // Linked-mesh member/enrol tuples are model-only concepts outside v1 wire objects.
        "lmember" | "lenrol" => return None,
        other => panic!("unexpected object kind {other}"),
    };
    Some(Signed::sign(obj, signer_pk, |m| signer_kp.sign(m).as_ref().to_vec()))
}

fn model_world_inputs() -> (BTreeMap<String, Ports>, BTreeMap<String, Interfaces>, Vec<AccessPrefix>) {
    let dev_addr4 = |d: &str| -> IpAddr {
        let i = MODEL_DEVICES.iter().position(|x| *x == d).unwrap();
        format!("100.64.0.{}", i + 1).parse().unwrap()
    };
    let ips = |xs: &[&str]| xs.iter().map(|s| s.parse().unwrap()).collect::<Vec<IpAddr>>();
    let ports = |xs: &[u16]| Ports::Only(xs.iter().copied().collect());

    let mut interfaces = BTreeMap::new();
    for d in MODEL_DEVICES {
        let dk = device_id(&model_device_key(d));
        interfaces.insert(dk, Interfaces { addrs: vec![dev_addr4(d)], subnets: vec![] });
    }
    interfaces.insert(
        device_id(&model_device_key("pop")),
        Interfaces {
            addrs: ips(&["100.64.0.2", "fd7a:115c:a1e0::2", "127.0.0.1", "::1", "172.17.0.1", "192.168.1.9", "203.0.113.7"]),
            subnets: vec!["192.168.1.0/24".parse().unwrap(), "172.17.0.0/16".parse().unwrap()],
        },
    );
    interfaces.insert(
        device_id(&model_device_key("dvps")),
        Interfaces {
            addrs: ips(&["100.64.0.3", "fd7a:115c:a1e0::3", "127.0.0.1", "::1"]),
            subnets: vec![],
        },
    );
    let listening = [
        (device_id(&model_device_key("pop")), ports(&[8096, 22, 9000])),
        (device_id(&model_device_key("dvps")), ports(&[8080, 5432])),
        (device_id(&model_device_key("mac")), ports(&[3000, 22])),
    ]
    .into_iter()
    .collect();
    let overlays = vec!["100.64.0.0/10".parse().unwrap(), "fd7a:115c:a1e0::/48".parse().unwrap()];
    (listening, interfaces, overlays)
}

fn json_to_local_state(root: Hash, v: &Json) -> LocalState {
    let obj = v.as_object().unwrap();
    let mut ls = LocalState::default();
    ls.set_root_hash(root);
    ls.last_heard = obj.get("last_heard").and_then(Json::as_u64).unwrap_or(0);
    ls.explicit_only = obj.get("explicit_only").and_then(Json::as_bool);
    ls.local_only = obj.get("local_only").and_then(Json::as_bool).unwrap_or(false);
    ls.departed_at = obj.get("left").and_then(Json::as_u64);
    if let Some(arr) = obj.get("never").and_then(Json::as_array) {
        for x in arr {
            ls.never.insert(x.as_str().unwrap().to_string());
        }
    }
    ls
}

#[test]
fn access_vectors_replay_through_bridge_store() {
    let d: Json = serde_json::from_str(ACCESS_VECTORS).expect("parse access_vectors.json");
    let rows = d["rows"].as_array().unwrap();
    let (listening, interfaces, overlays) = model_world_inputs();
    let verifier = ReplayVerifier;

    let mut replayed = 0usize;
    let mut authkey_rows = 0usize;
    let mut linked_mesh_checked = 0usize;
    let mut reasons = BTreeMap::new();
    let mut mismatches = Vec::new();

    for (i, r) in rows.iter().enumerate() {
        let q = r["query"].as_array().unwrap();
        let target_name = q[0].as_str().unwrap();
        let subject_name = q[1].as_str().unwrap();
        // Rows querying linked-mesh peer "bob" rely on lmember/lenrol tuples not yet in v1
        // wire objects; verify deny-ward monotonicity (bridge allows => model allows).
        let is_linked_mesh = target_name == "bob" || subject_name == "bob";

        let objs = r["objects"].as_array().unwrap();
        if objs.iter().any(|o| o[0].as_str() == Some("authkey")) {
            authkey_rows += 1;
        }
        let genesis = objs
            .iter()
            .find(|o| o.as_array().unwrap()[0].as_str() == Some("genesis"))
            .expect("row has genesis");
        let (gen_pk, _) = model_signer(genesis[1].as_str().unwrap());
        let root = owner_fingerprint(&gen_pk);
        OWN_MESH.with(|m| m.set(Some(root)));

        let mut raws: Vec<Vec<u8>> = objs
            .iter()
            .filter_map(build_model_signed)
            .map(|s| s.encode())
            .collect();
        raws.extend(cast_group_makes());
        let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_slice()).collect();
        let mut store = Store::new(root);
        let _ = store.insert_many(&refs, &verifier);

        let now = r["now"].as_u64().unwrap();
        let target_key = model_device_key(target_name);
        let target_local = r["local"]
            .get(target_name)
            .map(|v| json_to_local_state(root, v))
            .unwrap_or_default();

        // The rows are the model's fleet-wide view (no `me`): bridged as no
        // device's own view, so a departure record about the target counts
        // as the model counts it (a device's own view refuses it: tested in
        // the crate). Every device's local map comes from the row.
        let mut bridged = bridge_store(
            &store,
            None,
            &target_local,
            listening.clone(),
            interfaces.clone(),
            overlays.clone(),
            now,
        );
        // The model's departure window (DEPART_WINDOW), in its time units.
        bridged.world.departure_window = 3;

        for (dev_name, loc_val) in r["local"].as_object().unwrap() {
            let dk = device_id(&model_device_key(dev_name));
            bridged.local.entry(dk.clone()).or_insert_with(|| {
                let ls = json_to_local_state(root, loc_val);
                tunlion_access::Local {
                    last_heard: ls.last_heard as i64,
                    never: ls.never_verbs(),
                    explicit_only: ls.explicit_only,
                    local_only: ls.local_only,
                    left: ls.departed_at.map(|t| t as i64),
                    lockdown: false,
                }
            });
            // Lockdown is the device's own setting, outside the store's local
            // state: the daemon puts it in (access_gate::apply_lockdown).
            if loc_val.get("lockdown").and_then(Json::as_bool) == Some(true) {
                bridged.local.entry(dk).or_default().lockdown = true;
            }
        }

        let eng = Engine::new(&bridged.objects, &bridged.local, &bridged.world, now as i64);
        let ask = match q[2].as_str().unwrap() {
            "connect" => match &q[3] {
                Json::String(s) => Ask::Connect(Service::Named(s.clone())),
                Json::Number(n) => Ask::Connect(Service::Port(n.as_u64().unwrap() as u16)),
                // ["lo", port]: a port on the target's loopback.
                Json::Array(a) if a.first().and_then(Json::as_str) == Some("lo") => {
                    Ask::Connect(Service::Loopback(a[1].as_u64().unwrap() as u16))
                }
                other => panic!("unexpected connect arg {other}"),
            },
            "route" => Ask::Route(q[3].as_str().unwrap().parse().unwrap()),
            v => Ask::Use(parse_access_verb(v)),
        };
        let target_id = device_id(&target_key);
        let subject_id = device_id(&model_device_key(subject_name));
        let (allow, reason) = eng.decide(&target_id, &subject_id, &ask);
        let want = (r["allow"].as_bool().unwrap(), r["reason"].as_str().unwrap());
        if is_linked_mesh {
            if allow && !want.0 {
                mismatches.push(format!(
                    "linked-mesh row {i} {q:?}: bridge allowed ({}), expected denied ({})",
                    reason.as_str(),
                    want.1
                ));
            }
            linked_mesh_checked += 1;
        } else if (allow, reason.as_str()) != want {
            mismatches.push(format!(
                "row {i} {q:?}: got ({allow}, {}), expected ({}, {})",
                reason.as_str(),
                want.0,
                want.1
            ));
        }
        *reasons.entry(reason.as_str()).or_insert(0usize) += 1;
        replayed += 1;
    }

    assert!(
        mismatches.is_empty(),
        "{} of {replayed} bridged rows differ (linked_mesh_checked={linked_mesh_checked}):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    assert_eq!(replayed, 728, "expected all 728 vector rows replayed, got {replayed}");
    assert_eq!(linked_mesh_checked, 42, "expected 42 linked-mesh rows subset-checked");
    // Auth-key rows (real redemption signatures, recorder and use-count
    // rules, ephemeral departures) are part of the replay, not skipped.
    assert_eq!(authkey_rows, 149, "expected 149 auth-key rows replayed, got {authkey_rows}");
    println!(
        "replayed all {replayed} rows through Store + bridge_store ({linked_mesh_checked} linked-mesh deny-ward checked): {reasons:?}"
    );
}

const HISTORY_VECTORS: &str = include_str!("../../../proofs/history_vectors.json");

/// Replays every history view the model decided (`proofs/history_vectors.json`):
/// which entries count, and the alert, for each store a thief can leave
/// against each held head.
#[test]
fn history_views_match_the_model() {
    use filament_peerloop::access_store::history_view;
    use tunlion_objects::chain::{Head, Link};
    let d: Json = serde_json::from_str(HISTORY_VECTORS).unwrap();
    let zero = d["zero"].as_str().unwrap().to_string();
    let h32 = |s: &str| -> Hash {
        if s == zero {
            [0; 32]
        } else {
            Sha256::digest(s.as_bytes()).as_slice().try_into().unwrap()
        }
    };
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 880);
    for (n, c) in cases.iter().enumerate() {
        let mut links: Vec<Link> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Link {
                seq: e[0].as_u64().unwrap(),
                prev: h32(e[1].as_str().unwrap()),
                hash: h32(e[2].as_str().unwrap()),
            })
            .collect();
        links.sort_by_key(|l| (l.seq, l.hash));
        let held = c["held"].as_array().map(|h| Head { len: h[0].as_u64().unwrap(), hash: h32(h[1].as_str().unwrap()) });
        let v = history_view(&links, held);
        assert_eq!(v.counted.len() as u64, c["counted"].as_u64().unwrap(), "case {n}: {c}");
        let want_entries: Vec<(u64, Hash)> = c["counted_entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_u64().unwrap(), h32(e[1].as_str().unwrap())))
            .collect();
        let got_entries: Vec<(u64, Hash)> = v.counted.iter().map(|&i| (links[i].seq, links[i].hash)).collect();
        assert_eq!(got_entries, want_entries, "case {n}: the counted entries are the model's, not only as many");
        let want = c["alert"].as_array().map(|a| (a[0].as_str().unwrap().to_string(), a[1].as_u64().unwrap()));
        assert_eq!(v.alert.map(|(k, s)| (k.to_string(), s)), want, "case {n}: {c}");
    }
}
