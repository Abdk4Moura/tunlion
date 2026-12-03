//! Bridges every object in `proofs/object_vectors.json` through
//! `filament_peerloop::access_store::bridge_store` into
//! `tunlion_access::Engine` and checks allowed and denied decisions.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use filament_peerloop::access_store::{bridge_store, device_id, LocalState};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value as Json;
use tunlion_access::{Ask, Engine, Reason, Service, Verb};
use tunlion_objects::{owner_fingerprint, Ed25519, Hash, Inserted, Object, PublicKey, Signed, Store};

const VECTORS: &str = include_str!("../../../proofs/object_vectors.json");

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
    assert_eq!(objs.len(), 35);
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

    // Base 35-vector bridge: POP is enrolled forever, batch freezes X1, EVE is an outsider.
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
        eng_base.decide(&pop_id, &eve_id, &Ask::Use(Verb::Folders)),
        (false, Reason::NoChain),
        "unknown outsider must be refused fail-closed"
    );
    assert_eq!(
        eng_base.decide(
            &pop_id,
            &eve_id,
            &Ask::Route(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
        ),
        (false, Reason::Outsider),
        "outsider must never route"
    );

    // Fail-closed when last_heard is outside mesh window for outsiders.
    let mut stale_pop = local_pop.clone();
    stale_pop.last_heard = 0;
    let stale_bridge = bridge_store(
        &base_store,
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
    // MAC is not yet enrolled in the bare 35 vectors (so not in laptops or mesh).
    assert_eq!(
        eng_base.decide(&pop_id, &mac_id, &Ask::Use(Verb::Folders)),
        (false, Reason::NoChain),
    );
}

#[test]
fn vector_store_with_cast_enrolments_exercises_all_bridged_rules() {
    let (mut store, now) = load_vector_store();
    let mac = seed_key(10).1;
    let pop = seed_key(11).1;
    let dovm = seed_key(12).1;
    let x1 = seed_key(13).1;
    let ci1 = seed_key(14).1;
    let ana = seed_key(20).1;

    // Enrol MAC (and tag it "laptops") and DOVM so grant-shell-group, batch, exception,
    // redeem (recorded by DOVM), and pair-introduced (introduced_by DOVM) activate.
    for raw in [
        sign_as(Object::Enrol { device: mac, until: None }, 1),
        sign_as(Object::Tag { device: mac, group: "laptops".into() }, 1),
        sign_as(Object::Enrol { device: dovm, until: None }, 1),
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
    let ci1_id = device_id(&ci1);
    let x1_id = device_id(&x1);
    let ana_id = device_id(&ana);

    let eng = Engine::new(&bridged.objects, &bridged.local, &bridged.world, (now + 100) as i64);

    // Owner-enrolled MAC gets Folders (grant-folders-all) and Files (from Batch second item).
    assert_eq!(
        eng.decide(&pop_id, &mac_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    assert_eq!(
        eng.decide(&pop_id, &mac_id, &Ask::Use(Verb::Files)),
        (true, Reason::Grant),
    );
    // Owner Never(POP, Shell) + Exception(POP, MAC, Shell, now+3600): allowed before expiry,
    // refused by Never after expiry.
    assert_eq!(
        eng.decide(&pop_id, &mac_id, &Ask::Use(Verb::Shell)),
        (true, Reason::Exception),
    );
    let eng_after_exc =
        Engine::new(&bridged.objects, &bridged.local, &bridged.world, (now + 3601) as i64);
    assert_eq!(
        eng_after_exc.decide(&pop_id, &mac_id, &Ask::Use(Verb::Shell)),
        (false, Reason::Never),
    );
    // Revoked route grant (grant-route-v4 + revoke) must refuse.
    assert_eq!(
        eng.decide(
            &pop_id,
            &mac_id,
            &Ask::Route(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
        ),
        (false, Reason::NoGrant),
    );
    // Key-joined CI1 via authkey + redeem (recorded by DOVM) is allowed before Left(now+600),
    // and refused at now+600 after Left.
    assert_eq!(
        eng.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    let eng_after_left =
        Engine::new(&bridged.objects, &bridged.local, &bridged.world, (now + 600) as i64);
    assert_eq!(
        eng_after_left.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::NoChain),
    );
    // Frozen/removed X1 (batch + remove) stays refused even after other objects apply.
    assert_eq!(
        eng.decide(&pop_id, &x1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::Freeze),
    );
    // Pair-introduced ANA + request + answer-allow on jellyfin connects (before answer-allow
    // until, note answer-decline signed by passkey also targets request).
    let (ana_ok, _ana_reason) = eng.decide(
        &pop_id,
        &ana_id,
        &Ask::Connect(Service::Named("jellyfin".into())),
    );
    assert!(!ana_ok, "answer-decline overrides request/answer-allow for ana -> jellyfin");
}
