//! Bridges every object in `proofs/object_vectors.json` through
//! `filament_peerloop::access_store::bridge_store` into
//! `tunlion_access::Engine` and checks allowed and denied decisions.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use filament_peerloop::access_store::{bridge_store, device_id, LocalState};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value as Json;
use tunlion_access::{Ask, Engine, Reason, Service, Verb};
use tunlion_objects::{
    owner_fingerprint, Ed25519, Grant, GrantVerb, Grantee, Hash, Inserted, Object, PublicKey,
    Signed, Store, Target, Verb as ObjVerb,
};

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

    // Base 35-vector bridge: POP is enrolled forever, batch freezes X1, phrase freezes MAC.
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
        "rank-2 phrase freeze on MAC cannot be undone by unfreeze"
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
    let dovm = seed_key(12).1;
    let x1 = seed_key(13).1;
    let ci1 = seed_key(14).1;
    let ana = seed_key(20).1;
    let eve = seed_key(99).1;

    // Enrol DOVM (and tag it "laptops") and pair EVE so batch, grant-folders-all, never,
    // redeem (recorded by DOVM), pair-introduced (introduced_by DOVM), and outsider/fail-closed
    // paths all exercise real bridged objects from proofs/object_vectors.json.
    for raw in [
        sign_as(Object::Enrol { device: dovm, until: None }, 1),
        sign_as(Object::Tag { device: dovm, group: "laptops".into() }, 1),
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
    let dovm_id = device_id(&dovm);
    let ci1_id = device_id(&ci1);
    let x1_id = device_id(&x1);
    let ana_id = device_id(&ana);
    let eve_id = device_id(&eve);

    let eng = Engine::new(&bridged.objects, &bridged.local, &bridged.world, (now + 100) as i64);

    // Owner-enrolled DOVM gets Folders (grant-folders-all) and Files (from Batch second item).
    assert_eq!(
        eng.decide(&pop_id, &dovm_id, &Ask::Use(Verb::Folders)),
        (true, Reason::Grant),
    );
    assert_eq!(
        eng.decide(&pop_id, &dovm_id, &Ask::Use(Verb::Files)),
        (true, Reason::Grant),
    );
    // Owner Never(POP, Shell) refuses DOVM even if grant-shell-group exists.
    assert_eq!(
        eng.decide(&pop_id, &dovm_id, &Ask::Use(Verb::Shell)),
        (false, Reason::Never),
    );
    // Un-granted route fails closed (and grant-route-v4 + revoke keeps MAC refused).
    assert_eq!(
        eng.decide(
            &pop_id,
            &dovm_id,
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

    // Key-joined CI1 (groups: ["ci", "runners"]) via authkey + redeem (recorded by DOVM):
    // Grantee::All (`grant-folders-all`) applies only to owner-enrolled devices (`everyone`),
    // so before a group grant CI1 gets NoGrant (not NoChain/FailClosed), proving it is in-mesh.
    assert_eq!(
        eng.decide(&pop_id, &ci1_id, &Ask::Use(Verb::Folders)),
        (false, Reason::NoGrant),
    );
    // With an explicit group grant to `"ci"`, CI1 is allowed before Left(now+600) and
    // refused with Cascade at now+600 when Left ends its membership.
    store
        .insert(
            &sign_as(
                Object::Grant(Grant {
                    from: Grantee::Group("ci".into()),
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
