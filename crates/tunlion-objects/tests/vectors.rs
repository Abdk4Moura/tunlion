//! Replays proofs/object_vectors.json, written by an independent Python
//! encoder: every object's bytes, hash and signature; the store accepting them
//! in order and in reverse; every refusal with its reason; the history heads;
//! the set fingerprint. A handful of objects are also built here from typed
//! values and signed, and must come out byte for byte.

use std::net::{IpAddr, Ipv4Addr};

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value as Json;
use tunlion_objects::chain::{self, Head};
use tunlion_objects::gossip;
use tunlion_objects::*;

const VECTORS: &str = include_str!("../../../proofs/object_vectors.json");

fn doc() -> Json {
    serde_json::from_str(VECTORS).unwrap()
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn key(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let k = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let pubk = k.public_key().as_ref().try_into().unwrap();
    (k, pubk)
}

fn sign(object: Object, seed: u8) -> Signed {
    let (k, p) = key(seed);
    Signed::sign(object, PublicKey::ed25519(p), |m| k.sign(m).as_ref().to_vec())
}

fn objects(d: &Json) -> Vec<(String, Vec<u8>, String)> {
    d["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let name = o["name"].as_str().unwrap().to_string();
            (name, hex::decode(o["bytes"].as_str().unwrap()).unwrap(), o["hash"].as_str().unwrap().to_string())
        })
        .collect()
}

fn root(d: &Json) -> Hash {
    unhex(d["owner_fp"].as_str().unwrap())
}

fn full_store(d: &Json) -> Store {
    let mut st = Store::new(root(d));
    for (name, raw, hash) in objects(d) {
        assert_eq!(st.insert(&raw, &Ed25519), Ok(Inserted::New(unhex(&hash))), "{name}");
    }
    st
}

#[test]
fn every_object_round_trips_and_verifies() {
    let d = doc();
    assert_eq!(d["signature_backend"], "ed25519");
    let objs = objects(&d);
    assert_eq!(objs.len(), 54);
    for (name, raw, hash) in objs {
        let s = Signed::decode(&raw).unwrap_or_else(|r| panic!("{name}: {r:?}"));
        assert_eq!(s.encode(), raw, "{name}: re-encoding differs");
        assert_eq!(hex::encode(s.hash()), hash, "{name}: hash differs");
        assert_eq!(s.verify_signature(&Ed25519), Ok(()), "{name}");
    }
    // the Python owner fingerprint is the Rust one
    assert_eq!(owner_fingerprint(&PublicKey::ed25519(key(1).1)), root(&d));
}

#[test]
fn every_kind_has_a_vector() {
    let d = doc();
    let seen: Vec<Kind> = objects(&d).iter().map(|(_, raw, _)| Signed::decode(raw).unwrap().object.kind()).collect();
    for k in Kind::ALL {
        assert!(seen.contains(k), "no vector for {}", k.name());
    }
}

#[test]
fn objects_built_here_match_the_reference_bytes() {
    let d = doc();
    let by_name = |n: &str| objects(&d).into_iter().find(|o| o.0 == n).unwrap().1;
    let now = d["now"].as_u64().unwrap();
    let (phrase, mac, pop, dvps, ci1, ana) = (key(1).1, key(10).1, key(11).1, key(12).1, key(14).1, key(20).1);

    let genesis = Object::Genesis {
        cred: Credential {
            kind: CredKind::Phrase,
            key: PublicKey::ed25519(phrase),
            label: "recovery phrase".into(),
            held_on: None,
        },
    };
    assert_eq!(sign(genesis, 1).encode(), by_name("genesis-phrase"));
    // The mesh name: an owner object built here matches the reference bytes.
    assert_eq!(sign(Object::MeshName { name: "home".into(), at: now }, 1).encode(), by_name("meshname"));

    let route = Object::Grant(Grant { accounts: None,
        intro: None,
        from: Grantee::Device(mac),
        verb: GrantVerb::Route(Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24).unwrap()),
        target: Target::Device(pop),
        until: None,
    });
    let route = sign(route, 11);
    assert_eq!(route.encode(), by_name("grant-route-v4"));
    assert_eq!(sign(Object::Revoke { grant: route.hash() }, 11).encode(), by_name("revoke"));

    let key_id: KeyId = unhex(d["authkey"]["key_id"].as_str().unwrap());
    let secret: [u8; 16] = unhex(d["authkey"]["secret"].as_str().unwrap());
    let ak = Ed25519KeyPair::from_seed_unchecked(&authkey_seed(&key_id, &secret)).unwrap();
    assert_eq!(hex::encode(ak.public_key().as_ref()), d["authkey"]["public"].as_str().unwrap());
    let authkey = Object::AuthKey {
        key_id,
        public: ak.public_key().as_ref().try_into().unwrap(),
        groups: vec![[0x33; 16], [0x44; 16]],
        uses: Some(1),
        expires: now + 30 * 86_400,
        ephemeral: true,
        own: false,
        name: None,
    };
    assert_eq!(sign(authkey, 1).encode(), by_name("authkey"));
    let okey_id: KeyId = unhex(d["ownedkey"]["key_id"].as_str().unwrap());
    let osecret: [u8; 16] = unhex(d["ownedkey"]["secret"].as_str().unwrap());
    let ok = Ed25519KeyPair::from_seed_unchecked(&authkey_seed(&okey_id, &osecret)).unwrap();
    assert_eq!(hex::encode(ok.public_key().as_ref()), d["ownedkey"]["public"].as_str().unwrap());
    let ownedkey = Object::OwnedKey {
        key_id: okey_id,
        public: ok.public_key().as_ref().try_into().unwrap(),
        name: "build-2".into(),
        expires: now + 3600,
    };
    assert_eq!(sign(ownedkey, 1).encode(), by_name("ownedkey"));
    let proof = ak.sign(&redeem_bytes(&key_id, &ci1, 77, now)).as_ref().try_into().unwrap();
    let redeem = Object::Redeem { key_id, device: ci1, nonce: 77, at: now, proof };
    assert_eq!(sign(redeem, 12).encode(), by_name("redeem"));

    let x1 = key(13).1;
    let batch = Object::Batch {
        items: vec![
            BatchItem { queued_by: mac, object: Object::Freeze { device: x1 } },
            BatchItem {
                queued_by: pop,
                object: Object::Grant(Grant { accounts: None,
                    intro: None,
                    from: Grantee::Group([0x11; 16]),
                    verb: GrantVerb::Use(Verb::Files),
                    target: Target::Device(pop),
                    until: None,
                }),
            },
        ],
    };
    assert_eq!(sign(batch, 1).encode(), by_name("batch"));

    let jellyfin = |until| Grant { accounts: None,
        intro: None,
        from: Grantee::Device(ana),
        verb: GrantVerb::Connect,
        target: Target::Service(pop, "jellyfin".into()),
        until: Some(until),
    };
    let request =
        sign(Object::Request { grant: jellyfin(now + 4 * 86_400), at: now, note: Some("for movie night".into()) }, 20);
    assert_eq!(request.encode(), by_name("request"));
    let pair = sign(Object::Pair { subject: ana, until: Some(now + 86_400), introduced_by: Some(dvps) }, 11);
    assert_eq!(pair.encode(), by_name("pair-introduced"));
    // The answer's scope is the grant it makes, under ana's pair.
    let scope = Grant { intro: Some(pair.hash()), ..jellyfin(now + 2 * 86_400) };
    let answer = Object::Answer { request: request.hash(), scope: Some(scope) };
    assert_eq!(sign(answer, 11).encode(), by_name("answer-allow"));
    let under = Object::Grant(Grant { accounts: None,
        intro: Some(pair.hash()),
        from: Grantee::Device(ana),
        verb: GrantVerb::Use(Verb::Files),
        target: Target::Device(pop),
        until: Some(now + 86_400),
    });
    assert_eq!(sign(under, 11).encode(), by_name("grant-under-pair"));

    let h0 = Object::History {
        seq: 0,
        at: now,
        subject: mac,
        verb: "shell".into(),
        outcome: "allowed".into(),
        prev: chain::ZERO,
    };
    assert_eq!(sign(h0, 11).encode(), by_name("history-0"));

    // A removal keeping nothing encodes as before keep existed; one that
    // keeps keys sends them in canonical order, whatever order it was given.
    let okmac = PublicKey::ed25519(key(3).1);
    assert_eq!(sign(Object::CredRm { key: okmac.clone(), keep: vec![] }, 1).encode(), by_name("cred-rm"));
    let keep = vec![PublicKey::ed25519(x1), PublicKey::ed25519(ana), PublicKey::ed25519(x1)];
    assert_eq!(sign(Object::CredRm { key: okmac, keep }, 1).encode(), by_name("cred-rm-keep"));

    // An ask for the owner's phone carries the exact object, typed here; the
    // phone's device key declines it by naming its hash.
    let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
    let ask = Object::OwnerAsk { at: now, nonce, ask: AskPayload::Object(Box::new(Object::Enrol { device: x1, until: None, name: None })) };
    let ask = sign(ask, 10);
    assert_eq!(ask.encode(), by_name("owner-ask-enrol"));
    assert_eq!(sign(Object::Answer { request: ask.hash(), scope: None }, 11).encode(), by_name("owner-ask-declined"));
    let lock = Object::OwnerAsk {
        at: now + 60,
        nonce: std::array::from_fn(|i| 16 + i as u8),
        ask: AskPayload::LockdownOff { challenge: std::array::from_fn(|i| i as u8), device: mac },
    };
    assert_eq!(sign(lock, 10).encode(), by_name("owner-ask-lockdown-off"));
}

#[test]
fn the_store_takes_every_object_once() {
    let d = doc();
    let mut st = full_store(&d);
    for (name, raw, hash) in objects(&d) {
        assert_eq!(st.insert(&raw, &Ed25519), Ok(Inserted::Duplicate(unhex(&hash))), "{name}");
    }
    assert_eq!(st.len(), 54);
    assert_eq!(st.of_kind(Kind::Grant).count(), 8);
    assert_eq!(st.of_kind(Kind::History).count(), 3);
}

#[test]
fn any_arrival_order_converges() {
    let d = doc();
    let objs = objects(&d);
    let mut reversed: Vec<&[u8]> = objs.iter().map(|o| o.1.as_slice()).collect();
    reversed.reverse();
    let mut st = Store::new(root(&d));
    assert_eq!(st.insert_many(&reversed, &Ed25519), vec![]);
    assert_eq!(st.fingerprint(), full_store(&d).fingerprint());
}

#[test]
fn every_refusal_gives_its_reason() {
    let d = doc();
    let mut st = full_store(&d);
    let refusals = d["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 40);
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let raw = hex::decode(r["bytes"].as_str().unwrap()).unwrap();
        let got = st.insert(&raw, &Ed25519).map_err(Refusal::as_str);
        assert_eq!(got, Err(r["reason"].as_str().unwrap()), "{name}");
    }
    assert_eq!(st.len(), 54);
}

#[test]
fn history_heads_match() {
    let d = doc();
    let st = full_store(&d);
    let links = st.history(&key(11).1);
    let heads = d["history_heads"].as_array().unwrap();
    assert_eq!(links.len(), heads.len());
    for (i, h) in heads.iter().enumerate() {
        let want = Head { len: h["len"].as_u64().unwrap(), hash: unhex(h["hash"].as_str().unwrap()) };
        assert_eq!(chain::head(&links[..=i]), Some(want));
        assert_eq!(chain::check(&want, &links), chain::ChainCheck::Extends);
    }
}

#[test]
fn fingerprint_and_buckets_match() {
    let d = doc();
    let st = full_store(&d);
    assert_eq!(hex::encode(st.fingerprint()), d["set_fingerprint"].as_str().unwrap());
    let sorted: Vec<Hash> = st.iter().map(|(h, _)| *h).collect();
    let got: Vec<String> = gossip::buckets(&sorted).iter().map(hex::encode).collect();
    let want: Vec<&str> = d["buckets"].as_array().unwrap().iter().map(|b| b.as_str().unwrap()).collect();
    assert_eq!(got, want);
}

/// A batch item is named by the hash it would have signed on its own by the
/// batch's signer, the name a revoke or an unfreeze gives it; the store finds
/// it by that name, signed by the batch signer.
#[test]
fn batch_items_are_found_by_their_names() {
    let d = doc();
    let st = full_store(&d);
    let names = d["item_names"].as_array().unwrap();
    assert!(!names.is_empty());
    for n in names {
        let batch = objects(&d).into_iter().find(|(name, ..)| name == n["batch"].as_str().unwrap()).unwrap();
        let bs = st.get(&unhex(&batch.2)).unwrap();
        let Object::Batch { items } = &bs.object else { panic!("not a batch") };
        let item = &items[n["index"].as_u64().unwrap() as usize].object;
        let name: Hash = unhex(n["name"].as_str().unwrap());
        assert_eq!(Signed::item_name(item, &bs.signer), name);
        assert_eq!(item.kind().name(), n["kind"].as_str().unwrap());
        assert_eq!(st.named(&name), Some((item, &bs.signer)));
        // the item is not an object of its own
        assert!(st.get(&name).is_none());
        // a revoke or an unfreeze item names another batch item, which the
        // store finds by that name with the kind it should have
        let named = match item {
            Object::Revoke { grant } => Some((grant, Kind::Grant)),
            Object::Unfreeze { freeze } => Some((freeze, Kind::Freeze)),
            _ => None,
        };
        if let Some((target, kind)) = named {
            let (o, _) = st.named(target).expect("the named item is held");
            assert_eq!(o.kind(), kind);
            assert!(st.get(target).is_none(), "it names an item, not an object");
        }
    }
    let kinds: Vec<&str> = names.iter().map(|n| n["kind"].as_str().unwrap()).collect();
    for k in ["revoke", "unfreeze"] {
        assert!(kinds.contains(&k), "an item-name row for {k}");
    }
    // the same object in two batches by the same signer has one name
    let mut seen = std::collections::BTreeMap::new();
    let mut shared = 0;
    for n in names {
        let batch = n["batch"].as_str().unwrap();
        if let Some(b) = seen.insert(n["name"].as_str().unwrap(), batch) {
            assert_ne!(b, batch);
            shared += 1;
        }
    }
    assert_eq!(shared, 1, "one object carried by two batches");
    // a held object is named by its own hash
    let (_, _, h) = objects(&d).remove(0);
    let s = st.get(&unhex(&h)).unwrap();
    assert_eq!(st.named(&unhex(&h)), Some((&s.object, &s.signer)));
    assert_eq!(st.named(&[7; 32]), None);
}
