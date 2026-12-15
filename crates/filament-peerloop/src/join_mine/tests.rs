use super::*;
use crate::access_store::{filter_gossip_incoming_objects, visible_hashes, GossipPeerScope};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tunlion_objects::{owner_fingerprint, redeem_bytes, CredKind, Credential, KeyId};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::OwnerVerifier;

const NOW: u64 = 1_000;

/// A scratch directory, removed on drop.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new() -> Dir {
        let mut b = [0u8; 8];
        ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut b).unwrap();
        let p = std::env::temp_dir().join(format!("tunlion-join-mine-{}", u64::from_le_bytes(b)));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gen() -> (Ed25519KeyPair, DeviceKey) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pk: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
    (kp, pk)
}

fn by_device(kp: &Ed25519KeyPair, o: Object) -> Signed {
    let pk: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
    Signed::sign(o, PublicKey::ed25519(pk), |m| kp.sign(m).as_ref().to_vec())
}

fn by_phrase(p: &RecoveryPhrase, o: Object) -> Signed {
    let sk = p.signing_key();
    Signed::sign(o, sk.public_key(), |m| sk.sign(m).to_vec())
}

/// A mesh: the owner's Mac enrolled with the phrase, a join key for `ci`
/// (`ephemeral` as given), and the joiner admitted by it, recorded by the Mac.
/// The joiner's own config dir holds the same objects and its device key.
struct Mesh {
    phrase: RecoveryPhrase,
    mac_kp: Ed25519KeyPair,
    mac: DeviceKey,
    joiner_dir: Dir,
    joiner: DeviceKey,
    objects: Vec<Signed>,
}

fn mesh(ephemeral: bool) -> Mesh {
    let phrase = RecoveryPhrase::generate().unwrap();
    let (mac_kp, mac) = gen();
    let joiner_dir = Dir::new();
    let joiner = crate::recv::store::OverlayKey::new(joiner_dir.path().join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
    let (ak_kp, ak_pub) = gen();
    let key_id: KeyId = [0x31; 8];
    let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &joiner, 1, 50)).as_ref().try_into().unwrap();
    let cred = Credential { kind: CredKind::Phrase, key: phrase.signing_key().public_key(), label: "p".into(), held_on: None };
    let objects = vec![
        by_phrase(&phrase, Object::Genesis { cred }),
        by_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
        by_phrase(&phrase, Object::Enrol { device: mac, until: None, name: None }),
        by_phrase(&phrase, Object::AuthKey { key_id, public: ak_pub, uses: None, expires: 100_000, ephemeral, groups: vec!["ci".into()] }),
        by_device(&mac_kp, Object::Redeem { key_id, device: joiner, nonce: 1, at: 50, proof }),
    ];
    let m = Mesh { phrase, mac_kp, mac, joiner_dir, joiner, objects };
    let mut ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    ps.set_root(owner_fingerprint(&m.phrase.signing_key().public_key())).unwrap();
    for o in &m.objects {
        ps.insert_signed(o).unwrap();
    }
    m
}

fn insert(m: &Mesh, s: &Signed) {
    PersistentAccessStore::open(m.joiner_dir.path()).unwrap().insert_signed(s).unwrap();
}

/// The state of `ask` in the joiner's store, judged from the Mac's seat.
fn judged(m: &Mesh, ask: &Hash, now: u64) -> Option<AskState> {
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), now);
    state(ps.store(), &engine_of(&b, now), ask, now)
}

fn approval_of(m: &Mesh, ask: &Hash, now: u64) -> Result<(DeviceKey, Object)> {
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), now);
    approval(ps.store(), &engine_of(&b, now), ask, now)
}

fn owner_enrolled(m: &Mesh, d: &DeviceKey) -> bool {
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), NOW);
    engine_of(&b, now).owner_enrolled(&device_id(d))
}

/// The key alone, and the key plus the device's own ask, never make an own
/// device. Only the owner-signed Enrol does, and that is the approval.
#[test]
fn a_key_and_an_ask_alone_never_make_an_own_device() {
    let m = mesh(false);
    assert!(!owner_enrolled(&m, &m.joiner), "the key alone: temporary");
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    assert_eq!(filed.number, number(&filed.ask));
    assert_eq!(filed.device, short(&m.joiner));
    assert!(!owner_enrolled(&m, &m.joiner), "the key plus its ask: still temporary");
    assert_eq!(judged(&m, &filed.ask, NOW), Some(AskState::Waiting));
    assert_eq!(mine(m.joiner_dir.path(), NOW).map(|(_, s)| s), Some(AskState::Waiting));
    // Filing again returns the open ask, never a second one.
    assert_eq!(file(m.joiner_dir.path(), NOW + 5).unwrap().ask, filed.ask);

    // An Enrol signed by a device key (the Mac's, not an owner credential)
    // is refused by the store: no owner proof, no own device.
    let by_mac = by_device(&m.mac_kp, Object::Enrol { device: m.joiner, until: None, name: None });
    assert!(PersistentAccessStore::open(m.joiner_dir.path()).unwrap().insert_signed(&by_mac).is_err());
    assert!(!owner_enrolled(&m, &m.joiner));

    // The owner's approval is exactly the asked Enrol, signed with owner proof.
    let (dev, object) = approval_of(&m, &filed.ask, NOW).unwrap();
    assert_eq!(dev, m.joiner);
    assert_eq!(object, Object::Enrol { device: m.joiner, until: None, name: None });
    insert(&m, &by_phrase(&m.phrase, object));
    assert!(owner_enrolled(&m, &m.joiner));
    assert_eq!(judged(&m, &filed.ask, NOW), Some(AskState::Approved));
    assert_eq!(mine(m.joiner_dir.path(), NOW).map(|(_, s)| s), Some(AskState::Approved));
    assert!(approval_of(&m, &filed.ask, NOW).is_err(), "an approved ask is not approved again");
}

/// A decline is an owner device's signed answer; it closes the ask for good
/// and the device stays temporary. The asker's own answer is a withdraw.
#[test]
fn a_decline_leaves_it_temporary_and_closes_the_ask() {
    let m = mesh(false);
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    insert(&m, &by_device(&m.mac_kp, Object::Answer { request: filed.ask, scope: None }));
    assert_eq!(judged(&m, &filed.ask, NOW), Some(AskState::Declined));
    let e = approval_of(&m, &filed.ask, NOW).unwrap_err().to_string();
    assert!(e.contains("declined"), "{e}");
    assert!(!owner_enrolled(&m, &m.joiner));
    assert_eq!(mine(m.joiner_dir.path(), NOW).map(|(_, s)| s), Some(AskState::Declined));
    // The decline sticks to the device: it does not file again, and a newer
    // ask it signs anyway is neither listed nor approvable.
    let e = file(m.joiner_dir.path(), NOW + 10).unwrap_err().to_string();
    assert!(e.contains("declined this device"), "{e}");
    let jk = crate::recv::store::OverlayKey::new(m.joiner_dir.path().join(crate::recv::store::OVERLAY_KEY_FILE)).keypair().unwrap();
    let again = sign_ask(m.joiner, NOW + 20, &|b| jk.sign(b).as_ref().to_vec()).unwrap();
    insert(&m, &again);
    assert_eq!(judged(&m, &again.hash(), NOW + 20), Some(AskState::Declined));
    assert!(approval_of(&m, &again.hash(), NOW + 20).is_err());
    {
        let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
        let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), NOW + 20);
        assert!(open_asks(ps.store(), &engine_of(&b, now), now).is_empty());
    }

    let m = mesh(false);
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    let jk = crate::recv::store::OverlayKey::new(m.joiner_dir.path().join(crate::recv::store::OVERLAY_KEY_FILE)).keypair().unwrap();
    insert(&m, &by_device(&jk, Object::Answer { request: filed.ask, scope: None }));
    assert_eq!(judged(&m, &filed.ask, NOW), Some(AskState::Closed), "the asker's own answer withdraws");
}

/// Silence is never a yes: past its hour the ask expires, nothing approves it.
#[test]
fn an_unanswered_ask_expires_and_nothing_approves_it() {
    let m = mesh(false);
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    assert_eq!(filed.expires_at, NOW + TTL);
    assert_eq!(judged(&m, &filed.ask, NOW + TTL), Some(AskState::Waiting));
    assert_eq!(judged(&m, &filed.ask, NOW + TTL + 1), Some(AskState::Expired));
    assert!(approval_of(&m, &filed.ask, NOW + TTL + 1).is_err());
    assert!(!owner_enrolled(&m, &m.joiner));
    // A new ask after expiry is a new object, with its own number.
    let again = file(m.joiner_dir.path(), NOW + TTL + 2).unwrap();
    assert_ne!(again.ask, filed.ask);
    assert_eq!(judged(&m, &filed.ask, NOW + TTL + 2), Some(AskState::Closed), "replaced");
}

/// An ask binds its own signer: an ask carrying another device's Enrol, or
/// an Enrol with an end, is not a join ask, so nothing lists or approves it.
#[test]
fn an_ask_counts_only_for_its_own_signer() {
    let m = mesh(false);
    let (other_kp, _) = gen();
    let for_joiner = AskPayload::Object(Box::new(Object::Enrol { device: m.joiner, until: None, name: None }));
    let forged = by_device(&other_kp, Object::OwnerAsk { at: NOW, nonce: [1; 16], ask: for_joiner });
    assert_eq!(subject(&forged), None, "another device asking for the joiner");
    let jk = crate::recv::store::OverlayKey::new(m.joiner_dir.path().join(crate::recv::store::OVERLAY_KEY_FILE)).keypair().unwrap();
    let bounded = AskPayload::Object(Box::new(Object::Enrol { device: m.joiner, until: Some(5_000), name: None }));
    assert_eq!(subject(&by_device(&jk, Object::OwnerAsk { at: NOW, nonce: [2; 16], ask: bounded })), None);
    let freeze = AskPayload::Object(Box::new(Object::Freeze { device: m.mac }));
    assert_eq!(subject(&by_device(&jk, Object::OwnerAsk { at: NOW, nonce: [3; 16], ask: freeze })), None);
    insert(&m, &forged);
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), NOW);
    assert!(open_asks(ps.store(), &engine_of(&b, now), now).is_empty());
    assert!(approval(ps.store(), &engine_of(&b, now), &forged.hash(), now).is_err());
}

/// An ephemeral key's member never asks, and one of the owner's devices has
/// nothing to ask.
#[test]
fn only_a_lasting_temporary_member_asks() {
    let m = mesh(true);
    let e = file(m.joiner_dir.path(), NOW).unwrap_err().to_string();
    assert!(e.contains("temporary devices only"), "{e}");
    let m = mesh(false);
    insert(&m, &by_phrase(&m.phrase, Object::Enrol { device: m.joiner, until: None, name: None }));
    assert!(file(m.joiner_dir.path(), NOW).is_err());
}

/// The carrier: the joiner's ask goes only to the owner's devices, is taken
/// only from the joiner itself or from an owner device, and only while the
/// joiner is a temporary member.
#[test]
fn gossip_carries_a_join_ask_only_between_the_joiner_and_owner_devices() {
    let m = mesh(false);
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let ask = ps.store().get(&filed.ask).unwrap().clone();
    let (_, stranger) = gen();
    assert!(visible_hashes(ps.store(), GossipPeerScope::OwnerEnrolled).contains(&filed.ask));
    assert!(!visible_hashes(ps.store(), GossipPeerScope::KeyJoined(stranger)).contains(&filed.ask));
    assert!(!visible_hashes(ps.store(), GossipPeerScope::Outsider(stranger)).contains(&filed.ask));

    // The Mac's store: the mesh without the ask.
    let mac_dir = Dir::new();
    let mut mac_ps = PersistentAccessStore::open(mac_dir.path()).unwrap();
    mac_ps.set_root(owner_fingerprint(&m.phrase.signing_key().public_key())).unwrap();
    for o in &m.objects {
        mac_ps.insert_signed(o).unwrap();
    }
    let raw = vec![ask.encode()];
    let v = OwnerVerifier::tunlion();
    let took = |scope| filter_gossip_incoming_objects(mac_ps.store(), scope, &raw, false, NOW, &v).len();
    assert_eq!(took(GossipPeerScope::KeyJoined(m.joiner)), 1, "from the joiner itself");
    assert_eq!(took(GossipPeerScope::OwnerEnrolled), 1, "passed on by an owner device");
    assert_eq!(took(GossipPeerScope::KeyJoined(stranger)), 0, "another key member passing it on");
    assert_eq!(took(GossipPeerScope::Outsider(m.joiner)), 0, "an outsider");
    // An ask from a device that is not a temporary member is never taken.
    let (lone_kp, lone) = gen();
    let lone_ask = sign_ask(lone, NOW, &|b| lone_kp.sign(b).as_ref().to_vec()).unwrap();
    let raw2 = vec![lone_ask.encode()];
    assert_eq!(filter_gossip_incoming_objects(mac_ps.store(), GossipPeerScope::KeyJoined(lone), &raw2, false, NOW, &v).len(), 0);
    // An ask dated beyond the receiver's clock plus SKEW is not taken.
    let jk = crate::recv::store::OverlayKey::new(m.joiner_dir.path().join(crate::recv::store::OVERLAY_KEY_FILE)).keypair().unwrap();
    let ahead = sign_ask(m.joiner, NOW + SKEW + 60, &|b| jk.sign(b).as_ref().to_vec()).unwrap();
    let raw3 = vec![ahead.encode()];
    assert_eq!(filter_gossip_incoming_objects(mac_ps.store(), GossipPeerScope::KeyJoined(m.joiner), &raw3, false, NOW, &v).len(), 0);
}

/// The owner's screen names the exact device and what it becomes.
#[test]
fn the_owner_screen_names_the_device_and_what_it_becomes() {
    let m = mesh(false);
    let filed = file(m.joiner_dir.path(), NOW).unwrap();
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    let (b, now) = bridged(ps.store(), Some(&m.mac), ps.local_state(), NOW);
    let open = open_asks(ps.store(), &engine_of(&b, now), now);
    assert_eq!(open.len(), 1);
    let a = &open[0];
    assert_eq!((a.device, a.number, a.groups.clone()), (m.joiner, filed.number, vec!["ci".to_string()]));
    assert!(choices(&a.ask).contains(&a.number));
    let d = words::detail(a, "a device");
    assert!(d[0].contains(&short(&m.joiner)) && d[0].contains("join key for ci") && d[0].contains("temporary now"), "{d:?}");
    assert!(d[0].starts_with("A device joined with a join key"), "words first, never key digits: {d:?}");
    assert!(words::detail(a, "\"lab\"")[0].starts_with("\"lab\" joined with a join key"));
    assert!(words::caution(a).contains(&format!("the number {}", a.number)));
    assert_eq!(words::title("\"lab\""), "Make \"lab\" one of your devices");
    assert!(words::waiting(&filed).contains(&filed.number.to_string()));
    for s in [words::QUESTION.to_string(), words::waiting(&filed), d.join(" "), words::caution(a)] {
        assert!(!s.contains('\u{2014}'), "no em dash: {s}");
    }
    let id = hex::encode(a.ask);
    assert_eq!(resolve(ps.store(), &engine_of(&b, now), &id[..12], now), Some(a.ask));
    assert_eq!(resolve(ps.store(), &engine_of(&b, now), &id, now), Some(a.ask));
    assert_eq!(resolve(ps.store(), &engine_of(&b, now), "1234", now), None, "too short");
    assert_eq!(resolve(ps.store(), &engine_of(&b, now), "7", now), None, "an old numeric id");
}

/// The access mesh vouches for a link only between two current, uncut
/// members: the rule that keeps another owner's device connected without
/// admitting it to the fleet (`recv::fleet::RejectedHello::KeepForMesh`).
#[test]
fn the_mesh_vouches_only_for_current_uncut_members() {
    use crate::access_store::mesh_vouches;
    let m = mesh(false);
    let (_, stranger) = gen();
    let at = |ps: &PersistentAccessStore, me: &DeviceKey, peer: &DeviceKey| {
        mesh_vouches(ps.store(), Some(me), ps.local_state(), peer, NOW)
    };
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    assert!(at(&ps, &m.joiner, &m.mac), "a key member and the owner's device");
    assert!(at(&ps, &m.mac, &m.joiner), "and back");
    assert!(!at(&ps, &m.joiner, &stranger), "a device the mesh does not count");
    assert!(!at(&ps, &stranger, &m.mac), "a device that is itself not a member vouches for nobody");
    assert!(!mesh_vouches(ps.store(), None, ps.local_state(), &m.mac, NOW));
    drop(ps);
    insert(&m, &by_phrase(&m.phrase, Object::Freeze { device: m.joiner }));
    let ps = PersistentAccessStore::open(m.joiner_dir.path()).unwrap();
    assert!(!at(&ps, &m.mac, &m.joiner), "a frozen member is no longer vouched for");
}
