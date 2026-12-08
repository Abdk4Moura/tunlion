//! A device the owner added as his own, made able to judge.
//!
//! An invitation join leaves the joiner's access store rootless: it holds the
//! `Pair` (and its grant) the joiner signed toward the device it joined under,
//! and nothing of the mesh. Gossip carries only a message whose root is the
//! store's own, so even once the owner signs the joiner's `Enrol`, the joiner
//! never learns the mesh it is now a member of.
//!
//! So the joiner asks the device it joined under, on the first gossip message
//! that device sends while the store is rootless ([`ASK_TYPE`]); that device
//! answers only a peer owner-enrolled in its store, with the mesh's core
//! objects ([`BUNDLE_TYPE`]): the genesis, the credentials and their removals,
//! the mesh, enrolments, removals, freezes and batches. The joiner adopts them
//! ([`adopt`]) only when all of these hold, else nothing is written:
//!
//! - its store is rootless (never set up, no root);
//! - the sender is the device it joined under: the joiner signed a `Pair`
//!   naming it (the fleet certificate's key and the mesh's owner proof are
//!   different key families, so this pairing is the link between them);
//! - the genesis's fingerprint is the bundle's root, and a mesh object exists;
//! - the bundle owner-enrols both the joiner and the sender (the engine's
//!   count: a live credential of that mesh, not cut).
//!
//! Ordinary gossip carries everything else once the store is active.

use std::collections::BTreeSet;

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use tunlion_objects::{DeviceKey, Hash, Kind, Object, PublicKey, Signed, Store};

use crate::access_store::{
    classify_peer_scope, hash_id, is_owner_enrolled, parse_hash_id, visible_hashes,
    GossipPeerScope, LocalState, PersistentAccessStore,
};

/// The joiner's ask: "my store is rootless; send me the mesh".
pub const ASK_TYPE: &str = "access-own-ask";
/// The answer: the mesh's core objects, for a peer owner-enrolled here.
pub const BUNDLE_TYPE: &str = "access-own-bundle";

/// The largest bundle sent: one control message on the smallest transport (an
/// SCTP data channel caps a message at 64 KiB), with room for the envelope.
pub const MAX_BUNDLE_BYTES: usize = 60 * 1024;

/// The kinds a joiner needs to judge: who the owner is, which credentials
/// count, the mesh, and who is in or out of it. Everything else follows by
/// gossip once the store is active.
const CORE: &[Kind] = &[
    Kind::Genesis,
    Kind::CredAdd,
    Kind::CredRm,
    Kind::Mesh,
    Kind::MeshName,
    Kind::Enrol,
    Kind::Remove,
    Kind::Freeze,
    Kind::Unfreeze,
    Kind::Batch,
];

/// Whether the store at `ps` is rootless: never set up and holding no root.
pub fn is_rootless(ps: &PersistentAccessStore) -> bool {
    !ps.local_state().setup_complete && ps.local_state().root_hash().ok().flatten().is_none()
}

/// The ask, as sent.
pub fn ask() -> Value {
    json!({ "type": ASK_TYPE })
}

/// Why a peer's ask gets no bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoBundle {
    /// The peer is not owner-enrolled here (an outsider, a key-joined
    /// device, a cut one), or this store holds no mesh.
    NotMember,
    /// The core objects, serialized, exceed [`MAX_BUNDLE_BYTES`].
    TooLarge(usize),
}

/// The answer to `peer`'s ask: the core objects of this mesh, only when
/// `peer` is owner-enrolled here and the bundle fits one control message.
pub fn bundle_for(
    ps: &PersistentAccessStore,
    self_key: Option<&DeviceKey>,
    peer: &DeviceKey,
    now: u64,
) -> std::result::Result<Value, NoBundle> {
    let store = ps.store();
    if classify_peer_scope(store, self_key, ps.local_state(), peer, now) != GossipPeerScope::OwnerEnrolled {
        return Err(NoBundle::NotMember);
    }
    if store.of_kind(Kind::Genesis).next().is_none() {
        return Err(NoBundle::NotMember);
    }
    let objects: Vec<String> = visible_hashes(store, GossipPeerScope::OwnerEnrolled)
        .iter()
        .filter_map(|h| store.get(h))
        .filter(|s| CORE.contains(&s.object.kind()))
        .map(|s| B64.encode(s.encode()))
        .collect();
    let v = json!({ "type": BUNDLE_TYPE, "root": hash_id(store.root()), "objects": objects });
    let len = v.to_string().len();
    if len > MAX_BUNDLE_BYTES {
        return Err(NoBundle::TooLarge(len));
    }
    Ok(v)
}

/// The line the owner's daemon prints when an own device's bundle is too
/// large to send, so it is never silent. Pure.
pub fn too_large_line(len: usize) -> String {
    format!(
        "  an own device asked for its mesh's access objects, but they take {} KiB, more than the {} KiB one message carries, so none were sent; that device stays without them until the mesh holds fewer credentials, freezes or batches",
        len.div_ceil(1024),
        MAX_BUNDLE_BYTES / 1024
    )
}

/// Adopt the bundle `v` from `sender` into the rootless store `ps`, under the
/// checks in the module comment. Returns the adopted root. On any refusal
/// nothing is written.
pub fn adopt(
    ps: &mut PersistentAccessStore,
    self_key: &DeviceKey,
    sender: &DeviceKey,
    v: &Value,
    now: u64,
) -> Result<Hash> {
    if v.get("type").and_then(Value::as_str) != Some(BUNDLE_TYPE) {
        bail!("expected {BUNDLE_TYPE}");
    }
    if !is_rootless(ps) {
        bail!("this device's access store already belongs to a mesh");
    }
    let me = PublicKey::ed25519(*self_key);
    let joined_under = ps.store().of_kind(Kind::Pair).any(|(_, s)| {
        s.signer == me && matches!(&s.object, Object::Pair { subject, .. } if subject == sender)
    });
    if !joined_under {
        bail!("the bundle does not come from the device this one joined under");
    }
    let root = v
        .get("root")
        .and_then(Value::as_str)
        .and_then(parse_hash_id)
        .ok_or_else(|| anyhow!("the bundle names no mesh"))?;
    let raws = decode_objects(v)?;
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let mut mem = Store::new(root);
    let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
    let _ = mem.insert_many(&refs, &verifier);
    let genesis_ok = mem.of_kind(Kind::Genesis).any(|(_, s)| {
        matches!(&s.object, Object::Genesis { cred } if tunlion_objects::owner_fingerprint(&cred.key) == root)
    });
    if !genesis_ok {
        bail!("the bundle's genesis is not the mesh it names");
    }
    if mem.of_kind(Kind::Mesh).next().is_none() {
        bail!("the bundle carries no mesh object");
    }
    let local = LocalState::default();
    if !is_owner_enrolled(&mem, Some(self_key), &local, self_key, now) {
        bail!("the bundle does not enrol this device with owner proof");
    }
    if !is_owner_enrolled(&mem, Some(self_key), &local, sender, now) {
        bail!("the bundle does not enrol the device that sent it");
    }
    ps.set_root(root)?;
    let frames: Vec<Vec<u8>> = mem.iter().map(|(_, s)| s.encode()).collect();
    let _ = ps.insert_many_raw(&frames)?;
    ps.record_heard(now)?;
    ps.mark_setup_complete_and_activate(self_key)?;
    Ok(root)
}

fn decode_objects(v: &Value) -> Result<Vec<Vec<u8>>> {
    let arr = v
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("the bundle carries no objects"))?;
    if arr.len() > crate::access_store::MAX_STORE_OBJECTS {
        bail!("the bundle carries too many objects");
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| anyhow!("a bundle object is not a string"))?;
        let raw = B64.decode(s).map_err(|_| anyhow!("a bundle object is not base64"))?;
        let signed = Signed::decode(&raw).map_err(|_| anyhow!("a bundle object does not decode"))?;
        if !CORE.contains(&signed.object.kind()) {
            bail!("the bundle carries a {} object", signed.object.kind().name());
        }
        if seen.insert(raw.clone()) {
            out.push(raw);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{CredKind, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).unwrap();
            let p = std::env::temp_dir().join(format!("tunlion-own-enrol-{label}-{}", u64::from_le_bytes(b)));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn device(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn pubkey(kp: &Ed25519KeyPair) -> DeviceKey {
        kp.public_key().as_ref().try_into().unwrap()
    }

    fn sign(kp: &Ed25519KeyPair, o: Object) -> Signed {
        Signed::sign(o, PublicKey::ed25519(pubkey(kp)), |m| kp.sign(m).as_ref().to_vec())
    }

    /// A mesh whose genesis is the phrase `owner`, enrolling `members`.
    fn mesh(owner: &RecoveryPhrase, members: &[DeviceKey]) -> (Hash, Vec<Signed>) {
        let sk = owner.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        let root = tunlion_objects::owner_fingerprint(&pk);
        let mut out = vec![
            by_owner(Object::Genesis { cred }),
            by_owner(Object::Mesh { window: 7 * 24 * 3600, until: None }),
        ];
        for m in members {
            out.push(by_owner(Object::Enrol { device: *m, until: None }));
        }
        (root, out)
    }

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::generate().unwrap()
    }

    fn bundle(root: &Hash, objs: &[Signed]) -> Value {
        json!({
            "type": BUNDLE_TYPE,
            "root": hash_id(root),
            "objects": objs.iter().map(|s| B64.encode(s.encode())).collect::<Vec<_>>(),
        })
    }

    /// The joiner's store as an invitation join leaves it: rootless, holding
    /// its own Pair toward the device it joined under.
    fn joined(dir: &std::path::Path, me: &Ed25519KeyPair, under: DeviceKey) -> PersistentAccessStore {
        let mut ps = PersistentAccessStore::open(dir).unwrap();
        let pair = sign(me, Object::Pair { subject: under, until: Some(u64::MAX / 4), introduced_by: None });
        ps.insert_signed(&pair).unwrap();
        ps
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn a_rootless_joiner_adopts_the_mesh_that_enrols_it() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        assert!(is_rootless(&ps));
        let (root, objs) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        let got = adopt(&mut ps, &pubkey(&me), &pubkey(&owner_dev), &bundle(&root, &objs), NOW).unwrap();
        assert_eq!(got, root);
        assert!(PersistentAccessStore::exists(dir.path()), "the store is active");
        assert!(!is_rootless(&ps));
        assert!(is_owner_enrolled(ps.store(), Some(&pubkey(&me)), ps.local_state(), &pubkey(&me), NOW));
        // The joiner's own Pair survived the re-root.
        assert_eq!(ps.store().of_kind(Kind::Pair).count(), 1);
    }

    #[test]
    fn a_bundle_for_another_mesh_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner, other) = (device(1), device(2), phrase(), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, _) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        let (_, foreign) = mesh(&other, &[pubkey(&me), pubkey(&owner_dev)]);
        let err = adopt(&mut ps, &pubkey(&me), &pubkey(&owner_dev), &bundle(&root, &foreign), NOW).unwrap_err();
        assert!(err.to_string().contains("not the mesh it names"), "{err}");
        assert!(is_rootless(&ps), "nothing was written");
        assert!(!PersistentAccessStore::exists(dir.path()));
    }

    #[test]
    fn a_bundle_that_does_not_enrol_the_joiner_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, objs) = mesh(&owner, &[pubkey(&owner_dev)]);
        let err = adopt(&mut ps, &pubkey(&me), &pubkey(&owner_dev), &bundle(&root, &objs), NOW).unwrap_err();
        assert!(err.to_string().contains("does not enrol this device"), "{err}");
        assert!(is_rootless(&ps));
        assert!(!PersistentAccessStore::exists(dir.path()));
    }

    #[test]
    fn a_bundle_from_a_device_it_did_not_join_under_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner, stranger) = (device(1), device(2), phrase(), device(5));
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, objs) = mesh(&owner, &[pubkey(&me), pubkey(&stranger)]);
        let err = adopt(&mut ps, &pubkey(&me), &pubkey(&stranger), &bundle(&root, &objs), NOW).unwrap_err();
        assert!(err.to_string().contains("joined under"), "{err}");
        assert!(is_rootless(&ps));
    }

    #[test]
    fn a_bundle_with_a_device_signed_extra_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, mut objs) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        objs.push(sign(&owner_dev, Object::Pair { subject: pubkey(&me), until: None, introduced_by: None }));
        let err = adopt(&mut ps, &pubkey(&me), &pubkey(&owner_dev), &bundle(&root, &objs), NOW).unwrap_err();
        assert!(err.to_string().contains("carries a pair object"), "{err}");
        assert!(is_rootless(&ps));
    }

    #[test]
    fn the_owner_answers_only_an_owner_enrolled_peer() {
        let dir = TempDir::new("t");
        let (owner_dev, owner, joiner, outsider) = (device(2), phrase(), device(1), device(6));
        let (root, objs) = mesh(&owner, &[pubkey(&owner_dev), pubkey(&joiner)]);
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(root).unwrap();
        for s in &objs {
            ps.insert_signed(s).unwrap();
        }
        let me = pubkey(&owner_dev);
        let b = bundle_for(&ps, Some(&me), &pubkey(&joiner), NOW).expect("an enrolled peer gets the bundle");
        assert_eq!(b["root"], json!(hash_id(&root)));
        assert_eq!(b["objects"].as_array().unwrap().len(), objs.len());
        assert_eq!(bundle_for(&ps, Some(&me), &pubkey(&outsider), NOW).unwrap_err(), NoBundle::NotMember, "an outsider gets nothing");
    }

    #[test]
    fn the_too_large_line_says_why_nothing_was_sent() {
        let line = too_large_line(70 * 1024);
        assert!(line.contains("70 KiB") && line.contains("60 KiB") && line.contains("none were sent"), "{line}");
    }
}
