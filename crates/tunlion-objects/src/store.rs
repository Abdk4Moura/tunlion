//! The append-only object store: insert-if-valid, dedupe by hash, query by
//! kind and by what an object is about. A pure data structure; the daemon
//! persists and gossips it.

use std::collections::{BTreeMap, BTreeSet};

use crate::chain::Link;
use crate::object::{CredKind, DeviceKey, Hash, KeyId, Kind, Object, SignedBy, Target};
use crate::signed::{ed25519_verify, Alg, PublicKey, Signed, Verifier};
use crate::{gossip, owner_fingerprint, redeem_bytes, Refusal};

/// What an object is about, for [`Store::about`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ref {
    Device(DeviceKey),
    /// Another object, by hash (the freeze an unfreeze names, the grant a
    /// revoke names, the request an answer names).
    Object(Hash),
    AuthKey(KeyId),
    Credential(PublicKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    New(Hash),
    /// Already held: nothing changed and no signature was checked.
    Duplicate(Hash),
}

#[derive(Clone, Debug)]
pub struct Store {
    /// The owner fingerprint this device holds: the mesh ID.
    root: Hash,
    objects: BTreeMap<Hash, Signed>,
    by_kind: BTreeMap<Kind, Vec<Hash>>,
    by_ref: BTreeMap<Ref, Vec<Hash>>,
    /// Every kind each credential key was added as.
    credentials: BTreeMap<PublicKey, BTreeSet<CredKind>>,
    authkeys: BTreeMap<KeyId, Vec<[u8; 32]>>,
    /// Each batch item's name ([`Signed::item_name`]): the batch and the
    /// item's index in it.
    items: BTreeMap<Hash, (Hash, usize)>,
}

impl Store {
    pub fn new(root: Hash) -> Store {
        Store {
            root,
            objects: BTreeMap::new(),
            by_kind: BTreeMap::new(),
            by_ref: BTreeMap::new(),
            credentials: BTreeMap::new(),
            authkeys: BTreeMap::new(),
            items: BTreeMap::new(),
        }
    }

    /// The verify path, then append. In order: canonical bytes, the signature,
    /// then the signer's credential ([`Kind::signed_by`]). Every signer check
    /// is monotone in what the store holds: a refusal may become an acceptance
    /// once more objects arrive (a credential's `cred_add`, an auth key's
    /// record), never the reverse, so every arrival order converges on the same
    /// store (see [`Store::insert_many`]).
    ///
    /// The store decides what is well formed and properly signed. Whether an
    /// object COUNTS (ranks, liveness, freezes, lifetimes) is the engine's.
    pub fn insert(&mut self, raw: &[u8], v: &dyn Verifier) -> Result<Inserted, Refusal> {
        let s = Signed::decode(raw)?;
        let h = s.hash();
        if self.objects.contains_key(&h) {
            return Ok(Inserted::Duplicate(h));
        }
        s.verify_signature(v)?;
        self.check_signer(&s)?;
        self.append(h, s);
        Ok(Inserted::New(h))
    }

    /// Insert objects in any order: retry the refused ones until a pass adds
    /// nothing. Returns each still refused object's index and refusal.
    pub fn insert_many(&mut self, raws: &[&[u8]], v: &dyn Verifier) -> Vec<(usize, Refusal)> {
        let mut pending: Vec<usize> = (0..raws.len()).collect();
        loop {
            let before = self.objects.len();
            let mut refused = Vec::new();
            for i in pending {
                if let Err(r) = self.insert(raws[i], v) {
                    refused.push((i, r));
                }
            }
            if self.objects.len() == before {
                return refused;
            }
            pending = refused.into_iter().map(|(i, _)| i).collect();
        }
    }

    fn check_signer(&self, s: &Signed) -> Result<(), Refusal> {
        let kinds = self.credentials.get(&s.signer);
        let rank = kinds.and_then(|k| k.iter().map(|c| c.rank()).max()).unwrap_or(0);
        match s.object.kind().signed_by() {
            SignedBy::Itself => {
                // The genesis is always the recovery phrase.
                let Object::Genesis { cred } = &s.object else { unreachable!() };
                if cred.kind != CredKind::Phrase || cred.key != s.signer || owner_fingerprint(&s.signer) != self.root {
                    return Err(Refusal::SignerNotAllowed);
                }
            }
            SignedBy::Owner => {
                if kinds.is_none() {
                    return Err(Refusal::UnknownSigner);
                }
                // A credential is added only by a signer the engine's one rule
                // lets add it (`tunlion_access::may_add`: at least its rank,
                // and the phrase only as the genesis), judged on the same
                // static rank the engine admits declarations by; removing a
                // credential or making an allowance takes rank 2 (section 4).
                // Which ranks a removal may reach, and whether a key still
                // counts, is the engine's: this check stays monotone in what
                // the store holds.
                let allowed = match &s.object {
                    Object::CredAdd { cred } => tunlion_access::may_add(rank, cred.kind.rank()),
                    Object::CredRm { .. } | Object::Exception { .. } => rank >= 2,
                    _ => true,
                };
                if !allowed {
                    return Err(Refusal::SignerNotAllowed);
                }
            }
            SignedBy::Device => {
                if s.signer.alg != Alg::Ed25519 {
                    return Err(Refusal::SignerNotAllowed);
                }
            }
            SignedBy::Either => {}
        }
        if let Object::Redeem { key_id, device, nonce, at, proof } = &s.object {
            let publics = self.authkeys.get(key_id).ok_or(Refusal::UnknownAuthKey)?;
            let msg = redeem_bytes(key_id, device, *nonce, *at);
            if !publics.iter().any(|p| ed25519_verify(p, &msg, proof)) {
                return Err(Refusal::RedeemProof);
            }
        }
        Ok(())
    }

    fn append(&mut self, h: Hash, s: Signed) {
        self.by_kind.entry(s.object.kind()).or_default().push(h);
        for r in refs(&s.object, &s.signer) {
            self.by_ref.entry(r).or_default().push(h);
        }
        match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } => {
                self.credentials.entry(cred.key.clone()).or_default().insert(cred.kind);
            }
            Object::AuthKey { key_id, public, .. } | Object::OwnedKey { key_id, public, .. } => self.authkeys.entry(*key_id).or_default().push(*public),
            Object::Batch { items } => {
                for (i, it) in items.iter().enumerate() {
                    self.items.entry(Signed::item_name(&it.object, &s.signer)).or_insert((h, i));
                    // A key signed with the group it makes is a key a
                    // redemption verifies against like any other.
                    if let Object::AuthKey { key_id, public, .. } | Object::OwnedKey { key_id, public, .. } = &it.object {
                        self.authkeys.entry(*key_id).or_default().push(*public);
                    }
                }
            }
            _ => {}
        }
        self.objects.insert(h, s);
    }

    /// The objects `keep` names, as a store of their own, without checking
    /// them again: each was checked when this store took it. What a peer
    /// would hold of this store (gossip judges a shown set as the peer will).
    pub fn subset(&self, keep: impl Fn(&Hash) -> bool) -> Store {
        let mut out = Store::new(self.root);
        for (h, s) in &self.objects {
            if keep(h) {
                out.append(*h, s.clone());
            }
        }
        out
    }

        pub fn root(&self) -> &Hash {
        &self.root
    }
    pub fn len(&self) -> usize {
        self.objects.len()
    }
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
    pub fn get(&self, h: &Hash) -> Option<&Signed> {
        self.objects.get(h)
    }

    /// The object named `h` and its signer: a held object, or an item of a
    /// held batch by its item name. A batch item counts as signed by the
    /// batch's signer, so a revoke or an unfreeze names it the same way it
    /// names an object signed on its own.
    pub fn named(&self, h: &Hash) -> Option<(&Object, &PublicKey)> {
        if let Some(s) = self.objects.get(h) {
            return Some((&s.object, &s.signer));
        }
        let (b, i) = self.items.get(h)?;
        let s = &self.objects[b];
        match &s.object {
            Object::Batch { items } => Some((&items[*i].object, &s.signer)),
            _ => None,
        }
    }

    /// Every object, in hash order.
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Signed)> {
        self.objects.iter()
    }

    /// Objects of one kind, in arrival order.
    pub fn of_kind(&self, kind: Kind) -> impl Iterator<Item = (&Hash, &Signed)> {
        self.lookup(self.by_kind.get(&kind))
    }

    /// Every object of `kind` held, signed alone or as an item of a batch:
    /// the object, and the signed envelope that carries it (whose signer is
    /// the object's). A record made in one signature with others (a join key
    /// with the group it names) is still a record of its kind.
    pub fn items_of_kind(&self, kind: Kind) -> impl Iterator<Item = (&Signed, &Object)> {
        let alone = self.of_kind(kind).map(|(_, s)| (s, &s.object));
        let batched = self.of_kind(Kind::Batch).flat_map(move |(_, s)| {
            let items: &[crate::BatchItem] = match &s.object {
                Object::Batch { items } => items,
                _ => &[],
            };
            items.iter().filter(move |i| i.object.kind() == kind).map(move |i| (s, &i.object))
        });
        alone.chain(batched)
    }

    /// Objects about `r`, in arrival order.
    pub fn about(&self, r: &Ref) -> impl Iterator<Item = (&Hash, &Signed)> {
        self.lookup(self.by_ref.get(r))
    }

    fn lookup<'a>(&'a self, hs: Option<&'a Vec<Hash>>) -> impl Iterator<Item = (&'a Hash, &'a Signed)> {
        hs.into_iter().flatten().map(move |h| (h, &self.objects[h]))
    }

    /// The history entries `device` signed, by sequence number, for
    /// [`crate::chain::check`].
    pub fn history(&self, device: &DeviceKey) -> Vec<Link> {
        let signer = PublicKey::ed25519(*device);
        let mut links: Vec<Link> = self
            .of_kind(Kind::History)
            .filter(|(_, s)| s.signer == signer)
            .map(|(h, s)| match &s.object {
                Object::History { seq, prev, .. } => Link { seq: *seq, hash: *h, prev: *prev },
                _ => unreachable!(),
            })
            .collect();
        links.sort_by_key(|l| (l.seq, l.hash));
        links
    }

    /// The anti-entropy fingerprint of everything held.
    pub fn fingerprint(&self) -> Hash {
        gossip::fingerprint(&self.objects.keys().copied().collect::<Vec<_>>())
    }
}

/// What an object is about. A device-layer object signed by a device is about
/// that device.
fn refs(o: &Object, signer: &PublicKey) -> Vec<Ref> {
    let me = || signer.device_key().map(Ref::Device);
    let grant_target = |t: &Target| match t {
        Target::Device(d) | Target::Service(d, _) => Some(Ref::Device(*d)),
        _ => None,
    };
    match o {
        Object::Genesis { cred } | Object::CredAdd { cred } => vec![Ref::Credential(cred.key.clone())],
        Object::CredRm { key, keep } => std::iter::once(key).chain(keep).map(|k| Ref::Credential(k.clone())).collect(),
        Object::Enrol { device, .. }
        | Object::ClientEnrol { key: device, .. }
        | Object::Rename { device, .. }
        | Object::Remove { device }
        | Object::Freeze { device }
        | Object::Tag { device, .. }
        | Object::Untag { device, .. }
        | Object::SvcTag { device, .. }
        | Object::Exception { device, .. }
        | Object::Left { device, .. } => vec![Ref::Device(*device)],
        Object::Unfreeze { freeze: h } | Object::Revoke { grant: h } | Object::Answer { request: h, .. } => {
            vec![Ref::Object(*h)]
        }
        Object::GroupRename { prev, .. } => prev.iter().map(|h| Ref::Object(*h)).collect(),
        Object::GroupMake { .. } => vec![],
        Object::Pair { .. } | Object::Publish { .. } | Object::History { .. } | Object::OwnerAsk { .. } => {
            me().into_iter().collect()
        }
        Object::Grant(g) | Object::Request { grant: g, .. } => grant_target(&g.target).into_iter().collect(),
        Object::Never { on, .. } => grant_target(on).into_iter().collect(),
        Object::AuthKey { key_id, .. } | Object::OwnedKey { key_id, .. } | Object::Redeem { key_id, .. } | Object::KeyRevoke { key_id, .. } => {
            vec![Ref::AuthKey(*key_id)]
        }
        Object::Batch { items } => items.iter().flat_map(|i| refs(&i.object, signer)).collect(),
        Object::Mesh { .. } | Object::MeshName { .. } | Object::Link { .. } => vec![],
    }
}
