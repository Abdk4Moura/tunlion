//! Properties beyond the fixed vectors: every forged signature bit, wrong
//! signers, the verifier seam, dedupe and queries, and history rewrite and
//! truncation detection over every cut a thief holding the device could make.

use ring::signature::{Ed25519KeyPair, KeyPair};
use tunlion_objects::chain::{self, ChainCheck, Head, Link};
use tunlion_objects::gossip;
use tunlion_objects::*;

struct Key {
    pair: Ed25519KeyPair,
    public: [u8; 32],
}

impl Key {
    fn new(seed: u8) -> Key {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let public = pair.public_key().as_ref().try_into().unwrap();
        Key { pair, public }
    }
    fn pk(&self) -> PublicKey {
        PublicKey::ed25519(self.public)
    }
    fn sign(&self, o: Object) -> Signed {
        Signed::sign(o, self.pk(), |m| self.pair.sign(m).as_ref().to_vec())
    }
    fn raw(&self, o: Object) -> Vec<u8> {
        self.sign(o).encode()
    }
}

fn cred(kind: CredKind, key: PublicKey, held_on: Option<DeviceKey>) -> Credential {
    Credential { kind, key, label: "k".into(), held_on }
}

/// A store with the phrase as genesis (seed 1) and an owner-device key (seed 3).
fn owner_store() -> (Store, Key, Key) {
    let (phrase, okmac) = (Key::new(1), Key::new(3));
    let mut st = Store::new(owner_fingerprint(&phrase.pk()));
    st.insert(&phrase.raw(Object::Genesis { cred: cred(CredKind::Phrase, phrase.pk(), None) }), &Ed25519).unwrap();
    let add = Object::CredAdd { cred: cred(CredKind::Device, okmac.pk(), Some(Key::new(10).public)) };
    st.insert(&phrase.raw(add), &Ed25519).unwrap();
    (st, phrase, okmac)
}

#[test]
fn every_flipped_signature_bit_is_refused() {
    let (mut st, phrase, _) = owner_store();
    let good = phrase.sign(Object::Freeze { device: [9; 32] });
    for bit in 0..good.sig.len() * 8 {
        let mut s = good.clone();
        s.sig[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(st.insert(&s.encode(), &Ed25519), Err(Refusal::Signature), "bit {bit}");
    }
    // a truncated or empty signature
    for len in [0, 63] {
        let mut s = good.clone();
        s.sig.truncate(len);
        assert_eq!(st.insert(&s.encode(), &Ed25519), Err(Refusal::Signature));
    }
    assert_eq!(st.insert(&good.encode(), &Ed25519).map(|_| ()), Ok(()));
}

#[test]
fn a_changed_body_or_signer_is_refused() {
    let (mut st, phrase, okmac) = owner_store();
    let good = phrase.sign(Object::Freeze { device: [9; 32] });
    // the same signature over another device
    let other = Signed { object: Object::Freeze { device: [8; 32] }, ..good.clone() };
    assert_eq!(st.insert(&other.encode(), &Ed25519), Err(Refusal::Signature));
    // the same signature claimed by another signer
    let claimed = Signed { signer: okmac.pk(), ..good.clone() };
    assert_eq!(st.insert(&claimed.encode(), &Ed25519), Err(Refusal::Signature));
    // the same bytes as another kind
    let unfreeze = Signed { object: Object::Unfreeze { freeze: [9; 32] }, ..good };
    assert_eq!(st.insert(&unfreeze.encode(), &Ed25519), Err(Refusal::Signature));
}

#[test]
fn signers_by_kind() {
    let (mut st, phrase, okmac) = owner_store();
    let (stranger, device) = (Key::new(20), Key::new(11));
    // owner proof needs a held credential
    assert_eq!(st.insert(&stranger.raw(Object::Enrol { device: [5; 32], until: None, name: None }), &Ed25519), Err(Refusal::UnknownSigner));
    assert!(st.insert(&okmac.raw(Object::Enrol { device: [5; 32], until: None, name: None }), &Ed25519).is_ok());
    // a rank-1 key adds rank 1, never rank 2, and removes nothing
    let r1 = Object::CredAdd { cred: cred(CredKind::Device, Key::new(4).pk(), Some([6; 32])) };
    assert!(st.insert(&okmac.raw(r1), &Ed25519).is_ok());
    let r2 = Object::CredAdd { cred: cred(CredKind::Passkey, Key::new(5).pk(), None) };
    assert_eq!(st.insert(&okmac.raw(r2.clone()), &Ed25519), Err(Refusal::SignerNotAllowed));
    let rm = Object::CredRm { key: Key::new(4).pk(), keep: vec![] };
    assert_eq!(st.insert(&okmac.raw(rm.clone()), &Ed25519), Err(Refusal::SignerNotAllowed));
    let exc = Object::Exception { device: [6; 32], subject: [7; 32], verb: Verb::Shell, until: Some(9) };
    assert_eq!(st.insert(&okmac.raw(exc.clone()), &Ed25519), Err(Refusal::SignerNotAllowed));
    for o in [r2, rm, exc] {
        assert!(st.insert(&phrase.raw(o), &Ed25519).is_ok());
    }
    // a genesis for another root, or one not signed by the key it names
    let g = |k: &Key| Object::Genesis { cred: cred(CredKind::Passkey, k.pk(), None) };
    assert_eq!(st.insert(&stranger.raw(g(&stranger)), &Ed25519), Err(Refusal::SignerNotAllowed));
    assert_eq!(st.insert(&stranger.raw(g(&phrase)), &Ed25519), Err(Refusal::SignerNotAllowed));
    // device-layer objects take any device key, and only a device key
    assert!(st.insert(&device.raw(Object::Publish { service: "web".into(), port: 80, at: None }), &Ed25519).is_ok());
    // a batch is owner proof
    let batch = Object::Batch { items: vec![BatchItem { queued_by: device.public, object: Object::Remove { device: [5; 32] } }] };
    assert_eq!(st.insert(&device.raw(batch.clone()), &Ed25519), Err(Refusal::UnknownSigner));
    assert!(st.insert(&phrase.raw(batch), &Ed25519).is_ok());
}

/// The store takes a credential add exactly when the one rule says its signer
/// may add it (`tunlion_access::may_add`, the rule the engine admits
/// declarations by): a passkey adds passkeys and owner keys, an owner key
/// owner keys, and nothing adds the phrase. So no declaration counts at the
/// store that the engine would not admit.
#[test]
fn the_store_takes_a_credential_add_by_the_engines_rule() {
    let kinds = [CredKind::Phrase, CredKind::Passkey, CredKind::Device];
    let held = |k: CredKind| (k == CredKind::Device).then_some([6; 32]);
    for signer_kind in kinds {
        for declared in kinds {
            let (phrase, other) = (Key::new(1), Key::new(30));
            let mut st = Store::new(owner_fingerprint(&phrase.pk()));
            st.insert(&phrase.raw(Object::Genesis { cred: cred(CredKind::Phrase, phrase.pk(), None) }), &Ed25519).unwrap();
            let signer = if signer_kind == CredKind::Phrase {
                &phrase
            } else {
                let add = Object::CredAdd { cred: cred(signer_kind, other.pk(), held(signer_kind)) };
                st.insert(&phrase.raw(add), &Ed25519).unwrap();
                &other
            };
            let o = Object::CredAdd { cred: cred(declared, Key::new(31).pk(), held(declared)) };
            let took = st.insert(&signer.raw(o), &Ed25519).is_ok();
            assert_eq!(
                took,
                tunlion_access::may_add(signer_kind.rank(), declared.rank()),
                "{signer_kind:?} adding {declared:?}"
            );
        }
    }
}

/// The seam the owner-proof work plugs into: a stand-in P-256 scheme (a
/// keyed digest, NOT a signature) shows a passkey credential signing through
/// a verifier that dispatches on the algorithm.
struct WithStandIn;

const STAND_IN_KEY: [u8; 33] = [2; 33];

fn stand_in_sig(message: &[u8]) -> Vec<u8> {
    [b"stand-in:".as_slice(), message].concat()
}

impl Verifier for WithStandIn {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        match key.alg {
            Alg::Ed25519 => Ed25519.verify(key, message, signature),
            Alg::P256 => key.key == STAND_IN_KEY && signature == stand_in_sig(message),
        }
    }
}

#[test]
fn a_second_signature_scheme_plugs_in() {
    let (mut st, phrase, _) = owner_store();
    let passkey = PublicKey { alg: Alg::P256, key: STAND_IN_KEY.to_vec() };
    let add = Object::CredAdd { cred: cred(CredKind::Passkey, passkey.clone(), None) };
    st.insert(&phrase.raw(add), &Ed25519).unwrap();
    let freeze = Signed::sign(Object::Freeze { device: [9; 32] }, passkey.clone(), stand_in_sig);
    // Ed25519 alone cannot check it; the dispatching verifier can.
    assert_eq!(st.insert(&freeze.encode(), &Ed25519), Err(Refusal::Signature));
    assert!(matches!(st.insert(&freeze.encode(), &WithStandIn), Ok(Inserted::New(_))));
    // a passkey is rank 2: it may remove a credential
    let rm = Signed::sign(Object::CredRm { key: Key::new(3).pk(), keep: vec![] }, passkey.clone(), stand_in_sig);
    assert!(st.insert(&rm.encode(), &WithStandIn).is_ok());
    // a P-256 key is never a device key
    let publish = Signed::sign(Object::Publish { service: "web".into(), port: 80, at: None }, passkey, stand_in_sig);
    assert_eq!(st.insert(&publish.encode(), &WithStandIn), Err(Refusal::SignerNotAllowed));
}

#[test]
fn dedupe_and_queries() {
    let (mut st, phrase, _) = owner_store();
    let pop = Key::new(11);
    let freeze = phrase.raw(Object::Freeze { device: pop.public });
    let Ok(Inserted::New(h)) = st.insert(&freeze, &Ed25519) else { panic!() };
    assert_eq!(st.insert(&freeze, &Ed25519), Ok(Inserted::Duplicate(h)));
    // a duplicate is recognised before its signature is checked: a copy with a
    // garbage signature is the same object and changes nothing
    let mut s = Signed::decode(&freeze).unwrap();
    s.sig = vec![0; 64];
    assert_eq!(st.insert(&s.encode(), &Ed25519), Ok(Inserted::Duplicate(h)));
    assert_eq!(st.get(&h).unwrap().sig, Signed::decode(&freeze).unwrap().sig);
    let len = st.len();
    st.insert(&phrase.raw(Object::Unfreeze { freeze: h }), &Ed25519).unwrap();
    st.insert(&pop.raw(Object::Publish { service: "jellyfin".into(), port: 8096, at: None }), &Ed25519).unwrap();
    assert_eq!(st.len(), len + 2);
    assert_eq!(st.of_kind(Kind::Freeze).count(), 1);
    assert_eq!(st.about(&Ref::Device(pop.public)).count(), 2);
    assert_eq!(st.about(&Ref::Object(h)).count(), 1);
    assert_eq!(st.about(&Ref::Credential(Key::new(3).pk())).count(), 1);
}

fn entry(seq: u64, what: &str, prev: Hash) -> Object {
    Object::History { seq, at: 100 + seq, subject: [7; 32], verb: what.into(), outcome: "allowed".into(), prev }
}

/// Signs a well-linked chain of entries as `k`: what a thief holding the
/// device's key can produce.
fn signed_chain(k: &Key, whats: &[&str]) -> Vec<Signed> {
    let mut prev = chain::ZERO;
    whats
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let s = k.sign(entry(i as u64, w, prev));
            prev = s.hash();
            s
        })
        .collect()
}

fn links(chain: &[Signed]) -> Vec<Link> {
    chain
        .iter()
        .map(|s| match &s.object {
            Object::History { seq, prev, .. } => Link { seq: *seq, hash: s.hash(), prev: *prev },
            _ => unreachable!(),
        })
        .collect()
}

#[test]
fn a_rewrite_or_truncation_below_a_held_head_is_caught() {
    // The model's history_check, with real signatures: for every head a peer
    // may hold and every cut and rewrite the device's key can sign.
    let pop = Key::new(11);
    let base = ["a", "b", "c", "d"];
    let honest = links(&signed_chain(&pop, &base));
    for seen in 1..=4usize {
        let held = chain::head(&honest[..seen]).unwrap();
        for cut in 0..4usize {
            for rewrite in [None, Some("x")] {
                let mut forged: Vec<&str> = base[..cut].to_vec();
                forged.extend(rewrite);
                if forged[..] == base[..forged.len()] && forged.len() >= seen {
                    continue; // an honest extension or no change
                }
                let got = chain::check(&held, &links(&signed_chain(&pop, &forged)));
                let tampered_below = forged.len() < seen || forged[..seen] != base[..seen];
                if tampered_below {
                    assert_ne!(got, ChainCheck::Extends, "seen {seen} forged {forged:?}");
                }
                if forged.len() < seen && forged[..] == base[..forged.len()] {
                    assert_eq!(got, ChainCheck::Truncated, "seen {seen} forged {forged:?}");
                }
            }
        }
        assert_eq!(chain::check(&held, &honest), ChainCheck::Extends);
    }
}

#[test]
fn a_fork_in_the_store_is_a_rewrite() {
    let (mut st, _, _) = owner_store();
    let pop = Key::new(11);
    let honest = signed_chain(&pop, &["a", "b", "c"]);
    for s in &honest {
        st.insert(&s.encode(), &Ed25519).unwrap();
    }
    let held = chain::head(&st.history(&pop.public)).unwrap();
    assert_eq!(held, Head { len: 3, hash: honest[2].hash() });
    // the thief re-signs entry 1 onwards; the peer's store now holds both
    for s in &signed_chain(&pop, &["a", "x", "y"])[1..] {
        st.insert(&s.encode(), &Ed25519).unwrap();
    }
    // two entries at seq 1: the fork reports the sequence number they share,
    // not the position where the walk stopped
    assert_eq!(chain::check(&held, &st.history(&pop.public)), ChainCheck::Rewritten { seq: 1 });
    // a broken link (an entry naming the wrong prev) is caught as well
    let mut broken = links(&honest);
    broken[1].prev = [1; 32];
    assert_eq!(chain::check(&held, &broken), ChainCheck::Rewritten { seq: 1 });
}

#[test]
fn a_fork_behind_a_gap_is_still_a_rewrite() {
    // Two entries at seq 2 with seq 1 withheld: the prefix walk stops at the
    // gap before it compares them, so the duplicate scan must run first.
    let pop = Key::new(11);
    let honest = links(&signed_chain(&pop, &["a", "b", "c"]));
    let forged = links(&signed_chain(&pop, &["a", "x", "y"]));
    let held = Head { len: 1, hash: honest[0].hash };
    let store = vec![honest[0], honest[2], forged[2]]; // seq 0, 2, 2
    assert_eq!(chain::check(&held, &store), ChainCheck::Rewritten { seq: 2 });
}

#[test]
fn gossip_exchanges_only_the_difference() {
    let mut a: Vec<Hash> = (0u8..40).map(|i| [i.wrapping_mul(37); 32]).collect();
    a.sort();
    a.dedup();
    let mut b = a.clone();
    b.remove(5);
    b.push([0xff; 32]);
    b.sort();
    assert_ne!(gossip::fingerprint(&a), gossip::fingerprint(&b));
    let diff = gossip::differing(&gossip::buckets(&a), &gossip::buckets(&b));
    let mut want = vec![(a[5][0] >> 4) as usize, 15];
    want.dedup();
    assert_eq!(diff, want);
    assert_eq!(gossip::missing(&a, &b), vec![[0xff; 32]]);
    assert_eq!(gossip::missing(&b, &a), vec![a[5]]);
    assert_eq!(gossip::fingerprint(&a), gossip::fingerprint(&a.clone()));
}
