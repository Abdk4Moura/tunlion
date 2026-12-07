//! Properties of the phrase, the batch and the verifier seam, ending in a
//! store that takes a phrase genesis, a passkey added by the phrase, and a
//! batch confirmed with that passkey.

use base64::Engine as _;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use tunlion_objects::{
    owner_fingerprint, Alg, BatchItem, CredKind, Credential, DeviceKey, Kind, Object, PublicKey, Refusal, Signed, Store, Verifier,
};
use tunlion_owner_proof::batch::{batch, batchable, needs_review};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{Assertion, RelyingParty};
use tunlion_owner_proof::{challenge, Error, OwnerVerifier};

const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// --- phrase ------------------------------------------------------------------------

#[test]
fn generated_phrase_is_12_words_and_parses_back_to_the_same_key() {
    let p = RecoveryPhrase::generate().unwrap();
    let words = p.words();
    assert_eq!(words.len(), 12);
    let q = RecoveryPhrase::parse(&words.join(" ")).unwrap();
    assert_eq!(p.signing_key().public_key(), q.signing_key().public_key());
    assert_ne!(p.signing_key().public_key(), RecoveryPhrase::parse(ABANDON).unwrap().signing_key().public_key());
}

#[test]
fn typed_case_and_spacing_do_not_matter() {
    let a = RecoveryPhrase::parse(ABANDON).unwrap().signing_key().public_key();
    let typed = format!("  {}\n", ABANDON.to_uppercase().replace(' ', " \t "));
    assert_eq!(RecoveryPhrase::parse(&typed).unwrap().signing_key().public_key(), a);
}

#[test]
fn bad_phrases_are_refused() {
    let checksum = "abandon ".repeat(12); // the last word fails the checksum
    let eleven = ABANDON.split_once(' ').unwrap().1.to_string();
    let unknown = ABANDON.replace("about", "abouts");
    let twenty_four = "abandon ".repeat(23) + "art"; // valid BIP39, wrong length for us
    for bad in [checksum.as_str(), eleven.as_str(), unknown.as_str(), twenty_four.as_str(), ""] {
        assert_eq!(RecoveryPhrase::parse(bad).unwrap_err(), Error::Phrase, "{bad:?}");
    }
}

#[test]
fn debug_does_not_print_the_words() {
    let p = RecoveryPhrase::parse(ABANDON).unwrap();
    assert!(!format!("{p:?}").contains("abandon"));
}

#[test]
fn phrase_signature_binds_message_and_key() {
    let v = OwnerVerifier::tunlion();
    let k = RecoveryPhrase::parse(ABANDON).unwrap().signing_key();
    let other = RecoveryPhrase::from_entropy(&[0x7f; 16]).signing_key();
    let sig = k.sign(b"freeze old-laptop");
    assert!(v.verify(&k.public_key(), b"freeze old-laptop", &sig));
    assert!(!v.verify(&k.public_key(), b"freeze new-laptop", &sig));
    assert!(!v.verify(&other.public_key(), b"freeze old-laptop", &sig));
    assert!(!v.verify(&k.public_key(), b"freeze old-laptop", &sig[..63]));
    // An Ed25519 signature presented for a P-256 key is not a passkey proof.
    let p256 = PublicKey { alg: Alg::P256, key: vec![2; 33] };
    assert!(!v.verify(&p256, b"freeze old-laptop", &sig));
}

// --- batch -------------------------------------------------------------------------

const MAC: DeviceKey = [1; 32];
const POP: DeviceKey = [2; 32];

fn pending() -> Vec<BatchItem> {
    vec![
        BatchItem { queued_by: MAC, object: Object::Freeze { device: [9; 32] } },
        BatchItem { queued_by: POP, object: Object::Remove { device: [8; 32] } },
        BatchItem { queued_by: MAC, object: Object::Enrol { device: [7; 32], until: None } },
    ]
}

#[test]
fn batch_keeps_queue_order_and_queuers() {
    let Object::Batch { items } = batch(&pending()).unwrap() else { panic!("not a batch") };
    assert_eq!(items, pending());
}

#[test]
fn credential_changes_genesis_and_nesting_are_never_batched() {
    let pk = RecoveryPhrase::parse(ABANDON).unwrap().signing_key().public_key();
    let cred = Credential { kind: CredKind::Passkey, key: pk.clone(), label: "phone".into(), held_on: None };
    for (o, want) in [
        (Object::CredAdd { cred: cred.clone() }, Error::BatchCredential),
        (Object::CredRm { key: pk, keep: vec![] }, Error::BatchCredential),
        (Object::Genesis { cred }, Error::BatchCredential),
        (batch(&pending()).unwrap(), Error::Malformed("nested batch")),
    ] {
        let mut p = pending();
        p.push(BatchItem { queued_by: MAC, object: o });
        assert_eq!(batch(&p), Err(want));
    }
    assert_eq!(batch(&[]), Err(Error::BatchEmpty));
    let mut dup = pending();
    dup.push(BatchItem { queued_by: POP, object: Object::Freeze { device: [9; 32] } });
    assert_eq!(batch(&dup), Err(Error::BatchDuplicate));
}

#[test]
fn batchable_agrees_with_the_object_decoder_for_every_kind() {
    // Every kind the objects crate refuses inside a batch is refused here,
    // and every kind refused here is refused by it.
    for &k in Kind::ALL {
        let ours = batchable(k).is_ok();
        let theirs = matches!(k.signed_by(), tunlion_objects::SignedBy::Owner | tunlion_objects::SignedBy::Either)
            && !matches!(k, Kind::Genesis | Kind::CredAdd | Kind::CredRm | Kind::Batch);
        assert_eq!(ours, theirs, "{k:?}");
    }
}

#[test]
fn review_is_the_default_when_another_device_queued_an_item() {
    assert!(needs_review(&pending(), &MAC));
    assert!(needs_review(&pending(), &[3; 32]));
    let mine = vec![BatchItem { queued_by: MAC, object: Object::Freeze { device: [9; 32] } }];
    assert!(!needs_review(&mine, &MAC));
    assert!(needs_review(&mine, &POP));
}

// --- end to end through the objects store ---------------------------------------------

/// A passkey: the W3C WebAuthn L3 16.2 credential key, as an authenticator
/// would use it for `tunlion.autumated.com`.
struct Passkey(SigningKey);

impl Passkey {
    fn new() -> Passkey {
        let d = hex::decode("6e68e7a58484a3264f66b77f5d6dc5bc36a47085b615c9727ab334e8c369c2ee").unwrap();
        Passkey(SigningKey::from_slice(&d).unwrap())
    }
    fn public(&self) -> PublicKey {
        PublicKey { alg: Alg::P256, key: self.0.verifying_key().to_encoded_point(true).as_bytes().to_vec() }
    }
    /// The ceremony: an assertion over challenge(message) with these flags.
    fn assert(&self, message: &[u8], flags: u8) -> Vec<u8> {
        let rp = RelyingParty::tunlion();
        let mut ad = rp.rp_id_hash().to_vec();
        ad.push(flags);
        ad.extend_from_slice(&0u32.to_be_bytes());
        let c = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge(message));
        let cdj = format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"https://tunlion.autumated.com"}}"#);
        let mut m = ad.clone();
        m.extend_from_slice(&Sha256::digest(cdj.as_bytes()));
        let sig: Signature = self.0.sign(&m);
        Assertion { authenticator_data: ad, client_data_json: cdj.into_bytes(), signature: sig.to_der().as_bytes().to_vec() }
            .encode()
            .unwrap()
    }
}

#[test]
fn phrase_genesis_then_a_passkey_confirms_a_batch() {
    let v = OwnerVerifier::tunlion();
    let phrase = RecoveryPhrase::parse(ABANDON).unwrap().signing_key();
    let mut store = Store::new(owner_fingerprint(&phrase.public_key()));
    let by_phrase = |o: Object| Signed::sign(o, phrase.public_key(), |m| phrase.sign(m).to_vec()).encode();

    let cred = |kind, key| Credential { kind, key, label: "k".into(), held_on: None };
    let genesis = by_phrase(Object::Genesis { cred: cred(CredKind::Phrase, phrase.public_key()) });
    store.insert(&genesis, &v).unwrap();
    let pk = Passkey::new();
    let add = by_phrase(Object::CredAdd { cred: cred(CredKind::Passkey, pk.public()) });
    store.insert(&add, &v).unwrap();

    // The confirming device builds the batch, computes the challenge from the
    // signed bytes itself, and the passkey signs it.
    let signed = Signed::sign(batch(&pending()).unwrap(), pk.public(), |m| pk.assert(m, 0x05));
    store.insert(&signed.encode(), &v).unwrap();
    assert_eq!(store.of_kind(Kind::Batch).count(), 1);

    // A touch without UV is enough by default; without UP it is refused; an
    // assertion for another batch is refused.
    let other = batch(&pending()[..1]).unwrap();
    let no_uv = Signed::sign(other.clone(), pk.public(), |m| pk.assert(m, 0x01));
    let strict = OwnerVerifier::requiring_verification(RelyingParty::tunlion());
    let mut strict_store = Store::new(*store.root());
    strict_store.insert(&genesis, &strict).unwrap();
    strict_store.insert(&add, &strict).unwrap();
    assert_eq!(strict_store.insert(&no_uv.encode(), &strict), Err(Refusal::Signature));
    let uv_only = Signed::sign(batch(&pending()[1..]).unwrap(), pk.public(), |m| pk.assert(m, 0x04));
    assert_eq!(store.insert(&uv_only.encode(), &v), Err(Refusal::Signature));
    let mut swapped = Signed::sign(other, pk.public(), |m| pk.assert(m, 0x05));
    swapped.sig = signed.sig.clone();
    assert_eq!(store.insert(&swapped.encode(), &v), Err(Refusal::Signature));
    // The queuing device is signed: the same assertion on a batch whose
    // items differ only in who queued them is refused.
    let mut requeued = pending();
    requeued[1].queued_by = MAC;
    let mut moved = Signed::sign(batch(&requeued).unwrap(), pk.public(), |_| Vec::new());
    moved.sig = signed.sig.clone();
    assert_eq!(store.insert(&moved.encode(), &v), Err(Refusal::Signature));
    // The confirming screen reads the queuers from the decoded, signed object.
    let Object::Batch { items } = Signed::decode(&signed.encode()).unwrap().object else { panic!("not a batch") };
    assert!(needs_review(&items, &MAC));
    store.insert(&no_uv.encode(), &v).unwrap();
}
