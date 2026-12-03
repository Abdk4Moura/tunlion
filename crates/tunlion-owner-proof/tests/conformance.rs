//! Conformance: the Rust crate against `vectors/v1.json`, produced by an
//! independent reference implementation (`vectors/gen_vectors.py`, Python
//! standard library only, written from the format docs). The phrases are the
//! Trezor BIP39 English vectors
//! (https://github.com/trezor/python-mnemonic/blob/master/vectors.json); the
//! passkey cases are signed with the W3C WebAuthn L3 16.2 test credential.

use serde_json::Value;
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{verify_passkey, Assertion, RelyingParty, UserCheck};
use tunlion_owner_proof::{challenge, OwnerVerifier};
use tunlion_objects::{Alg, BatchItem, Ed25519, Object, PublicKey, Signed, Verifier};
use tunlion_owner_proof::batch::{batch, needs_review};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/v1.json")).expect("v1.json parses")
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

#[test]
fn challenge_vectors() {
    for case in vectors()["challenge"].as_array().unwrap() {
        assert_eq!(challenge(&h(&case["message"])).to_vec(), h(&case["challenge"]));
    }
}

#[test]
fn passkey_signature_encoding_vectors() {
    let v = vectors();
    let rp = RelyingParty::new(v["passkey"]["rp_id"].as_str().unwrap()).unwrap();
    assert_eq!(rp, RelyingParty::tunlion());
    for case in v["passkey"]["cases"].as_array().unwrap() {
        let a = Assertion {
            authenticator_data: h(&case["authenticator_data"]),
            client_data_json: h(&case["client_data_json"]),
            signature: h(&case["der_signature"]),
        };
        // The layout, both ways.
        let sig = h(&case["signature"]);
        assert_eq!(a.encode().unwrap(), sig);
        assert_eq!(Assertion::decode(&sig).unwrap(), a);
        let msg = h(&case["message"]);
        let pk = h(&case["public_key"]);
        assert_eq!(challenge(&msg).to_vec(), h(&case["challenge"]));
        let d = verify_passkey(&rp, &msg, &sig, &pk, UserCheck::Verification).unwrap();
        assert_eq!(d.sign_count as u64, case["sign_count"].as_u64().unwrap());
        // Through the objects seam.
        let key = PublicKey { alg: Alg::P256, key: pk };
        assert!(OwnerVerifier::tunlion().verify(&key, &msg, &sig));
        assert!(!OwnerVerifier::tunlion().verify(&key, b"another message", &sig));
    }
}

#[test]
fn phrase_vectors_words_key_and_signature() {
    for case in vectors()["phrase"].as_array().unwrap() {
        let entropy: [u8; 16] = h(&case["entropy"]).try_into().unwrap();
        let words = case["words"].as_str().unwrap();
        // Wordlist and checksum: entropy gives the published words.
        assert_eq!(RecoveryPhrase::from_entropy(&entropy).words().join(" "), words);
        // Derivation: the published words give the reference key.
        let k = RecoveryPhrase::parse(words).unwrap().signing_key();
        let pk: [u8; 32] = h(&case["public_key"]).try_into().unwrap();
        assert_eq!(k.public_key(), PublicKey::ed25519(pk));
        // Ed25519 is deterministic: the same 64 bytes as the reference signer.
        let msg = h(&case["message"]);
        let sig = k.sign(&msg);
        assert_eq!(sig.to_vec(), h(&case["signature"]));
        assert!(Ed25519.verify(&k.public_key(), &msg, &sig));
        assert!(OwnerVerifier::tunlion().verify(&k.public_key(), &msg, &sig));
    }
}

#[test]
fn batch_object_confirmed_by_a_passkey() {
    // The reference encodes the whole batch object itself: its items sign the
    // device that queued them, and the passkey's challenge is over those bytes.
    let v = &vectors()["batch"];
    let queuers: Vec<[u8; 32]> =
        v["queued_by"].as_array().unwrap().iter().map(|q| h(q).try_into().unwrap()).collect();
    let device: [u8; 32] = h(&v["device"]).try_into().unwrap();
    let key = PublicKey { alg: Alg::P256, key: h(&v["public_key"]) };
    let b = batch(&[
        BatchItem { queued_by: queuers[0], object: Object::Freeze { device } },
        BatchItem { queued_by: queuers[1], object: Object::Remove { device } },
    ])
    .unwrap();
    let sig = h(&v["signature"]);
    let signed = Signed::sign(b, key.clone(), |_| sig.clone());
    assert_eq!(signed.signing_bytes(), h(&v["message"]));
    assert_eq!(signed.encode(), h(&v["object"]));
    assert_eq!(challenge(&signed.signing_bytes()).to_vec(), h(&v["challenge"]));
    assert!(OwnerVerifier::tunlion().verify(&key, &signed.signing_bytes(), &sig));
    // Decoded from the reference bytes, the queuers are what was signed.
    let Object::Batch { items } = Signed::decode(&h(&v["object"])).unwrap().object else { panic!("not a batch") };
    assert_eq!(items.iter().map(|i| i.queued_by).collect::<Vec<_>>(), queuers);
    assert!(!needs_review(&items[..1], &queuers[0]));
    assert!(needs_review(&items, &queuers[0]));
}
