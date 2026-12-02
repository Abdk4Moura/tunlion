//! Conformance: the Rust crate against `vectors/v1.json`, produced by an
//! independent reference implementation (`vectors/gen_vectors.py`, Python
//! standard library only, written from the format docs). The phrases are the
//! Trezor BIP39 English vectors
//! (https://github.com/trezor/python-mnemonic/blob/master/vectors.json).

use serde_json::Value;
use tunlion_owner_proof::batch::{Batch, Item, Kind};
use tunlion_owner_proof::phrase::{verify_phrase, RecoveryPhrase};
use tunlion_owner_proof::{challenge, Error};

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
fn batch_vectors_encode_decode_and_challenge() {
    for case in vectors()["batch"].as_array().unwrap() {
        let items: Vec<Item> = case["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| Item {
                kind: Kind::from_code(it["code"].as_u64().unwrap() as u8).unwrap(),
                queued_by: it["queued_by"].as_str().unwrap().to_string(),
                body: h(&it["body"]),
            })
            .collect();
        let b = Batch::new(case["mesh"].as_str().unwrap(), items).unwrap();
        let bytes = h(&case["bytes"]);
        assert_eq!(b.encode(), bytes);
        assert_eq!(Batch::decode(&bytes).unwrap(), b);
        assert_eq!(b.challenge().to_vec(), h(&case["challenge"]));
    }
}

#[test]
fn batch_invalid_vectors_are_refused_for_the_stated_reason() {
    for case in vectors()["batch_invalid"].as_array().unwrap() {
        let got = Batch::decode(&h(&case["bytes"])).unwrap_err();
        let want = case["error"].as_str().unwrap();
        let ok = match want {
            "empty" => got == Error::BatchEmpty,
            "credential" => got == Error::BatchCredential,
            "duplicate" => got == Error::BatchDuplicate,
            "too-large" => got == Error::BatchTooLarge,
            "malformed" => matches!(got, Error::Malformed(_)),
            other => panic!("unknown expected error {other}"),
        };
        assert!(ok, "{want}: got {got:?} for {}", case["bytes"]);
    }
}

#[test]
fn phrase_vectors_words_key_and_signature() {
    for case in vectors()["phrase"].as_array().unwrap() {
        let entropy: [u8; 16] = h(&case["entropy"]).try_into().unwrap();
        let words = case["words"].as_str().unwrap();
        // Wordlist and checksum: entropy gives the published words.
        let p = RecoveryPhrase::from_entropy(&entropy);
        assert_eq!(p.words().join(" "), words);
        // Derivation: the published words give the reference key.
        let k = RecoveryPhrase::parse(words).unwrap().signing_key();
        let pk = h(&case["public_key"]);
        assert_eq!(k.public_key().to_vec(), pk);
        // RFC 6979 and low S: the same 64 bytes as the reference signer.
        let msg = h(&case["message"]);
        let sig = k.sign(&msg);
        assert_eq!(sig.to_vec(), h(&case["signature"]));
        verify_phrase(&msg, &sig, &pk).unwrap();
    }
}
