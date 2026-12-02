//! Properties of the phrase and the batch that the design promises.

use p256::ecdsa::Signature;
use p256::elliptic_curve::PrimeField;
use tunlion_owner_proof::batch::{Batch, Item, Kind, MAX_ITEMS};
use tunlion_owner_proof::phrase::{verify_phrase, RecoveryPhrase};
use tunlion_owner_proof::Error;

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
    let eleven = ABANDON.splitn(2, ' ').nth(1).unwrap().to_string();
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
    let k = RecoveryPhrase::parse(ABANDON).unwrap().signing_key();
    let other = RecoveryPhrase::from_entropy(&[0x7f; 16]).signing_key();
    let sig = k.sign(b"freeze old-laptop");
    verify_phrase(b"freeze old-laptop", &sig, &k.public_key()).unwrap();
    assert_eq!(verify_phrase(b"freeze new-laptop", &sig, &k.public_key()), Err(Error::Signature));
    assert_eq!(verify_phrase(b"freeze old-laptop", &sig, &other.public_key()), Err(Error::Signature));
    assert_eq!(verify_phrase(b"freeze old-laptop", &sig[..63], &k.public_key()), Err(Error::Signature));
    // x = 2^256 - 1 is above the field prime, so no point has it.
    let mut not_a_point = [0xffu8; 33];
    not_a_point[0] = 2;
    assert_eq!(verify_phrase(b"freeze old-laptop", &sig, &not_a_point), Err(Error::PublicKey));
    // Deterministic: the same message gives the same bytes.
    assert_eq!(k.sign(b"freeze old-laptop"), sig);
}

#[test]
fn phrase_high_s_twin_is_refused() {
    let k = RecoveryPhrase::parse(ABANDON).unwrap().signing_key();
    let sig = Signature::from_slice(&k.sign(b"m")).unwrap();
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars((*r).to_repr(), (-*s.as_ref()).to_repr()).unwrap();
    assert!(high.normalize_s().is_some(), "the twin is the high-S one");
    let high: [u8; 64] = high.to_bytes().into();
    assert_eq!(verify_phrase(b"m", &high, &k.public_key()), Err(Error::Signature));
}

// --- batch -------------------------------------------------------------------------

fn item(kind: Kind, by: &str, body: &str) -> Item {
    Item { kind, queued_by: by.to_string(), body: body.as_bytes().to_vec() }
}

fn pending() -> Vec<Item> {
    vec![
        item(Kind::Freeze, "mac", "freeze old-laptop"),
        item(Kind::Grant, "pop-os", "pop-os: allow shell from laptops"),
        item(Kind::Grant, "mac", "share jellyfin with Parents until 31 Dec"),
    ]
}

#[test]
fn batch_round_trips_and_keeps_queue_order() {
    let b = Batch::new("a1b2c3d4", pending()).unwrap();
    let d = Batch::decode(&b.encode()).unwrap();
    assert_eq!(d, b);
    assert_eq!(d.items(), &pending()[..]);
    assert_eq!(d.mesh(), "a1b2c3d4");
}

#[test]
fn every_byte_of_the_batch_is_in_the_challenge() {
    let b = Batch::new("a1b2c3d4", pending()).unwrap();
    let c = b.challenge();
    // Reorder, change the queuing device, the body, the kind or the mesh.
    let mut swapped = pending();
    swapped.swap(0, 1);
    let mut moved = pending();
    moved[0].queued_by = "pop-os".into();
    let mut body = pending();
    body[2].body = b"share jellyfin with Parents until 1 Jan".to_vec();
    let mut kind = pending();
    kind[0].kind = Kind::Remove;
    for other in [
        Batch::new("a1b2c3d4", swapped),
        Batch::new("a1b2c3d4", moved),
        Batch::new("a1b2c3d4", body),
        Batch::new("a1b2c3d4", kind),
        Batch::new("a1b2c3d5", pending()),
    ] {
        assert_ne!(other.unwrap().challenge(), c);
    }
    assert_ne!(Batch::new("a1b2c3d4", pending()[..2].to_vec()).unwrap().challenge(), c);
}

#[test]
fn credential_changes_are_never_batched() {
    for k in [Kind::CredentialAdd, Kind::CredentialRemove] {
        let mut items = pending();
        items.push(item(k, "mac", "passkey"));
        assert_eq!(Batch::new("a1b2c3d4", items), Err(Error::BatchCredential));
        assert_eq!(Batch::new("a1b2c3d4", vec![item(k, "mac", "passkey")]), Err(Error::BatchCredential));
    }
}

#[test]
fn every_kind_code_round_trips_and_only_credentials_are_refused() {
    for c in 0..=u8::MAX {
        if let Some(k) = Kind::from_code(c) {
            assert_eq!(k.code(), c);
            let r = Batch::new("m", vec![item(k, "mac", "x")]);
            assert_eq!(r.is_err(), k.is_credential_change(), "{k:?}");
        }
    }
    assert_eq!(Kind::from_code(0), None);
    assert_eq!(Kind::from_code(19), None);
}

#[test]
fn batch_limits() {
    assert_eq!(Batch::new("m", vec![]), Err(Error::BatchEmpty));
    let many: Vec<Item> = (0..=MAX_ITEMS).map(|i| item(Kind::Freeze, "mac", &format!("d{i}"))).collect();
    assert_eq!(Batch::new("m", many.clone()), Err(Error::BatchTooLarge));
    Batch::new("m", many[..MAX_ITEMS].to_vec()).unwrap();
    let mut huge = item(Kind::Grant, "mac", "");
    huge.body = vec![1; 64 * 1024 + 1];
    assert_eq!(Batch::new("m", vec![huge]), Err(Error::BatchTooLarge));
    assert!(matches!(Batch::new(&"m".repeat(256), pending()), Err(Error::Malformed(_))));
    assert!(matches!(Batch::new("m", vec![item(Kind::Freeze, &"d".repeat(256), "x")]), Err(Error::Malformed(_))));
}

#[test]
fn review_is_the_default_when_another_device_queued_an_item() {
    let b = Batch::new("m", pending()).unwrap();
    assert!(b.needs_review("mac"));
    assert!(b.needs_review("phone"));
    let mine = Batch::new("m", vec![item(Kind::Freeze, "mac", "freeze old-laptop")]).unwrap();
    assert!(!mine.needs_review("mac"));
    assert!(mine.needs_review("phone"));
}

#[test]
fn decode_never_panics_on_truncations_or_byte_flips() {
    let bytes = Batch::new("a1b2c3d4", pending()).unwrap().encode();
    for n in 0..bytes.len() {
        assert!(Batch::decode(&bytes[..n]).is_err());
    }
    for i in 0..bytes.len() {
        for bit in 0..8 {
            let mut b = bytes.clone();
            b[i] ^= 1 << bit;
            // A flip may still decode (a body byte); it must then re-encode to
            // exactly the flipped bytes, so what renders is what is signed.
            if let Ok(d) = Batch::decode(&b) {
                assert_eq!(d.encode(), b);
            }
        }
    }
}
