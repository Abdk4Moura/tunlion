use super::*;

const FP_O: &str = "SHA-256 0A:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
const FP_A: &str = "SHA-256 F0:E1:D2:C3:B4:A5:96:87:78:69:5A:4B:3C:2D:1E:0F:F0:E1:D2:C3:B4:A5:96:87:78:69:5A:4B:3C:2D:1E:0F";

fn pair() -> (Keys, Keys) {
    let (o, offer) = Offerer::start();
    let (ans, a) = answer(&offer, FP_O, FP_A).expect("an honest offer");
    let o = o.finish(&ans, FP_O, FP_A).expect("an honest answer");
    (o, a)
}

#[test]
fn both_ends_derive_the_same_binding_and_open_each_others_messages() {
    let (o, a) = pair();
    assert_eq!(o.binding(), a.binding());
    let (mut o_seal, mut o_open) = o.split();
    let (mut a_seal, mut a_open) = a.split();
    let m = o_seal.seal(Kind::Control, br#"{"type":"ping"}"#);
    assert_eq!(a_open.open(&m).unwrap(), (Kind::Control, br#"{"type":"ping"}"#.to_vec()));
    let f = a_seal.seal(Kind::Frame, &[0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]);
    assert_eq!(o_open.open(&f).unwrap(), (Kind::Frame, vec![0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]));
    assert_eq!(m.len(), SEAL_OVERHEAD + br#"{"type":"ping"}"#.len());
}

#[test]
fn a_sealed_message_hides_its_body() {
    let (o, _a) = pair();
    let (mut s, _) = o.split();
    let body = b"the quick brown fox jumps over the lazy dog";
    let m = s.seal(Kind::Frame, body);
    assert!(!m.windows(body.len()).any(|w| w == body));
}

#[test]
fn the_binding_covers_both_fingerprints() {
    let (_, offer) = Offerer::from_seed([7; 64]);
    let (_, a1) = answer_with_coins(&offer, FP_O, FP_A, [9; 32]).unwrap();
    let (_, a2) = answer_with_coins(&offer, FP_O, FP_O, [9; 32]).unwrap();
    let (_, a3) = answer_with_coins(&offer, FP_A, FP_A, [9; 32]).unwrap();
    assert_ne!(a1.binding(), a2.binding());
    assert_ne!(a1.binding(), a3.binding());
}

#[test]
fn ends_that_saw_different_fingerprints_cannot_talk() {
    // A man in the middle of DTLS shows each end a different certificate:
    // the keys differ, so nothing one end seals opens at the other.
    let (o, offer) = Offerer::start();
    let (ans, a) = answer(&offer, FP_O, FP_A).unwrap();
    let o = o.finish(&ans, FP_O, FP_O).unwrap();
    assert_ne!(o.binding(), a.binding());
    let (mut s, _) = o.split();
    let (_, mut r) = a.split();
    assert_eq!(r.open(&s.seal(Kind::Control, b"{}")), Err(ChannelError::Unsealed));
}

#[test]
fn a_peer_without_the_exchange_is_refused_with_the_sentence() {
    // What a classical peer sends first: a control (text) or a data frame.
    for first in [&br#"{"type":"announce","uid":"u"}"#[..], &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 42][..], &[][..]] {
        assert_eq!(answer(first, FP_O, FP_A).err(), Some(ChannelError::NotKeyExchange));
        let (o, _) = Offerer::start();
        assert_eq!(o.finish(first, FP_O, FP_A).err(), Some(ChannelError::NotKeyExchange));
    }
    assert_eq!(ChannelError::NotKeyExchange.to_string(), REFUSAL_LINE);
}

#[test]
fn another_version_type_or_length_is_refused() {
    let (o, offer) = Offerer::start();
    // Version 1, the build before the direct data lane (retired 2026-12-24),
    // and the next one: each refused from either role, and named.
    for other in [1u8, 3] {
        let mut theirs = offer.clone();
        theirs[4] = other;
        assert_eq!(answer(&theirs, FP_O, FP_A).err(), Some(ChannelError::Version(other)));
        let (o2, offer2) = Offerer::start();
        let (mut ans, _) = answer(&offer2, FP_O, FP_A).unwrap();
        ans[4] = other;
        assert_eq!(o2.finish(&ans, FP_O, FP_A).err(), Some(ChannelError::Version(other)));
    }
    assert_eq!(
        ChannelError::Version(1).to_string(),
        "the other device runs version 1 of the link key exchange, this one runs 2; update both devices"
    );
    // Both ends offering: the roles disagree.
    let (_, other_offer) = Offerer::start();
    assert_eq!(o.finish(&other_offer, FP_O, FP_A).err(), Some(ChannelError::Malformed));
    assert_eq!(answer(&offer[..OFFER_LEN - 1], FP_O, FP_A).err(), Some(ChannelError::Malformed));
    let (ans, _) = answer(&offer, FP_O, FP_A).unwrap();
    assert_eq!(answer(&ans, FP_O, FP_A).err(), Some(ChannelError::Malformed));
}

#[test]
fn an_unreduced_encapsulation_key_is_refused() {
    let (_, mut offer) = Offerer::start();
    offer[HEADER..HEADER + KEM_KEY_LEN - 32].fill(0xff);
    assert_eq!(answer(&offer, FP_O, FP_A).err(), Some(ChannelError::Malformed));
}

#[test]
fn a_tampered_reflected_or_replayed_message_is_refused() {
    let (o, a) = pair();
    let (mut s, mut o_open) = o.split();
    let (_, mut r) = a.split();
    let m = s.seal(Kind::Control, b"{\"type\":\"x\"}");
    let mut bad = m.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(r.open(&bad), Err(ChannelError::Unsealed));
    let mut moved = m.clone();
    moved[7] ^= 1; // another counter: another nonce
    assert_eq!(r.open(&moved), Err(ChannelError::Unsealed));
    // Our own message never opens in our receiving direction.
    assert_eq!(o_open.open(&m), Err(ChannelError::Unsealed));
    assert!(r.open(&m).is_ok());
    assert_eq!(r.open(&m), Err(ChannelError::Unsealed), "a replay");
    assert_eq!(r.open(&m[..SEAL_OVERHEAD - 1]), Err(ChannelError::Unsealed), "a runt");
}

#[test]
fn an_abandoned_write_leaves_a_gap_not_a_broken_link() {
    let (o, a) = pair();
    let (mut s, _) = o.split();
    let (_, mut r) = a.split();
    let _never_sent = s.seal(Kind::Frame, b"lost");
    let next = s.seal(Kind::Frame, b"next");
    assert_eq!(r.open(&next).unwrap(), (Kind::Frame, b"next".to_vec()));
}

#[test]
fn link_identities_sort_as_the_fingerprints_do() {
    let b = [0xab; 32];
    let (lo, hi) = (link_identity(FP_O, &b), link_identity(FP_A, &b));
    assert!(FP_O < FP_A && lo < hi);
    assert!(lo.starts_with(FP_O) && lo.ends_with(&"AB".repeat(32)));
}

// ---------------------------------------------------------------- vectors --
//
// vectors/channel_v2.json is shared with the browser test
// (frontend/src/lib/__tests__/channelKex.test.mjs, through the wasm module)
// and checked by an independent Python key schedule
// (proofs/channel_kex_vectors.py), so the three implementations cannot drift.

fn hexs(b: &[u8]) -> String {
    hex::encode(b)
}

fn vector_json() -> serde_json::Value {
    let seed = [0x11u8; 64];
    let coins = [0x22u8; 32];
    let (o, offer) = Offerer::from_seed(seed);
    let (ans, a) = answer_with_coins(&offer, FP_O, FP_A, coins).unwrap();
    // The shared secret, for the independent key schedule check only.
    let ek = libcrux_ml_kem::mlkem768::MlKem768PublicKey::try_from(&offer[HEADER..]).unwrap();
    let (_, ss) = libcrux_ml_kem::mlkem768::portable::encapsulate(&ek, coins);
    let o = o.finish(&ans, FP_O, FP_A).unwrap();
    assert_eq!(o.binding(), a.binding());
    let binding = o.binding();
    let (mut os, _) = o.split();
    let (mut as_, _) = a.split();
    let control = br#"{"type":"ping","reason":"keepalive"}"#;
    let frame = [0u8, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 16, 0xde, 0xad, 0xbe, 0xef];
    serde_json::json!({
        "seed": hexs(&seed),
        "coins": hexs(&coins),
        "fp_offerer": FP_O,
        "fp_answerer": FP_A,
        "offer": hexs(&offer),
        "answer": hexs(&ans),
        "shared_secret": hexs(&ss),
        "binding": hexs(&binding),
        "link_identity_offerer": link_identity(FP_O, &binding),
        "control": String::from_utf8(control.to_vec()).unwrap(),
        "frame": hexs(&frame),
        "offerer_sealed": [hexs(&os.seal(Kind::Control, control)), hexs(&os.seal(Kind::Frame, &frame))],
        "answerer_sealed": [hexs(&as_.seal(Kind::Control, control)), hexs(&as_.seal(Kind::Frame, &frame))],
    })
}

#[test]
fn the_shared_vectors_match() {
    // A literal path, so the build (and CI's impact analysis) knows the input.
    let have: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/channel_v2.json")).expect("vectors json");
    assert_eq!(have, vector_json(), "the channel vectors changed: the wire format is frozen");
}

/// A recording of the whole exchange (both messages and both fingerprints,
/// which a recording attacker gets once DTLS is broken) does not open the
/// link: the keys need the ML-KEM shared secret, and every value it could try
/// for that secret is a guess at 256 bits. The check that fails when the KEM
/// secret is left out of the key schedule.
#[test]
fn a_recording_of_the_exchange_does_not_open_the_link() {
    let (o, offer) = Offerer::start();
    let (ans, a) = answer(&offer, FP_O, FP_A).expect("an honest offer");
    let o = o.finish(&ans, FP_O, FP_A).expect("an honest answer");
    let (mut o_seal, _) = o.split();
    let (_, mut a_open) = a.split();
    let body = br#"{"type":"offer","name":"report.pdf"}"#;
    let sealed = o_seal.seal(Kind::Control, body);
    assert_eq!(a_open.open(&sealed).unwrap().1, body.to_vec(), "the honest end opens it");

    let ek = parse(&offer, OFFER, KEM_KEY_LEN).unwrap();
    let ct = parse(&ans, ANSWER, KEM_CIPHERTEXT_LEN).unwrap();
    for ss in [&[][..], &[0u8; 32][..], &[0xffu8; 32][..]] {
        let (_, mut opener) = derive(ss, ek, ct, FP_O, FP_A, false).split();
        assert!(opener.open(&sealed).is_err(), "a recording opened the link with a guessed secret of {} bytes", ss.len());
    }
}

/// Every input of the link key schedule changes the keys: the ML-KEM secret,
/// the encapsulation key, the ciphertext and each DTLS fingerprint, and the
/// two directions differ. The binding covers the transcript, never the secret.
/// A key schedule that dropped or ignored an input fails here.
#[test]
fn every_input_of_the_link_key_schedule_changes_the_keys() {
    fn probe(k: Keys) -> ([u8; 32], Vec<u8>) {
        let b = k.binding();
        let (mut s, _) = k.split();
        (b, s.seal(Kind::Control, b"probe"))
    }
    let flip = |v: &[u8]| { let mut v = v.to_vec(); v[0] ^= 1; v };
    let (ss, ek, ct) = ([7u8; 32], vec![1u8; KEM_KEY_LEN], vec![2u8; KEM_CIPHERTEXT_LEN]);
    let (bind, sealed) = probe(derive(&ss, &ek, &ct, FP_O, FP_A, true));
    let variants = [
        ("the ML-KEM secret", derive(&flip(&ss), &ek, &ct, FP_O, FP_A, true), false),
        ("the encapsulation key", derive(&ss, &flip(&ek), &ct, FP_O, FP_A, true), true),
        ("the ciphertext", derive(&ss, &ek, &flip(&ct), FP_O, FP_A, true), true),
        ("the offerer's fingerprint", derive(&ss, &ek, &ct, FP_A, FP_A, true), true),
        ("the answerer's fingerprint", derive(&ss, &ek, &ct, FP_O, FP_O, true), true),
        ("the direction", derive(&ss, &ek, &ct, FP_O, FP_A, false), false),
    ];
    for (what, k, in_binding) in variants {
        let (b, s) = probe(k);
        assert_ne!(s, sealed, "{what} does not change the keys");
        assert_eq!(b != bind, in_binding, "{what}: the binding covers the transcript only");
    }
}
