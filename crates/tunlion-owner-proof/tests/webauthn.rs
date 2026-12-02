//! WebAuthn assertion verification against published test data, then the
//! refusals, each on an assertion that differs from a good one in one way.
//!
//! Sources:
//! - W3C, Web Authentication Level 3, section 16 "Test Vectors"
//!   (https://w3c.github.io/webauthn/#sctn-test-vectors, editor's draft of
//!   25 August 2026): 16.2 "ES256 Credential with No Attestation", 16.3 "ES256
//!   Credential with Self Attestation", 16.4 "ES256 Credential with
//!   crossOrigin: true". The public keys are the COSE x and y of each
//!   registration's attestationObject (they also match the published private
//!   keys).
//! - webauthn-rs, `webauthn-rs-core/src/core.rs`, `test_authentication`
//!   (https://github.com/kanidm/webauthn-rs): an assertion captured from a
//!   YubiKey 5, signature counter 20, with the credential's COSE key.

use base64::Engine as _;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use tunlion_owner_proof::webauthn::{
    next_sign_count, parse_authenticator_data, sec1_from_cose_xy, verify_assertion, verify_passkey, Assertion,
    RelyingParty, UserCheck, TUNLION_RP_ID,
};
use tunlion_owner_proof::{challenge, Error, OwnerVerifier};

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    hx(s).try_into().unwrap()
}

fn b64u(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
}

struct Vector {
    public_key: [u8; 65],
    challenge: [u8; 32],
    assertion: Assertion,
}

fn example_org() -> RelyingParty {
    RelyingParty::new("example.org").unwrap()
}

/// W3C 16.2, none.ES256.
fn w3c_none() -> Vector {
    Vector {
        public_key: sec1_from_cose_xy(
            &h32("afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61"),
            &h32("930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220"),
        ),
        challenge: h32("39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408"),
        assertion: Assertion {
            authenticator_data: hx("bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000"),
            client_data_json: hx("7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e55685158756c5455506f334a5558543049393770767a7a59425039745a63685879617630314167222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73657d"),
            signature: hx("3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87"),
        },
    }
}

/// W3C 16.3, packed-self.ES256 (clientDataJSON carries extraData).
fn w3c_packed_self() -> Vector {
    Vector {
        public_key: sec1_from_cose_xy(
            &h32("eb151c8176b225cc651559fecf07af450fd85802046656b34c18f6cf193843c5"),
            &h32("927b8aa427a2be1b8834d233a2d34f61f13bfd44119c325d5896e183fee484f2"),
        ),
        challenge: h32("4478a10b1352348dd160c1353b0d469b5db19eb91c27f7dfa6fed39fe26af20b"),
        assertion: Assertion {
            authenticator_data: hx("bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50900000000"),
            client_data_json: hx("7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a225248696843784e534e493352594d45314f7731476d3132786e726b634a5f6666707637546e2d4a71386773222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a206754623533727a36456853576f6d58477a696d433151227d"),
            signature: hx("304402203310b9431903c401f1be2bdc8d23a4007682dbbddcf846994947b7f465daf84002204e94dd00047b316061b3b99772b7efd95994a83ef584b3b6b825ea3550251b66"),
        },
    }
}

/// W3C 16.4, none.ES256.crossOrigin (UV set).
fn w3c_cross_origin() -> Vector {
    Vector {
        public_key: sec1_from_cose_xy(
            &h32("22200a473f90b11078851550d03b4e44a2279f8c4eca27b3153dedfe03e4e97d"),
            &h32("cbd0be95e746ad6f5a8191be11756e4c0420e72f65b466d39bc56b8b123a9c6e"),
        ),
        challenge: h32("876aa517ba83fdee65fcffdbca4c84eeae5d54f8041a1fc85c991e5bbb273137"),
        assertion: Assertion {
            authenticator_data: hx("bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50500000000"),
            client_data_json: hx("7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a226832716c463771445f65356c5f505f62796b7945377135645650674547685f49584a6b655737736e4d5463222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a747275652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a2039327063545644304162792d713464746d6a36656667227d"),
            signature: hx("3046022100eb12fcf23b12764c0f122e22371fab92e283879fd798f38ee1841c951b6e40e7022100c76237ff9db77b3c56f30837cda6a09acfa2e915544e609c0733b1184036d1cf"),
        },
    }
}

/// webauthn-rs `test_authentication`: a real YubiKey 5 assertion for RP ID
/// `localhost` from `http://localhost:8080`, counter 20.
fn yubikey5() -> Vector {
    let x: [u8; 32] = [
        46, 121, 76, 233, 118, 208, 250, 74, 227, 182, 8, 145, 45, 46, 5, 9, 199, 186, 84, 83, 7, 237, 130, 73, 16,
        90, 17, 54, 33, 255, 54, 56,
    ];
    let y: [u8; 32] = [
        117, 105, 1, 23, 253, 223, 67, 135, 253, 219, 253, 223, 17, 247, 91, 197, 205, 225, 143, 59, 47, 138, 70,
        120, 74, 155, 177, 177, 166, 233, 48, 71,
    ];
    let challenge: [u8; 32] = [
        90, 5, 243, 254, 68, 239, 221, 101, 20, 214, 76, 60, 134, 111, 142, 26, 129, 146, 225, 144, 135, 95, 253,
        219, 18, 161, 199, 216, 251, 213, 167, 195,
    ];
    Vector {
        public_key: sec1_from_cose_xy(&x, &y),
        challenge,
        assertion: Assertion {
            authenticator_data: b64u("SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAAFA"),
            client_data_json: b64u("eyJjaGFsbGVuZ2UiOiJXZ1h6X2tUdjNXVVUxa3c4aG0tT0dvR1M0WkNIWF8zYkVxSEgyUHZWcDhNIiwiY2xpZW50RXh0ZW5zaW9ucyI6e30sImhhc2hBbGdvcml0aG0iOiJTSEEtMjU2Iiwib3JpZ2luIjoiaHR0cDovL2xvY2FsaG9zdDo4MDgwIiwidHlwZSI6IndlYmF1dGhuLmdldCJ9"),
            signature: b64u("MEYCIQDmLVOqv85cdRup4Fr8Pf9zC4AWO-XKBJqa8xPwYFCCMAIhAOiExLoyes0xipmUmq0BVlqJaCKLn_MFKG9GIDsCGq_-"),
        },
    }
}

fn localhost() -> RelyingParty {
    RelyingParty::new("localhost").unwrap().with_origin("http://localhost:8080")
}

fn verify(rp: &RelyingParty, v: &Vector, check: UserCheck) -> Result<tunlion_owner_proof::webauthn::AuthenticatorData, Error> {
    verify_assertion(rp, &v.public_key, &v.challenge, &v.assertion, check)
}

// --- published vectors ---------------------------------------------------------------

#[test]
fn w3c_none_es256_verifies_with_presence() {
    let d = verify(&example_org(), &w3c_none(), UserCheck::Presence).unwrap();
    assert_eq!((d.flags, d.sign_count), (0x19, 0));
    assert!(d.backup_eligible() && d.backed_up() && !d.user_verified());
}

#[test]
fn w3c_none_es256_without_uv_verifies_under_the_default_owner_check() {
    // Touch is enough by default (the owner's decision, design section 4).
    let v = OwnerVerifier::new(example_org());
    assert_eq!(v.check, UserCheck::Presence);
    let d = verify(&v.rp, &w3c_none(), v.check).unwrap();
    assert!(!d.user_verified());
}

#[test]
fn w3c_none_es256_without_uv_is_refused_when_verification_is_required() {
    let v = OwnerVerifier::requiring_verification(example_org());
    assert_eq!(verify(&v.rp, &w3c_none(), v.check), Err(Error::UserNotVerified));
    // A UV assertion (16.4's flags carry UV) passes the UV check itself; it
    // is refused for being cross-origin, which is a different check.
    assert_eq!(verify(&v.rp, &w3c_cross_origin(), v.check), Err(Error::CrossOrigin));
}

#[test]
fn w3c_packed_self_es256_verifies_with_extra_client_data() {
    let d = verify(&example_org(), &w3c_packed_self(), UserCheck::Presence).unwrap();
    assert_eq!((d.flags, d.sign_count), (0x09, 0));
}

#[test]
fn w3c_cross_origin_is_refused_although_its_signature_is_good() {
    let v = w3c_cross_origin();
    assert_eq!(verify(&example_org(), &v, UserCheck::Verification), Err(Error::CrossOrigin));
    // The refusal is the cross-origin flag, not the signature: the same bytes
    // check out once the client data is set aside.
    let d = parse_authenticator_data(&example_org(), &v.assertion.authenticator_data).unwrap();
    assert!(d.user_verified());
    let key = tunlion_owner_proof::webauthn::public_key(&v.public_key).unwrap();
    let mut signed = v.assertion.authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&v.assertion.client_data_json));
    use p256::ecdsa::signature::Verifier;
    key.verify(&signed, &Signature::from_der(&v.assertion.signature).unwrap()).unwrap();
}

#[test]
fn yubikey5_assertion_verifies_and_moves_the_counter() {
    let d = verify(&localhost(), &yubikey5(), UserCheck::Presence).unwrap();
    assert_eq!((d.flags, d.sign_count), (0x01, 20));
    assert_eq!(next_sign_count(1, d.sign_count), Ok(20));
    // Replaying it to a device that already stored 20 reads as a clone.
    assert_eq!(next_sign_count(20, d.sign_count), Err(Error::CounterRegressed { stored: 20, seen: 20 }));
    assert_eq!(verify(&localhost(), &yubikey5(), UserCheck::Verification), Err(Error::UserNotVerified));
}

#[test]
fn counter_rules() {
    assert_eq!(next_sign_count(0, 0), Ok(0)); // synced passkey without a counter
    assert_eq!(next_sign_count(0, 7), Ok(7));
    assert_eq!(next_sign_count(7, 8), Ok(8));
    assert!(next_sign_count(7, 0).is_err()); // a counter that drops to zero
    assert!(next_sign_count(7, 6).is_err());
}

// --- one change from a published vector -----------------------------------------------

#[test]
fn a_different_challenge_is_refused() {
    let mut v = w3c_none();
    v.challenge[0] ^= 1;
    assert_eq!(verify(&example_org(), &v, UserCheck::Presence), Err(Error::ChallengeMismatch));
}

#[test]
fn another_origin_is_refused() {
    let v = w3c_none();
    assert_eq!(verify(&RelyingParty::tunlion(), &v, UserCheck::Presence), Err(Error::OriginNotAllowed));
    // localhost with only the default https origin does not take http.
    let rp = RelyingParty::new("localhost").unwrap();
    assert_eq!(verify(&rp, &yubikey5(), UserCheck::Presence), Err(Error::OriginNotAllowed));
}

#[test]
fn another_rp_id_is_refused_even_from_an_allowed_origin() {
    let rp = RelyingParty::new("example.com").unwrap().with_origin("https://example.org");
    assert_eq!(verify(&rp, &w3c_none(), UserCheck::Presence), Err(Error::RpIdHashMismatch));
}

#[test]
fn another_key_is_refused() {
    let mut v = w3c_none();
    v.public_key = w3c_packed_self().public_key;
    assert_eq!(verify(&example_org(), &v, UserCheck::Presence), Err(Error::Signature));
}

#[test]
fn tampered_counter_or_signature_is_refused() {
    let mut v = w3c_none();
    v.assertion.authenticator_data[36] = 1;
    assert_eq!(verify(&example_org(), &v, UserCheck::Presence), Err(Error::Signature));
    let mut v = w3c_none();
    let n = v.assertion.signature.len();
    v.assertion.signature[n - 1] ^= 1;
    assert_eq!(verify(&example_org(), &v, UserCheck::Presence), Err(Error::Signature));
    let mut v = w3c_none();
    v.assertion.signature[0] = 0x31;
    assert!(matches!(verify(&example_org(), &v, UserCheck::Presence), Err(Error::Malformed(_))));
}

#[test]
fn compressed_public_key_works_too() {
    let v = w3c_none();
    let mut c = [0u8; 33];
    c[0] = 2 + (v.public_key[64] & 1);
    c[1..].copy_from_slice(&v.public_key[1..33]);
    verify_assertion(&example_org(), &c, &v.challenge, &v.assertion, UserCheck::Presence).unwrap();
    assert_eq!(
        verify_assertion(&example_org(), &[4u8; 65], &v.challenge, &v.assertion, UserCheck::Presence),
        Err(Error::PublicKey)
    );
}

// --- assertions this test signs, to vary one field at a time ---------------------------

/// The W3C 16.2 credential private key.
fn key() -> SigningKey {
    SigningKey::from_slice(&hx("6e68e7a58484a3264f66b77f5d6dc5bc36a47085b615c9727ab334e8c369c2ee")).unwrap()
}

fn pk() -> Vec<u8> {
    key().verifying_key().to_encoded_point(false).as_bytes().to_vec()
}

fn auth_data(rp: &RelyingParty, flags: u8, count: u32, ext: &[u8]) -> Vec<u8> {
    let mut d = rp.rp_id_hash().to_vec();
    d.push(flags);
    d.extend_from_slice(&count.to_be_bytes());
    d.extend_from_slice(ext);
    d
}

fn client_data(ty: &str, challenge: &[u8; 32], origin: &str, extra: &str) -> Vec<u8> {
    let c = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    format!(r#"{{"type":"{ty}","challenge":"{c}","origin":"{origin}"{extra}}}"#).into_bytes()
}

fn sign(authenticator_data: Vec<u8>, client_data_json: Vec<u8>) -> Assertion {
    let mut m = authenticator_data.clone();
    m.extend_from_slice(&Sha256::digest(&client_data_json));
    let sig: Signature = key().sign(&m);
    Assertion { authenticator_data, client_data_json, signature: sig.to_der().as_bytes().to_vec() }
}

const ORIGIN: &str = "https://tunlion.autumated.com";

#[test]
fn signed_here_the_baseline_verifies() {
    let rp = RelyingParty::tunlion();
    assert_eq!(rp.rp_id(), TUNLION_RP_ID);
    let c = [7u8; 32];
    let a = sign(auth_data(&rp, 0x05, 3, &[]), client_data("webauthn.get", &c, ORIGIN, ""));
    let d = verify_assertion(&rp, &pk(), &c, &a, UserCheck::Verification).unwrap();
    assert_eq!(d.sign_count, 3);
}

#[test]
fn signed_here_each_refusal() {
    let rp = RelyingParty::tunlion();
    let c = [7u8; 32];
    let cd = || client_data("webauthn.get", &c, ORIGIN, "");
    let run = |a: Assertion| verify_assertion(&rp, &pk(), &c, &a, UserCheck::Presence);
    assert_eq!(run(sign(auth_data(&rp, 0x00, 1, &[]), cd())), Err(Error::UserNotPresent));
    assert_eq!(run(sign(auth_data(&rp, 0x04, 1, &[]), cd())), Err(Error::UserNotPresent));
    assert!(matches!(run(sign(auth_data(&rp, 0x41, 1, &[]), cd())), Err(Error::Malformed(_)))); // AT
    assert!(matches!(run(sign(auth_data(&rp, 0x81, 1, &[]), cd())), Err(Error::Malformed(_)))); // ED, no data
    assert!(matches!(run(sign(auth_data(&rp, 0x01, 1, &[0xa0]), cd())), Err(Error::Malformed(_)))); // data, no ED
    assert!(matches!(run(sign(auth_data(&rp, 0x11, 1, &[]), cd())), Err(Error::Malformed(_)))); // BS without BE
    assert!(matches!(run(sign(auth_data(&rp, 0x01, 1, &[])[..36].to_vec(), cd())), Err(Error::Malformed(_))));
    // Extensions present and flagged: accepted, the signature covers them.
    run(sign(auth_data(&rp, 0x81, 1, &[0xa0]), cd())).unwrap();
    let ad = || auth_data(&rp, 0x01, 1, &[]);
    assert_eq!(run(sign(ad(), client_data("webauthn.create", &c, ORIGIN, ""))), Err(Error::CeremonyType));
    assert_eq!(run(sign(ad(), client_data("webauthn.get", &c, "https://evil.example", ""))), Err(Error::OriginNotAllowed));
    assert_eq!(
        run(sign(ad(), client_data("webauthn.get", &c, "https://sub.tunlion.autumated.com", ""))),
        Err(Error::OriginNotAllowed)
    );
    assert_eq!(run(sign(ad(), client_data("webauthn.get", &c, ORIGIN, r#","crossOrigin":true"#))), Err(Error::CrossOrigin));
    assert!(matches!(
        run(sign(ad(), client_data("webauthn.get", &c, ORIGIN, r#","crossOrigin":"no""#))),
        Err(Error::Malformed(_))
    ));
    assert_eq!(
        run(sign(ad(), client_data("webauthn.get", &c, ORIGIN, r#","topOrigin":"https://a.example""#))),
        Err(Error::CrossOrigin)
    );
    // The challenge with padding is not the challenge.
    let s = String::from_utf8(cd()).unwrap().replacen("\",\"origin", "=\",\"origin", 1);
    assert_eq!(run(sign(ad(), s.into_bytes())), Err(Error::ChallengeMismatch));
    assert!(matches!(run(sign(ad(), b"[1]".to_vec())), Err(Error::Malformed(_))));
}

#[test]
fn self_hosted_domain() {
    let rp = RelyingParty::new("auth.example.net").unwrap();
    let c = [9u8; 32];
    let a = sign(auth_data(&rp, 0x05, 0, &[]), client_data("webauthn.get", &c, "https://auth.example.net", ""));
    verify_assertion(&rp, &pk(), &c, &a, UserCheck::Verification).unwrap();
    // The hosted RP does not accept it.
    assert!(verify_assertion(&RelyingParty::tunlion(), &pk(), &c, &a, UserCheck::Verification).is_err());
    for bad in ["", "Auth.example.net", "https://x.example", "x.example/", "a..b", ".a", "a.", "x.example:443"] {
        assert_eq!(RelyingParty::new(bad), Err(Error::RpId), "{bad:?}");
    }
    assert_eq!(RelyingParty::tunlion().rp_id_hash().to_vec(), Sha256::digest(TUNLION_RP_ID).to_vec());
}

#[test]
fn verify_passkey_signs_the_challenge_of_the_message() {
    let rp = RelyingParty::tunlion();
    let message = b"freeze old-laptop";
    let a = sign(auth_data(&rp, 0x05, 0, &[]), client_data("webauthn.get", &challenge(message), ORIGIN, ""));
    let bytes = a.encode().unwrap();
    assert_eq!(Assertion::decode(&bytes).unwrap(), a);
    verify_passkey(&rp, message, &bytes, &pk(), UserCheck::Verification).unwrap();
    assert_eq!(
        verify_passkey(&rp, b"freeze new-laptop", &bytes, &pk(), UserCheck::Verification),
        Err(Error::ChallengeMismatch)
    );
}

#[test]
fn assertion_encoding_is_strict() {
    let a = w3c_none().assertion;
    let bytes = a.encode().unwrap();
    assert_eq!(Assertion::decode(&bytes).unwrap(), a);
    let mut long = bytes.clone();
    long.push(0);
    assert!(Assertion::decode(&long).is_err());
    assert!(Assertion::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut v2 = bytes.clone();
    v2[0] = 2;
    assert!(Assertion::decode(&v2).is_err());
    let big = Assertion { signature: vec![0; 256], ..a };
    assert!(big.encode().is_err());
}
