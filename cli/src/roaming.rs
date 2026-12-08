//! Roaming owner keys: a security key (USB, or NFC on Windows) or a phone
//! (hybrid: QR plus Bluetooth), held on no device and usable from any of them
//! (docs/design-access.md section 4).
//!
//! A roaming key is a rank-2 passkey credential whose declaration names no
//! holder. Its assertions are the same WebAuthn shape the fleet's verifier
//! already checks: the authenticator signs `authData || SHA-256(clientDataJSON)`
//! for the RP ID it was given, and the client data names the owner-proof
//! challenge of the object. Nothing here is trusted until
//! `verify_and_encode_assertion` accepts it.
//!
//! This module is the pure half: choosing which live key to ask for, turning
//! an authenticator's answer into the verifier's input, naming a new key. The
//! ceremony itself runs in `platform::fido`.

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, CredKind, PublicKey};

use crate::owner_proof::{CredentialSummary, WebAuthnAssertionInput};

/// How the key reached this device. Decides the default label only: the
/// verifier treats every passkey the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    /// USB, NFC or Bluetooth: a security key.
    SecurityKey,
    /// The hybrid transport: a phone or tablet.
    Phone,
}

impl Transport {
    /// The stored label for a new key of this kind (glossary words).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Transport::SecurityKey => "Security key",
            Transport::Phone => "Phone",
        }
    }
}

/// The live roaming keys: rank-2 P-256 passkeys whose deciding declaration
/// names no holder, in the order they are offered. `last_used` (from this
/// device's local state) goes first; the rest keep the list's order. Pure.
pub(crate) fn live_roaming_keys<'c>(creds: &'c [CredentialSummary], last_used: Option<&str>) -> Vec<&'c CredentialSummary> {
    let mut keys: Vec<&CredentialSummary> = creds
        .iter()
        .filter(|c| c.live && c.kind == CredKind::Passkey && c.held_on.is_none() && c.key.alg == Alg::P256)
        .collect();
    if let Some(hex) = last_used {
        if let Some(i) = keys.iter().position(|c| c.key_hex == hex) {
            let first = keys.remove(i);
            keys.insert(0, first);
        }
    }
    keys
}

/// The label for a new roaming key: the kind's word, numbered when a live or
/// recorded credential already carries it ("Security key 2"). Pure.
pub(crate) fn new_label(transport: Transport, creds: &[CredentialSummary]) -> String {
    let base = transport.label();
    let taken = |l: &str| creds.iter().any(|c| c.label == l);
    if !taken(base) {
        return base.to_string();
    }
    (2..).map(|n| format!("{base} {n}")).find(|l| !taken(l)).expect("an unused number exists")
}

/// The 33-byte SEC1 compressed key of a COSE EC2 P-256 public key given by its
/// coordinates, refusing anything that is not a point on the curve. Pure.
pub(crate) fn compressed_from_xy(x: &[u8; 32], y: &[u8; 32]) -> Result<[u8; 33]> {
    let sec1 = tunlion_owner_proof::webauthn::sec1_from_cose_xy(x, y);
    let key = tunlion_owner_proof::webauthn::public_key(&sec1)
        .map_err(|_| anyhow!("the new key is not a P-256 point"))?;
    let point = key.to_encoded_point(true);
    point.as_bytes().try_into().map_err(|_| anyhow!("the new key did not compress to 33 bytes"))
}

/// Check a new credential's authenticator data before anything is recorded:
/// it is for `rp_id` and the person was present. Pure.
pub(crate) fn check_created(rp_id: &str, auth_data: &[u8]) -> Result<()> {
    if auth_data.len() < 37 {
        bail!("the new key's data is too short");
    }
    if auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        bail!("the new key was made for another site");
    }
    if auth_data[32] & 0x01 == 0 {
        bail!("the new key was made without a touch");
    }
    Ok(())
}

/// The verifier's input for an assertion by the key `public`. Pure.
pub(crate) fn assertion_input(public: &[u8; 33], auth_data: &[u8], client_data_json: &[u8], signature: &[u8]) -> WebAuthnAssertionInput {
    WebAuthnAssertionInput {
        public_key: hex::encode(public),
        authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
        client_data_json: URL_SAFE_NO_PAD.encode(client_data_json),
        signature: URL_SAFE_NO_PAD.encode(signature),
    }
}

/// Which live roaming key made `signature` over `authData ||
/// SHA-256(clientDataJSON)`, when the person touched a different enrolled key
/// than the one the challenge was made for. The challenge binds the signer,
/// so that key is then asked once more with its own challenge. Pure.
pub(crate) fn who_signed<'c>(
    keys: &[&'c CredentialSummary],
    auth_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Option<&'c CredentialSummary> {
    use p256::ecdsa::signature::Verifier as _;
    let sig = p256::ecdsa::Signature::from_der(signature).ok()?;
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    keys.iter().copied().find(|c| {
        tunlion_owner_proof::webauthn::public_key(&c.key.key).is_ok_and(|k| k.verify(&signed, &sig).is_ok())
    })
}

/// The key a roaming credential's public key names, for the signer field.
pub(crate) fn signer(public: &[u8; 33]) -> PublicKey {
    PublicKey { alg: Alg::P256, key: public.to_vec() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};
    use tunlion_owner_proof::webauthn::{RelyingParty, TUNLION_RP_ID};
    use tunlion_owner_proof::OwnerVerifier;

    fn key(n: u8) -> (SigningKey, [u8; 33]) {
        let sk = SigningKey::from_bytes(&[n; 32].into()).unwrap();
        let public: [u8; 33] = sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap();
        (sk, public)
    }

    fn summary(label: &str, public: &[u8; 33], held_on: Option<&str>, live: bool) -> CredentialSummary {
        CredentialSummary {
            kind: CredKind::Passkey,
            rank: 2,
            label: label.into(),
            key: signer(public),
            key_hex: hex::encode(public),
            alg: "p256",
            held_on: held_on.map(str::to_string),
            live,
            removed: false,
            state: if live { "live" } else { "cut" },
        }
    }

    /// authenticatorData as a security key returns it: the RP ID hash, UP
    /// (and UV when asked), a counter that moves, no extensions.
    fn ctap_auth_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    /// clientDataJSON exactly as libwebauthn 0.11 serializes it (field order
    /// type, challenge, origin, crossOrigin; topOrigin omitted).
    fn libwebauthn_client_data(challenge: &[u8; 32], origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode(challenge),
            origin
        )
        .into_bytes()
    }

    fn sign(sk: &SigningKey, auth_data: &[u8], cdj: &[u8]) -> Vec<u8> {
        let mut m = auth_data.to_vec();
        m.extend_from_slice(&Sha256::digest(cdj));
        let sig: p256::ecdsa::Signature = sk.sign(&m);
        sig.to_der().as_bytes().to_vec()
    }

    /// The fleet's verifier, unchanged, accepts a security key's assertion
    /// and a synced phone passkey's, and refuses each way one can be wrong.
    #[test]
    fn the_verifier_accepts_a_roaming_assertion_unchanged() {
        let (sk, public) = key(7);
        let signing_bytes = b"an owner object's signed bytes";
        let challenge = tunlion_owner_proof::challenge(signing_bytes);
        let origin = format!("https://{TUNLION_RP_ID}");
        let verifier = OwnerVerifier::new(RelyingParty::tunlion());
        let check = |auth: Vec<u8>, cdj: Vec<u8>, sig: Vec<u8>, stored: u32| {
            crate::owner_proof::verify_and_encode_assertion(&verifier, signing_bytes, &assertion_input(&public, &auth, &cdj, &sig), stored)
        };
        let cdj = libwebauthn_client_data(&challenge, &origin);

        // A security key: UP and UV (its PIN), counter 7.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 7);
        let (pk, _, counter) = check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 6).unwrap();
        assert_eq!(pk, signer(&public));
        assert_eq!(counter, 7);
        // A synced phone passkey: UP, UV, BE, BS, counter 0.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x1D, 0);
        check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).unwrap();

        // Refusals, each able to fail on its own.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x04, 8);
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).is_err(), "no touch");
        let auth = ctap_auth_data("example.com", 0x05, 8);
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).is_err(), "another site");
        let other = libwebauthn_client_data(&tunlion_owner_proof::challenge(b"another object"), &origin);
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 8);
        assert!(check(auth.clone(), other.clone(), sign(&sk, &auth, &other), 0).is_err(), "another challenge");
        let top = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false,"topOrigin":"{origin}"}}"#,
            URL_SAFE_NO_PAD.encode(challenge)
        )
        .into_bytes();
        assert!(check(auth.clone(), top.clone(), sign(&sk, &auth, &top), 0).is_err(), "topOrigin");
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 9).is_err(), "counter went back");
        let (other_sk, _) = key(8);
        assert!(check(auth.clone(), cdj.clone(), sign(&other_sk, &auth, &cdj), 0).is_err(), "another key signed");
    }

    /// A touch on another enrolled key is recognised from its signature; a
    /// key that is not enrolled is not.
    #[test]
    fn the_key_that_signed_is_recognised() {
        let (a_sk, a) = key(1);
        let (b_sk, b) = key(2);
        let (c_sk, _) = key(3);
        let creds = [summary("Security key", &a, None, true), summary("Backup key", &b, None, true)];
        let keys = live_roaming_keys(&creds, None);
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 1);
        let cdj = b"{}".to_vec();
        assert_eq!(who_signed(&keys, &auth, &cdj, &sign(&b_sk, &auth, &cdj)).unwrap().label, "Backup key");
        assert_eq!(who_signed(&keys, &auth, &cdj, &sign(&a_sk, &auth, &cdj)).unwrap().label, "Security key");
        assert!(who_signed(&keys, &auth, &cdj, &sign(&c_sk, &auth, &cdj)).is_none());
    }

    /// Only live, unheld P-256 passkeys roam; the one used last here is asked
    /// for first.
    #[test]
    fn only_live_unheld_passkeys_roam_and_the_last_used_comes_first() {
        let (_, a) = key(1);
        let (_, b) = key(2);
        let (_, c) = key(3);
        let (_, d) = key(4);
        let creds = [
            summary("Security key", &a, None, true),
            summary("Phone", &b, None, true),
            summary("Mac security chip", &c, Some("dev"), true),
            summary("Old key", &d, None, false),
        ];
        let labels = |v: Vec<&CredentialSummary>| v.iter().map(|c| c.label.clone()).collect::<Vec<_>>();
        assert_eq!(labels(live_roaming_keys(&creds, None)), ["Security key", "Phone"]);
        assert_eq!(labels(live_roaming_keys(&creds, Some(&hex::encode(b)))), ["Phone", "Security key"]);
        assert_eq!(labels(live_roaming_keys(&creds, Some(&hex::encode(c)))), ["Security key", "Phone"]);
    }

    #[test]
    fn a_new_key_is_named_for_its_kind_and_numbered_when_taken() {
        let (_, a) = key(1);
        let (_, b) = key(2);
        assert_eq!(new_label(Transport::SecurityKey, &[]), "Security key");
        let creds = [summary("Security key", &a, None, true), summary("Security key 2", &b, None, false)];
        assert_eq!(new_label(Transport::SecurityKey, &creds), "Security key 3");
        assert_eq!(new_label(Transport::Phone, &creds), "Phone");
    }

    #[test]
    fn a_new_key_is_checked_and_compressed() {
        let (sk, public) = key(5);
        let point = sk.verifying_key().to_encoded_point(false);
        let x: [u8; 32] = point.x().unwrap().as_slice().try_into().unwrap();
        let y: [u8; 32] = point.y().unwrap().as_slice().try_into().unwrap();
        assert_eq!(compressed_from_xy(&x, &y).unwrap(), public);
        assert!(compressed_from_xy(&x, &[0; 32]).is_err(), "not on the curve");
        check_created(TUNLION_RP_ID, &ctap_auth_data(TUNLION_RP_ID, 0x45, 0)).unwrap();
        assert!(check_created(TUNLION_RP_ID, &ctap_auth_data("example.com", 0x45, 0)).is_err());
        assert!(check_created(TUNLION_RP_ID, &ctap_auth_data(TUNLION_RP_ID, 0x44, 0)).is_err());
        assert!(check_created(TUNLION_RP_ID, &[0; 10]).is_err());
    }
}
