//! The macOS Touch ID owner key: a Secure Enclave P-256 key that signs a
//! WebAuthn-shaped assertion, the same object a passkey produces
//! (docs/design-access.md section 4).
//!
//! The key itself is created and used by a small helper (`tunlion-touchid`)
//! installed beside the tunlion binary. This module builds the assertion
//! around the helper's signature, self-verifies it with the verifier every
//! device uses, and stores nothing but the sealed key file and its public key.
//!
//! Everything here fails closed. A helper that is missing, a key file that is
//! absent, a cancel at the system prompt, a signature that does not verify, or
//! a platform without the helper all return an error, and the caller asks for
//! the owner-device key or the recovery phrase exactly as before.
//!
//! Honest about the bytes: `clientDataJSON` names
//! `https://tunlion.autumated.com` although no browser ran, and the user
//! presence and verification flags are set by this code. The guarantee is the
//! Secure Enclave access policy fixed at creation, not the assertion shape.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, Object, PublicKey, Signed};
use tunlion_owner_proof::OwnerVerifier;
use tunlion_owner_proof::webauthn::TUNLION_RP_ID;

use crate::owner_proof::WebAuthnAssertionInput;
use crate::platform::SecretFile;

/// The helper beside the tunlion binary.
pub(crate) const HELPER_NAME: &str = "tunlion-touchid";
/// The Secure Enclave's sealed key, in the access directory.
pub(crate) const KEY_FILE: &str = "touchid-key.bin";
/// Its SEC1 compressed public key, 66 hex characters, in the access directory.
pub(crate) const PUBLIC_FILE: &str = "touchid-key.pub";

/// user present | user verified. Set here because the person answered the
/// system prompt; the verifier requires presence and accepts verification.
const FLAGS_UP_UV: u8 = 0x05;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Paths {
    pub(crate) sealed: PathBuf,
    pub(crate) public: PathBuf,
}

pub(crate) fn paths(config_dir: &Path) -> Paths {
    let dir = crate::owner_proof::access_dir(config_dir);
    Paths { sealed: dir.join(KEY_FILE), public: dir.join(PUBLIC_FILE) }
}

/// The public key stored beside the sealed key, if it reads and parses.
pub(crate) fn stored_public_key(config_dir: &Path) -> Option<[u8; 33]> {
    let raw = std::fs::read_to_string(paths(config_dir).public).ok()?;
    let bytes: [u8; 33] = hex::decode(raw.trim()).ok()?.try_into().ok()?;
    tunlion_owner_proof::webauthn::public_key(&bytes).ok()?;
    Some(bytes)
}

/// authenticatorData: the RP ID hash, the flags, and a counter that is always
/// zero (a device-bound key cannot have been cloned).
pub(crate) fn authenticator_data() -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(TUNLION_RP_ID.as_bytes()));
    out.push(FLAGS_UP_UV);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// clientDataJSON for the challenge [`tunlion_owner_proof::challenge`] of the
/// object's own signed bytes.
pub(crate) fn client_data_json(signing_bytes: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(tunlion_owner_proof::challenge(signing_bytes)),
        "origin": format!("https://{TUNLION_RP_ID}"),
        "crossOrigin": false,
    }))
    .expect("a fixed JSON object serializes")
}

/// The assertion input for `signing_bytes`, signed by `sign` over
/// `authenticatorData || SHA-256(clientDataJSON)`. Pure: the caller supplies
/// the signer, so the wiring is tested without the helper or an enclave.
pub(crate) fn assertion(
    public_key: &[u8; 33],
    signing_bytes: &[u8],
    sign: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<WebAuthnAssertionInput> {
    let authenticator_data = authenticator_data();
    let client_data_json = client_data_json(signing_bytes);
    let mut message = authenticator_data.clone();
    message.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature = sign(&message)?;
    if signature.is_empty() {
        bail!("the Touch ID key returned no signature; nothing was signed");
    }
    Ok(WebAuthnAssertionInput {
        public_key: hex::encode(public_key),
        authenticator_data: URL_SAFE_NO_PAD.encode(&authenticator_data),
        client_data_json: URL_SAFE_NO_PAD.encode(&client_data_json),
        signature: URL_SAFE_NO_PAD.encode(&signature),
    })
}

/// A signed object with `public_key` as the signer, after verifying the
/// assertion with `verifier`: the same check every device runs on receipt, so
/// nothing weaker can be recorded. Pure.
pub(crate) fn signed_object_with(
    public_key: &[u8; 33],
    object: Object,
    verifier: &OwnerVerifier,
    sign: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Signed> {
    let signer = PublicKey { alg: Alg::P256, key: public_key.to_vec() };
    let signing_bytes = crate::owner_proof::signing_bytes_for(&object, &signer);
    let input = assertion(public_key, &signing_bytes, sign)?;
    let (checked, encoded, _counter) = crate::owner_proof::verify_and_encode_assertion(verifier, &signing_bytes, &input, 0)?;
    if checked.key.as_slice() != public_key.as_slice() {
        bail!("the Touch ID signature verified for a different key");
    }
    Ok(Signed { object, signer: checked, sig: encoded })
}

/// Whether the helper is installed beside this binary.
pub(crate) fn available() -> bool {
    platform::available()
}

/// Create a key here: the helper writes the sealed key (0600) and returns its
/// public key, which is stored in a second 0600 file. A partial result leaves
/// no usable key: the sealed file is removed when the public key cannot be
/// recorded.
pub(crate) fn create_key(config_dir: &Path) -> Result<[u8; 33]> {
    let public = platform::create_key(config_dir)?;
    let written = SecretFile::write_str(&paths(config_dir).public, &format!("{}\n", hex::encode(public)));
    if let Err(e) = written {
        let _ = std::fs::remove_file(paths(config_dir).sealed);
        return Err(e).with_context(|| format!("write {}", paths(config_dir).public.display()));
    }
    Ok(public)
}

/// Sign `object` with the key stored here, after self-verifying the assertion.
pub(crate) fn sign_object(config_dir: &Path, object: Object, verifier: &OwnerVerifier) -> Result<Signed> {
    let public = stored_public_key(config_dir).ok_or_else(|| anyhow!("no Touch ID key is stored on this device"))?;
    signed_object_with(&public, object, verifier, &mut |message| platform::sign_message(config_dir, message))
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::OsString;
    use std::process::Command;

    use anyhow::{Context, Result, bail};
    use serde_json::Value;

    use super::{HELPER_NAME, paths};

    /// The helper beside the running binary, never from `PATH`.
    fn helper_path() -> Option<std::path::PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let helper = exe.parent()?.join(HELPER_NAME);
        helper.is_file().then_some(helper)
    }

    pub(super) fn available() -> bool {
        helper_path().is_some()
    }

    /// Run the helper and read its one JSON object. Nothing is trusted from
    /// stderr; it only becomes the error text when stdout is not JSON.
    fn run(args: &[OsString]) -> Result<Value> {
        let helper = helper_path()
            .ok_or_else(|| anyhow::anyhow!("the Touch ID helper ({HELPER_NAME}) is not installed beside tunlion"))?;
        let out = Command::new(&helper)
            .args(args)
            .output()
            .with_context(|| format!("run {}", helper.display()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
            serde_json::json!({
                "ok": false,
                "message": String::from_utf8_lossy(&out.stderr).trim(),
            })
        });
        if value.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(value);
        }
        let message = value
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("the Touch ID helper failed");
        bail!("{message}");
    }

    pub(super) fn create_key(config_dir: &std::path::Path) -> Result<[u8; 33]> {
        let p = paths(config_dir);
        let value = run(&[OsString::from("create"), p.sealed.into_os_string()])?;
        let hex_key = value
            .get("public_key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed no public key"))?;
        let key: [u8; 33] = hex::decode(hex_key)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed a malformed public key"))?;
        tunlion_owner_proof::webauthn::public_key(&key)
            .map_err(|_| anyhow::anyhow!("the Touch ID helper printed a key that is not P-256"))?;
        Ok(key)
    }

    pub(super) fn sign_message(config_dir: &std::path::Path, message: &[u8]) -> Result<Vec<u8>> {
        let p = paths(config_dir);
        let value = run(&[
            OsString::from("sign"),
            p.sealed.into_os_string(),
            OsString::from(hex::encode(message)),
        ])?;
        let hex_sig = value
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed no signature"))?;
        let signature = hex::decode(hex_sig).context("the Touch ID helper printed a malformed signature")?;
        if signature.is_empty() {
            bail!("cancelled, nothing signed");
        }
        Ok(signature)
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::path::Path;

    use anyhow::{Result, bail};

    pub(super) fn available() -> bool {
        false
    }

    pub(super) fn create_key(_config_dir: &Path) -> Result<[u8; 33]> {
        bail!("a Touch ID owner key is available on macOS only")
    }

    pub(super) fn sign_message(_config_dir: &Path, _message: &[u8]) -> Result<Vec<u8>> {
        bail!("a Touch ID owner key is available on macOS only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// The assertion is exactly the shape the verifier reads, and a signer
    /// that signs nothing signs nothing.
    #[test]
    fn the_assertion_names_the_object_and_nothing_more() {
        let signing_bytes = b"the object's signed bytes";
        let mut seen = Vec::new();
        let input = assertion(&[2; 33], signing_bytes, &mut |message| {
            seen = message.to_vec();
            Ok(vec![0xde, 0xad])
        })
        .unwrap();
        let auth = URL_SAFE_NO_PAD.decode(&input.authenticator_data).unwrap();
        assert_eq!(auth.len(), 37);
        assert_eq!(&auth[..32], Sha256::digest(TUNLION_RP_ID.as_bytes()).as_slice());
        assert_eq!(auth[32], FLAGS_UP_UV);
        assert_eq!(&auth[33..], &[0u8, 0, 0, 0], "the counter is always zero");
        let cdj = URL_SAFE_NO_PAD.decode(&input.client_data_json).unwrap();
        let json: Value = serde_json::from_slice(&cdj).unwrap();
        assert_eq!(json["type"], "webauthn.get");
        assert_eq!(json["origin"], format!("https://{TUNLION_RP_ID}"));
        assert_eq!(json["crossOrigin"], false);
        assert_eq!(json["challenge"], URL_SAFE_NO_PAD.encode(tunlion_owner_proof::challenge(signing_bytes)));
        // What the signer sees is authenticatorData || SHA-256(clientDataJSON).
        assert_eq!(seen.len(), 37 + 32);
        assert_eq!(&seen[..37], auth.as_slice());
        assert_eq!(&seen[37..], Sha256::digest(&cdj).as_slice());
        assert_eq!(input.public_key, hex::encode([2u8; 33]));

        // A signer that returns no bytes (a cancel) produces no assertion.
        let e = assertion(&[2; 33], signing_bytes, &mut |_| Ok(Vec::new())).unwrap_err();
        assert!(e.to_string().contains("nothing was signed"), "{e}");
        let e = assertion(&[2; 33], signing_bytes, &mut |_| Err(anyhow!("cancelled, nothing signed"))).unwrap_err();
        assert!(e.to_string().contains("cancelled"), "{e}");
    }

    /// A key file that is absent, truncated or not a point is not a key.
    #[test]
    fn an_unreadable_public_key_file_is_no_key() {
        let dir = std::env::temp_dir().join(format!(
            "tunlion-touchid-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(dir.join("access")).unwrap();
        assert!(stored_public_key(&dir).is_none());
        std::fs::write(paths(&dir).public, "not hex\n").unwrap();
        assert!(stored_public_key(&dir).is_none());
        std::fs::write(paths(&dir).public, hex::encode([9u8; 33])).unwrap();
        assert!(stored_public_key(&dir).is_none(), "not a P-256 point");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
