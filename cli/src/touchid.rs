//! The macOS Touch ID owner key: a Secure Enclave P-256 key that signs a
//! WebAuthn-shaped assertion, the same object a passkey produces
//! (docs/design-access.md section 4).
//!
//! The key itself is created and used by a small helper (`tunlion-touchid`)
//! installed beside the tunlion binary. This module builds the assertion
//! around the helper's signature, self-verifies it with the verifier every
//! device uses, and stores nothing but the sealed key file and its public key.
//!
//! Everything here fails closed. A helper that is missing or not the one this
//! build pinned, a key file that is absent, a cancel at the system prompt, a
//! signature that does not verify, or a platform without the helper all return
//! an error, and the caller asks for the owner-device key or the recovery
//! phrase exactly as before.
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

/// The digest of a helper file: SHA-256 over the domain and the Mach-O bytes
/// the pin covers (see touchid_digest.rs). `Err` says why the file is not a
/// helper this build can check.
pub(crate) fn helper_digest(file: &[u8]) -> Result<String, String> {
    let covered = crate::touchid_digest::covered_bytes(file)?;
    let mut h = Sha256::new();
    h.update(crate::touchid_digest::DIGEST_DOMAIN);
    h.update(&covered);
    Ok(hex::encode(h.finalize()))
}

/// The digest pinned at build time from the helper the release ships; only a
/// macOS build made with TUNLION_TOUCHID_HELPER has one (build.rs).
fn pinned_digest() -> Option<&'static str> {
    option_env!("TUNLION_TOUCHID_DIGEST")
}

/// Whether this build pins a helper at all. A macOS build without a pin has no
/// Touch ID: it never runs an unchecked helper.
pub(crate) fn build_has_helper() -> bool {
    pinned_digest().is_some()
}

/// Why no Touch ID key can be made or used on this device. Each case names
/// what was actually checked: none of them looked at the hardware, so none
/// says the chip is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unready {
    /// This is not a Mac.
    NotMac,
    /// This build was made without a pinned Touch ID helper.
    NoHelperInBuild,
    /// The build pins a helper, but none is installed beside tunlion.
    HelperMissing,
    /// The file beside tunlion is not the helper this build pins.
    HelperNotPinned,
}

impl Unready {
    /// Its `--json` name.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Unready::NotMac => "not_mac",
            Unready::NoHelperInBuild => "no_helper_in_build",
            Unready::HelperMissing => "helper_missing",
            Unready::HelperNotPinned => "helper_not_pinned",
        }
    }

    /// The cause, in words, for the line that says no Touch ID key was made.
    pub(crate) fn why(self) -> &'static str {
        match self {
            Unready::NotMac => "this device is not a Mac",
            Unready::NoHelperInBuild => "this build carries no Touch ID helper (a release build does)",
            Unready::HelperMissing => "no Touch ID helper (tunlion-touchid) is installed beside this program",
            Unready::HelperNotPinned => "the Touch ID helper beside this program is not the one this build was made with",
        }
    }
}

/// THE decision "can this device make and use a Touch ID key": a Mac, a build
/// that pins a helper, that helper beside the binary, and it matching the pin.
/// Every caller (`available`, setup's plan and its words) reads this.
pub(crate) fn readiness() -> Result<(), Unready> {
    readiness_of(
        cfg!(target_os = "macos"),
        pinned_digest(),
        crate::platform::touchid::installed_helper().as_deref(),
    )
}

/// [`readiness`] over its inputs. Pure but for reading the helper file.
fn readiness_of(is_mac: bool, pinned: Option<&str>, helper: Option<&Path>) -> Result<(), Unready> {
    if !is_mac {
        return Err(Unready::NotMac);
    }
    let pinned = pinned.ok_or(Unready::NoHelperInBuild)?;
    let helper = helper.ok_or(Unready::HelperMissing)?;
    check_helper_against(helper, pinned).map_err(|_| Unready::HelperNotPinned)
}

/// Whether a Touch ID key can be made and used here ([`readiness`]).
pub(crate) fn available() -> bool {
    readiness().is_ok()
}

/// Check a helper file against `pinned`: it must parse as the thin Mach-O the
/// pin covers and hash to the same digest. Prose only, because the caller
/// prints this after "Touch ID did not sign:".
fn check_helper_against(path: &Path, pinned: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|_| "the Touch ID helper could not be read".to_string())?;
    let digest = helper_digest(&bytes).map_err(|why| format!("the Touch ID helper is unusable ({why})"))?;
    if digest != pinned {
        return Err("the Touch ID helper is not the one this build was made with".to_string());
    }
    Ok(())
}

/// Check the helper at `path` before running it. A build without a pin, an
/// unreadable file, one that is not the pinned shape, or one changed by a byte
/// all fail closed.
pub(crate) fn check_helper(path: &Path) -> Result<(), String> {
    let pinned = pinned_digest().ok_or_else(|| "this build carries no Touch ID helper".to_string())?;
    check_helper_against(path, pinned)
}

/// Create a key here: the helper writes the sealed key (0600) and returns its
/// public key, which is stored in a second 0600 file. A partial result leaves
/// no usable key: the sealed file is removed when the public key cannot be
/// recorded.
pub(crate) fn create_key(config_dir: &Path) -> Result<[u8; 33]> {
    let public = crate::platform::touchid::create_key(&paths(config_dir).sealed)?;
    let written = SecretFile::write_str(&paths(config_dir).public, &format!("{}\n", hex::encode(public)));
    if let Err(e) = written {
        let _ = std::fs::remove_file(paths(config_dir).sealed);
        return Err(e).with_context(|| format!("write {}", paths(config_dir).public.display()));
    }
    Ok(public)
}

/// Sign `message` (not an object: the lockdown-off approval) with the key
/// stored here, after self-verifying the assertion. Returns the signer and
/// the encoded assertion the verifier reads.
pub(crate) fn sign_bytes(
    config_dir: &Path,
    message: &[u8],
    reason: &str,
    verifier: &OwnerVerifier,
) -> Result<(PublicKey, Vec<u8>)> {
    let public = stored_public_key(config_dir).ok_or_else(|| anyhow!("no Touch ID key is stored on this device"))?;
    let sealed = paths(config_dir).sealed;
    let input =
        assertion(&public, message, &mut |m| crate::platform::touchid::sign_message_for(&sealed, m, Some(reason)))?;
    let (checked, encoded, _counter) = crate::owner_proof::verify_and_encode_assertion(verifier, message, &input, 0)?;
    if checked.key.as_slice() != public.as_slice() {
        bail!("the Touch ID signature verified for a different key");
    }
    Ok((checked, encoded))
}

/// Sign `object` with the key stored here, after self-verifying the
/// assertion, the system prompt naming what is approved (`reason`,
/// built by the caller from the action, never from outside text). The words
/// inform the person; they are no boundary (the helper shows whatever reason
/// it is given). The boundary is the touch.
pub(crate) fn sign_object_for(config_dir: &Path, object: Object, verifier: &OwnerVerifier, reason: &str) -> Result<Signed> {
    let public = stored_public_key(config_dir).ok_or_else(|| anyhow!("no Touch ID key is stored on this device"))?;
    let sealed = paths(config_dir).sealed;
    signed_object_with(&public, object, verifier, &mut |message| {
        crate::platform::touchid::sign_message_for(&sealed, message, Some(reason))
    })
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

    /// The pin covers code and load commands, and nothing a re-signing
    /// rewrites: a different signature of a different size hashes the same,
    /// while one changed byte before it does not.
    #[test]
    fn the_pin_covers_code_and_ignores_a_re_signing() {
        let a = crate::touchid_digest::test_image_signed(100);
        let mut b = crate::touchid_digest::test_image_signed(180);
        let n = b.len();
        b[n - 180..].fill(0x5a);
        assert_ne!(a, b);
        assert_eq!(helper_digest(&a).unwrap(), helper_digest(&b).unwrap());

        let covered = crate::touchid_digest::covered_bytes(&a).unwrap().len();
        let mut changed = a.clone();
        changed[covered / 2] ^= 1;
        assert_ne!(helper_digest(&a).unwrap(), helper_digest(&changed).unwrap());
        assert!(helper_digest(b"#!/bin/sh\nexit 0\n").is_err(), "a script is not a Mach-O");
    }

    /// A helper that changed, is not the pinned shape, or cannot be read is
    /// refused, and the refusal is prose the prompt can print.
    #[test]
    fn a_helper_that_changed_or_does_not_parse_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "tunlion-touchid-pin-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tunlion-touchid");
        let image = crate::touchid_digest::test_image();
        std::fs::write(&path, &image).unwrap();
        let pin = helper_digest(&image).unwrap();
        check_helper_against(&path, &pin).expect("the test image is the pinned shape");
        assert!(check_helper_against(&path, &"0".repeat(64)).unwrap_err().contains("not the one"));

        let covered = crate::touchid_digest::covered_bytes(&image).unwrap().len();
        let mut changed = image;
        changed[covered / 2] ^= 1;
        std::fs::write(&path, &changed).unwrap();
        let e = check_helper_against(&path, &pin).unwrap_err();
        assert_eq!(e, "the Touch ID helper is not the one this build was made with");

        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        let e = check_helper_against(&path, &pin).unwrap_err();
        assert!(e.contains("unusable") && e.contains("Mach-O"), "{e}");

        let e = check_helper_against(&dir.join("missing"), &pin).unwrap_err();
        assert!(e.contains("could not be read"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Why no Touch ID key can be made is decided by one function, one case
    /// per cause it checked, and no case claims the hardware is missing: the
    /// check never looks at the hardware (the owner's Mac with Touch ID was
    /// told it had no chip by a build without the helper).
    #[test]
    fn touchid_readiness_names_the_cause_it_checked_never_the_chip() {
        let dir = std::env::temp_dir().join(format!(
            "tunlion-touchid-ready-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tunlion-touchid");
        let image = crate::touchid_digest::test_image();
        std::fs::write(&path, &image).unwrap();
        let pin = helper_digest(&image).unwrap();
        assert_eq!(readiness_of(false, Some(&pin), Some(&path)), Err(Unready::NotMac));
        assert_eq!(readiness_of(true, None, Some(&path)), Err(Unready::NoHelperInBuild));
        assert_eq!(readiness_of(true, Some(&pin), None), Err(Unready::HelperMissing));
        assert_eq!(readiness_of(true, Some(&"0".repeat(64)), Some(&path)), Err(Unready::HelperNotPinned));
        assert_eq!(readiness_of(true, Some(&pin), Some(&path)), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
        let all = [Unready::NotMac, Unready::NoHelperInBuild, Unready::HelperMissing, Unready::HelperNotPinned];
        let mut codes: Vec<_> = all.iter().map(|u| u.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len(), "each cause has its own code");
        for u in all {
            assert!(!u.why().contains("chip") && !u.why().contains("hardware"), "{u:?}: {}", u.why());
        }
        // One decision: only `readiness` asks for the installed helper.
        let src = |f: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f)).unwrap();
        let needle = ["installed", "_helper()"].concat();
        for entry in walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {
            let rel = entry.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().to_string_lossy().to_string();
            let text = src(&rel);
            let text = text.split("#[cfg(test)]").next().unwrap_or("");
            let n = text.matches(&needle).count();
            let allowed = match rel.as_str() {
                "src/touchid.rs" => 1,
                "src/platform/touchid.rs" => 2,
                _ => 0,
            };
            assert!(n <= allowed, "{rel} asks for the Touch ID helper itself; read touchid::readiness");
        }
        let owner = src("src/owner_proof.rs");
        assert!(!owner.contains(&["no Touch ID", " chip"].concat()), "a line claims the chip is missing");
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
        out
    }

    /// Run by the macOS helper workflow: this test binary was built with the
    /// pin (TUNLION_TOUCHID_HELPER) and the helper was copied beside it. One
    /// changed byte is refused before the helper runs, and the caller's line
    /// stays prose.
    #[cfg(touchid_ci)]
    #[test]
    fn a_changed_helper_is_refused_before_it_runs() {
        let helper = std::env::current_exe().unwrap().parent().unwrap().join("tunlion-touchid");
        let original = std::fs::read(&helper).unwrap();
        check_helper(&helper).expect("the helper beside this test binary is the pinned one");

        let covered = crate::touchid_digest::covered_bytes(&original).unwrap().len();
        let mut changed = original.clone();
        changed[covered / 2] ^= 1;
        std::fs::write(&helper, &changed).unwrap();
        let refused = check_helper(&helper);
        std::fs::write(&helper, &original).expect("restore the helper");

        let why = refused.unwrap_err();
        let line = crate::owner_proof::touchid_failure_line(&anyhow::anyhow!("{why}"));
        crate::ui::say(&line);
        assert_eq!(why, "the Touch ID helper is not the one this build was made with");
        assert!(line.starts_with("  Touch ID did not sign: "), "{line}");
        assert!(line.ends_with(". Use another owner credential."), "{line}");
        assert!(!line.contains('`'), "the line offers no command: {line}");
    }
}
