//! This phone's security chip as an owner key (Android Keystore, or any
//! platform key a caller drives through [`OwnerSigner`]).
//!
//! The key is a P-256 key the caller keeps in hardware. It signs the same
//! WebAuthn-shaped assertion the Mac's Touch ID key signs (cli/src/touchid.rs):
//! authenticatorData is the RP ID hash of `tunlion.autumated.com`, the flags
//! UP and UV, and a zero counter; clientDataJSON is a `webauthn.get` for the
//! object's challenge from `https://tunlion.autumated.com`; the signature is
//! ES256 over `authenticatorData || SHA-256(clientDataJSON)`. So nothing in the
//! object format or any verifier changes: every device checks it with the one
//! owner verifier, which now asks for UV as well.
//!
//! It is recorded as `CredAdd { kind: Passkey, held_on: Some(this device) }`
//! (rank 2, the chip rank), one owner key per device. Adding it needs the same
//! approval `tunlion owner add-passkey` needs for a key held elsewhere: the
//! recovery phrase signs the addition (KEYDECL: the phrase's declaration
//! decides). The key also signs its own declaration, the first use of the
//! key: one biometric that proves the hardware signs what every verifier
//! accepts before anything is recorded.
//!
//! Honest about the bytes, as on the Mac: no browser ran, and the flags are
//! set by this code. The guarantee is the platform key's access policy fixed
//! at creation (a strong biometric on every use, not exportable), which the
//! caller checks once by hardware attestation before it offers the key here.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use filament_peerloop::access_store::{
    bridge_store, cred_id, device_id, effective_now, now_utc_secs, PersistentAccessStore,
};
use sha2::{Digest, Sha256};
use tunlion_access::Engine;
use tunlion_objects::{Alg, CredKind, Credential, DeviceKey, Kind, Object, PublicKey, Signed, Store};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{self, Assertion, RelyingParty, TUNLION_RP_ID};
use tunlion_owner_proof::OwnerVerifier;
use zeroize::Zeroizing;

use crate::CoreError;

/// The row's label in every device's owner list.
pub const PHONE_CHIP_LABEL: &str = "Phone security chip";

/// The chip key's SEC1 compressed public key, 66 hex characters, in the
/// access directory. Public; it says which platform key this core uses.
pub const PUBLIC_FILE: &str = "phone-chip-key.pub";

/// user present | user verified: the platform asked for a strong biometric
/// before it signed (the key cannot sign otherwise).
const FLAGS_UP_UV: u8 = 0x05;

/// What the person is shown in the system's biometric prompt.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerPrompt {
    /// The prompt's title: the action, as one sentence.
    pub title: String,
    /// One more line: who, what, where or until. May be empty.
    pub detail: String,
}

/// Why the platform key signed nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum OwnerSignError {
    /// The person cancelled the prompt, or the prompt was dismissed.
    #[error("cancelled")]
    Cancelled,
    /// The key could not sign: no biometric enrolled, the key was
    /// invalidated by a new enrolment, a hardware error.
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for OwnerSignError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        OwnerSignError::Failed { reason: e.reason }
    }
}

/// The platform half of the chip key, implemented by the app: show `prompt`
/// in the system's strong-biometric prompt and, on success, sign `message`
/// with the hardware key (ECDSA P-256 with SHA-256), returning the ASN.1 DER
/// signature. Called on the thread that called into the core; the
/// implementation may block it until the person answers.
#[uniffi::export(with_foreign)]
pub trait OwnerSigner: Send + Sync {
    fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, OwnerSignError>;
}

/// Where this phone stands as an owner key holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerKeyState {
    /// This phone is not one of the owner's devices with a mesh it can read
    /// (no rooted access store, or no device key yet). Nothing can be added.
    NoMesh,
    /// One of the owner's devices with no owner key held on it.
    NotSetUp,
    /// The chip key is a live owner key held on this phone.
    Ready,
    /// Another owner key is already held on this phone (one per device).
    OtherKeyHere,
    /// The chip key was added but does not count now: removed, or this
    /// phone was cut off.
    NotCounting,
}

/// The chip key's standing, for the Settings row.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerKeyStatus {
    pub state: OwnerKeyState,
    /// The chip key's public key (66 hex), when one is recorded here.
    pub public_key: Option<String>,
}

/// What an enrolment recorded.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerKeyReceipt {
    /// The phrase-signed addition's hash, as `tunlion owner list` names it.
    pub object_hash: String,
    pub public_key: String,
    pub label: String,
}

pub(crate) fn public_path(dir: &Path) -> PathBuf {
    dir.join("access").join(PUBLIC_FILE)
}

fn stored_public_key(dir: &Path) -> Option<[u8; 33]> {
    let raw = std::fs::read_to_string(public_path(dir)).ok()?;
    let bytes: [u8; 33] = hex::decode(raw.trim()).ok()?.try_into().ok()?;
    webauthn::public_key(&bytes).ok()?;
    Some(bytes)
}

fn self_device(dir: &Path) -> Option<DeviceKey> {
    crate::host::existing_device_key(&dir.join("overlay.ed25519")).and_then(|k| k.public_key_bytes().ok())
}

/// The verifier the chip key's assertions must pass here before anything is
/// recorded: the built-in relying party, UV required (the strictest a fleet
/// verifier asks for).
pub(crate) fn chip_verifier() -> OwnerVerifier {
    OwnerVerifier::requiring_verification(RelyingParty::tunlion())
}

/// authenticatorData: the RP ID hash, UP and UV, and a zero counter (a
/// device-bound key cannot have been cloned). The Mac's exact bytes.
pub(crate) fn authenticator_data() -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(TUNLION_RP_ID.as_bytes()));
    out.push(FLAGS_UP_UV);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// clientDataJSON for the challenge of `signing_bytes`. The Mac's exact bytes.
pub(crate) fn client_data_json(signing_bytes: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(tunlion_owner_proof::challenge(signing_bytes)),
        "origin": format!("https://{TUNLION_RP_ID}"),
        "crossOrigin": false,
    }))
    .expect("a fixed JSON object serializes")
}

fn sign_error(e: OwnerSignError) -> CoreError {
    match e {
        OwnerSignError::Cancelled => CoreError::Cancelled,
        OwnerSignError::Failed { reason } => CoreError::Refused(format!("this phone's security chip did not sign: {reason}")),
    }
}

/// `object` signed by the chip key `public` through `signer`, verified with
/// the fleet's verifier before it is returned: nothing weaker than what every
/// device accepts can leave here.
pub(crate) fn chip_sign(
    public: &[u8; 33],
    object: Object,
    signer: &dyn OwnerSigner,
    prompt: OwnerPrompt,
) -> Result<Signed, CoreError> {
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    let signing_bytes = Signed::sign(object.clone(), key.clone(), |_| Vec::new()).signing_bytes();
    let authenticator_data = authenticator_data();
    let client_data_json = client_data_json(&signing_bytes);
    let mut message = authenticator_data.clone();
    message.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature = signer.sign(message, prompt).map_err(sign_error)?;
    if signature.is_empty() {
        return Err(CoreError::Refused("this phone's security chip returned no signature; nothing was signed".into()));
    }
    let encoded = Assertion { authenticator_data, client_data_json, signature }
        .encode()
        .map_err(|e| CoreError::Refused(format!("the chip's assertion does not encode: {e}")))?;
    let signed = Signed { object, signer: key, sig: encoded };
    signed
        .verify_signature(&chip_verifier())
        .map_err(|_| CoreError::Refused("the chip's signature did not verify; nothing was signed".into()))?;
    Ok(signed)
}

/// The live owner credentials held on `me`, by key. Pure over the store.
fn keys_held_on(store: &Store, me: &DeviceKey, ps: &PersistentAccessStore) -> Vec<PublicKey> {
    let clock = now_utc_secs();
    let now = effective_now(clock, store, Some(me), ps.local_state());
    let b = bridge_store(store, Some(me), ps.local_state(), Default::default(), Default::default(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let me_id = device_id(me);
    let mut out: Vec<PublicKey> = Vec::new();
    for (_, s) in store.iter() {
        if let Object::Genesis { cred } | Object::CredAdd { cred } = &s.object {
            if out.contains(&cred.key) {
                continue;
            }
            let (live, declared) = engine.credential(&cred_id(&cred.key));
            if live && declared.is_some_and(|(_, holder)| holder.as_deref() == Some(me_id.as_str())) {
                out.push(cred.key.clone());
            }
        }
    }
    out
}

/// The recovery phrase's key: the genesis credential.
fn phrase_key(store: &Store) -> Option<PublicKey> {
    store.iter().find_map(|(_, s)| match &s.object {
        Object::Genesis { cred } if cred.kind == CredKind::Phrase => Some(cred.key.clone()),
        _ => None,
    })
}

fn open_rooted(dir: &Path) -> Option<PersistentAccessStore> {
    if !PersistentAccessStore::has_files(dir) {
        return None;
    }
    let ps = PersistentAccessStore::open(dir).ok()?;
    let rooted = ps.store().of_kind(Kind::Genesis).next().is_some();
    rooted.then_some(ps)
}

/// Where the chip key stands here. Read only.
pub(crate) fn status(dir: &Path) -> Result<OwnerKeyStatus, CoreError> {
    let public = stored_public_key(dir);
    let public_hex = public.map(hex::encode);
    let (Some(me), Some(ps)) = (self_device(dir), open_rooted(dir)) else {
        return Ok(OwnerKeyStatus { state: OwnerKeyState::NoMesh, public_key: public_hex });
    };
    let held = keys_held_on(ps.store(), &me, &ps);
    let state = match public {
        Some(p) if held.iter().any(|k| k.alg == Alg::P256 && k.key == p) => OwnerKeyState::Ready,
        _ if !held.is_empty() => OwnerKeyState::OtherKeyHere,
        Some(p) if declared_here(ps.store(), &p, &me) => OwnerKeyState::NotCounting,
        _ => OwnerKeyState::NotSetUp,
    };
    Ok(OwnerKeyStatus { state, public_key: public_hex })
}

fn declared_here(store: &Store, public: &[u8; 33], me: &DeviceKey) -> bool {
    store.iter().any(|(_, s)| {
        matches!(&s.object, Object::CredAdd { cred }
            if cred.key.alg == Alg::P256 && cred.key.key == public.as_slice() && cred.held_on.as_ref() == Some(me))
    })
}

/// The chip key's public key, when it is a live owner key held here: what
/// signs an owner action started on this phone.
pub(crate) fn ready_key(dir: &Path) -> Result<[u8; 33], CoreError> {
    match (status(dir)?.state, stored_public_key(dir)) {
        (OwnerKeyState::Ready, Some(p)) => Ok(p),
        _ => Err(CoreError::Refused("this phone holds no owner key that counts now".into())),
    }
}

/// Add the chip key `public` (SEC1 compressed) as this phone's owner key, with
/// the recovery phrase approving the addition as `owner add-passkey` does.
///
/// Order: the phrase is checked against this mesh's genesis first (a typo
/// costs no touch); then the chip signs its own declaration through `signer`
/// (the one biometric); then both are recorded, the phrase's first, and the
/// public key file is written last. Nothing is recorded unless all of that
/// succeeded. Refused when another owner key is held here (one per device).
pub(crate) fn enrol(
    dir: &Path,
    public: &[u8],
    words: &str,
    signer: &dyn OwnerSigner,
) -> Result<OwnerKeyReceipt, CoreError> {
    let public: [u8; 33] = public
        .try_into()
        .map_err(|_| CoreError::Usage("the chip key must be a 33-byte compressed P-256 public key".into()))?;
    if public[0] != 0x02 && public[0] != 0x03 || webauthn::public_key(&public).is_err() {
        return Err(CoreError::Usage("the chip key is not a valid compressed P-256 public key".into()));
    }
    let me = self_device(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let mut ps = open_rooted(dir)
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet, so it cannot hold an owner key".into()))?;
    let held = keys_held_on(ps.store(), &me, &ps);
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    if held.contains(&key) {
        return Err(CoreError::AlreadyExists);
    }
    if !held.is_empty() {
        return Err(CoreError::Refused("this phone already holds an owner key; one owner key per device".into()));
    }

    let words = Zeroizing::new(words.to_string());
    let phrase = RecoveryPhrase::parse(&words).map_err(|_| CoreError::PhraseMismatch)?;
    let phrase_signer = phrase.signing_key();
    if phrase_key(ps.store()).as_ref() != Some(&phrase_signer.public_key()) {
        return Err(CoreError::PhraseMismatch);
    }

    let object = Object::CredAdd {
        cred: Credential { kind: CredKind::Passkey, key: key.clone(), label: PHONE_CHIP_LABEL.to_string(), held_on: Some(me) },
    };
    let own = chip_sign(
        &public,
        object.clone(),
        signer,
        OwnerPrompt {
            title: "Set up this phone's owner key".into(),
            detail: "Your fingerprint unlocks it. It never leaves this phone.".into(),
        },
    )?;
    let approved = Signed::sign(object, phrase_signer.public_key(), |m| phrase_signer.sign(m).to_vec());
    drop(phrase);

    ps.insert_signed(&approved).map_err(|e| CoreError::Refused(format!("the addition was not recorded: {e}")))?;
    // The phrase's declaration decides; the key's own agrees with it. A
    // refusal here leaves the key counting, so it is not an error.
    let _ = ps.insert_signed(&own);
    let path = public_path(dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| CoreError::Io(e.to_string()))?;
    }
    std::fs::write(&path, format!("{}\n", hex::encode(public))).map_err(|e| CoreError::Io(e.to_string()))?;
    Ok(OwnerKeyReceipt {
        object_hash: filament_peerloop::access_store::hash_id(&approved.hash()),
        public_key: hex::encode(public),
        label: PHONE_CHIP_LABEL.to_string(),
    })
}

/// Sign `object`, an owner action started on this phone, with the chip key
/// held here. The prompt shows the action's sentence. Refused, before any
/// prompt, when the chip key does not count now.
// The request card's answer (M2, #1075) and other owner actions started on
// this phone sign through this.
#[allow(dead_code)]
pub(crate) fn sign_owner_action(
    dir: &Path,
    object: Object,
    signer: &dyn OwnerSigner,
    prompt: OwnerPrompt,
) -> Result<Signed, CoreError> {
    let public = ready_key(dir)?;
    chip_sign(&public, object, signer, prompt)
}

pub(crate) type SharedSigner = Arc<dyn OwnerSigner>;

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use std::sync::Mutex;

    /// A software P-256 key standing in for the Keystore key.
    struct SoftChip {
        key: SigningKey,
        prompts: Mutex<Vec<OwnerPrompt>>,
        answer: Mutex<Option<OwnerSignError>>,
    }

    impl SoftChip {
        fn new(seed: u8) -> SoftChip {
            SoftChip {
                key: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
                prompts: Mutex::new(Vec::new()),
                answer: Mutex::new(None),
            }
        }
        fn public(&self) -> [u8; 33] {
            self.key.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
        }
    }

    impl OwnerSigner for SoftChip {
        fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, OwnerSignError> {
            self.prompts.lock().unwrap().push(prompt);
            if let Some(e) = self.answer.lock().unwrap().take() {
                return Err(e);
            }
            let sig: Signature = self.key.sign(&message);
            Ok(sig.to_der().as_bytes().to_vec())
        }
    }

    /// A phone joined to a mesh rooted at `phrase`, enrolled by it.
    fn joined_phone(phrase: &RecoveryPhrase) -> (tempfile::TempDir, DeviceKey) {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join("overlay.ed25519"));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        for o in [
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: me, until: None },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        (dir, me)
    }

    fn words(p: &RecoveryPhrase) -> String {
        p.words().join(" ")
    }

    #[test]
    fn the_assertion_is_the_macs_shape_and_passes_the_fleet_verifier() {
        let chip = SoftChip::new(7);
        let object = Object::Mesh { window: 60, until: None };
        let prompt = OwnerPrompt { title: "t".into(), detail: "d".into() };
        let signed = chip_sign(&chip.public(), object, &chip, prompt.clone()).unwrap();
        // Accepted by the presence verifier the store uses today and by the
        // UV-requiring one (#1084).
        signed.verify_signature(&OwnerVerifier::tunlion()).unwrap();
        signed.verify_signature(&chip_verifier()).unwrap();
        let a = Assertion::decode(&signed.sig).unwrap();
        assert_eq!(a.authenticator_data, authenticator_data());
        assert_eq!(a.authenticator_data[32], 0x05, "UP and UV, nothing else");
        let cd: serde_json::Value = serde_json::from_slice(&a.client_data_json).unwrap();
        assert_eq!(cd["type"], "webauthn.get");
        assert_eq!(cd["origin"], format!("https://{TUNLION_RP_ID}"));
        assert_eq!(cd["crossOrigin"], false);
        assert_eq!(chip.prompts.lock().unwrap().as_slice(), &[prompt]);
    }

    #[test]
    fn a_cancel_or_a_bad_signature_signs_nothing() {
        let chip = SoftChip::new(7);
        let prompt = OwnerPrompt { title: "t".into(), detail: String::new() };
        *chip.answer.lock().unwrap() = Some(OwnerSignError::Cancelled);
        let r = chip_sign(&chip.public(), Object::Mesh { window: 60, until: None }, &chip, prompt.clone());
        assert_eq!(r.unwrap_err(), CoreError::Cancelled);
        // Another key's signature does not verify for this public key.
        let other = SoftChip::new(9);
        let r = chip_sign(&other.public(), Object::Mesh { window: 60, until: None }, &chip, prompt);
        assert!(matches!(r.unwrap_err(), CoreError::Refused(_)));
    }

    #[test]
    fn enrol_with_the_phrase_makes_a_chip_rank_key_held_on_this_phone() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);

        let receipt = enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        assert_eq!(receipt.label, PHONE_CHIP_LABEL);
        assert_eq!(chip.prompts.lock().unwrap().len(), 1, "one biometric");
        let st = status(dir.path()).unwrap();
        assert_eq!(st.state, OwnerKeyState::Ready);
        assert_eq!(st.public_key.as_deref(), Some(hex::encode(chip.public()).as_str()));

        // Recorded as a passkey (rank 2) held on this phone, signed by the phrase.
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        let adds: Vec<_> = ps
            .store()
            .iter()
            .filter_map(|(_, s)| match &s.object {
                Object::CredAdd { cred } if cred.key.key == chip.public() => Some((s.signer.clone(), cred.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(adds.len(), 2, "the phrase's addition and the key's own declaration");
        for (_, cred) in &adds {
            assert_eq!(cred.kind, CredKind::Passkey);
            assert_eq!(cred.kind.rank(), 2);
            assert_eq!(cred.held_on, Some(me));
            assert_eq!(cred.label, PHONE_CHIP_LABEL);
        }
        assert!(adds.iter().any(|(s, _)| *s == phrase.signing_key().public_key()));

        // An owner action started here signs with it, showing its sentence.
        let prompt = OwnerPrompt { title: "Do the thing".into(), detail: String::new() };
        let signed = sign_owner_action(dir.path(), Object::Mesh { window: 60, until: None }, &chip, prompt).unwrap();
        assert_eq!(signed.signer.key, chip.public().to_vec());
    }

    #[test]
    fn wrong_words_cost_no_touch_and_record_nothing() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, _) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        let other = RecoveryPhrase::generate().unwrap();
        assert_eq!(enrol(dir.path(), &chip.public(), &words(&other), &chip).unwrap_err(), CoreError::PhraseMismatch);
        assert_eq!(enrol(dir.path(), &chip.public(), "not twelve words", &chip).unwrap_err(), CoreError::PhraseMismatch);
        assert!(chip.prompts.lock().unwrap().is_empty());
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        assert!(!public_path(dir.path()).exists());
    }

    #[test]
    fn a_cancelled_fingerprint_records_nothing() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, _) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        *chip.answer.lock().unwrap() = Some(OwnerSignError::Cancelled);
        assert_eq!(enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap_err(), CoreError::Cancelled);
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert_eq!(ps.store().of_kind(Kind::CredAdd).count(), 0);
    }

    #[test]
    fn one_owner_key_per_device() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, _) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        assert_eq!(enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap_err(), CoreError::AlreadyExists);
        let second = SoftChip::new(8);
        assert!(matches!(
            enrol(dir.path(), &second.public(), &words(&phrase), &second).unwrap_err(),
            CoreError::Refused(_)
        ));
        assert!(second.prompts.lock().unwrap().is_empty(), "refused before any prompt");
    }

    #[test]
    fn a_phone_outside_a_mesh_cannot_set_one_up() {
        let dir = tempfile::tempdir().unwrap();
        let _ = filament_peerloop::recv::store::OverlayKey::new(dir.path().join("overlay.ed25519")).public_key_bytes();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NoMesh);
        let chip = SoftChip::new(7);
        let phrase = RecoveryPhrase::generate().unwrap();
        assert!(matches!(enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap_err(), CoreError::Refused(_)));
        assert!(sign_owner_action(
            dir.path(),
            Object::Mesh { window: 60, until: None },
            &chip,
            OwnerPrompt { title: "t".into(), detail: String::new() }
        )
        .is_err());
        assert!(chip.prompts.lock().unwrap().is_empty());
    }
}
