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
    /// The line under the title (an owner ask's "asked by ..."). May be empty.
    pub subtitle: String,
}

/// Why the platform key signed nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum OwnerSignError {
    /// The person cancelled the prompt, or the prompt was dismissed.
    #[error("cancelled")]
    Cancelled,
    /// The key could not sign this time: a hardware or platform error that
    /// may pass. Nothing about the key itself is known to have changed.
    #[error("{reason}")]
    Failed { reason: String },
    /// The key can never sign again: the platform invalidated it (a new
    /// biometric was enrolled, or the lock screen was removed). Android:
    /// `KeyPermanentlyInvalidatedException`.
    #[error("the key was invalidated")]
    KeyInvalidated,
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
    OwnerVerifier::new(RelyingParty::tunlion())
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
        OwnerSignError::KeyInvalidated => {
            CoreError::Refused("this phone's security chip key was invalidated; set it up again".into())
        }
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
    let encoded = chip_assert(public, &signing_bytes, signer, prompt)?;
    let signed = Signed { object, signer: key, sig: encoded };
    signed
        .verify_signature(&chip_verifier())
        .map_err(|_| CoreError::Refused("the chip's signature did not verify; nothing was signed".into()))?;
    Ok(signed)
}

/// The chip key's encoded assertion over `signing_bytes` (an object's signed
/// bytes, or the lockdown-off message), through `signer`, verified with the
/// fleet's verifier before it is returned.
pub(crate) fn chip_assert(
    public: &[u8; 33],
    signing_bytes: &[u8],
    signer: &dyn OwnerSigner,
    prompt: OwnerPrompt,
) -> Result<Vec<u8>, CoreError> {
    use tunlion_objects::Verifier as _;
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    let authenticator_data = authenticator_data();
    let client_data_json = client_data_json(signing_bytes);
    let mut message = authenticator_data.clone();
    message.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature = signer.sign(message, prompt).map_err(sign_error)?;
    if signature.is_empty() {
        return Err(CoreError::Refused("this phone's security chip returned no signature; nothing was signed".into()));
    }
    let encoded = Assertion { authenticator_data, client_data_json, signature }
        .encode()
        .map_err(|e| CoreError::Refused(format!("the chip's assertion does not encode: {e}")))?;
    if !chip_verifier().verify(&key, signing_bytes, &encoded) {
        return Err(CoreError::Refused("the chip's signature did not verify; nothing was signed".into()));
    }
    Ok(encoded)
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
            subtitle: String::new(),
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

/// The sentence the person confirms for `object`, built here from the object
/// itself, never passed in by a caller: the prompt shows exactly what is
/// signed. `label` names a device for a person (its name and short key).
/// `None`: the core does not sign this kind from the phone.
pub(crate) fn prompt_for(object: &Object, label: &dyn Fn(&DeviceKey) -> Option<String>) -> Option<OwnerPrompt> {
    match object {
        Object::Enrol { device, until: None } => Some(OwnerPrompt {
            title: format!("Add {} as one of your devices", label(device)?),
            detail: String::new(),
            subtitle: String::new(),
        }),
        _ => None,
    }
}

/// Sign `object`, an owner action started on this phone, with the chip key
/// held here. The prompt is derived from the object ([`prompt_for`]); a kind
/// with no sentence is refused. Refused, before any prompt, when the chip key
/// does not count now.
pub(crate) fn sign_owner_action(
    dir: &Path,
    object: Object,
    signer: &dyn OwnerSigner,
    label: &dyn Fn(&DeviceKey) -> Option<String>,
) -> Result<Signed, CoreError> {
    let public = ready_key(dir)?;
    let prompt = prompt_for(&object, label)
        .ok_or_else(|| CoreError::Refused("this phone does not sign that kind of owner action".into()))?;
    chip_sign(&public, object, signer, prompt)
}

/// What an `Enrol` signed here recorded.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrolReceipt {
    /// The name the prompt showed.
    pub name: String,
    pub object_hash: String,
}

fn short(key: &DeviceKey) -> String {
    device_id(key)[..8].to_string()
}

/// How the prompt names `key`: this phone's record name for it, cleaned, and
/// its short key; "a device" when no record names it. From the core's own
/// records, never from the caller.
fn device_label(dir: &Path, key: &DeviceKey) -> String {
    let named = filament_peerloop::recv::store::DeviceStore::open(dir)
        .devices_snapshot()
        .ok()
        .and_then(|records| {
            records.iter().find_map(|r| {
                let cert = filament_id::DeviceCert::from_json(&r["deviceCert"])?;
                (cert.device_pub == *key).then(|| r["name"].as_str().map(filament_peerloop::own_enrol::claimed_name))?
            })
        });
    format!("{} ({})", named.unwrap_or_else(|| "a device".into()), short(key))
}

/// The signing engine for "add this device as one of your devices": the chip
/// key signs `Enrol { device }` after the prompt the core builds from that
/// object, and it is recorded here for gossip to carry. What asks for it (the
/// requests engine's card, #1075) is the caller; nothing here discovers
/// devices. Refused, before any prompt, when the chip key does not count, the
/// mesh is not rooted here, the device is this phone, or the mesh already
/// holds an `Enrol`, a freeze or a removal naming it.
pub(crate) fn enrol_device(dir: &Path, key: &DeviceKey, signer: &dyn OwnerSigner) -> Result<EnrolReceipt, CoreError> {
    enrol_device_checked(dir, key, signer, &|_| Ok(()))
}

/// [`enrol_device`], with `still_valid` run on the store read again after
/// the chip prompt returned and before the signed `Enrol` is recorded: the
/// person may take a while at the sensor. An error from it records nothing.
pub(crate) fn enrol_device_checked(
    dir: &Path,
    key: &DeviceKey,
    signer: &dyn OwnerSigner,
    still_valid: &dyn Fn(&PersistentAccessStore) -> Result<(), CoreError>,
) -> Result<EnrolReceipt, CoreError> {
    let me = self_device(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let mut ps = open_rooted(dir)
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    if *key == me {
        return Err(CoreError::Usage("this phone cannot add itself".into()));
    }
    let named = ps.store().iter().any(|(_, s)| {
        matches!(&s.object, Object::Enrol { device, .. } | Object::Freeze { device } | Object::Remove { device } if device == key)
    });
    if named {
        return Err(CoreError::Refused("that device is already added, frozen or removed in your mesh".into()));
    }
    let shown = device_label(dir, key);
    let label = |d: &DeviceKey| (d == key).then(|| shown.clone());
    let signed = sign_owner_action(dir, Object::Enrol { device: *key, until: None }, signer, &label)?;
    ps.reload_incremental().map_err(|e| CoreError::Engine(e.to_string()))?;
    still_valid(&ps)?;
    ps.insert_signed(&signed).map_err(|e| CoreError::Refused(format!("the addition was not recorded: {e}")))?;
    Ok(EnrolReceipt { name: shown, object_hash: filament_peerloop::access_store::hash_id(&signed.hash()) })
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
        let prompt = OwnerPrompt { title: "t".into(), detail: "d".into(), subtitle: String::new() };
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
        let prompt = OwnerPrompt { title: "t".into(), detail: String::new(), subtitle: String::new() };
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

        // An owner action started here signs with it; the sentence comes
        // from the object, and a kind with no sentence is refused unprompted.
        let other: DeviceKey = [9; 32];
        let label = |d: &DeviceKey| (*d == other).then(|| "laptop (09090909)".to_string());
        let signed = sign_owner_action(dir.path(), Object::Enrol { device: other, until: None }, &chip, &label).unwrap();
        assert_eq!(signed.signer.key, chip.public().to_vec());
        assert_eq!(chip.prompts.lock().unwrap().last().unwrap().title, "Add laptop (09090909) as one of your devices");
        let n = chip.prompts.lock().unwrap().len();
        assert!(sign_owner_action(dir.path(), Object::Mesh { window: 60, until: None }, &chip, &label).is_err());
        assert!(sign_owner_action(dir.path(), Object::Enrol { device: [8; 32], until: None }, &chip, &label).is_err());
        assert_eq!(chip.prompts.lock().unwrap().len(), n, "refused before any prompt");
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
        assert!(sign_owner_action(dir.path(), Object::Enrol { device: [9; 32], until: None }, &chip, &|_| Some("x".into()))
            .is_err());
        assert!(chip.prompts.lock().unwrap().is_empty());
    }

    /// Join key, my device (B), on the owner's phone: a key-joined device's
    /// ask shows as a card; a wrong number or a decline signs nothing and
    /// leaves it temporary; the right number and one touch sign exactly its
    /// `Enrol`. The key alone, and the ask, never made it an own device.
    #[test]
    fn a_join_ask_becomes_an_own_device_only_by_the_phones_approval() {
        use crate::join_mine::{answer, asks, JoinAskResult};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(9);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let sk = phrase.signing_key();
        let by_owner = |o: Object| Signed::sign(o, sk.public_key(), |m| sk.sign(m).to_vec());
        let phone_kp = filament_peerloop::recv::store::OverlayKey::new(dir.path().join("overlay.ed25519")).keypair().unwrap();
        let rng = ring::rand::SystemRandom::new();
        let ed = || Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let by_ed = |kp: &Ed25519KeyPair, o: Object| {
            let pk: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
            Signed::sign(o, PublicKey::ed25519(pk), |m| kp.sign(m).as_ref().to_vec())
        };
        let ak = ed();
        let ak_pub: [u8; 32] = ak.public_key().as_ref().try_into().unwrap();
        let key_id = [0x44; 8];
        let now = filament_id::now_secs();
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.insert_signed(&by_owner(Object::AuthKey {
            key_id, public: ak_pub, uses: None, expires: now + 86_400, ephemeral: false, groups: vec!["lab".into()],
        }))
        .unwrap();
        // Three devices join with the key, each recorded by this phone, and ask.
        let mut joiners = Vec::new();
        for n in 1..=3u64 {
            let kp = ed();
            let dev: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
            let proof: [u8; 64] = ak.sign(&tunlion_objects::redeem_bytes(&key_id, &dev, n, now - 10)).as_ref().try_into().unwrap();
            ps.insert_signed(&by_ed(&phone_kp, Object::Redeem { key_id, device: dev, nonce: n, at: now - 10, proof })).unwrap();
            let ask = filament_peerloop::join_mine::sign_ask(dev, now - 5, &|m| kp.sign(m).as_ref().to_vec()).unwrap();
            ps.insert_signed(&ask).unwrap();
            joiners.push((dev, ask.hash()));
        }
        drop(ps);
        let enrolled = |d: &DeviceKey| {
            let ps = PersistentAccessStore::open(dir.path()).unwrap();
            filament_peerloop::access_store::is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), d, filament_id::now_secs())
        };
        assert!(!enrolled(&joiners[0].0) && !enrolled(&joiners[1].0), "a key and an ask alone: temporary");
        let cards = asks(dir.path()).unwrap();
        assert_eq!(cards.len(), 3);
        let card = cards.iter().find(|c| c.ask_id == hex::encode(joiners[0].1)).unwrap();
        assert_eq!(card.title, "Make a device one of your devices");
        assert!(card.detail[0].contains(&hex::encode(joiners[0].0)[..8]) && card.detail[0].contains("join key for lab"), "{:?}", card.detail);
        assert_eq!(card.choices.len(), 3);
        let right = tunlion_access::owner_ask::number(&joiners[0].1);
        assert!(card.choices.contains(&right));
        let wrong = *card.choices.iter().find(|c| **c != right).unwrap();

        // A wrong number: declined, no prompt, nothing signed; it stays temporary.
        let prompts = chip.prompts.lock().unwrap().len();
        let a = answer(dir.path(), &card.ask_id, wrong, true, &chip).unwrap();
        assert_eq!(a.result, JoinAskResult::WrongNumber, "{}", a.line);
        assert_eq!(chip.prompts.lock().unwrap().len(), prompts, "no prompt for a wrong number");
        assert!(!enrolled(&joiners[0].0));
        let again = answer(dir.path(), &card.ask_id, right, true, &chip).unwrap();
        assert_eq!(again.result, JoinAskResult::Gone, "a declined ask is closed for good");
        assert!(!enrolled(&joiners[0].0));

        // The right number and one touch: exactly that device's Enrol.
        let id2 = hex::encode(joiners[1].1);
        let a = answer(dir.path(), &id2, tunlion_access::owner_ask::number(&joiners[1].1), true, &chip).unwrap();
        assert_eq!(a.result, JoinAskResult::Approved, "{}", a.line);
        assert_eq!(chip.prompts.lock().unwrap().len(), prompts + 1, "one touch");
        assert!(chip.prompts.lock().unwrap().last().unwrap().title.starts_with("Add a device ("));
        assert!(enrolled(&joiners[1].0));
        assert!(!enrolled(&joiners[0].0), "the declined one stays temporary");

        // A decline that lands while the fingerprint prompt is up (another
        // owner device answered): the signature is dropped, nothing recorded.
        struct DeclinesMidPrompt<'a> {
            chip: &'a SoftChip,
            dir: &'a std::path::Path,
            ask: tunlion_objects::Hash,
        }
        impl OwnerSigner for DeclinesMidPrompt<'_> {
            fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, OwnerSignError> {
                filament_peerloop::join_mine::decline(self.dir, &self.ask, filament_id::now_secs()).unwrap();
                self.chip.sign(message, prompt)
            }
        }
        let late = DeclinesMidPrompt { chip: &chip, dir: dir.path(), ask: joiners[2].1 };
        let r = answer(dir.path(), &hex::encode(joiners[2].1), tunlion_access::owner_ask::number(&joiners[2].1), true, &late);
        assert!(matches!(r, Err(CoreError::Refused(_))), "{r:?}");
        assert!(!enrolled(&joiners[2].0), "a signature made after a decline is never recorded");
        assert!(asks(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn enrol_device_signs_one_enrol_with_the_cores_sentence() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        let laptop: DeviceKey = [2; 32];
        // Before the chip key counts: refused, no prompt.
        assert!(enrol_device(dir.path(), &laptop, &chip).is_err());
        assert!(chip.prompts.lock().unwrap().is_empty());
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();

        // The name comes from this phone's own record for the key.
        let owner = filament_id::UserKey::from_seed(&[1; 32]).unwrap();
        let cert = filament_id::DeviceCert::certify(&owner, laptop, filament_id::now_secs(), 86_400).unwrap();
        std::fs::write(
            dir.path().join("devices.json"),
            serde_json::json!([{"name": "laptop\u{202E}", "deviceCert": cert.to_json()}]).to_string(),
        )
        .unwrap();
        let before = chip.prompts.lock().unwrap().len();
        let r = enrol_device(dir.path(), &laptop, &chip).unwrap();
        assert_eq!(r.name, "laptop (02020202)", "cleaned of format characters");
        let prompts = chip.prompts.lock().unwrap();
        assert_eq!(prompts.len(), before + 1, "one touch");
        assert_eq!(prompts.last().unwrap().title, "Add laptop (02020202) as one of your devices");
        drop(prompts);
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        let now = filament_id::now_secs();
        assert!(filament_peerloop::access_store::is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), &laptop, now));

        // Again, itself, or a cancel: nothing more is signed or recorded.
        let n = chip.prompts.lock().unwrap().len();
        assert!(enrol_device(dir.path(), &laptop, &chip).is_err());
        assert!(enrol_device(dir.path(), &me, &chip).is_err());
        assert_eq!(chip.prompts.lock().unwrap().len(), n, "refused before any prompt");
        let nas: DeviceKey = [3; 32];
        *chip.answer.lock().unwrap() = Some(OwnerSignError::Cancelled);
        assert_eq!(enrol_device(dir.path(), &nas, &chip).unwrap_err(), CoreError::Cancelled);
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(!ps.store().iter().any(|(_, s)| matches!(&s.object, Object::Enrol { device, .. } if *device == nas)));
        // An unknown key is named by its key alone.
        assert_eq!(device_label(dir.path(), &nas), "a device (03030303)");
    }
}
