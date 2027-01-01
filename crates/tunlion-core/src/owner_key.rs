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
//! approval `tunlion owner add --passkey` needs for a key held elsewhere: the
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
use filament_peerloop::access_store::{device_id, PersistentAccessStore};
use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, CredKind, Credential, DeviceKey, GrantVerb, Grantee, Kind, Object, PublicKey, Signed, Store, Target};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{self, Assertion, RelyingParty, TUNLION_RP_ID};
use tunlion_owner_proof::OwnerVerifier;
use zeroize::Zeroizing;

use filament_peerloop::owner_authority::{
    is_proven_absent, load_owner_device_signer, owner_authority, owner_pub, root_fingerprint, OwnerAuthority,
};
#[cfg(test)]
use filament_peerloop::owner_authority::passkey_files_match;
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

pub(crate) fn self_device_key(dir: &Path) -> Option<DeviceKey> {
    self_device(dir)
}

pub(crate) fn open_rooted_store(dir: &Path) -> Result<Option<PersistentAccessStore>, CoreError> {
    open_rooted(dir)
}

fn self_device(dir: &Path) -> Option<DeviceKey> {
    crate::host::existing_device_key(filament_peerloop::recv::store::OverlayKey::in_dir(dir).path())
        .and_then(|k| k.public_key_bytes().ok())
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

/// A test signs as any chip key, not only the one that counts here.
#[cfg(test)]
pub(crate) fn chip_sign_as(public: &[u8; 33], object: Object, signer: &dyn OwnerSigner, prompt: OwnerPrompt) -> Result<Signed, CoreError> {
    chip_sign(public, object, signer, prompt)
}

/// `object` signed by the chip key `public` through `signer`, verified with
/// the fleet's verifier before it is returned: nothing weaker than what every
/// device accepts can leave here.
fn chip_sign(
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

/// Bootstrap a brand-new mesh directly in the owner-key registry (`access/`),
/// creating a `RecoveryPhrase` genesis, `Mesh`, `Enrol` for this device, and a
/// live `CredKind::Device` (`owner-device.pkcs8`) held on this device.
pub fn bootstrap_registry(dir: &Path) -> Result<RecoveryPhrase, CoreError> {
    let phrase = RecoveryPhrase::generate()
        .map_err(|e| CoreError::Identity(format!("generate recovery phrase: {e}")))?;
    let words: Vec<&str> = phrase.words().to_vec();
    let joined = words.join(" ");
    bootstrap_registry_with_phrase(dir, &joined)?;
    Ok(phrase)
}

/// Bootstrap a brand-new mesh directly in the owner-key registry using `words`,
/// under `identity.lock`, creating `Genesis`, `Mesh`, `Enrol`, and `owner-device.pkcs8`
/// held here. Cleans up any partial `access/` directory created on failure.
pub fn bootstrap_registry_with_phrase(dir: &Path, words: &str) -> Result<[u8; 32], CoreError> {
    use ring::signature::KeyPair as _;
    let store = filament_peerloop::recv::store::DeviceStore::open(dir);
    store
        .with_identity_lock(|_| {
            if !is_proven_absent(&store.local_device_cert_path()) {
                return Err(anyhow::anyhow!(
                    "refused:this device already holds a joined certificate"
                ));
            }
            if owner_authority(dir) == OwnerAuthority::OwnerDevice {
                return Err(anyhow::anyhow!("already_exists:an owner-key registry already exists"));
            }
            let had_access = PersistentAccessStore::has_files(dir) || !is_proven_absent(&dir.join("access"));
            let overlay =
                filament_peerloop::recv::store::OverlayKey::in_dir(dir);
            let me = overlay.public_key_bytes()?;
            let res = (|| -> Result<[u8; 32], CoreError> {
                let mut ps = bootstrap_rooted_store(dir, &me, words)?;
                let phrase =
                    RecoveryPhrase::parse(words).map_err(|_| CoreError::PhraseMismatch)?;
                let phrase_signer = phrase.signing_key();
                let rng = ring::rand::SystemRandom::new();
                let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| CoreError::Identity("generate owner-device key".into()))?;
                let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                    .map_err(|_| CoreError::Identity("parse owner-device key".into()))?;
                let dev_pub: [u8; 32] = kp
                    .public_key()
                    .as_ref()
                    .try_into()
                    .map_err(|_| CoreError::Identity("bad owner-device public key".into()))?;
                let key_path = dir.join("access").join("owner-device.pkcs8");
                crate::SecretFile::write(&key_path, pkcs8.as_ref())
                    .map_err(|e| CoreError::Io(format!("write owner-device.pkcs8: {e}")))?;
                let cred = Credential {
                    kind: CredKind::Device,
                    key: PublicKey::ed25519(dev_pub),
                    label: "owner-device".into(),
                    held_on: Some(me),
                };
                let signed = Signed::sign(
                    Object::CredAdd { cred },
                    phrase_signer.public_key(),
                    |m| phrase_signer.sign(m).to_vec(),
                );
                ps.insert_signed(&signed)
                    .map_err(|e| CoreError::Io(format!("record owner-device credential: {e}")))?;
                let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
                Ok(*ps.store().root())
            })();
            if res.is_err() && !had_access {
                let _ = std::fs::remove_dir_all(dir.join("access"));
            }
            res.map_err(|e| match e {
                CoreError::Refused(m) => anyhow::anyhow!("refused:{m}"),
                CoreError::AlreadyExists => anyhow::anyhow!("already_exists:an owner-key registry already exists"),
                other => anyhow::anyhow!("{other}"),
            })
        })
        .map_err(|e| {
            let msg = format!("{e:#}");
            if let Some(m) = msg.strip_prefix("already_exists:") {
                let _ = m;
                CoreError::AlreadyExists
            } else if let Some(m) = msg.strip_prefix("refused:") {
                CoreError::Refused(m.to_string())
            } else {
                CoreError::Identity(msg)
            }
        })
}

/// Restore or complete an owner-device signer on `dir` from `words`.
/// If a rooted registry already exists, verifies its `Genesis` matches `words`
/// (rejecting any unrelated root without mutation) before restoring a missing
/// `owner-device.pkcs8` signer. If no registry exists, bootstraps one.
pub fn recover_registry_with_phrase(dir: &Path, words: &str) -> Result<[u8; 32], CoreError> {
    use ring::signature::KeyPair as _;
    let phrase = RecoveryPhrase::parse(words).map_err(|_| CoreError::PhraseMismatch)?;
    let phrase_signer = phrase.signing_key();
    let pk = phrase_signer.public_key();
    let store = filament_peerloop::recv::store::DeviceStore::open(dir);
    if !PersistentAccessStore::has_files(dir) {
        if store.local_cert_owner().is_some() {
            return Err(CoreError::Refused(crate::recovery::OTHER_OWNER.into()));
        }
        return bootstrap_registry_with_phrase(dir, words);
    }
    if owner_authority(dir) == OwnerAuthority::OwnerDevice {
        return Err(CoreError::AlreadyExists);
    }
    let mut ps = PersistentAccessStore::open(dir).map_err(|e| {
        CoreError::Identity(format!("the access store could not be opened: {e:#}"))
    })?;
    let matching = ps.store().of_kind(Kind::Genesis).any(|(_, s)| {
        matches!(&s.object, Object::Genesis { cred } if cred.key == pk)
    });
    if !matching {
        return Err(CoreError::Refused(
            "this device belongs to a different mesh; recovery refused without changes".into(),
        ));
    }
    let overlay = filament_peerloop::recv::store::OverlayKey::in_dir(dir);
    let me = overlay
        .public_key_bytes()
        .map_err(|e| CoreError::Identity(format!("device key: {e}")))?;
    if let Some(mut completed) = complete_rooted_store(dir, &me, words)? {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| CoreError::Identity("generate owner-device key".into()))?;
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| CoreError::Identity("parse owner-device key".into()))?;
        let dev_pub: [u8; 32] = kp
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CoreError::Identity("bad owner-device public key".into()))?;
        let key_path = dir.join("access").join("owner-device.pkcs8");
        crate::SecretFile::write(&key_path, pkcs8.as_ref())
            .map_err(|e| CoreError::Io(format!("write owner-device.pkcs8: {e}")))?;
        let cred = Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(dev_pub),
            label: "owner-device".into(),
            held_on: Some(me),
        };
        let signed = Signed::sign(
            Object::CredAdd { cred },
            pk,
            |m| phrase_signer.sign(m).to_vec(),
        );
        completed
            .insert_signed(&signed)
            .map_err(|e| CoreError::Io(format!("record owner-device credential: {e}")))?;
        let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
        return Ok(*completed.store().root());
    }
    Ok(*ps.store().root())
}

/// The live owner credentials held on `me`, by key: the owner's one holder
/// rule (`owner_authority::keys_held_here`).
fn keys_held_on(_store: &Store, me: &DeviceKey, ps: &PersistentAccessStore) -> Vec<PublicKey> {
    filament_peerloop::owner_authority::keys_held_here(ps, me).into_iter().filter(|k| k.live).map(|k| k.key).collect()
}

/// The core's passkey signer (`owner_authority::register_passkey_signer`):
/// the phone's chip key, when its public key here is `key`.
fn chip_signs(dir: &Path, key: &PublicKey) -> bool {
    key.alg == Alg::P256 && stored_public_key(dir).is_some_and(|p| key.key == p.as_slice())
}

/// Register [`chip_signs`] as this program's passkey signer, once: the
/// owner's authority here then counts the chip key the phone signs with.
pub(crate) fn register_chip_signer() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| filament_peerloop::owner_authority::register_passkey_signer(chip_signs));
}

/// The recovery phrase's key: the genesis credential.
fn phrase_key(store: &Store) -> Option<PublicKey> {
    store.iter().find_map(|(_, s)| match &s.object {
        Object::Genesis { cred } if cred.kind == CredKind::Phrase => Some(cred.key.clone()),
        _ => None,
    })
}

/// The rooted store at `dir`, if one is there: `Ok(None)` when no store
/// files exist or the store holds no Genesis (genuinely unrooted), and an
/// error when files exist but the store cannot be opened -- a broken
/// store is its own failure, never conflated with "no mesh here".
fn open_rooted(dir: &Path) -> Result<Option<PersistentAccessStore>, CoreError> {
    if !PersistentAccessStore::has_files(dir) {
        return Ok(None);
    }
    let ps = PersistentAccessStore::open(dir).map_err(|e| {
        CoreError::Io(format!("the access store in {} could not be opened: {e:#}", dir.display()))
    })?;
    let rooted = ps.store().of_kind(Kind::Genesis).next().is_some();
    Ok(rooted.then_some(ps))
}

/// Offline window (seconds) of the mesh a bootstrapped phone creates: the
/// production setup default (`cli_def` window_secs, 86_400), never widened
/// here. A test may assert the persisted value is exactly this.
const BOOTSTRAP_MESH_WINDOW_SECS: u64 = 86_400;

/// Open (creating if absent) the access store at `dir` and root it in
/// `user`'s phrase: Genesis + Mesh, plus this phone's Enrol when `me` is
/// known. Idempotent for the same phrase; refused when the store is
/// already rooted by a different phrase. Called only from explicit
/// confirmed identity creation (`Core::commit_identity`): no read path and
/// no later ceremony creates a root implicitly.
pub(crate) fn bootstrap_rooted_store(
    dir: &Path,
    me: &DeviceKey,
    confirmed_phrase: &str,
) -> Result<PersistentAccessStore, CoreError> {
    // The genesis credential is the owner-proof phrase key (the CLI
    // setup's derivation), NOT the committed user identity key: the two
    // derive differently from the same words, and every later phrase
    // check (chip enrolment included) verifies against the genesis key.
    let phrase = RecoveryPhrase::parse(confirmed_phrase).map_err(|_| CoreError::PhraseMismatch)?;
    let phrase_signer = phrase.signing_key();
    let pk = phrase_signer.public_key();
    let mut ps = PersistentAccessStore::open(dir).map_err(|e| {
        CoreError::Io(format!("the access store in {} could not be opened: {e:#}", dir.display()))
    })?;
    if let Some((_, s)) = ps.store().of_kind(Kind::Genesis).next() {
        if let Object::Genesis { cred } = &s.object {
            if cred.key != pk {
                return Err(CoreError::Refused(
                    "this phone already belongs to a different mesh".into(),
                ));
            }
        }
    }
    // Root write is compare-and-set under the access lock: a root set by
    // a racing writer (or a completed setup) refuses instead of being
    // overwritten, where plain set_root would silently re-root.
    ps.set_root_cas(tunlion_objects::owner_fingerprint(&pk))
        .map_err(|e| {
            if e.to_string().contains("different mesh") {
                CoreError::Refused("this phone already belongs to a different mesh".into())
            } else {
                CoreError::Io(format!("could not root the access store: {e:#}"))
            }
        })?;
    // Genesis, Mesh and this device's Enrol land in ONE raw insert, so a
    // crash cannot strand half a root the way three sequential writes
    // could; a matching partial root is completed by
    // `complete_rooted_store` on restore.
    let by_phrase = |o: Object| Signed::sign(o, pk.clone(), |m| phrase_signer.sign(m).to_vec());
    let objects = vec![
        by_phrase(Object::Genesis {
            cred: Credential {
                kind: CredKind::Phrase,
                key: pk.clone(),
                label: "recovery-phrase".into(),
                held_on: None,
            },
        }),
        by_phrase(Object::Mesh { window: BOOTSTRAP_MESH_WINDOW_SECS, until: None }),
        by_phrase(Object::Enrol { device: *me, until: None, name: Some(crate::Core::own_device_name(dir)) }),
    ];
    let frames: Vec<Vec<u8>> = objects.iter().map(|s| s.encode()).collect();
    ps.insert_many_raw(&frames)
        .map_err(|e| CoreError::Io(format!("could not record the mesh root: {e}")))?;
    // Activation is part of creation, as in CLI setup: without it the
    // engine reads the store Inactive while join/adopt are closed.
    ps.mark_setup_complete_and_activate(me)
        .map_err(|e| CoreError::Io(format!("could not activate the access store: {e:#}")))?;
    Ok(ps)
}

/// Complete a matching partial root left by a crashed commit: when the
/// store already holds THIS phrase's Genesis (crash between bootstrap
/// and identity persist), insert whichever of Mesh/Enrol(`me`) is missing
/// and activate. No matching Genesis: nothing is written -- a rootless
/// restored phone stays rootless for adoption to root later.
pub(crate) fn complete_rooted_store(
    dir: &Path,
    me: &DeviceKey,
    words: &str,
) -> Result<Option<PersistentAccessStore>, CoreError> {
    let phrase = RecoveryPhrase::parse(words).map_err(|_| CoreError::PhraseMismatch)?;
    let phrase_signer = phrase.signing_key();
    let pk = phrase_signer.public_key();
    let mut ps = PersistentAccessStore::open(dir).map_err(|e| {
        CoreError::Io(format!("the access store in {} could not be opened: {e:#}", dir.display()))
    })?;
    let matching = ps.store().of_kind(Kind::Genesis).any(|(_, s)| {
        matches!(&s.object, Object::Genesis { cred } if cred.key == pk)
    });
    if !matching {
        return Ok(None);
    }
    let by_phrase = |o: Object| Signed::sign(o, pk.clone(), |m| phrase_signer.sign(m).to_vec());
    let mut missing: Vec<Object> = Vec::new();
    if ps.store().of_kind(Kind::Mesh).next().is_none() {
        missing.push(Object::Mesh { window: BOOTSTRAP_MESH_WINDOW_SECS, until: None });
    }
    let enrolled = ps
        .store()
        .iter()
        .any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == *me));
    if !enrolled {
        missing.push(Object::Enrol { device: *me, until: None, name: Some(crate::Core::own_device_name(dir)) });
    }
    if !missing.is_empty() {
        let frames: Vec<Vec<u8>> = missing.iter().cloned().map(by_phrase).map(|s| s.encode()).collect();
        ps.insert_many_raw(&frames)
            .map_err(|e| CoreError::Io(format!("could not complete the mesh root: {e}")))?;
    }
    ps.mark_setup_complete_and_activate(me)
        .map_err(|e| CoreError::Io(format!("could not activate the access store: {e:#}")))?;
    Ok(Some(ps))
}

/// Where the chip key stands here. Read only.
pub(crate) fn status(dir: &Path) -> Result<OwnerKeyStatus, CoreError> {
    register_chip_signer();
    let public = stored_public_key(dir);
    let public_hex = public.map(hex::encode);
    let (Some(me), Some(ps)) = (self_device(dir), open_rooted(dir)?) else {
        return Ok(OwnerKeyStatus { state: OwnerKeyState::NoMesh, public_key: public_hex });
    };
    // Ready is the owner's one answer (`owner_authority::owner_key_here_for`):
    // the chip key, held here, is the passkey this phone signs with.
    let signs = filament_peerloop::owner_authority::owner_key_here_for(dir, &ps, &me).passkey;
    let held = filament_peerloop::owner_authority::keys_held_here(&ps, &me);
    let p256 = |k: &filament_peerloop::owner_authority::HeldKey| k.key.alg == Alg::P256;
    let state = match public {
        Some(p) if signs.is_some_and(|k| k.key == p.as_slice()) => OwnerKeyState::Ready,
        _ if held.iter().any(|k| k.live && p256(k)) => OwnerKeyState::OtherKeyHere,
        Some(p) if held.iter().any(|k| !k.live && p256(k) && k.key.key == p.as_slice()) => OwnerKeyState::NotCounting,
        _ => OwnerKeyState::NotSetUp,
    };
    Ok(OwnerKeyStatus { state, public_key: public_hex })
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
/// the recovery phrase approving the addition as `owner add --passkey` does.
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
    let mut ps = open_rooted(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet, so it cannot hold an owner key".into()))?;
    let held = keys_held_on(ps.store(), &me, &ps);
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    if held.contains(&key) {
        return Err(CoreError::AlreadyExists);
    }
    if held.iter().any(|k| k.alg == Alg::P256) {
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
    // The daemon running here decides on the store: tell it what changed.
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    // The phrase's declaration decides; the key's own agrees with it. A
    // refusal here leaves the key counting, so it is not an error.
    let _ = ps.insert_signed(&own);
    let path = public_path(dir);
    if let Some(parent) = path.parent() {
        secret_write::create_private_dir_all(parent).map_err(|e| CoreError::Io(e.to_string()))?;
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
        Object::Enrol { device, until: None, .. } => Some(OwnerPrompt {
            title: format!("Add {} as one of your devices", label(device)?),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Remove { device } => Some(OwnerPrompt {
            title: format!("Remove {} from your mesh for good", label(device)?),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Rename { device, name, .. } => Some(OwnerPrompt {
            title: format!("Rename {} to {name}", label(device)?),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Freeze { device } => Some(OwnerPrompt {
            title: format!("Freeze {}: its sessions close everywhere", label(device)?),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Revoke { grant } => Some(OwnerPrompt {
            title: format!("Revoke grant {}", &filament_peerloop::access_store::hash_id(grant)[..12]),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Grant(g) => {
            let (Grantee::Device(from), Target::Device(on)) = (&g.from, &g.target) else { return None };
            if let GrantVerb::Route(p) = &g.verb {
                let (from, on) = (label(from)?, label(on)?);
                let title = if p.is_exit() {
                    format!("Send all of {from}'s internet traffic through {on}")
                } else {
                    format!("Let {from} use {on}'s network {}/{}", p.addr(), p.len())
                };
                return Some(OwnerPrompt { title, detail: String::new(), subtitle: String::new() });
            }
            let what = match &g.verb {
                GrantVerb::Use(tunlion_objects::Verb::Files) => "use files on",
                GrantVerb::Use(tunlion_objects::Verb::Folders) => "use folders on",
                GrantVerb::Use(tunlion_objects::Verb::Shell) => "use a shell on",
                GrantVerb::Connect => "connect to",
                GrantVerb::Route(_) => unreachable!("a route is titled above"),
            };
            Some(OwnerPrompt {
                title: format!("Let {} {what} {}", label(from)?, label(on)?),
                detail: String::new(),
                subtitle: String::new(),
            })
        }
        Object::Never { who: Grantee::All, verb, on: Target::Device(device) } => Some(OwnerPrompt {
            title: format!(
                "Never let anyone use {} on {}",
                match verb {
                    tunlion_objects::Verb::Files => "files",
                    tunlion_objects::Verb::Folders => "folders",
                    tunlion_objects::Verb::Shell => "a shell",
                },
                label(device)?
            ),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Unfreeze { .. } => Some(OwnerPrompt {
            title: "Unfreeze a device".into(),
            detail: String::new(),
            subtitle: String::new(),
        }),
        Object::Batch { items } => {
            let first = items.first().and_then(|i| prompt_for(&i.object, label))?;
            Some(OwnerPrompt {
                detail: format!("and {} more change{} you confirmed", items.len() - 1, if items.len() == 2 { "" } else { "s" }),
                ..first
            })
        }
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
    let prompt = prompt_for(&object, label)
        .ok_or_else(|| CoreError::Refused("this phone does not sign that kind of owner action".into()))?;
    sign_owner_object(dir, object, signer, prompt)
}

/// The one door an owner object is signed through on this phone: the chip key
/// must count now, then the person's prompt, then the signature verified with
/// the fleet's verifier. Every owner signing, whoever builds the prompt, ends
/// here.
pub(crate) fn sign_owner_object(
    dir: &Path,
    object: Object,
    signer: &dyn OwnerSigner,
    prompt: OwnerPrompt,
) -> Result<Signed, CoreError> {
    let public = ready_key(dir)?;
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
pub(crate) fn device_label(dir: &Path, key: &DeviceKey) -> String {
    format!("{} ({})", record_name(dir, key).unwrap_or_else(|| "a device".into()), short(key))
}

/// The name this phone's pairing record gives `key`, cleaned.
pub(crate) fn record_name(dir: &Path, key: &DeviceKey) -> Option<String> {
    filament_peerloop::recv::store::DeviceStore::open(dir)
        .devices_snapshot()
        .ok()
        .and_then(|records| {
            records.iter().find_map(|r| {
                let cert = filament_peerloop::recv::store::record_cert(&r)?;
                (cert.device_pub == *key).then(|| filament_peerloop::recv::store::record_label(&r).map(filament_peerloop::own_enrol::claimed_name))?
            })
        })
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
    let mut ps = open_rooted(dir)?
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
    // The name this phone shows for it, unless that is only the key's own name
    // (an unnamed device): then the name it would give itself.
    let name = if filament_peerloop::device_ref::DeviceRef::is_key_name(&shown) {
        filament_peerloop::device_name::own_name(None, "", Some(key))
    } else {
        shown.clone()
    };
    let signed = sign_owner_action(dir, Object::Enrol { device: *key, until: None, name: Some(name) }, signer, &label)?;
    ps.reload_incremental().map_err(|e| CoreError::Engine(e.to_string()))?;
    still_valid(&ps)?;
    ps.insert_signed(&signed).map_err(|e| CoreError::Refused(format!("the addition was not recorded: {e}")))?;
    // The daemon running here decides on the store: tell it what changed.
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    Ok(EnrolReceipt { name: shown, object_hash: filament_peerloop::access_store::hash_id(&signed.hash()) })
}

pub(crate) type SharedSigner = Arc<dyn OwnerSigner>;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use filament_peerloop::access_store::{bridge_store, cred_id, effective_now, now_utc_secs};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use std::sync::Mutex;

    /// A software P-256 key standing in for the Keystore key.
    pub(crate) struct SoftChip {
        key: SigningKey,
        pub(crate) prompts: Mutex<Vec<OwnerPrompt>>,
        answer: Mutex<Option<OwnerSignError>>,
    }

    impl SoftChip {
        pub(crate) fn new(seed: u8) -> SoftChip {
            SoftChip {
                key: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
                prompts: Mutex::new(Vec::new()),
                answer: Mutex::new(None),
            }
        }
        pub(crate) fn public(&self) -> [u8; 33] {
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
    pub(crate) fn joined_phone(phrase: &RecoveryPhrase) -> (tempfile::TempDir, DeviceKey) {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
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
            Object::Enrol { device: me, until: None, name: None },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        (dir, me)
    }

    pub(crate) fn words(p: &RecoveryPhrase) -> String {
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

    /// The phone's "owner key ready" and the owner's authority here are one
    /// answer (`owner_authority::owner_key_here`): before, the core said
    /// Ready while owner_authority counted no passkey held here off a Mac, so
    /// the phone and everything asking owner_authority disagreed.
    #[test]
    fn a_ready_chip_key_is_the_owner_key_here() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, _me) = joined_phone(&phrase);
        let chip = SoftChip::new(8);
        assert!(!owner_authority(dir.path()).holds_authority_here());
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
        assert_eq!(owner_authority(dir.path()), OwnerAuthority::PasskeyHere, "the ready chip key is this phone's owner key");
        // The chip's public file gone: the core cannot sign with it, and both
        // answers say so.
        std::fs::remove_file(public_path(dir.path())).unwrap();
        assert_ne!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
        assert!(!owner_authority(dir.path()).holds_authority_here());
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
        let signed = sign_owner_action(dir.path(), Object::Enrol { device: other, until: None, name: None }, &chip, &label).unwrap();
        assert_eq!(signed.signer.key, chip.public().to_vec());
        assert_eq!(chip.prompts.lock().unwrap().last().unwrap().title, "Add laptop (09090909) as one of your devices");
        let n = chip.prompts.lock().unwrap().len();
        assert!(sign_owner_action(dir.path(), Object::Mesh { window: 60, until: None }, &chip, &label).is_err());
        assert!(sign_owner_action(dir.path(), Object::Enrol { device: [8; 32], until: None, name: None }, &chip, &label).is_err());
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

    /// A phone set up by phrase alone (the public Core begin/commit path,
    /// as Android drives it): device key and committed identity exist,
    /// and the commit itself roots the phone (Genesis/Mesh/Enrol), so
    /// owner-key status is eligible (NotSetUp) before any enrolment.
    fn phrase_committed_phone() -> (tempfile::TempDir, DeviceKey, String) {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let core = crate::Core::open(dir.path()).unwrap();
        let pending = core.begin_identity().unwrap();
        let words = pending.phrase();
        core.commit_identity(pending, &words).unwrap();
        (dir, me, words)
    }

    #[test]
    fn a_phrase_committed_phone_is_rooted_and_enrolled_before_chip_enrolment() {
        let (dir, me, phrase_words) = phrase_committed_phone();
        // Eligible BEFORE enrol: rooted by the confirmed commit, at the
        // production Mesh window, with this device enrolled.
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        assert!(PersistentAccessStore::exists(dir.path()), "setup completed and activated at commit, not just rooted");
        assert_eq!(crate::membership_in(dir.path()), crate::Membership::Member);
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(
            ps.store().iter().any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == me)),
            "successful setup enrols this device"
        );

        let chip = SoftChip::new(7);
        let receipt = enrol(dir.path(), &chip.public(), &phrase_words, &chip).unwrap();
        assert_eq!(receipt.label, PHONE_CHIP_LABEL);
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
    }

    #[test]
    fn a_mistyped_confirmation_commits_no_identity_and_no_root() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let _me: DeviceKey = overlay.public_key_bytes().unwrap();
        let core = crate::Core::open(dir.path()).unwrap();
        let pending = core.begin_identity().unwrap();
        let other = RecoveryPhrase::generate().unwrap();
        assert_eq!(
            core.commit_identity(pending, &words(&other)),
            Err(CoreError::PhraseMismatch)
        );
        assert!(!dir.path().join("access").join("objects.log").exists(), "nothing rooted on a mismatch");
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NoMesh);
        // And enrolment on this genuinely unrooted phone is still refused.
        let chip = SoftChip::new(7);
        assert!(matches!(
            enrol(dir.path(), &chip.public(), &words(&other), &chip).unwrap_err(),
            CoreError::Refused(_)
        ));
        assert!(chip.prompts.lock().unwrap().is_empty());
    }

    #[test]
    fn a_store_that_cannot_be_opened_is_an_error_not_an_unrooted_phone() {
        let (dir, _me, phrase_words) = phrase_committed_phone();
        // Files present but unreadable as a store: opening must surface as
        // its own error, never be conflated with "no mesh here".
        let objects = dir.path().join("access").join("objects.log");
        std::fs::write(&objects, b"not a tunlion access log at all").unwrap();
        let chip = SoftChip::new(7);
        let err = enrol(dir.path(), &chip.public(), &phrase_words, &chip).unwrap_err();
        assert!(
            !err.to_string().contains("not one of your devices"),
            "a broken store is not an unrooted phone: {err}"
        );
        assert!(matches!(status(dir.path()), Err(_)), "status reports the open failure, not NoMesh");
    }

    #[test]
    fn a_fresh_directory_commits_rooted_without_a_precreated_overlay() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE).exists());
        let core = crate::Core::open(dir.path()).unwrap();
        let pending = core.begin_identity().unwrap();
        let words = pending.phrase();
        core.commit_identity(pending, &words).unwrap();
        let me = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE))
            .public_key_bytes()
            .unwrap();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(
            ps.store().iter().any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == me)),
            "the created device key is enrolled by the successful setup"
        );
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words, &chip).unwrap();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
    }

    #[test]
    fn a_foreign_rooted_store_refuses_commit_before_any_identity_write() {
        // A store already rooted by another phrase (a joined phone's dir):
        // committing a new identity here must refuse BEFORE writing the
        // user key, so begin_identity stays usable and nothing is taken over.
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let other = RecoveryPhrase::generate().unwrap();
        let sk = other.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        {
            let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
            ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
            ps.insert_signed(&by_owner(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "other".into(), held_on: None },
            }))
            .unwrap();
            ps.insert_signed(&by_owner(Object::Enrol { device: me, until: None, name: None })).unwrap();
        }
        let core = crate::Core::open(dir.path()).unwrap();
        let pending = core.begin_identity().unwrap();
        let words = pending.phrase();
        let err = core.commit_identity(pending, &words).unwrap_err();
        assert!(matches!(err, CoreError::Refused(_)), "{err}");
        assert!(core.begin_identity().is_ok(), "begin is still usable after the refusal");
    }

    #[test]
    fn a_stale_pending_loses_without_writing_a_second_root() {
        // Two begins race; the first commit wins. The stale second commit
        // must refuse at the locked preflight (user key already present)
        // BEFORE any bootstrap write: exactly one Genesis, the winner's.
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let _me: DeviceKey = overlay.public_key_bytes().unwrap();
        let core = crate::Core::open(dir.path()).unwrap();
        let first = core.begin_identity().unwrap();
        let first_words = first.phrase();
        let second = core.begin_identity().unwrap();
        let second_words = second.phrase();
        core.commit_identity(first, &first_words).unwrap();
        assert_eq!(
            core.commit_identity(second, &second_words),
            Err(CoreError::AlreadyExists),
            "stale pending refuses at the identity preflight, specifically"
        );
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        let genesis: Vec<_> = ps.store().of_kind(Kind::Genesis).collect();
        assert_eq!(genesis.len(), 1, "no second root was written");
        let winner = RecoveryPhrase::parse(&first_words).unwrap();
        let (_, s) = genesis[0];
        assert_eq!(s.signer, winner.signing_key().public_key());
    }

    #[test]
    fn a_joined_certificate_refuses_commit_before_any_root_write() {
        // Joined state (a device certificate) with no user key and no
        // access root: commit refuses at the locked preflight and writes
        // no Genesis -- the bootstrap cannot take over a joined device.
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let store = filament_peerloop::recv::store::DeviceStore::open(dir.path());
        let other = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cert = filament_id::DeviceCert::certify_with(&other, me, filament_id::now_secs(), 3600).unwrap();
        store
            .write_local_device_cert_record(&serde_json::json!({ "name": "phone", "cert": cert.to_json() }))
            .unwrap();
        let core = crate::Core::open(dir.path()).unwrap();
        let pending = core.begin_identity().unwrap();
        let words = pending.phrase();
        assert!(core.commit_identity(pending, &words).is_err());
        assert!(!dir.path().join("access").join("objects.log").exists(), "no root was written over joined state");
    }

    /// A phone bootstrapped by phrase commit meeting the same mesh created
    /// elsewhere (the owner's primary, with a tighter Mesh window): the
    /// Genesis is byte-identical (same hash, deduped on sync, never a
    /// second root), both Enrols survive, and the effective Mesh window
    /// is the engine's minimum -- fail-closed, never a fork.
    #[test]
    fn a_bootstrapped_phone_meets_the_existing_mesh_without_a_second_root() {
        let (dir, me, words) = phrase_committed_phone();
        let phrase = RecoveryPhrase::parse(&words).unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        // The existing mesh ("primary"): same phrase genesis, tighter
        // window, its own enrolment -- signed exactly as CLI setup signs.
        let mac: DeviceKey = [0x4d; 32];
        let by_phrase = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mac_objects = [
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "recovery-phrase".into(), held_on: None },
            },
            Object::Mesh { window: 90_000, until: None },
            Object::Enrol { device: mac, until: None, name: None },
        ];
        let mac_signed: Vec<_> = mac_objects.iter().cloned().map(by_phrase).collect();

        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        let phone_genesis: Vec<[u8; 32]> =
            ps.store().of_kind(Kind::Genesis).map(|(h, _)| *h).collect();
        assert_eq!(phone_genesis.len(), 1);
        // Sync: land the primary's objects raw, the production landing
        // path adoption and gossip share.
        let frames: Vec<Vec<u8>> = mac_signed.iter().map(|s| s.encode()).collect();
        ps.insert_many_raw(&frames).unwrap();
        let genesis: Vec<_> = ps.store().of_kind(Kind::Genesis).collect();
        assert_eq!(genesis.len(), 1, "one genesis after sync: {genesis:?}");
        assert_eq!(*genesis[0].0, phone_genesis[0], "phone genesis is byte-identical to the primary's");
        assert_eq!(genesis[0].1.hash(), mac_signed[0].hash());
        for dev in [me, mac] {
            assert!(
                ps.store().iter().any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == dev)),
                "enrolment for {dev:?} survived the merge"
            );
        }
        // The phone's self-Enrol is the primary's own construction: same
        // object, same genesis signer, same rank ceiling as a passkey
        // enrolment -- it widens nothing beyond phrase possession itself.
        assert_eq!(CredKind::Phrase.rank(), 3);
        assert!(CredKind::Phrase.rank() >= CredKind::Passkey.rank());
        for (_, s) in ps.store().iter() {
            if matches!(s.object, Object::Enrol { .. }) {
                assert_eq!(s.signer, pk, "every enrolment here is genesis-phrase-signed");
            }
        }
        // Effective window is the minimum of the two Mesh objects.
        let clock = filament_peerloop::access_store::now_utc_secs();
        let now = filament_peerloop::access_store::effective_now(clock, ps.store(), Some(&me), ps.local_state());
        let b = bridge_store(ps.store(), Some(&me), ps.local_state(), Default::default(), Default::default(), Vec::new(), now);
        assert_eq!(b.world.window, 86_400, "min(86400 phone, 90000 primary) is the phone 86400: the persisted window is the production default");
    }

    /// Different-phrase encounter at the store level: foreign genesis
    /// objects inserted into this phone's store do not take over its
    /// root. The store root hash stays this phone's, its own genesis
    /// credential still counts for it, and the foreign genesis key is
    /// not held on this device. (In practice stores sync only inside a
    /// mesh; this pins the object-level floor under that.)
    #[test]
    fn foreign_mesh_objects_do_not_take_over_a_bootstrapped_root() {
        let (dir, me, words) = phrase_committed_phone();
        let own_root = {
            let ps = PersistentAccessStore::open(dir.path()).unwrap();
            tunlion_objects::owner_fingerprint(
                &RecoveryPhrase::parse(&words).unwrap().signing_key().public_key(),
            )
        };
        let foreign = RecoveryPhrase::generate().unwrap();
        let fsk = foreign.signing_key();
        let fpk = fsk.public_key();
        let by_foreign = |o: Object| Signed::sign(o, fpk.clone(), |m| fsk.sign(m).to_vec());
        let foreign_dev: DeviceKey = [0x66; 32];
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        // Store admission itself refuses: a foreign-signed Genesis never
        // enters the store (signer-not-allowed against this root), so the
        // takeover question never reaches the engine.
        let foreign_genesis = by_foreign(Object::Genesis {
            cred: Credential { kind: CredKind::Phrase, key: fpk.clone(), label: "recovery-phrase".into(), held_on: None },
        });
        let refused = ps.insert_signed(&foreign_genesis).unwrap_err();
        assert!(
            refused.to_string().contains("signer-not-allowed"),
            "foreign genesis refused at admission: {refused}"
        );
        let _ = foreign_dev;
        assert_eq!(ps.local_state().root_hash().ok().flatten(), Some(own_root), "the root hash never moved");
        assert_eq!(ps.store().of_kind(Kind::Genesis).count(), 1, "still exactly our genesis");
        let own_pk = RecoveryPhrase::parse(&words).unwrap().signing_key().public_key();
        assert_eq!(phrase_key(ps.store()), Some(own_pk), "our phrase credential is the genesis");
        let held = keys_held_on(ps.store(), &me, &ps);
        assert!(!held.contains(&fpk), "foreign genesis is not held on this device");
    }

    /// Existing-owner adoption through the REAL adopt path: restoring the
    /// owner's phrase writes user identity + device cert but NO root (the
    /// store stays rootless, chip enrolment refuses), and adopting the
    /// primary's bundle -- as control_links drives it, owner key held --
    /// roots the phone without any local Genesis ever being minted.
    #[test]
    fn a_restored_phone_adopts_the_existing_root_through_adopt() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let owner = RecoveryPhrase::generate().unwrap();
        let owner_words = words(&owner);
        {
            let ps = PersistentAccessStore::open(dir.path()).unwrap();
            assert!(filament_peerloop::own_enrol::is_rootless(&ps), "fresh store starts rootless");
        }
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NoMesh, "honest pre-adoption state");
        let chip = SoftChip::new(7);
        assert!(matches!(
            enrol(dir.path(), &chip.public(), &owner_words, &chip).unwrap_err(),
            CoreError::Refused(_)
        ));
        assert!(chip.prompts.lock().unwrap().is_empty(), "refused before any prompt");

        // The primary's bundle, as bundle_for sends it: core objects of
        // the existing mesh, enrolling this phone and the inviter device,
        // all signed by the owner's phrase key.
        let inviter_dev: DeviceKey = [0x77; 32];
        let sk = owner.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let root = tunlion_objects::owner_fingerprint(&pk);
        let objs = [
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "recovery-phrase".into(), held_on: None },
            },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
            Object::Enrol { device: inviter_dev, until: None, name: None },
        ];
        let signed: Vec<_> = objs.iter().cloned().map(by_owner).collect();
        let bundle = serde_json::json!({
            "type": filament_peerloop::own_enrol::BUNDLE_TYPE,
            "root": filament_peerloop::access_store::hash_id(&root),
            "objects": signed.iter().map(|s| base64::engine::general_purpose::STANDARD.encode(s.encode())).collect::<Vec<_>>(),
        });
        use ring::signature::KeyPair as _;
        let fleet_kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x55; 32]).unwrap();
        let fleet_user: [u8; 32] = fleet_kp.public_key().as_ref().try_into().unwrap();
        let devices = filament_peerloop::recv::store::DeviceStore::open(dir.path());
        let joined_cert = filament_id::DeviceCert::certify_with(&fleet_kp, me, filament_id::now_secs(), 3600).unwrap();
        devices
            .write_local_device_cert_record(&serde_json::json!({ "name": "phone", "cert": joined_cert.to_json() }))
            .unwrap();
        let loaded_pub = filament_peerloop::owner_authority::owner_pub(devices.root());
        let adoption = filament_peerloop::own_enrol::Adoption {
            owner_here: loaded_pub.is_some_and(|p| p != fleet_user),
            inviter: Some(filament_peerloop::own_enrol::Inviter { device: inviter_dev, fleet_user }),
            own_fleet_user: devices.local_device_cert(Some(&me), "").map(|c| c.user_pub),
            sender: inviter_dev,
            sender_fleet_user: Some(fleet_user),
            answers_ask: true,
        };
        assert!(!adoption.owner_here, "rootless phone has no registry owner signer yet");
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        let got = filament_peerloop::own_enrol::adopt(
            &mut ps,
            &me,
            &adoption,
            &bundle,
            filament_peerloop::access_store::now_utc_secs(),
        )
        .unwrap();
        assert_eq!(got, root);
        drop(ps);
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        enrol(dir.path(), &chip.public(), &owner_words, &chip).unwrap();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
    }

    /// Crash between bootstrap writes and identity persist (the partial
    /// root an interrupted first-owner commit can leave): restoring the
    /// same phrase completes the missing Mesh/Enrol and activates --
    /// recovery of the explicit creation, never a second root.
    #[test]
    fn a_crashed_bootstrap_is_completed_by_restore() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me: DeviceKey = overlay.public_key_bytes().unwrap();
        let owner = RecoveryPhrase::generate().unwrap();
        let owner_words = words(&owner);
        let sk = owner.signing_key();
        let pk = sk.public_key();
        {
            let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
            ps.set_root_cas(tunlion_objects::owner_fingerprint(&pk)).unwrap();
            let genesis = Signed::sign(
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "recovery-phrase".into(), held_on: None },
                },
                pk.clone(),
                |m| sk.sign(m).to_vec(),
            );
            ps.insert_signed(&genesis).unwrap();
        }
        let core = crate::Core::open(dir.path()).unwrap();
        core.restore_identity(&owner_words).unwrap();
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert_eq!(ps.store().of_kind(Kind::Mesh).count(), 1, "restore completed the missing Mesh");
        assert!(
            ps.store().iter().any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == me)),
            "restore completed this device's Enrol"
        );
        drop(ps);
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NotSetUp);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &owner_words, &chip).unwrap();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::Ready);
    }

    /// Two commits racing on one fresh directory: the identity lock
    /// serializes them, exactly one roots the phone, the loser refuses
    /// and writes no second Genesis.
    #[test]
    fn racing_commits_produce_exactly_one_root() {
        let dir = tempfile::tempdir().unwrap();
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let _me: DeviceKey = overlay.public_key_bytes().unwrap();
        let core = std::sync::Arc::new(crate::Core::open(dir.path()).unwrap());
        let p1 = core.begin_identity().unwrap();
        let w1 = p1.phrase();
        let p2 = core.begin_identity().unwrap();
        let w2 = p2.phrase();
        let c1 = core.clone();
        let w1t = w1.clone();
        let t1 = std::thread::spawn(move || c1.commit_identity(p1, &w1t));
        let c2 = core.clone();
        let w2t = w2.clone();
        let t2 = std::thread::spawn(move || c2.commit_identity(p2, &w2t));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let wins = [&r1, &r2].iter().filter(|r| r.is_ok()).count();
        assert_eq!(wins, 1, "exactly one commit roots the phone: r1={r1:?} r2={r2:?}");
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert_eq!(ps.store().of_kind(Kind::Genesis).count(), 1, "one Genesis from the race");
        let winner_words = if r1.is_ok() { &w1 } else { &w2 };
        let winner_pk = RecoveryPhrase::parse(winner_words).unwrap().signing_key().public_key();
        assert_eq!(phrase_key(ps.store()), Some(winner_pk));
    }

    #[test]
    fn a_fresh_first_owner_root_blocks_later_adoption() {
        let (dir, _me, words) = phrase_committed_phone();
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(
            !filament_peerloop::own_enrol::is_rootless(&ps),
            "first-owner commit rooted this phone: adoption gate is closed"
        );
        let own_root = tunlion_objects::owner_fingerprint(
            &RecoveryPhrase::parse(&words).unwrap().signing_key().public_key(),
        );
        let existing_owner = RecoveryPhrase::generate().unwrap();
        let existing_root = tunlion_objects::owner_fingerprint(&existing_owner.signing_key().public_key());
        assert_eq!(ps.local_state().root_hash().ok().flatten(), Some(own_root));
        assert_ne!(ps.local_state().root_hash().ok().flatten(), Some(existing_root), "a fresh phrase is a different mesh, never silently merged");
    }

    #[test]
    fn a_phone_outside_a_mesh_cannot_set_one_up() {
        let dir = tempfile::tempdir().unwrap();
        let _ = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)).public_key_bytes();
        assert_eq!(status(dir.path()).unwrap().state, OwnerKeyState::NoMesh);
        let chip = SoftChip::new(7);
        let phrase = RecoveryPhrase::generate().unwrap();
        assert!(matches!(enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap_err(), CoreError::Refused(_)));
        assert!(sign_owner_action(dir.path(), Object::Enrol { device: [9; 32], until: None, name: None }, &chip, &|_| Some("x".into()))
            .is_err());
        assert!(chip.prompts.lock().unwrap().is_empty());
    }

    /// Rename through the same two calls: the chip signs a `Rename` with the
    /// core's sentence, and the owner-given name is the one `owner_given_names` reads.
    #[test]
    fn a_rename_is_a_screen_then_one_answer() {
        use crate::owner_action::{answer, begin, OwnerActionKind, OwnerActionRequest};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let laptop: DeviceKey = [2; 32];
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let req = OwnerActionRequest { kind: OwnerActionKind::Rename, device_key: hex::encode(laptop), new_name: Some("Work Laptop".into()), grant: None, verb: None, grantee_key: None, until: None };
        let screen = begin(dir.path(), 0, &req).unwrap();
        assert!(screen.title.ends_with("to work-laptop"), "{}", screen.title);
        answer(dir.path(), 0, &req, &[], true, &chip).unwrap();
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        let names: std::collections::HashMap<_, _> =
            filament_peerloop::access_store::owner_given_names(ps.store(), Some(&me), ps.local_state(), filament_id::now_secs())
                .into_iter()
                .collect();
        assert_eq!(names.get(&laptop).map(String::as_str), Some("work-laptop"));
        let bad = OwnerActionRequest { new_name: Some("!!!".into()), ..req };
        assert!(begin(dir.path(), 0, &bad).is_err(), "no usable name is refused before any screen");
    }

    /// A rename is read only for a device the owner enrolled (or removed or
    /// froze). A legacy delegated device is none of those, so a signed rename
    /// would never show: the screen refuses it, with the reason, before any touch.
    #[test]
    fn a_rename_is_refused_for_a_device_the_list_cannot_name() {
        use crate::owner_action::{begin, OwnerActionKind, OwnerActionRequest};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, _me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let delegated: DeviceKey = [5; 32];
        let req = OwnerActionRequest { kind: OwnerActionKind::Rename, device_key: hex::encode(delegated), new_name: Some("peer-one".into()), grant: None, verb: None, grantee_key: None, until: None };
        match begin(dir.path(), 0, &req) {
            Err(CoreError::Usage(m)) => assert!(m.contains("not one of your devices"), "{m}"),
            other => panic!("{other:?}"),
        }
        let laptop: DeviceKey = [2; 32];
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let ok = OwnerActionRequest { device_key: hex::encode(laptop), ..req };
        assert!(begin(dir.path(), 0, &ok).is_ok());
    }

    /// One rule says which owner actions a device offers: the page shows that
    /// set and `begin` refuses everything outside it.
    #[test]
    fn the_owner_actions_a_device_offers_are_one_rule_begin_refuses_by() {
        use crate::owner_action::{answer, applicable, begin, OwnerActionKind as K, OwnerActionRequest};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let (laptop, delegated): (DeviceKey, DeviceKey) = ([2; 32], [5; 32]);
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let key = hex::encode(laptop);
        assert_eq!(applicable(dir.path(), &key).unwrap(), vec![K::Rename, K::Freeze, K::Remove]);
        // A delegated record the list cannot name offers no rename; it can still be frozen or removed.
        assert_eq!(applicable(dir.path(), &hex::encode(delegated)).unwrap(), vec![K::Freeze, K::Remove]);
        assert!(applicable(dir.path(), &hex::encode(me)).unwrap().is_empty(), "nothing to itself");
        let ask = |kind, k: &str| OwnerActionRequest { kind, device_key: k.into(), new_name: Some("x".into()), grant: None, verb: None, grantee_key: None, until: None };
        for (kind, k) in [(K::Rename, hex::encode(delegated)), (K::Unfreeze, key.clone())] {
            assert!(begin(dir.path(), 0, &ask(kind, &k)).is_err(), "{kind:?} is outside the set");
        }
        // After a freeze the set flips: unfreeze in, freeze out; freezing twice is refused.
        let freeze = ask(K::Freeze, &key);
        answer(dir.path(), 0, &freeze, &[], true, &chip).unwrap();
        // A frozen member keeps its name in the list (one display rule), so the owner may still rename it: rename is how an unnamed device gets its name.
        assert_eq!(applicable(dir.path(), &key).unwrap(), vec![K::Rename, K::Unfreeze, K::Remove]);
        assert!(begin(dir.path(), 0, &freeze).is_err());
        assert!(begin(dir.path(), 0, &ask(K::Unfreeze, &key)).is_ok());
    }

    /// A client with no terminal runs the owner's remove in two calls: the
    /// screen, then the answer. One touch signs it; a "no" signs nothing; the
    /// device ends Removed.
    #[test]
    fn a_remove_is_a_screen_then_one_answer_and_one_touch() {
        use crate::owner_action::{answer, begin, OwnerActionKind, OwnerActionRequest};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let laptop: DeviceKey = [2; 32];
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let req = OwnerActionRequest { kind: OwnerActionKind::Remove, device_key: hex::encode(laptop), new_name: None, grant: None, verb: None, grantee_key: None, until: None };

        let screen = begin(dir.path(), 0, &req).unwrap();
        assert!(screen.title.starts_with("Remove a device") || screen.title.starts_with("Remove "), "{}", screen.title);
        assert_eq!(screen.default_yes, false);
        assert!(screen.question.ends_with("now?"));

        let touches = chip.prompts.lock().unwrap().len();
        assert!(answer(dir.path(), 0, &req, &[], false, &chip).is_err(), "a no signs nothing");
        assert_eq!(chip.prompts.lock().unwrap().len(), touches, "no prompt for a no");
        assert!(answer(dir.path(), 0, &req, &["00".repeat(32)], true, &chip).is_err(), "an item the screen never named");
        assert_eq!(chip.prompts.lock().unwrap().len(), touches);

        let done = answer(dir.path(), 0, &req, &[], true, &chip).unwrap();
        assert_eq!(chip.prompts.lock().unwrap().len(), touches + 1, "one touch");
        assert!(chip.prompts.lock().unwrap().last().unwrap().title.contains("from your mesh for good"));
        assert!(!done.object_hash.is_empty());
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert_eq!(
            filament_peerloop::access_store::standing_of(ps.store(), Some(&me), ps.local_state(), &laptop, filament_id::now_secs()),
            filament_peerloop::access_store::Standing::Removed
        );
    }

    /// Freeze, never and revoke through the same two calls as remove: one
    /// touch each, the sentence from the object, a "no" signs nothing, and the
    /// store ends in the state the verb names.
    #[test]
    fn freeze_never_and_revoke_are_a_screen_then_one_answer() {
        use crate::owner_action::{answer, begin, OwnerActionKind, OwnerActionRequest};
        use filament_peerloop::access_store::{grant_rows, standing_of, Standing};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let laptop: DeviceKey = [2; 32];
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let ask = |kind, grant: Option<String>, verb: Option<&str>| OwnerActionRequest {
            kind,
            device_key: hex::encode(laptop),
            new_name: None,
            grant,
            verb: verb.map(str::to_string),
            grantee_key: None,
            until: None,
        };

        // never: refused for an unknown verb before any screen; one touch signs it.
        assert!(begin(dir.path(), 0, &ask(OwnerActionKind::Never, None, Some("telnet"))).is_err());
        let never = ask(OwnerActionKind::Never, None, Some("shell"));
        let screen = begin(dir.path(), 0, &never).unwrap();
        assert!(screen.title.starts_with("Never shell on "), "{}", screen.title);
        let touches = chip.prompts.lock().unwrap().len();
        assert!(answer(dir.path(), 0, &never, &[], false, &chip).is_err(), "a no signs nothing");
        assert_eq!(chip.prompts.lock().unwrap().len(), touches);
        answer(dir.path(), 0, &never, &[], true, &chip).unwrap();
        assert_eq!(chip.prompts.lock().unwrap().len(), touches + 1, "one touch");
        assert!(chip.prompts.lock().unwrap().last().unwrap().title.starts_with("Never let anyone use a shell on"));
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(ps.store().iter().any(|(_, s)| matches!(&s.object, Object::Never { on: Target::Device(device), .. } if *device == laptop)));

        // revoke: a grant the owner signed, named by the start of its name.
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let grant = tunlion_objects::Grant { accounts: None,
            intro: None,
            from: tunlion_objects::Grantee::Device(laptop),
            verb: tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Files),
            target: tunlion_objects::Target::Device(me),
            until: None,
        };
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.insert_signed(&Signed::sign(Object::Grant(grant), pk, |m| sk.sign(m).to_vec())).unwrap();
        let rows = grant_rows(ps.store(), Some(&me), ps.local_state(), filament_id::now_secs());
        let name = filament_peerloop::access_store::hash_id(&rows[0].name);
        // The list says which device a grant is on, by key, so a client picks a device's grants without matching words.
        let listed = crate::owner_action::grants(dir.path(), 0).unwrap();
        assert_eq!(listed[0].target_key.as_deref(), Some(hex::encode(me).as_str()));
        // The list a client offers a revoke from: the same grant, with its id.
        let listed = crate::owner_action::grants(dir.path(), 0).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, name, "the id a Revoke takes");
        assert_eq!(listed[0].verb, "files");
        assert!(listed[0].counts && listed[0].state == "counts" && listed[0].until.is_none());
        assert!(listed[0].sentence.contains("Let ") && !listed[0].grantee.is_empty() && !listed[0].target.is_empty(), "{:?}", listed[0]);
        let revoke = ask(OwnerActionKind::Revoke, Some(listed[0].id.clone()), None);
        assert!(begin(dir.path(), 0, &ask(OwnerActionKind::Revoke, Some("abc".into()), None)).is_err(), "too short a name");
        assert!(begin(dir.path(), 0, &ask(OwnerActionKind::Revoke, Some("ffffff".into()), None)).is_err(), "no such grant");
        let screen = begin(dir.path(), 0, &revoke).unwrap();
        assert_eq!(screen.lines.len(), 1, "the grant's own sentence");
        answer(dir.path(), 0, &revoke, &[], true, &chip).unwrap();
        assert!(chip.prompts.lock().unwrap().last().unwrap().title.starts_with("Revoke grant "));
        assert!(
            matches!(begin(dir.path(), 0, &revoke), Err(CoreError::Refused(m)) if m.contains("already revoked")),
            "a second revoke is refused"
        );
        let after = crate::owner_action::grants(dir.path(), 0).unwrap();
        assert!(!after[0].counts && after[0].state == "revoked", "a revoked grant is listed as not counting: {:?}", after[0]);

        // freeze: the device ends Frozen, not Removed; one touch.
        let freeze = ask(OwnerActionKind::Freeze, None, None);
        let screen = begin(dir.path(), 0, &freeze).unwrap();
        assert!(screen.title.starts_with("Freeze "), "{}", screen.title);
        assert!(screen.items.is_empty(), "no join key was created on it");
        let touches = chip.prompts.lock().unwrap().len();
        answer(dir.path(), 0, &freeze, &[], true, &chip).unwrap();
        assert_eq!(chip.prompts.lock().unwrap().len(), touches + 1, "one touch");
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert_eq!(standing_of(ps.store(), Some(&me), ps.local_state(), &laptop, filament_id::now_secs()), Standing::Frozen);
    }

    /// A grant from the phone is to members only: both devices it names must be
    /// the mesh's, else it is refused in the core with the reason.
    #[test]
    fn a_grant_from_the_phone_is_to_members_only() {
        use crate::owner_action::{answer, begin, OwnerActionKind, OwnerActionRequest};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let laptop: DeviceKey = [2; 32];
        let stranger: DeviceKey = [5; 32];
        enrol_device(dir.path(), &laptop, &chip).unwrap();
        let ask = |from: DeviceKey, on: DeviceKey| OwnerActionRequest {
            kind: OwnerActionKind::Grant,
            device_key: hex::encode(on),
            new_name: None,
            grant: None,
            verb: Some("files".into()),
            grantee_key: Some(hex::encode(from)),
            until: None,
        };
        let refused = begin(dir.path(), 0, &ask(stranger, me)).unwrap_err();
        assert!(matches!(&refused, CoreError::Refused(m) if m.contains("is not one of your devices")), "{refused:?}");
        assert!(begin(dir.path(), 0, &ask(laptop, stranger)).is_err(), "the target too");
        let req = ask(laptop, me);
        assert_eq!(begin(dir.path(), 0, &req).unwrap().title, "Grant");
        let touches = chip.prompts.lock().unwrap().len();
        answer(dir.path(), 0, &req, &[], true, &chip).unwrap();
        assert_eq!(chip.prompts.lock().unwrap().len(), touches + 1);
        assert!(chip.prompts.lock().unwrap().last().unwrap().title.contains("use files on"));
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        assert!(ps.store().iter().any(|(_, s)| matches!(&s.object, Object::Grant(g) if g.from == Grantee::Device(laptop))));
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
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let cert = filament_id::DeviceCert::certify_with(&owner, laptop, filament_id::now_secs(), 86_400).unwrap();
        filament_peerloop::recv::store::write_devices_json(&dir.path(), serde_json::json!([{"name": "laptop\u{202E}", "deviceCert": cert.to_json()}]).to_string())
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

    #[test]
    fn owner_authority_reads_held_on_from_registry_without_legacy_user_key() {
        let dir = tempfile::tempdir().unwrap();
        // Blank directory with no legacy store and no access store -> Bootstrap.
        assert_eq!(owner_authority(dir.path()), OwnerAuthority::Bootstrap);
        assert!(owner_authority(dir.path()).can_enrol_own_device());

        // Add a joined device cert (empty legacy user-key) -> None.
        let store = filament_peerloop::recv::store::DeviceStore::open(dir.path());
        let ok_dev = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let me = ok_dev.public_key_bytes().unwrap();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let cert = filament_id::DeviceCert::certify_with(&owner, me, filament_id::now_secs(), 86_400).unwrap();
        std::fs::create_dir_all(store.local_device_cert_path().parent().unwrap()).unwrap();
        std::fs::write(
            store.local_device_cert_path(),
            serde_json::json!({"name": "mac", "cert": cert.to_json()}).to_string(),
        ).unwrap();
        assert_eq!(owner_authority(dir.path()), OwnerAuthority::None);
        assert!(!owner_authority(dir.path()).can_enrol_own_device());

        // Root the access store with a phrase and enrol a Passkey held_on this device (no legacy user-key!).
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir2, me2) = joined_phone(&phrase);
        let chip = SoftChip::new(1);
        enrol(dir2.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        // The chip key held here is the passkey this core signs with (its
        // registered signer): the owner's authority here, as the core's
        // own status says Ready. One answer, on every OS.
        assert_eq!(status(dir2.path()).unwrap().state, OwnerKeyState::Ready);
        assert_eq!(owner_authority(dir2.path()), OwnerAuthority::PasskeyHere);
        assert!(owner_authority(dir2.path()).can_enrol_own_device());

        // Declare an owner-device key held_on this device WITHOUT the pkcs8 signer file -> None (must not trust held_on alone!).
        use ring::signature::KeyPair as _;
        let mut ps = PersistentAccessStore::open(dir2.path()).unwrap();
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dev_kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let dev_pk = PublicKey::ed25519(dev_kp.public_key().as_ref().try_into().unwrap());
        let dev_cred = Credential { kind: CredKind::Device, key: dev_pk, label: "owner-device".into(), held_on: Some(me2) };
        let phrase_signer = phrase.signing_key();
        let add_dev = Signed::sign(Object::CredAdd { cred: dev_cred }, phrase_signer.public_key(), |m| phrase_signer.sign(m).to_vec());
        ps.insert_signed(&add_dev).unwrap();
        // The declaration alone is not the owner-device key here: still only
        // the chip signs.
        assert!(!filament_peerloop::owner_authority::owner_key_here(dir2.path()).device_key);
        assert_eq!(owner_authority(dir2.path()), OwnerAuthority::PasskeyHere);

        // Write the matching owner-device.pkcs8 signer -> OwnerDevice (rank 1).
        std::fs::create_dir_all(dir2.path().join("access")).unwrap();
        std::fs::write(dir2.path().join("access").join("owner-device.pkcs8"), pkcs8.as_ref()).unwrap();
        assert_eq!(owner_authority(dir2.path()), OwnerAuthority::OwnerDevice);
        assert!(owner_authority(dir2.path()).can_enrol_own_device());

        // Corrupt access store -> fails closed to None, never Bootstrap.
        let dir3 = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir3.path().join("access")).unwrap();
        std::fs::write(dir3.path().join("access").join("objects.bin"), b"corrupt").unwrap();
        assert_eq!(owner_authority(dir3.path()), OwnerAuthority::None);
        assert!(!owner_authority(dir3.path()).can_enrol_own_device());

        // Platform-independent passkey signer file verification: missing, mismatched, and matching.
        let dir4 = tempfile::tempdir().unwrap();
        let chip_bytes = chip.public();
        let passkey_expected = PublicKey { alg: tunlion_objects::Alg::P256, key: chip_bytes.to_vec() };
        let mut wrong_bytes = chip_bytes;
        wrong_bytes[1] ^= 0xff;
        assert!(!passkey_files_match(dir4.path(), "touchid-key.bin", "touchid-key.pub", &passkey_expected));
        std::fs::create_dir_all(dir4.path().join("access")).unwrap();
        std::fs::write(dir4.path().join("access").join("touchid-key.bin"), b"sealed").unwrap();
        std::fs::write(dir4.path().join("access").join("touchid-key.pub"), hex::encode(&wrong_bytes)).unwrap();
        assert!(!passkey_files_match(dir4.path(), "touchid-key.bin", "touchid-key.pub", &passkey_expected));
        std::fs::write(dir4.path().join("access").join("touchid-key.pub"), hex::encode(&chip_bytes)).unwrap();
        assert!(passkey_files_match(dir4.path(), "touchid-key.bin", "touchid-key.pub", &passkey_expected));

        // Metadata error (e.g. identity is a regular file) -> None, never Bootstrap.
        let dir5 = tempfile::tempdir().unwrap();
        std::fs::write(dir5.path().join("identity"), b"not-a-dir").unwrap();
        assert_eq!(owner_authority(dir5.path()), OwnerAuthority::None);
    }

    /// Exact owner-Mac-shaped fixture (test registry, no hardware claim):
    /// `access/` holds `owner-device.pkcs8` (`CredKind::Device` `held_on` this
    /// device) AND a `Touch ID` `CredKind::Passkey` `held_on` this device;
    /// `identity/` holds ONLY `device-cert.json` (no legacy key file).
    #[test]
    fn owner_mac_shaped_fixture_holds_owner_device_and_touch_id_passkey_held_on() {
        use ring::signature::KeyPair as _;
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let rng = ring::rand::SystemRandom::new();
        let dev_pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dev_kp = ring::signature::Ed25519KeyPair::from_pkcs8(dev_pkcs8.as_ref()).unwrap();
        let dev_pub: [u8; 32] = dev_kp.public_key().as_ref().try_into().unwrap();
        let dev_pk = PublicKey::ed25519(dev_pub);
        let chip = SoftChip::new(7);
        let touch_pk = PublicKey { alg: tunlion_objects::Alg::P256, key: chip.public().to_vec() };
        let phrase_signer = phrase.signing_key();
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        for cred in [
            Credential { kind: CredKind::Device, key: dev_pk, label: "owner-device".into(), held_on: Some(me) },
            Credential { kind: CredKind::Passkey, key: touch_pk.clone(), label: "Touch ID".into(), held_on: Some(me) },
        ] {
            let add = Signed::sign(Object::CredAdd { cred }, phrase_signer.public_key(), |m| phrase_signer.sign(m).to_vec());
            ps.insert_signed(&add).unwrap();
        }
        std::fs::write(dir.path().join("access").join("owner-device.pkcs8"), dev_pkcs8.as_ref()).unwrap();
        let store = filament_peerloop::recv::store::DeviceStore::open(dir.path());
        let cert = filament_id::DeviceCert::certify_with(&dev_kp, me, filament_id::now_secs(), 86_400).unwrap();
        std::fs::create_dir_all(store.local_device_cert_path().parent().unwrap()).unwrap();
        std::fs::write(
            store.local_device_cert_path(),
            serde_json::json!({"name": "mac", "cert": cert.to_json()}).to_string(),
        ).unwrap();

        // Only `device-cert.json` exists in `identity/`.
        let id_entries: Vec<_> = std::fs::read_dir(dir.path().join("identity"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(id_entries, vec!["device-cert.json"]);

        assert_eq!(owner_authority(dir.path()), OwnerAuthority::OwnerDevice);
        assert_eq!(owner_pub(dir.path()), Some(dev_pub));
        assert!(load_owner_device_signer(dir.path()).is_ok());
        // The daemon asks these on every loop pass: over an unchanged store
        // they read nothing and verify nothing (one verified read answers
        // them all; before, each call re-read and re-verified the whole log).
        let verified = filament_peerloop::access_store::objects_verified_in_process();
        for _ in 0..20 {
            assert_eq!(owner_pub(dir.path()), Some(dev_pub));
            assert_eq!(owner_authority(dir.path()), OwnerAuthority::OwnerDevice);
            assert!(load_owner_device_signer(dir.path()).is_ok());
        }
        assert_eq!(
            filament_peerloop::access_store::objects_verified_in_process() - verified,
            0,
            "owner authority re-verified an unchanged store"
        );
        // A History record (what this device admitted) changes no decision:
        // the answers stand, nothing is computed again. Every served command
        // appends one, and each used to recompute them.
        let computed = filament_peerloop::owner_authority::answers_computed_in_thread();
        ps.append_history(&me, filament_id::now_secs(), [7u8; 32], "shell", "allowed", |m| {
            store.overlay_key().sign(m).unwrap().to_vec()
        })
        .unwrap()
        .expect("a history record was appended");
        for _ in 0..5 {
            assert_eq!(owner_pub(dir.path()), Some(dev_pub));
            assert_eq!(owner_authority(dir.path()), OwnerAuthority::OwnerDevice);
        }
        assert_eq!(
            filament_peerloop::owner_authority::answers_computed_in_thread() - computed,
            0,
            "an audit record made owner authority compute its answers again"
        );

        // Touch ID Passkey `held_on` this device is live in the registry.
        let ps = PersistentAccessStore::open(dir.path()).unwrap();
        let now = filament_peerloop::access_store::effective_now(
            filament_peerloop::access_store::now_utc_secs(),
            ps.store(),
            Some(&me),
            ps.local_state(),
        );
        let b = bridge_store(ps.store(), Some(&me), ps.local_state(), Default::default(), Default::default(), Vec::new(), now);
        let engine = b.engine(now);
        let (live, declared) = engine.credential(&cred_id(&touch_pk));
        assert!(live, "Touch ID Passkey held_on must be live in registry");
        assert_eq!(declared.and_then(|(_, h)| h), Some(device_id(&me)));
    }

    #[test]
    fn no_legacy_user_key_anywhere() {
        let needles = [
            concat!("U", "serKey"),
            concat!("user_k", "ey_path"),
            concat!("identity", ".ed25519"),
            concat!("load_ow", "ner_key"),
            concat!("ensure_us", "er_key"),
            concat!("PlatformKey", "Store"),
            concat!("RootKey", "Store"),
            concat!("LegacyU", "serKey"),
        ];
        let mut hits = Vec::new();
        let mut scanned = 0;
        for ext in ["rs", "kt", "sh", "py", "toml", "md"] {
            for (rel, path) in tunlion_source_scan::workspace_files_with(&["crates", "cli", "android", "scripts"], ext) {
                let text = tunlion_source_scan::read(&path);
                scanned += 1;
                for (idx, line) in text.lines().enumerate() {
                    for n in needles {
                        if line.contains(n) {
                            hits.push(format!("{}:{}: {}", rel, idx + 1, n));
                        }
                    }
                }
            }
        }
        assert!(scanned > 0, "guard scanned zero files");
        assert!(hits.is_empty(), "legacy user-key references remain:\n{}", hits.join("\n"));
    }
}
