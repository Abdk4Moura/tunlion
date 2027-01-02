//! Single owner of owner-authority resolution and owner-device signer loading.
//!
//! Every caller that asks "what owner authority does this device hold?", "what
//! is the mesh owner public key?", "what is the root fingerprint?", or "load
//! the local owner-device signer" goes through this module.

use std::path::Path;
use std::sync::Arc;

use tunlion_objects::DeviceKey;
use tunlion_objects::{CredKind, Kind, Object, PublicKey};

use crate::access_store::{
    bridge_store, cred_id, device_id, effective_now, now_utc_secs, PersistentAccessStore,
};
use crate::own_enrol::claimed_name;
use crate::recv::store::DeviceStore;

/// Owner authority this device can exercise, read exclusively from the
/// owner-key registry (`PersistentAccessStore` `held_on` records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerAuthority {
    /// Live `CredKind::Device` (`owner-device`) credential held on this device.
    OwnerDevice,
    /// Live `CredKind::Passkey` (Touch ID / chip key) held on this device.
    PasskeyHere,
    /// Blank device: no joined cert file and no rooted access store yet.
    Bootstrap,
    /// No authority here; live credentials are held on these named devices.
    Elsewhere(Vec<String>),
    /// Joined-only device with no owner authority reachable here or elsewhere.
    None,
}

impl OwnerAuthority {
    /// Whether this device may honour "Another device I own" and enrol.
    pub fn can_enrol_own_device(&self) -> bool {
        matches!(self, Self::OwnerDevice | Self::PasskeyHere | Self::Bootstrap)
    }

    /// Whether this device currently holds a live owner credential here
    /// (excluding `Bootstrap`, `Elsewhere`, and `None`).
    pub fn holds_authority_here(&self) -> bool {
        matches!(self, Self::OwnerDevice | Self::PasskeyHere)
    }
}

/// Errors returned when loading the local owner-device signer or opening the
/// rooted access store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerSignerError {
    /// Access store could not be opened.
    Io(String),
    /// Device key or signer file is missing or malformed.
    Identity(String),
    /// Device holds no live owner-device credential in the registry.
    Refused(String),
}

impl std::fmt::Display for OwnerSignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(s) | Self::Identity(s) | Self::Refused(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for OwnerSignerError {}

fn self_device(dir: &Path) -> Option<DeviceKey> {
    DeviceStore::open(dir).overlay_key().public_key_bytes().ok()
}

fn short(key: &DeviceKey) -> String {
    hex::encode(&key[..4])
}

fn device_label(dir: &Path, key: &DeviceKey) -> String {
    let named = DeviceStore::open(dir)
        .devices_snapshot()
        .ok()
        .and_then(|records| {
            records.iter().find_map(|r| {
                let cert = crate::recv::store::record_cert(&r)?;
                (cert.device_pub == *key).then(|| crate::recv::store::record_label(&r).map(claimed_name))?
            })
        });
    format!("{} ({})", named.unwrap_or_else(|| "a device".into()), short(key))
}

fn is_rooted(ps: &PersistentAccessStore) -> bool {
    ps.store().of_kind(Kind::Genesis).next().is_some()
}

/// The store in `dir`, `None` when it holds no store files. Every question
/// this module answers is a READ, so it reads through the process's one
/// verified read (`open_shared`): handed out from memory while the store's
/// files are unchanged, and after a change only the appended objects are
/// verified. The daemon asks these on every loop pass (the arm gate, the
/// overlay's role, the device records); a full open per call re-read and
/// re-verified the whole object log each time, which was the idle spin.
fn open_any(dir: &Path) -> Result<Option<Arc<PersistentAccessStore>>, OwnerSignerError> {
    if !PersistentAccessStore::has_files(dir) {
        return Ok(None);
    }
    let ps = PersistentAccessStore::open_shared(dir).map_err(|e| {
        OwnerSignerError::Io(format!(
            "the access store in {} could not be opened: {e:#}",
            dir.display()
        ))
    })?;
    Ok(Some(ps))
}

fn open_rooted(dir: &Path) -> Result<Option<Arc<PersistentAccessStore>>, OwnerSignerError> {
    Ok(open_any(dir)?.filter(|ps| is_rooted(ps)))
}

fn owner_device_signer_matches(dir: &Path, expected: &PublicKey) -> bool {
    use ring::signature::KeyPair as _;
    let path = dir.join("access").join("owner-device.pkcs8");
    let Ok(bytes) = crate::recv::store::loop_facts::held_or_disk(&path) else {
        return false;
    };
    let Ok(kp) = ring::signature::Ed25519KeyPair::from_pkcs8(&bytes) else {
        return false;
    };
    let Ok(pub_bytes): Result<[u8; 32], _> = kp.public_key().as_ref().try_into() else {
        return false;
    };
    *expected == PublicKey::ed25519(pub_bytes)
}

/// The files, under the config dir, that decide whether this device holds the
/// owner's authority (the signer key and the passkey pair), so a reader that
/// caches what depends on them watches exactly these.
/// Whether `path` is one of the owner-authority files. Their writers (a
/// platform helper sealing a passkey) do not all replace by rename, so they
/// are never served from the shared reader's cache by file identity.
pub(crate) fn is_authority_file(path: &Path) -> bool {
    AUTHORITY_FILES.iter().any(|f| path.ends_with(f))
}

pub const AUTHORITY_FILES: [&str; 4] =
    ["access/owner-device.pkcs8", "access/touchid-key.bin", "access/touchid-key.pub", "access/phone-chip-key.pub"];

/// Whether the sealed passkey file exists and its public half equals `expected`.
pub fn passkey_files_match(
    dir: &Path,
    sealed_file: &str,
    pub_file: &str,
    expected: &PublicKey,
) -> bool {
    let access = dir.join("access");
    if !access.join(sealed_file).is_file() {
        return false;
    }
    let Ok(raw) = crate::recv::store::loop_facts::held_or_disk_text(&access.join(pub_file)) else {
        return false;
    };
    let Ok(bytes) = hex::decode(raw.trim()) else {
        return false;
    };
    bytes.len() == 33
        && *expected
            == PublicKey {
                alg: tunlion_objects::Alg::P256,
                key: bytes,
            }
}

/// Whether this Mac's sealed Touch ID key is the passkey `expected` (its
/// files under `access/`). Only the files: whether this build can sign with
/// it is the registered signer's answer.
pub fn touchid_files_match(dir: &Path, expected: &PublicKey) -> bool {
    passkey_files_match(dir, "touchid-key.bin", "touchid-key.pub", expected)
}

/// The platform's answer to "can this program sign, now, with the passkey
/// `key` held on the device whose config dir is `dir`": the CLI's is its
/// Touch ID helper this build pins with the key's files here; the phone
/// core's is its chip key. A program that carries no passkey signer
/// registers none, and no passkey counts as held here for it.
pub type PasskeySigner = fn(&Path, &PublicKey) -> bool;

static PASSKEY_SIGNER: std::sync::RwLock<Option<PasskeySigner>> = std::sync::RwLock::new(None);

/// Register the program's passkey signer ([`PasskeySigner`]), once at
/// start, before any owner question is asked.
pub fn register_passkey_signer(signer: PasskeySigner) {
    *PASSKEY_SIGNER.write().unwrap_or_else(|e| e.into_inner()) = Some(signer);
}

fn passkey_signer_matches(dir: &Path, expected: &PublicKey) -> bool {
    let signer = *PASSKEY_SIGNER.read().unwrap_or_else(|e| e.into_inner());
    signer.is_some_and(|f| f(dir, expected))
}

/// One of the owner's credentials as declared held on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKey {
    pub key: PublicKey,
    pub kind: CredKind,
    /// It counts now. A declaration naming this device whose credential
    /// does not count (frozen, removed, not yet declared by itself) is
    /// listed with `live: false`.
    pub live: bool,
}

/// The owner credentials declared as held on `me`: THE holder rule. A live
/// credential is held here when the engine's deciding declaration names
/// `me`; one that does not count is listed when a declaration of it names
/// `me`. A credential declared held on no device (a roaming security key,
/// a passkey added by its public key) is held on no device, never here.
pub fn keys_held_here(ps: &PersistentAccessStore, me: &DeviceKey) -> Vec<HeldKey> {
    let me_id = device_id(me);
    let now = effective_now(now_utc_secs(), ps.store(), Some(me), ps.local_state());
    let b = bridge_store(ps.store(), Some(me), ps.local_state(), Default::default(), Default::default(), Vec::new(), now);
    let engine = b.engine(now);
    let mut out: Vec<HeldKey> = Vec::new();
    for (_, s) in ps.store().iter() {
        let (Object::Genesis { cred } | Object::CredAdd { cred }) = &s.object else { continue };
        if out.iter().any(|h| h.key == cred.key) {
            continue;
        }
        let (live, declared) = engine.credential(&cred_id(&cred.key));
        let declared_here = declared.and_then(|(_, h)| h).as_deref() == Some(me_id.as_str());
        let named_here = cred.held_on.as_ref() == Some(me);
        if declared_here && live || !live && (declared_here || named_here) {
            out.push(HeldKey { key: cred.key.clone(), kind: cred.kind, live });
        }
    }
    out
}

/// Which owner key this device can sign with now: THE answer to "does this
/// device hold an owner key". Every reader asks it (the owner's authority
/// here, the signer loaders, request cards, `owner list --json`, the phone
/// core); none decides it from the credentials again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerKeyHere {
    /// The owner-device key (rank 1): a live `Device` credential held here
    /// whose key file is here.
    pub device_key: bool,
    /// A passkey (rank 2) held here that this program's registered signer
    /// can sign with now: this Mac's Touch ID key, the phone's chip key.
    pub passkey: Option<PublicKey>,
}

impl OwnerKeyHere {
    /// Any owner key signs here.
    pub fn any(&self) -> bool {
        self.device_key || self.passkey.is_some()
    }
}

/// [`OwnerKeyHere`] for the device `me` over the store `ps`, with the key
/// files in `dir`.
pub fn owner_key_here_for(dir: &Path, ps: &PersistentAccessStore, me: &DeviceKey) -> OwnerKeyHere {
    let mut here = OwnerKeyHere::default();
    for k in keys_held_here(ps, me).into_iter().filter(|k| k.live) {
        match k.kind {
            CredKind::Device if owner_device_signer_matches(dir, &k.key) => here.device_key = true,
            CredKind::Passkey if here.passkey.is_none() && passkey_signer_matches(dir, &k.key) => here.passkey = Some(k.key),
            _ => {}
        }
    }
    here
}

/// [`OwnerKeyHere`] for this device (its key in `dir`).
pub fn owner_key_here(dir: &Path) -> OwnerKeyHere {
    match open_any(dir) {
        Ok(opened) => owner_key_here_in(dir, opened.as_deref()),
        Err(_) => OwnerKeyHere::default(),
    }
}

/// [`owner_key_here`] over the access store the caller already opened.
pub fn owner_key_here_in(dir: &Path, opened: Option<&PersistentAccessStore>) -> OwnerKeyHere {
    static ANSWERS: Answers<OwnerKeyHere> = std::sync::Mutex::new(None);
    let Some(ps) = opened.filter(|ps| is_rooted(ps)) else {
        return OwnerKeyHere::default();
    };
    remembered(&ANSWERS, dir, ps, || match self_device(dir) {
        Some(me) => owner_key_here_for(dir, ps, &me),
        None => OwnerKeyHere::default(),
    })
}

/// True only when `path` is proven not to exist (any other metadata error is not absence).
pub fn is_proven_absent(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Answer what owner authority this device can exercise, from the owner-key
/// registry (`held_on` records) and local signer availability.
/// Fails closed on any store or key read error; returns `Bootstrap` only on
/// a proven blank state.
pub fn owner_authority(dir: &Path) -> OwnerAuthority {
    match open_any(dir) {
        Ok(opened) => owner_authority_in(dir, opened.as_deref()),
        Err(_) => OwnerAuthority::None,
    }
}

/// What an answer of this module was computed from: the store's objects and
/// local state, and the files beside it that decide whether a credential is
/// held here (the device key, the signer and passkey files, the device
/// records that name a holder elsewhere).
#[derive(Clone, PartialEq)]
struct AnswerInputs {
    /// The store's decisions ([`PersistentAccessStore::decision_print`]):
    /// an audit record appended for every served command changes nothing.
    decisions: tunlion_objects::Hash,
    files: Vec<Option<(u64, Option<std::time::SystemTime>, Option<u64>)>>,
    records: Option<crate::recv::store::StatePrint>,
}

impl AnswerInputs {
    fn of(dir: &Path, ps: &PersistentAccessStore) -> Self {
        let print = |path: std::path::PathBuf| {
            let meta = std::fs::metadata(path).ok()?;
            #[cfg(unix)]
            let ino = Some(std::os::unix::fs::MetadataExt::ino(&meta));
            #[cfg(not(unix))]
            let ino = None;
            Some((meta.len(), meta.modified().ok(), ino))
        };
        let store = DeviceStore::open(dir);
        let mut files: Vec<_> = AUTHORITY_FILES.iter().map(|f| print(dir.join(f))).collect();
        files.push(print(store.overlay_key().path().to_path_buf()));
        AnswerInputs { decisions: ps.decision_print(), files, records: store.records_print() }
    }
}

/// How long an answer stands without its inputs changing: a credential's
/// liveness is judged at a time, so the answer is judged again at least
/// this often.
const ANSWER_FRESH: std::time::Duration = std::time::Duration::from_secs(5);

thread_local! {
    static ANSWERS_COMPUTED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many answers the calling thread computed rather than remembered.
pub fn answers_computed_in_thread() -> u64 {
    ANSWERS_COMPUTED.with(|n| n.get())
}

type Answers<T> = std::sync::Mutex<Option<std::collections::HashMap<std::path::PathBuf, (AnswerInputs, std::time::Instant, T)>>>;

/// The answer `compute` gives for this store and these files, computed once
/// per change of them (or per [`ANSWER_FRESH`]). The daemon asks the owner's
/// authority and key many times a second (the device records, the pending
/// channels, the overlay's role); each answer built the access engine over
/// the whole store again.
fn remembered<T: Clone>(answers: &'static Answers<T>, dir: &Path, ps: &PersistentAccessStore, compute: impl FnOnce() -> T) -> T {
    let inputs = AnswerInputs::of(dir, ps);
    {
        let guard = answers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, at, answer)) = guard.as_ref().and_then(|m| m.get(dir)) {
            if *seen == inputs && at.elapsed() < ANSWER_FRESH {
                return answer.clone();
            }
        }
    }
    ANSWERS_COMPUTED.with(|n| n.set(n.get() + 1));
    let answer = compute();
    let mut guard = answers.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(Default::default);
    if map.len() >= 128 && !map.contains_key(dir) {
        map.clear();
    }
    map.insert(dir.to_path_buf(), (inputs, std::time::Instant::now(), answer.clone()));
    answer
}

/// [`owner_authority`] over the access store the caller already opened
/// (`None`: this device holds no store files). A caller that asks several
/// questions of one store opens it once.
pub fn owner_authority_in(dir: &Path, opened: Option<&PersistentAccessStore>) -> OwnerAuthority {
    static ANSWERS: Answers<OwnerAuthority> = std::sync::Mutex::new(None);
    match opened.filter(|ps| is_rooted(ps)) {
        Some(ps) => remembered(&ANSWERS, dir, ps, || owner_authority_computed(dir, opened)),
        None => owner_authority_computed(dir, opened),
    }
}

fn owner_authority_computed(dir: &Path, opened: Option<&PersistentAccessStore>) -> OwnerAuthority {
    let store = DeviceStore::open(dir);
    let ps = match opened.filter(|ps| is_rooted(ps)) {
        Some(ps) => ps,
        None => {
            let blank = !PersistentAccessStore::has_files(dir)
                && is_proven_absent(&dir.join("access"))
                && is_proven_absent(&store.local_device_cert_path());
            return if blank {
                OwnerAuthority::Bootstrap
            } else {
                OwnerAuthority::None
            };
        }
    };
    let Some(me) = self_device(dir) else {
        return OwnerAuthority::None;
    };
    let here = owner_key_here_in(dir, Some(ps));
    if here.device_key {
        return OwnerAuthority::OwnerDevice;
    }
    if here.passkey.is_some() {
        return OwnerAuthority::PasskeyHere;
    }
    // Held on other devices: each live credential whose declaration names
    // a holder that is not this device.
    let me_id = device_id(&me);
    let now = effective_now(now_utc_secs(), ps.store(), Some(&me), ps.local_state());
    let b = bridge_store(ps.store(), Some(&me), ps.local_state(), Default::default(), Default::default(), Vec::new(), now);
    let engine = b.engine(now);
    let mut elsewhere = Vec::new();
    for (_, s) in ps.store().iter() {
        if let Object::Genesis { cred } | Object::CredAdd { cred } = &s.object {
            let (live, declared) = engine.credential(&cred_id(&cred.key));
            let Some(h) = declared.and_then(|(_, h)| h).filter(|h| live && *h != me_id) else { continue };
            if let Some(dk) = crate::access_store::parse_device_id(&h) {
                let label = device_label(dir, &dk);
                if !elsewhere.contains(&label) {
                    elsewhere.push(label);
                }
            }
        }
    }
    if elsewhere.is_empty() {
        OwnerAuthority::None
    } else {
        OwnerAuthority::Elsewhere(elsewhere)
    }
}

/// The mesh owner public key when this device holds live owner authority
/// (`OwnerDevice` or `PasskeyHere`).
///
/// The daemon asks this on every pass of its event loop (the enrolment
/// channel's arm gate, the overlay's names), so it reads through the
/// process's one verified read (`open_shared`): handed out from memory while
/// the store's files are unchanged, it takes no lock then. A full open took
/// the store's lock with no bound on every pass, and another process holding
/// that lock (a CLI command, a stopped process) stopped the loop for as long
/// as it held it.
pub fn owner_pub(dir: &Path) -> Option<[u8; 32]> {
    let opened = open_any(dir).ok()?;
    owner_pub_in(dir, opened.as_deref())
}

/// [`owner_pub`] over the access store the caller already opened.
pub fn owner_pub_in(dir: &Path, opened: Option<&PersistentAccessStore>) -> Option<[u8; 32]> {
    static ANSWERS: Answers<Option<[u8; 32]>> = std::sync::Mutex::new(None);
    match opened.filter(|ps| is_rooted(ps)) {
        Some(ps) => remembered(&ANSWERS, dir, ps, || owner_pub_computed(dir, opened)),
        None => owner_pub_computed(dir, opened),
    }
}

fn owner_pub_computed(dir: &Path, opened: Option<&PersistentAccessStore>) -> Option<[u8; 32]> {
    use ring::signature::KeyPair as _;
    match owner_authority_in(dir, opened) {
        OwnerAuthority::OwnerDevice => {
            let ps = opened.filter(|p| is_rooted(p))?;
            let kp = load_owner_device_signer_in(dir, ps).ok()?;
            kp.public_key().as_ref().try_into().ok()
        }
        OwnerAuthority::PasskeyHere => {
            let ps = opened.filter(|p| is_rooted(p))?;
            let me = self_device(dir)?;
            let now = effective_now(now_utc_secs(), ps.store(), Some(&me), ps.local_state());
            let b = bridge_store(
                ps.store(),
                Some(&me),
                ps.local_state(),
                Default::default(),
                Default::default(),
                Vec::new(),
                now,
            );
            let engine = b.engine(now);
            let found = ps.store().iter().find_map(|(_, s)| match &s.object {
                Object::Genesis { cred } | Object::CredAdd { cred }
                    if matches!(cred.kind, CredKind::Device | CredKind::Phrase)
                        && engine.credential(&cred_id(&cred.key)).0 =>
                {
                    cred.key.device_key()
                }
                _ => None,
            });
            found
        }
        _ => None,
    }
}

/// The mesh root fingerprint (`owner_fingerprint(&genesis_pk)`), if this
/// device holds live owner authority in the registry.
pub fn root_fingerprint(dir: &Path) -> Option<[u8; 32]> {
    if !matches!(
        owner_authority(dir),
        OwnerAuthority::OwnerDevice | OwnerAuthority::PasskeyHere
    ) {
        return None;
    }
    let ps = open_rooted(dir).ok().flatten()?;
    Some(*ps.store().root())
}

/// Load the local `owner-device.pkcs8` Ed25519 signer, verifying in one pass
/// that it is a live `CredKind::Device` credential `held_on` this device in
/// `PersistentAccessStore`.
pub fn load_owner_device_signer(
    dir: &Path,
) -> Result<ring::signature::Ed25519KeyPair, OwnerSignerError> {
    let ps = open_rooted(dir)?.ok_or_else(|| {
        OwnerSignerError::Refused("this device has no rooted owner-key registry".into())
    })?;
    load_owner_device_signer_in(dir, &ps)
}

/// The owner-device signer in `dir`, when it signs for the device `me`
/// ([`OwnerKeyHere::device_key`]); `None` otherwise.
pub fn owner_device_signer_for(
    dir: &Path,
    ps: &PersistentAccessStore,
    me: &DeviceKey,
) -> Option<ring::signature::Ed25519KeyPair> {
    if !owner_key_here_for(dir, ps, me).device_key {
        return None;
    }
    let bytes = crate::recv::store::loop_facts::held_or_disk(&dir.join("access").join("owner-device.pkcs8")).ok()?;
    ring::signature::Ed25519KeyPair::from_pkcs8(&bytes).ok()
}

/// [`load_owner_device_signer`] over a store the caller already holds open
/// (the daemon's access tick signs inside the store's own lane).
pub fn load_owner_device_signer_in(
    dir: &Path,
    ps: &PersistentAccessStore,
) -> Result<ring::signature::Ed25519KeyPair, OwnerSignerError> {
    use ring::signature::KeyPair as _;
    let me = self_device(dir)
        .ok_or_else(|| OwnerSignerError::Identity("this device has no device key".into()))?;
    let path = dir.join("access").join("owner-device.pkcs8");
    let bytes = crate::recv::store::loop_facts::held_or_disk(&path).map_err(|_| {
        OwnerSignerError::Refused("this device holds no owner-device signing key".into())
    })?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&bytes)
        .map_err(|_| OwnerSignerError::Identity("owner-device.pkcs8 is corrupt".into()))?;
    let _: [u8; 32] = kp
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| OwnerSignerError::Identity("bad owner-device public key".into()))?;
    let live_here = owner_key_here_for(dir, ps, &me).device_key;
    if !live_here {
        return Err(OwnerSignerError::Refused(
            "owner-device.pkcs8 is not a live owner credential held on this device".into(),
        ));
    }
    Ok(kp)
}
