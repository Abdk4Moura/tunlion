//! The device and identity stores, with an explicit root.
//!
//! This is the host-neutral half of what the receive dispatch asks for through
//! [`RecvStore`](crate::recv::ports::RecvStore): `devices.json` and the
//! identity-side records that live beside it. Every entry point is a method on
//! a [`DeviceStore`] built from an explicit directory, and the only filesystem
//! dependency is that directory. Nothing here reads `TUNLION_CONFIG_DIR`,
//! `directories`, a process-global path or a process-global cache.
//!
//! The CLI is a thin adapter over this module: `cli/src/devices_store.rs`
//! constructs one `DeviceStore` on the process config directory and forwards,
//! so production keeps one implementation while an embedder (Core) can pass its
//! own config directory.
//!
//! What moves here, verbatim in behaviour:
//!
//! * the locked atomic read/modify/write of `devices.json` and its pure
//!   record-merge rules (`upsert_peer_record`, `refuse_unowned_rewrite`,
//!   `free_device_name`, `insert_new_peer_record`, `place_joined_owner`);
//! * the store reads used by the dispatch and by identity resolution
//!   (`device_cert_for`, `devices_find_by_device_pub`,
//!   `device_cert_revoked`, `devices_load`, `any_shell_grant`);
//! * the store mutations behind the `RecvStore` port (`devices_touch`,
//!   `devices_remove`, `devices_sweep_lapsed`, `mark_lapsed_now`,
//!   `mark_bounded_cap_source`, `promote_provisional_identity`, the capability
//!   store's owner-signed ops);
//! * the identity-side files: the provisional identity record, the local
//!   device certificate record, and the owner key discovered through an
//!   explicit [`access store`].
//!
//! The persistence formats are unchanged: `devices.json` is still a JSON array
//! of records with the same field names, the local certificate is still `identity/device-cert.json`, the
//! provisional records are still `provisional_<name>.json`, and writes still go
//! through the shared owner-only atomic writer (`secret-write`).
//!
//! Deliberately NOT here: certificate verification policy itself (that stays in
//! `filament-id`), access decisions (the access engine's), and the
//! protocol lifecycle handlers (proof/expose/renew/enrol), which need the
//! overlay signing key and the process-local enrollment/nonce/burn state. Those
//! remain on the `RecvIdentity` adapter and are the exact remaining obstacle to
//! a non-CLI `CoreHost`.

use anyhow::{Context, Result};
use filament_cap::capability::PrincipalKind;
#[cfg(test)]
use filament_cap::capability::now_secs as cap_now_secs;
use filament_id::{now_secs, DeviceCert};
use serde_json::{json, Value};
use std::io;
use std::sync::Arc;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod loop_facts;
mod invitations;
mod records;
mod revocations;
mod transfers;

pub use invitations::{
    admit_invitation_use, invitation_ledger_at, invitation_withdrawn_at, record_invitation_use_at,
    withdraw_invitation_at, ARMED_FILE, ARMED_LOCK_FILE, ArmedInvitation, ArmedStore,
    InvitationLedgerEntry, InvitationRefusal, USED_INVITATIONS_FILE, USED_INVITATIONS_LOCK_FILE,
    WITHDRAWN_WIRE_REASON,
};
pub use revocations::{KEY_REVOCATIONS_FILE, KEY_REVOCATIONS_LOCK_FILE, RevocationStore};
pub use transfers::{MAX_TRANSFERS_RECORDS, TRANSFERS_FILE, TransferStore};
pub use records::{
    ceiling_covers, delegated_ceiling, effective_principal_deadline, ephemeral_record_ended, free_device_name,
    insert_new_peer_record, place_joined_owner, principal_from_records, record_is_ephemeral, record_is_temporary, record_bound_key,
    principal_revoked, record_is_revoked, refuse_unowned_rewrite, reinvite_from_record, sanitize_device_name,
    sibling_record_ended, sweep_lapsed, sweep_stale_provisional,
    upsert_peer_record,
    record_cert, record_facts, record_held_name, recorded_overlays, release_removed_record, RecordFacts, record_key, record_key_hex, record_label, record_user_key_hex, set_record_key, set_record_label, LABEL_FIELD,
};

/// The device store's file name, relative to the root.
pub const DEVICES_FILE: &str = "devices.json";
/// How often a liveness stamp (a record's `lastSeen`, the access store's
/// `last_heard` and `seen`) moves on disk at most. They are soft state:
/// losing the last period of them to a crash changes nothing a decision or a
/// person relies on, and writing them with every beat put an fsync in front
/// of every command the device served.
pub const LIVENESS_PERSIST_SECS: u64 = 30;
/// Marks a `devices.json` written once pairings were keyed by device key.
const FORMAT_FILE: &str = "devices.format";
const FORMAT_CURRENT: &str = "pairings-by-key-1";
/// Where an older `devices.json` is kept when pairing starts a new store.
pub const OLD_FORMAT_ASIDE: &str = "devices.json.before-pairings-by-key";
/// The cross-process lock sidecar used for `devices.json` writes.
pub const DEVICES_LOCK_FILE: &str = "devices.json.lock";
/// The local device certificate record, relative to the root.
pub const LOCAL_DEVICE_CERT_FILE: &str = "identity/device-cert.json";
/// How long a provisional identity is worth keeping. It exists to bridge one
/// session's identity proof to that session's overlay announcement, which
/// follows within seconds; an hour is generous.
pub const PROVISIONAL_TTL_SECS: u64 = 3600;
/// The lifetime of one pairing ceremony: a pair code, and a record written for
/// it whose peer has not yet proven its device key. The signaling server's
/// code lifetime is the same ten minutes (backend/app.py CODE_TTL).
pub const PAIR_CEREMONY_SECS: u64 = 600;

/// A record that holds a pair secret, no device key, and a ceremony that has
/// ended: it grants nothing and nothing can bind to it.
fn pending_expired(record: &Value, now: u64) -> bool {
    record["deviceCert"].is_null()
        && record["secret"].as_str().is_some()
        && record["pendingSince"].as_u64().is_some_and(|since| now.saturating_sub(since) >= PAIR_CEREMONY_SECS)
}
/// One structured receive-history row.
///
/// Lives here, not in `recv::files`, because a host that persists receipts
/// without the dispatch feature still needs the shape. The dispatch receive
/// path re-exports it from `recv::files` for its existing callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFileRecord {
    pub time: u64,
    pub peer: Option<String>,
    pub file: String,
    pub stored: Option<String>,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub ok: bool,
}

/// Terminal principal states written to `principalState` on a device record.
pub const PRINCIPAL_STATE_LAPSED: &str = "lapsed";
pub const PRINCIPAL_STATE_REVOKED: &str = "revoked";

/// The three clocks that can end a delegated device's recognition. The binding
/// one is whichever expires first; the state display names it so "X time left"
/// never lies about which bound is actually in charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineClock {
    /// The device certificate's own expiry (`verify` fails past it).
    CertExpiry,
    /// The signed absolute stop (`not_after` from the auth key).
    AbsoluteStop,
    /// The liveness budget (`last_seen + effective_max_offline`).
    LivenessBudget,
}

/// The overlay signing key for one instance, at an explicit path.
///
/// The key is an Ed25519 PKCS8 file used for possession proofs. Loading,
/// generating and signing need only `ring`, not the overlay/announce feature:
/// an Android transfer/shell-client engine needs the key and certificate
/// primitives without pulling in mesh, fleet, mounts or forward serving. The
/// announce wrapper is available under `mesh` via [`OverlayKey::identity`].
#[derive(Clone, Debug)]
pub struct OverlayKey {
    path: PathBuf,
}

/// Set once by a command that only looks: from then on this process makes no
/// overlay key, so a look at a directory leaves it as found.
static KEY_MINT_FORBIDDEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Forbid making an overlay key in this process (a read-only command).
pub fn forbid_key_mint() {
    KEY_MINT_FORBIDDEN.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The overlay key file name, relative to the config root.
pub const OVERLAY_KEY_FILE: &str = "overlay.ed25519";

impl OverlayKey {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn in_dir(dir: &Path) -> Self {
        Self::new(dir.join(OVERLAY_KEY_FILE))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn into_path(self) -> PathBuf {
        self.path
    }

    /// Load the PKCS8 bytes, generating and persisting the key on first use.
    /// Concurrent first-use mints converge on ONE persistent key: the mint
    /// lands create-if-absent and every caller returns the bytes actually
    /// on disk, so an enrolment can never name a key a racing mint replaced.
    pub fn load_pkcs8(&self) -> Result<Vec<u8>> {
        match read_state_bytes(&self.path) {
            Ok(bytes) => Ok(bytes.as_ref().clone()),
            Err(_) if KEY_MINT_FORBIDDEN.load(std::sync::atomic::Ordering::Relaxed) => {
                anyhow::bail!("this device has no key yet; `tunlion setup` or `tunlion join` makes it")
            }
            Err(_) => {
                let rng = ring::rand::SystemRandom::new();
                let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| anyhow::anyhow!("overlay key generation failed"))?;
                secret_write::SecretFile::write_new(&self.path, doc.as_ref())
                    .context("write overlay key")?;
                std::fs::read(&self.path).context("read overlay key after mint")
            }
        }
    }

    pub fn keypair(&self) -> Result<ring::signature::Ed25519KeyPair> {
        let pkcs8 = self.load_pkcs8()?;
        ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| anyhow::anyhow!("overlay key is corrupt"))
    }

    pub fn public_key_bytes(&self) -> Result<[u8; 32]> {
        use ring::signature::KeyPair;
        let keypair = self.keypair()?;
        let mut out = [0u8; 32];
        out.copy_from_slice(keypair.public_key().as_ref());
        Ok(out)
    }

    /// This device's public key if it has one: a look makes no key.
    pub fn existing_public_key_bytes(&self) -> Option<[u8; 32]> {
        use ring::signature::KeyPair;
        let pkcs8 = loop_facts::fs_read(&self.path).ok()?;
        let keypair = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).ok()?;
        let mut out = [0u8; 32];
        out.copy_from_slice(keypair.public_key().as_ref());
        Some(out)
    }

    pub fn sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
        let keypair = self.keypair()?;
        let mut out = [0u8; 64];
        out.copy_from_slice(keypair.sign(msg).as_ref());
        Ok(out)
    }

    /// The overlay announce identity, for the mesh/fleet features.
    #[cfg(any(feature = "mesh", feature = "fleet"))]
    pub fn identity(&self) -> Result<filament_overlay::Identity> {
        filament_overlay::Identity::from_pkcs8(&self.load_pkcs8()?)
    }
}

/// The one error a caller must be able to tell apart: a store file exists but
/// does not parse. The CLI maps it to its `corrupt_state` exit kind; a library
/// embedder gets the same sentence instead of silently treating damage as an
/// empty store.
#[derive(Debug)]
pub struct CorruptStore {
    path: PathBuf,
    why: String,
    backup_exists: bool,
}

impl CorruptStore {
    fn new(path: PathBuf, why: String) -> Self {
        let backup_exists = backup_path(&path).exists();
        Self {
            path,
            why,
            backup_exists,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn into_path(self) -> PathBuf {
        self.path
    }

    /// The full refusal, including how to recover.
    pub fn message(&self) -> String {
        let recover = if self.backup_exists {
            format!(
                "Fix it, or restore the last good copy: cp {} {}",
                backup_path(&self.path).display(),
                self.path.display()
            )
        } else {
            "Fix it, or move it aside to start with an empty one (that forgets what it held)"
                .to_string()
        };
        format!(
            "{} cannot be parsed ({}). It is not read as empty, and nothing writes over it until it is fixed. {recover}",
            self.path.display(),
            self.why
        )
    }
}

impl std::fmt::Display for CorruptStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for CorruptStore {}

/// The frozen rendezvous channel derivation (`filament-pair:` domain). Shared
/// by pairing and fleet; one implementation.
pub fn channel_of(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"filament-pair:");
    h.update(secret.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub use secret_write::create_private_dir_all;

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    path.with_file_name(name)
}

/// Keep the current file as `<name>.bak`, best effort. Never blocks the write
/// it protects.
pub(crate) fn keep_backup(path: &Path) {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if !raw.trim().is_empty() {
            let _ = secret_write::SecretFile::write_str(&backup_path(path), &raw);
        }
    }
}

/// `keep_backup` for `devices.json`, minus every pair secret this write
/// removes. The backup is the last good copy for recovering a damaged store,
/// not an undo: a secret the write drops (a declined remember, a forgotten or
/// re-keyed device) must not survive beside it in `.bak`, or "nothing stored"
/// and "forgot" are untrue on disk. A record keeps its place in the backup
/// while its secret is still held (a rename keeps it), and a record that holds
/// no secret is kept as it was.
fn keep_devices_backup(path: &Path, next: &[Value]) {
    let Ok(raw) = std::fs::read_to_string(path) else { return };
    let Ok(prev) = serde_json::from_str::<Vec<Value>>(&raw) else { return keep_backup(path) };
    if prev.is_empty() {
        return;
    }
    let held: std::collections::HashSet<&str> = next.iter().filter_map(|d| d["secret"].as_str()).collect();
    let kept: Vec<&Value> = prev
        .iter()
        .filter(|d| d["secret"].as_str().is_none_or(|s| held.contains(s)))
        .collect();
    if let Ok(text) = serde_json::to_string_pretty(&kept) {
        let _ = secret_write::SecretFile::write_str(&backup_path(path), &text);
    }
}


#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonArrayBackup {
    Plain,
    Devices,
}

fn read_json_array_checked(path: &Path, label: &str) -> Result<Vec<Value>> {
    crate::test_hooks::trace_store_read("read_json_array_checked");
    // The file as it is on disk now, never a thread's snapshot and never the
    // loop's facts: a writer calls this under the file's lock, where the file's
    // identity is exact (every writer replaces it by a rename under that lock),
    // and a read-modify-write over a stale copy would lose another process's
    // change.
    match loop_facts::disk_text(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map_err(|e| CorruptStore::new(path.to_path_buf(), e.to_string()).into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(anyhow::anyhow!("read {label}: {e}")),
    }
}

/// An exclusive, cross-process lock on a sidecar file. On Unix this is
/// `flock`; on Windows `LockFileEx`; elsewhere it is an ordinary open (the
/// store's own atomic rename still prevents torn writes).
struct StoreLock {
    _file: std::fs::File,
}

impl StoreLock {
    /// Try to take the lock without waiting. `Ok(None)` means another process
    /// holds it; every other failure is an I/O error.
    fn try_acquire(path: &Path) -> io::Result<Option<Self>> {
        #[allow(unused_mut)]
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    return Ok(None);
                }
                return Err(error);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::{
                LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
            let ok = unsafe {
                LockFileEx(
                    handle,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                // ERROR_LOCK_VIOLATION (33): another process holds the lease.
                if error.raw_os_error() == Some(33) {
                    return Ok(None);
                }
                return Err(error);
            }
        }
        Ok(Some(Self { _file: file }))
    }

    fn acquire(path: &Path) -> io::Result<Self> {
        #[allow(unused_mut)]
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::LockFileEx;
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
            let ok = unsafe {
                LockFileEx(
                    handle,
                    windows_sys::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { _file: file })
    }
}

/// Release explicitly, then close. Closing alone is not a release: the lock
/// belongs to the open file description, and a process forked by ANY thread
/// while this guard was alive holds a copy of it until that child execs
/// (close-on-exec acts at exec, not at fork). Until then a dropped lease still
/// read as taken to the next `try_acquire`, and a blocking `acquire` in another
/// process waited for a stranger's exec (#917). Unlocking clears the lock on the
/// description itself, so every copy loses it at once. On Windows the explicit
/// unlock is what the API documents: a lock left to the close is released
/// only after a delay that depends on system resources.
impl Drop for StoreLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            let handle = self._file.as_raw_handle() as HANDLE;
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
            unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped) };
        }
    }
}

/// A held engine lease on one config root. Dropping it releases the lock.
pub struct CoreLease {
    _lock: StoreLock,
}

/// The device and identity store for one config directory.
///
/// `owner_pub` is the key owner-signed capability operations are verified
/// against. It is explicit per instance: the CLI supplies
/// `fleet::my_owner_pub()`, and an embedder supplies the key from its own
/// keystore. `None` means "this instance has no owner key", which makes the two
/// owner-capability reads fail closed (empty / zero), exactly as the CLI did
/// when `my_owner_pub()` was `None`.
/// Store files read once, off the daemon loop, for one synchronous decision
/// on it (`with_read_snapshot`): each file's text, or its read error (absent
/// is `NotFound`). A file it does not hold is read from disk as always.
#[derive(Debug, Default)]
pub struct ReadSnapshot {
    files: std::collections::HashMap<PathBuf, std::result::Result<String, io::ErrorKind>>,
}

impl ReadSnapshot {
    /// Read `paths` now. Blocking: a file read each.
    pub fn read(paths: &[PathBuf]) -> Self {
        let files = paths
            .iter()
            .map(|p| (p.clone(), std::fs::read_to_string(p).map_err(|e| e.kind())))
            .collect();
        ReadSnapshot { files }
    }
}

thread_local! {
    static READ_SNAPSHOT: std::cell::RefCell<Option<std::sync::Arc<ReadSnapshot>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` with every store read on this thread that `snap` covers answered
/// from it instead of the disk. `f` is synchronous, so nothing else can run
/// on this thread while the snapshot is in force (it is restored on return,
/// also on a panic): only the decision it was read for sees it.
pub fn with_read_snapshot<R>(snap: &std::sync::Arc<ReadSnapshot>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<std::sync::Arc<ReadSnapshot>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0.take();
            READ_SNAPSHOT.with(|s| *s.borrow_mut() = prev);
        }
    }
    let prev = READ_SNAPSHOT.with(|s| s.borrow_mut().replace(snap.clone()));
    let _restore = Restore(prev);
    f()
}

/// A store file's text from the snapshot in force on this thread, if it
/// covers `path`.
fn snapshot_read(path: &Path) -> Option<io::Result<String>> {
    READ_SNAPSHOT.with(|s| {
        s.borrow()
            .as_ref()
            .and_then(|snap| snap.files.get(path).cloned())
            .map(|r| r.map_err(io::Error::from))
    })
}

/// Read a store file: from the snapshot in force on this thread, else the
/// process's one reader of that file ([`read_state_bytes`]).
fn config_line_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(char::is_whitespace)?;
        (k == key && !v.trim().is_empty()).then(|| v.trim().to_string())
    })
}

pub(crate) fn read_store_text(path: &Path) -> io::Result<String> {
    snapshot_read(path).unwrap_or_else(|| read_state_text(path))
}

// How many times this thread has opened a state file to read it (a miss in
// `read_state_bytes`): what a guard counts to hold readers to one read per
// change.
thread_local! {
    static STATE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The state-file reads the calling thread has made from disk.
pub fn state_reads_in_thread() -> u64 {
    STATE_READS.with(|n| n.get())
}

/// The one reader of a state file (`devices.json`, `devices.format`, the
/// device key, the config, the fleet secret, the certificate) for every
/// reader in this process: the bytes as last read, handed out while the
/// file's identity (inode, length, modification time; one stat) is
/// unchanged, and read again only after a change. Every writer of these
/// files replaces them by an atomic rename, so a write is always a new
/// inode. The daemon's loop and store lane ask for these files many times a
/// second; each used to open and parse the file again (dovm: devices.json
/// about 110 times a second at rest).
pub(crate) fn read_state_bytes(path: &Path) -> io::Result<Arc<Vec<u8>>> {
    // The daemon's loop reads its facts, never the disk (loop_facts.rs).
    if let Some(held) = loop_facts::serve_bytes(path) {
        return held;
    }
    read_state_disk(path)
}

/// Write a state file the readers above serve (atomic, owner-only), and tell
/// the loop's facts when the loop itself wrote it: every writer of such a
/// file goes through here.
pub(crate) fn write_state(path: &Path, text: &str) -> io::Result<()> {
    let written = secret_write::SecretFile::write_str(path, text);
    crate::state_watch::changed(path);
    if written.is_ok() {
        loop_facts::note_written(path);
    }
    written
}

/// [`read_state_bytes`] from the disk (the reader's own cache by file
/// identity), whatever task asks: what builds the loop's facts.
pub(crate) fn read_state_disk(path: &Path) -> io::Result<Arc<Vec<u8>>> {
    // In the daemon (change events on), a read held since no change event is
    // served without asking the disk at all (crate::state_watch).
    let generation = crate::state_watch::generation(path);
    {
        let guard = STATE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, bytes, at)) = guard.as_ref().and_then(|m| m.get(path)) {
            if crate::state_watch::trusted(path, *at) && *at == generation {
                return Ok(bytes.clone());
            }
        }
    }
    let meta = std::fs::metadata(path)?;
    let print = state_print(&meta);
    {
        let mut guard = STATE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, bytes, at)) = guard.as_mut().and_then(|m| m.get_mut(path)) {
            if *seen == print {
                *at = generation;
                crate::state_watch::watch(path);
                return Ok(bytes.clone());
            }
        }
    }
    STATE_READS.with(|n| n.set(n.get() + 1));
    let bytes = Arc::new(std::fs::read(path)?);
    // Keyed by what was stat'ed BEFORE the read: a write between the two is
    // a new inode, seen by the next call's stat and read then; and by the
    // change generation taken before the stat, so a change event during the
    // read leaves it untrusted.
    state_cache_insert_at(path, print, bytes.clone(), generation);
    crate::state_watch::watch(path);
    Ok(bytes)
}

/// The bytes of a state file for a reader outside this crate (the CLI's
/// settings), on any task: the one reader's held bytes, re-read only after a
/// change event in the daemon. Never the loop's facts: a change another
/// process makes is seen as soon as the watcher sees it, not at the facts'
/// next refresh.
pub fn read_state_shared(path: &Path) -> io::Result<Arc<Vec<u8>>> {
    read_state_disk(path)
}

/// This process changed `path` (by its own write): the next read asks the
/// disk. Every writer of a state file outside [`write_state`] calls it
/// before it returns.
pub fn state_changed(path: &Path) {
    crate::state_watch::changed(path);
}

/// A state file's identity as the one reader keys it.
pub type StatePrint = (u64, u64, u64, Option<SystemTime>);
static STATE_CACHE: std::sync::Mutex<Option<std::collections::HashMap<PathBuf, (StatePrint, Arc<Vec<u8>>, u64)>>> =
    std::sync::Mutex::new(None);

/// A state file's identity: device, inode, length, modification time.
fn state_print(meta: &std::fs::Metadata) -> StatePrint {
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    };
    // Elsewhere the length and modification time alone: a write there is a
    // rename as well, which sets a new modification time.
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    (dev, ino, meta.len(), meta.modified().ok())
}

fn state_cache_insert(path: &Path, print: StatePrint, bytes: Arc<Vec<u8>>) {
    // A write this process made: a change, so the generation moves on and
    // the held bytes are trusted only from it.
    crate::state_watch::changed(path);
    let generation = crate::state_watch::generation(path);
    state_cache_insert_at(path, print, bytes, generation);
}

fn state_cache_insert_at(path: &Path, print: StatePrint, bytes: Arc<Vec<u8>>, generation: u64) {
    let mut guard = STATE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(Default::default);
    if map.len() >= 1024 && !map.contains_key(path) {
        map.clear();
    }
    map.insert(path.to_path_buf(), (print, bytes, generation));
}

/// Tell the one reader what this process just wrote to `path` (by an atomic
/// replace, under the file's lock): the next read is answered from it, keyed
/// on the new file's identity, instead of reading the file back.
pub(crate) fn note_state_written(path: &Path, bytes: Vec<u8>) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() == bytes.len() as u64 {
            state_cache_insert(path, state_print(&meta), Arc::new(bytes));
        }
    }
}

/// [`read_state_bytes`] as text.
pub(crate) fn read_state_text(path: &Path) -> io::Result<String> {
    let bytes = read_state_bytes(path)?;
    String::from_utf8(bytes.as_ref().clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[derive(Clone, Debug)]
pub struct DeviceStore {
    root: PathBuf,
    owner_pub: Option<[u8; 32]>,
}

/// What `key` is to the mesh the opened store `ps` holds, for the device
/// `me` at `now`: the ONE reading the store's owners ([`DeviceStore::mesh_standing`]
/// and the listing over an already opened store) share.
fn standing_in(
    ps: &crate::access_store::PersistentAccessStore,
    me: Option<&[u8; 32]>,
    key: &[u8; 32],
    now: u64,
) -> crate::access_store::Standing {
    crate::access_store::standing_of(ps.store(), me, ps.local_state(), key, now)
}

impl DeviceStore {
    /// Open the store rooted at `root`. Does not create or read anything.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            owner_pub: None,
        }
    }

    /// Set the owner key this instance verifies owner-signed capability ops
    /// against. Omit for a device that holds no owner key.
    pub fn with_owner_pub(mut self, owner_pub: Option<[u8; 32]>) -> Self {
        self.owner_pub = owner_pub;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Take the same-root engine election (`up.lock`) without waiting. A
    /// competing Core or CLI daemon on this config makes this return `None`, so
    /// only one engine serves a root.
    pub fn try_acquire_engine_lease(&self) -> io::Result<Option<CoreLease>> {
        create_private_dir_all(&self.root)?;
        Ok(StoreLock::try_acquire(&self.root.join("up.lock"))?
            .map(|lock| CoreLease { _lock: lock }))
    }

    pub fn overlay_key(&self) -> OverlayKey {
        OverlayKey::in_dir(&self.root)
    }

    /// The identity of the device records file (`None`: absent), for a
    /// reader that remembers an answer drawn from them.
    pub fn records_print(&self) -> Option<StatePrint> {
        std::fs::metadata(self.devices_path()).ok().map(|m| state_print(&m))
    }

    pub fn devices_path(&self) -> PathBuf {
        self.root.join(DEVICES_FILE)
    }

    /// The exact two store files the revocation sweep compares: `devices.json`
    /// and the key-revocation block. `None` means unreadable or malformed, so a
    /// sweep must do nothing rather than treat it as "everything was removed".
    /// Missing files are empty content, not an error.
    pub fn revocation_snapshot(&self) -> Option<(String, String)> {
        crate::test_hooks::trace_store_read("revocation_snapshot");
        let read_or_empty = |path: &Path| -> Option<String> {
            match read_state_text(path) {
                Ok(content) => Some(content),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Some(String::new()),
                Err(_) => None,
            }
        };
        let devices = read_or_empty(&self.devices_path())?;
        if !devices.trim().is_empty()
            && !matches!(serde_json::from_str::<Value>(&devices), Ok(Value::Array(_)))
        {
            return None;
        }
        let revoked = read_or_empty(&RevocationStore::open(&self.root).path())?;
        Some((devices, revoked))
    }

    /// Remove from `held` every pair whose secret the current store no longer
    /// holds, returning the removed SECRETS. An unreadable store removes
    /// nothing: absence of evidence is not a removal. Matching is on the
    /// secret, the fact that proves, never on the display name.
    pub fn prune_held(&self, held: &mut Vec<(String, String)>) -> std::collections::HashSet<String> {
        // Parse the SAME snapshot that decided the sweep may run. Re-reading the
        // store here let a file change between the two reads prune everything.
        let Some((devices, _)) = self.revocation_snapshot() else {
            return std::collections::HashSet::new();
        };
        let records: Vec<Value> = if devices.trim().is_empty() {
            Vec::new()
        } else {
            match serde_json::from_str(&devices) {
                Ok(records) => records,
                Err(_) => return std::collections::HashSet::new(),
            }
        };
        // A matching secret keeps its trust but follows the store's CURRENT
        // name: the held name keys certificates, grants and dialing one layer
        // down, so a rename must not let an old name resolve a new record.
        let current: std::collections::HashMap<String, String> = records
            .iter()
            .filter_map(|record| {
                let name = record_label(&record)?.to_string();
                let secret = record["secret"].as_str()?.to_string();
                Some((secret, name))
            })
            .collect();
        let mut removed = std::collections::HashSet::new();
        held.retain_mut(|(name, secret)| match current.get(secret) {
            Some(current_name) => {
                *name = current_name.clone();
                true
            }
            None => {
                removed.insert(secret.clone());
                false
            }
        });
        removed
    }

    pub fn devices_lock_path(&self) -> PathBuf {
        self.root.join(DEVICES_LOCK_FILE)
    }


    pub fn local_device_cert_path(&self) -> PathBuf {
        self.root.join(LOCAL_DEVICE_CERT_FILE)
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config")
    }

    fn config_lock_path(&self) -> PathBuf {
        self.root.join("config.lock")
    }

    /// Run `f` under the same `identity.lock` the owner-key bootstrap and the
    /// join acknowledgement use. A blank device claiming an invitation and a
    /// concurrent first-run owner bootstrap must not both decide who owns this
    /// directory.
    pub fn with_identity_lock<T>(&self, f: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        create_private_dir_all(&self.root)
            .with_context(|| format!("create config dir {}", self.root.display()))?;
        let _lock = StoreLock::acquire(&self.root.join("identity.lock"))
            .with_context(|| format!("lock {}", self.root.join("identity.lock").display()))?;
        f(self)
    }

    fn provisional_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("provisional_{name}.json"))
    }

    fn with_json_array_mut<T>(
        &self,
        path: &Path,
        lock_path: &Path,
        label: &str,
        backup: JsonArrayBackup,
        f: impl FnOnce(&mut Vec<Value>) -> Result<(T, bool)>,
    ) -> Result<T> {
        with_json_array_mut_at(&self.root, path, lock_path, label, backup, f)
    }
}

pub(super) fn with_json_array_mut_at<T>(
    _root: &Path,
    path: &Path,
    lock_path: &Path,
    label: &str,
    backup: JsonArrayBackup,
    f: impl FnOnce(&mut Vec<Value>) -> Result<(T, bool)>,
) -> Result<T> {
    if let Some(dir) = path.parent() {
        create_private_dir_all(dir)
            .with_context(|| format!("create config dir {}", dir.display()))?;
    }
    let _lock = StoreLock::acquire(lock_path)
        .with_context(|| format!("lock {}", lock_path.display()))?;
    let mut arr = read_json_array_checked(path, label)?;
    let prev_secrets: Vec<String> = if backup == JsonArrayBackup::Devices {
        arr.iter()
            .filter_map(|d| d["secret"].as_str().map(str::to_string))
            .collect()
    } else {
        Vec::new()
    };
    let before = arr.clone();
    let (out, changed) = f(&mut arr)?;
    // Written only when the records differ from what is on disk: a rewrite
    // of the same content is a new file to every reader that watches it.
    if changed && arr != before {
        match backup {
            JsonArrayBackup::Plain => keep_backup(path),
            JsonArrayBackup::Devices => {
                let next_secrets: std::collections::HashSet<&str> = arr
                    .iter()
                    .filter_map(|d| d["secret"].as_str())
                    .collect();
                let removed_any =
                    prev_secrets.iter().any(|s| !next_secrets.contains(s.as_str()));
                if removed_any || !backup_path(path).exists() {
                    keep_devices_backup(path, &arr);
                }
            }
        }
        let text = serde_json::to_string_pretty(&arr)?;
        write_state(path, &text)
            .with_context(|| format!("atomic write {label}"))?;
        // The writer is a reader too: what it wrote is what the next read
        // would find, so the one reader holds it now instead of reading it
        // back.
        note_state_written(path, text.into_bytes());
    }
    Ok(out)
}

impl DeviceStore {

    /// Lock, read, mutate, and atomically write `devices.json`. The
    /// read-modify-write is atomic across processes via the lock sidecar, so a
    /// daemon's liveness sweep and a concurrent `grant`/`revoke`/`add`/`join`
    /// cannot lose each other's update. The closure runs on the freshly-read
    /// array; if it returns Err the file is NOT written, and if the store cannot
    /// be read or parsed the write is skipped too.
    /// Why this store cannot be read, when it was written by a tunlion that
    /// matched devices by name: one sentence naming the way back. `None` for a
    /// fresh store, a current one, or one with no records.
    pub fn format_refusal(&self) -> Option<String> {
        let raw = read_store_text(&self.devices_path()).ok()?;
        let has_records = serde_json::from_str::<Vec<Value>>(&raw).is_ok_and(|a| !a.is_empty());
        let marked = read_store_text(&self.root.join(FORMAT_FILE)).is_ok_and(|m| m.trim() == FORMAT_CURRENT);
        (has_records && !marked).then(|| {
            "This device's pairings were saved by an older tunlion that matched devices by name, so they are not read: run `tunlion add` to pair each device again.".to_string()
        })
    }

    pub fn with_devices_mut<T>(&self, f: impl FnOnce(&mut Vec<Value>) -> Result<T>) -> Result<T> {
        // Asked before the devices lock, as the access store's lock is taken
        // before this one (never inside it).
        let removed = self.removed_keys_now(now_secs());
        self.write_devices(&removed, f)
    }

    /// THE writer of devices.json. A record bound to a key the owner removed
    /// (`removed`) is not written: whatever a write adds or leaves, a removed
    /// device's record does not come back (a proof, a pairing, an index
    /// entry). [`Self::with_devices_mut`] reads `removed` from the access
    /// store; a caller that only deletes records while holding that store's
    /// lock passes none.
    fn write_devices<T>(&self, removed: &std::collections::HashSet<[u8; 32]>, f: impl FnOnce(&mut Vec<Value>) -> Result<T>) -> Result<T> {
        if self.format_refusal().is_some() {
            std::fs::rename(self.devices_path(), self.root.join(OLD_FORMAT_ASIDE))
                .context("move the old devices.json aside")?;
        }
        if !self.root.join(FORMAT_FILE).exists() {
            create_private_dir_all(&self.root)?;
            write_state(&self.root.join(FORMAT_FILE), FORMAT_CURRENT)
                .context("write the store format marker")?;
        }
        // The pairings this write newly binds to a key: judged after the file
        // is written and its lock released, because asking the mesh opens the
        // access store, whose lock is taken before this one (never inside it).
        let mut bound: Vec<[u8; 32]> = Vec::new();
        let out = self.with_json_array_mut(
            &self.devices_path(),
            &self.devices_lock_path(),
            "devices.json",
            JsonArrayBackup::Devices,
            |arr| {
                let before = pairing_bindings(arr);
                let out = f(arr)?;
                if !removed.is_empty() {
                    arr.retain(|d| !record_bound_key(d).is_some_and(|k| removed.contains(&k)));
                }
                bound = pairing_bindings(arr).into_iter().filter(|b| !before.contains(b)).map(|(k, _)| k).collect();
                Ok((out, true))
            },
        )?;
        if !bound.is_empty() {
            self.retire_enrolled_pairings(&bound)?;
        }
        Ok(out)
    }

    /// One key, one relationship, from the pairing side: a device the owner
    /// has enrolled is reached as a member, so a pairing bound to its key is
    /// not kept.
    fn retire_enrolled_pairings(&self, keys: &[[u8; 32]]) -> Result<()> {
        let now = now_secs();
        if !self.this_device_is_member(now) {
            return Ok(());
        }
        let enrolled: Vec<[u8; 32]> = keys
            .iter()
            .copied()
            .filter(|k| self.mesh_standing(k, now) == crate::access_store::Standing::InMesh)
            .collect();
        if !enrolled.is_empty() {
            self.retire_pairings_for_keys(&enrolled)?;
        }
        Ok(())
    }

    /// The device records, fail-closed: a missing file is empty, but an
    /// existing file that cannot be read or parsed is an error rather than an
    /// empty fleet. Removal planning uses this so a corrupt store cannot be
    /// mistaken for "no record to remove" (the tolerant [`devices_records`]
    /// remains for read-only display paths).
    pub fn devices_snapshot(&self) -> Result<Vec<Value>> {
        if self.format_refusal().is_some() {
            return Ok(Vec::new());
        }
        let path = self.devices_path();
        crate::test_hooks::trace_store_read("read_json_array_checked");
        match read_store_text(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| CorruptStore::new(path.clone(), e.to_string()).into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(anyhow::anyhow!("read devices.json: {e}")),
        }
    }

    /// The protocol rendezvous derivation shared by pairing and fleet. Pure.
    pub fn channel_of(secret: &str) -> String {
        channel_of(secret)
    }

    /// The files a `ReadSnapshot` for a decision on the loop covers: the
    /// device records, the key revocations, this device's
    /// certificate, the config, the fleet secret, the device key and the
    /// format marker.
    pub fn read_snapshot_paths(&self) -> Vec<PathBuf> {
        vec![
            self.devices_path(),
            RevocationStore::open(&self.root).path(),
            self.local_device_cert_path(),
            self.config_path(),
            self.root.join("fleet.rv"),
            self.root.join(OVERLAY_KEY_FILE),
            self.root.join(FORMAT_FILE),
        ]
    }

    /// The raw records, tolerating a missing or malformed store (the read-side
    /// contract every existing caller had).
    /// Judged at the process's wall clock: the CLI's convenience over
    /// [`Self::devices_records_at`], which takes the caller's clock.
    pub fn devices_records(&self) -> Vec<Value> {
        self.devices_records_at(now_secs())
    }

    /// As [`Self::devices_records`], with the mesh standing that hides a
    /// delisted sibling judged at `now`.
    pub fn devices_records_at(&self, now: u64) -> Vec<Value> {
        use crate::access_store::PersistentAccessStore;
        let opened = PersistentAccessStore::has_files(&self.root)
            .then(|| PersistentAccessStore::open_shared(&self.root).ok())
            .flatten();
        self.devices_records_in(opened.as_deref(), now)
    }

    /// [`Self::devices_records`] over the access store the caller already
    /// opened (`None`: this device holds none that opens).
    pub fn devices_records_in(&self, opened: Option<&crate::access_store::PersistentAccessStore>, now: u64) -> Vec<Value> {
        crate::test_hooks::trace_store_read("devices_records");
        if self.format_refusal().is_some() {
            return Vec::new();
        }
        let path = self.devices_path();
        let raw = match snapshot_read(&path) {
            Some(raw) => raw,
            None => {
                let delay = crate::test_hooks::store_read_delay_ms();
                if delay > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                }
                read_state_text(&path)
            }
        };
        let records = raw
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
            .unwrap_or_default();
        self.listed(records, opened, now)
    }

    /// `(name, secret)` pairs for records that have a pair secret. A record
    /// without one is a fleet index entry, not a dial target.
    pub fn devices_load(&self) -> Vec<(String, String)> {
        self.devices_records()
            .iter()
            .filter_map(|d| {
                Some((
                    record_label(&d)?.to_string(),
                    d["secret"].as_str()?.to_string(),
                ))
            })
            .collect()
    }


    /// Every pairing: a record that holds both a pair secret and a proven
    /// device key. A record with no key yet (a browser pairing, or a secret
    /// written before its certificate) is not listed; it becomes a pairing
    /// when a link proves its key.
    pub fn pairings(&self) -> Vec<Pairing> {
        self.pairings_shared().as_ref().clone()
    }

    /// The pairings as one shared snapshot: read once, then handed out until a
    /// write changes the device records or the access files that judge a
    /// sibling's standing (the files' identity, one stat each), or a few
    /// seconds pass (a standing is judged at a time). The loop asks per event;
    /// it does not read and parse the store each time.
    pub fn pairings_shared(&self) -> Arc<Vec<Pairing>> {
        use std::time::{Duration, Instant};
        type Print = ([Option<(Option<u64>, u64, Option<std::time::SystemTime>)>; 2], crate::access_store::SharedFingerprint);
        type Entry = (Print, Instant, Arc<Vec<Pairing>>, u64);
        static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let now_tick = TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        static CACHE: std::sync::Mutex<Option<std::collections::HashMap<PathBuf, Entry>>> = std::sync::Mutex::new(None);
        const FRESH: Duration = Duration::from_secs(5);
        let one = |name: &str| {
            let path = self.root.join(name);
            let meta = std::fs::metadata(&path).ok()?;
            Some((None, meta.len(), meta.modified().ok()))
        };
        let print: Print = ([one(DEVICES_FILE), one(FORMAT_FILE)], crate::access_store::shared_fingerprint(&self.root));
        {
            let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((seen, at, pairings, used)) = guard.as_mut().and_then(|m| m.get_mut(&self.root)) {
                if *seen == print && at.elapsed() < FRESH {
                    *used = now_tick;
                    return pairings.clone();
                }
            }
        }
        let pairings: Arc<Vec<Pairing>> = Arc::new(self.devices_records().iter().filter_map(Pairing::from_record).collect());
        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let map = guard.get_or_insert_with(Default::default);
        if map.len() >= 128 && !map.contains_key(&self.root) {
            if let Some(oldest) = map.iter().min_by_key(|(_, (_, _, _, used))| *used).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            }
        }
        map.insert(self.root.clone(), (print, Instant::now(), pairings.clone(), now_tick));
        pairings
    }

    /// `(label, secret)` of records with a pair secret and no proven device
    /// key yet. The signaling listener hears their channels, and a link that
    /// proves a key finds its record through them.
    pub fn pending_records(&self) -> Vec<(String, String)> {
        self.devices_records()
            .iter()
            .filter(|d| Pairing::from_record(d).is_none())
            .filter_map(|d| Some((record_label(&d)?.to_string(), d["secret"].as_str()?.to_string())))
            .collect()
    }

    /// The pairing for `key`, whatever its label is now.
    pub fn pairing_for_key(&self, key: &[u8; 32]) -> Option<Pairing> {
        self.pairings().into_iter().find(|p| &p.key() == key)
    }

    /// The certificate the record bound to `key` holds, valid or not.
    pub fn cert_for_key(&self, key: &[u8; 32]) -> Option<DeviceCert> {
        self.devices_records().into_iter().find(|d| record_key(d).as_ref() == Some(key)).and_then(|d| record_cert(&d))
    }

    /// The persisted capability ceiling of the record bound to `key`, when that
    /// record is a delegated (joined) device; None for an owner device or a plain
    /// pair, which are not ceiling-restricted.
    pub fn ceiling_for_key(&self, key: &[u8; 32]) -> Option<Vec<String>> {
        let record = self.devices_records().into_iter().find(|d| record_key(d).as_ref() == Some(key))?;
        delegated_ceiling(&record)
    }

    /// Whether the record that holds pair secret `secret` must have its key
    /// proven on each link, bound yet or not: a record whose page can read its
    /// pair secret (a browser) is never proved by the secret alone.
    pub fn proves_key_for_secret(&self, secret: &str) -> bool {
        self.devices_records().iter().any(|d| d["secret"].as_str() == Some(secret) && d["provesKey"].as_bool() == Some(true))
    }

    /// Whether the record bound to `key` must have the key proven on each link.
    pub fn pairing_proves_key(&self, key: &[u8; 32]) -> bool {
        self.devices_records().iter().any(|d| record_key(d).as_ref() == Some(key) && d["provesKey"].as_bool() == Some(true))
    }

    /// Is the record bound to `key` revoked? False when no record holds it.
    pub fn pairing_revoked(&self, key: &[u8; 32], now: u64) -> bool {
        self.devices_records_at(now).iter().any(|d| record_key(d).as_ref() == Some(key) && record_is_revoked(d))
    }

    /// The keys of every revoked record, from one read.
    pub fn revoked_keys(&self) -> std::collections::HashSet<[u8; 32]> {
        self.devices_records().iter().filter(|d| record_is_revoked(d)).filter_map(record_key).collect()
    }

    pub fn device_cert_for(&self, name: &str) -> Option<DeviceCert> {
        self.devices_records()
            .into_iter()
            .find(|d| record_label(&d) == Some(name))
            .and_then(|d| DeviceCert::from_json(&d["deviceCert"]))
    }

    pub fn device_name_for_pub(&self, device_pub: &[u8; 32]) -> Option<String> {
        let key = hex::encode(device_pub);
        self.devices_records()
            .iter()
            .find(|d| d["deviceKey"].as_str() == Some(&key))
            .and_then(|d| record_label(&d).map(str::to_string))
    }

    pub fn devices_find_by_device_pub(&self, device_pub: &[u8; 32]) -> Option<Value> {
        let key = hex::encode(device_pub);
        self.devices_records()
            .into_iter()
            .find(|d| d["deviceKey"].as_str() == Some(&key))
    }

    /// Is the stored record named `name` revoked? False when there is no
    /// record. (The separate revoked-key list is checked by the caller: it is
    /// fleet state, not the device store.)
    /// The name of every revoked record, from one read: `n` is in it exactly
    /// when `device_record_revoked(n)`.
    pub fn revoked_record_names(&self) -> std::collections::HashSet<String> {
        self.devices_records()
            .iter()
            .filter(|d| record_is_revoked(d))
            .filter_map(|d| record_label(&d).map(str::to_string))
            .collect()
    }

    /// The pair secret of every revoked record, from one read: a secret in it
    /// authorizes nothing, whatever the record is called.
    pub fn revoked_secrets(&self) -> std::collections::HashSet<String> {
        self.devices_records()
            .iter()
            .filter(|d| record_is_revoked(d))
            .filter_map(|d| d["secret"].as_str().map(str::to_string))
            .collect()
    }

    pub fn device_record_revoked(&self, name: &str, now: u64) -> bool {
        self.devices_records_at(now)
            .iter()
            .any(|d| record_label(&d) == Some(name) && record_is_revoked(d))
    }


    /// The store half of `device_cert_revoked`, with the same fail-closed
    /// reading: an absent store means no records; an existing but unreadable or
    /// unparseable store is treated as revoked, never as "nothing". The
    /// separate key list is consulted first.
    pub fn device_cert_revoked(&self, device_pub: &[u8; 32], now: u64) -> bool {
        crate::test_hooks::trace_store_read("device_cert_revoked");
        if RevocationStore::open(&self.root).device_key_revoked(device_pub, now) {
            return true;
        }
        let p = self.devices_path();
        let read = match snapshot_read(&p) {
            Some(read) => read,
            None => match std::fs::metadata(&p) {
                // No device file: no records to refuse by; the store answers.
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok("[]".to_string()),
                Err(_) => return true,
                Ok(_) => read_state_text(&p),
            },
        };
        let raw = match read {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => "[]".to_string(),
            Err(_) => return true,
        };
        let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) else {
            return true;
        };
        let key = hex::encode(device_pub);
        match arr
            .iter()
            .find(|d| d["deviceKey"].as_str() == Some(&key))
        {
            // No record to refuse it by: the access store is the answer. A key
            // the owner cut (removed or frozen) stays refused after its record
            // is gone; a stranger is not "revoked", it was never admitted.
            None => self.mesh_standing(device_pub, now).is_cut(),
            Some(d) => record_is_revoked(d) || self.sibling_record_delisted(d, now),
        }
    }

    /// The owner a joined device answers to, from its own certificate record:
    /// `owner_pub_for_resources(None)` minus the keystore load, for callers
    /// that already found no owner key.
    fn joined_owner_pub(&self) -> Option<[u8; 32]> {
        self.local_device_cert_record()
            .as_ref()
            .and_then(|record| DeviceCert::from_json(&record["cert"]))
            .map(|cert| cert.user_pub)
    }

    /// What the access store held here says `key` is to this mesh. The ONE
    /// membership answer for a sibling: admission, recognition, the dial plan
    /// and the sweep all read it, by the key a hello proved. `Outside` when
    /// this device holds no access store (no opinion, so no admission).
    ///
    /// `now` is the caller's clock (the host's: the daemon's wall clock, the
    /// simulator's own), never read in here, so a replay judges every object's
    /// window at the same instant.
    pub fn mesh_standing(&self, key: &[u8; 32], now: u64) -> crate::access_store::Standing {
        crate::test_hooks::trace_store_read("mesh_standing");
        match self.mesh_reader(now) {
            Some(read) => read(key),
            None => crate::access_store::Standing::Outside,
        }
    }

    /// The keys of the records `pick` selects that the owner removed (their
    /// standing in the access store is Removed). A removed device's record
    /// holds no name (`record_held_name`). Empty without an access store, and
    /// the store is not opened when no selected record is bound to a key. Not
    /// under the devices lock: the access store's lock is taken before it.
    pub fn removed_record_keys_where(&self, now: u64, pick: impl Fn(&Value) -> bool) -> std::collections::HashSet<[u8; 32]> {
        let keys: Vec<[u8; 32]> = self.devices_snapshot().unwrap_or_default().iter().filter(|r| pick(r)).filter_map(record_key).collect();
        if keys.is_empty() {
            return Default::default();
        }
        let Some(read) = self.mesh_reader(now) else { return Default::default() };
        keys.into_iter().filter(|k| read(k) == crate::access_store::Standing::Removed).collect()
    }

    /// Drop the leftover record of `key` when the owner removed that device
    /// (`records::release_removed_record`); true when one went. The standing
    /// is asked before the devices lock, as the mesh is (`with_devices_mut`).
    pub fn devices_release_removed(&self, key: &[u8; 32], now: u64) -> Result<bool> {
        let removed = self.removed_record_keys_where(now, |r| record_key(r).as_ref() == Some(key));
        if removed.is_empty() {
            return Ok(false);
        }
        self.with_devices_mut(|arr| {
            let before = arr.len();
            records::release_removed_record(arr, key, &removed);
            Ok(arr.len() != before)
        })
    }

    /// The access store opened once, as a function of a key: for the readers
    /// that ask about several devices. `None` when this device holds none.
    fn mesh_reader(&self, now: u64) -> Option<impl Fn(&[u8; 32]) -> crate::access_store::Standing> {
        use crate::access_store::PersistentAccessStore;
        if !PersistentAccessStore::exists(&self.root) {
            return None;
        }
        let ps = PersistentAccessStore::open_shared(&self.root).ok()?;
        let me = self.local_device_pub();
        Some(move |key: &[u8; 32]| standing_in(&ps, me.as_ref(), key, now))
    }

    /// Whether THIS device is itself a member of the mesh `ps` holds: its own
    /// key is in the mesh by the owner's signed objects. The one test the
    /// one-key-one-relationship rule asks before it retires a pairing (the
    /// access store's hook on a new Enrol, the devices.json write, and the
    /// remember pre-check): a member reaches members as members, and a device
    /// that is not one (a runner box that took its owner's mesh, not enrolled)
    /// still reaches the owner's devices by its pairing. Reads only `ps` and
    /// this device's own key files, never the access store from disk, so it
    /// is safe under the access lock.
    pub(crate) fn this_device_is_member_of(&self, ps: &crate::access_store::PersistentAccessStore, now: u64) -> bool {
        let me = self.local_device_pub().or_else(|| self.overlay_key().existing_public_key_bytes());
        me.is_some_and(|k| standing_in(ps, Some(&k), &k, now) == crate::access_store::Standing::InMesh)
    }

    /// Removal forgets: each of `keys` the owner removed (its standing in
    /// `ps` is Removed) is dropped from this device's records, every record
    /// bound to it (a pairing, a fleet index entry, a revoked record), and
    /// from local discovery's remembered addresses. The signed `Remove` stays
    /// in the access store: it is what makes every gate refuse the old key
    /// and stops it rejoining; it is never listed as a device. This device's
    /// own key is not forgotten here. Reads only `ps`, never the access store
    /// from disk, so it is safe under the access lock. Returns how many
    /// records went.
    pub fn forget_removed_keys(&self, ps: &crate::access_store::PersistentAccessStore, keys: &[[u8; 32]], now: u64) -> Result<usize> {
        let all = self.removed_keys_in(ps, now);
        let removed: Vec<[u8; 32]> = keys.iter().copied().filter(|k| all.contains(k)).collect();
        if removed.is_empty() {
            return Ok(0);
        }
        let bound = |d: &Value| record_bound_key(d).is_some_and(|k| removed.contains(&k));
        // Read without the access store: this runs while that store's lock is held.
        let labels: Vec<String> = self
            .devices_records_in(None, now_secs())
            .iter()
            .filter(|d| bound(d))
            .filter_map(|d| record_label(d).map(str::to_string))
            .collect();
        if labels.is_empty() {
            return Ok(0);
        }
        // Only deletes, under the access store's lock: no removed set to read.
        let gone = self.write_devices(&Default::default(), |arr| {
            let before = arr.len();
            arr.retain(|d| !bound(d));
            Ok(before - arr.len())
        })?;
        let lan = filament_transport::lan::LanStore::new(&self.root);
        for label in &labels {
            lan.forget(label);
        }
        Ok(gone)
    }

    /// The keys the owner removed, by the access store in `ps` (this device's
    /// own aside): what no record may be written for. Reads only `ps`.
    pub(crate) fn removed_keys_in(&self, ps: &crate::access_store::PersistentAccessStore, now: u64) -> std::collections::HashSet<[u8; 32]> {
        let me = self.local_device_pub().or_else(|| self.overlay_key().existing_public_key_bytes());
        crate::access_store::removed_devices_named(ps.store())
            .into_iter()
            .filter(|k| Some(*k) != me && standing_in(ps, me.as_ref(), k, now) == crate::access_store::Standing::Removed)
            .collect()
    }

    /// [`Self::removed_keys_in`] over the access store on disk; none when
    /// this device holds no store, or it does not open (the gates refuse a
    /// store they cannot read; this only keeps records out).
    fn removed_keys_now(&self, now: u64) -> std::collections::HashSet<[u8; 32]> {
        use crate::access_store::PersistentAccessStore;
        if !PersistentAccessStore::exists(&self.root) {
            return Default::default();
        }
        PersistentAccessStore::open_shared(&self.root).map(|ps| self.removed_keys_in(&ps, now)).unwrap_or_default()
    }

    /// Whether a record may be written for `key` here: not when the owner
    /// removed it. Every writer of a device's record asks it first (the
    /// provisional identity a proof leaves; devices.json's writer reads the
    /// same set).
    fn record_refused_for(&self, key: &[u8; 32], now: u64) -> bool {
        self.removed_keys_now(now).contains(key)
    }

    /// [`Self::forget_removed_keys`] for every device the store in `ps` holds
    /// a `Remove` of: records left from before removal forgot (a daemon
    /// start runs it once).
    pub fn forget_all_removed(&self, ps: &crate::access_store::PersistentAccessStore, now: u64) -> Result<usize> {
        self.forget_removed_keys(ps, &crate::access_store::removed_devices_named(ps.store()), now)
    }

    /// [`Self::this_device_is_member_of`] over the access store on disk;
    /// false when this device holds no active one.
    fn this_device_is_member(&self, now: u64) -> bool {
        use crate::access_store::PersistentAccessStore;
        PersistentAccessStore::exists(&self.root)
            && PersistentAccessStore::open_shared(&self.root).is_ok_and(|ps| self.this_device_is_member_of(&ps, now))
    }

    /// This device's own key, from its certificate record.
    fn local_device_pub(&self) -> Option<[u8; 32]> {
        self.local_device_cert_record()
            .as_ref()
            .and_then(|record| DeviceCert::from_json(&record["cert"]))
            .map(|cert| cert.device_pub)
    }

    /// The records a reader sees: a sibling's record is in the list only while
    /// the access store holds its key in the mesh, the moment the store says
    /// (no sweep). Without a store nothing is hidden: no opinion.
    fn listed(&self, records: Vec<Value>, opened: Option<&crate::access_store::PersistentAccessStore>, now: u64) -> Vec<Value> {
        use crate::access_store::PersistentAccessStore;
        if crate::owner_authority::owner_pub_in(&self.root, opened).is_some() {
            return records;
        }
        let Some(owner) = self.owner_pub_for_resources_in(None, opened) else { return records };
        let is_sibling = |r: &Value| {
            r["secret"].as_str().is_none_or(str::is_empty)
                && r["certRevoked"].as_bool() != Some(true)
                && DeviceCert::from_json(&r["deviceCert"]).is_some_and(|c| c.user_pub == owner)
        };
        if !records.iter().any(is_sibling) {
            return records;
        }
        let Some(ps) = opened.filter(|_| PersistentAccessStore::exists(&self.root)) else { return records };
        // Every sibling's standing over one engine (`standings_until`).
        let siblings: Vec<[u8; 32]> = records
            .iter()
            .filter(|r| is_sibling(r))
            .filter_map(|r| DeviceCert::from_json(&r["deviceCert"]).map(|c| c.device_pub))
            .collect();
        let me = self.local_device_pub();
        let (words, _) = crate::access_store::standings_until(ps.store(), me.as_ref(), ps.local_state(), &siblings, now);
        let in_mesh: std::collections::HashSet<[u8; 32]> = siblings
            .into_iter()
            .zip(words)
            .filter(|(_, w)| *w == crate::access_store::Standing::InMesh)
            .map(|(k, _)| k)
            .collect();
        records
            .into_iter()
            .filter(|r| {
                !is_sibling(r)
                    || DeviceCert::from_json(&r["deviceCert"]).is_none_or(|c| in_mesh.contains(&c.device_pub))
            })
            .collect()
    }

    /// Fleet auto-mesh revocation, as seen from a JOINED device: a sibling is
    /// a device we never paired with (no pair secret, only the index record a
    /// verified `fleet-hello` wrote). The owner decided it, so the owner's
    /// signed objects in the access store are the only statement of whether it
    /// still is one ([`DeviceStore::mesh_standing`]). A record whose key the
    /// store no longer has in the mesh is refused exactly as a locally revoked
    /// device is.
    ///
    /// Not delisted, by construction: anything on the owner device (its own
    /// records are authoritative), a device we hold a pair secret for (our own
    /// pairwise decision), and a certificate from a different owner.
    fn sibling_record_delisted(&self, record: &Value, now: u64) -> bool {
        if record["secret"].as_str().is_some_and(|s| !s.is_empty()) {
            return false;
        }
        let Some(cert) = DeviceCert::from_json(&record["deviceCert"]) else {
            return false;
        };
        if crate::owner_authority::owner_pub(&self.root).is_some() {
            return false;
        }
        let Some(owner) = self.owner_pub_for_resources(None) else {
            return false;
        };
        if cert.user_pub != owner {
            return false;
        }
        self.mesh_standing(&cert.device_pub, now) != crate::access_store::Standing::InMesh
    }

    /// May a same-owner sibling be admitted over the fleet channel at all? Only
    /// when the access store holds the key it proved in the mesh: enrolled with
    /// owner proof and not cut. A valid owner-signed certificate is not enough
    /// (a removed device still holds one); the store decides.
    pub fn sibling_admissible(&self, device_pub: &[u8; 32], now: u64) -> bool {
        self.mesh_standing(device_pub, now) == crate::access_store::Standing::InMesh
    }

    /// The siblings local discovery may dial (#932): a record that carries an
    /// owner certificate for the device and no pair secret (the index entry a
    /// verified fleet-hello writes), is not revoked, and whose device key
    /// `sibling_admissible` admits and `device_cert_revoked` does not deny.
    /// The same predicate the fleet-hello admission applies, read from the
    /// same store, so the dial plan and the admission cannot disagree about
    /// who is a sibling.
    pub fn sibling_dial_targets(&self, now: u64) -> Vec<(String, [u8; 32])> {
        self.devices_records()
            .iter()
            .filter(|d| d["secret"].as_str().is_none_or(str::is_empty) && !record_is_revoked(d))
            .filter_map(|d| {
                let name = record_label(&d)?;
                let device_pub = record_key(d)?;
                (self.sibling_admissible(&device_pub, now) && !self.device_cert_revoked(&device_pub, now))
                    .then(|| (name.to_string(), device_pub))
            })
            .collect()
    }

    /// Is `device_pub` a sibling this device recognizes for a possession proof:
    /// a device record carries it, or the access store has it in the mesh.
    /// Revocation is unaffected: a recognized but cut key is still refused.
    pub fn sibling_recognized(&self, device_pub: &[u8; 32], now: u64) -> bool {
        self.devices_find_by_device_pub(device_pub).is_some() || self.sibling_admissible(device_pub, now)
    }

    /// Update the `lastSeen` timestamp and overlay addresses for a known device.
    pub fn devices_touch(
        &self,
        name: &str,
        v6: Option<std::net::Ipv6Addr>,
        v4: Option<std::net::Ipv4Addr>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = self.devices_touch_at(name, v6, v4, now);
    }

    /// Clock-injectable form of [`DeviceStore::devices_touch`].
    pub fn devices_touch_at(
        &self,
        name: &str,
        v6: Option<std::net::Ipv6Addr>,
        v4: Option<std::net::Ipv4Addr>,
        now: u64,
    ) -> Result<()> {
        self.with_devices_mut(|arr| {
            for d in arr.iter_mut() {
                if record_label(&d) == Some(name) {
                    // Soft state: the stamp moves on disk once per period,
                    // not with every beat (an unchanged record is not
                    // written at all: `with_json_array_mut_at`). Except for
                    // a device with an offline budget: its `lastSeen` is
                    // what the budget is judged on, a decision, kept with
                    // every observation.
                    let budgeted = d["principalMaxOffline"].as_u64().is_some();
                    let stale = budgeted
                        || d["lastSeen"].as_u64().is_none_or(|seen| now >= seen.saturating_add(LIVENESS_PERSIST_SECS));
                    if stale {
                        d["lastSeen"] = json!(now);
                    }
                    if let Some(v6) = v6 {
                        d["overlayV6"] = json!(v6.to_string());
                    }
                    if let Some(v4) = v4 {
                        d["overlayV4"] = json!(v4.to_string());
                    }
                    break;
                }
            }
            Ok(())
        })
    }

    /// Sweep the device store for lapsed delegated records. Returns how many
    /// records newly lapsed, plus how many ended records were removed: an
    /// ephemeral device whose lease or offline budget is over, and (on a
    /// joined device) a fleet sibling whose certificate expired or that the
    /// access store no longer has in the mesh. Those are not evidence worth
    /// keeping, they are the stale rows a device list should not show; the
    /// refusal itself is the store's, not this file's.
    pub fn devices_sweep_lapsed(&self, now: u64) -> usize {
        // On a joined device: the owner whose siblings we index, and whether
        // we hold its access store (without one we cannot tell a removed
        // sibling from one we simply have not heard about, so nothing is
        // pruned for it). Read outside the devices lock.
        let sibling_owner = if crate::owner_authority::owner_pub(&self.root).is_none() {
            self.owner_pub_for_resources(None)
        } else {
            None
        };
        let mesh_held = sibling_owner.is_some() && crate::access_store::PersistentAccessStore::exists(&self.root);
        self.with_devices_mut(|arr| {
            let lapsed = sweep_lapsed(arr, now);
            let before = arr.len();
            arr.retain(|record| {
                if pending_expired(record, now) {
                    return false;
                }
                if record_is_ephemeral(record) {
                    return !ephemeral_record_ended(record, now);
                }
                let Some(owner) = sibling_owner else { return true };
                !sibling_record_ended(record, &owner, now, |device_pub| {
                    mesh_held
                        && self.mesh_standing(device_pub, now) != crate::access_store::Standing::InMesh
                })
            });
            Ok(lapsed + (before - arr.len()))
        })
        .unwrap_or(0)
    }

    /// Mark `name`'s record as a key that proves itself: on every link the
    /// peer proves possession of it, and the record's certificate never
    /// stands in for that proof (a browser's device key, whose pair secret is
    /// readable by the page while the key is not).
    pub fn devices_mark_proves_key(&self, name: &str) -> Result<()> {
        self.with_devices_mut(|arr| {
            if let Some(rec) = arr.iter_mut().find(|d| record_label(&d) == Some(name)) {
                rec["provesKey"] = json!(true);
            }
            Ok(())
        })
    }

    /// Mark a record as an ephemeral device (a CI lease, a borrowed box) and
    /// stamp it seen now: it exists while it is present and is removed, not
    /// kept, once its lease or offline budget ends or it departs.
    pub fn devices_mark_ephemeral(&self, name: &str, now: u64) -> Result<()> {
        self.with_devices_mut(|arr| {
            if let Some(rec) = arr.iter_mut().find(|d| record_label(&d) == Some(name)) {
                rec["ephemeral"] = json!(true);
                rec["lastSeen"] = json!(now);
            }
            Ok(())
        })
    }

    /// Retire the pairing records bound to any of `keys`, a revoked one
    /// excepted (its revocation must keep holding). One key, one relationship:
    /// a device the owner has enrolled is a member, and a pair secret for the
    /// same key is a second, weaker way to reach it. Writes nothing when no
    /// record holds one of the keys. Returns how many records went.
    pub fn retire_pairings_for_keys(&self, keys: &[[u8; 32]]) -> Result<usize> {
        // A pairing is a record that holds a pair secret; a record without one
        // is a fleet index entry (a sibling), which stays.
        let held = |d: &Value| {
            record_key(d).is_some_and(|k| keys.contains(&k))
                && d["secret"].as_str().is_some_and(|s| !s.is_empty())
                && !record_is_revoked(d)
        };
        // Read without the access store: this runs while that store's lock is
        // held, and opening it here would wait on that lock.
        if !self.devices_records_in(None, now_secs()).iter().any(held) {
            return Ok(0);
        }
        // Only deletes, under the access store's lock: no removed set to read.
        self.write_devices(&Default::default(), |arr| {
            let before = arr.len();
            arr.retain(|d| !held(d));
            Ok(before - arr.len())
        })
    }

    pub fn devices_remove(&self, name: &str) -> Result<()> {
        self.with_devices_mut(|arr| {
            arr.retain(|d| record_label(&d) != Some(name));
            Ok(())
        })
    }

    /// Store a pair secret handed to us over the NETWORK (`pair-keep`,
    /// `pair-intro`) as a NEW record and return the name it landed under. Never
    /// re-keys an existing record, whatever name the peer asked for.
    pub fn devices_store(&self, name: &str, secret: &str) -> Result<String> {
        self.devices_store_new(name, secret, None)
    }

    /// Store a `pair-keep` secret idempotently. The same secret can arrive more
    /// than once when the sender retries across a path handoff; each repeat
    /// must return the existing record instead of minting a suffixed duplicate.
    pub fn devices_store_remembered(&self, name: &str, secret: &str) -> Result<String> {
        if let Some(existing) = self
            .devices_records()
            .iter()
            .find(|d| d["secret"].as_str() == Some(secret))
            .and_then(|d| record_label(&d))
        {
            return Ok(existing.to_string());
        }
        self.devices_store(name, secret)
    }

    /// Record `cert` on the remembered device `name`, the record a remember
    /// ceremony stored with `secret`: the key that ceremony proved. Refused
    /// when `name` holds another secret (not this ceremony's record) or
    /// already holds a different key (a remember never re-keys a device), or
    /// when another record already holds this key (one key, one pairing).
    pub fn devices_set_remembered_cert(&self, name: &str, secret: &str, cert: &DeviceCert) -> Result<()> {
        if self.this_device_is_member(now_secs())
            && self.mesh_standing(&cert.device_pub, now_secs()) == crate::access_store::Standing::InMesh
        {
            anyhow::bail!("'{name}' is already a member of your mesh, so it is reached as a member and no separate pairing is kept");
        }
        self.with_devices_mut(|arr| {
            let Some(existing) = arr.iter().find(|d| record_label(&d) == Some(name)) else {
                anyhow::bail!("no remembered record '{name}'");
            };
            if existing["secret"].as_str() != Some(secret) {
                anyhow::bail!("'{name}' is not the record this remember stored");
            }
            if pending_expired(existing, now_secs()) {
                anyhow::bail!("the pairing ceremony for '{name}' has ended; pair again");
            }
            let incoming = hex::encode(cert.device_pub);
            if existing["deviceKey"].as_str().is_some_and(|k| k != incoming) {
                anyhow::bail!("'{name}' already holds another device key");
            }
            if arr.iter().any(|d| record_label(&d) != Some(name) && d["deviceKey"].as_str() == Some(incoming.as_str())) {
                anyhow::bail!("another record already holds that device key");
            }
            upsert_peer_record(arr, name, None, Some(cert), None, None, None, None);
            Ok(())
        })
    }

    pub fn devices_store_new(
        &self,
        name: &str,
        secret: &str,
        introduced_by: Option<&str>,
    ) -> Result<String> {
        let clean = sanitize_device_name(name);
        self.with_devices_mut(|arr| insert_new_peer_record(arr, &clean, secret, introduced_by))
    }

    pub fn devices_store_joined_owner(
        &self,
        owner_name: &str,
        secret: &str,
        owner_cert: &DeviceCert,
        caps: &[String],
        scope: u8,
    ) -> Result<String> {
        let clean = sanitize_device_name(owner_name);
        self.with_devices_mut(|arr| {
            place_joined_owner(arr, &clean, secret, owner_cert, caps, scope)
        })
    }

    pub fn device_was_introduced(&self, name: &str) -> bool {
        self.devices_records()
            .iter()
            .find(|d| record_label(&d) == Some(name))
            .is_some_and(|d| d.get("introducedBy").is_some_and(|v| !v.is_null()))
    }

    /// Record what the owner invited this device as (`person` or `device`).
    /// It grants nothing: the signed ceiling bounds what the device may do.
    /// `device` is what the owner-proof offer for your own devices reads.
    /// Bind the record an enrolling ceremony stored to the key it enrolled
    /// (`records::bind_enrolled_key`).
    ///
    /// A device enrolled again with its own key already held a record bound
    /// to that key, so storing the ceremony's secret on it was the binding:
    /// the key being a member, that write retired the pairing (one key, one
    /// relationship), as binding a fresh record retires it. Nothing is left to
    /// bind then, and that is the outcome, not a missing record.
    pub fn devices_bind_enrolled_key(&self, name: &str, secret: &str, key: &[u8; 32]) -> Result<()> {
        let now = now_secs();
        let held = self.devices_records().iter().any(|d| record_label(d) == Some(name));
        if !held && self.this_device_is_member(now) && self.mesh_standing(key, now) == crate::access_store::Standing::InMesh {
            return Ok(());
        }
        self.with_devices_mut(|arr| records::bind_enrolled_key(arr, name, secret, key))
    }

    /// Record that `name` joined with an invitation for another person. The
    /// one write of `invitedAs` for a person (a runner is its `ephemeral`
    /// flag). There is no write for "the owner's own device": whose device it
    /// is, is the access store's signed `Enrol`, never a field here.
    pub fn devices_mark_invited_as_person(&self, name: &str) -> Result<()> {
        self.with_devices_mut(|arr| {
            if let Some(rec) = arr.iter_mut().find(|d| record_label(&d) == Some(name)) {
                rec["invitedAs"] = json!("person");
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn devices_upsert_atomic(
        &self,
        name: &str,
        secret: Option<&str>,
        cert: Option<&DeviceCert>,
        caps: Option<&[String]>,
        scope: Option<u8>,
        user_key_hex: Option<&str>,
        delegated: Option<(&[String], u64, u64, u64)>,
        allow_reanchor: bool,
    ) -> Result<String> {
        let clean = sanitize_device_name(name);
        let name = clean.as_str();
        self.with_devices_mut(|arr| {
            refuse_unowned_rewrite(arr, name, secret, cert, allow_reanchor)?;
            let final_name = upsert_peer_record(
                arr,
                name,
                secret,
                cert,
                caps,
                scope,
                user_key_hex,
                delegated,
            );
            Ok(final_name)
        })
    }

    /// Promote a provisional identity into the durable store through the one
    /// locked read-modify-write path.
    pub fn promote_provisional_identity(
        &self,
        name: &str,
        cert: &DeviceCert,
        scope: u8,
    ) -> Result<()> {
        self.with_devices_mut(|arr| {
            filament_id::apply_peer_identity(arr, name, cert, scope)
                .map_err(|e| anyhow::anyhow!("{e}"))
        })
        .map(|_| ())
    }

    /// The vouch write: guard and write in ONE lock cycle.
    pub fn update_peer_identity(
        &self,
        name: &str,
        peer_cert: &DeviceCert,
        scope: u8,
    ) -> Result<()> {
        self.with_devices_mut(|arr| {
            filament_id::apply_peer_identity(arr, name, peer_cert, scope)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            upsert_peer_record(
                arr,
                name,
                None,
                Some(peer_cert),
                None,
                Some(scope),
                None,
                None,
            );
            Ok(())
        })?;
        Ok(())
    }


    /// Mark a device record lapsed immediately (advisory depart, or manual).
    /// The record is KEPT (evidence survives). Returns the device name.
    pub fn mark_lapsed_now(&self, device_pub: &[u8; 32]) -> Option<String> {
        let key = hex::encode(device_pub);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.with_devices_mut(|arr| {
            let name = arr
                .iter()
                .find(|d| d["deviceKey"].as_str() == Some(&key))
                .and_then(|d| record_label(&d).map(str::to_string))
                .ok_or_else(|| anyhow::anyhow!("device not in the store"))?;
            // An ephemeral device that departs is gone: drop the record, so
            // nothing renews it, nothing lists it, and its key is refused.
            if arr
                .iter()
                .any(|d| record_label(&d) == Some(&name) && record_is_ephemeral(d))
            {
                arr.retain(|d| record_label(&d) != Some(&name));
                return Ok(name);
            }
            for d in arr.iter_mut() {
                if record_label(&d) == Some(&name) {
                    d["principalState"] = json!(PRINCIPAL_STATE_LAPSED);
                    d["lapsedAt"] = json!(now);
                    break;
                }
            }
            Ok(name)
        })
        .ok()
    }


    /// The persisted principal for a certificate. `own_user_pub` is the owner
    /// key this device trusts, when it has one; the caller supplies it so this
    /// module never guesses at host policy.
    pub fn persisted_principal_for_cert(
        &self,
        cert: &DeviceCert,
        own_user_pub: Option<&[u8; 32]>,
    ) -> (PrincipalKind, Option<u64>, Option<u64>, Option<u64>) {
        principal_from_records(&self.devices_records(), cert, own_user_pub)
    }

    /// This device's own certificate as stored, with the same three sources the
    /// CLI always used: the local certificate record, then the record under the
    /// process display name, then any record whose key is this device's key.
    pub fn local_device_cert(
        &self,
        local_device_pub: Option<&[u8; 32]>,
        display_name: &str,
    ) -> Option<DeviceCert> {
        crate::test_hooks::trace_store_read("local_device_cert");
        if let (Some(local_device_pub), Ok(raw)) = (
            local_device_pub,
            read_store_text(&self.local_device_cert_path()),
        ) {
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                if let Some(cert) = DeviceCert::from_json(&value["cert"]) {
                    if cert.device_pub == *local_device_pub && cert.verify(now_secs()).is_ok() {
                        return Some(cert);
                    }
                }
            }
        }
        if let Some(cert) = self.device_cert_for(display_name) {
            if cert.verify(now_secs()).is_ok() {
                return Some(cert);
            }
        }
        let local_device_pub = local_device_pub?;
        self.devices_records().into_iter().find_map(|d| {
            let cert = DeviceCert::from_json(&d["deviceCert"])?;
            (cert.device_pub == *local_device_pub && cert.verify(now_secs()).is_ok())
                .then_some(cert)
        })
    }

    /// This device's own certificate as stored, WITHOUT the expiry check: for
    /// saying "your access expired" truthfully, never for authorizing anything.
    pub fn own_cert_ignoring_expiry(&self, local_device_pub: &[u8; 32]) -> Option<DeviceCert> {
        crate::test_hooks::trace_store_read("own_cert_ignoring_expiry");
        let raw = read_store_text(&self.local_device_cert_path()).ok()?;
        let value: Value = serde_json::from_str(&raw).ok()?;
        let cert = DeviceCert::from_json(&value["cert"])?;
        (cert.device_pub == *local_device_pub).then_some(cert)
    }

    /// The key that identifies "same mesh as me": the owner key from the
    /// registry if this device holds one, else the issuer key in its own
    /// certificate or the rooted access store.
    pub fn owner_pub_for_resources(&self, local_device_pub: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        use crate::access_store::PersistentAccessStore;
        let opened = PersistentAccessStore::has_files(&self.root)
            .then(|| PersistentAccessStore::open_shared(&self.root).ok())
            .flatten();
        self.owner_pub_for_resources_in(local_device_pub, opened.as_deref())
    }

    /// [`Self::owner_pub_for_resources`] over the access store the caller
    /// already opened (`None`: none opens here).
    pub fn owner_pub_for_resources_in(
        &self,
        local_device_pub: Option<&[u8; 32]>,
        opened: Option<&crate::access_store::PersistentAccessStore>,
    ) -> Option<[u8; 32]> {
        if let Some(pub_bytes) = crate::owner_authority::owner_pub_in(&self.root, opened) {
            return Some(pub_bytes);
        }
        if let Some(cert) = local_device_pub.and_then(|p| self.own_cert_ignoring_expiry(p)) {
            return Some(cert.user_pub);
        }
        if let Some(pub_bytes) = self
            .local_device_cert_record()
            .as_ref()
            .and_then(|record| DeviceCert::from_json(&record["cert"]))
            .map(|cert| cert.user_pub)
        {
            return Some(pub_bytes);
        }
        opened.map(|ps| *ps.store().root())
    }


    /// Whether this instance has an identity at all: a rooted access store
    /// or a local certificate record.
    pub fn has_identity(&self) -> bool {
        crate::access_store::PersistentAccessStore::has_files(&self.root)
            || self.local_device_cert_path().exists()
    }

    pub fn ensure_identity_absent(&self) -> Result<()> {
        anyhow::ensure!(
            !self.local_device_cert_path().exists(),
            "this device already has joined identity state"
        );
        anyhow::ensure!(
            !crate::access_store::PersistentAccessStore::has_files(&self.root),
            "an owner-key registry already exists"
        );
        Ok(())
    }

    /// The owner key that signed this device's local certificate, if one is
    /// recorded. Read only.
    pub fn local_cert_owner(&self) -> Option<[u8; 32]> {
        let raw = read_store_text(&self.local_device_cert_path()).ok()?;
        let record: Value = serde_json::from_str(&raw).ok()?;
        DeviceCert::from_json(&record["cert"]).map(|cert| cert.user_pub)
    }

    /// One `key value` per line, matching the CLI's long-standing config
    /// format. The read/modify/write runs under `config.lock` so a name set by
    /// a join cannot be lost to another setting written at the same time.
    pub fn set_config(&self, key: &str, value: &str) -> Result<()> {
        create_private_dir_all(&self.root)
            .with_context(|| format!("create config dir {}", self.root.display()))?;
        let _lock = StoreLock::acquire(&self.config_lock_path())
            .with_context(|| format!("lock {}", self.config_lock_path().display()))?;
        let p = self.config_path();
        let mut lines: Vec<String> = std::fs::read_to_string(&p)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.split_whitespace().next() != Some(key))
            .map(|l| l.to_string())
            .collect();
        lines.push(format!("{key} {value}"));
        write_state(&p, &(lines.join("\n") + "\n"))
            .context("atomic write config")
    }

    /// A config value, trimmed. A bare key (empty value) reads as absent, the
    /// same rule the CLI's `config_get` used.
    pub fn config_value(&self, key: &str) -> Option<String> {
        crate::test_hooks::trace_store_read("config_value");
        config_line_value(&read_store_text(&self.config_path()).ok()?, key)
    }

    /// [`config_value`](Self::config_value) from the disk NOW, never from the
    /// loop's facts. For a key an operator edits by hand in the config file
    /// and the daemon reads only when it acts (a mount's share root): the file
    /// has no writer that tells the daemon, so a held copy would answer with
    /// the file as it was up to a refresh ago. One small read, at the event.
    pub fn config_value_now(&self, key: &str) -> Option<String> {
        let bytes = loop_facts::fs_read(&self.config_path()).ok()?;
        config_line_value(&String::from_utf8(bytes).ok()?, key)
    }

    pub fn device_name(&self) -> Option<String> {
        self.config_value("name")
    }

    pub fn set_device_name(&self, name: &str) -> Result<()> {
        self.set_config("name", name)
    }



    /// The fleet rendezvous secret at this instance's `fleet.rv`, if any.
    pub fn fleet_rv(&self) -> Option<String> {
        crate::test_hooks::trace_store_read("fleet_rv");
        let raw = read_store_text(&self.root.join("fleet.rv")).ok()?;
        let s = raw.trim().to_string();
        (hex::decode(&s).map(|b| b.len()).ok() == Some(32)).then_some(s)
    }

    /// The owner's copy, minted on first use. Only a device holding the owner
    /// key calls this; every other device receives it at enrollment.
    pub fn fleet_rv_load_or_create(&self) -> anyhow::Result<String> {
        if let Some(s) = self.sync_mesh_fleet_rv() {
            return Ok(s);
        }
        if let Some(s) = self.fleet_rv() {
            return Ok(s);
        }
        let s = crate::secret::fresh_secret();
        self.store_fleet_rv(&s)?;
        Ok(s)
    }

    /// The mesh's own fleet rendezvous secret
    /// ([`crate::authkey_access::fleet_rv_of`]) when this device's access store
    /// holds the mesh's genesis, written to `fleet.rv` when the file is missing
    /// or holds another value (a random one minted before, or one handed over
    /// at a join). Every member then holds the same secret, whatever path it
    /// joined by. None without a mesh, and None unless this device is itself
    /// an enrolled member (owner proof, not cut): a key-joined device, a
    /// removed or frozen one, or a box that holds the owner's mesh without
    /// being enrolled also holds the genesis, but derives nothing here and
    /// keeps its file as it was. Knowing the channel admits no one either
    /// way: a link met on it owes a fleet-hello, verified against the store.
    pub fn sync_mesh_fleet_rv(&self) -> Option<String> {
        if !crate::access_store::PersistentAccessStore::has_files(&self.root) {
            return None;
        }
        let ps = crate::access_store::PersistentAccessStore::open_shared(&self.root).ok()?;
        if !self.this_device_is_member_of(&ps, now_secs()) {
            return None;
        }
        let rv = crate::authkey_access::fleet_rv_of(ps.store())?;
        if self.fleet_rv().as_deref() != Some(rv.as_str()) {
            let _ = self.store_fleet_rv(&rv);
        }
        Some(rv)
    }

    /// Persist a fleet rendezvous secret received at enrollment.
    pub fn store_fleet_rv(&self, hex_secret: &str) -> anyhow::Result<()> {
        if hex::decode(hex_secret).map(|b| b.len()).ok() != Some(32) {
            anyhow::bail!("fleet rendezvous secret must be 32 bytes of hex");
        }
        write_state(&self.root.join("fleet.rv"), hex_secret)?;
        Ok(())
    }

    /// Whether `name` is pinned to a DIFFERENT device identity than
    /// `device_pub_hex`.
    pub fn name_pinned_by_other(&self, name: &str, device_pub_hex: &str) -> bool {
        self.devices_records().iter().any(|d| {
            record_label(&d) == Some(name)
                && d["deviceKey"]
                    .as_str()
                    .is_some_and(|p| p != device_pub_hex)
        })
    }

    /// What to re-invite an expired delegated device with: the ceiling it was
    /// admitted with and the lifetime its invitation granted. Pure over the
    /// record, so the refusal text and the re-invitation cannot drift.
    pub fn reinvite_for(&self, device_pub: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
        let key = hex::encode(device_pub);
        self.devices_records()
            .iter()
            .find(|d| d["deviceKey"].as_str() == Some(key.as_str()))
            .and_then(reinvite_from_record)
    }

    /// The local certificate record's `{name, cert}` object, if it parses.
    pub fn local_device_cert_record(&self) -> Option<Value> {
        crate::test_hooks::trace_store_read("local_device_cert_record");
        read_store_text(&self.local_device_cert_path())
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    }

    /// Persist the local certificate record atomically, owner-only.
    pub fn write_local_device_cert_record(&self, record: &Value) -> Result<()> {
        let path = self.local_device_cert_path();
        write_state(&path, &serde_json::to_string_pretty(record)?)
            .with_context(|| format!("write local device certificate to {}", path.display()))
    }

    // ---------------------------------------------------------- provisional --

    /// Store a provisional identity (held in a sidecar, not durable trust) for
    /// the later overlay check.
    pub fn store_provisional_identity(&self, name: &str, peer_cert: &DeviceCert) -> Result<()> {
        let p = self.provisional_path(name);
        let now = now_secs();
        // A removed device's proof leaves no record: checked before the write.
        if self.record_refused_for(&peer_cert.device_pub, now) {
            anyhow::bail!("the owner removed this device: no record is kept for it");
        }
        if let Some(dir) = p.parent() {
            sweep_stale_provisional(dir, now);
        }
        let data = json!({
            "name": name,
            "deviceCert": peer_cert.to_json(),
            "storedAt": now
        });
        secret_write::SecretFile::write_str(&p, &serde_json::to_string_pretty(&data)?)?;
        Ok(())
    }

    pub fn load_provisional_identity(&self, name: &str) -> Option<DeviceCert> {
        crate::test_hooks::trace_store_read("load_provisional_identity");
        let raw = loop_facts::fs_read_to_string(&self.provisional_path(name)).ok()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        DeviceCert::from_json(&v["deviceCert"])
    }

    pub fn clear_provisional_identity(&self, name: &str) {
        let _ = std::fs::remove_file(self.provisional_path(name));
    }

    // ---------------------------------------------------------- capabilities --





}

#[cfg(feature = "dispatch")]
mod port_impl {
    use super::*;
    use crate::recv::ports::RecvStore;
    use async_trait::async_trait;

    #[async_trait]
    impl RecvStore for DeviceStore {
        fn devices_records(&self) -> Vec<Value> {
            DeviceStore::devices_records(self)
        }
        fn devices_snapshot(&self) -> anyhow::Result<Vec<Value>> {
            DeviceStore::devices_snapshot(self)
        }
        fn read_snapshot_paths(&self) -> Vec<PathBuf> {
            DeviceStore::read_snapshot_paths(self)
        }

        fn sibling_dial_targets(&self, now: u64) -> Vec<(String, [u8; 32])> {
            DeviceStore::sibling_dial_targets(self, now)
        }

        fn devices_touch(
            &self,
            name: &str,
            v6: Option<std::net::Ipv6Addr>,
            v4: Option<std::net::Ipv4Addr>,
        ) {
            DeviceStore::devices_touch(self, name, v6, v4)
        }

        fn devices_remove(&self, name: &str) -> Result<()> {
            DeviceStore::devices_remove(self, name)
        }

        fn devices_store(&self, name: &str, secret: &str) -> Result<String> {
            DeviceStore::devices_store(self, name, secret)
        }
        fn devices_store_remembered(&self, name: &str, secret: &str) -> Result<String> {
            DeviceStore::devices_store_remembered(self, name, secret)
        }
        fn devices_set_remembered_cert(&self, name: &str, secret: &str, cert: &DeviceCert) -> Result<()> {
            DeviceStore::devices_set_remembered_cert(self, name, secret, cert)
        }

        fn devices_store_new(
            &self,
            name: &str,
            secret: &str,
            introduced_by: Option<&str>,
        ) -> Result<String> {
            DeviceStore::devices_store_new(self, name, secret, introduced_by)
        }

        fn device_was_introduced(&self, name: &str) -> bool {
            DeviceStore::device_was_introduced(self, name)
        }

        fn devices_sweep_lapsed(&self, now: u64) -> usize {
            DeviceStore::devices_sweep_lapsed(self, now)
        }

        fn devices_upsert_atomic(
            &self,
            name: &str,
            secret: Option<&str>,
            cert: Option<&DeviceCert>,
            caps: Option<&[String]>,
            scope: Option<u8>,
            user_key_hex: Option<&str>,
            delegated: Option<(&[String], u64, u64, u64)>,
            allow_reanchor: bool,
        ) -> Result<String> {
            DeviceStore::devices_upsert_atomic(
                self,
                name,
                secret,
                cert,
                caps,
                scope,
                user_key_hex,
                delegated,
                allow_reanchor,
            )
        }

        fn promote_provisional_identity(
            &self,
            name: &str,
            cert: &DeviceCert,
            scope: u8,
        ) -> Result<()> {
            DeviceStore::promote_provisional_identity(self, name, cert, scope)
        }




        fn mark_lapsed_now(&self, device_pub: &[u8; 32]) -> Option<String> {
            DeviceStore::mark_lapsed_now(self, device_pub)
        }

        fn sanitize_device_name(&self, name: &str) -> String {
            sanitize_device_name(name)
        }

        fn devices_find_by_device_pub(&self, device_pub: &[u8; 32]) -> Option<Value> {
            DeviceStore::devices_find_by_device_pub(self, device_pub)
        }

    }
}

/// The `(key, secret)` of every pairing in `arr`: a record that holds a pair
/// secret and a device key.
fn pairing_bindings(arr: &[Value]) -> Vec<([u8; 32], String)> {
    arr.iter()
        .filter_map(|d| Some((record_key(d)?, d["secret"].as_str().filter(|s| !s.is_empty())?.to_string())))
        .collect()
}

/// Write `devices.json` in `dir` together with the format marker, as the store
/// itself does. For fixtures that need a store with given records already in it.
pub fn write_devices_json(dir: impl AsRef<Path>, data: impl AsRef<[u8]>) -> std::io::Result<()> {
    let dir = dir.as_ref();
    create_private_dir_all(dir)?;
    let marker = dir.join(format!("{FORMAT_FILE}.fixture.{}", std::process::id()));
    std::fs::write(&marker, FORMAT_CURRENT)?;
    std::fs::rename(&marker, dir.join(FORMAT_FILE))?;
    // A fixture that names a record's certificate gets the `deviceKey` the
    // store would have written beside it, and a record named the old way gets
    // its `label`; the store itself reads only those.
    let mut data = data.as_ref().to_vec();
    if let Ok(Value::Array(mut records)) = serde_json::from_slice::<Value>(&data) {
        let mut changed = false;
        for r in records.iter_mut() {
            if r["deviceKey"].is_null() {
                if let Some(k) = r["deviceCert"]["devicePub"].as_str().map(str::to_string) {
                    r["deviceKey"] = json!(k);
                    changed = true;
                }
            }
            // A fixture written with the old field name gets the label field.
            if r[LABEL_FIELD].is_null() {
                if let Some(n) = r.as_object_mut().and_then(|o| o.remove("name")) {
                    r[LABEL_FIELD] = n;
                    changed = true;
                }
            }
        }
        if changed {
            data = serde_json::to_vec_pretty(&records).unwrap_or(data);
        }
    }
    // Replaced by a rename, as every writer of the store does: readers see a
    // write as a new file (`read_state_bytes`).
    let tmp = dir.join(format!("{DEVICES_FILE}.fixture.{}", std::process::id()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, dir.join(DEVICES_FILE))
}

/// A device key a pairing is bound to. There is no public constructor: a
/// pairing is bound only where a record that holds the key is read (this
/// module), or by a simulated store through [`Pairing::bind`], which a guard
/// confines to the simulator. The key never changes once bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BoundKey([u8; 32]);

impl BoundKey {
    pub fn bytes(&self) -> [u8; 32] {
        self.0
    }
}

/// One pairing: the peer's device key, the secret both sides share, and the
/// label this device shows for it. The label is display only and is never
/// matched against. A record whose key no link has proven is not a pairing yet
/// (see `pending_records`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pairing {
    key: BoundKey,
    pub secret: String,
    pub label: String,
}

impl Pairing {
    /// The key this pairing is bound to.
    pub fn key(&self) -> [u8; 32] {
        self.key.0
    }

    /// A pairing bound to `key`. For a store that holds the key from a proof;
    /// the simulator's store is the only caller outside this module.
    pub fn bind(key: [u8; 32], secret: String, label: String) -> Self {
        Self { key: BoundKey(key), secret, label }
    }

    fn from_record(d: &Value) -> Option<Self> {
        let key = hex::decode(d["deviceKey"].as_str()?).ok()?;
        Some(Self::bind(key.try_into().ok()?, d["secret"].as_str()?.to_string(), record_label(&d)?.to_string()))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod state_dir_creation_tests {
    /// The directories that hold state (config dir, `access/`) are made by
    /// `create_private_dir_all`, never by a bare `create_dir_all`, which asks
    /// for 0777 and lets the umask decide (775 under the common umask 002, and
    /// the config dir holds the identity key). The access store's own creators
    /// are the ones that missed it.
    #[test]
    fn the_access_store_makes_its_directories_through_the_private_creator() {
        let text = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/access_store.rs");
        let body = tunlion_source_scan::production(&text);
        let body = body.as_str();
        let bare: Vec<usize> = body
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("fs::create_dir_all(") && !l.trim_start().starts_with("//"))
            .map(|(i, _)| i + 1)
            .collect();
        assert!(bare.is_empty(), "bare create_dir_all in access_store.rs at lines {bare:?}; use recv::store::create_private_dir_all");
    }
}
