//! Key revocation block store (`revoked-keys.json`), independent of `DeviceStore`.
//!
//! PROVENANCE IS PART OF THE FORMAT: an entry here means "FORGOTTEN", and
//! nothing else. It is written only by the removal service's Forget mode and
//! lifted by an explicit re-add or `promote`. Every peer-facing path reads a
//! hit as "not recognized", on admission and mid-session alike.

use super::{
    JsonArrayBackup, read_json_array_checked, snapshot_read, with_json_array_mut_at,
};
use anyhow::Result;
use serde_json::Value;
use std::io;
use std::path::PathBuf;

/// The key-revocation block's file name, relative to the root.
pub const KEY_REVOCATIONS_FILE: &str = "revoked-keys.json";
/// The cross-process lock sidecar used for the `revoked-keys.json`
/// read/modify/write.
pub const KEY_REVOCATIONS_LOCK_FILE: &str = "revoked-keys.json.lock";

/// Explicit-root store owning `revoked-keys.json` and its lock sidecar.
#[derive(Clone, Debug)]
pub struct RevocationStore {
    root: PathBuf,
}

impl RevocationStore {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join(KEY_REVOCATIONS_FILE)
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join(KEY_REVOCATIONS_LOCK_FILE)
    }

    /// The key-revocation entries, fail-closed: absent is empty, unreadable or
    /// unparseable is an error.
    pub fn entries(&self) -> Result<Vec<Value>> {
        read_json_array_checked(&self.path(), KEY_REVOCATIONS_FILE)
    }

    /// Lock, read, mutate and atomically write `revoked-keys.json`. The
    /// closure returns the facts it lifted and whether the file changed; an
    /// empty lift therefore does not create or rewrite the file. A corrupt
    /// list is an error and is never written over.
    pub(crate) fn with_entries_mut<T>(
        &self,
        f: impl FnOnce(&mut Vec<Value>) -> Result<(T, bool)>,
    ) -> Result<T> {
        with_json_array_mut_at(
            &self.root,
            &self.path(),
            &self.lock_path(),
            KEY_REVOCATIONS_FILE,
            JsonArrayBackup::Plain,
            f,
        )
    }

    /// Load the revocation entries, fail-closed on any read/parse error (`Err(())`).
    pub(super) fn load_entries(&self) -> std::result::Result<Vec<Value>, ()> {
        crate::test_hooks::trace_store_read("load_key_revocations");
        let path = self.path();
        if let Some(read) = snapshot_read(&path) {
            return match read {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(_) => Err(()),
                Ok(raw) => serde_json::from_str::<Vec<Value>>(&raw).map_err(|_| ()),
            };
        }
        match std::fs::metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(()),
            Ok(_) => {}
        }
        let raw = std::fs::read_to_string(&path).map_err(|_| ())?;
        serde_json::from_str::<Vec<Value>>(&raw).map_err(|_| ())
    }

    /// Is this device key revoked by the separate key list, at `now`?
    pub fn device_key_revoked(&self, device_pub: &[u8; 32], now: u64) -> bool {
        let key = hex::encode(device_pub);
        match self.load_entries() {
            Ok(entries) => entries.iter().any(|e| {
                e["devicePub"].as_str() == Some(key.as_str())
                    && e["certExpires"].as_u64().map_or(true, |exp| exp > now)
            }),
            Err(()) => true,
        }
    }
}
