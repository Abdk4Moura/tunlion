//! Transfer history store (`transfers.json`), independent of `DeviceStore`.

use super::{StoreLock, create_private_dir_all};
use super::ReceivedFileRecord;
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;

/// The transfer history file name, relative to the config root.
pub const TRANSFERS_FILE: &str = "transfers.json";
/// How many transfer records are kept. Oldest fall off the front.
pub const MAX_TRANSFERS_RECORDS: usize = 200;

/// Explicit-root store owning `transfers.json` and its `transfers.json.lock` sidecar.
#[derive(Clone, Debug)]
pub struct TransferStore {
    root: PathBuf,
}

impl TransferStore {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join(TRANSFERS_FILE)
    }

    /// Read all recorded transfers, oldest first. Tolerant: returns empty when
    /// absent or unreadable.
    pub fn load(&self) -> Vec<Value> {
        super::loop_facts::fs_read_to_string(&self.path())
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
    }

    /// Append already-shaped transfer records, keeping the newest 200. Best-effort.
    pub fn append_values(&self, values: Vec<Value>) {
        if values.is_empty() {
            return;
        }
        if create_private_dir_all(&self.root).is_err() {
            return;
        }
        let path = self.path();
        let Ok(_lock) = StoreLock::acquire(&path.with_extension("json.lock")) else {
            return;
        };
        let mut all = self.load();
        all.extend(values);
        if all.len() > MAX_TRANSFERS_RECORDS {
            let drop = all.len() - MAX_TRANSFERS_RECORDS;
            all.drain(..drop);
        }
        if let Ok(body) = serde_json::to_string(&Value::Array(all)) {
            let _ = secret_write::SecretFile::write_str(&path, &body);
        }
    }

    /// Persist a receiver completion fact, not a file-existence observation.
    /// Uses the same bounded JSON schema and stable writer sidecar as CLI
    /// history. A corrupt journal is preserved and reported, never overwritten.
    pub fn record_received_file(&self, record: &ReceivedFileRecord) -> io::Result<()> {
        create_private_dir_all(&self.root)?;
        let path = self.path();
        let _lock = StoreLock::acquire(&path.with_extension("json.lock"))?;
        let mut rows: Vec<Value> = match super::loop_facts::fs_read(&path) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        rows.push(json!({
            "time": record.time, "direction": "in", "peer": record.peer,
            "file": record.file, "stored": record.stored, "bytes": record.bytes,
            "sha256": record.sha256, "ok": record.ok,
        }));
        if rows.len() > MAX_TRANSFERS_RECORDS {
            rows.drain(..rows.len() - MAX_TRANSFERS_RECORDS);
        }
        let body = serde_json::to_string(&rows)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        secret_write::SecretFile::write_str(&path, &body)
    }
}
