//! Fleet roster store (`roster.json`), independent of `DeviceStore`.

use super::read_store_text;
use std::io;
use std::path::PathBuf;

/// The fleet roster file name, relative to the config root.
pub const ROSTER_FILE: &str = "roster.json";

/// Explicit-root store owning `roster.json`.
#[derive(Clone, Debug)]
pub struct RosterStore {
    root: PathBuf,
}

impl RosterStore {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join(ROSTER_FILE)
    }

    pub fn read_text(&self) -> io::Result<String> {
        read_store_text(&self.path())
    }
}
