//! The persistent mount record (`mounts.json`): one store, read and written by
//! the daemon's control plane and by the CLI's `mount list/check/unmount`.
//! It was typed twice (the CLI kept its own copy beside this one); the host
//! supplies only the config directory, the private write and the mount-point
//! probe.

use crate::host::HostServices;
use anyhow::Result;
use std::path::PathBuf;

const MOUNTS_FILE: &str = "mounts.json";

/// One persistent mount record. Same fields and serde shape as the CLI's.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct MountEntry {
    pub id: String,
    pub parent_id: Option<String>,
    pub local: String,
    pub peer: String,
    pub remote: String,
    pub pid: u32,
    pub read_only: bool,
    #[serde(default)]
    pub auto_restore: bool,
    pub created: String,
}

pub fn mounts_path(host: &dyn HostServices) -> PathBuf {
    host.config_dir().join(MOUNTS_FILE)
}

pub fn load_mounts(host: &dyn HostServices) -> Vec<MountEntry> {
    let path = mounts_path(host);
    let Ok(data) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn save_mounts(host: &dyn HostServices, mounts: &[MountEntry]) -> Result<()> {
    let path = mounts_path(host);
    let data = serde_json::to_string_pretty(mounts)?;
    // Owner-only and atomic (creates the directory 0700 too): the host owns
    // the private-write primitive (the CLI uses SecretFile).
    host.write_private_file(&path, data.as_bytes())?;
    Ok(())
}

pub fn add_mount(host: &dyn HostServices, entry: MountEntry) -> Result<()> {
    let mut mounts = load_mounts(host);
    // Remove any stale entry for the same local path.
    mounts.retain(|m| m.local != entry.local);
    mounts.push(entry);
    save_mounts(host, &mounts)
}

pub fn remove_mount(host: &dyn HostServices, local: &str) -> Result<()> {
    let mut mounts = load_mounts(host);
    mounts.retain(|m| m.local != local);
    save_mounts(host, &mounts)
}

pub fn find_parent_mount(host: &dyn HostServices, local: &str) -> Option<String> {
    let mounts = load_mounts(host);
    mounts
        .iter()
        .filter(|m| local.starts_with(&m.local) && m.local != local && is_mount_alive(host, m))
        .max_by_key(|m| m.local.len())
        .map(|m| m.id.clone())
}

pub fn find_child_mounts(host: &dyn HostServices, parent_id: &str) -> Vec<MountEntry> {
    load_mounts(host)
        .into_iter()
        .filter(|m| m.parent_id.as_deref() == Some(parent_id))
        .collect()
}

pub fn is_mount_alive(host: &dyn HostServices, entry: &MountEntry) -> bool {
    host.is_mount_point(&entry.local)
}

pub fn generate_mount_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 4];
    // Use /dev/urandom for true randomness.
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf));
    let val = u32::from_ne_bytes(buf);
    format!("{:06x}", val & 0xffffff)
}

pub fn unique_mount_id(host: &dyn HostServices) -> String {
    let mounts = load_mounts(host);
    loop {
        let id = generate_mount_id();
        if !mounts.iter().any(|m| m.id == id) {
            return id;
        }
    }
}
