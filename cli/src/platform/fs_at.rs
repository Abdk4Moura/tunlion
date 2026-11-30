//! CLI shim over `filament_peerloop::fs_at`.
//!
//! The directory-relative metadata/read primitives moved with the mount server
//! (`git mv`), so the security-reviewed implementation has one home. The CLI's
//! `platform::fs_at` name still resolves for its own mode setters.
#![allow(unused_imports)]

pub use filament_peerloop::fs_at::*;

/// The (device, inode) pair naming the file at `path`, following symlinks.
/// Two paths name the same file exactly when these match; a file replaced by
/// a rename gets a new inode even when its size and times look the same.
/// None where the platform has no inode (Windows) or the file cannot be read.
#[cfg(unix)]
pub fn file_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(not(unix))]
pub fn file_dev_ino(_path: &std::path::Path) -> Option<(u64, u64)> {
    None
}
