//! CLI shim over `filament_peerloop::fs_at`, plus a file's device and inode
//! (daemon_version).
//!
//! The directory-relative metadata/read primitives moved with the mount server
//! (`git mv`), so the security-reviewed implementation has one home. The CLI's
//! `platform::fs_at` name still resolves for its own mode setters.
#![allow(unused_imports)]

pub use filament_peerloop::fs_at::*;

/// The (device, inode) pair naming the file at `path`, following symlinks.
/// Two paths name the same file exactly when these match; a file replaced by
/// a rename gets a new inode even when its size and times look the same.
/// On Windows the pair is (volume serial number, file index), which NTFS and
/// ReFS keep per file the same way. None where the platform has neither or
/// the file cannot be read.
#[cfg(unix)]
pub fn file_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(windows)]
pub fn file_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    // std opens with read, write and delete sharing, so this never blocks a
    // writer's rename over the file.
    let f = std::fs::File::open(path).ok()?;
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of this
    // plain C struct, and the call only writes into it.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the lifetime of `f`, and `info` is a
    // valid out pointer.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((u64::from(info.dwVolumeSerialNumber), index))
}

#[cfg(not(any(unix, windows)))]
pub fn file_dev_ino(_path: &std::path::Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod file_identity_tests {
    use super::file_dev_ino;

    /// A write that replaces the file (temp file, then rename over it, as
    /// every store writer does) is a new identity; an untouched file keeps
    /// its identity across reads. On every platform CI runs.
    #[test]
    fn a_replacing_write_changes_the_identity_and_none_keeps_it() {
        let dir = std::env::temp_dir().join(format!("tl-file-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("store.json");
        std::fs::write(&p, b"[1]").unwrap();
        let first = file_dev_ino(&p);
        assert!(cfg!(not(any(unix, windows))) || first.is_some(), "no identity on a supported platform");
        assert_eq!(file_dev_ino(&p), first, "an unchanged file keeps its identity");
        let tmp = dir.join("store.json.tmp");
        std::fs::write(&tmp, b"[2]").unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        let second = file_dev_ino(&p);
        if first.is_some() {
            assert_ne!(second, first, "a same-size replacing write must be a new identity");
        }
        assert!(file_dev_ino(&dir.join("missing")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
