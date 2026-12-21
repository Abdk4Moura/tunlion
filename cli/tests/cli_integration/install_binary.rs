//! Install a runnable copy of the CLI for a test.
//!
//! Copying in-process leaves a write descriptor open in the test process while
//! sibling test threads fork; each child inherits it, and exec of the copy is
//! refused (`Text file busy`) until that child execs. `cp` owns the write
//! descriptor in its own process, so no test-thread fork can inherit it. The
//! staged file is renamed into place so replacing a running daemon's binary
//! keeps its old inode.

use std::path::Path;

/// Copy `src` to `dest` as a mode-0755 executable.
pub(crate) fn install_binary(src: &Path, dest: &Path) {
    let name = dest
        .file_name()
        .expect("install destination has a file name");
    let staging = dest.with_file_name(format!(
        ".{}.install-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&staging);
    #[cfg(unix)]
    {
        let status = std::process::Command::new("cp")
            .arg(src)
            .arg(&staging)
            .status()
            .expect("spawn cp to install test binary");
        assert!(
            status.success(),
            "cp {} to {} failed: {status}",
            src.display(),
            staging.display()
        );
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    std::fs::copy(src, &staging).unwrap();
    std::fs::rename(&staging, dest).unwrap_or_else(|e| {
        let _ = std::fs::remove_file(&staging);
        panic!("rename {} to {}: {e}", staging.display(), dest.display());
    });
}

#[cfg(test)]
mod tests {
    use super::install_binary;
    use std::path::Path;

    #[test]
    fn install_binary_leaves_no_descriptor_open_on_the_installed_file() {
        let dir =
            std::env::temp_dir().join(format!("tunlion-install-binary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("tunlion");
        install_binary(Path::new(env!("CARGO_BIN_EXE_tunlion")), &dest);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let dest_meta = std::fs::metadata(&dest).unwrap();
            let dest_id = (dest_meta.dev(), dest_meta.ino());
            for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    if let Ok(meta) = std::fs::metadata(&target) {
                        assert_ne!(
                            (meta.dev(), meta.ino()),
                            dest_id,
                            "{} still points at the installed binary",
                            entry.path().display()
                        );
                    }
                }
            }
        }
        let status = std::process::Command::new(&dest)
            .arg("--version")
            .output()
            .expect("run installed binary");
        assert!(
            status.status.success(),
            "installed binary did not run: {status:?}"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "staging file left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
