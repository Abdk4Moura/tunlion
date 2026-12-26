//! Write secret data with platform-appropriate restrictive permissions.
//!
//! Carved out of `cli/src/platform/mod.rs` so every trust crate shares one
//! byte-identical secret writer. Pure `std` + `std::process::Command`; no app
//! coupling and no `windows` crate (the DACL path shells out to `icacls`).

use std::io::{self, Write};
use std::path::Path;

/// Write secret data with platform-appropriate restrictive permissions.
///
/// Unix: creates with mode 0o600 (owner rw only) — no world-readable window.
/// Windows: applies per-user DACL via icacls (inheritance disabled, owner-only).
/// %APPDATA% already restricts to the user by default, so the icacls call is
/// defense-in-depth matching chmod 0600 semantics.
///
/// Upgrade note: the Windows path uses `icacls` for pragmatic zero-dependency
/// delivery. A future iteration should switch to `SetNamedSecurityInfoW` via
/// the `windows` crate for a locale-safe, shell-free API call.
pub struct SecretFile;

impl SecretFile {
    /// Write `data` to `path`, creating parent directories as needed.
    /// On success, the file is readable only by the current user.
    pub fn write(path: impl AsRef<Path>, data: &[u8]) -> io::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        SecretFile::write_raw(path, data)?;
        SecretFile::restrict(path)?;
        Ok(())
    }

    /// Write a string as UTF-8.
    pub fn write_str(path: impl AsRef<Path>, s: &str) -> io::Result<()> {
        SecretFile::write(path, s.as_bytes())
    }

    /// Restrict an existing file to owner-only access.
    /// For files created by external processes (e.g. ssh-keygen).
    pub fn restrict(path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(windows)]
        {
            restrict_dacl(path)?;
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
        }
        Ok(())
    }

    /// Create-with-only-if-absent write: exactly one concurrent caller wins
    /// and lands its bytes; losers learn `Ok(false)` and the winner's bytes
    /// stay. This is the mint primitive for first-use key creation, where
    /// last-rename-wins would let two callers enroll different keys than
    /// the one left on disk. Returns `Ok(true)` when this call wrote.
    pub fn write_new(path: impl AsRef<Path>, data: &[u8]) -> io::Result<bool> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        let temp = Self::write_temp(path, data, true)?;
        match std::fs::hard_link(&temp, path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temp);
                Self::fsync_parent(path)?;
                Self::restrict(path)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&temp);
                Ok(false)
            }
            Err(_) => {
                // Filesystem without hard links: fall back to a
                // check-then-rename. The window is the best this
                // filesystem offers; the existence check still honours
                // an already-landed winner in the common case.
                if path.exists() {
                    let _ = std::fs::remove_file(&temp);
                    return Ok(false);
                }
                match std::fs::rename(&temp, path) {
                    Ok(()) => {
                        Self::fsync_parent(path)?;
                        Self::restrict(path)?;
                        Ok(true)
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&temp);
                        if path.exists() {
                            Ok(false)
                        } else {
                            Err(e)
                        }
                    }
                }
            }
        }
    }

    /// Write `data` to a uniquely named temp beside `path`, fsynced.
    /// Uniqueness is load-bearing: temp names keyed on pid alone collide
    /// for concurrent writers in one process, whose renames then steal
    /// each other's temp and fail.
    fn write_temp(path: &Path, data: &[u8], durable: bool) -> io::Result<std::path::PathBuf> {
        static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = path.parent().unwrap_or(std::path::Path::new("."));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp = dir.join(format!(
            "{}.tmp.{}.{}.{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id(),
            nanos,
            TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // Write to temp file. ANY failure from here on removes the temp: a write
        // that hit ENOSPC used to leave `config.tmp.<pid>` (and the same for
        // armed.json, devices.json) behind forever, eating the very space whose
        // absence caused the failure.
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let written = opts.open(&temp).and_then(|mut f| {
            f.write_all(data)?;
            if durable {
                f.sync_all()?;
            }
            Ok(())
        });
        match written {
            Ok(()) => Ok(temp),
            Err(e) => {
                let _ = std::fs::remove_file(&temp);
                Err(e)
            }
        }
    }

    /// Atomic write: write to temp file, fsync, then rename over original.
    /// This prevents data loss on ENOSPC/crash - either old file or new file,
    /// never a truncated/empty file.
    fn write_raw(path: &Path, data: &[u8]) -> io::Result<()> {
        Self::replace(path, data, true)
    }

    /// Write a record whose meaning ends with this boot, readable only by the
    /// current user: replaced atomically (a reader sees the old file or the
    /// new one, never a torn one, and a process killed at any point leaves
    /// one of the two), but not forced to the disk. A crash of the machine
    /// can lose the latest write, and the record then names nothing anyway.
    /// What the daemon writes on the path of a command it serves (the
    /// process groups it is serving) goes here: an fsync on a busy disk took
    /// tens to hundreds of milliseconds, and every command waited for it.
    pub fn write_for_this_boot(path: impl AsRef<Path>, data: &[u8]) -> io::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        SecretFile::replace(path, data, false)?;
        SecretFile::restrict(path)
    }

    fn replace(path: &Path, data: &[u8], durable: bool) -> io::Result<()> {
        let temp = Self::write_temp(path, data, durable)?;
        let done = |path: &Path| if durable { Self::fsync_parent(path) } else { Ok(()) };
        // Atomic rename over original.
        //
        // WINDOWS NEEDS A RETRY and POSIX does not. On POSIX rename(2) onto an
        // existing path is atomic and succeeds even while other processes hold
        // the old inode open. On Windows the call fails outright if ANY handle
        // is open on the destination, and a handle appears there routinely and
        // briefly: the indexer, a virus scanner, or a reader that has not yet
        // been dropped. The result is a write that looks like it landed and did
        // not, which is how #349 presented -- a value not visible to the very
        // next read, on Windows only, on the second write of a file rather than
        // the first, because the first has no destination to replace.
        //
        // Bounded and short: five attempts over ~100ms, then surface the real
        // error. This never loops on POSIX because the first attempt succeeds.
        let mut last = match std::fs::rename(&temp, path) {
            Ok(()) => return done(path),
            Err(e) => e,
        };
        for backoff_ms in [5u64, 10, 25, 50] {
            std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
            match std::fs::rename(&temp, path) {
                Ok(()) => return done(path),
                Err(e) => last = e,
            }
        }
        let _ = std::fs::remove_file(&temp);
        Err(last)
    }

    /// Best-effort parent-directory fsync, for crash durability of the rename.
    fn fsync_parent(path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::OpenOptions::new().read(true).open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

/// THE one creator of a directory that holds tunlion state (config dir, `access/`,
/// `identity/`, pin and cache dirs under it): every such creator goes through it.
/// Creates `dir` and any missing parents owner-only (0700) regardless of the
/// umask. `create_dir_all` lets the umask decide, so under `umask 0000` the
/// directory holding a secret came out world-writable, and anyone could replace
/// the file inside it. Directories that already exist are left as they are.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut missing = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.exists() {
                break;
            }
            missing.push(p.to_path_buf());
            cur = p.parent();
        }
        for p in missing.iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(p) {
                Ok(()) => {
                    // A umask can strip bits from the requested mode; say it outright.
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && p.is_dir() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Resolve the current process's user SID from the access token.
///
/// We deliberately do NOT use the `%USERNAME%` env var: in a Windows SERVICE
/// context (LocalSystem, a machine account, or any non-interactive logon)
/// USERNAME is frequently absent, so keying the ACL off it makes
/// `restrict_dacl` fail for a reason unrelated to key exposure. Even when set,
/// a display name is locale- and rename-fragile.
///
/// `whoami /user` reads the calling process's token directly (the same
/// TokenUser SID an interactive user would get), is present on every supported
/// Windows SKU, and needs no added dependency, so it works identically whether
/// tunlion runs interactively or as a service. Fail-closed: if no SID can be
/// parsed we return Err (the caller fails loud) rather than guessing a
/// principal.
#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    // The SID cannot change while this process runs, and every private write
    // asks for it, so look it up once (a daemon writes private files often).
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.clone());
    }
    let sid = lookup_user_sid()?;
    Ok(SID.get_or_init(|| sid).clone())
}

/// A captured, non-interactive helper process (whoami, icacls). It never needs
/// a console: CREATE_NO_WINDOW keeps one from flashing on screen when the
/// caller (the detached daemon) has no console of its own.
#[cfg(windows)]
fn quiet_command(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut c = std::process::Command::new(program);
    c.creation_flags(CREATE_NO_WINDOW);
    c
}

#[cfg(windows)]
fn lookup_user_sid() -> io::Result<String> {
    let out = quiet_command("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("failed to run whoami: {e}")))?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("whoami /user failed with exit code {:?}", out.status.code()),
        ));
    }
    // Output is one CSV row, no header: "DOMAIN\\user","S-1-5-21-...".
    // Extract the SID token (well-known `S-1-...` form) by scanning fields
    // rather than trusting exact quoting/positions across locales. A SID
    // contains only 'S', digits, and '-', so it is isolated cleanly by
    // splitting on comma / quote / whitespace.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let sid = stdout
        .split(|c: char| c == ',' || c == '"' || c.is_whitespace())
        .find(|tok| tok.starts_with("S-1-"));
    match sid {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(io::Error::new(
            io::ErrorKind::Other,
            format!("could not parse a user SID from whoami output: {:?}", stdout.trim()),
        )),
    }
}

#[cfg(windows)]
fn restrict_dacl(path: &Path) -> io::Result<()> {
    // Grant to the current user's SID (from the process token), NOT %USERNAME%.
    // icacls accepts a raw SID via the `*S-1-...` syntax, which is the
    // canonical, service-safe, locale-independent principal.
    let sid = current_user_sid()?;
    let path_str = path.display().to_string();
    // Capture (not inherit) icacls' stdout: even with `/Q` it prints the noisy
    // "Successfully processed 1 files; Failed processing 0 files" banner to the
    // parent's stdout, which leaks into every managed-key install. Buffer it and
    // only surface the output when the call actually fails.
    let out = quiet_command("icacls")
        .args([&path_str, "/inheritance:r", "/grant:r", &format!("*{sid}:(F)"), "/Q"])
        .output()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("failed to run icacls: {e}")))?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "icacls failed with exit code {:?}: {}{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim(),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record for this boot replaces the old file whole, owner-only, and
    /// leaves no temp beside it.
    #[test]
    fn a_boot_record_replaces_the_file_whole_and_private() {
        let dir = std::env::temp_dir().join(format!("secret-write-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("exec.groups");
        SecretFile::write_for_this_boot(&path, b"1 a b\n").unwrap();
        SecretFile::write_for_this_boot(&path, b"2 c d\n3 e f\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"2 c d\n3 e f\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "a temp was left: {names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
