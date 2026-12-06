//! Platform facts for the Touch ID helper (cli/src/touchid.rs): where the
//! binary lives, who owns it, and the file checks before the helper runs.
//! The helper exists on macOS only; elsewhere these refuse.

use std::path::{Path, PathBuf};

/// This binary's directory (after resolving links) and the uid that owns it.
pub(crate) fn binary_dir_and_owner() -> Result<(PathBuf, u32), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("cannot find this binary ({e})"))?;
        let owner = std::fs::metadata(&exe).map_err(|e| format!("{}: {e}", exe.display()))?.uid();
        let dir = exe.parent().ok_or("this binary has no directory")?.to_path_buf();
        Ok((dir, owner))
    }
    #[cfg(not(unix))]
    {
        Err("a Touch ID key needs macOS".to_string())
    }
}

/// The helper file at `path`: a regular file (not a link), owned by
/// `owner_uid` or root, executable, not writable by group or others, in a
/// directory that is not writable by group or others either.
pub(crate) fn check_helper_file(path: &Path, owner_uid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let shown = path.display();
        let name = crate::touchid::HELPER_NAME;
        let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{name} not found at {shown} ({e})"))?;
        if !meta.file_type().is_file() {
            return Err(format!("{shown} is not a regular file"));
        }
        if meta.uid() != owner_uid && meta.uid() != 0 {
            return Err(format!("{shown} is owned by another user"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!("{shown} is writable by other users"));
        }
        if meta.mode() & 0o100 == 0 {
            return Err(format!("{shown} is not executable"));
        }
        let dir = path.parent().ok_or_else(|| format!("{shown} has no directory"))?;
        let dmeta = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if dmeta.mode() & 0o022 != 0 {
            return Err(format!("{} is writable by other users", dir.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, owner_uid);
        Err("a Touch ID key needs macOS".to_string())
    }
}

/// The real process path: a shell-script stand-in for the helper, behind
/// the same integrity checks, speaking the helper's protocol.
#[cfg(all(test, unix))]
mod tests {
    use crate::touchid::{Enclave, Helper, HelperError, HELPER_NAME, check_helper, helper_digest};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::Value;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    fn dir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tunlion-touchid-proc-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    /// A shell-script stand-in for the helper. It is not a Mach-O, so
    /// the integrity checks are tested on a Mach-O-shaped file instead.
    fn script(d: &Path, body: &str) -> PathBuf {
        let p = d.join(HELPER_NAME);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// The stand-in, run as `/bin/sh <script>`: the freshly written file
    /// is never executed itself, so no "text file busy" race with other
    /// tests spawning processes.
    fn sh(script: PathBuf) -> Helper {
        Helper::stand_in(PathBuf::from("/bin/sh"), vec![script])
    }

    fn uid(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().uid()
    }

    #[test]
    fn exit_codes_map_and_answers_parse() {
        let d = dir("codes");
        let h = sh(script(&d, r#"cat >/dev/null; echo '{"sealed":"AQID","public_key":"BAUG"}'"#));
        let c = h.create().unwrap();
        assert_eq!(c.sealed, vec![1, 2, 3]);
        assert_eq!(c.x963, vec![4, 5, 6]);
        for (code, want) in [
            (2, HelperError::Cancelled),
            (3, HelperError::NoEnclave),
            (4, HelperError::KeyNotUsable("blob".into())),
        ] {
            let h = sh(script(&d, &format!(r#"cat >/dev/null; echo '{{"message":"blob"}}' >&2; exit {code}"#)));
            assert_eq!(h.sign(b"s", b"m", "r").unwrap_err(), want);
        }
        let h = sh(script(&d, "cat >/dev/null; echo nope; exit 0"));
        assert!(matches!(h.create().unwrap_err(), HelperError::Other(_)));
        let h = sh(script(&d, "cat >/dev/null; echo '{}'"));
        assert!(matches!(h.create().unwrap_err(), HelperError::Other(_)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_helper_gets_the_request_and_no_environment() {
        let d = dir("env");
        let out = d.join("seen");
        let h = sh(script(
            &d,
            &format!(
                r#"echo "$1" > {o}; cat >> {o}; echo >> {o}; env >> {o}; echo '{{"signature":"AQ==","public_key":"Ag=="}}'"#,
                o = out.display()
            ),
        ));
        // SAFETY: a test-only variable that the helper must not see.
        unsafe { std::env::set_var("TUNLION_TOUCHID_TEST_LEAK", "1") };
        let s = h.sign(b"sealed", b"msg", "approve x").unwrap();
        assert_eq!(s.der, vec![1]);
        let seen = std::fs::read_to_string(&out).unwrap();
        let mut lines = seen.lines();
        assert_eq!(lines.next(), Some("sign"));
        let req: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(req["sealed"], STANDARD.encode(b"sealed"));
        assert_eq!(req["message"], STANDARD.encode(b"msg"));
        assert_eq!(req["reason"], "approve x");
        // Nothing is inherited; sh itself sets a few (PWD, SHLVL, _).
        let env: Vec<&str> = lines.collect();
        assert!(!seen.contains("TUNLION_TOUCHID_TEST_LEAK"), "{env:?}");
        assert!(!env.iter().any(|l| l.starts_with("HOME=")), "{env:?}");
        assert!(env.len() <= 4, "helper saw {env:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn integrity_checks_refuse_and_accept() {
        let d = dir("integrity");
        let p = script(&d, "exit 0");
        let bytes = std::fs::read(&p).unwrap();
        // A script is not a Mach-O: the digest refuses it whatever the pin.
        assert!(helper_digest(&bytes).is_err());
        assert!(check_helper(&p, uid(&p), "00").unwrap_err().contains("Mach-O"));

        // Replace it with a Mach-O-shaped file to reach the pin.
        let image = crate::touchid_digest::test_image();
        std::fs::write(&p, &image).unwrap();
        let pin = helper_digest(&image).unwrap();
        let me = uid(&p);
        assert!(check_helper(&p, me, &pin).is_ok());
        assert!(check_helper(&p, me, &"0".repeat(64)).unwrap_err().contains("not the helper"));
        // Owned by someone else (as seen from a different owner uid).
        if me != 0 {
            assert!(check_helper(&p, me + 1, &pin).unwrap_err().contains("another user"));
        }
        // Group-writable file, then directory.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_helper(&p, me, &pin).unwrap_err().contains("writable"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_helper(&p, me, &pin).unwrap_err().contains("writable"));
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Not executable.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_helper(&p, me, &pin).unwrap_err().contains("not executable"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A symlink to the good file is refused.
        let real = d.join("real");
        std::fs::rename(&p, &real).unwrap();
        std::os::unix::fs::symlink(&real, &p).unwrap();
        assert!(check_helper(&p, me, &pin).unwrap_err().contains("not a regular file"));
        // Missing.
        std::fs::remove_file(&p).unwrap();
        assert!(check_helper(&p, me, &pin).unwrap_err().contains("not found"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_key_file_is_owner_only() {
        let d = dir("mode");
        let e = crate::touchid::tests::SoftEnclave::new(1);
        let key = crate::touchid::tests::new_key(&e);
        crate::touchid::save_key(&d, &key).unwrap();
        let mode = std::fs::metadata(crate::touchid::key_path(&d)).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "key file mode {mode:o}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Run by the macOS helper workflow: this test binary was built with the
    /// pin (TUNLION_TOUCHID_HELPER) and the helper was copied beside it.
    #[cfg(all(touchid_ci, target_os = "macos"))]
    #[test]
    fn the_pinned_helper_beside_this_binary_runs() {
        use crate::touchid::{compress_x963, system_helper};
        use serde_json::json;
        let h = system_helper().expect("the helper beside this binary passes its checks");
        assert_eq!(h.run("version", json!({})).unwrap()["protocol"], 1);
        match h.create() {
            // A Mac without a Secure Enclave.
            Err(HelperError::NoEnclave) => {}
            // A Mac with one (GitHub's arm64 runners report one): creating
            // needs no prompt.
            Ok(c) => assert!(compress_x963(&c.x963).is_ok()),
            Err(e) => panic!("create: {e}"),
        }
        let e = h.sign(&[0u8; 8], b"m", "approve test").unwrap_err();
        assert!(matches!(e, HelperError::NoEnclave | HelperError::KeyNotUsable(_)), "{e}");
    }
}
