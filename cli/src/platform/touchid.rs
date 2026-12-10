//! The Touch ID helper process (docs/design-access.md section 4).
//!
//! The helper is `tunlion-touchid`, installed beside the tunlion binary by the
//! same artifact. The CLI runs it from that directory only, never from `PATH`,
//! and only after src/touchid.rs matches it against the digest pinned at build
//! time. A platform without the helper answers as if it were absent, so the
//! caller asks for the owner-device key or the recovery phrase exactly as
//! before.
//!
//! Nothing here decides anything about keys or assertions: it runs the helper
//! and returns what it printed. The assertion is built and verified in
//! `cli/src/touchid.rs`.

use std::path::Path;

use anyhow::Result;

/// The helper beside the tunlion binary.
#[cfg(target_os = "macos")]
pub(crate) const HELPER_NAME: &str = "tunlion-touchid";

/// Whether the helper is installed beside this binary.
#[cfg(target_os = "macos")]
pub(crate) fn available() -> bool {
    helper_path().is_some()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn available() -> bool {
    false
}

/// The helper beside the running binary, never from `PATH`.
#[cfg(target_os = "macos")]
fn helper_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let helper = exe.parent()?.join(HELPER_NAME);
    helper.is_file().then_some(helper)
}

/// Run the helper and read its one JSON object. Nothing is trusted from
/// stderr; it becomes the error text only when stdout is not JSON.
#[cfg(target_os = "macos")]
fn run(args: &[std::ffi::OsString]) -> Result<serde_json::Value> {
    use anyhow::Context as _;

    let helper = helper_path().ok_or_else(|| anyhow::anyhow!("the Touch ID helper ({HELPER_NAME}) is not installed beside tunlion"))?;
    if let Err(why) = crate::touchid::check_helper(&helper) {
        anyhow::bail!("{why}");
    }
    let out = crate::platform::command(&helper)
        .args(args)
        .output()
        .with_context(|| format!("run {}", helper.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        serde_json::json!({
            "ok": false,
            "message": String::from_utf8_lossy(&out.stderr).trim(),
        })
    });
    if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok(value);
    }
    let message = value
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("the Touch ID helper failed");
    anyhow::bail!("{message}");
}

/// Create the key at `sealed`, returning its SEC1 compressed public key.
#[cfg(target_os = "macos")]
pub(crate) fn create_key(sealed: &Path) -> Result<[u8; 33]> {
    use std::ffi::OsString;

    let value = run(&[OsString::from("create"), sealed.as_os_str().to_owned()])?;
    let hex_key = value
        .get("public_key")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed no public key"))?;
    let key: [u8; 33] = hex::decode(hex_key)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed a malformed public key"))?;
    tunlion_owner_proof::webauthn::public_key(&key)
        .map_err(|_| anyhow::anyhow!("the Touch ID helper printed a key that is not P-256"))?;
    Ok(key)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn create_key(_sealed: &Path) -> Result<[u8; 33]> {
    anyhow::bail!("a Touch ID owner key is available on macOS only")
}

/// Sign `message` with the key at `sealed`; the system prompt is the helper's.
#[cfg(target_os = "macos")]
pub(crate) fn sign_message(sealed: &Path, message: &[u8]) -> Result<Vec<u8>> {
    sign_message_for(sealed, message, None)
}

/// [`sign_message`] with the prompt naming what the touch approves.
#[cfg(target_os = "macos")]
pub(crate) fn sign_message_for(sealed: &Path, message: &[u8], reason: Option<&str>) -> Result<Vec<u8>> {
    use anyhow::Context as _;
    use std::ffi::OsString;

    let mut args = vec![
        OsString::from("sign"),
        sealed.as_os_str().to_owned(),
        OsString::from(hex::encode(message)),
    ];
    if let Some(r) = reason {
        args.push(OsString::from(r));
    }
    let value = run(&args)?;
    let hex_sig = value
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("the Touch ID helper printed no signature"))?;
    let signature = hex::decode(hex_sig).context("the Touch ID helper printed a malformed signature")?;
    if signature.is_empty() {
        anyhow::bail!("cancelled, nothing signed");
    }
    Ok(signature)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn sign_message(_sealed: &Path, _message: &[u8]) -> Result<Vec<u8>> {
    anyhow::bail!("a Touch ID owner key is available on macOS only")
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn sign_message_for(_sealed: &Path, _message: &[u8], _reason: Option<&str>) -> Result<Vec<u8>> {
    anyhow::bail!("a Touch ID owner key is available on macOS only")
}

#[cfg(all(test, touchid_ci, target_os = "macos"))]
mod tests {
    use super::*;

    /// Run by the macOS helper workflow: this test binary was built with the
    /// pin (TUNLION_TOUCHID_HELPER) and the helper was copied beside it. It
    /// passes the pin, answers create, and signs nothing from a file that is
    /// not a sealed key. The real enclave prompt is checked by hand.
    #[test]
    fn the_pinned_helper_beside_this_binary_runs() {
        assert!(crate::touchid::available(), "the pinned helper beside this binary is offered");
        let dir = std::env::temp_dir().join(format!(
            "tunlion-touchid-run-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sealed = dir.join("touchid-key.bin");
        match create_key(&sealed) {
            Ok(public) => {
                assert_eq!(public.len(), 33);
                assert!(sealed.is_file(), "create wrote the sealed key");
                // Not a sealed key: the helper refuses it before any prompt.
                let garbage = dir.join("garbage.bin");
                std::fs::write(&garbage, [0u8; 8]).unwrap();
                let e = sign_message(&garbage, b"message").unwrap_err();
                assert!(!e.to_string().is_empty());
            }
            // A Mac without a Secure Enclave: create refuses, nothing was made.
            Err(e) => assert!(format!("{e:#}").contains("no Secure Enclave"), "{e:#}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
