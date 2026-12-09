//! Roaming key ceremonies: the helper process `tunlion-fido` on Linux and
//! macOS, and the system WebAuthn API (webauthn.dll) on Windows.
//!
//! The helper is installed beside the tunlion binary by the same artifact and
//! run from that directory only, never from `PATH`, as `tunlion-touchid` is.
//! It runs one WebAuthn ceremony with a security key or a phone and speaks
//! JSON lines (cli/fido-helper/src/main.rs). This module starts it, shows its
//! states on one live line, answers its PIN request, and stops it on Esc. It
//! decides nothing about keys: the caller verifies every byte it returns.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;

/// The helper beside the tunlion binary.
pub(crate) const HELPER_NAME: &str = "tunlion-fido";

/// The helper beside the running binary, never from `PATH`.
fn helper_path() -> Option<PathBuf> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let helper = exe.parent()?.join(HELPER_NAME);
    helper.is_file().then_some(helper)
}

/// The helper's digest pinned at build time from the helper the release
/// ships (build.rs, fido_digest.rs). A build without it runs no helper.
fn pinned_digest() -> Option<&'static str> {
    option_env!("TUNLION_FIDO_DIGEST")
}

/// SHA-256 over the domain and the bytes the pin covers. Pure.
pub(crate) fn helper_digest(file: &[u8]) -> Result<String, String> {
    use sha2::Digest as _;
    let covered = crate::fido_digest::covered_bytes(file)?;
    let mut h = sha2::Sha256::new();
    h.update(crate::fido_digest::DIGEST_DOMAIN);
    h.update(&covered);
    Ok(hex::encode(h.finalize()))
}

/// The helper at `path` against `pinned`: unreadable, not the pinned shape,
/// or changed by one byte, it is refused. Prose, because the caller prints it
/// after "The security key did not sign:".
fn check_helper_against(path: &std::path::Path, pinned: &str) -> std::result::Result<(), String> {
    let bytes = std::fs::read(path).map_err(|_| "the security key helper could not be read".to_string())?;
    let digest = helper_digest(&bytes).map_err(|why| format!("the security key helper is unusable ({why})"))?;
    if digest != pinned {
        return Err("the security key helper is not the one this build was made with".to_string());
    }
    Ok(())
}

/// Check the helper at `path` before running it; fails closed.
pub(crate) fn check_helper(path: &std::path::Path) -> std::result::Result<(), String> {
    let pinned = pinned_digest().ok_or_else(|| "this build carries no security key helper".to_string())?;
    check_helper_against(path, pinned)
}

/// Whether this device can run a ceremony: the pinned helper beside this
/// binary, or the system WebAuthn API on Windows.
pub(crate) fn available() -> bool {
    if cfg!(windows) {
        return windows::available();
    }
    helper_path().is_some_and(|p| check_helper(&p).is_ok())
}

/// One request to the helper (its `Request`).
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct Request {
    pub(crate) op: &'static str,
    pub(crate) rp_id: String,
    pub(crate) origin: String,
    pub(crate) challenge: String,
    pub(crate) transport: &'static str,
    pub(crate) uv: &'static str,
    pub(crate) timeout_ms: u64,
    pub(crate) user_id: String,
}

/// What the helper reported while it ran, for the caller's live line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    WaitingForKey,
    Touch,
    PinNeeded { retries: Option<u64> },
    UvRetry { retries: Option<u64> },
    Qr(String),
    PhoneConnected,
    PhoneError,
    /// Bluetooth is off, or this terminal app may not use it (macOS): the
    /// phone is not offered, the security key still is.
    BluetoothOff,
    BluetoothDenied,
    /// The helper is checking Bluetooth, and then found none.
    BluetoothProbe,
    NoBluetooth,
    /// A phone was offered too and the person touched the security key:
    /// the phone is no longer offered.
    KeySelected,
    /// The security key failed before it was chosen; the phone is still
    /// offered.
    KeyError,
    /// The system's own dialog is up (Windows): it asks for the PIN and the
    /// touch, and offers the phone.
    SystemPrompt,
}

/// Pure: one stdout line as an event, a final result, or nothing.
pub(crate) fn parse_line(line: &str) -> Option<std::result::Result<Event, Value>> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("ok").is_some() {
        return Some(Err(v));
    }
    let retries = v.get("retries").and_then(Value::as_u64);
    Some(Ok(match v.get("event")?.as_str()? {
        "waiting_for_key" => Event::WaitingForKey,
        "touch" => Event::Touch,
        "pin_needed" => Event::PinNeeded { retries },
        "uv_retry" => Event::UvRetry { retries },
        "qr" => Event::Qr(v.get("url")?.as_str()?.to_string()),
        "phone_connected" => Event::PhoneConnected,
        "phone_error" => Event::PhoneError,
        "bluetooth_off" => Event::BluetoothOff,
        "bluetooth_denied" => Event::BluetoothDenied,
        "bluetooth_probe" => Event::BluetoothProbe,
        "no_bluetooth" => Event::NoBluetooth,
        "key_selected" => Event::KeySelected,
        "key_error" => Event::KeyError,
        _ => return None,
    }))
}

/// How a ceremony ended.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The helper's result object (`"ok": true`).
    Done(Value),
    /// The helper's reason (`"ok": false`): cancelled, timeout, declined, …
    Refused(String),
    /// Esc or Ctrl-C here.
    Cancelled { interrupted: bool },
}

/// What the caller does with each event: redraw its line, and for a PIN
/// request return the PIN (None cancels).
pub(crate) trait Screen {
    fn event(&mut self, e: &Event) -> Option<String>;
    /// Esc (false) or Ctrl-C (true) was pressed.
    fn key_cancel(&mut self) -> Option<bool>;
    fn done(&mut self);
}

/// The running helper. Ending it asks first (its stdin is already closed,
/// then SIGTERM), so it can cancel the ceremony on the key and the key stops
/// waiting for a touch; only one that does not exit soon is killed.
struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Ok(None) = self.0.try_wait() {
                // SAFETY: signals our own child, which has not been reaped.
                unsafe {
                    libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM);
                }
                for _ in 0..20 {
                    if !matches!(self.0.try_wait(), Ok(None)) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The helper, read once and checked against the pin, and the path to run
/// those same bytes from, so the file cannot change between the check and
/// the start. Linux runs the checked open file itself (/proc/self/fd);
/// macOS runs a private copy of the checked bytes in a fresh 0700
/// directory. The guard keeps either alive until the helper has started,
/// and removes the copy.
#[cfg(unix)]
struct Verified {
    path: PathBuf,
    _file: std::fs::File,
    dir: Option<PathBuf>,
}

#[cfg(unix)]
impl Drop for Verified {
    fn drop(&mut self) {
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(unix)]
fn verified_helper(helper: &std::path::Path) -> Result<Verified> {
    let pinned = pinned_digest().ok_or_else(|| anyhow!("this build carries no security key helper"))?;
    verified_helper_against(helper, pinned)
}

#[cfg(unix)]
fn verified_helper_against(helper: &std::path::Path, pinned: &str) -> Result<Verified> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(helper).map_err(|_| anyhow!("the security key helper could not be read"))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| anyhow!("the security key helper could not be read"))?;
    let digest = helper_digest(&bytes).map_err(|why| anyhow!("the security key helper is unusable ({why})"))?;
    if digest != pinned {
        bail!("the security key helper is not the one this build was made with");
    }
    #[cfg(target_os = "linux")]
    {
        // The checked bytes, in a sealed memory file that nothing can change
        // between the hash and the start (the open file pins the inode, not
        // its contents).
        use std::os::fd::FromRawFd as _;
        drop(file);
        let name = std::ffi::CString::new(HELPER_NAME).expect("no NUL in the name");
        // SAFETY: a NUL-terminated name and valid flags; the fd is owned below.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
        if fd < 0 {
            bail!("the security key helper could not be staged: {}", std::io::Error::last_os_error());
        }
        // SAFETY: memfd_create returned a fresh fd that nothing else owns.
        let mut mem = unsafe { std::fs::File::from_raw_fd(fd) };
        mem.write_all(&bytes)?;
        let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: fcntl on our own memfd.
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
            bail!("the security key helper could not be sealed: {}", std::io::Error::last_os_error());
        }
        // Run it through a read-only descriptor with the writable one closed:
        // a file open for writing cannot be executed (ETXTBSY).
        use std::os::fd::AsRawFd as _;
        let ro = std::fs::File::open(format!("/proc/self/fd/{fd}"))?;
        drop(mem);
        let path = PathBuf::from(format!("/proc/self/fd/{}", ro.as_raw_fd()));
        return Ok(Verified { path, _file: ro, dir: None });
    }
    #[cfg(not(target_os = "linux"))]
    verified_copy(file, &bytes)
}

/// macOS: a private copy of the checked bytes in a fresh 0700 directory.
#[cfg(all(unix, not(target_os = "linux")))]
fn verified_copy(file: std::fs::File, bytes: &[u8]) -> Result<Verified> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let mut nonce = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).map_err(|_| anyhow!("no randomness"))?;
    let dir = std::env::temp_dir().join(format!("tunlion-fido-{}", hex::encode(nonce)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let path = dir.join(HELPER_NAME);
    let mut copy = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&path)?;
    copy.write_all(bytes)?;
    drop(copy);
    Ok(Verified { path, _file: file, dir: Some(dir) })
}

/// Run one ceremony: through the system API on Windows, else the helper.
pub(crate) fn run(req: &Request, screen: &mut dyn Screen) -> Result<Outcome> {
    if cfg!(windows) {
        screen.event(&Event::SystemPrompt);
        let outcome = windows::run(req);
        screen.done();
        return outcome;
    }
    run_helper(req, screen)
}

fn run_helper(req: &Request, screen: &mut dyn Screen) -> Result<Outcome> {
    #[cfg(not(unix))]
    {
        let _ = (req, screen);
        bail!("the security key helper runs on Linux and macOS only");
    }
    #[cfg(unix)]
    run_verified(req, screen)
}

#[cfg(unix)]
fn run_verified(req: &Request, screen: &mut dyn Screen) -> Result<Outcome> {
    let helper = helper_path().ok_or_else(|| anyhow!("the security key helper ({HELPER_NAME}) is not installed beside tunlion"))?;
    let verified = verified_helper(&helper)?;
    // No environment: nothing can be preloaded or injected into the process
    // the PIN passes through (LD_PRELOAD, DYLD_INSERT_LIBRARIES, ...). The
    // helper needs none of it (D-Bus and BlueZ have fixed system paths).
    let child = crate::platform::command(&verified.path)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("run {}", helper.display()))?;
    // The staged copy stays on disk until the helper has exited (`child` is
    // dropped first: locals drop in reverse order). macOS identifies the
    // process asking for Bluetooth by its executable: with the file already
    // removed, tccd cannot build the attribution chain and refuses
    // Bluetooth without a prompt ("Failed to create Attribution Chain").
    let _staged = verified;
    let mut child = Kill(child);
    let mut stdin = child.0.stdin.take().expect("piped");
    writeln!(stdin, "{}", serde_json::to_string(req)?)?;
    stdin.flush()?;
    let stdout = child.0.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let outcome = loop {
        if let Some(interrupted) = screen.key_cancel() {
            break Outcome::Cancelled { interrupted };
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => match parse_line(&line) {
                Some(Ok(e)) => {
                    let pin = screen.event(&e);
                    if matches!(e, Event::PinNeeded { .. }) {
                        match pin {
                            Some(p) => {
                                writeln!(stdin, "{p}")?;
                                stdin.flush()?;
                            }
                            None => break Outcome::Cancelled { interrupted: false },
                        }
                    }
                }
                Some(Err(v)) if v.get("ok").and_then(Value::as_bool) == Some(true) => break Outcome::Done(v),
                Some(Err(v)) => {
                    break Outcome::Refused(v.get("reason").and_then(Value::as_str).unwrap_or("failed").to_string());
                }
                None => {}
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Outcome::Refused("failed".into()),
        }
    };
    screen.done();
    Ok(outcome)
}

/// The clientDataJSON for a request: what Windows hashes and the key signs.
/// The helper's library builds the same fields itself. Pure.
pub(crate) fn client_data_json(req: &Request) -> Vec<u8> {
    let kind = if req.op == "create" { "webauthn.create" } else { "webauthn.get" };
    serde_json::to_vec(&serde_json::json!({
        "type": kind,
        "challenge": req.challenge,
        "origin": req.origin,
        "crossOrigin": false,
    }))
    .expect("a fixed JSON object serializes")
}

/// The same result shape the helper prints, from a Windows ceremony.
pub(crate) fn result_value(req: &Request, auth_data: &[u8], signature: &[u8], phone: bool) -> Result<Value> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    let transport = if phone { "phone" } else { "usb" };
    Ok(if req.op == "create" {
        serde_json::json!({"ok": true, "transport": transport, "auth_data": B64.encode(auth_data)})
    } else {
        serde_json::json!({"ok": true, "transport": transport,
            "client_data_json": B64.encode(client_data_json(req)),
            "assertions": [{"auth_data": B64.encode(auth_data), "signature": B64.encode(signature)}]})
    })
}

/// The system WebAuthn API (webauthn.dll, Windows 10 1903 and later): one
/// module for every roaming ceremony, with the attachment and the user
/// verification as parameters so the Windows Hello owner key can use it too.
#[cfg(windows)]
pub(crate) mod windows {
    use super::{Outcome, Request};
    use anyhow::Result;
    use windows_sys::Win32::Foundation::{BOOL, HWND};
    use windows_sys::Win32::Networking::WindowsWebServices::*;

    /// Which authenticators may answer. `Platform` is for the Windows Hello
    /// owner key (the paused one-key lane), which reuses this module.
    #[derive(Clone, Copy, Debug)]
    #[allow(dead_code)]
    pub(crate) enum Attachment {
        /// A security key or a phone (USB, NFC, Bluetooth, hybrid).
        Roaming,
        /// Windows Hello on this PC.
        Platform,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(crate) fn available() -> bool {
        // SAFETY: takes no arguments; webauthn.dll is part of Windows 10 1903+.
        unsafe { WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_1 }
    }

    fn hwnd() -> HWND {
        // SAFETY: takes no arguments and only reads this process's console.
        unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() }
    }

    /// An HRESULT as one of the helper's reasons.
    fn reason(hr: i32) -> String {
        // SAFETY: returns a static string owned by webauthn.dll.
        let name = unsafe { WebAuthNGetErrorName(hr) };
        let mut s = String::new();
        if !name.is_null() {
            let mut n = 0;
            // SAFETY: a NUL-terminated wide string from the DLL.
            unsafe {
                while *name.add(n) != 0 {
                    n += 1;
                }
                s = String::from_utf16_lossy(std::slice::from_raw_parts(name, n));
            }
        }
        match s.as_str() {
            // Windows reports a cancel, a timeout and a refusal alike.
            "NotAllowedError" => "cancelled",
            "NotSupportedError" => "unsupported",
            "InvalidStateError" => "no_credentials",
            _ => "failed",
        }
        .to_string()
    }

    fn uv(req: &Request) -> u32 {
        if req.uv == "required" {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        } else {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        }
    }

    pub(crate) fn run(req: &Request) -> Result<Outcome> {
        run_with(req, Attachment::Roaming)
    }

    pub(crate) fn run_with(req: &Request, attachment: Attachment) -> Result<Outcome> {
        use base64::Engine as _;
        let attach = match attachment {
            Attachment::Roaming => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            Attachment::Platform => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
        };
        let mut cdj = super::client_data_json(req);
        let client_data = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: cdj.len() as u32,
            pbClientDataJSON: cdj.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let rp_id = wide(&req.rp_id);
        // SAFETY: every pointer below points into a buffer that lives until
        // the call returns; the result is freed with its own free function.
        unsafe {
            if req.op == "create" {
                let name = wide("tunlion");
                let user_name = wide("tunlion owner");
                let mut user_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&req.user_id).unwrap_or_default();
                let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
                    dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
                    pwszId: rp_id.as_ptr(),
                    pwszName: name.as_ptr(),
                    pwszIcon: std::ptr::null(),
                };
                let user = WEBAUTHN_USER_ENTITY_INFORMATION {
                    dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
                    cbId: user_id.len() as u32,
                    pbId: user_id.as_mut_ptr(),
                    pwszName: user_name.as_ptr(),
                    pwszIcon: std::ptr::null(),
                    pwszDisplayName: user_name.as_ptr(),
                };
                let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                    dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                    pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                    lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
                };
                let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: &mut alg };
                // credProtect 3: the key itself refuses to sign without its PIN.
                let mut protect = WEBAUTHN_CRED_PROTECT_EXTENSION_IN { dwCredProtect: 3, bRequireCredProtect: 1 as BOOL };
                let mut ext = WEBAUTHN_EXTENSION {
                    pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
                    cbExtension: std::mem::size_of::<WEBAUTHN_CRED_PROTECT_EXTENSION_IN>() as u32,
                    pvExtension: (&mut protect as *mut WEBAUTHN_CRED_PROTECT_EXTENSION_IN).cast(),
                };
                let mut opts: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS = std::mem::zeroed();
                opts.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3;
                opts.dwTimeoutMilliseconds = req.timeout_ms as u32;
                if req.uv == "required" {
                    opts.Extensions = WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: &mut ext };
                }
                opts.dwAuthenticatorAttachment = attach;
                opts.bRequireResidentKey = 1;
                opts.dwUserVerificationRequirement = uv(req);
                opts.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;
                let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
                let hr = WebAuthNAuthenticatorMakeCredential(hwnd(), &rp, &user, &params, &client_data, &opts, &mut out);
                if hr < 0 || out.is_null() {
                    return Ok(Outcome::Refused(reason(hr)));
                }
                let a = &*out;
                let auth = std::slice::from_raw_parts(a.pbAuthenticatorData, a.cbAuthenticatorData as usize).to_vec();
                let phone = a.dwVersion >= 3 && a.dwUsedTransport & WEBAUTHN_CTAP_TRANSPORT_HYBRID != 0;
                WebAuthNFreeCredentialAttestation(out);
                Ok(match super::result_value(req, &auth, &[], phone) {
                    Ok(v) => Outcome::Done(v),
                    Err(_) => Outcome::Refused("unsupported".into()),
                })
            } else {
                let mut opts: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS = std::mem::zeroed();
                opts.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4;
                opts.dwTimeoutMilliseconds = req.timeout_ms as u32;
                opts.dwAuthenticatorAttachment = attach;
                opts.dwUserVerificationRequirement = uv(req);
                let mut out: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
                let hr = WebAuthNAuthenticatorGetAssertion(hwnd(), rp_id.as_ptr(), &client_data, &opts, &mut out);
                if hr < 0 || out.is_null() {
                    return Ok(Outcome::Refused(reason(hr)));
                }
                let a = &*out;
                let auth = std::slice::from_raw_parts(a.pbAuthenticatorData, a.cbAuthenticatorData as usize).to_vec();
                let sig = std::slice::from_raw_parts(a.pbSignature, a.cbSignature as usize).to_vec();
                let phone = a.dwVersion >= 4 && a.dwUsedTransport & WEBAUTHN_CTAP_TRANSPORT_HYBRID != 0;
                WebAuthNFreeAssertion(out);
                Ok(Outcome::Done(super::result_value(req, &auth, &sig, phone)?))
            }
        }
    }
}

#[cfg(not(windows))]
mod windows {
    use super::{Outcome, Request};
    pub(crate) fn available() -> bool {
        false
    }
    pub(crate) fn run(_: &Request) -> anyhow::Result<Outcome> {
        anyhow::bail!("the system WebAuthn API is on Windows only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_lines_parse_into_events_and_results() {
        assert_eq!(parse_line(r#"{"event":"touch"}"#), Some(Ok(Event::Touch)));
        assert_eq!(parse_line(r#"{"event":"pin_needed","retries":7}"#), Some(Ok(Event::PinNeeded { retries: Some(7) })));
        assert_eq!(parse_line(r#"{"event":"qr","url":"FIDO:/123"}"#), Some(Ok(Event::Qr("FIDO:/123".into()))));
        assert_eq!(parse_line(r#"{"event":"phone_connected"}"#), Some(Ok(Event::PhoneConnected)));
        assert_eq!(parse_line(r#"{"event":"bluetooth_off"}"#), Some(Ok(Event::BluetoothOff)));
        assert_eq!(parse_line(r#"{"event":"bluetooth_denied"}"#), Some(Ok(Event::BluetoothDenied)));
        assert!(matches!(parse_line(r#"{"ok":false,"reason":"timeout"}"#), Some(Err(_))));
        assert_eq!(parse_line("not json"), None);
        assert_eq!(parse_line(r#"{"event":"something new"}"#), None);
    }

    /// The pin covers every byte of an ELF helper: the helper the build was
    /// made with runs, one changed byte is refused, and so is a build with no
    /// pin or a file that is no helper at all.
    #[test]
    fn a_helper_changed_by_one_byte_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "tunlion-fido-pin-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(HELPER_NAME);
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.extend((0..4096u32).map(|i| (i * 7) as u8));
        std::fs::write(&path, &elf).unwrap();
        let pinned = helper_digest(&elf).unwrap();
        assert_eq!(check_helper_against(&path, &pinned), Ok(()));
        for at in [0, 10, elf.len() - 1] {
            let mut changed = elf.clone();
            changed[at] ^= 1;
            std::fs::write(&path, &changed).unwrap();
            assert!(check_helper_against(&path, &pinned).is_err(), "a change at byte {at} must be refused");
        }
        std::fs::write(&path, b"#!/bin/sh\necho ok\n").unwrap();
        let e = check_helper_against(&path, &pinned).unwrap_err();
        assert!(e.contains("unusable"), "{e}");
        std::fs::remove_file(&path).unwrap();
        let e = check_helper_against(&path, &pinned).unwrap_err();
        assert!(e.contains("could not be read"), "{e}");
        // The Touch ID helper's digest of the same bytes never matches: the
        // domains differ.
        assert_ne!(Some(pinned), crate::touchid::helper_digest(&crate::touchid_digest::test_image()).ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The checked bytes are the bytes that run: a real executable staged
    /// from its digest starts and exits cleanly (Linux: from a sealed memory
    /// file; macOS: from a private copy), and one whose digest is not the
    /// pinned one is never staged.
    #[cfg(unix)]
    #[test]
    fn the_checked_helper_bytes_are_the_ones_that_run() {
        let real = std::path::Path::new("/bin/sh");
        let bytes = std::fs::read(real).unwrap();
        let Ok(pinned) = helper_digest(&bytes) else {
            // /bin/sh is a fat binary on this macOS: nothing to stage.
            return;
        };
        let staged = verified_helper_against(real, &pinned).unwrap();
        let st = crate::platform::command(&staged.path).arg("-c").arg("exit 7").env_clear().status().unwrap();
        assert_eq!(st.code(), Some(7), "the staged bytes ran");
        drop(staged);
        let e = verified_helper_against(real, &"0".repeat(64)).err().expect("a wrong pin stages nothing");
        assert!(e.to_string().contains("not the one this build was made with"), "{e}");
    }

    /// A Mach-O helper is covered like the Touch ID helper: a re-signing is
    /// not a change, a byte of code is.
    #[test]
    fn a_macos_helper_is_pinned_up_to_its_signature() {
        let image = crate::touchid_digest::test_image_signed(100);
        let resigned = crate::touchid_digest::test_image_signed(180);
        assert_eq!(helper_digest(&image), helper_digest(&resigned));
        let mut changed = image.clone();
        let code = image.len() - 100 - 32 - 10;
        changed[code] ^= 1;
        assert_ne!(helper_digest(&image), helper_digest(&changed));
    }

    /// Windows hashes the client data tunlion gives it, so it must carry the
    /// owner-proof challenge and the hosted origin, and nothing cross-origin.
    #[test]
    fn the_windows_client_data_is_what_the_verifier_reads() {
        let req = Request {
            op: "assert",
            rp_id: "tunlion.autumated.com".into(),
            origin: "https://tunlion.autumated.com".into(),
            challenge: "AAEC".into(),
            transport: "usb",
            uv: "required",
            timeout_ms: 1,
            user_id: String::new(),
        };
        let v: Value = serde_json::from_slice(&client_data_json(&req)).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        assert_eq!(v["challenge"], "AAEC");
        assert_eq!(v["origin"], "https://tunlion.autumated.com");
        assert_eq!(v["crossOrigin"], false);
        assert!(v.get("topOrigin").is_none());
    }
}
