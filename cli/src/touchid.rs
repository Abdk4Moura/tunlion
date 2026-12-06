//! The Mac's Touch ID owner key (docs/design-access.md section 4).
//!
//! A P-256 key created in the Secure Enclave by the `tunlion-touchid` helper,
//! with the access control `[.privateKeyUsage, .userPresence]`: every
//! signature needs Touch ID, or the login password as its fallback. The key
//! is a rank-2 `passkey` credential. The CLI wraps each signature in the
//! WebAuthn assertion shape every device already verifies, with a synthetic
//! clientDataJSON (no browser runs), and checks the result itself with the
//! same verifier before anything is stored.
//!
//! Functional core: the assertion bytes, key compression, the key file
//! format, and the signing steps over any [`Enclave`]. Imperative shell: the
//! helper process, found only beside this binary and checked against the
//! digest pinned at build time.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, Object, PublicKey, Signed};
use tunlion_owner_proof::webauthn::{self, RelyingParty, TUNLION_RP_ID};
use tunlion_owner_proof::{OwnerVerifier, challenge};

use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{WebAuthnAssertionInput, verify_and_encode_assertion};

/// The helper's file name, beside the `tunlion` binary.
pub(crate) const HELPER_NAME: &str = "tunlion-touchid";
/// The key file, in `<config_dir>/access/`.
const KEY_FILE: &str = "touchid-key.json";
/// UP (0x01) and UV (0x04). No BE or BS: the key never leaves this Mac.
const FLAGS: u8 = 0x05;
/// The possession check at creation signs this, never an object's bytes
/// (those start with `tunlion/object/v1\0`).
const POSSESSION_DOMAIN: &[u8] = b"tunlion/touchid-possession/v1\0";
/// Said when a Touch ID signature is refused, which stops the command.
const ANOTHER_WAY: &str =
    "To sign another way, pass `--phrase-file -` (or move access/touchid-key.json in the config directory aside)";
/// The system dialog waits for the person; this only bounds a stuck helper.
const HELPER_TIMEOUT: Duration = Duration::from_secs(300);

// ---- Pure core --------------------------------------------------------------

/// rpIdHash of `tunlion.autumated.com`, the flags, and a counter of 0.
pub(crate) fn authenticator_data() -> Vec<u8> {
    let mut out = Sha256::digest(TUNLION_RP_ID.as_bytes()).to_vec();
    out.push(FLAGS);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// The synthetic clientDataJSON: the fields a browser would write for the
/// hosted origin, in a fixed order.
pub(crate) fn client_data_json(challenge: &[u8; 32]) -> Vec<u8> {
    format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{TUNLION_RP_ID}","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(challenge)
    )
    .into_bytes()
}

/// What the key signs: authenticatorData || SHA-256(clientDataJSON). The
/// helper's ECDSA hashes it with SHA-256, as the verifier does.
pub(crate) fn signed_message(auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    let mut m = auth_data.to_vec();
    m.extend_from_slice(&Sha256::digest(client_data));
    m
}

/// SEC1 uncompressed (65 bytes, the helper's x963 form) to compressed (33),
/// refusing anything that is not a point on P-256.
pub(crate) fn compress_x963(x963: &[u8]) -> Result<[u8; 33], String> {
    if x963.len() != 65 || x963[0] != 0x04 {
        return Err(format!("not an uncompressed P-256 key ({} bytes)", x963.len()));
    }
    webauthn::public_key(x963).map_err(|e| format!("invalid P-256 key: {e}"))?;
    let mut out = [0u8; 33];
    out[0] = 0x02 | (x963[64] & 1);
    out[1..].copy_from_slice(&x963[1..33]);
    Ok(out)
}

/// The verifier for the self-check: the built-in RP only (never `--rp-id`
/// or `--origin`), and UV required, which the key always sets.
fn self_check_verifier() -> OwnerVerifier {
    OwnerVerifier::requiring_verification(RelyingParty::tunlion())
}

/// `<config_dir>/access/touchid-key.json`. The sealed key is usable only by
/// this Mac's Secure Enclave; the file is still owner-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeyFile {
    pub(crate) v: u32,
    /// SEC1 compressed P-256, 66 hex characters.
    pub(crate) public_key: String,
    /// The helper's `dataRepresentation`, standard base64.
    pub(crate) sealed: String,
    pub(crate) created: u64,
}

impl KeyFile {
    pub(crate) fn public_key_bytes(&self) -> Result<[u8; 33]> {
        crate::owner_proof::decode_p256_compressed_hex(&self.public_key, "Touch ID key")
    }

    fn sealed_bytes(&self) -> Result<Vec<u8>> {
        STANDARD.decode(self.sealed.trim()).context("Touch ID key file: invalid sealed key")
    }
}

/// Why the helper produced no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HelperError {
    /// The person pressed Cancel (or the system cancelled the dialog).
    Cancelled,
    /// This Mac has no Secure Enclave.
    NoEnclave,
    /// The sealed key does not open here: made on another Mac, or invalid.
    KeyNotUsable(String),
    Other(String),
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelperError::Cancelled => f.write_str("cancelled"),
            HelperError::NoEnclave => f.write_str("this Mac has no Secure Enclave"),
            HelperError::KeyNotUsable(m) => write!(f, "the key does not open on this Mac ({m})"),
            HelperError::Other(m) => f.write_str(m),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Created {
    pub(crate) sealed: Vec<u8>,
    pub(crate) x963: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct Signature {
    pub(crate) der: Vec<u8>,
    pub(crate) x963: Vec<u8>,
}

/// The Secure Enclave, through the helper (or a software stand-in in tests).
pub(crate) trait Enclave {
    fn create(&self) -> Result<Created, HelperError>;
    /// Shows the Touch ID dialog with `reason`, then signs `message`.
    fn sign(&self, sealed: &[u8], message: &[u8], reason: &str) -> Result<Signature, HelperError>;
}

/// The result of asking the key to sign.
#[derive(Debug)]
pub(crate) enum Outcome<T> {
    Done(T),
    /// Nothing was signed; another way may be offered.
    Cancelled,
    /// Nothing was signed, and the key cannot sign here; another way may be offered.
    Unusable(String),
}

/// Sign `signing_bytes` as a WebAuthn assertion with this device's key and
/// verify the result before returning it. A signature that fails its own
/// check, or comes from a key other than the file's, is an error: nothing is
/// signed and nothing else is tried.
fn assert_over(
    enclave: &dyn Enclave,
    key: &KeyFile,
    signing_bytes: &[u8],
    reason: &str,
) -> Result<Outcome<(PublicKey, Vec<u8>)>> {
    let expected = key.public_key_bytes()?;
    let sealed = key.sealed_bytes()?;
    let auth_data = authenticator_data();
    let client_data = client_data_json(&challenge(signing_bytes));
    let message = signed_message(&auth_data, &client_data);
    let sig = match enclave.sign(&sealed, &message, reason) {
        Ok(s) => s,
        Err(HelperError::Cancelled) => return Ok(Outcome::Cancelled),
        Err(e) => return Ok(Outcome::Unusable(e.to_string())),
    };
    let got = compress_x963(&sig.x963)
        .map_err(|e| err(ExitKind::Denied, format!("Touch ID helper returned a bad key: {e}; nothing signed. {ANOTHER_WAY}")))?;
    if got != expected {
        return Err(err(
            ExitKind::Denied,
            format!("the Touch ID key that signed is not the key in this device's key file; nothing signed. {ANOTHER_WAY}"),
        ));
    }
    let input = WebAuthnAssertionInput {
        public_key: hex::encode(expected),
        authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
        client_data_json: URL_SAFE_NO_PAD.encode(&client_data),
        signature: URL_SAFE_NO_PAD.encode(&sig.der),
    };
    let (signer, encoded, _) = verify_and_encode_assertion(&self_check_verifier(), signing_bytes, &input, 0)
        .map_err(|e| {
            err(ExitKind::Denied, format!("the Touch ID signature failed its own check ({e}); nothing signed. {ANOTHER_WAY}"))
        })?;
    Ok(Outcome::Done((signer, encoded)))
}

/// Sign an owner object with this device's Touch ID key.
pub(crate) fn sign_object(
    enclave: &dyn Enclave,
    key: &KeyFile,
    object: Object,
    reason: &str,
) -> Result<Outcome<Signed>> {
    let signer = PublicKey { alg: Alg::P256, key: key.public_key_bytes()?.to_vec() };
    let signing_bytes = Signed::sign(object.clone(), signer, |_| Vec::new()).signing_bytes();
    Ok(match assert_over(enclave, key, &signing_bytes, reason)? {
        Outcome::Done((signer, sig)) => Outcome::Done(Signed { object, signer, sig }),
        Outcome::Cancelled => Outcome::Cancelled,
        Outcome::Unusable(m) => Outcome::Unusable(m),
    })
}

/// Create a key and prove it signs here, behind the dialog, before anything
/// registers it. The key file is the caller's to write.
pub(crate) fn create_key(enclave: &dyn Enclave, now: u64, reason: &str) -> Result<Outcome<KeyFile>> {
    let created = match enclave.create() {
        Ok(c) => c,
        Err(HelperError::Cancelled) => return Ok(Outcome::Cancelled),
        Err(e) => return Ok(Outcome::Unusable(e.to_string())),
    };
    let pk = compress_x963(&created.x963)
        .map_err(|e| err(ExitKind::Denied, format!("Touch ID helper returned a bad key: {e}")))?;
    let key = KeyFile { v: 1, public_key: hex::encode(pk), sealed: STANDARD.encode(&created.sealed), created: now };
    let mut proof = POSSESSION_DOMAIN.to_vec();
    proof.extend_from_slice(&pk);
    Ok(match assert_over(enclave, &key, &proof, reason)? {
        Outcome::Done(_) => Outcome::Done(key),
        Outcome::Cancelled => Outcome::Cancelled,
        Outcome::Unusable(m) => Outcome::Unusable(m),
    })
}

/// This device's key when it may be offered: the file exists and its key is
/// a live passkey credential. A leftover file (never registered, or removed)
/// is not offered.
pub(crate) fn offerable<'a>(key: Option<&'a KeyFile>, live_passkeys: &[[u8; 33]]) -> Option<&'a KeyFile> {
    let key = key?;
    let pk = key.public_key_bytes().ok()?;
    live_passkeys.contains(&pk).then_some(key)
}

/// The dialog's reason line: what is being approved, kept short.
pub(crate) fn reason_for(what: &str) -> String {
    let mut s: String = what.chars().filter(|c| !c.is_control()).collect();
    if s.chars().count() > 120 {
        s = s.chars().take(117).collect::<String>() + "...";
    }
    format!("approve {s}")
}

// ---- Imperative shell: the key file -----------------------------------------

pub(crate) fn key_path(config_dir: &Path) -> PathBuf {
    config_dir.join("access").join(KEY_FILE)
}

pub(crate) fn load_key(config_dir: &Path) -> Result<Option<KeyFile>> {
    let path = key_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let key: KeyFile = serde_json::from_str(&raw)
                .with_context(|| format!("corrupt Touch ID key file {}", path.display()))?;
            key.public_key_bytes()?;
            Ok(Some(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Move the existing key file aside (`touchid-key.json.<tag>`, or a free
/// name after it; the tag is the key's creation time, or `unreadable.<now>`)
/// before a new key is made. A sealed key cannot be made again, and this
/// device's store may be behind the fleet's, so a key file that is not live
/// here is never overwritten.
pub(crate) fn set_aside(config_dir: &Path, tag: &str) -> Result<PathBuf> {
    let path = key_path(config_dir);
    let base = format!("{KEY_FILE}.{tag}");
    let mut dest = path.with_file_name(&base);
    let mut n = 1;
    while dest.exists() {
        dest = path.with_file_name(format!("{base}.{n}"));
        n += 1;
    }
    std::fs::rename(&path, &dest).with_context(|| format!("move {} to {}", path.display(), dest.display()))?;
    Ok(dest)
}

pub(crate) fn save_key(config_dir: &Path, key: &KeyFile) -> Result<()> {
    let path = key_path(config_dir);
    let raw = serde_json::to_string_pretty(key)?;
    crate::platform::SecretFile::write_str(&path, &raw).with_context(|| format!("write {}", path.display()))
}

// ---- Imperative shell: the helper -------------------------------------------

/// The helper process at a checked path.
#[derive(Debug)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct Helper {
    path: PathBuf,
    /// Arguments before the operation. Empty for the real helper; the tests
    /// run a script stand-in as `/bin/sh <script>`.
    prefix: Vec<PathBuf>,
}

/// The pin over a helper file (see touchid_digest.rs).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn helper_digest(file: &[u8]) -> Result<String, String> {
    let covered = crate::touchid_digest::covered_bytes(file)?;
    let mut h = Sha256::new();
    h.update(crate::touchid_digest::DIGEST_DOMAIN);
    h.update(&covered);
    Ok(hex::encode(h.finalize()))
}

/// Check the helper at `path` before running it: a regular file (not a
/// link), owned by `owner_uid` (the owner of this binary) or root, not
/// writable by group or others and in a directory that is not either, and
/// matching the digest pinned at build time.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn check_helper(path: &Path, owner_uid: u32, pinned: &str) -> Result<Helper, String> {
    use std::os::unix::fs::MetadataExt;
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{HELPER_NAME} not found at {shown} ({e})"))?;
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
    let bytes = std::fs::read(path).map_err(|e| format!("read {shown}: {e}"))?;
    let digest = helper_digest(&bytes).map_err(|e| format!("{shown}: {e}"))?;
    if digest != pinned {
        return Err(format!("{shown} is not the helper this tunlion was built with"));
    }
    Ok(Helper { path: path.to_path_buf(), prefix: Vec::new() })
}

/// Whether this build pins a helper at all (macOS release builds do).
pub(crate) fn build_has_helper() -> bool {
    cfg!(target_os = "macos") && option_env!("TUNLION_TOUCHID_DIGEST").is_some()
}

/// The helper beside this binary, checked; never one found on PATH.
pub(crate) fn system_helper() -> Result<Helper, String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let pinned = option_env!("TUNLION_TOUCHID_DIGEST").ok_or("this tunlion build carries no Touch ID helper")?;
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("cannot find this binary ({e})"))?;
        let owner = std::fs::metadata(&exe).map_err(|e| format!("{}: {e}", exe.display()))?.uid();
        let dir = exe.parent().ok_or("this binary has no directory")?;
        check_helper(&dir.join(HELPER_NAME), owner, pinned)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("a Touch ID key needs macOS".to_string())
    }
}

impl Helper {
    fn run(&self, op: &str, input: Value) -> Result<Value, HelperError> {
        let mut child = Command::new(&self.path)
            .args(&self.prefix)
            .arg(op)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| HelperError::Other(format!("start {}: {e}", self.path.display())))?;
        let body = serde_json::to_vec(&input).expect("JSON value serializes");
        if let Some(mut stdin) = child.stdin.take() {
            // A helper that exits before reading is judged by its exit code.
            match stdin.write_all(&body) {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HelperError::Other(format!("write to {HELPER_NAME}: {e}")));
                }
                _ => {}
            }
        }
        let (mut out, mut errs) = (child.stdout.take(), child.stderr.take());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut o, mut e) = (Vec::new(), Vec::new());
            if let Some(s) = out.as_mut() {
                let _ = s.take(1 << 20).read_to_end(&mut o);
            }
            if let Some(s) = errs.as_mut() {
                let _ = s.take(1 << 16).read_to_end(&mut e);
            }
            let _ = tx.send((o, e));
        });
        let Ok((stdout, stderr)) = rx.recv_timeout(HELPER_TIMEOUT) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HelperError::Other(format!("{HELPER_NAME} did not answer")));
        };
        let status = child.wait().map_err(|e| HelperError::Other(format!("{HELPER_NAME}: {e}")))?;
        let message = || {
            serde_json::from_slice::<Value>(&stderr)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| String::from_utf8_lossy(&stderr).trim().chars().take(300).collect())
        };
        match status.code() {
            Some(0) => serde_json::from_slice(&stdout)
                .map_err(|_| HelperError::Other(format!("{HELPER_NAME} answered with invalid JSON"))),
            Some(2) => Err(HelperError::Cancelled),
            Some(3) => Err(HelperError::NoEnclave),
            Some(4) => Err(HelperError::KeyNotUsable(message())),
            Some(c) => Err(HelperError::Other(format!("{HELPER_NAME} failed ({c}): {}", message()))),
            None => Err(HelperError::Other(format!("{HELPER_NAME} was stopped by a signal"))),
        }
    }
}

fn b64_field(v: &Value, name: &str) -> Result<Vec<u8>, HelperError> {
    v.get(name)
        .and_then(Value::as_str)
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| HelperError::Other(format!("{HELPER_NAME} answer has no valid '{name}'")))
}

impl Enclave for Helper {
    fn create(&self) -> Result<Created, HelperError> {
        let v = self.run("create", json!({}))?;
        Ok(Created { sealed: b64_field(&v, "sealed")?, x963: b64_field(&v, "public_key")? })
    }

    fn sign(&self, sealed: &[u8], message: &[u8], reason: &str) -> Result<Signature, HelperError> {
        let v = self.run(
            "sign",
            json!({
                "sealed": STANDARD.encode(sealed),
                "message": STANDARD.encode(message),
                "reason": reason,
            }),
        )?;
        Ok(Signature { der: b64_field(&v, "signature")?, x963: b64_field(&v, "public_key")? })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use std::cell::RefCell;

    /// A software stand-in for the Secure Enclave. Its sealed form is the
    /// PKCS#8 key masked with a per-device secret, so a key file copied to
    /// another "device" (another stand-in) does not open, as an enclave key
    /// does not open on another Mac.
    pub(crate) struct SoftEnclave {
        device_secret: [u8; 32],
        /// What the person does at the next dialog.
        pub(crate) next: RefCell<Vec<HelperError>>,
        pub(crate) reasons: RefCell<Vec<String>>,
        /// Sign with this key instead of the sealed one (a swapped helper).
        pub(crate) substitute: RefCell<Option<Vec<u8>>>,
    }

    impl SoftEnclave {
        pub(crate) fn new(device: u8) -> SoftEnclave {
            SoftEnclave {
                device_secret: Sha256::digest([device; 7]).into(),
                next: RefCell::new(Vec::new()),
                reasons: RefCell::new(Vec::new()),
                substitute: RefCell::new(None),
            }
        }

        fn mask(&self, data: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(data.len() + 32);
            let mut stream = Vec::new();
            let mut ctr = 0u32;
            while stream.len() < data.len() {
                let mut h = Sha256::new();
                h.update(self.device_secret);
                h.update(ctr.to_be_bytes());
                stream.extend_from_slice(&h.finalize());
                ctr += 1;
            }
            out.extend(data.iter().zip(&stream).map(|(a, b)| a ^ b));
            out
        }

        fn seal(&self, pkcs8: &[u8]) -> Vec<u8> {
            let mut out = self.mask(pkcs8);
            out.extend_from_slice(&Sha256::digest([&self.device_secret[..], pkcs8].concat()));
            out
        }

        fn open(&self, sealed: &[u8]) -> Result<EcdsaKeyPair, HelperError> {
            if sealed.len() < 32 {
                return Err(HelperError::KeyNotUsable("short".into()));
            }
            let (body, tag) = sealed.split_at(sealed.len() - 32);
            let pkcs8 = self.mask(body);
            if Sha256::digest([&self.device_secret[..], &pkcs8].concat()).as_slice() != tag {
                return Err(HelperError::KeyNotUsable("sealed on another device".into()));
            }
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &SystemRandom::new())
                .map_err(|_| HelperError::KeyNotUsable("bad key".into()))
        }
    }

    impl Enclave for SoftEnclave {
        fn create(&self) -> Result<Created, HelperError> {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Ok(Created { sealed: self.seal(pkcs8.as_ref()), x963: kp.public_key().as_ref().to_vec() })
        }

        fn sign(&self, sealed: &[u8], message: &[u8], reason: &str) -> Result<Signature, HelperError> {
            self.reasons.borrow_mut().push(reason.to_string());
            if let Some(e) = self.next.borrow_mut().pop() {
                return Err(e);
            }
            let sealed = self.substitute.borrow().clone().unwrap_or_else(|| sealed.to_vec());
            let kp = self.open(&sealed)?;
            let sig = kp.sign(&SystemRandom::new(), message).unwrap();
            Ok(Signature { der: sig.as_ref().to_vec(), x963: kp.public_key().as_ref().to_vec() })
        }
    }

    pub(crate) fn new_key(enclave: &SoftEnclave) -> KeyFile {
        match create_key(enclave, 7, "approve adding this Mac's Touch ID key").unwrap() {
            Outcome::Done(k) => k,
            other => panic!("create: {other:?}"),
        }
    }

    #[test]
    fn assertion_bytes_are_the_documented_shape() {
        let ad = authenticator_data();
        assert_eq!(ad.len(), 37);
        assert_eq!(&ad[..32], RelyingParty::tunlion().rp_id_hash().as_slice());
        assert_eq!(ad[32], 0x05);
        assert_eq!(&ad[33..], &[0, 0, 0, 0]);
        let cd = client_data_json(&[7u8; 32]);
        let v: Value = serde_json::from_slice(&cd).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        assert_eq!(v["origin"], "https://tunlion.autumated.com");
        assert_eq!(v["crossOrigin"], false);
        assert_eq!(v["challenge"], URL_SAFE_NO_PAD.encode([7u8; 32]));
        assert_eq!(v.as_object().unwrap().len(), 4);
    }

    #[test]
    fn compress_refuses_what_is_not_a_p256_point() {
        let e = SoftEnclave::new(1);
        let c = e.create().unwrap();
        let comp = compress_x963(&c.x963).unwrap();
        assert!(webauthn::public_key(&comp).is_ok());
        assert_eq!(&comp[1..], &c.x963[1..33]);
        assert!(compress_x963(&c.x963[..64]).is_err());
        let mut off_curve = c.x963.clone();
        off_curve[64] ^= 1;
        assert!(compress_x963(&off_curve).is_err());
        let mut tag = c.x963.clone();
        tag[0] = 0x02;
        assert!(compress_x963(&tag).is_err());
    }

    #[test]
    fn signed_objects_verify_under_the_fleet_verifier() {
        let e = SoftEnclave::new(1);
        let key = new_key(&e);
        let obj = Object::Tag { device: [9; 32], group: "servers".into() };
        let Outcome::Done(s) = sign_object(&e, &key, obj.clone(), "approve tag").unwrap() else {
            panic!("not signed")
        };
        assert_eq!(s.signer.key, key.public_key_bytes().unwrap().to_vec());
        s.verify_signature(&OwnerVerifier::tunlion()).expect("the default verifier accepts it");
        // The reason reached the dialog.
        assert_eq!(e.reasons.borrow().last().unwrap(), "approve tag");
        // The signature covers the object: another object does not verify.
        let other = Signed { object: Object::Tag { device: [8; 32], group: "servers".into() }, ..s };
        assert!(other.verify_signature(&OwnerVerifier::tunlion()).is_err());
    }

    #[test]
    fn cancel_and_unusable_sign_nothing() {
        let e = SoftEnclave::new(1);
        let key = new_key(&e);
        let obj = Object::Tag { device: [9; 32], group: "g".into() };
        e.next.borrow_mut().push(HelperError::Cancelled);
        assert!(matches!(sign_object(&e, &key, obj.clone(), "r").unwrap(), Outcome::Cancelled));
        e.next.borrow_mut().push(HelperError::NoEnclave);
        assert!(matches!(sign_object(&e, &key, obj.clone(), "r").unwrap(), Outcome::Unusable(_)));
        // Cancel at creation registers nothing.
        let fresh = SoftEnclave::new(2);
        fresh.next.borrow_mut().push(HelperError::Cancelled);
        assert!(matches!(create_key(&fresh, 1, "r").unwrap(), Outcome::Cancelled));
    }

    #[test]
    fn a_key_file_copied_to_another_device_does_not_sign() {
        let mac_a = SoftEnclave::new(1);
        let mac_b = SoftEnclave::new(2);
        let key = new_key(&mac_a);
        let obj = Object::Tag { device: [9; 32], group: "g".into() };
        match sign_object(&mac_b, &key, obj.clone(), "r").unwrap() {
            Outcome::Unusable(m) => assert!(m.contains("does not open"), "{m}"),
            other => panic!("copied key signed: {other:?}"),
        }
        // Control: the same file signs on the device that made it.
        assert!(matches!(sign_object(&mac_a, &key, obj, "r").unwrap(), Outcome::Done(_)));
    }

    #[test]
    fn a_signature_from_another_key_is_an_error_not_a_fallback() {
        let e = SoftEnclave::new(1);
        let key = new_key(&e);
        let other = new_key(&e);
        *e.substitute.borrow_mut() = Some(STANDARD.decode(&other.sealed).unwrap());
        let obj = Object::Tag { device: [9; 32], group: "g".into() };
        let r = sign_object(&e, &key, obj, "r");
        assert!(r.unwrap_err().to_string().contains("not the key in this device's key file"));
    }

    /// An enclave that returns the file's key but a signature over other bytes.
    pub(crate) struct WrongMessage(pub(crate) SoftEnclave);
    impl Enclave for WrongMessage {
        fn create(&self) -> Result<Created, HelperError> {
            self.0.create()
        }
        fn sign(&self, sealed: &[u8], message: &[u8], reason: &str) -> Result<Signature, HelperError> {
            let mut m = message.to_vec();
            m[32] ^= 0x40; // other bytes than the ones the CLI asked for
            self.0.sign(sealed, &m, reason)
        }
    }

    #[test]
    fn the_self_check_refuses_a_signature_over_other_bytes() {
        let e = WrongMessage(SoftEnclave::new(1));
        let key = new_key(&e.0);
        let r = sign_object(&e, &key, Object::Tag { device: [9; 32], group: "g".into() }, "r");
        assert!(r.unwrap_err().to_string().contains("failed its own check"));
        // And at creation: the possession proof runs the same check.
        assert!(create_key(&e, 1, "r").is_err());
    }

    #[test]
    fn only_a_live_key_is_offered() {
        let e = SoftEnclave::new(1);
        let key = new_key(&e);
        let pk = key.public_key_bytes().unwrap();
        assert!(offerable(Some(&key), &[pk]).is_some());
        assert!(offerable(Some(&key), &[]).is_none(), "an orphan file is not offered");
        assert!(offerable(None, &[pk]).is_none());
        let mut bad = key.clone();
        bad.public_key = "zz".into();
        assert!(offerable(Some(&bad), &[pk]).is_none());
    }

    #[test]
    fn key_file_round_trips_owner_only() {
        let dir = std::env::temp_dir().join(format!("tunlion-touchid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_key(&dir).unwrap().is_none());
        let key = new_key(&SoftEnclave::new(1));
        save_key(&dir, &key).unwrap();
        assert_eq!(load_key(&dir).unwrap().unwrap(), key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(key_path(&dir)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "key file mode {mode:o}");
        }
        std::fs::write(key_path(&dir), "{").unwrap();
        assert!(load_key(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_file_is_moved_aside_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("tunlion-touchid-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let e = SoftEnclave::new(1);
        let first = new_key(&e);
        save_key(&dir, &first).unwrap();
        let moved = set_aside(&dir, &first.created.to_string()).unwrap();
        assert!(load_key(&dir).unwrap().is_none());
        assert_eq!(serde_json::from_str::<KeyFile>(&std::fs::read_to_string(&moved).unwrap()).unwrap(), first);
        // The same name again: a free name, the first copy kept.
        save_key(&dir, &first).unwrap();
        let moved2 = set_aside(&dir, &first.created.to_string()).unwrap();
        assert_ne!(moved, moved2);
        assert!(moved.exists() && moved2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_self_check_requires_uv() {
        // The verifier the self-check uses refuses an assertion without UV.
        let e = SoftEnclave::new(1);
        let key = new_key(&e);
        let sb = b"tunlion/object/v1\0example".to_vec();
        let mut ad = authenticator_data();
        ad[32] = 0x01;
        let cd = client_data_json(&challenge(&sb));
        let sig = e.sign(&key.sealed_bytes().unwrap(), &signed_message(&ad, &cd), "r").unwrap();
        let input = WebAuthnAssertionInput {
            public_key: key.public_key.clone(),
            authenticator_data: URL_SAFE_NO_PAD.encode(&ad),
            client_data_json: URL_SAFE_NO_PAD.encode(&cd),
            signature: URL_SAFE_NO_PAD.encode(&sig.der),
        };
        assert!(verify_and_encode_assertion(&self_check_verifier(), &sb, &input, 0).is_err());
        // Control: the fleet's default verifier takes it (UP is enough there).
        assert!(verify_and_encode_assertion(&OwnerVerifier::tunlion(), &sb, &input, 0).is_ok());
    }

    #[test]
    fn reason_is_one_short_line() {
        assert_eq!(reason_for("tag x"), "approve tag x");
        let r = reason_for(&format!("a\nb{}", "c".repeat(300)));
        assert!(!r.contains('\n'));
        assert!(r.chars().count() <= 128);
    }

    /// Run by the macOS helper workflow: this test binary was built with the
    /// pin (TUNLION_TOUCHID_HELPER) and the helper was copied beside it.
    #[cfg(all(touchid_ci, target_os = "macos"))]
    #[test]
    fn the_pinned_helper_beside_this_binary_runs() {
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

    /// The real process path: a shell-script stand-in for the helper, behind
    /// the same integrity checks, speaking the helper's protocol.
    #[cfg(unix)]
    mod process {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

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
            Helper { path: PathBuf::from("/bin/sh"), prefix: vec![script] }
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
    }
}
