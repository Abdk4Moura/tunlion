//! Roaming owner keys: a security key (USB, or NFC on Windows) or a phone
//! (hybrid: QR plus Bluetooth), held on no device and usable from any of them
//! (docs/design-access.md section 4).
//!
//! A roaming key is a rank-2 passkey credential whose declaration names no
//! holder. Its assertions are the same WebAuthn shape the fleet's verifier
//! already checks: the authenticator signs `authData || SHA-256(clientDataJSON)`
//! for the RP ID it was given, and the client data names the owner-proof
//! challenge of the object. Nothing here is trusted until
//! `verify_and_encode_assertion` accepts it.
//!
//! This module is the pure half: choosing which live key to ask for, turning
//! an authenticator's answer into the verifier's input, naming a new key. The
//! ceremony itself runs in `platform::fido`.

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, CredKind, PublicKey};

use crate::owner_proof::{CredentialSummary, WebAuthnAssertionInput};

/// How the key reached this device. Decides the default label only: the
/// verifier treats every passkey the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    /// USB, NFC or Bluetooth: a security key.
    SecurityKey,
    /// The hybrid transport: a phone or tablet.
    Phone,
}

impl Transport {
    /// The stored label for a new key of this kind (glossary words).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Transport::SecurityKey => "Security key",
            Transport::Phone => "Phone",
        }
    }
}

/// The live roaming keys: rank-2 P-256 passkeys whose deciding declaration
/// names no holder, in the order they are offered. `last_used` (from this
/// device's local state) goes first; the rest keep the list's order. Pure.
pub(crate) fn live_roaming_keys<'c>(creds: &'c [CredentialSummary], last_used: Option<&str>) -> Vec<&'c CredentialSummary> {
    let mut keys: Vec<&CredentialSummary> = creds
        .iter()
        .filter(|c| c.live && c.kind == CredKind::Passkey && c.held_on.is_none() && c.key.alg == Alg::P256)
        .collect();
    if let Some(hex) = last_used {
        if let Some(i) = keys.iter().position(|c| c.key_hex == hex) {
            let first = keys.remove(i);
            keys.insert(0, first);
        }
    }
    keys
}

/// The label for a new roaming key: the kind's word, numbered when a live or
/// recorded credential already carries it ("Security key 2"). Pure.
pub(crate) fn new_label(transport: Transport, creds: &[CredentialSummary]) -> String {
    let base = transport.label();
    let taken = |l: &str| creds.iter().any(|c| c.label == l);
    if !taken(base) {
        return base.to_string();
    }
    (2..).map(|n| format!("{base} {n}")).find(|l| !taken(l)).expect("an unused number exists")
}

/// The 33-byte SEC1 compressed key of a COSE EC2 P-256 public key given by its
/// coordinates, refusing anything that is not a point on the curve. Pure.
pub(crate) fn compressed_from_xy(x: &[u8; 32], y: &[u8; 32]) -> Result<[u8; 33]> {
    let sec1 = tunlion_owner_proof::webauthn::sec1_from_cose_xy(x, y);
    let key = tunlion_owner_proof::webauthn::public_key(&sec1)
        .map_err(|_| anyhow!("the new key is not a P-256 point"))?;
    let point = key.to_encoded_point(true);
    point.as_bytes().try_into().map_err(|_| anyhow!("the new key did not compress to 33 bytes"))
}

/// What a new credential's authenticator data says, once checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Created {
    pub(crate) x: [u8; 32],
    pub(crate) y: [u8; 32],
    /// The credProtect level the authenticator reports applying, if any.
    pub(crate) cred_protect: Option<u64>,
}

/// Check a new credential's authenticator data before anything is recorded,
/// and read its key from it (never from anything else the helper or the
/// system printed): it is for `rp_id`; the person was present and verified
/// (the key's PIN or fingerprint); and a security key reports credProtect
/// level 3, so it will refuse to sign without that verification on any
/// device. A key that skipped verification or ignored credProtect is refused
/// here, before the phrase is asked for. Pure.
pub(crate) fn check_created(rp_id: &str, auth_data: &[u8], transport: Transport) -> Result<Created> {
    if auth_data.len() < 37 {
        bail!("the new key's data is too short");
    }
    if auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        bail!("the new key was made for another site");
    }
    if auth_data[32] & 0x01 == 0 {
        bail!("the new key was made without a touch");
    }
    if auth_data[32] & 0x04 == 0 {
        bail!("the security key did not ask for its PIN");
    }
    let created = parse_created(auth_data)?;
    if transport == Transport::SecurityKey && created.cred_protect != Some(3) {
        bail!("the security key did not promise to require its PIN for every signature");
    }
    Ok(created)
}

/// The attested credential data (AAGUID, credential id, the COSE key) and
/// the extension outputs after it. Only the COSE EC2 shape the WebAuthn spec
/// fixes for ES256 is accepted: kty 2, alg -7, crv 1, x and y of 32 bytes.
/// Extensions are a CBOR map of text keys to small unsigned integers or
/// booleans; anything else is refused. Pure.
pub(crate) fn parse_created(auth_data: &[u8]) -> Result<Created> {
    if auth_data.len() < 55 || auth_data[32] & 0x40 == 0 {
        bail!("the new key's data holds no credential");
    }
    let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let mut r = &auth_data[(55 + id_len).min(auth_data.len())..];
    let mut take = |n: usize| -> Result<&[u8]> {
        if r.len() < n {
            bail!("the new key is cut short");
        }
        let (a, b) = r.split_at(n);
        r = b;
        Ok(a)
    };
    // A small CBOR int (-24..=23) as i64.
    let int = |b: u8| -> Option<i64> {
        match b {
            0x00..=0x17 => Some(b as i64),
            0x20..=0x37 => Some(-1 - (b - 0x20) as i64),
            _ => None,
        }
    };
    let head = take(1)?[0];
    if !(0xa1..=0xb7).contains(&head) {
        bail!("the new key is not a COSE map");
    }
    let (mut kty, mut alg, mut crv, mut x, mut y) = (None, None, None, None, None);
    for _ in 0..(head - 0xa0) {
        let key = int(take(1)?[0]).ok_or_else(|| anyhow!("the new key has an unexpected field"))?;
        let b = take(1)?[0];
        if let Some(v) = int(b) {
            match key {
                1 => kty = Some(v),
                3 => alg = Some(v),
                -1 => crv = Some(v),
                _ => {}
            }
            continue;
        }
        let len = match b {
            0x40..=0x57 => (b - 0x40) as usize,
            0x58 => take(1)?[0] as usize,
            _ => bail!("the new key has an unexpected value"),
        };
        let bytes = take(len)?;
        match key {
            -2 => x = bytes.try_into().ok(),
            -3 => y = bytes.try_into().ok(),
            _ => {}
        }
    }
    let (x, y) = match (kty, alg, crv, x, y) {
        (Some(2), Some(-7), Some(1), Some(x), Some(y)) => (x, y),
        _ => bail!("the new key is not an ES256 P-256 key"),
    };
    let mut cred_protect = None;
    if auth_data[32] & 0x80 != 0 {
        let head = take(1)?[0];
        if !(0xa0..=0xb7).contains(&head) {
            bail!("the new key's extensions are not a map");
        }
        for _ in 0..(head - 0xa0) {
            let b = take(1)?[0];
            if !(0x60..=0x77).contains(&b) {
                bail!("the new key has an unexpected extension");
            }
            let name = take((b - 0x60) as usize)?.to_vec();
            let v = take(1)?[0];
            let value = match v {
                0x00..=0x17 => v as u64,
                0x18 => take(1)?[0] as u64,
                0xf4 | 0xf5 => continue,
                _ => bail!("the new key has an unexpected extension value"),
            };
            if name == b"credProtect" {
                cred_protect = Some(value);
            }
        }
    }
    if !r.is_empty() {
        bail!("the new key's data runs on after its extensions");
    }
    Ok(Created { x, y, cred_protect })
}

/// The verifier's input for an assertion by the key `public`. Pure.
pub(crate) fn assertion_input(public: &[u8; 33], auth_data: &[u8], client_data_json: &[u8], signature: &[u8]) -> WebAuthnAssertionInput {
    WebAuthnAssertionInput {
        public_key: hex::encode(public),
        authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
        client_data_json: URL_SAFE_NO_PAD.encode(client_data_json),
        signature: URL_SAFE_NO_PAD.encode(signature),
    }
}

/// Which live roaming key made `signature` over `authData ||
/// SHA-256(clientDataJSON)`, when the person touched a different enrolled key
/// than the one the challenge was made for. The challenge binds the signer,
/// so that key is then asked once more with its own challenge. Pure.
pub(crate) fn who_signed<'c>(
    keys: &[&'c CredentialSummary],
    auth_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Option<&'c CredentialSummary> {
    use p256::ecdsa::signature::Verifier as _;
    let sig = p256::ecdsa::Signature::from_der(signature).ok()?;
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    keys.iter().copied().find(|c| {
        tunlion_owner_proof::webauthn::public_key(&c.key.key).is_ok_and(|k| k.verify(&signed, &sig).is_ok())
    })
}

/// The key a roaming credential's public key names, for the signer field.
pub(crate) fn signer(public: &[u8; 33]) -> PublicKey {
    PublicKey { alg: Alg::P256, key: public.to_vec() }
}

// ------------------------------------------------------------------------
// The imperative shell: the live line, enrolment, and the signing arm.

use std::path::Path;
use std::time::Duration;

use filament_peerloop::access_store::{PersistentAccessStore, hash_id, now_utc_secs};
use serde_json::{Value, json};
use tunlion_objects::{Credential, Object, Signed};
use tunlion_owner_proof::OwnerVerifier;

use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::platform::fido::{self, Event, Outcome};
use crate::ui;

/// A touch, or the wait for a key to be plugged in, ends after this long.
const TOUCH_TIMEOUT: Duration = Duration::from_secs(60);

/// What the live line is for: adding a key, or approving an owner action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Add,
    Approve,
}

/// The live line for an event (ergonomics C14: one line, the only place a
/// key is named). Pure.
pub(crate) fn live_line(purpose: Purpose, e: &Event) -> Option<&'static str> {
    Some(match (purpose, e) {
        (Purpose::Add, Event::WaitingForKey) => "Insert your security key. Esc to go back.",
        (Purpose::Add, Event::Touch) => "Touch your security key. Esc to go back.",
        (Purpose::Approve, Event::WaitingForKey) => "Insert and touch your security key to approve. Esc to use another way.",
        (Purpose::Approve, Event::Touch) => "Touch your security key to approve. Esc to use another way.",
        (Purpose::Add, Event::SystemPrompt) => "Follow the Windows prompt to add your security key or phone.",
        (Purpose::Approve, Event::SystemPrompt) => "Follow the Windows prompt to approve with your security key or phone.",
        _ => return None,
    })
}

/// The sentence for a helper's refusal (outcome first, W6). Pure.
pub(crate) fn refusal_text(purpose: Purpose, reason: &str) -> String {
    let nothing = match purpose {
        Purpose::Add => "Nothing was added.",
        Purpose::Approve => "Nothing was signed.",
    };
    let what = match reason {
        "timeout" => "The security key was not touched in time.",
        "cancelled" | "declined" => "Cancelled on your security key.",
        "no_credentials" => "That security key is not one of your owner keys.",
        "no_room" => "Your security key has no room for another key.",
        "unsupported" => "This security key is too old to hold an owner key.",
        "pin_wrong" => "That PIN was not accepted.",
        "pin_blocked" => "Your security key's PIN is blocked. Its maker's app can reset it, which also erases what it holds.",
        "pin_not_set" | "pin_change_required" => {
            return format!(
                "This security key needs a PIN before it can hold an owner key. Set one with its maker's app, then add it again. {nothing}"
            );
        }
        _ => "The security key did not answer.",
    };
    format!("{what} {nothing}")
}

/// The terminal side of a ceremony: the live line, the PIN prompt, Esc.
struct Terminal {
    purpose: Purpose,
    raw: Option<crate::codeentry::RawGuard>,
    pins_asked: u32,
}

impl Terminal {
    fn new(purpose: Purpose) -> Terminal {
        Terminal { purpose, raw: crate::codeentry::RawGuard::enable_inline().ok(), pins_asked: 0 }
    }
}

impl fido::Screen for Terminal {
    fn event(&mut self, e: &Event) -> Option<String> {
        if let Event::PinNeeded { retries } = e {
            ui::block_end();
            self.raw = None;
            if self.pins_asked > 0 {
                let left = retries.map(|n| format!(" {n} tries left before the key locks.")).unwrap_or_default();
                ui::say(&format!("  That PIN was not accepted.{left}"));
            }
            self.pins_asked += 1;
            let pin = crate::prompt_secret("  PIN for your security key: ").ok().filter(|p| !p.is_empty());
            self.raw = crate::codeentry::RawGuard::enable_inline().ok();
            return pin;
        }
        if let Some(line) = live_line(self.purpose, e) {
            ui::block_show(&[format!("  {line}")]);
        }
        None
    }

    fn key_cancel(&mut self) -> Option<bool> {
        use crossterm::event::{self, Event as Key, KeyCode, KeyEventKind, KeyModifiers};
        self.raw.as_ref()?;
        while event::poll(Duration::ZERO).ok()? {
            if let Ok(Key::Key(k)) = event::read() {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                match k.code {
                    KeyCode::Esc => return Some(false),
                    KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Some(true),
                    _ => {}
                }
            }
        }
        None
    }

    fn done(&mut self) {
        ui::block_end();
        self.raw = None;
    }
}

fn b64d(v: &Value, k: &str) -> Result<Vec<u8>> {
    let s = v.get(k).and_then(Value::as_str).ok_or_else(|| anyhow!("the security key helper returned no {k}"))?;
    URL_SAFE_NO_PAD.decode(s).map_err(|_| anyhow!("the security key helper returned a malformed {k}"))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    use ring::rand::SecureRandom as _;
    let mut out = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut out).map_err(|_| anyhow!("no randomness"))?;
    Ok(out)
}

/// Whether this device can talk to a security key at all.
pub(crate) fn available() -> bool {
    fido::available()
}

/// `owner add-passkey`, security key: create a discoverable credential on
/// the key (its PIN required, credProtect 3 so the key refuses to sign
/// without it), then the recovery phrase approves `CredAdd { held_on: None }`.
pub(crate) async fn add_cmd(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    label: Option<&str>,
    auth: &OwnerAuthArgs,
    verifier: &OwnerVerifier,
    json_output: bool,
) -> Result<()> {
    crate::owner_proof::foreign_add_needs_phrase(auth, "security key")?;
    if auth.phrase_file.is_none() && !crate::policy::interactive_allowed() {
        crate::bail_usage!("adding a security key needs a person at a terminal: run it in a terminal (tunlion owner add-passkey)");
    }
    if !available() {
        crate::bail_usage!("this device cannot reach a security key: the {} helper is not installed beside tunlion", fido::HELPER_NAME);
    }
    let rp_id = verifier.rp.rp_id().to_string();
    let req = fido::Request {
        op: "create",
        rp_id: rp_id.clone(),
        origin: format!("https://{rp_id}"),
        challenge: URL_SAFE_NO_PAD.encode(random::<32>()?),
        transport: "usb",
        uv: "required",
        timeout_ms: TOUCH_TIMEOUT.as_millis() as u64,
        user_id: URL_SAFE_NO_PAD.encode(random::<16>()?),
    };
    let created = match fido::run(&req, &mut Terminal::new(Purpose::Add))? {
        Outcome::Done(v) => v,
        Outcome::Refused(reason) => return Err(err(ExitKind::Denied, refusal_text(Purpose::Add, &reason))),
        Outcome::Cancelled { .. } => return Err(err(ExitKind::Denied, "Cancelled. Nothing was added.")),
    };
    let transport = if created.get("transport").and_then(Value::as_str) == Some("phone") {
        Transport::Phone
    } else {
        Transport::SecurityKey
    };
    // The key comes from the authenticator data itself, after its checks.
    let auth_data = b64d(&created, "auth_data")?;
    let checked = check_created(&rp_id, &auth_data, transport)
        .map_err(|e| err(ExitKind::Denied, format!("Not added: {e}.")))?;
    let public = compressed_from_xy(&checked.x, &checked.y)?;
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    let creds = crate::owner_proof::collect_credentials(ps.store(), self_dev.as_ref(), ps.local_state(), now_utc_secs());
    let label = label.map(str::to_string).unwrap_or_else(|| new_label(transport, &creds));
    let kind_word = match transport {
        Transport::SecurityKey => "security key",
        Transport::Phone => "phone",
    };
    let obj = Object::CredAdd {
        cred: Credential { kind: CredKind::Passkey, key: signer(&public), label: label.clone(), held_on: None },
    };
    if !json_output {
        ui::say(&format!("  Your {kind_word} is ready. The recovery phrase approves adding it."));
    }
    let signed = crate::owner_proof::sign_with_owner_auth(config_dir, ps, obj, auth, false, false, verifier)
        .and_then(|(signed, _)| crate::owner_proof::require_phrase_signed(ps.store(), &signed).map(|()| signed))
        .map_err(|e| {
            err(
                ExitKind::Denied,
                format!("Not added: the recovery phrase did not approve it ({e:#}). The key made on your security key stays unused."),
            )
        })?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    let _ = crate::ctl::try_access_sync().await;
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "action": "add-passkey",
            "object_hash": hash_id(&signed.hash()),
            "label": label,
            "public_key": hex::encode(public),
            "held_on": Value::Null,
        }));
    } else {
        ui::say(&format!(
            "{}  Added {kind_word} '{label}'. Owner actions on any of your devices can now be approved with it.",
            ui::paint(ui::Tone::Ok, "ok")
        ));
    }
    Ok(())
}

/// The signing arm: ask the live roaming keys for `object`, starting with
/// `keys[0]`. A touch on another enrolled key is recognised and that key is
/// asked once more with its own challenge. `None`: nothing signed (a cancel,
/// a timeout, a key that is not an owner key), and the caller offers the next
/// way. Ctrl-C ends the command.
pub(crate) fn sign_offered(
    keys: &[&CredentialSummary],
    object: &Object,
    verifier: &OwnerVerifier,
    stored_counter: &dyn Fn(&str) -> u32,
) -> Result<Option<(Signed, Option<(String, u32)>)>> {
    let Some(first) = keys.first() else { return Ok(None) };
    if !available() {
        return Ok(None);
    }
    let rp_id = verifier.rp.rp_id().to_string();
    let mut target: &CredentialSummary = first;
    for attempt in 0..2 {
        let public: [u8; 33] = target.key.key.as_slice().try_into().map_err(|_| anyhow!("a roaming key is not 33 bytes"))?;
        let signing_bytes = crate::owner_proof::signing_bytes_for(object, &signer(&public));
        let req = fido::Request {
            op: "assert",
            rp_id: rp_id.clone(),
            origin: format!("https://{rp_id}"),
            challenge: URL_SAFE_NO_PAD.encode(tunlion_owner_proof::challenge(&signing_bytes)),
            transport: "usb",
            uv: "required",
            timeout_ms: TOUCH_TIMEOUT.as_millis() as u64,
            user_id: String::new(),
        };
        let ran = fido::run(&req, &mut Terminal::new(Purpose::Approve));
        let got = match ran {
            // A helper that is not the pinned one, or that cannot start, fails
            // closed to the next way, in prose.
            Err(e) => {
                ui::say(&format!("  The security key did not sign: {e:#}. Use another owner credential."));
                return Ok(None);
            }
            Ok(Outcome::Done(v)) => v,
            Ok(Outcome::Refused(reason)) => {
                ui::say(&format!("  {}", refusal_text(Purpose::Approve, &reason)));
                return Ok(None);
            }
            Ok(Outcome::Cancelled { interrupted: true }) => {
                ui::say("  Cancelled. Nothing was signed.");
                return Err(crate::exit_codes::exit_with(crate::exit_codes::INTERRUPTED));
            }
            Ok(Outcome::Cancelled { interrupted: false }) => {
                ui::say("  Skipped the security key. Nothing was signed.");
                return Ok(None);
            }
        };
        let cdj = b64d(&got, "client_data_json")?;
        let answers = got.get("assertions").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut other = None;
        for a in &answers {
            let (ad, sig) = (b64d(a, "auth_data")?, b64d(a, "signature")?);
            let input = assertion_input(&public, &ad, &cdj, &sig);
            let key_hex = hex::encode(public);
            if let Ok((pk, encoded, next)) =
                crate::owner_proof::verify_and_encode_assertion(verifier, &signing_bytes, &input, stored_counter(&key_hex))
            {
                return Ok(Some((Signed { object: object.clone(), signer: pk, sig: encoded }, Some((key_hex, next)))));
            }
            if other.is_none() {
                other = who_signed(keys, &ad, &cdj, &sig).filter(|c| c.key != target.key);
            }
        }
        match other {
            Some(o) if attempt == 0 => {
                ui::say(&format!("  That was your key '{}'. Touch it once more to approve with it.", o.label));
                target = o;
            }
            _ => {
                ui::say(&format!("  {}", refusal_text(Purpose::Approve, "no_credentials")));
                return Ok(None);
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};
    use tunlion_owner_proof::webauthn::{RelyingParty, TUNLION_RP_ID};
    use tunlion_owner_proof::OwnerVerifier;

    fn key(n: u8) -> (SigningKey, [u8; 33]) {
        let sk = SigningKey::from_bytes(&[n; 32].into()).unwrap();
        let public: [u8; 33] = sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap();
        (sk, public)
    }

    fn summary(label: &str, public: &[u8; 33], held_on: Option<&str>, live: bool) -> CredentialSummary {
        CredentialSummary {
            kind: CredKind::Passkey,
            rank: 2,
            label: label.into(),
            key: signer(public),
            key_hex: hex::encode(public),
            alg: "p256",
            held_on: held_on.map(str::to_string),
            live,
            removed: false,
            state: if live { "live" } else { "cut" },
        }
    }

    /// authenticatorData as a security key returns it: the RP ID hash, UP
    /// (and UV when asked), a counter that moves, no extensions.
    fn ctap_auth_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    /// clientDataJSON exactly as libwebauthn 0.11 serializes it (field order
    /// type, challenge, origin, crossOrigin; topOrigin omitted).
    fn libwebauthn_client_data(challenge: &[u8; 32], origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode(challenge),
            origin
        )
        .into_bytes()
    }

    fn sign(sk: &SigningKey, auth_data: &[u8], cdj: &[u8]) -> Vec<u8> {
        let mut m = auth_data.to_vec();
        m.extend_from_slice(&Sha256::digest(cdj));
        let sig: p256::ecdsa::Signature = sk.sign(&m);
        sig.to_der().as_bytes().to_vec()
    }

    /// The fleet's verifier, unchanged, accepts a security key's assertion
    /// and a synced phone passkey's, and refuses each way one can be wrong.
    #[test]
    fn the_verifier_accepts_a_roaming_assertion_unchanged() {
        let (sk, public) = key(7);
        let signing_bytes = b"an owner object's signed bytes";
        let challenge = tunlion_owner_proof::challenge(signing_bytes);
        let origin = format!("https://{TUNLION_RP_ID}");
        let verifier = OwnerVerifier::new(RelyingParty::tunlion());
        let check = |auth: Vec<u8>, cdj: Vec<u8>, sig: Vec<u8>, stored: u32| {
            crate::owner_proof::verify_and_encode_assertion(&verifier, signing_bytes, &assertion_input(&public, &auth, &cdj, &sig), stored)
        };
        let cdj = libwebauthn_client_data(&challenge, &origin);

        // A security key: UP and UV (its PIN), counter 7.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 7);
        let (pk, _, counter) = check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 6).unwrap();
        assert_eq!(pk, signer(&public));
        assert_eq!(counter, 7);
        // A synced phone passkey: UP, UV, BE, BS, counter 0.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x1D, 0);
        check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).unwrap();

        // Refusals, each able to fail on its own.
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x04, 8);
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).is_err(), "no touch");
        let auth = ctap_auth_data("example.com", 0x05, 8);
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 0).is_err(), "another site");
        let other = libwebauthn_client_data(&tunlion_owner_proof::challenge(b"another object"), &origin);
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 8);
        assert!(check(auth.clone(), other.clone(), sign(&sk, &auth, &other), 0).is_err(), "another challenge");
        let top = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false,"topOrigin":"{origin}"}}"#,
            URL_SAFE_NO_PAD.encode(challenge)
        )
        .into_bytes();
        assert!(check(auth.clone(), top.clone(), sign(&sk, &auth, &top), 0).is_err(), "topOrigin");
        assert!(check(auth.clone(), cdj.clone(), sign(&sk, &auth, &cdj), 9).is_err(), "counter went back");
        let (other_sk, _) = key(8);
        assert!(check(auth.clone(), cdj.clone(), sign(&other_sk, &auth, &cdj), 0).is_err(), "another key signed");
    }

    /// A touch on another enrolled key is recognised from its signature; a
    /// key that is not enrolled is not.
    #[test]
    fn the_key_that_signed_is_recognised() {
        let (a_sk, a) = key(1);
        let (b_sk, b) = key(2);
        let (c_sk, _) = key(3);
        let creds = [summary("Security key", &a, None, true), summary("Backup key", &b, None, true)];
        let keys = live_roaming_keys(&creds, None);
        let auth = ctap_auth_data(TUNLION_RP_ID, 0x05, 1);
        let cdj = b"{}".to_vec();
        assert_eq!(who_signed(&keys, &auth, &cdj, &sign(&b_sk, &auth, &cdj)).unwrap().label, "Backup key");
        assert_eq!(who_signed(&keys, &auth, &cdj, &sign(&a_sk, &auth, &cdj)).unwrap().label, "Security key");
        assert!(who_signed(&keys, &auth, &cdj, &sign(&c_sk, &auth, &cdj)).is_none());
    }

    /// Only live, unheld P-256 passkeys roam; the one used last here is asked
    /// for first.
    #[test]
    fn only_live_unheld_passkeys_roam_and_the_last_used_comes_first() {
        let (_, a) = key(1);
        let (_, b) = key(2);
        let (_, c) = key(3);
        let (_, d) = key(4);
        let creds = [
            summary("Security key", &a, None, true),
            summary("Phone", &b, None, true),
            summary("Mac security chip", &c, Some("dev"), true),
            summary("Old key", &d, None, false),
        ];
        let labels = |v: Vec<&CredentialSummary>| v.iter().map(|c| c.label.clone()).collect::<Vec<_>>();
        assert_eq!(labels(live_roaming_keys(&creds, None)), ["Security key", "Phone"]);
        assert_eq!(labels(live_roaming_keys(&creds, Some(&hex::encode(b)))), ["Phone", "Security key"]);
        assert_eq!(labels(live_roaming_keys(&creds, Some(&hex::encode(c)))), ["Security key", "Phone"]);
    }

    #[test]
    fn a_new_key_is_named_for_its_kind_and_numbered_when_taken() {
        let (_, a) = key(1);
        let (_, b) = key(2);
        assert_eq!(new_label(Transport::SecurityKey, &[]), "Security key");
        let creds = [summary("Security key", &a, None, true), summary("Security key 2", &b, None, false)];
        assert_eq!(new_label(Transport::SecurityKey, &creds), "Security key 3");
        assert_eq!(new_label(Transport::Phone, &creds), "Phone");
    }

    /// The COSE key of a new credential is read from its authenticator data,
    /// and anything but ES256 P-256 is refused.
    #[test]
    fn the_new_key_is_read_from_the_authenticator_data() {
        let (sk, _) = key(6);
        let point = sk.verifying_key().to_encoded_point(false);
        let (x, y) = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());
        let cose = |alg: u8| {
            let mut c = vec![0xa5, 0x01, 0x02, 0x03, alg, 0x20, 0x01, 0x21, 0x58, 0x20];
            c.extend_from_slice(&x);
            c.extend_from_slice(&[0x22, 0x58, 0x20]);
            c.extend_from_slice(&y);
            c
        };
        let auth = |cose: Vec<u8>| {
            let mut a = ctap_auth_data(TUNLION_RP_ID, 0x45, 0);
            a.extend_from_slice(&[7; 16]); // AAGUID
            a.extend_from_slice(&3u16.to_be_bytes());
            a.extend_from_slice(&[1, 2, 3]); // credential id
            a.extend_from_slice(&cose);
            a
        };
        let c = parse_created(&auth(cose(0x26))).unwrap();
        assert_eq!((c.x.to_vec(), c.y.to_vec(), c.cred_protect), (x.clone(), y.clone(), None));
        assert!(parse_created(&auth(cose(0x27))).is_err(), "EdDSA (-8) is not ES256");
        assert!(parse_created(&ctap_auth_data(TUNLION_RP_ID, 0x05, 0)).is_err(), "no attested data");
        let mut short = auth(cose(0x26));
        short.truncate(short.len() - 5);
        assert!(parse_created(&short).is_err());
    }

    /// A new security key must have checked its PIN (UV) and report
    /// credProtect 3; a key that skipped the PIN, or ignored credProtect, is
    /// refused before anything is recorded. The site and the touch are
    /// checked too.
    #[test]
    fn a_new_key_without_its_pin_or_credprotect_is_refused() {
        let (sk, _) = key(9);
        let point = sk.verifying_key().to_encoded_point(false);
        let (x, y) = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());
        let made = |rp: &str, flags: u8, ext: Option<u8>| {
            let mut a = ctap_auth_data(rp, flags | 0x40 | if ext.is_some() { 0x80 } else { 0 }, 0);
            a.extend_from_slice(&[7; 16]);
            a.extend_from_slice(&1u16.to_be_bytes());
            a.push(9);
            a.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
            a.extend_from_slice(&x);
            a.extend_from_slice(&[0x22, 0x58, 0x20]);
            a.extend_from_slice(&y);
            if let Some(level) = ext {
                a.push(0xa1);
                a.push(0x6b);
                a.extend_from_slice(b"credProtect");
                a.push(level);
            }
            a
        };
        let sk_t = Transport::SecurityKey;
        let ok = check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x05, Some(3)), sk_t).unwrap();
        assert_eq!(ok.cred_protect, Some(3));
        let e = check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x01, Some(3)), sk_t).unwrap_err();
        assert!(e.to_string().contains("did not ask for its PIN"), "{e}");
        let e = check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x05, None), sk_t).unwrap_err();
        assert!(e.to_string().contains("did not promise"), "{e}");
        assert!(check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x05, Some(1)), sk_t).is_err(), "credProtect 1");
        assert!(check_created(TUNLION_RP_ID, &made("example.com", 0x05, Some(3)), sk_t).is_err(), "another site");
        assert!(check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x04, Some(3)), sk_t).is_err(), "no touch");
        // A phone verifies the person itself; credProtect is a security key's.
        check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x05, None), Transport::Phone).unwrap();
        assert!(check_created(TUNLION_RP_ID, &made(TUNLION_RP_ID, 0x01, None), Transport::Phone).is_err());
    }

    #[test]
    fn a_new_key_is_checked_and_compressed() {
        let (sk, public) = key(5);
        let point = sk.verifying_key().to_encoded_point(false);
        let x: [u8; 32] = point.x().unwrap().as_slice().try_into().unwrap();
        let y: [u8; 32] = point.y().unwrap().as_slice().try_into().unwrap();
        assert_eq!(compressed_from_xy(&x, &y).unwrap(), public);
        assert!(compressed_from_xy(&x, &[0; 32]).is_err(), "not on the curve");
        assert!(check_created(TUNLION_RP_ID, &[0; 10], Transport::SecurityKey).is_err());
    }
}
